use std::collections::HashSet;

use reqwest::Method;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use thiserror::Error;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{
    CertificateAuthorityProjectId, CertificateKeyAlgorithm, InfisicalClient, MutationOperation,
    ObservableReadBodyOperation, ObservableReadOperation, Page, PageRequest, ResourceError,
    SecretValue,
    certificate::{certificate_bundle_der, normalize_pem},
    client::{ApiVersion, DeserializedSecret, Endpoint, sealed},
    pki_certificate_profiles::{
        certificate_chain_is_linked_to_leaf, private_key_matches_certificate,
    },
    reply::{require, upstream_page, withhold_credential},
    resources::{is_text, is_uuid},
};

/// Largest page Infisical's certificate search accepts (`certificate-router.ts`).
const CERTIFICATE_SEARCH_PAGE_SIZE: usize = 100;

/// Input validation failures for project certificate inventory.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CertificateInputError {
    #[error("certificate ID must be a UUID")]
    InvalidId,
    #[error("certificate search must be trimmed and control-free")]
    InvalidSearch,
    #[error("certificate inventory filters must contain unique values")]
    InvalidFilter,
    #[error("certificate sort order requires a sort field")]
    InvalidSort,
    #[error("certificate renewal lead time must be between 1 and 30 days")]
    InvalidRenewBeforeDays,
    #[error("certificate import material must be well-formed and internally consistent")]
    InvalidImportMaterial,
    #[error("certificate import metadata must be bounded and use canonical identifiers")]
    InvalidImportMetadata,
}

/// Canonical certificate UUID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct CertificateId(String);

impl CertificateId {
    /// Validate one exact certificate identifier.
    ///
    /// # Errors
    ///
    /// Returns an error when the value is not a UUID.
    pub fn new(value: impl Into<String>) -> Result<Self, CertificateInputError> {
        let value = value.into();
        if !is_uuid(&value) {
            return Err(CertificateInputError::InvalidId);
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    /// Borrow the canonical identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Certificate lifecycle state returned by project inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CertificateStatus {
    Active,
    Expired,
    Revoked,
}

/// RFC 5280 CRL reason accepted by Infisical's certificate revocation route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum CertificateRevocationReason {
    #[serde(rename = "UNSPECIFIED")]
    Unspecified,
    #[serde(rename = "KEY_COMPROMISE")]
    KeyCompromise,
    #[serde(rename = "CA_COMPROMISE")]
    CaCompromise,
    #[serde(rename = "AFFILIATION_CHANGED")]
    AffiliationChanged,
    #[serde(rename = "SUPERSEDED")]
    Superseded,
    #[serde(rename = "CESSATION_OF_OPERATION")]
    CessationOfOperation,
    #[serde(rename = "CERTIFICATE_HOLD")]
    CertificateHold,
    #[serde(rename = "PRIVILEGE_WITHDRAWN")]
    PrivilegeWithdrawn,
    #[serde(rename = "A_A_COMPROMISE")]
    AaCompromise,
}

/// Exact automatic-renewal configuration change supported by the pinned route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateRenewalConfigurationChange {
    RenewBeforeDays(CertificateRenewBeforeDays),
    Disable,
}

/// Validated automatic-renewal lead time accepted by the pinned route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateRenewBeforeDays(u8);

impl CertificateRenewBeforeDays {
    /// Validate an automatic-renewal lead time.
    ///
    /// # Errors
    ///
    /// Returns an error unless the lead time is within the pinned inclusive range.
    pub fn new(days: u8) -> Result<Self, CertificateInputError> {
        if !(1..=30).contains(&days) {
            return Err(CertificateInputError::InvalidRenewBeforeDays);
        }
        Ok(Self(days))
    }

    const fn get(self) -> u8 {
        self.0
    }
}

impl CertificateRenewalConfigurationChange {
    /// Validate an automatic-renewal lead time.
    ///
    /// # Errors
    ///
    /// Returns an error unless the lead time is within the pinned inclusive range.
    pub fn renew_before_days(days: u8) -> Result<Self, CertificateInputError> {
        CertificateRenewBeforeDays::new(days).map(Self::RenewBeforeDays)
    }
}

/// Validated certificate material and optional inventory placement for one import.
#[derive(Debug)]
pub struct CertificateImport {
    certificate: SecretValue,
    private_key: Option<SecretValue>,
    certificate_chain: Option<SecretValue>,
    friendly_name: Option<String>,
    pki_collection_id: Option<String>,
    application_id: Option<String>,
}

impl CertificateImport {
    /// Validate imported PEM material and its optional inventory metadata.
    ///
    /// # Errors
    ///
    /// Returns an error when material is malformed, mismatched, or exceeds a bound.
    pub fn new(
        certificate: SecretValue,
        private_key: Option<SecretValue>,
        certificate_chain: Option<SecretValue>,
        friendly_name: Option<String>,
        pki_collection_id: Option<String>,
        application_id: Option<String>,
    ) -> Result<Self, CertificateInputError> {
        let normalized_certificate = normalize_lifecycle_certificate(certificate.expose_secret())
            .ok_or(CertificateInputError::InvalidImportMaterial)?;
        // The normalized copy is now the sole retained leaf value; zeroize the
        // uploaded source before performing the remaining validation work.
        drop(certificate);
        let certificate_der = certificate_bundle_der(&normalized_certificate)
            .and_then(|mut values| (values.len() == 1).then(|| values.pop()).flatten())
            .ok_or(CertificateInputError::InvalidImportMaterial)?;
        let (remainder, parsed) = X509Certificate::from_der(&certificate_der)
            .map_err(|_| CertificateInputError::InvalidImportMaterial)?;
        if !remainder.is_empty() {
            return Err(CertificateInputError::InvalidImportMaterial);
        }
        let certificate_chain = certificate_chain
            .map(|value| {
                let chain = normalize_lifecycle_chain(value.expose_secret())
                    .filter(|chain| !chain.is_empty())
                    .ok_or(CertificateInputError::InvalidImportMaterial)?;
                if !certificate_chain_is_linked_to_leaf(&parsed, &chain) {
                    return Err(CertificateInputError::InvalidImportMaterial);
                }
                Ok(SecretValue::new(chain))
            })
            .transpose()?;
        let private_key = private_key
            .map(|value| {
                let key = normalize_lifecycle_pem(value.expose_secret())
                    .filter(|key| private_key_matches_certificate(&parsed, key))
                    .ok_or(CertificateInputError::InvalidImportMaterial)?;
                Ok(SecretValue::new(key))
            })
            .transpose()?;
        if friendly_name
            .as_deref()
            .is_some_and(|value| value.is_empty() || !valid_text(value))
            || pki_collection_id
                .as_deref()
                .is_some_and(|value| !is_uuid(value))
            || application_id
                .as_deref()
                .is_some_and(|value| !is_uuid(value))
        {
            return Err(CertificateInputError::InvalidImportMetadata);
        }
        Ok(Self {
            certificate: SecretValue::new(normalized_certificate),
            private_key,
            certificate_chain,
            friendly_name,
            pki_collection_id: pki_collection_id.map(|value| value.to_ascii_lowercase()),
            application_id: application_id.map(|value| value.to_ascii_lowercase()),
        })
    }
}

/// Supported certificate inventory sort field from the pinned search route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum CertificateInventorySort {
    NotAfter,
    NotBefore,
    CreatedAt,
    CommonName,
    KeyAlgorithm,
    Status,
}

/// Sort direction for project certificate inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CertificateInventorySortOrder {
    Asc,
    Desc,
}

/// One bounded project-scoped certificate search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateListRequest {
    project_id: CertificateAuthorityProjectId,
    page: PageRequest,
    search: Option<String>,
    status: Option<CertificateStatus>,
    profile_ids: Option<Vec<String>>,
    ca_ids: Option<Vec<String>>,
    application_ids: Option<Vec<String>>,
    key_algorithms: Option<Vec<CertificateKeyAlgorithm>>,
    sort_by: Option<CertificateInventorySort>,
    sort_order: Option<CertificateInventorySortOrder>,
}

impl CertificateListRequest {
    /// Validate pagination, text, identifier filters, and sorting before search.
    ///
    /// # Errors
    ///
    /// Returns an error for ambiguous text, duplicate or oversized filters, or
    /// a sort direction without a field.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        project_id: CertificateAuthorityProjectId,
        page: PageRequest,
        search: Option<String>,
        status: Option<CertificateStatus>,
        profile_ids: Option<Vec<String>>,
        ca_ids: Option<Vec<String>>,
        application_ids: Option<Vec<String>>,
        key_algorithms: Option<Vec<CertificateKeyAlgorithm>>,
        sort_by: Option<CertificateInventorySort>,
        sort_order: Option<CertificateInventorySortOrder>,
    ) -> Result<Self, CertificateInputError> {
        if search
            .as_deref()
            .is_some_and(|value| !is_text(value) || value != value.trim())
        {
            return Err(CertificateInputError::InvalidSearch);
        }
        let profile_ids = normalize_uuid_filters(profile_ids)?;
        let ca_ids = normalize_uuid_filters(ca_ids)?;
        let application_ids = normalize_uuid_filters(application_ids)?;
        validate_unique_filter(key_algorithms.as_deref())?;
        if sort_order.is_some() && sort_by.is_none() {
            return Err(CertificateInputError::InvalidSort);
        }
        Ok(Self {
            project_id,
            page,
            search,
            status,
            profile_ids,
            ca_ids,
            application_ids,
            key_algorithms,
            sort_by,
            sort_order,
        })
    }
}

fn normalize_uuid_filters(
    values: Option<Vec<String>>,
) -> Result<Option<Vec<String>>, CertificateInputError> {
    let Some(values) = values else {
        return Ok(None);
    };
    if values.is_empty() || values.iter().any(|value| !is_uuid(value)) {
        return Err(CertificateInputError::InvalidFilter);
    }
    let values = values
        .into_iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<Vec<_>>();
    if values.iter().collect::<HashSet<_>>().len() != values.len() {
        return Err(CertificateInputError::InvalidFilter);
    }
    Ok(Some(values))
}

fn validate_unique_filter<T>(values: Option<&[T]>) -> Result<(), CertificateInputError>
where
    T: Eq + std::hash::Hash,
{
    if values.is_some_and(|values| {
        values.is_empty() || values.iter().collect::<HashSet<_>>().len() != values.len()
    }) {
        return Err(CertificateInputError::InvalidFilter);
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SearchCertificatesRequest {
    #[serde(skip_serializing)]
    project_id: CertificateAuthorityProjectId,
    offset: u32,
    limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    search: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<CertificateStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_ids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_ids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    application_ids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "keyAlgorithm")]
    key_algorithms: Option<Vec<CertificateKeyAlgorithm>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sort_by: Option<CertificateInventorySort>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sort_order: Option<CertificateInventorySortOrder>,
}

struct SearchCertificates;
impl sealed::Sealed for SearchCertificates {}
impl ObservableReadBodyOperation for SearchCertificates {
    type Input = SearchCertificatesRequest;
    type Output = Value;

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "projects",
                input.project_id.as_str(),
                "certificates",
                "search",
            ],
        )
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RenewCertificateRequest {
    #[serde(skip_serializing)]
    certificate_id: CertificateId,
    remove_roots_from_chain: bool,
}

fn serialize_secret<S>(value: &SecretValue, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(value.expose_secret())
}

#[allow(clippy::ref_option)]
fn serialize_optional_secret<S>(
    value: &Option<SecretValue>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match value {
        Some(value) => serializer.serialize_some(value.expose_secret()),
        None => serializer.serialize_none(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportCertificateRequest {
    project_id: CertificateAuthorityProjectId,
    #[serde(serialize_with = "serialize_secret")]
    certificate_pem: SecretValue,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_optional_secret"
    )]
    private_key_pem: Option<SecretValue>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_optional_secret"
    )]
    chain_pem: Option<SecretValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    friendly_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pki_collection_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    application_id: Option<String>,
}

#[derive(Serialize)]
struct CertificateMaterialQuery {
    #[serde(skip_serializing)]
    certificate_id: CertificateId,
}

#[derive(Serialize)]
struct RevokeCertificateRequest {
    #[serde(skip_serializing)]
    certificate_id: CertificateId,
    #[serde(rename = "revocationReason")]
    reason: CertificateRevocationReason,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateCertificateConfigRequest {
    #[serde(skip_serializing)]
    certificate_id: CertificateId,
    #[serde(skip_serializing_if = "Option::is_none")]
    renew_before_days: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enable_auto_renewal: Option<bool>,
}

#[derive(Serialize)]
struct DeleteCertificateRequest {
    #[serde(skip_serializing)]
    certificate_id: CertificateId,
}

struct RenewCertificate;
impl sealed::Sealed for RenewCertificate {}
impl MutationOperation for RenewCertificate {
    type Input = RenewCertificateRequest;
    type Output = Value;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "cert-manager",
                "certificates",
                input.certificate_id.as_str(),
                "renew",
            ],
        )
    }
}

struct RevokeCertificate;
impl sealed::Sealed for RevokeCertificate {}
impl MutationOperation for RevokeCertificate {
    type Input = RevokeCertificateRequest;
    type Output = Value;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "cert-manager",
                "certificates",
                input.certificate_id.as_str(),
                "revoke",
            ],
        )
    }
}

struct UpdateCertificateConfig;
impl sealed::Sealed for UpdateCertificateConfig {}
impl MutationOperation for UpdateCertificateConfig {
    type Input = UpdateCertificateConfigRequest;
    type Output = Value;

    fn method() -> Method {
        Method::PATCH
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "cert-manager",
                "certificates",
                input.certificate_id.as_str(),
                "config",
            ],
        )
    }
}

struct DeleteCertificate;
impl sealed::Sealed for DeleteCertificate {}
impl MutationOperation for DeleteCertificate {
    type Input = DeleteCertificateRequest;
    type Output = Value;

    fn method() -> Method {
        Method::DELETE
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "cert-manager",
                "certificates",
                input.certificate_id.as_str(),
            ],
        )
    }
}

struct ImportCertificate;
impl sealed::Sealed for ImportCertificate {}
impl MutationOperation for ImportCertificate {
    type Input = ImportCertificateRequest;
    type Output = Value;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(_input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["cert-manager", "certificates", "import-certificate"],
        )
    }
}

struct GetCertificate;
impl sealed::Sealed for GetCertificate {}
impl ObservableReadOperation for GetCertificate {
    type Query = CertificateMaterialQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "cert-manager",
                "certificates",
                query.certificate_id.as_str(),
            ],
        )
    }
}

macro_rules! certificate_material_read {
    ($operation:ident, $output:ty, $suffix:literal) => {
        struct $operation;
        impl sealed::Sealed for $operation {}
        impl ObservableReadOperation for $operation {
            type Query = CertificateMaterialQuery;
            type Output = $output;

            fn endpoint(query: &Self::Query) -> Endpoint {
                Endpoint::from_segments(
                    ApiVersion::V1,
                    [
                        "cert-manager",
                        "certificates",
                        query.certificate_id.as_str(),
                        $suffix,
                    ],
                )
            }
        }
    };
}

certificate_material_read!(GetCertificatePublicMaterial, Value, "certificate");
certificate_material_read!(GetCertificatePrivateKey, DeserializedSecret, "private-key");
certificate_material_read!(GetCertificateBundle, Value, "bundle");

fn valid_text(value: &str) -> bool {
    value.trim() == value && !value.chars().any(char::is_control)
}

fn normalize_lifecycle_pem(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| normalize_pem(value)).flatten()
}

fn normalize_lifecycle_certificate(value: &str) -> Option<String> {
    let value = normalize_lifecycle_pem(value)?;
    let values = certificate_bundle_der(&value)?;
    (values.len() == 1
        && X509Certificate::from_der(&values[0]).is_ok_and(|(remainder, _)| remainder.is_empty()))
    .then_some(value)
}

fn normalize_lifecycle_chain(value: &str) -> Option<String> {
    if value.is_empty() {
        return Some(String::new());
    }
    let value = normalize_lifecycle_pem(value)?;
    let values = certificate_bundle_der(&value)?;
    (!values.is_empty()
        && values.iter().all(|der| {
            X509Certificate::from_der(der).is_ok_and(|(remainder, _)| remainder.is_empty())
        }))
    .then_some(value)
}

impl InfisicalClient {
    /// Search one page of certificates in a project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_certificates(
        &self,
        mut request: CertificateListRequest,
    ) -> Result<Page<Value>, ResourceError> {
        request.page = request.page.clamped_to(CERTIFICATE_SEARCH_PAGE_SIZE);
        let reply = self
            .execute_observable_read_body::<SearchCertificates>(&SearchCertificatesRequest {
                project_id: request.project_id,
                offset: request.page.offset(),
                limit: request.page.limit(),
                search: request.search,
                status: request.status,
                profile_ids: request.profile_ids,
                ca_ids: request.ca_ids,
                application_ids: request.application_ids,
                key_algorithms: request.key_algorithms,
                sort_by: request.sort_by,
                sort_order: request.sort_order,
            })
            .await?;
        upstream_page("certificates.list", reply, "certificates", request.page)
    }

    /// Get one certificate and check its project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_certificate(
        &self,
        project_id: &CertificateAuthorityProjectId,
        certificate_id: &CertificateId,
    ) -> Result<Value, ResourceError> {
        let reply = self
            .execute_observable_read::<GetCertificate>(&CertificateMaterialQuery {
                certificate_id: certificate_id.clone(),
            })
            .await?;
        require(
            "certificates.get",
            &reply,
            "/certificate/projectId",
            project_id.as_str(),
        )?;
        Ok(reply)
    }

    /// Import one certificate with its optional private key and chain.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn import_certificate(
        &self,
        project_id: &CertificateAuthorityProjectId,
        certificate_import: CertificateImport,
    ) -> Result<Value, ResourceError> {
        let request = ImportCertificateRequest {
            project_id: project_id.clone(),
            certificate_pem: certificate_import.certificate,
            private_key_pem: certificate_import.private_key,
            chain_pem: certificate_import.certificate_chain,
            friendly_name: certificate_import.friendly_name,
            pki_collection_id: certificate_import.pki_collection_id,
            application_id: certificate_import.application_id,
        };
        let reply = self.execute_mutation::<ImportCertificate>(&request).await?;
        // The caller sent this key from a file to keep it out of the conversation.
        Ok(withhold_credential(reply, "", "privateKey"))
    }

    /// Retrieve public certificate and issuer-chain material of one certificate.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_certificate_public_material(
        &self,
        project_id: &CertificateAuthorityProjectId,
        certificate_id: &CertificateId,
    ) -> Result<Value, ResourceError> {
        self.get_certificate(project_id, certificate_id).await?;
        Ok(self
            .execute_observable_read::<GetCertificatePublicMaterial>(&CertificateMaterialQuery {
                certificate_id: certificate_id.clone(),
            })
            .await?)
    }

    /// Reveal one certificate bundle.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn reveal_certificate_bundle(
        &self,
        project_id: &CertificateAuthorityProjectId,
        certificate_id: &CertificateId,
    ) -> Result<Value, ResourceError> {
        self.get_certificate(project_id, certificate_id).await?;
        Ok(self
            .execute_observable_read::<GetCertificateBundle>(&CertificateMaterialQuery {
                certificate_id: certificate_id.clone(),
            })
            .await?)
    }

    /// Reveal one certificate private key.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn reveal_certificate_private_key(
        &self,
        project_id: &CertificateAuthorityProjectId,
        certificate_id: &CertificateId,
    ) -> Result<Value, ResourceError> {
        self.get_certificate(project_id, certificate_id).await?;
        let private_key = self
            .execute_observable_read::<GetCertificatePrivateKey>(&CertificateMaterialQuery {
                certificate_id: certificate_id.clone(),
            })
            .await?;
        Ok(serde_json::json!({ "privateKey": private_key.0.expose_secret() }))
    }

    /// Renew one active certificate whose key Infisical holds.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn renew_certificate(
        &self,
        project_id: &CertificateAuthorityProjectId,
        certificate_id: &CertificateId,
        remove_roots_from_chain: bool,
    ) -> Result<Value, ResourceError> {
        self.get_certificate(project_id, certificate_id).await?;
        Ok(self
            .execute_mutation::<RenewCertificate>(&RenewCertificateRequest {
                certificate_id: certificate_id.clone(),
                remove_roots_from_chain,
            })
            .await?)
    }

    /// Revoke one certificate.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn revoke_certificate(
        &self,
        project_id: &CertificateAuthorityProjectId,
        certificate_id: &CertificateId,
        reason: CertificateRevocationReason,
    ) -> Result<Value, ResourceError> {
        self.get_certificate(project_id, certificate_id).await?;
        Ok(self
            .execute_mutation::<RevokeCertificate>(&RevokeCertificateRequest {
                certificate_id: certificate_id.clone(),
                reason,
            })
            .await?)
    }

    /// Change the automatic-renewal configuration of one certificate.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn update_certificate_renewal_configuration(
        &self,
        project_id: &CertificateAuthorityProjectId,
        certificate_id: &CertificateId,
        change: CertificateRenewalConfigurationChange,
    ) -> Result<Value, ResourceError> {
        self.get_certificate(project_id, certificate_id).await?;
        let (renew_before_days, enable_auto_renewal) = match change {
            CertificateRenewalConfigurationChange::RenewBeforeDays(days) => {
                (Some(days.get()), None)
            }
            CertificateRenewalConfigurationChange::Disable => (None, Some(false)),
        };
        Ok(self
            .execute_mutation::<UpdateCertificateConfig>(&UpdateCertificateConfigRequest {
                certificate_id: certificate_id.clone(),
                renew_before_days,
                enable_auto_renewal,
            })
            .await?)
    }

    /// Permanently delete one certificate.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn delete_certificate(
        &self,
        project_id: &CertificateAuthorityProjectId,
        certificate_id: &CertificateId,
    ) -> Result<Value, ResourceError> {
        self.get_certificate(project_id, certificate_id).await?;
        Ok(self
            .execute_mutation::<DeleteCertificate>(&DeleteCertificateRequest {
                certificate_id: certificate_id.clone(),
            })
            .await?)
    }
}

#[cfg(test)]
mod tests {

    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, method, path},
    };

    use super::{
        CertificateId, CertificateImport, CertificateInputError, CertificateInventorySort,
        CertificateInventorySortOrder, CertificateListRequest,
        CertificateRenewalConfigurationChange, CertificateRevocationReason, CertificateStatus,
    };
    use crate::{
        CertificateAuthorityProjectId, CertificateKeyAlgorithm, InfisicalClient, PageRequest,
        ResourceError, SecretValue,
        test_support::{mount_login, settings},
    };

    const PROJECT_ID: &str = "11111111-1111-4111-8111-111111111111";
    const CERTIFICATE_ID: &str = "22222222-2222-4222-8222-222222222222";
    const PROFILE_ID: &str = "33333333-3333-4333-8333-333333333333";
    const CA_ID: &str = "44444444-4444-4444-8444-444444444444";
    const APPLICATION_ID: &str = "55555555-5555-4555-8555-555555555555";

    fn project_id() -> CertificateAuthorityProjectId {
        CertificateAuthorityProjectId::new(PROJECT_ID).unwrap()
    }

    fn certificate_value(project_id: &str) -> Value {
        json!({
            "id": CERTIFICATE_ID,
            "projectId": project_id,
            "friendlyName": "api.example.test",
            "commonName": "api.example.test",
            "status": "active",
            "serialNumber": "01AB",
            "notBefore": "2026-07-21T12:00:00.000Z",
            "notAfter": "2027-07-21T12:00:00.000Z",
            "revokedAt": null,
            "revocationReason": null,
            "altNames": "api.example.test",
            "keyUsages": ["digitalSignature"],
            "extendedKeyUsages": ["serverAuth"],
            "keyAlgorithm": "RSA_2048",
            "signatureAlgorithm": "RSA-SHA256",
            "isCA": false,
            "caId": CA_ID,
            "profileId": PROFILE_ID,
            "applicationId": APPLICATION_ID,
            "caName": "issuing-ca",
            "profileName": "server-certificates",
            "enrollmentType": "api",
            "applicationName": "public-api",
            "hasPrivateKey": true,
            "createdAt": "2026-07-21T12:00:00.000Z",
            "updatedAt": "2026-07-21T12:00:01.000Z"
        })
    }

    #[test]
    fn renewal_lead_time_rejects_values_outside_the_pinned_range() {
        assert_eq!(
            CertificateRenewalConfigurationChange::renew_before_days(0),
            Err(CertificateInputError::InvalidRenewBeforeDays)
        );
        assert_eq!(
            CertificateRenewalConfigurationChange::renew_before_days(31),
            Err(CertificateInputError::InvalidRenewBeforeDays)
        );
    }

    fn certificate_fixture() -> &'static str {
        include_str!("../test-fixtures/profile-cert.txt")
            .strip_suffix('\n')
            .unwrap()
    }

    fn ca_certificate_fixture() -> &'static str {
        include_str!("../test-fixtures/profile-ca-cert.txt")
            .strip_suffix('\n')
            .unwrap()
    }

    fn issuer_fixture() -> &'static str {
        include_str!("../test-fixtures/profile-issuer-cert.txt")
            .strip_suffix('\n')
            .unwrap()
    }

    fn private_key_fixture() -> &'static str {
        include_str!("../test-fixtures/profile-private-key.txt")
            .strip_suffix('\n')
            .unwrap()
    }

    fn certificate_import(has_private_key: bool) -> CertificateImport {
        CertificateImport::new(
            SecretValue::new(certificate_fixture()),
            has_private_key.then(|| SecretValue::new(private_key_fixture())),
            Some(SecretValue::new(issuer_fixture())),
            Some("imported-certificate".into()),
            None,
            None,
        )
        .unwrap()
    }

    async fn mount_certificate_preflight(server: &MockServer, certificate: Value) {
        mount_certificate_preflight_count(server, certificate, 1).await;
    }

    async fn mount_certificate_preflight_count(
        server: &MockServer,
        certificate: Value,
        expected_calls: u64,
    ) {
        mount_certificate_lookup(server, CERTIFICATE_ID, certificate, expected_calls).await;
    }

    async fn mount_certificate_lookup(
        server: &MockServer,
        certificate_id: &str,
        certificate: Value,
        expected_calls: u64,
    ) {
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/cert-manager/certificates/{certificate_id}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificate": certificate
            })))
            .expect(expected_calls)
            .mount(server)
            .await;
    }

    #[test]
    fn search_inputs_reject_ambiguous_and_duplicate_filters() {
        assert_eq!(
            CertificateListRequest::new(
                project_id(),
                PageRequest::new(0, 25).unwrap(),
                Some(" untrimmed".into()),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap_err(),
            CertificateInputError::InvalidSearch
        );
        assert_eq!(
            CertificateListRequest::new(
                project_id(),
                PageRequest::new(0, 25).unwrap(),
                None,
                None,
                Some(vec![PROFILE_ID.into(), PROFILE_ID.into()]),
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap_err(),
            CertificateInputError::InvalidFilter
        );
        assert_eq!(
            CertificateListRequest::new(
                project_id(),
                PageRequest::new(0, 25).unwrap(),
                None,
                None,
                Some(vec![
                    "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA".into(),
                    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into(),
                ]),
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap_err(),
            CertificateInputError::InvalidFilter
        );
        assert_eq!(
            CertificateListRequest::new(
                project_id(),
                PageRequest::new(0, 25).unwrap(),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(CertificateInventorySortOrder::Asc),
            )
            .unwrap_err(),
            CertificateInputError::InvalidSort
        );
    }

    #[tokio::test]
    async fn project_search_sends_every_filter_and_returns_the_records() {
        let server = MockServer::start().await;
        mount_login(&server, "certificate-search-token").await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/projects/{PROJECT_ID}/certificates/search"
            )))
            .and(body_json(json!({
                "offset": 0,
                "limit": 25,
                "search": "api.example.test",
                "status": "active",
                "profileIds": [PROFILE_ID],
                "caIds": [CA_ID],
                "applicationIds": [APPLICATION_ID],
                "keyAlgorithm": ["RSA_2048"],
                "sortBy": "notAfter",
                "sortOrder": "asc"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificates": [certificate_value(PROJECT_ID)],
                "totalCount": 1
            })))
            .expect(1)
            .mount(&server)
            .await;

        let request = CertificateListRequest::new(
            project_id(),
            PageRequest::new(0, 25).unwrap(),
            Some("api.example.test".into()),
            Some(CertificateStatus::Active),
            Some(vec![PROFILE_ID.into()]),
            Some(vec![CA_ID.into()]),
            Some(vec![APPLICATION_ID.into()]),
            Some(vec![CertificateKeyAlgorithm::Rsa2048]),
            Some(CertificateInventorySort::NotAfter),
            Some(CertificateInventorySortOrder::Asc),
        )
        .unwrap();
        let page = InfisicalClient::new(settings(&server))
            .unwrap()
            .list_certificates(request)
            .await
            .unwrap();
        assert_eq!(page.total, Some(1));
        assert_eq!(page.items, [certificate_value(PROJECT_ID)]);
    }

    #[test]
    fn certificate_import_validates_material_and_metadata_before_io() {
        assert!(
            CertificateImport::new(
                SecretValue::new(certificate_fixture()),
                Some(SecretValue::new(private_key_fixture())),
                Some(SecretValue::new(issuer_fixture())),
                Some("imported-certificate".into()),
                None,
                None,
            )
            .is_ok()
        );
        assert_eq!(
            CertificateImport::new(
                SecretValue::new(certificate_fixture()),
                Some(SecretValue::new("not a private key")),
                Some(SecretValue::new(issuer_fixture())),
                None,
                None,
                None,
            )
            .unwrap_err(),
            CertificateInputError::InvalidImportMaterial
        );
        assert_eq!(
            CertificateImport::new(
                SecretValue::new(certificate_fixture()),
                Some(SecretValue::new(private_key_fixture())),
                Some(SecretValue::new(ca_certificate_fixture())),
                None,
                None,
                None,
            )
            .unwrap_err(),
            CertificateInputError::InvalidImportMaterial
        );
    }

    #[tokio::test]
    async fn search_post_is_not_replayed_after_authentication_rejection() {
        let server = MockServer::start().await;
        mount_login(&server, "certificate-rejected-token").await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/projects/{PROJECT_ID}/certificates/search"
            )))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&server)
            .await;
        let request = CertificateListRequest::new(
            project_id(),
            PageRequest::new(0, 25).unwrap(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(
            InfisicalClient::new(settings(&server))
                .unwrap()
                .list_certificates(request)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn revocation_sends_the_reason_and_returns_the_reply() {
        let server = MockServer::start().await;
        mount_login(&server, "certificate-revoke-token").await;
        mount_certificate_preflight(&server, certificate_value(PROJECT_ID)).await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/cert-manager/certificates/{CERTIFICATE_ID}/revoke"
            )))
            .and(body_json(json!({ "revocationReason": "KEY_COMPROMISE" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "message": "Successfully revoked certificate",
                "serialNumber": "01AB",
                "revokedAt": "2026-08-25T02:00:00.000Z"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let receipt = InfisicalClient::new(settings(&server))
            .unwrap()
            .revoke_certificate(
                &project_id(),
                &CertificateId::new(CERTIFICATE_ID).unwrap(),
                CertificateRevocationReason::KeyCompromise,
            )
            .await
            .unwrap();
        assert_eq!(receipt["serialNumber"], "01AB");
        assert_eq!(receipt["message"], "Successfully revoked certificate");
    }

    #[tokio::test]
    async fn renewal_configuration_sends_one_closed_change() {
        for (change, body, response) in [
            (
                CertificateRenewalConfigurationChange::renew_before_days(14).unwrap(),
                json!({ "renewBeforeDays": 14 }),
                json!({
                    "message": "Certificate configuration updated successfully",
                    "renewBeforeDays": 14
                }),
            ),
            (
                CertificateRenewalConfigurationChange::Disable,
                json!({ "enableAutoRenewal": false }),
                json!({ "message": "Auto-renewal disabled successfully" }),
            ),
        ] {
            let server = MockServer::start().await;
            mount_login(&server, "certificate-config-token").await;
            mount_certificate_preflight(&server, certificate_value(PROJECT_ID)).await;
            Mock::given(method("PATCH"))
                .and(path(format!(
                    "/api/v1/cert-manager/certificates/{CERTIFICATE_ID}/config"
                )))
                .and(body_json(body))
                .respond_with(ResponseTemplate::new(200).set_body_json(&response))
                .expect(1)
                .mount(&server)
                .await;
            let config = InfisicalClient::new(settings(&server))
                .unwrap()
                .update_certificate_renewal_configuration(
                    &project_id(),
                    &CertificateId::new(CERTIFICATE_ID).unwrap(),
                    change,
                )
                .await
                .unwrap();
            assert_eq!(config, response);
        }
    }

    #[tokio::test]
    async fn reads_and_changes_return_the_reply_after_the_project_check() {
        let server = MockServer::start().await;
        mount_login(&server, "certificate-reply-token").await;
        mount_certificate_preflight_count(&server, certificate_value(PROJECT_ID), 7).await;
        let base = format!("/api/v1/cert-manager/certificates/{CERTIFICATE_ID}");
        let bundle = json!({
            "certificate": "certificate",
            "certificateChain": "",
            "privateKey": "private-key-canary",
            "serialNumber": "01AB",
            "newField": [null]
        });
        for (verb, suffix, reply) in [
            ("GET", "/certificate", &bundle),
            ("GET", "/bundle", &bundle),
            ("GET", "/private-key", &json!("private-key-canary")),
            ("POST", "/renew", &bundle),
            ("DELETE", "", &bundle),
        ] {
            Mock::given(method(verb))
                .and(path(format!("{base}{suffix}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(reply))
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/api/v1/cert-manager/certificates/import-certificate"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&bundle))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let (project, id) = (project_id(), CertificateId::new(CERTIFICATE_ID).unwrap());
        assert_eq!(
            client.get_certificate(&project, &id).await.unwrap()["certificate"],
            certificate_value(PROJECT_ID)
        );
        assert_eq!(
            client
                .get_certificate_public_material(&project, &id)
                .await
                .unwrap(),
            bundle
        );
        assert_eq!(
            client
                .reveal_certificate_bundle(&project, &id)
                .await
                .unwrap(),
            bundle
        );
        assert_eq!(
            client
                .reveal_certificate_private_key(&project, &id)
                .await
                .unwrap(),
            json!({ "privateKey": "private-key-canary" })
        );
        assert_eq!(
            client
                .renew_certificate(&project, &id, false)
                .await
                .unwrap(),
            bundle
        );
        assert_eq!(
            client.delete_certificate(&project, &id).await.unwrap(),
            bundle
        );
        let imported = client
            .import_certificate(&project, certificate_import(true))
            .await
            .unwrap();
        assert!(imported.get("privateKey").is_none());
        assert_eq!(imported["privateKeyConfigured"], true);
        assert_eq!(imported["newField"], json!([null]));
        let other = CertificateAuthorityProjectId::new(CA_ID).unwrap();
        assert!(matches!(
            client.delete_certificate(&other, &id).await.unwrap_err(),
            ResourceError::Precondition(_)
        ));
    }
}
