use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::Method;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    CertificateAuthorityId, CertificateAuthorityProjectId, CertificateKeyAlgorithm,
    InfisicalClient, MutationOperation, ObservableReadOperation, Page, PageRequest, ResourceError,
    SecretValue,
    client::{ApiVersion, Endpoint, sealed},
    reply::{require, upstream_page},
    resources::{is_bounded_text, is_uuid},
};

// Infisical's own limits (`signer-routers`).
const MAX_SIGNER_NAME_BYTES: usize = 64;
const MAX_SIGNER_DESCRIPTION_BYTES: usize = 256;
const MAX_SIGNER_TEXT_BYTES: usize = 256;
const MAX_SIGNER_DATA_BYTES: usize = 128;
const MAX_CLIENT_TOOL_BYTES: usize = 128;
const MAX_CLIENT_HOSTNAME_BYTES: usize = 256;
const MAX_CLIENT_IP_BYTES: usize = 64;
const MAX_CERTIFICATE_TTL_DAYS: u16 = 3_650;
const MAX_RENEW_BEFORE_DAYS: u8 = 30;

/// Input validation failures for the pinned code-signer contract.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CodeSignerInputError {
    #[error("code-signer ID must be a UUID")]
    InvalidId,
    #[error("code-signer certificate ID must be a UUID")]
    InvalidCertificateId,
    #[error("code-signer name must contain 1 to 64 lowercase letters, numbers, or hyphens")]
    InvalidName,
    #[error("code-signer description must be trimmed, control-free, and at most 256 bytes")]
    InvalidDescription,
    #[error("code-signer text fields must be trimmed, control-free, and at most 256 bytes")]
    InvalidText,
    #[error("code-signer search must be trimmed and control-free")]
    InvalidSearch,
    #[error("code-signer certificate TTL must be between 1 and 3650 days")]
    InvalidCertificateTtl,
    #[error(
        "code-signer renew-before days must be between 1 and 30 and less than the certificate TTL"
    )]
    InvalidRenewBefore,
    #[error("code signers support only RSA 2048/3072/4096 and ECDSA P-256/P-384/P-521 keys")]
    UnsupportedKeyAlgorithm,
    #[error("code-signer update must change at least one field")]
    EmptyChange,
    #[error("code-signing data must be canonical base64 containing at most 128 decoded bytes")]
    InvalidSigningData,
    #[error("code-signing digest length does not match the selected algorithm")]
    InvalidDigest,
    #[error("code-signing client metadata is empty, untrimmed, control-bearing, or oversized")]
    InvalidClientMetadata,
}

macro_rules! uuid_id {
    ($name:ident, $error:expr) => {
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, JsonSchema)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Validate a UUID before it reaches a code-signing route.
            ///
            /// # Errors
            ///
            /// Returns an error when the value is not a UUID.
            pub fn new(value: impl Into<String>) -> Result<Self, CodeSignerInputError> {
                let value = value.into();
                if !is_uuid(&value) {
                    return Err($error);
                }
                Ok(Self(value.to_ascii_lowercase()))
            }

            /// Borrow the canonical identifier.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    };
}

uuid_id!(CodeSignerId, CodeSignerInputError::InvalidId);
uuid_id!(
    CodeSignerCertificateId,
    CodeSignerInputError::InvalidCertificateId
);

/// Validated project-local code-signer name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct CodeSignerName(String);

impl CodeSignerName {
    /// Validate the exact public signer slug grammar.
    ///
    /// # Errors
    ///
    /// Returns an error for empty, oversized, or non-canonical values.
    pub fn new(value: impl Into<String>) -> Result<Self, CodeSignerInputError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > MAX_SIGNER_NAME_BYTES
            || value.starts_with('-')
            || value.ends_with('-')
            || value.split('-').any(str::is_empty)
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(CodeSignerInputError::InvalidName);
        }
        Ok(Self(value))
    }

    /// Borrow the validated name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// User-selectable signer state transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CodeSignerDesiredStatus {
    Active,
    Disabled,
}

/// Supported code-signing algorithms for RSA and ECDSA signer certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[allow(clippy::enum_variant_names)]
pub enum CodeSigningAlgorithm {
    #[serde(rename = "RSASSA_PSS_SHA_512")]
    RsaPssSha512,
    #[serde(rename = "RSASSA_PSS_SHA_384")]
    RsaPssSha384,
    #[serde(rename = "RSASSA_PSS_SHA_256")]
    RsaPssSha256,
    #[serde(rename = "RSASSA_PKCS1_V1_5_SHA_512")]
    RsaPkcs1V15Sha512,
    #[serde(rename = "RSASSA_PKCS1_V1_5_SHA_384")]
    RsaPkcs1V15Sha384,
    #[serde(rename = "RSASSA_PKCS1_V1_5_SHA_256")]
    RsaPkcs1V15Sha256,
    #[serde(rename = "ECDSA_SHA_512")]
    EcdsaSha512,
    #[serde(rename = "ECDSA_SHA_384")]
    EcdsaSha384,
    #[serde(rename = "ECDSA_SHA_256")]
    EcdsaSha256,
}

impl CodeSigningAlgorithm {
    const fn digest_bytes(self) -> Option<usize> {
        match self {
            Self::RsaPkcs1V15Sha512 | Self::EcdsaSha512 => Some(64),
            Self::RsaPkcs1V15Sha384 | Self::EcdsaSha384 => Some(48),
            Self::RsaPkcs1V15Sha256 | Self::EcdsaSha256 => Some(32),
            Self::RsaPssSha512 | Self::RsaPssSha384 | Self::RsaPssSha256 => None,
        }
    }
}

/// Existing certificate or internal CA used to create one signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeSignerCertificateSource {
    Existing {
        certificate_id: CodeSignerCertificateId,
    },
    InternalCertificateAuthority {
        ca_id: CertificateAuthorityId,
        common_name: String,
        certificate_ttl_days: u16,
        certificate_renew_before_days: Option<u8>,
        key_algorithm: CertificateKeyAlgorithm,
    },
}

impl CodeSignerCertificateSource {
    /// Build an internal-CA signer source after validating its subject and key settings.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid subject, TTL, renewal, or key-algorithm values.
    pub fn internal_ca(
        ca_id: CertificateAuthorityId,
        common_name: impl Into<String>,
        certificate_ttl_days: u16,
        certificate_renew_before_days: Option<u8>,
        key_algorithm: CertificateKeyAlgorithm,
    ) -> Result<Self, CodeSignerInputError> {
        let common_name = common_name.into();
        validate_text(&common_name)?;
        validate_certificate_settings(
            certificate_ttl_days,
            certificate_renew_before_days,
            key_algorithm,
        )?;
        Ok(Self::InternalCertificateAuthority {
            ca_id,
            common_name,
            certificate_ttl_days,
            certificate_renew_before_days,
            key_algorithm,
        })
    }
}

/// Validated code-signer creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignerCreation {
    name: CodeSignerName,
    description: Option<String>,
    source: CodeSignerCertificateSource,
}

impl CodeSignerCreation {
    /// Bind signer metadata to one validated certificate source.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid description.
    pub fn new(
        name: CodeSignerName,
        description: Option<String>,
        source: CodeSignerCertificateSource,
    ) -> Result<Self, CodeSignerInputError> {
        validate_description(description.as_deref())?;
        Ok(Self {
            name,
            description,
            source,
        })
    }
}

/// Optional-description update that distinguishes omission from clearing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeSignerDescriptionChange {
    Set(String),
    Clear,
}

/// Optional renew-before update that distinguishes omission from clearing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeSignerRenewBeforeChange {
    Set(u8),
    Clear,
}

/// Non-empty code-signer metadata change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignerChange {
    name: Option<CodeSignerName>,
    description: Option<CodeSignerDescriptionChange>,
    certificate_renew_before_days: Option<CodeSignerRenewBeforeChange>,
}

impl CodeSignerChange {
    /// Validate one non-empty signer change.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid values or a no-op request.
    pub fn new(
        name: Option<CodeSignerName>,
        description: Option<CodeSignerDescriptionChange>,
        certificate_renew_before_days: Option<CodeSignerRenewBeforeChange>,
    ) -> Result<Self, CodeSignerInputError> {
        if let Some(CodeSignerDescriptionChange::Set(value)) = description.as_ref() {
            validate_description(Some(value))?;
        }
        if let Some(CodeSignerRenewBeforeChange::Set(value)) = certificate_renew_before_days
            && !(1..=MAX_RENEW_BEFORE_DAYS).contains(&value)
        {
            return Err(CodeSignerInputError::InvalidRenewBefore);
        }
        if name.is_none() && description.is_none() && certificate_renew_before_days.is_none() {
            return Err(CodeSignerInputError::EmptyChange);
        }
        Ok(Self {
            name,
            description,
            certificate_renew_before_days,
        })
    }
}

/// Optional subject changes accepted only while a signer is pending or failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignerCertificateReissue {
    pub ca_id: CertificateAuthorityId,
    pub common_name: Option<String>,
    pub certificate_ttl_days: Option<u16>,
}

impl CodeSignerCertificateReissue {
    /// Validate a signer certificate-reissue request.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid optional subject or TTL values.
    pub fn new(
        ca_id: CertificateAuthorityId,
        common_name: Option<String>,
        certificate_ttl_days: Option<u16>,
    ) -> Result<Self, CodeSignerInputError> {
        if let Some(common_name) = common_name.as_deref() {
            validate_text(common_name)?;
        }
        if certificate_ttl_days
            .is_some_and(|value| !(1..=MAX_CERTIFICATE_TTL_DAYS).contains(&value))
        {
            return Err(CodeSignerInputError::InvalidCertificateTtl);
        }
        Ok(Self {
            ca_id,
            common_name,
            certificate_ttl_days,
        })
    }
}

/// One bounded page request for signer inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignerListRequest {
    pub project_id: CertificateAuthorityProjectId,
    pub page: PageRequest,
    pub search: Option<String>,
}

impl CodeSignerListRequest {
    /// Validate one bounded signer list request.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid search string.
    pub fn new(
        project_id: CertificateAuthorityProjectId,
        page: PageRequest,
        search: Option<String>,
    ) -> Result<Self, CodeSignerInputError> {
        if search.as_deref().is_some_and(|value| {
            value.is_empty() || value.trim() != value || value.chars().any(char::is_control)
        }) {
            return Err(CodeSignerInputError::InvalidSearch);
        }
        Ok(Self {
            project_id,
            page,
            search,
        })
    }
}

/// Sensitive base64 data submitted for signing.
#[derive(Debug)]
pub struct CodeSigningData(SecretValue, usize);

impl CodeSigningData {
    /// Validate bounded code-signing data.
    ///
    /// # Errors
    ///
    /// Returns an error for empty, malformed, non-canonical, or oversized base64.
    pub fn new(value: SecretValue) -> Result<Self, CodeSignerInputError> {
        let decoded_len =
            decode_canonical_secret_base64(value.expose_secret(), MAX_SIGNER_DATA_BYTES)
                .map_err(|()| CodeSignerInputError::InvalidSigningData)?;
        Ok(Self(value, decoded_len))
    }
}

/// Optional non-secret client attribution recorded in Infisical's signing audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CodeSigningClientMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_ip: Option<String>,
}

impl CodeSigningClientMetadata {
    /// Validate non-empty bounded client attribution.
    ///
    /// # Errors
    ///
    /// Returns an error for empty, untrimmed, control-bearing, or oversized fields.
    pub fn new(
        tool: Option<String>,
        hostname: Option<String>,
        reported_ip: Option<String>,
    ) -> Result<Self, CodeSignerInputError> {
        let fields = [
            (tool.as_deref(), MAX_CLIENT_TOOL_BYTES),
            (hostname.as_deref(), MAX_CLIENT_HOSTNAME_BYTES),
            (reported_ip.as_deref(), MAX_CLIENT_IP_BYTES),
        ];
        if fields.iter().any(|(value, max)| {
            value.is_some_and(|value| {
                value.is_empty()
                    || value.trim() != value
                    || crate::resources::text_length(value) > *max
                    || value.chars().any(char::is_control)
            })
        }) || fields.iter().all(|(value, _)| value.is_none())
        {
            return Err(CodeSignerInputError::InvalidClientMetadata);
        }
        Ok(Self {
            tool,
            hostname,
            reported_ip,
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListSignersQuery {
    project_id: String,
    offset: u32,
    limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    search: Option<String>,
}

#[derive(Serialize)]
struct SignerIdQuery {
    #[serde(skip_serializing)]
    signer_id: CodeSignerId,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateSignerRequest {
    project_id: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    common_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_ttl_days: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_renew_before_days: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_algorithm: Option<CertificateKeyAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateSignerRequest {
    #[serde(skip_serializing)]
    signer_id: CodeSignerId,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<NullableString>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_renew_before_days: Option<NullableU8>,
}

enum NullableString {
    Value(String),
    Null,
}

impl Serialize for NullableString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Value(value) => value.serialize(serializer),
            Self::Null => serializer.serialize_none(),
        }
    }
}

enum NullableU8 {
    Value(u8),
    Null,
}

impl Serialize for NullableU8 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Value(value) => value.serialize(serializer),
            Self::Null => serializer.serialize_none(),
        }
    }
}

#[derive(Serialize)]
struct DeleteSignerRequest {
    #[serde(skip_serializing)]
    signer_id: CodeSignerId,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateSignerStatusRequest {
    #[serde(skip_serializing)]
    signer_id: CodeSignerId,
    status: CodeSignerDesiredStatus,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReissueSignerCertificateRequest {
    #[serde(skip_serializing)]
    signer_id: CodeSignerId,
    ca_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    common_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_ttl_days: Option<u16>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignRequest {
    #[serde(skip_serializing)]
    signer_id: CodeSignerId,
    #[serde(serialize_with = "serialize_secret")]
    data: SecretValue,
    signing_algorithm: CodeSigningAlgorithm,
    is_digest: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_metadata: Option<CodeSigningClientMetadata>,
}

fn serialize_secret<S>(value: &SecretValue, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(value.expose_secret())
}

macro_rules! signer_read {
    ($operation:ident, $query:ty, $output:ty, $segments:expr) => {
        struct $operation;
        impl sealed::Sealed for $operation {}
        impl ObservableReadOperation for $operation {
            type Query = $query;
            type Output = $output;

            fn endpoint(query: &Self::Query) -> Endpoint {
                Endpoint::from_segments(ApiVersion::V1, ($segments)(query))
            }
        }
    };
}

signer_read!(
    ListSigners,
    ListSignersQuery,
    Value,
    |_query: &ListSignersQuery| ["cert-manager".to_owned(), "signers".to_owned()]
);
signer_read!(GetSigner, SignerIdQuery, Value, |query: &SignerIdQuery| [
    "cert-manager".to_owned(),
    "signers".to_owned(),
    query.signer_id.as_str().to_owned()
]);
signer_read!(
    GetSignerPublicKey,
    SignerIdQuery,
    Value,
    |query: &SignerIdQuery| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        query.signer_id.as_str().to_owned(),
        "public-key".to_owned()
    ]
);
signer_read!(
    ExportSignerCertificate,
    SignerIdQuery,
    Value,
    |query: &SignerIdQuery| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        query.signer_id.as_str().to_owned(),
        "certificate".to_owned()
    ]
);
macro_rules! signer_mutation {
    ($operation:ident, $input:ty, $output:ty, $method:expr, $segments:expr) => {
        struct $operation;
        impl sealed::Sealed for $operation {}
        impl MutationOperation for $operation {
            type Input = $input;
            type Output = $output;

            fn method() -> Method {
                $method
            }

            fn endpoint(input: &Self::Input) -> Endpoint {
                Endpoint::from_segments(ApiVersion::V1, ($segments)(input))
            }
        }
    };
}

signer_mutation!(
    CreateSigner,
    CreateSignerRequest,
    Value,
    Method::POST,
    |_input: &CreateSignerRequest| ["cert-manager".to_owned(), "signers".to_owned()]
);
signer_mutation!(
    UpdateSigner,
    UpdateSignerRequest,
    Value,
    Method::PATCH,
    |input: &UpdateSignerRequest| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned()
    ]
);
signer_mutation!(
    DeleteSigner,
    DeleteSignerRequest,
    Value,
    Method::DELETE,
    |input: &DeleteSignerRequest| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned()
    ]
);
signer_mutation!(
    UpdateSignerStatus,
    UpdateSignerStatusRequest,
    Value,
    Method::PATCH,
    |input: &UpdateSignerStatusRequest| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned(),
        "status".to_owned()
    ]
);
signer_mutation!(
    ReissueSignerCertificate,
    ReissueSignerCertificateRequest,
    Value,
    Method::POST,
    |input: &ReissueSignerCertificateRequest| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned(),
        "certificate".to_owned(),
        "reissue".to_owned()
    ]
);
signer_mutation!(
    SignData,
    SignRequest,
    Value,
    Method::POST,
    |input: &SignRequest| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned(),
        "sign".to_owned()
    ]
);

fn validate_description(value: Option<&str>) -> Result<(), CodeSignerInputError> {
    if value.is_some_and(|value| {
        value.trim() != value
            || crate::resources::text_length(value) > MAX_SIGNER_DESCRIPTION_BYTES
            || value.chars().any(char::is_control)
    }) {
        return Err(CodeSignerInputError::InvalidDescription);
    }
    Ok(())
}

fn validate_text(value: &str) -> Result<(), CodeSignerInputError> {
    if value.trim() != value
        || !is_bounded_text(value, MAX_SIGNER_TEXT_BYTES)
        || value.chars().any(char::is_control)
    {
        return Err(CodeSignerInputError::InvalidText);
    }
    Ok(())
}

fn supported_code_signer_key_algorithm(value: CertificateKeyAlgorithm) -> bool {
    matches!(
        value,
        CertificateKeyAlgorithm::Rsa2048
            | CertificateKeyAlgorithm::Rsa3072
            | CertificateKeyAlgorithm::Rsa4096
            | CertificateKeyAlgorithm::EcPrime256v1
            | CertificateKeyAlgorithm::EcSecp384r1
            | CertificateKeyAlgorithm::EcSecp521r1
    )
}

fn validate_certificate_settings(
    certificate_ttl_days: u16,
    certificate_renew_before_days: Option<u8>,
    key_algorithm: CertificateKeyAlgorithm,
) -> Result<(), CodeSignerInputError> {
    if !(1..=MAX_CERTIFICATE_TTL_DAYS).contains(&certificate_ttl_days) {
        return Err(CodeSignerInputError::InvalidCertificateTtl);
    }
    if certificate_renew_before_days.is_some_and(|value| {
        !(1..=MAX_RENEW_BEFORE_DAYS).contains(&value) || u16::from(value) >= certificate_ttl_days
    }) {
        return Err(CodeSignerInputError::InvalidRenewBefore);
    }
    if !supported_code_signer_key_algorithm(key_algorithm) {
        return Err(CodeSignerInputError::UnsupportedKeyAlgorithm);
    }
    Ok(())
}

fn decode_canonical_secret_base64(value: &str, max_bytes: usize) -> Result<usize, ()> {
    let decoded = Zeroizing::new(STANDARD.decode(value).map_err(|_| ())?);
    if decoded.is_empty() || decoded.len() > max_bytes {
        return Err(());
    }
    let encoded = Zeroizing::new(STANDARD.encode(decoded.as_slice()));
    if encoded.as_str() != value {
        return Err(());
    }
    Ok(decoded.len())
}

fn signing_input_is_valid(
    decoded_data_bytes: usize,
    signing_algorithm: CodeSigningAlgorithm,
    is_digest: bool,
) -> bool {
    !is_digest || signing_algorithm.digest_bytes() == Some(decoded_data_bytes)
}

impl InfisicalClient {
    /// List one page of code signers in a Certificate Manager project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_code_signers(
        &self,
        mut request: CodeSignerListRequest,
    ) -> Result<Page<Value>, ResourceError> {
        request.page = request.page.clamped_to(100);
        let reply = self
            .execute_observable_read::<ListSigners>(&ListSignersQuery {
                project_id: request.project_id.as_str().to_owned(),
                offset: request.page.offset(),
                limit: request.page.limit(),
                search: request.search,
            })
            .await?;
        upstream_page("codeSigners.list", reply, "signers", request.page)
    }

    /// Get one code signer and check its project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_code_signer(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
    ) -> Result<Value, ResourceError> {
        let reply = self
            .execute_observable_read::<GetSigner>(&SignerIdQuery {
                signer_id: signer_id.clone(),
            })
            .await?;
        require("codeSigners.get", &reply, "/projectId", project_id.as_str())?;
        Ok(reply)
    }

    /// Create one code signer from an existing certificate or an internal CA.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn create_code_signer(
        &self,
        project_id: &CertificateAuthorityProjectId,
        creation: CodeSignerCreation,
    ) -> Result<Value, ResourceError> {
        let mut request = CreateSignerRequest {
            project_id: project_id.as_str().to_owned(),
            name: creation.name.as_str().to_owned(),
            description: creation.description,
            ca_id: None,
            common_name: None,
            certificate_ttl_days: None,
            certificate_renew_before_days: None,
            key_algorithm: None,
            certificate_id: None,
        };
        match creation.source {
            CodeSignerCertificateSource::Existing { certificate_id } => {
                request.certificate_id = Some(certificate_id.as_str().to_owned());
            }
            CodeSignerCertificateSource::InternalCertificateAuthority {
                ca_id,
                common_name,
                certificate_ttl_days,
                certificate_renew_before_days,
                key_algorithm,
            } => {
                // Infisical would also order from an external authority here.
                self.get_internal_certificate_authority(project_id, &ca_id)
                    .await?;
                request.ca_id = Some(ca_id.as_str().to_owned());
                request.common_name = Some(common_name);
                request.certificate_ttl_days = Some(certificate_ttl_days);
                request.certificate_renew_before_days = certificate_renew_before_days;
                request.key_algorithm = Some(key_algorithm);
            }
        }
        Ok(self.execute_mutation::<CreateSigner>(&request).await?)
    }

    /// Apply one non-empty metadata or renewal-window change.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn update_code_signer(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
        change: CodeSignerChange,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        let request = UpdateSignerRequest {
            signer_id: signer_id.clone(),
            name: change.name.map(|name| name.as_str().to_owned()),
            description: change.description.map(|description| match description {
                CodeSignerDescriptionChange::Set(value) => NullableString::Value(value),
                CodeSignerDescriptionChange::Clear => NullableString::Null,
            }),
            certificate_renew_before_days: change.certificate_renew_before_days.map(|value| {
                match value {
                    CodeSignerRenewBeforeChange::Set(value) => NullableU8::Value(value),
                    CodeSignerRenewBeforeChange::Clear => NullableU8::Null,
                }
            }),
        };
        Ok(self.execute_mutation::<UpdateSigner>(&request).await?)
    }

    /// Permanently delete one signer after checking its project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn delete_code_signer(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        Ok(self
            .execute_mutation::<DeleteSigner>(&DeleteSignerRequest {
                signer_id: signer_id.clone(),
            })
            .await?)
    }

    /// Enable or disable one signer after checking its project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn update_code_signer_status(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
        status: CodeSignerDesiredStatus,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        Ok(self
            .execute_mutation::<UpdateSignerStatus>(&UpdateSignerStatusRequest {
                signer_id: signer_id.clone(),
                status,
            })
            .await?)
    }

    /// Reissue one signer certificate from an internal CA.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn reissue_code_signer_certificate(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
        reissue: CodeSignerCertificateReissue,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        // Infisical would also order from an external authority here.
        self.get_internal_certificate_authority(project_id, &reissue.ca_id)
            .await?;
        Ok(self
            .execute_mutation::<ReissueSignerCertificate>(&ReissueSignerCertificateRequest {
                signer_id: signer_id.clone(),
                ca_id: reissue.ca_id.as_str().to_owned(),
                common_name: reissue.common_name,
                certificate_ttl_days: reissue.certificate_ttl_days,
            })
            .await?)
    }

    /// Export the public leaf certificate of one signer.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn export_code_signer_certificate(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        Ok(self
            .execute_observable_read::<ExportSignerCertificate>(&SignerIdQuery {
                signer_id: signer_id.clone(),
            })
            .await?)
    }

    /// Get one signer's base64 DER `SubjectPublicKeyInfo`.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_code_signer_public_key(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        Ok(self
            .execute_observable_read::<GetSignerPublicKey>(&SignerIdQuery {
                signer_id: signer_id.clone(),
            })
            .await?)
    }

    /// Sign base64 data with one signer.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    #[allow(clippy::too_many_arguments)]
    pub async fn code_signer_sign(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
        data: CodeSigningData,
        signing_algorithm: CodeSigningAlgorithm,
        is_digest: bool,
        client_metadata: Option<CodeSigningClientMetadata>,
    ) -> Result<Value, ResourceError> {
        if !signing_input_is_valid(data.1, signing_algorithm, is_digest) {
            return Err(ResourceError::InvalidCodeSigningInput);
        }
        self.get_code_signer(project_id, signer_id).await?;
        Ok(self
            .execute_mutation::<SignData>(&SignRequest {
                signer_id: signer_id.clone(),
                data: data.0,
                signing_algorithm,
                is_digest,
                client_metadata,
            })
            .await?)
    }
}

#[cfg(test)]
mod tests {

    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, method, path, query_param},
    };

    use super::{
        CodeSignerCertificateId, CodeSignerCertificateSource, CodeSignerChange, CodeSignerCreation,
        CodeSignerDescriptionChange, CodeSignerDesiredStatus, CodeSignerId, CodeSignerListRequest,
        CodeSignerName, CodeSignerRenewBeforeChange, CodeSigningAlgorithm, CodeSigningData,
        supported_code_signer_key_algorithm, validate_certificate_settings, validate_description,
        validate_text,
    };
    use crate::{
        CertificateAuthorityProjectId, CertificateKeyAlgorithm, InfisicalClient, PageRequest,
        ResourceError, SecretValue,
        test_support::{mount_login, settings},
    };

    const PROJECT_ID: &str = "11111111-1111-4111-8111-111111111111";
    const SIGNER_ID: &str = "22222222-2222-4222-8222-222222222222";
    const CERTIFICATE_ID: &str = "33333333-3333-4333-8333-333333333333";
    const POLICY_ID: &str = "44444444-4444-4444-8444-444444444444";
    const CA_ID: &str = "55555555-5555-4555-8555-555555555555";
    const CREATED_AT: &str = "2026-07-20T12:00:00.000Z";
    const NOT_AFTER: &str = "2036-07-20T12:00:00.000Z";
    const LEAF_SERIAL: &str = "53D112612118759DA8F4154E67C467098521A0C5";
    const LEAF_CERTIFICATE: &str = include_str!("../test-fixtures/end-entity-cert.txt");
    const RSA_PUBLIC_KEY: &str = include_str!("../test-fixtures/rsa-2048-public-key-spki.base64");

    fn project_id() -> CertificateAuthorityProjectId {
        CertificateAuthorityProjectId::new(PROJECT_ID).unwrap()
    }

    fn signer_id() -> CodeSignerId {
        CodeSignerId::new(SIGNER_ID).unwrap()
    }

    fn signer_value(description: Option<&str>, status: &str) -> serde_json::Value {
        json!({
            "id": SIGNER_ID,
            "projectId": PROJECT_ID,
            "name": "release-signer",
            "description": description,
            "status": status,
            "certificateId": CERTIFICATE_ID,
            "approvalPolicyId": POLICY_ID,
            "lastSignedAt": null,
            "createdAt": CREATED_AT,
            "updatedAt": CREATED_AT,
            "caId": null,
            "commonName": null,
            "certificateTtlDays": null,
            "certificateRenewBeforeDays": null,
            "certificateFailureReason": null,
            "keyAlgorithm": "RSA_2048",
            "certificateCommonName": "release.example.test",
            "certificateSerialNumber": LEAF_SERIAL,
            "certificateNotBefore": CREATED_AT,
            "certificateNotAfter": NOT_AFTER,
            "certificateKeyAlgorithm": "RSA_2048",
            "certificateStatus": "active",
            "certificateCaId": null,
            "approvalPolicyName": "signer:22222222-2222-4222-8222-222222222222"
        })
    }

    #[test]
    fn signer_inputs_are_closed_and_bounded() {
        assert!(CodeSignerName::new("release-signer").is_ok());
        assert!(CodeSignerName::new("Release Signer").is_err());
        assert!(CodeSignerName::new("release--signer").is_err());
        assert!(CodeSigningData::new(SecretValue::new("AQID")).is_ok());
        assert!(CodeSigningData::new(SecretValue::new("AQID\n")).is_err());
        assert!(
            CodeSignerChange::new(None, None, Some(CodeSignerRenewBeforeChange::Set(31))).is_err()
        );
        assert!(CodeSignerChange::new(None, None, None).is_err());
        assert!(
            CodeSignerCertificateSource::internal_ca(
                crate::CertificateAuthorityId::new("55555555-5555-4555-8555-555555555555").unwrap(),
                "release.example.test",
                30,
                Some(30),
                CertificateKeyAlgorithm::Rsa2048,
            )
            .is_err()
        );
    }

    #[test]
    fn signing_algorithms_fix_the_digest_length() {
        for (algorithm, expected) in [
            (CodeSigningAlgorithm::RsaPkcs1V15Sha512, Some(64)),
            (CodeSigningAlgorithm::EcdsaSha512, Some(64)),
            (CodeSigningAlgorithm::RsaPkcs1V15Sha384, Some(48)),
            (CodeSigningAlgorithm::EcdsaSha384, Some(48)),
            (CodeSigningAlgorithm::RsaPkcs1V15Sha256, Some(32)),
            (CodeSigningAlgorithm::EcdsaSha256, Some(32)),
            (CodeSigningAlgorithm::RsaPssSha512, None),
            (CodeSigningAlgorithm::RsaPssSha384, None),
            (CodeSigningAlgorithm::RsaPssSha256, None),
        ] {
            assert_eq!(algorithm.digest_bytes(), expected, "{algorithm:?}");
        }
    }

    #[test]
    fn signer_scalar_validators_enforce_every_independent_boundary() {
        assert!(validate_description(None).is_ok());
        assert!(validate_description(Some("")).is_ok());
        assert!(validate_description(Some(&"d".repeat(256))).is_ok());
        for invalid in [
            " leading".to_owned(),
            "trailing ".to_owned(),
            "d".repeat(257),
            "line\nbreak".to_owned(),
        ] {
            assert!(validate_description(Some(&invalid)).is_err(), "{invalid:?}");
        }

        assert!(validate_text("x").is_ok());
        assert!(validate_text(&"x".repeat(256)).is_ok());
        for invalid in [
            String::new(),
            " leading".to_owned(),
            "x".repeat(257),
            "line\nbreak".to_owned(),
        ] {
            assert!(validate_text(&invalid).is_err(), "{invalid:?}");
        }

        for supported in [
            CertificateKeyAlgorithm::Rsa2048,
            CertificateKeyAlgorithm::Rsa3072,
            CertificateKeyAlgorithm::Rsa4096,
            CertificateKeyAlgorithm::EcPrime256v1,
            CertificateKeyAlgorithm::EcSecp384r1,
            CertificateKeyAlgorithm::EcSecp521r1,
        ] {
            assert!(supported_code_signer_key_algorithm(supported));
            assert!(validate_certificate_settings(365, Some(30), supported).is_ok());
        }
        assert!(!supported_code_signer_key_algorithm(
            CertificateKeyAlgorithm::MlDsa44
        ));
        for (ttl, renew, key) in [
            (0, None, CertificateKeyAlgorithm::Rsa2048),
            (3_651, None, CertificateKeyAlgorithm::Rsa2048),
            (365, Some(0), CertificateKeyAlgorithm::Rsa2048),
            (365, Some(31), CertificateKeyAlgorithm::Rsa2048),
            (30, Some(30), CertificateKeyAlgorithm::Rsa2048),
            (365, None, CertificateKeyAlgorithm::MlDsa44),
        ] {
            assert!(validate_certificate_settings(ttl, renew, key).is_err());
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn every_route_returns_the_reply_after_the_project_check() {
        let server = MockServer::start().await;
        mount_login(&server, "signer-token").await;
        let mut created_signer = signer_value(None, "active");
        created_signer["approvalPolicyId"] = Value::Null;
        Mock::given(method("POST"))
            .and(path("/api/v1/cert-manager/signers"))
            .and(body_json(json!({
                "projectId": PROJECT_ID,
                "name": "release-signer",
                "certificateId": CERTIFICATE_ID
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(created_signer))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/cert-manager/signers"))
            .and(query_param("projectId", PROJECT_ID))
            .and(query_param("offset", "0"))
            .and(query_param("limit", "20"))
            .and(query_param("search", "release"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "signers": [signer_value(None, "active")],
                "totalCount": 1
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/cert-manager/signers/{SIGNER_ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(signer_value(None, "active")))
            .expect(7)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(format!("/api/v1/cert-manager/signers/{SIGNER_ID}")))
            .and(body_json(json!({"description": "release artifacts"})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(signer_value(Some("release artifacts"), "active")),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(format!(
                "/api/v1/cert-manager/signers/{SIGNER_ID}/status"
            )))
            .and(body_json(json!({"status": "disabled"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(signer_value(None, "disabled")))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/cert-manager/signers/{SIGNER_ID}/certificate"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificatePem": LEAF_CERTIFICATE.trim_end(),
                "serialNumber": LEAF_SERIAL,
                "signerName": "release-signer"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/cert-manager/signers/{SIGNER_ID}/public-key"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "publicKey": RSA_PUBLIC_KEY.trim_end(),
                "algorithm": "RSA_4096"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/cert-manager/signers/{SIGNER_ID}/sign"
            )))
            .and(body_json(json!({
                "data": "AQID",
                "signingAlgorithm": "RSASSA_PKCS1_V1_5_SHA_256",
                "isDigest": false
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "signature": "BAUG",
                "signingAlgorithm": "RSASSA_PKCS1_V1_5_SHA_256",
                "signerId": SIGNER_ID
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!("/api/v1/cert-manager/signers/{SIGNER_ID}")))
            .and(body_json(json!({})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(signer_value(Some("changed concurrently"), "active")),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let creation = CodeSignerCreation::new(
            CodeSignerName::new("release-signer").unwrap(),
            None,
            CodeSignerCertificateSource::Existing {
                certificate_id: CodeSignerCertificateId::new(CERTIFICATE_ID).unwrap(),
            },
        )
        .unwrap();
        client
            .create_code_signer(&project_id(), creation)
            .await
            .unwrap();
        let page = client
            .list_code_signers(
                CodeSignerListRequest::new(
                    project_id(),
                    PageRequest::new(0, 20).unwrap(),
                    Some("release".to_owned()),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(page.items, [signer_value(None, "active")]);
        let change = CodeSignerChange::new(
            None,
            Some(CodeSignerDescriptionChange::Set(
                "release artifacts".to_owned(),
            )),
            None,
        )
        .unwrap();
        client
            .update_code_signer(&project_id(), &signer_id(), change)
            .await
            .unwrap();
        client
            .update_code_signer_status(
                &project_id(),
                &signer_id(),
                CodeSignerDesiredStatus::Disabled,
            )
            .await
            .unwrap();
        let certificate = client
            .export_code_signer_certificate(&project_id(), &signer_id())
            .await
            .unwrap();
        assert_eq!(certificate["serialNumber"], LEAF_SERIAL);
        let public_key = client
            .get_code_signer_public_key(&project_id(), &signer_id())
            .await
            .unwrap();
        assert_eq!(public_key["publicKey"], RSA_PUBLIC_KEY.trim_end());
        assert_eq!(public_key["algorithm"], "RSA_4096");
        let signature = client
            .code_signer_sign(
                &project_id(),
                &signer_id(),
                CodeSigningData::new(SecretValue::new("AQID")).unwrap(),
                CodeSigningAlgorithm::RsaPkcs1V15Sha256,
                false,
                None,
            )
            .await
            .unwrap();
        assert_eq!(signature["signature"], "BAUG");
        let deleted = client
            .delete_code_signer(&project_id(), &signer_id())
            .await
            .unwrap();
        assert_eq!(deleted["description"], "changed concurrently");
        let other = CertificateAuthorityProjectId::new(CA_ID).unwrap();
        assert!(matches!(
            client
                .delete_code_signer(&other, &signer_id())
                .await
                .unwrap_err(),
            ResourceError::Precondition(_)
        ));
    }
}
