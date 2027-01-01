//! Certificate authorities run by an external provider.
//!
//! The pinned release serves every provider through the same five routes
//! (`certificate-authority-endpoints.ts`), so one provider parameter covers all
//! of them. Infisical validates each provider's configuration.

use reqwest::Method;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    CertificateAuthorityId, CertificateAuthorityName, CertificateAuthorityProjectId,
    InfisicalClient, MutationOperation, ObservableReadOperation, ResourceError, SensitiveObject,
    client::{ApiVersion, Endpoint, sealed},
};

/// Provider that runs an external certificate authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ExternalCertificateAuthorityProvider {
    Acme,
    AzureAdCs,
    AwsPca,
    #[serde(rename = "digicert")]
    DigiCert,
    AwsAcmPublicCa,
    VenafiTpp,
    #[serde(rename = "godaddy")]
    GoDaddy,
}

impl ExternalCertificateAuthorityProvider {
    const fn segment(self) -> &'static str {
        match self {
            Self::Acme => "acme",
            Self::AzureAdCs => "azure-ad-cs",
            Self::AwsPca => "aws-pca",
            Self::DigiCert => "digicert",
            Self::AwsAcmPublicCa => "aws-acm-public-ca",
            Self::VenafiTpp => "venafi-tpp",
            Self::GoDaddy => "godaddy",
        }
    }
}

/// Status a caller can give an external certificate authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ExternalCertificateAuthorityStatus {
    Active,
    Disabled,
}

/// One external certificate authority as Infisical returns it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExternalCertificateAuthority {
    /// Certificate-authority UUID.
    pub id: String,
    /// Owning Certificate Manager project UUID.
    pub project_id: String,
    /// Certificate-authority name.
    pub name: String,
    /// Provider family.
    #[serde(rename = "type")]
    pub provider: ExternalCertificateAuthorityProvider,
    /// Current status.
    pub status: String,
    /// Whether certificates can be issued without a profile, when reported.
    #[serde(default)]
    pub enable_direct_issuance: Option<bool>,
    /// Provider configuration. Infisical leaves credentials out of it.
    pub configuration: Map<String, Value>,
}

/// Fields to change on an external certificate authority. Omitted fields stay.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalCertificateAuthorityChange {
    /// New name.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_name"
    )]
    pub name: Option<CertificateAuthorityName>,
    /// New status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<ExternalCertificateAuthorityStatus>,
    /// New provider configuration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration: Option<SensitiveObject>,
}

// Serde passes the field by reference, so the signature cannot take an Option of a reference.
#[allow(clippy::ref_option)]
fn serialize_name<S: serde::Serializer>(
    name: &Option<CertificateAuthorityName>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    name.as_ref()
        .map(CertificateAuthorityName::as_str)
        .serialize(serializer)
}

fn endpoint(
    provider: ExternalCertificateAuthorityProvider,
    ca_id: Option<&CertificateAuthorityId>,
) -> Endpoint {
    Endpoint::from_segments(
        ApiVersion::V1,
        ["cert-manager", "ca", provider.segment()]
            .into_iter()
            .chain(ca_id.map(CertificateAuthorityId::as_str)),
    )
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListQuery {
    #[serde(skip)]
    provider: ExternalCertificateAuthorityProvider,
    project_id: String,
}

#[derive(Serialize)]
struct Target {
    #[serde(skip)]
    provider: ExternalCertificateAuthorityProvider,
    #[serde(skip)]
    ca_id: CertificateAuthorityId,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateRequest {
    #[serde(skip)]
    provider: ExternalCertificateAuthorityProvider,
    project_id: String,
    name: String,
    status: ExternalCertificateAuthorityStatus,
    configuration: SensitiveObject,
}

#[derive(Serialize)]
struct UpdateRequest {
    #[serde(skip)]
    target: Target,
    #[serde(flatten)]
    change: ExternalCertificateAuthorityChange,
}

struct ListExternal;
impl sealed::Sealed for ListExternal {}
impl ObservableReadOperation for ListExternal {
    type Query = ListQuery;
    type Output = Vec<ExternalCertificateAuthority>;

    fn endpoint(query: &Self::Query) -> Endpoint {
        endpoint(query.provider, None)
    }
}

struct GetExternal;
impl sealed::Sealed for GetExternal {}
impl ObservableReadOperation for GetExternal {
    type Query = Target;
    type Output = ExternalCertificateAuthority;

    fn endpoint(query: &Self::Query) -> Endpoint {
        endpoint(query.provider, Some(&query.ca_id))
    }
}

struct CreateExternal;
impl sealed::Sealed for CreateExternal {}
impl MutationOperation for CreateExternal {
    type Input = CreateRequest;
    type Output = ExternalCertificateAuthority;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        endpoint(input.provider, None)
    }
}

struct UpdateExternal;
impl sealed::Sealed for UpdateExternal {}
impl MutationOperation for UpdateExternal {
    type Input = UpdateRequest;
    type Output = ExternalCertificateAuthority;

    fn method() -> Method {
        Method::PATCH
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        endpoint(input.target.provider, Some(&input.target.ca_id))
    }
}

struct DeleteExternal;
impl sealed::Sealed for DeleteExternal {}
impl MutationOperation for DeleteExternal {
    type Input = Target;
    type Output = ExternalCertificateAuthority;

    fn method() -> Method {
        Method::DELETE
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        endpoint(input.provider, Some(&input.ca_id))
    }
}

impl InfisicalClient {
    /// List one provider's certificate authorities in a project.
    ///
    /// # Errors
    ///
    /// Returns a typed client error. Infisical records the read, so it is sent once.
    pub async fn list_external_certificate_authorities(
        &self,
        provider: ExternalCertificateAuthorityProvider,
        project_id: &CertificateAuthorityProjectId,
    ) -> Result<Vec<ExternalCertificateAuthority>, ResourceError> {
        Ok(self
            .execute_observable_read::<ListExternal>(&ListQuery {
                provider,
                project_id: project_id.as_str().to_owned(),
            })
            .await?)
    }

    /// Get one external certificate authority.
    ///
    /// # Errors
    ///
    /// Returns a typed client error. Infisical records the read, so it is sent once.
    pub async fn get_external_certificate_authority(
        &self,
        provider: ExternalCertificateAuthorityProvider,
        ca_id: CertificateAuthorityId,
    ) -> Result<ExternalCertificateAuthority, ResourceError> {
        Ok(self
            .execute_observable_read::<GetExternal>(&Target { provider, ca_id })
            .await?)
    }

    /// Create one external certificate authority.
    ///
    /// # Errors
    ///
    /// Returns a typed client error. The mutation is sent once.
    pub async fn create_external_certificate_authority(
        &self,
        provider: ExternalCertificateAuthorityProvider,
        project_id: &CertificateAuthorityProjectId,
        name: &CertificateAuthorityName,
        status: ExternalCertificateAuthorityStatus,
        configuration: SensitiveObject,
    ) -> Result<ExternalCertificateAuthority, ResourceError> {
        Ok(self
            .execute_mutation::<CreateExternal>(&CreateRequest {
                provider,
                project_id: project_id.as_str().to_owned(),
                name: name.as_str().to_owned(),
                status,
                configuration,
            })
            .await?)
    }

    /// Change one external certificate authority.
    ///
    /// # Errors
    ///
    /// Returns a typed client error. The mutation is sent once, after reading the
    /// authority: Infisical does not check its provider on this route.
    pub async fn update_external_certificate_authority(
        &self,
        provider: ExternalCertificateAuthorityProvider,
        ca_id: CertificateAuthorityId,
        change: ExternalCertificateAuthorityChange,
    ) -> Result<ExternalCertificateAuthority, ResourceError> {
        self.get_external_certificate_authority(provider, ca_id.clone())
            .await?;
        Ok(self
            .execute_mutation::<UpdateExternal>(&UpdateRequest {
                target: Target { provider, ca_id },
                change,
            })
            .await?)
    }

    /// Delete one external certificate authority.
    ///
    /// # Errors
    ///
    /// Returns a typed client error. The mutation is sent once, after reading the
    /// authority: Infisical would also delete an internal one on this route.
    pub async fn delete_external_certificate_authority(
        &self,
        provider: ExternalCertificateAuthorityProvider,
        ca_id: CertificateAuthorityId,
    ) -> Result<ExternalCertificateAuthority, ResourceError> {
        self.get_external_certificate_authority(provider, ca_id.clone())
            .await?;
        Ok(self
            .execute_mutation::<DeleteExternal>(&Target { provider, ca_id })
            .await?)
    }
}
