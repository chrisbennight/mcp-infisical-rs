use std::collections::HashSet;

use reqwest::Method;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{
    InfisicalClient, MutationOperation, ResourceError, SshCertificateAuthorityId,
    SshCertificateTemplateId, SshDuration, SshKeyAlgorithm, SshProjectId, SshPublicKey,
    client::{ApiVersion, Endpoint, sealed},
    ssh_certificate_templates::{valid_host_pattern, valid_user_pattern},
};

// Infisical's own limits (`ssh-certificate-router.ts`).
const MAX_SSH_CERTIFICATE_KEY_ID_BYTES: usize = 50;
/// Input validation failures for SSH certificate signing and issuance.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum SshCertificateInputError {
    #[error("SSH certificates require unique principals")]
    InvalidPrincipals,
    #[error(
        "SSH certificate key IDs must contain 1 to 50 alphanumeric, hyphen, colon, or period characters"
    )]
    InvalidKeyId,
}

/// OpenSSH certificate identity type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SshCertificateType {
    /// A certificate authenticating one or more users.
    User,
    /// A certificate authenticating one or more hosts.
    Host,
}

/// Shared, locally validated SSH certificate request policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCertificateRequest {
    certificate_type: SshCertificateType,
    principals: Vec<String>,
    ttl: Option<SshDuration>,
    key_id: Option<String>,
}

impl SshCertificateRequest {
    /// Validate bounded principals and an optional custom key ID before any upstream call.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, duplicate, or excessive principals or key IDs.
    pub fn new(
        certificate_type: SshCertificateType,
        principals: Vec<String>,
        ttl: Option<SshDuration>,
        key_id: Option<String>,
    ) -> Result<Self, SshCertificateInputError> {
        if principals.is_empty()
            || principals
                .iter()
                .any(|principal| !valid_principal(certificate_type, principal))
            || principals.iter().collect::<HashSet<_>>().len() != principals.len()
        {
            return Err(SshCertificateInputError::InvalidPrincipals);
        }
        if key_id.as_deref().is_some_and(|value| !valid_key_id(value)) {
            return Err(SshCertificateInputError::InvalidKeyId);
        }
        Ok(Self {
            certificate_type,
            principals,
            ttl,
            key_id,
        })
    }
}

/// A request to sign an existing supported OpenSSH public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCertificateSignRequest {
    public_key: SshPublicKey,
    certificate: SshCertificateRequest,
}

impl SshCertificateSignRequest {
    /// Combine a structurally validated public key with a validated certificate policy.
    #[must_use]
    pub const fn new(public_key: SshPublicKey, certificate: SshCertificateRequest) -> Self {
        Self {
            public_key,
            certificate,
        }
    }
}

/// A request to generate a new key pair and issue its SSH certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCertificateIssueRequest {
    key_algorithm: SshKeyAlgorithm,
    certificate: SshCertificateRequest,
}

impl SshCertificateIssueRequest {
    /// Combine a pinned key algorithm with a validated certificate policy.
    #[must_use]
    pub const fn new(key_algorithm: SshKeyAlgorithm, certificate: SshCertificateRequest) -> Self {
        Self {
            key_algorithm,
            certificate,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignSshCertificateRequest {
    certificate_template_id: String,
    public_key: String,
    cert_type: SshCertificateType,
    principals: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IssueSshCertificateRequest {
    certificate_template_id: String,
    key_algorithm: SshKeyAlgorithm,
    cert_type: SshCertificateType,
    principals: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,
}

struct SignSshCertificate;
impl sealed::Sealed for SignSshCertificate {}
impl MutationOperation for SignSshCertificate {
    type Input = SignSshCertificateRequest;
    type Output = Value;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(_input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(ApiVersion::V1, ["ssh", "certificates", "sign"])
    }
}

struct IssueSshCertificate;
impl sealed::Sealed for IssueSshCertificate {}
impl MutationOperation for IssueSshCertificate {
    type Input = IssueSshCertificateRequest;
    type Output = Value;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(_input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(ApiVersion::V1, ["ssh", "certificates", "issue"])
    }
}

fn valid_principal(certificate_type: SshCertificateType, value: &str) -> bool {
    match certificate_type {
        SshCertificateType::User => value != "*" && valid_user_pattern(value),
        SshCertificateType::Host => !value.contains('*') && valid_host_pattern(value),
    }
}

fn valid_key_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SSH_CERTIFICATE_KEY_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b':' | b'.'))
}

fn sign_request(
    template_id: &SshCertificateTemplateId,
    request: &SshCertificateSignRequest,
) -> SignSshCertificateRequest {
    SignSshCertificateRequest {
        certificate_template_id: template_id.as_str().to_owned(),
        public_key: request.public_key.as_str().to_owned(),
        cert_type: request.certificate.certificate_type,
        principals: request.certificate.principals.clone(),
        ttl: request
            .certificate
            .ttl
            .as_ref()
            .map(|ttl| ttl.as_str().to_owned()),
        key_id: request.certificate.key_id.clone(),
    }
}

fn issue_request(
    template_id: &SshCertificateTemplateId,
    request: &SshCertificateIssueRequest,
) -> IssueSshCertificateRequest {
    IssueSshCertificateRequest {
        certificate_template_id: template_id.as_str().to_owned(),
        key_algorithm: request.key_algorithm,
        cert_type: request.certificate.certificate_type,
        principals: request.certificate.principals.clone(),
        ttl: request
            .certificate
            .ttl
            .as_ref()
            .map(|ttl| ttl.as_str().to_owned()),
        key_id: request.certificate.key_id.clone(),
    }
}

impl InfisicalClient {
    async fn preflight_ssh_certificate(
        &self,
        call: &str,
        project_id: &SshProjectId,
        ca_id: &SshCertificateAuthorityId,
        template_id: &SshCertificateTemplateId,
        certificate: &SshCertificateRequest,
    ) -> Result<(), ResourceError> {
        let template = self
            .get_ssh_certificate_template(project_id, ca_id, template_id)
            .await?;
        // Infisical replaces the key ID without an error when the template allows none.
        if certificate.key_id.is_some() && template["allowCustomKeyIds"] == false {
            return Err(ResourceError::Precondition(format!(
                "{call} got a key ID, but `allowCustomKeyIds` of the template is false"
            )));
        }
        Ok(())
    }

    /// Sign one existing SSH public key with a template of the stated authority.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails, the stated scope does not match or the template
    /// allows no key ID. The change is sent exactly once.
    pub async fn sign_ssh_certificate(
        &self,
        project_id: &SshProjectId,
        ca_id: &SshCertificateAuthorityId,
        template_id: &SshCertificateTemplateId,
        request: &SshCertificateSignRequest,
    ) -> Result<Value, ResourceError> {
        self.preflight_ssh_certificate(
            "sshCertificates.sign",
            project_id,
            ca_id,
            template_id,
            &request.certificate,
        )
        .await?;
        Ok(self
            .execute_mutation::<SignSshCertificate>(&sign_request(template_id, request))
            .await?)
    }

    /// Generate one SSH key pair and issue its certificate.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails, the stated scope does not match or the template
    /// allows no key ID. The change is sent exactly once.
    pub async fn issue_ssh_certificate(
        &self,
        project_id: &SshProjectId,
        ca_id: &SshCertificateAuthorityId,
        template_id: &SshCertificateTemplateId,
        request: &SshCertificateIssueRequest,
    ) -> Result<Value, ResourceError> {
        self.preflight_ssh_certificate(
            "sshCertificates.issue",
            project_id,
            ca_id,
            template_id,
            &request.certificate,
        )
        .await?;
        Ok(self
            .execute_mutation::<IssueSshCertificate>(&issue_request(template_id, request))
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
        SshCertificateInputError, SshCertificateIssueRequest, SshCertificateRequest,
        SshCertificateSignRequest, SshCertificateType,
    };
    use crate::{
        InfisicalClient, ResourceError, SshCertificateAuthorityId, SshCertificateTemplateId,
        SshDuration, SshKeyAlgorithm, SshProjectId, SshPublicKey,
        test_support::{mount_login, settings},
    };

    const PROJECT_ID: &str = "11111111-1111-4111-8111-111111111111";
    const CA_ID: &str = "22222222-2222-4222-8222-222222222222";
    const TEMPLATE_ID: &str = "33333333-3333-4333-8333-333333333333";

    fn public_key() -> &'static str {
        include_str!("../test-fixtures/ssh-ed25519-public-key.txt").trim()
    }

    fn ca_json() -> Value {
        json!({
            "ca": {
                "id": CA_ID,
                "projectId": PROJECT_ID,
                "friendlyName": "primary-ca",
                "status": "active",
                "keyAlgorithm": "ED25519",
                "keySource": "internal",
                "publicKey": public_key()
            }
        })
    }

    fn template_json(custom_key_ids: bool) -> Value {
        json!({
            "id": TEMPLATE_ID,
            "sshCaId": CA_ID,
            "status": "active",
            "name": "deploy-access",
            "ttl": "1h",
            "maxTTL": "24h",
            "allowedUsers": ["deploy"],
            "allowedHosts": ["*.example.com"],
            "allowCustomKeyIds": custom_key_ids,
            "allowUserCertificates": true,
            "allowHostCertificates": true
        })
    }

    fn request(ttl: Option<SshDuration>) -> SshCertificateRequest {
        SshCertificateRequest::new(
            SshCertificateType::User,
            vec!["deploy".into()],
            ttl,
            Some("job:deploy".into()),
        )
        .unwrap()
    }

    async fn mount_preflight(server: &MockServer, custom_key_ids: bool) {
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/ssh/ca/{CA_ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(ca_json()))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/ssh/certificate-templates/{TEMPLATE_ID}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(template_json(custom_key_ids)))
            .mount(server)
            .await;
    }

    #[test]
    fn certificate_request_rejects_ambiguous_principals_and_key_ids() {
        for principals in [
            Vec::new(),
            vec!["deploy".into(), "deploy".into()],
            vec!["-option".into()],
            vec!["root user".into()],
            vec!["x".repeat(65)],
        ] {
            assert_eq!(
                SshCertificateRequest::new(SshCertificateType::User, principals, None, None,)
                    .unwrap_err(),
                SshCertificateInputError::InvalidPrincipals
            );
        }
        for key_id in ["", "with space", "under_score", &"x".repeat(51)] {
            assert_eq!(
                SshCertificateRequest::new(
                    SshCertificateType::User,
                    vec!["deploy".into()],
                    None,
                    Some(key_id.into()),
                )
                .unwrap_err(),
                SshCertificateInputError::InvalidKeyId
            );
        }
    }

    #[test]
    fn certificate_request_principals_follow_the_typed_template_identity_contract() {
        let longest_dns_name = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(longest_dns_name.len(), 253);
        SshCertificateRequest::new(
            SshCertificateType::Host,
            vec!["2001:db8::1".into(), longest_dns_name],
            None,
            None,
        )
        .unwrap();
        for invalid_host in ["*", "*.example.com", "single-label"] {
            assert_eq!(
                SshCertificateRequest::new(
                    SshCertificateType::Host,
                    vec![invalid_host.into()],
                    None,
                    None,
                )
                .unwrap_err(),
                SshCertificateInputError::InvalidPrincipals
            );
        }
        assert_eq!(
            SshCertificateRequest::new(SshCertificateType::User, vec!["a".repeat(33)], None, None,)
                .unwrap_err(),
            SshCertificateInputError::InvalidPrincipals
        );
    }

    #[tokio::test]
    async fn signing_checks_scope_and_returns_the_reply() {
        let server = MockServer::start().await;
        mount_login(&server, "ssh-sign-token").await;
        mount_preflight(&server, true).await;
        let reply = json!({ "serialNumber": "42", "signedKey": "certificate", "new": [null] });
        Mock::given(method("POST"))
            .and(path("/api/v1/ssh/certificates/sign"))
            .and(body_json(json!({
                "certificateTemplateId": TEMPLATE_ID,
                "publicKey": public_key(),
                "certType": "user",
                "principals": ["deploy"],
                "keyId": "job:deploy"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(&reply))
            .expect(1)
            .mount(&server)
            .await;
        let signed = sign(&server).await.unwrap();
        assert_eq!(signed, reply);
    }

    #[tokio::test]
    async fn issuance_returns_the_reply() {
        let server = MockServer::start().await;
        mount_login(&server, "ssh-issue-token").await;
        mount_preflight(&server, true).await;
        let reply = json!({
            "serialNumber": "43",
            "signedKey": "certificate",
            "privateKey": "synthetic private key",
            "publicKey": public_key(),
            "keyAlgorithm": "ED25519"
        });
        Mock::given(method("POST"))
            .and(path("/api/v1/ssh/certificates/issue"))
            .and(body_json(json!({
                "certificateTemplateId": TEMPLATE_ID,
                "keyAlgorithm": "ED25519",
                "certType": "user",
                "principals": ["deploy"],
                "ttl": "1h",
                "keyId": "job:deploy"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(&reply))
            .expect(1)
            .mount(&server)
            .await;
        let issued = InfisicalClient::new(settings(&server))
            .unwrap()
            .issue_ssh_certificate(
                &SshProjectId::new(PROJECT_ID).unwrap(),
                &SshCertificateAuthorityId::new(CA_ID).unwrap(),
                &SshCertificateTemplateId::new(TEMPLATE_ID).unwrap(),
                &SshCertificateIssueRequest::new(
                    SshKeyAlgorithm::Ed25519,
                    request(Some(SshDuration::new("1h").unwrap())),
                ),
            )
            .await
            .unwrap();
        assert_eq!(issued, reply);
    }

    #[tokio::test]
    async fn a_key_id_the_template_would_ignore_is_refused() {
        let server = MockServer::start().await;
        mount_login(&server, "ssh-sign-refused-token").await;
        mount_preflight(&server, false).await;
        assert!(matches!(
            sign(&server).await,
            Err(ResourceError::Precondition(_))
        ));
    }

    async fn sign(server: &MockServer) -> Result<Value, ResourceError> {
        InfisicalClient::new(settings(server))
            .unwrap()
            .sign_ssh_certificate(
                &SshProjectId::new(PROJECT_ID).unwrap(),
                &SshCertificateAuthorityId::new(CA_ID).unwrap(),
                &SshCertificateTemplateId::new(TEMPLATE_ID).unwrap(),
                &SshCertificateSignRequest::new(
                    SshPublicKey::new(public_key()).unwrap(),
                    request(None),
                ),
            )
            .await
    }
}
