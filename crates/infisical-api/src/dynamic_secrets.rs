use reqwest::Method;
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

use crate::{
    EnvironmentSlug, InfisicalClient, MutationOperation, ObservableReadOperation, Page,
    PageRequest, ProjectSlug, ResourceError, SecretPath, SensitiveObject,
    client::{ApiVersion, Endpoint, sealed},
    reply::{local_page, withhold_credential},
    resources::is_uuid,
};

// Infisical's own limits (`dynamic-secret-router.ts`).
const MAX_DYNAMIC_SECRET_NAME_BYTES: usize = 64;
const MAX_DYNAMIC_TTL_SECONDS: u32 = 315_576_000;

/// Validation failures for dynamic-secret coordinates and lease lifetimes.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum DynamicSecretInputError {
    /// A dynamic-secret name was not a canonical slug.
    #[error(
        "dynamic-secret names must contain 1 to 64 lowercase letters or numbers separated by single hyphens"
    )]
    InvalidName,
    /// A lease identifier was not a UUID.
    #[error("dynamic-secret lease IDs must be UUIDs")]
    InvalidLeaseId,
    /// A lease lifetime fell outside Infisical's supported range.
    #[error("dynamic-secret lease TTL must be between 60 and 315576000 seconds (10 years)")]
    InvalidTtl,
    /// A maximum lifetime was shorter than the default lifetime.
    #[error("dynamic-secret maximum TTL must be greater than or equal to the default TTL")]
    InvalidTtlOrder,
}

/// Canonical dynamic-secret name used by the pinned route family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct DynamicSecretName(String);

impl DynamicSecretName {
    /// Validate a lowercase dynamic-secret slug.
    ///
    /// # Errors
    ///
    /// Returns an error for empty, oversized, padded, or non-canonical text.
    pub fn new(value: impl Into<String>) -> Result<Self, DynamicSecretInputError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > MAX_DYNAMIC_SECRET_NAME_BYTES
            || !value.split('-').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            })
        {
            return Err(DynamicSecretInputError::InvalidName);
        }
        Ok(Self(value))
    }

    /// Borrow the validated name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Opaque UUID identifying one dynamic-secret lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct DynamicSecretLeaseId(String);

impl DynamicSecretLeaseId {
    /// Validate one lease UUID.
    ///
    /// # Errors
    ///
    /// Returns an error unless the value has canonical UUID shape.
    pub fn new(value: impl Into<String>) -> Result<Self, DynamicSecretInputError> {
        let value = value.into();
        if !is_uuid(&value) {
            return Err(DynamicSecretInputError::InvalidLeaseId);
        }
        Ok(Self(value))
    }

    /// Borrow the validated identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Explicit lease lifetime represented in whole seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct DynamicSecretTtlSeconds(#[schemars(range(min = 60, max = 315_576_000))] u32);

impl DynamicSecretTtlSeconds {
    /// Validate a lease lifetime inside the pinned route's safe range.
    ///
    /// # Errors
    ///
    /// Returns an error for values below one minute or above ten years.
    pub fn new(seconds: u32) -> Result<Self, DynamicSecretInputError> {
        if !(60..=MAX_DYNAMIC_TTL_SECONDS).contains(&seconds) {
            return Err(DynamicSecretInputError::InvalidTtl);
        }
        Ok(Self(seconds))
    }

    /// Return the validated whole-second duration.
    #[must_use]
    pub fn get(self) -> u32 {
        self.0
    }

    pub(crate) fn wire(self) -> String {
        format!("{}s", self.0)
    }
}

/// One provider-neutral dynamic-secret configuration change.
///
/// Changes are opaque so every lifetime policy passes through [`Self::lifetime`].
/// Direct construction of an unchecked policy is intentionally impossible:
///
/// ```compile_fail
/// # use infisical_api::{DynamicSecretChange, DynamicSecretTtlSeconds};
/// let default_ttl = DynamicSecretTtlSeconds::new(7_200).unwrap();
/// let max_ttl = Some(DynamicSecretTtlSeconds::new(3_600).unwrap());
/// let change = DynamicSecretChange::Lifetime { default_ttl, max_ttl };
/// ```
#[derive(Debug)]
pub struct DynamicSecretChange(DynamicSecretChangeKind);

#[derive(Debug)]
enum DynamicSecretChangeKind {
    /// Rename the configuration within its existing project, environment, and path.
    Rename(DynamicSecretName),
    /// Replace the complete default and optional maximum lifetime policy.
    Lifetime {
        /// Default lifetime used when a lease request omits its TTL.
        default_ttl: DynamicSecretTtlSeconds,
        /// Maximum caller-selectable lifetime, or no explicit maximum.
        max_ttl: Option<DynamicSecretTtlSeconds>,
    },
    /// Change provider inputs; Infisical keeps the stored value of every omitted field.
    ProviderInputs(SensitiveObject),
}

impl DynamicSecretChange {
    /// Construct a provider-input change. Infisical validates the fields.
    #[must_use]
    pub fn provider_inputs(inputs: SensitiveObject) -> Self {
        Self(DynamicSecretChangeKind::ProviderInputs(inputs))
    }

    /// Construct a canonical rename.
    #[must_use]
    pub fn rename(new_name: DynamicSecretName) -> Self {
        Self(DynamicSecretChangeKind::Rename(new_name))
    }

    /// Construct a coherent complete lifetime replacement.
    ///
    /// # Errors
    ///
    /// Returns an error when the optional maximum is shorter than the default.
    pub fn lifetime(
        default_ttl: DynamicSecretTtlSeconds,
        max_ttl: Option<DynamicSecretTtlSeconds>,
    ) -> Result<Self, DynamicSecretInputError> {
        if max_ttl.is_some_and(|maximum| maximum.get() < default_ttl.get()) {
            return Err(DynamicSecretInputError::InvalidTtlOrder);
        }
        Ok(Self(DynamicSecretChangeKind::Lifetime {
            default_ttl,
            max_ttl,
        }))
    }
}

/// Exact project, environment, and secret-tree scope for dynamic secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicSecretScope {
    project: ProjectSlug,
    environment: EnvironmentSlug,
    path: SecretPath,
}

impl DynamicSecretScope {
    /// Construct a fully validated dynamic-secret scope.
    #[must_use]
    pub fn new(project: ProjectSlug, environment: EnvironmentSlug, path: SecretPath) -> Self {
        Self {
            project,
            environment,
            path,
        }
    }

    /// Project slug used by the pinned dynamic-secret routes.
    #[must_use]
    pub fn project(&self) -> &ProjectSlug {
        &self.project
    }

    /// Environment slug used by the pinned dynamic-secret routes.
    #[must_use]
    pub fn environment(&self) -> &EnvironmentSlug {
        &self.environment
    }

    /// Absolute secret-tree path used by the pinned dynamic-secret routes.
    #[must_use]
    pub fn path(&self) -> &SecretPath {
        &self.path
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DynamicSecretScopeWire {
    project_slug: String,
    path: String,
    environment_slug: String,
}

impl From<&DynamicSecretScope> for DynamicSecretScopeWire {
    fn from(scope: &DynamicSecretScope) -> Self {
        Self {
            project_slug: scope.project.as_str().to_owned(),
            path: scope.path.as_str().to_owned(),
            environment_slug: scope.environment.as_str().to_owned(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DynamicSecretTargetWire {
    #[serde(skip_serializing)]
    name: DynamicSecretName,
    #[serde(flatten)]
    scope: DynamicSecretScopeWire,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DynamicSecretLeaseTargetWire {
    #[serde(skip_serializing)]
    lease_id: DynamicSecretLeaseId,
    #[serde(flatten)]
    scope: DynamicSecretScopeWire,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DynamicSecretLeaseListWire {
    #[serde(skip_serializing)]
    name: DynamicSecretName,
    #[serde(flatten)]
    scope: DynamicSecretScopeWire,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RenewDynamicSecretLeaseWire {
    #[serde(skip_serializing)]
    lease_id: DynamicSecretLeaseId,
    #[serde(flatten)]
    scope: DynamicSecretScopeWire,
    ttl: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevokeDynamicSecretLeaseWire {
    #[serde(skip_serializing)]
    lease_id: DynamicSecretLeaseId,
    #[serde(flatten)]
    scope: DynamicSecretScopeWire,
    is_forced: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateDynamicSecretWire {
    #[serde(skip_serializing)]
    name: DynamicSecretName,
    #[serde(flatten)]
    scope: DynamicSecretScopeWire,
    data: DynamicSecretChangeWire,
}

#[derive(Serialize)]
#[serde(untagged)]
enum DynamicSecretChangeWire {
    Rename {
        #[serde(rename = "newName")]
        new_name: String,
    },
    Lifetime {
        #[serde(rename = "defaultTTL")]
        default_ttl: String,
        #[serde(rename = "maxTTL")]
        max_ttl: Option<String>,
    },
    ProviderInputs {
        inputs: SensitiveObject,
    },
}

impl DynamicSecretChangeWire {
    fn from_change(
        current_name: &DynamicSecretName,
        change: DynamicSecretChange,
    ) -> Result<Self, ResourceError> {
        match change.0 {
            DynamicSecretChangeKind::Rename(new_name) => {
                if new_name == *current_name {
                    return Err(ResourceError::DynamicSecretRenameWouldBeNoop);
                }
                Ok(Self::Rename {
                    new_name: new_name.as_str().to_owned(),
                })
            }
            DynamicSecretChangeKind::Lifetime {
                default_ttl,
                max_ttl,
            } => Ok(Self::Lifetime {
                default_ttl: default_ttl.wire(),
                max_ttl: max_ttl.map(DynamicSecretTtlSeconds::wire),
            }),
            DynamicSecretChangeKind::ProviderInputs(inputs) => Ok(Self::ProviderInputs { inputs }),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeleteDynamicSecretWire {
    #[serde(skip_serializing)]
    name: DynamicSecretName,
    #[serde(flatten)]
    scope: DynamicSecretScopeWire,
    is_forced: bool,
}

struct ListDynamicSecrets;
impl sealed::Sealed for ListDynamicSecrets {}
impl ObservableReadOperation for ListDynamicSecrets {
    type Query = DynamicSecretScopeWire;
    type Output = Value;

    fn endpoint(_query: &Self::Query) -> Endpoint {
        Endpoint::from_static(ApiVersion::V1, "dynamic-secrets")
    }
}

struct GetDynamicSecret;
impl sealed::Sealed for GetDynamicSecret {}
impl ObservableReadOperation for GetDynamicSecret {
    type Query = DynamicSecretTargetWire;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(ApiVersion::V1, ["dynamic-secrets", query.name.as_str()])
    }
}

struct ListDynamicSecretLeases;
impl sealed::Sealed for ListDynamicSecretLeases {}
impl ObservableReadOperation for ListDynamicSecretLeases {
    type Query = DynamicSecretLeaseListWire;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["dynamic-secrets", query.name.as_str(), "leases"],
        )
    }
}

struct GetDynamicSecretLease;
impl sealed::Sealed for GetDynamicSecretLease {}
impl ObservableReadOperation for GetDynamicSecretLease {
    type Query = DynamicSecretLeaseTargetWire;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["dynamic-secrets", "leases", query.lease_id.as_str()],
        )
    }
}

struct RenewDynamicSecretLease;
impl sealed::Sealed for RenewDynamicSecretLease {}
impl MutationOperation for RenewDynamicSecretLease {
    type Input = RenewDynamicSecretLeaseWire;
    type Output = Value;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "dynamic-secrets",
                "leases",
                input.lease_id.as_str(),
                "renew",
            ],
        )
    }
}

struct RevokeDynamicSecretLease;
impl sealed::Sealed for RevokeDynamicSecretLease {}
impl MutationOperation for RevokeDynamicSecretLease {
    type Input = RevokeDynamicSecretLeaseWire;
    type Output = Value;

    fn method() -> Method {
        Method::DELETE
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["dynamic-secrets", "leases", input.lease_id.as_str()],
        )
    }
}

struct UpdateDynamicSecret;
impl sealed::Sealed for UpdateDynamicSecret {}
impl MutationOperation for UpdateDynamicSecret {
    type Input = UpdateDynamicSecretWire;
    type Output = Value;

    fn method() -> Method {
        Method::PATCH
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(ApiVersion::V1, ["dynamic-secrets", input.name.as_str()])
    }
}

struct DeleteDynamicSecret;
impl sealed::Sealed for DeleteDynamicSecret {}
impl MutationOperation for DeleteDynamicSecret {
    type Input = DeleteDynamicSecretWire;
    type Output = Value;

    fn method() -> Method {
        Method::DELETE
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(ApiVersion::V1, ["dynamic-secrets", input.name.as_str()])
    }
}

impl InfisicalClient {
    /// List one locally bounded page of value-free dynamic-secret configurations.
    ///
    /// Infisical records this discovery in its audit log, so the GET is sent
    /// exactly once and is never replayed after authentication rejection.
    ///
    /// # Errors
    ///
    /// Returns a typed client, response-contract, or pagination error.
    pub async fn list_dynamic_secrets(
        &self,
        scope: &DynamicSecretScope,
        page: PageRequest,
    ) -> Result<Page<Value>, ResourceError> {
        let response = self
            .execute_observable_read::<ListDynamicSecrets>(&scope.into())
            .await?;
        local_page("dynamicSecrets.list", response, "dynamicSecrets", page)
    }

    /// Get one value-free dynamic-secret configuration by exact scoped name.
    ///
    /// # Errors
    ///
    /// Returns a typed client or response-contract error.
    pub async fn get_dynamic_secret(
        &self,
        scope: &DynamicSecretScope,
        name: &DynamicSecretName,
    ) -> Result<Value, ResourceError> {
        let response = self
            .execute_observable_read::<GetDynamicSecret>(&DynamicSecretTargetWire {
                name: name.clone(),
                scope: scope.into(),
            })
            .await?;
        Ok(withhold_credential(response, "/dynamicSecret", "inputs"))
    }

    /// Apply one provider-neutral configuration change by exact scoped name.
    ///
    /// Infisical validates the stored provider connection during this update,
    /// so callers should expect an external provider probe even when only the
    /// name or lifetime policy changes.
    ///
    /// # Errors
    ///
    /// Returns a typed validation, client, or response-contract error. The
    /// mutation is sent once and is never automatically replayed.
    pub async fn update_dynamic_secret(
        &self,
        scope: &DynamicSecretScope,
        name: &DynamicSecretName,
        change: DynamicSecretChange,
    ) -> Result<Value, ResourceError> {
        let data = DynamicSecretChangeWire::from_change(name, change)?;
        let input = UpdateDynamicSecretWire {
            name: name.clone(),
            scope: scope.into(),
            data,
        };
        let response = self.execute_mutation::<UpdateDynamicSecret>(&input).await?;
        Ok(withhold_credential(response, "/dynamicSecret", "inputs"))
    }

    /// Delete one scoped dynamic-secret configuration.
    ///
    /// Ordinary deletion revokes existing leases before removal. Forced deletion
    /// removes Infisical tracking without requiring provider cleanup.
    ///
    /// # Errors
    ///
    /// Returns a typed client, or response-contract error. The
    /// mutation is sent once and is never automatically replayed.
    pub async fn delete_dynamic_secret(
        &self,
        scope: &DynamicSecretScope,
        name: &DynamicSecretName,
        force: bool,
    ) -> Result<Value, ResourceError> {
        let response = self
            .execute_mutation::<DeleteDynamicSecret>(&DeleteDynamicSecretWire {
                name: name.clone(),
                scope: scope.into(),
                is_forced: force,
            })
            .await?;
        Ok(withhold_credential(response, "/dynamicSecret", "inputs"))
    }

    /// List one locally bounded page of value-free leases for a scoped configuration.
    ///
    /// # Errors
    ///
    /// Returns a typed client, response-contract, or pagination error.
    pub async fn list_dynamic_secret_leases(
        &self,
        scope: &DynamicSecretScope,
        name: &DynamicSecretName,
        page: PageRequest,
    ) -> Result<Page<Value>, ResourceError> {
        let response = self
            .execute_observable_read::<ListDynamicSecretLeases>(&DynamicSecretLeaseListWire {
                name: name.clone(),
                scope: scope.into(),
            })
            .await?;
        local_page("dynamicSecretLeases.list", response, "leases", page)
    }

    /// Get one value-free lease and its owning configuration metadata.
    ///
    /// # Errors
    ///
    /// Returns a typed client or response-contract error.
    pub async fn get_dynamic_secret_lease(
        &self,
        scope: &DynamicSecretScope,
        lease_id: &DynamicSecretLeaseId,
    ) -> Result<Value, ResourceError> {
        let response = self
            .execute_observable_read::<GetDynamicSecretLease>(&DynamicSecretLeaseTargetWire {
                lease_id: lease_id.clone(),
                scope: scope.into(),
            })
            .await?;
        Ok(response)
    }

    /// Renew one exact lease for an explicit whole-second lifetime.
    ///
    /// # Errors
    ///
    /// Returns a typed client or response-contract error. The mutation is sent once.
    pub async fn renew_dynamic_secret_lease(
        &self,
        scope: &DynamicSecretScope,
        lease_id: &DynamicSecretLeaseId,
        ttl: DynamicSecretTtlSeconds,
    ) -> Result<Value, ResourceError> {
        let response = self
            .execute_mutation::<RenewDynamicSecretLease>(&RenewDynamicSecretLeaseWire {
                lease_id: lease_id.clone(),
                scope: scope.into(),
                ttl: ttl.wire(),
            })
            .await?;
        Ok(response)
    }

    /// Revoke one exact lease.
    ///
    /// # Errors
    ///
    /// Returns a typed client, or response-contract error. The
    /// mutation is sent once.
    pub async fn revoke_dynamic_secret_lease(
        &self,
        scope: &DynamicSecretScope,
        lease_id: &DynamicSecretLeaseId,
        force: bool,
    ) -> Result<Value, ResourceError> {
        let response = self
            .execute_mutation::<RevokeDynamicSecretLease>(&RevokeDynamicSecretLeaseWire {
                lease_id: lease_id.clone(),
                scope: scope.into(),
                is_forced: force,
            })
            .await?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, header, method, path, query_param},
    };

    use crate::{
        DynamicSecretChange, DynamicSecretInputError, DynamicSecretLeaseId, DynamicSecretName,
        DynamicSecretScope, DynamicSecretTtlSeconds, EnvironmentSlug, InfisicalClient, PageRequest,
        ProjectSlug, ResourceError, SecretPath,
        test_support::{mount_login, settings},
    };

    const CONFIG_ID: &str = "0b30c3c2-6a13-485f-9775-9768d8d2708a";
    const FOLDER_ID: &str = "573a2b87-7f44-4fb4-81ca-851679a7419f";
    const LEASE_ID: &str = "4d40b103-d45a-44ca-a95f-57d7361a4d2a";

    fn scope() -> DynamicSecretScope {
        DynamicSecretScope::new(
            ProjectSlug::new("platform").unwrap(),
            EnvironmentSlug::new("prod").unwrap(),
            SecretPath::new("/database").unwrap(),
        )
    }

    fn dynamic_secret_fixture(name: &str) -> Value {
        json!({
            "id": CONFIG_ID,
            "name": name,
            "version": 1,
            "type": "sql-database",
            "defaultTTL": "3600s",
            "maxTTL": "86400s",
            "folderId": FOLDER_ID,
            "status": null,
            "statusDetails": "connection refused",
            "createdAt": "2026-07-20T12:00:00.000Z",
            "updatedAt": "2026-07-20T12:05:00.000Z",
            "projectGatewayId": null,
            "gatewayId": null,
            "gatewayV2Id": null,
            "gatewayPoolId": null,
            "usernameTemplate": "svc-{{randomUsername}}",
            "metadata": [{ "key": "team", "value": "storage" }],
            "inputs": { "password": "stored-password-canary" }
        })
    }

    /// A list entry, which Infisical sends without the provider inputs.
    fn listed_fixture(name: &str) -> Value {
        let mut secret = dynamic_secret_fixture(name);
        secret.as_object_mut().unwrap().remove("inputs");
        secret
    }

    fn lease_fixture(id: &str) -> Value {
        json!({
            "id": id,
            "version": 1,
            "externalEntityId": "svc-lease-user",
            "expireAt": "2026-07-20T14:00:00.000Z",
            "status": null,
            "statusDetails": "connection refused",
            "dynamicSecretId": CONFIG_ID,
            "createdAt": "2026-07-20T12:00:00.000Z",
            "updatedAt": "2026-07-20T12:05:00.000Z",
            "config": { "namespace": "storage" }
        })
    }

    #[test]
    fn coordinates_and_ttl_enforce_every_boundary() {
        assert!(DynamicSecretName::new("database-user").is_ok());
        assert_eq!(
            DynamicSecretName::new("Database User").unwrap_err(),
            DynamicSecretInputError::InvalidName
        );
        assert_eq!(
            DynamicSecretLeaseId::new("lease/escape").unwrap_err(),
            DynamicSecretInputError::InvalidLeaseId
        );
        assert_eq!(
            DynamicSecretTtlSeconds::new(59).unwrap_err(),
            DynamicSecretInputError::InvalidTtl
        );
        assert!(DynamicSecretTtlSeconds::new(60).is_ok());
        assert!(DynamicSecretTtlSeconds::new(315_576_000).is_ok());
        assert_eq!(
            DynamicSecretTtlSeconds::new(315_576_001).unwrap_err(),
            DynamicSecretInputError::InvalidTtl
        );
        assert_eq!(DynamicSecretTtlSeconds::new(60).unwrap().get(), 60);
        assert_eq!(
            DynamicSecretTtlSeconds::new(315_576_000).unwrap().get(),
            315_576_000
        );
        assert_eq!(
            DynamicSecretChange::lifetime(
                DynamicSecretTtlSeconds::new(7_200).unwrap(),
                Some(DynamicSecretTtlSeconds::new(3_600).unwrap()),
            )
            .unwrap_err(),
            DynamicSecretInputError::InvalidTtlOrder
        );
        assert!(
            DynamicSecretChange::lifetime(
                DynamicSecretTtlSeconds::new(7_200).unwrap(),
                Some(DynamicSecretTtlSeconds::new(7_200).unwrap()),
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn configuration_reads_use_exact_observable_routes_and_keep_the_provider_password_out() {
        let server = MockServer::start().await;
        mount_login(&server, "dynamic-token").await;
        for (route, body) in [
            (
                "/api/v1/dynamic-secrets",
                json!({
                    "dynamicSecrets": [
                        listed_fixture("database-user"),
                        listed_fixture("database-reader")
                    ]
                }),
            ),
            (
                "/api/v1/dynamic-secrets/database-user",
                json!({ "dynamicSecret": dynamic_secret_fixture("database-user") }),
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(route))
                .and(header("authorization", "Bearer dynamic-token"))
                .and(query_param("projectSlug", "platform"))
                .and(query_param("environmentSlug", "prod"))
                .and(query_param("path", "/database"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
        }

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let page = client
            .list_dynamic_secrets(&scope(), PageRequest::new(0, 1).unwrap())
            .await
            .unwrap();
        let exact = client
            .get_dynamic_secret(&scope(), &DynamicSecretName::new("database-user").unwrap())
            .await
            .unwrap();

        assert_eq!(page.items, [listed_fixture("database-user")]);
        assert!(page.next.is_some());
        let mut expected = dynamic_secret_fixture("database-user");
        expected.as_object_mut().unwrap().remove("inputs");
        expected["inputsConfigured"] = json!(true);
        assert_eq!(exact, json!({ "dynamicSecret": expected }));
    }

    #[tokio::test]
    async fn configuration_mutations_use_exact_typed_bodies_and_validate_results() {
        let server = MockServer::start().await;
        mount_login(&server, "dynamic-token").await;

        Mock::given(method("PATCH"))
            .and(path("/api/v1/dynamic-secrets/database-user"))
            .and(header("authorization", "Bearer dynamic-token"))
            .and(body_json(json!({
                "projectSlug": "platform",
                "environmentSlug": "prod",
                "path": "/database",
                "data": { "newName": "database-writer" }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "dynamicSecret": dynamic_secret_fixture("database-writer")
            })))
            .expect(1)
            .mount(&server)
            .await;

        let mut lifetime_response = dynamic_secret_fixture("database-writer");
        lifetime_response["defaultTTL"] = json!("7200s");
        lifetime_response["maxTTL"] = json!("86400s");
        Mock::given(method("PATCH"))
            .and(path("/api/v1/dynamic-secrets/database-writer"))
            .and(header("authorization", "Bearer dynamic-token"))
            .and(body_json(json!({
                "projectSlug": "platform",
                "environmentSlug": "prod",
                "path": "/database",
                "data": {
                    "defaultTTL": "7200s",
                    "maxTTL": "86400s"
                }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "dynamicSecret": lifetime_response
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/api/v1/dynamic-secrets/database-writer"))
            .and(header("authorization", "Bearer dynamic-token"))
            .and(body_json(json!({
                "projectSlug": "platform",
                "environmentSlug": "prod",
                "path": "/database",
                "isForced": true
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "dynamicSecret": dynamic_secret_fixture("database-writer")
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let original = DynamicSecretName::new("database-user").unwrap();
        let renamed = client
            .update_dynamic_secret(
                &scope(),
                &original,
                DynamicSecretChange::rename(DynamicSecretName::new("database-writer").unwrap()),
            )
            .await
            .unwrap();
        let renamed_name = DynamicSecretName::new("database-writer").unwrap();
        let lifetime = client
            .update_dynamic_secret(
                &scope(),
                &renamed_name,
                DynamicSecretChange::lifetime(
                    DynamicSecretTtlSeconds::new(7_200).unwrap(),
                    Some(DynamicSecretTtlSeconds::new(86_400).unwrap()),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let deleted = client
            .delete_dynamic_secret(&scope(), &renamed_name, true)
            .await
            .unwrap();

        assert_eq!(renamed["dynamicSecret"]["name"], "database-writer");
        assert_eq!(lifetime["dynamicSecret"]["defaultTTL"], "7200s");
        assert_eq!(lifetime["dynamicSecret"]["maxTTL"], "86400s");
        assert_eq!(deleted["dynamicSecret"]["name"], "database-writer");
    }

    #[tokio::test]
    async fn configuration_mutation_preconditions_fail_before_authentication() {
        let server = MockServer::start().await;
        let client = InfisicalClient::new(settings(&server)).unwrap();
        let name = DynamicSecretName::new("database-user").unwrap();

        assert_eq!(
            client
                .update_dynamic_secret(&scope(), &name, DynamicSecretChange::rename(name.clone()),)
                .await
                .unwrap_err(),
            ResourceError::DynamicSecretRenameWouldBeNoop
        );
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn lease_reads_and_mutations_use_exact_routes_and_return_whole_records() {
        let server = MockServer::start().await;
        mount_login(&server, "dynamic-token").await;
        Mock::given(method("GET"))
            .and(path("/api/v1/dynamic-secrets/database-user/leases"))
            .and(header("authorization", "Bearer dynamic-token"))
            .and(query_param("projectSlug", "platform"))
            .and(query_param("environmentSlug", "prod"))
            .and(query_param("path", "/database"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "leases": [lease_fixture(LEASE_ID)]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let mut details = lease_fixture(LEASE_ID);
        details["dynamicSecret"] = listed_fixture("database-user");
        let expected_details = json!({ "lease": details.clone() });
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/dynamic-secrets/leases/{LEASE_ID}")))
            .and(header("authorization", "Bearer dynamic-token"))
            .and(query_param("projectSlug", "platform"))
            .and(query_param("environmentSlug", "prod"))
            .and(query_param("path", "/database"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "lease": details })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/dynamic-secrets/leases/{LEASE_ID}/renew"
            )))
            .and(header("authorization", "Bearer dynamic-token"))
            .and(body_json(json!({
                "projectSlug": "platform",
                "environmentSlug": "prod",
                "path": "/database",
                "ttl": "7200s"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "lease": lease_fixture(LEASE_ID)
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!("/api/v1/dynamic-secrets/leases/{LEASE_ID}")))
            .and(header("authorization", "Bearer dynamic-token"))
            .and(body_json(json!({
                "projectSlug": "platform",
                "environmentSlug": "prod",
                "path": "/database",
                "isForced": false
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "lease": lease_fixture(LEASE_ID)
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let name = DynamicSecretName::new("database-user").unwrap();
        let lease_id = DynamicSecretLeaseId::new(LEASE_ID).unwrap();
        let leases = client
            .list_dynamic_secret_leases(&scope(), &name, PageRequest::new(0, 1).unwrap())
            .await
            .unwrap();
        let details = client
            .get_dynamic_secret_lease(&scope(), &lease_id)
            .await
            .unwrap();
        let renewed = client
            .renew_dynamic_secret_lease(
                &scope(),
                &lease_id,
                DynamicSecretTtlSeconds::new(7_200).unwrap(),
            )
            .await
            .unwrap();
        let revoked = client
            .revoke_dynamic_secret_lease(&scope(), &lease_id, false)
            .await
            .unwrap();

        assert_eq!(leases.items, [lease_fixture(LEASE_ID)]);
        assert_eq!(details, expected_details);
        assert_eq!(renewed["lease"], lease_fixture(LEASE_ID));
        assert_eq!(revoked["lease"], lease_fixture(LEASE_ID));
    }
}
