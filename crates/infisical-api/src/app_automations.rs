use reqwest::Method;
use rustls_pki_types::ServerName;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use thiserror::Error;

use crate::{
    EnvironmentSlug, InfisicalClient, MutationOperation, ObservableReadOperation, Page,
    PageRequest, ProjectId, ResourceError, SecretPath, SecretValue,
    client::{ApiVersion, Endpoint, sealed},
    reply::{local_page, require},
    resources::is_uuid,
};

// Infisical's own limits (`secret-sync-schemas.ts`).
const MAX_NAME_BYTES: usize = 256;
const MAX_DESCRIPTION_BYTES: usize = 256;

/// Validation failures for GitHub app-connection and secret-sync inputs.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum AppAutomationInputError {
    /// An app-connection or secret-sync identifier was not a UUID.
    #[error("app-connection and secret-sync identifiers must be UUIDs")]
    InvalidIdentifier,
    /// A resource name was not a canonical Infisical slug.
    #[error(
        "app-connection and secret-sync names must be canonical lowercase slugs of at most 256 bytes"
    )]
    InvalidName,
    /// A description was padded, oversized, or contained control characters.
    #[error("app-connection and secret-sync descriptions must contain at most 256 unpadded bytes")]
    InvalidDescription,
    /// A GitHub credential was empty or exceeded its bound.
    #[error("GitHub credentials must not be empty")]
    InvalidCredential,
    /// A GitHub App installation identifier was invalid.
    #[error("GitHub App installation IDs must be non-empty and have no surrounding whitespace")]
    InvalidInstallationId,
    /// A GitHub Enterprise Server host was not a plain host name or address.
    #[error("GitHub Enterprise Server hosts must be plain host names or IP addresses")]
    InvalidHost,
    /// A gateway reference was not a UUID.
    #[error("app-connection gateway references must be UUIDs")]
    InvalidGatewayReference,
    /// An update did not contain any change.
    #[error("app-connection and secret-sync updates must change at least one field")]
    EmptyChange,
    /// A GitHub secret-sync destination was malformed or incoherent.
    #[error("GitHub secret-sync destination configuration is invalid")]
    InvalidDestination,
    /// Selected repository identifiers were empty, duplicated, zero, or excessive.
    #[error("selected GitHub repository IDs must be unique positive values")]
    InvalidSelectedRepositories,
    /// A secret-sync key schema was malformed or used unsupported placeholders.
    #[error(
        "GitHub sync key schemas must contain exactly one {{secretKey}} placeholder and only documented characters"
    )]
    InvalidKeySchema,
}

/// GitHub authentication method accepted by Infisical v0.160.12.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum GitHubConnectionMethod {
    /// GitHub App installation authorization.
    #[serde(rename = "github-app")]
    GitHubApp,
    /// OAuth authorization-code exchange.
    #[serde(rename = "oauth")]
    OAuth,
    /// Personal access token.
    #[serde(rename = "pat")]
    PersonalAccessToken,
}

impl GitHubConnectionMethod {
    const fn as_str(self) -> &'static str {
        match self {
            Self::GitHubApp => "github-app",
            Self::OAuth => "oauth",
            Self::PersonalAccessToken => "pat",
        }
    }
}

/// GitHub Cloud or an explicitly named GitHub Enterprise Server instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitHubInstance {
    /// GitHub Cloud, optionally with an Enterprise Cloud hostname.
    Cloud {
        /// Optional GitHub Enterprise Cloud hostname.
        host: Option<String>,
    },
    /// One plain GitHub Enterprise Server host without a scheme or path.
    Server(String),
}

/// Locally validated, secret-bearing GitHub connection credentials.
#[derive(Debug)]
pub struct GitHubAppConnectionCredentials {
    kind: GitHubCredentialKind,
}

#[derive(Debug)]
enum GitHubCredentialKind {
    App {
        code: SecretValue,
        installation_id: String,
        instance: GitHubInstance,
    },
    OAuth {
        code: SecretValue,
        instance: GitHubInstance,
    },
    Pat {
        personal_access_token: SecretValue,
        instance: GitHubInstance,
    },
}

impl GitHubAppConnectionCredentials {
    /// Validate GitHub App installation credentials.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed credentials, installation IDs, or hosts.
    pub fn github_app(
        code: SecretValue,
        installation_id: impl Into<String>,
        instance: GitHubInstance,
    ) -> Result<Self, AppAutomationInputError> {
        let installation_id = installation_id.into();
        validate_github_secret(&code)?;
        if !is_unpadded_text(&installation_id) {
            return Err(AppAutomationInputError::InvalidInstallationId);
        }
        validate_github_instance(&instance)?;
        Ok(Self {
            kind: GitHubCredentialKind::App {
                code,
                installation_id,
                instance,
            },
        })
    }

    /// Validate OAuth authorization-code credentials.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty code or malformed server host.
    pub fn oauth(
        code: SecretValue,
        instance: GitHubInstance,
    ) -> Result<Self, AppAutomationInputError> {
        validate_github_secret(&code)?;
        validate_github_instance(&instance)?;
        Ok(Self {
            kind: GitHubCredentialKind::OAuth { code, instance },
        })
    }

    /// Validate personal-access-token credentials.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty token or malformed server host.
    pub fn personal_access_token(
        personal_access_token: SecretValue,
        instance: GitHubInstance,
    ) -> Result<Self, AppAutomationInputError> {
        validate_github_secret(&personal_access_token)?;
        validate_github_instance(&instance)?;
        Ok(Self {
            kind: GitHubCredentialKind::Pat {
                personal_access_token,
                instance,
            },
        })
    }

    fn method(&self) -> GitHubConnectionMethod {
        match self.kind {
            GitHubCredentialKind::App { .. } => GitHubConnectionMethod::GitHubApp,
            GitHubCredentialKind::OAuth { .. } => GitHubConnectionMethod::OAuth,
            GitHubCredentialKind::Pat { .. } => GitHubConnectionMethod::PersonalAccessToken,
        }
    }
}

impl Serialize for GitHubAppConnectionCredentials {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct WireCredentials<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            code: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            personal_access_token: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            installation_id: Option<&'a str>,
            instance_type: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            host: Option<&'a str>,
        }

        let (code, personal_access_token, installation_id, instance) = match &self.kind {
            GitHubCredentialKind::App {
                code,
                installation_id,
                instance,
            } => (
                Some(code.expose_secret()),
                None,
                Some(installation_id.as_str()),
                instance,
            ),
            GitHubCredentialKind::OAuth { code, instance } => {
                (Some(code.expose_secret()), None, None, instance)
            }
            GitHubCredentialKind::Pat {
                personal_access_token,
                instance,
            } => (
                None,
                Some(personal_access_token.expose_secret()),
                None,
                instance,
            ),
        };
        let (instance_type, host) = match instance {
            GitHubInstance::Cloud { host } => ("cloud", host.as_deref()),
            GitHubInstance::Server(host) => ("server", Some(host.as_str())),
        };
        WireCredentials {
            code,
            personal_access_token,
            installation_id,
            instance_type,
            host,
        }
        .serialize(serializer)
    }
}

/// Direct, gateway, or gateway-pool routing for a GitHub connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppConnectionRoute {
    /// Connect directly from Infisical.
    Direct,
    /// Route through one legacy gateway UUID.
    Gateway(String),
    /// Route through one gateway-pool UUID.
    GatewayPool(String),
}

/// Explicit optional-description change for partial updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutomationDescriptionChange {
    /// Leave the current description unchanged.
    Keep,
    /// Clear the current description.
    Clear,
    /// Replace the current description.
    Set(String),
}

/// Complete locally validated GitHub app-connection creation.
#[derive(Debug)]
pub struct GitHubAppConnectionCreation {
    name: String,
    description: Option<String>,
    project_id: Option<ProjectId>,
    credentials: GitHubAppConnectionCredentials,
    route: AppConnectionRoute,
}

impl GitHubAppConnectionCreation {
    /// Assemble one complete GitHub app-connection request.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed names, descriptions, or gateway IDs.
    pub fn new(
        name: impl Into<String>,
        description: Option<String>,
        project_id: Option<ProjectId>,
        credentials: GitHubAppConnectionCredentials,
        route: AppConnectionRoute,
    ) -> Result<Self, AppAutomationInputError> {
        let name = name.into();
        validate_automation_name(&name)?;
        validate_input_description(description.as_deref())?;
        validate_app_connection_route(&route)?;
        Ok(Self {
            name,
            description,
            project_id,
            credentials,
            route,
        })
    }
}

/// Partial, non-empty GitHub app-connection update.
#[derive(Debug)]
pub struct GitHubAppConnectionChange {
    name: Option<String>,
    description: AutomationDescriptionChange,
    credentials: Option<GitHubAppConnectionCredentials>,
    route: Option<AppConnectionRoute>,
}

impl GitHubAppConnectionChange {
    /// Validate one non-empty app-connection update.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed fields or an empty update.
    pub fn new(
        name: Option<String>,
        description: AutomationDescriptionChange,
        credentials: Option<GitHubAppConnectionCredentials>,
        route: Option<AppConnectionRoute>,
    ) -> Result<Self, AppAutomationInputError> {
        if name.is_none()
            && description == AutomationDescriptionChange::Keep
            && credentials.is_none()
            && route.is_none()
        {
            return Err(AppAutomationInputError::EmptyChange);
        }
        if let Some(name) = name.as_deref() {
            validate_automation_name(name)?;
        }
        if let AutomationDescriptionChange::Set(description) = &description {
            validate_input_description(Some(description))?;
        }
        if let Some(route) = route.as_ref() {
            validate_app_connection_route(route)?;
        }
        Ok(Self {
            name,
            description,
            credentials,
            route,
        })
    }
}

/// GitHub organization-secret visibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum GitHubSyncVisibility {
    /// All repositories in the organization.
    All,
    /// All private repositories in the organization.
    Private,
    /// Only the explicitly listed repository IDs.
    Selected,
}

/// Closed GitHub secret-sync destination configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "scope",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum GitHubSecretSyncDestination {
    /// GitHub organization Actions secrets.
    Organization {
        /// GitHub organization login.
        org: String,
        /// Repository visibility selection.
        visibility: GitHubSyncVisibility,
        /// Positive repository IDs, required only for selected visibility.
        #[serde(skip_serializing_if = "Option::is_none")]
        selected_repository_ids: Option<Vec<u64>>,
    },
    /// GitHub repository Actions secrets.
    Repository {
        /// Repository owner login.
        owner: String,
        /// Repository name.
        repo: String,
    },
    /// GitHub repository-environment Actions secrets.
    RepositoryEnvironment {
        /// Repository owner login.
        owner: String,
        /// Repository name.
        repo: String,
        /// GitHub environment name.
        env: String,
    },
}

/// Complete outbound GitHub sync policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GitHubSecretSyncOptions {
    /// Optional key template with exactly one `{{secretKey}}` placeholder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_schema: Option<String>,
    /// Preserve remote keys that disappear from the Infisical source folder.
    #[serde(default)]
    pub disable_secret_deletion: bool,
}

impl GitHubSecretSyncOptions {
    /// Validate one complete GitHub sync policy.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed key templates.
    pub fn new(
        key_schema: Option<String>,
        disable_secret_deletion: bool,
    ) -> Result<Self, AppAutomationInputError> {
        if let Some(key_schema) = key_schema.as_deref() {
            validate_github_key_schema(key_schema)?;
        }
        Ok(Self {
            key_schema,
            disable_secret_deletion,
        })
    }
}

/// Exact source coordinates for a GitHub secret sync.
#[derive(Debug)]
pub struct GitHubSecretSyncSource {
    connection_id: String,
    environment: EnvironmentSlug,
    secret_path: SecretPath,
}

impl GitHubSecretSyncSource {
    /// Assemble validated connection and Infisical source coordinates.
    ///
    /// # Errors
    ///
    /// Returns an error when the connection identifier is not a UUID.
    pub fn new(
        connection_id: impl Into<String>,
        environment: EnvironmentSlug,
        secret_path: SecretPath,
    ) -> Result<Self, AppAutomationInputError> {
        let connection_id = connection_id.into();
        if !is_uuid(&connection_id) {
            return Err(AppAutomationInputError::InvalidIdentifier);
        }
        Ok(Self {
            connection_id,
            environment,
            secret_path,
        })
    }
}

/// Complete locally validated GitHub secret-sync creation.
#[derive(Debug)]
pub struct GitHubSecretSyncCreation {
    name: String,
    description: Option<String>,
    connection_id: String,
    environment: EnvironmentSlug,
    secret_path: SecretPath,
    is_auto_sync_enabled: bool,
    destination: GitHubSecretSyncDestination,
    options: GitHubSecretSyncOptions,
}

impl GitHubSecretSyncCreation {
    /// Assemble one complete GitHub secret-sync request.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed names, identifiers, descriptions, or destination settings.
    pub fn new(
        name: impl Into<String>,
        description: Option<String>,
        source: GitHubSecretSyncSource,
        is_auto_sync_enabled: bool,
        destination: GitHubSecretSyncDestination,
        options: GitHubSecretSyncOptions,
    ) -> Result<Self, AppAutomationInputError> {
        let name = name.into();
        validate_automation_name(&name)?;
        validate_input_description(description.as_deref())?;
        validate_github_destination(&destination)?;
        if let Some(key_schema) = options.key_schema.as_deref() {
            validate_github_key_schema(key_schema)?;
        }
        Ok(Self {
            name,
            description,
            connection_id: source.connection_id,
            environment: source.environment,
            secret_path: source.secret_path,
            is_auto_sync_enabled,
            destination,
            options,
        })
    }
}

/// Partial, non-empty GitHub secret-sync update.
#[derive(Debug)]
pub struct GitHubSecretSyncChange {
    name: Option<String>,
    description: AutomationDescriptionChange,
    connection_id: Option<String>,
    environment: Option<EnvironmentSlug>,
    secret_path: Option<SecretPath>,
    is_auto_sync_enabled: Option<bool>,
    destination: Option<GitHubSecretSyncDestination>,
    options: Option<GitHubSecretSyncOptions>,
}

impl GitHubSecretSyncChange {
    /// Validate one non-empty GitHub secret-sync update.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed fields or an empty update.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: Option<String>,
        description: AutomationDescriptionChange,
        connection_id: Option<String>,
        environment: Option<EnvironmentSlug>,
        secret_path: Option<SecretPath>,
        is_auto_sync_enabled: Option<bool>,
        destination: Option<GitHubSecretSyncDestination>,
        options: Option<GitHubSecretSyncOptions>,
    ) -> Result<Self, AppAutomationInputError> {
        if name.is_none()
            && description == AutomationDescriptionChange::Keep
            && connection_id.is_none()
            && environment.is_none()
            && secret_path.is_none()
            && is_auto_sync_enabled.is_none()
            && destination.is_none()
            && options.is_none()
        {
            return Err(AppAutomationInputError::EmptyChange);
        }
        if let Some(name) = name.as_deref() {
            validate_automation_name(name)?;
        }
        if let AutomationDescriptionChange::Set(description) = &description {
            validate_input_description(Some(description))?;
        }
        if connection_id.as_deref().is_some_and(|id| !is_uuid(id)) {
            return Err(AppAutomationInputError::InvalidIdentifier);
        }
        if let Some(destination) = destination.as_ref() {
            validate_github_destination(destination)?;
        }
        if let Some(key_schema) = options
            .as_ref()
            .and_then(|options| options.key_schema.as_deref())
        {
            validate_github_key_schema(key_schema)?;
        }
        Ok(Self {
            name,
            description,
            connection_id,
            environment,
            secret_path,
            is_auto_sync_enabled,
            destination,
            options,
        })
    }
}

/// UTC schedule used for an automatic secret rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RotationTimeOfDay {
    /// UTC hour from 0 through 23.
    #[schemars(range(min = 0, max = 23))]
    pub hours: u8,
    /// UTC minute from 0 through 59.
    #[schemars(range(min = 0, max = 59))]
    pub minutes: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListAppConnectionsQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    project_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProjectInventoryQuery {
    project_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GitHubAppConnectionTarget {
    #[serde(skip_serializing)]
    connection_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateGitHubAppConnectionWire {
    name: String,
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    project_id: Option<String>,
    method: GitHubConnectionMethod,
    credentials: GitHubAppConnectionCredentials,
    is_platform_managed_credentials: bool,
    is_auto_rotation_enabled: bool,
    gateway_id: Option<String>,
    gateway_pool_id: Option<String>,
}

#[derive(Debug)]
enum NullableUpdate<T> {
    Omitted,
    Null,
    Value(T),
}

impl<T> NullableUpdate<T> {
    const fn is_omitted(&self) -> bool {
        matches!(self, Self::Omitted)
    }
}

impl<T: Serialize> Serialize for NullableUpdate<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Omitted | Self::Null => serializer.serialize_none(),
            Self::Value(value) => value.serialize(serializer),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateGitHubAppConnectionWire {
    #[serde(skip_serializing)]
    connection_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "NullableUpdate::is_omitted")]
    description: NullableUpdate<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credentials: Option<GitHubAppConnectionCredentials>,
    #[serde(skip_serializing_if = "NullableUpdate::is_omitted")]
    gateway_id: NullableUpdate<String>,
    #[serde(skip_serializing_if = "NullableUpdate::is_omitted")]
    gateway_pool_id: NullableUpdate<String>,
}

#[derive(Serialize)]
struct DeleteGitHubAppConnectionWire {
    #[serde(skip_serializing)]
    connection_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GitHubSecretSyncTarget {
    #[serde(skip_serializing)]
    sync_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GitHubSecretSyncOptionsWire {
    initial_sync_behavior: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_schema: Option<String>,
    disable_secret_deletion: bool,
}

impl From<GitHubSecretSyncOptions> for GitHubSecretSyncOptionsWire {
    fn from(options: GitHubSecretSyncOptions) -> Self {
        Self {
            initial_sync_behavior: "overwrite-destination",
            key_schema: options.key_schema,
            disable_secret_deletion: options.disable_secret_deletion,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateGitHubSecretSyncWire {
    name: String,
    description: Option<String>,
    project_id: String,
    connection_id: String,
    environment: String,
    secret_path: String,
    is_auto_sync_enabled: bool,
    destination_config: GitHubSecretSyncDestination,
    sync_options: GitHubSecretSyncOptionsWire,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateGitHubSecretSyncWire {
    #[serde(skip_serializing)]
    sync_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "NullableUpdate::is_omitted")]
    description: NullableUpdate<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connection_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    environment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_auto_sync_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    destination_config: Option<GitHubSecretSyncDestination>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sync_options: Option<GitHubSecretSyncOptionsWire>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeleteGitHubSecretSyncWire {
    #[serde(skip_serializing)]
    sync_id: String,
    #[serde(skip_serializing)]
    remove_secrets: bool,
}

#[derive(Serialize)]
struct GitHubSecretSyncActionWire {
    #[serde(skip_serializing)]
    sync_id: String,
}

struct ListAppConnections;

impl sealed::Sealed for ListAppConnections {}

impl ObservableReadOperation for ListAppConnections {
    type Query = ListAppConnectionsQuery;
    type Output = Value;

    fn endpoint(_: &Self::Query) -> Endpoint {
        Endpoint::from_static(ApiVersion::V1, "app-connections")
    }
}

struct ListSecretSyncs;

impl sealed::Sealed for ListSecretSyncs {}

impl ObservableReadOperation for ListSecretSyncs {
    type Query = ProjectInventoryQuery;
    type Output = Value;

    fn endpoint(_: &Self::Query) -> Endpoint {
        Endpoint::from_static(ApiVersion::V1, "secret-syncs")
    }
}

struct ListSecretRotations;

impl sealed::Sealed for ListSecretRotations {}

impl ObservableReadOperation for ListSecretRotations {
    type Query = ProjectInventoryQuery;
    type Output = Value;

    fn endpoint(_: &Self::Query) -> Endpoint {
        Endpoint::from_static(ApiVersion::V2, "secret-rotations")
    }
}

struct GetGitHubAppConnection;

impl sealed::Sealed for GetGitHubAppConnection {}

impl ObservableReadOperation for GetGitHubAppConnection {
    type Query = GitHubAppConnectionTarget;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["app-connections", "github", query.connection_id.as_str()],
        )
    }
}

struct CreateGitHubAppConnection;

impl sealed::Sealed for CreateGitHubAppConnection {}

impl MutationOperation for CreateGitHubAppConnection {
    type Input = CreateGitHubAppConnectionWire;
    type Output = Value;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(_: &Self::Input) -> Endpoint {
        Endpoint::from_static(ApiVersion::V1, "app-connections/github")
    }
}

struct UpdateGitHubAppConnection;

impl sealed::Sealed for UpdateGitHubAppConnection {}

impl MutationOperation for UpdateGitHubAppConnection {
    type Input = UpdateGitHubAppConnectionWire;
    type Output = Value;

    fn method() -> Method {
        Method::PATCH
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["app-connections", "github", input.connection_id.as_str()],
        )
    }
}

struct DeleteGitHubAppConnection;

impl sealed::Sealed for DeleteGitHubAppConnection {}

impl MutationOperation for DeleteGitHubAppConnection {
    type Input = DeleteGitHubAppConnectionWire;
    type Output = Value;

    fn method() -> Method {
        Method::DELETE
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["app-connections", "github", input.connection_id.as_str()],
        )
    }

    fn sends_json_body() -> bool {
        false
    }
}

struct RotateGitHubAppConnectionCredentials;

impl sealed::Sealed for RotateGitHubAppConnectionCredentials {}

impl MutationOperation for RotateGitHubAppConnectionCredentials {
    type Input = GitHubAppConnectionTarget;
    type Output = Value;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "app-connections",
                "github",
                input.connection_id.as_str(),
                "rotate-credentials",
            ],
        )
    }

    fn sends_json_body() -> bool {
        false
    }
}

struct GetGitHubSecretSync;

impl sealed::Sealed for GetGitHubSecretSync {}

impl ObservableReadOperation for GetGitHubSecretSync {
    type Query = GitHubSecretSyncTarget;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["secret-syncs", "github", query.sync_id.as_str()],
        )
    }
}

struct CreateGitHubSecretSync;

impl sealed::Sealed for CreateGitHubSecretSync {}

impl MutationOperation for CreateGitHubSecretSync {
    type Input = CreateGitHubSecretSyncWire;
    type Output = Value;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(_: &Self::Input) -> Endpoint {
        Endpoint::from_static(ApiVersion::V1, "secret-syncs/github")
    }
}

struct UpdateGitHubSecretSync;

impl sealed::Sealed for UpdateGitHubSecretSync {}

impl MutationOperation for UpdateGitHubSecretSync {
    type Input = UpdateGitHubSecretSyncWire;
    type Output = Value;

    fn method() -> Method {
        Method::PATCH
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["secret-syncs", "github", input.sync_id.as_str()],
        )
    }
}

struct DeleteGitHubSecretSync;

impl sealed::Sealed for DeleteGitHubSecretSync {}

impl MutationOperation for DeleteGitHubSecretSync {
    type Input = DeleteGitHubSecretSyncWire;
    type Output = Value;

    fn method() -> Method {
        Method::DELETE
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["secret-syncs", "github", input.sync_id.as_str()],
        )
    }

    fn query(input: &Self::Input) -> Vec<(&'static str, String)> {
        vec![("removeSecrets", input.remove_secrets.to_string())]
    }

    fn sends_json_body() -> bool {
        false
    }
}

struct RunGitHubSecretSync;

impl sealed::Sealed for RunGitHubSecretSync {}

impl MutationOperation for RunGitHubSecretSync {
    type Input = GitHubSecretSyncActionWire;
    type Output = Value;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "secret-syncs",
                "github",
                input.sync_id.as_str(),
                "sync-secrets",
            ],
        )
    }

    fn sends_json_body() -> bool {
        false
    }
}

struct RemoveGitHubSecretSyncSecrets;

impl sealed::Sealed for RemoveGitHubSecretSyncSecrets {}

impl MutationOperation for RemoveGitHubSecretSyncSecrets {
    type Input = GitHubSecretSyncActionWire;
    type Output = Value;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "secret-syncs",
                "github",
                input.sync_id.as_str(),
                "remove-secrets",
            ],
        )
    }

    fn sends_json_body() -> bool {
        false
    }
}

fn is_unpadded_text(value: &str) -> bool {
    !value.is_empty() && value.trim() == value && !value.chars().any(char::is_control)
}

fn validate_automation_name(value: &str) -> Result<(), AppAutomationInputError> {
    let valid = !value.is_empty()
        && value.len() <= MAX_NAME_BYTES
        && value.split('-').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        });
    if valid {
        Ok(())
    } else {
        Err(AppAutomationInputError::InvalidName)
    }
}

fn validate_input_description(value: Option<&str>) -> Result<(), AppAutomationInputError> {
    if value.is_none_or(|value| {
        crate::resources::text_length(value) <= MAX_DESCRIPTION_BYTES
            && value.trim() == value
            && !value.chars().any(char::is_control)
    }) {
        Ok(())
    } else {
        Err(AppAutomationInputError::InvalidDescription)
    }
}

fn validate_github_secret(value: &SecretValue) -> Result<(), AppAutomationInputError> {
    if value.expose_secret().is_empty() {
        Err(AppAutomationInputError::InvalidCredential)
    } else {
        Ok(())
    }
}

fn github_host_is_valid(value: &str) -> bool {
    !value.is_empty()
        && value.is_ascii()
        && !value.contains('_')
        && ServerName::try_from(value).is_ok()
}

fn validate_github_instance(instance: &GitHubInstance) -> Result<(), AppAutomationInputError> {
    let host = match instance {
        GitHubInstance::Cloud { host } => host.as_deref(),
        GitHubInstance::Server(host) => Some(host.as_str()),
    };
    if host.is_some_and(|host| !github_host_is_valid(host)) {
        Err(AppAutomationInputError::InvalidHost)
    } else {
        Ok(())
    }
}

fn validate_app_connection_route(
    route: &AppConnectionRoute,
) -> Result<(), AppAutomationInputError> {
    if matches!(route, AppConnectionRoute::Gateway(id) | AppConnectionRoute::GatewayPool(id) if !is_uuid(id))
    {
        Err(AppAutomationInputError::InvalidGatewayReference)
    } else {
        Ok(())
    }
}

fn validate_github_destination(
    destination: &GitHubSecretSyncDestination,
) -> Result<(), AppAutomationInputError> {
    let names_valid = match destination {
        GitHubSecretSyncDestination::Organization { org, .. } => is_unpadded_text(org),
        GitHubSecretSyncDestination::Repository { owner, repo }
        | GitHubSecretSyncDestination::RepositoryEnvironment { owner, repo, .. } => {
            is_unpadded_text(owner) && is_unpadded_text(repo)
        }
    };
    if !names_valid
        || matches!(
            destination,
            GitHubSecretSyncDestination::RepositoryEnvironment { env, .. }
                if !is_unpadded_text(env)
        )
    {
        return Err(AppAutomationInputError::InvalidDestination);
    }
    if let GitHubSecretSyncDestination::Organization {
        visibility,
        selected_repository_ids,
        ..
    } = destination
    {
        match (visibility, selected_repository_ids.as_deref()) {
            (GitHubSyncVisibility::Selected, Some(ids)) => {
                if ids.is_empty() || ids.contains(&0) {
                    return Err(AppAutomationInputError::InvalidSelectedRepositories);
                }
                let mut sorted = ids.to_vec();
                sorted.sort_unstable();
                if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
                    return Err(AppAutomationInputError::InvalidSelectedRepositories);
                }
            }
            (GitHubSyncVisibility::Selected, None) => {
                return Err(AppAutomationInputError::InvalidSelectedRepositories);
            }
            (_, Some(ids)) if !ids.is_empty() => {
                return Err(AppAutomationInputError::InvalidSelectedRepositories);
            }
            (_, _) => {}
        }
    }
    Ok(())
}

fn validate_github_key_schema(value: &str) -> Result<(), AppAutomationInputError> {
    if value.is_empty() {
        return Err(AppAutomationInputError::InvalidKeySchema);
    }
    let mut secret_key_count = 0_u8;
    let mut remainder = value;
    while !remainder.is_empty() {
        if let Some(next) = remainder.strip_prefix("{{secretKey}}") {
            secret_key_count = secret_key_count.saturating_add(1);
            remainder = next;
        } else if let Some(next) = remainder.strip_prefix("{{environment}}") {
            remainder = next;
        } else {
            let byte = remainder.as_bytes()[0];
            if !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'/')) {
                return Err(AppAutomationInputError::InvalidKeySchema);
            }
            remainder = &remainder[1..];
        }
    }
    if secret_key_count == 1 {
        Ok(())
    } else {
        Err(AppAutomationInputError::InvalidKeySchema)
    }
}

fn create_route_wire(route: &AppConnectionRoute) -> (Option<String>, Option<String>) {
    match route {
        AppConnectionRoute::Direct => (None, None),
        AppConnectionRoute::Gateway(id) => (Some(id.clone()), None),
        AppConnectionRoute::GatewayPool(id) => (None, Some(id.clone())),
    }
}

fn update_route_wire(
    route: Option<AppConnectionRoute>,
) -> (NullableUpdate<String>, NullableUpdate<String>) {
    match route {
        None => (NullableUpdate::Omitted, NullableUpdate::Omitted),
        Some(AppConnectionRoute::Direct) => (NullableUpdate::Null, NullableUpdate::Null),
        Some(AppConnectionRoute::Gateway(id)) => (NullableUpdate::Value(id), NullableUpdate::Null),
        Some(AppConnectionRoute::GatewayPool(id)) => {
            (NullableUpdate::Null, NullableUpdate::Value(id))
        }
    }
}

fn description_change_wire(change: AutomationDescriptionChange) -> NullableUpdate<String> {
    match change {
        AutomationDescriptionChange::Keep => NullableUpdate::Omitted,
        AutomationDescriptionChange::Clear => NullableUpdate::Null,
        AutomationDescriptionChange::Set(description) => NullableUpdate::Value(description),
    }
}

impl InfisicalClient {
    /// Get one GitHub app connection by exact UUID.
    ///
    /// Infisical records this GET as an audit event, so it is sent exactly once.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_github_app_connection(
        &self,
        connection_id: &str,
    ) -> Result<Value, ResourceError> {
        if !is_uuid(connection_id) {
            return Err(ResourceError::InvalidAppAutomationScope);
        }
        Ok(self
            .execute_observable_read::<GetGitHubAppConnection>(&GitHubAppConnectionTarget {
                connection_id: connection_id.to_owned(),
            })
            .await?)
    }

    /// Create one typed GitHub app connection.
    ///
    /// # Errors
    ///
    /// Returns a typed client or response-contract error. Infisical validates
    /// the supplied provider credential and the mutation is sent exactly once.
    pub async fn create_github_app_connection(
        &self,
        creation: GitHubAppConnectionCreation,
    ) -> Result<Value, ResourceError> {
        let (gateway_id, gateway_pool_id) = create_route_wire(&creation.route);
        let method = creation.credentials.method();
        Ok(self
            .execute_mutation::<CreateGitHubAppConnection>(&CreateGitHubAppConnectionWire {
                name: creation.name,
                description: creation.description,
                project_id: creation
                    .project_id
                    .map(|project_id| project_id.as_str().to_owned()),
                method,
                credentials: creation.credentials,
                is_platform_managed_credentials: false,
                is_auto_rotation_enabled: false,
                gateway_id,
                gateway_pool_id,
            })
            .await?)
    }

    /// Update one GitHub app connection with a non-empty typed change.
    ///
    /// Credential replacement first performs one audited exact read to prove
    /// the immutable stored method. The mutation itself is sent once.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn update_github_app_connection(
        &self,
        connection_id: &str,
        change: GitHubAppConnectionChange,
    ) -> Result<Value, ResourceError> {
        if !is_uuid(connection_id) {
            return Err(ResourceError::InvalidAppAutomationScope);
        }
        if let Some(credentials) = &change.credentials {
            let current = self.get_github_app_connection(connection_id).await?;
            require(
                "appConnections.github.update",
                &current,
                "/appConnection/method",
                credentials.method().as_str(),
            )?;
        }
        let (gateway_id, gateway_pool_id) = update_route_wire(change.route);
        let wire = UpdateGitHubAppConnectionWire {
            connection_id: connection_id.to_owned(),
            name: change.name,
            description: description_change_wire(change.description),
            credentials: change.credentials,
            gateway_id,
            gateway_pool_id,
        };
        Ok(self
            .execute_mutation::<UpdateGitHubAppConnection>(&wire)
            .await?)
    }

    /// Delete one exact GitHub app connection.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn delete_github_app_connection(
        &self,
        connection_id: &str,
    ) -> Result<Value, ResourceError> {
        if !is_uuid(connection_id) {
            return Err(ResourceError::InvalidAppAutomationScope);
        }
        Ok(self
            .execute_mutation::<DeleteGitHubAppConnection>(&DeleteGitHubAppConnectionWire {
                connection_id: connection_id.to_owned(),
            })
            .await?)
    }

    /// Rotate the credentials of one exact GitHub app connection.
    ///
    /// The action is never replayed.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn rotate_github_app_connection_credentials(
        &self,
        connection_id: &str,
    ) -> Result<Value, ResourceError> {
        if !is_uuid(connection_id) {
            return Err(ResourceError::InvalidAppAutomationScope);
        }
        Ok(self
            .execute_mutation::<RotateGitHubAppConnectionCredentials>(&GitHubAppConnectionTarget {
                connection_id: connection_id.to_owned(),
            })
            .await?)
    }

    /// Get one GitHub secret sync by exact UUID and project.
    ///
    /// Infisical records the provider GET as an audit event, so it is sent exactly once.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_github_secret_sync(
        &self,
        project_id: &ProjectId,
        sync_id: &str,
    ) -> Result<Value, ResourceError> {
        if !is_uuid(sync_id) {
            return Err(ResourceError::InvalidAppAutomationScope);
        }
        let reply = self
            .execute_observable_read::<GetGitHubSecretSync>(&GitHubSecretSyncTarget {
                sync_id: sync_id.to_owned(),
            })
            .await?;
        require(
            "secretSyncs.github.get",
            &reply,
            "/secretSync/projectId",
            project_id.as_str(),
        )?;
        Ok(reply)
    }

    /// Create one typed GitHub secret sync and overwrite its destination keys.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn create_github_secret_sync(
        &self,
        project_id: &ProjectId,
        creation: GitHubSecretSyncCreation,
    ) -> Result<Value, ResourceError> {
        Ok(self
            .execute_mutation::<CreateGitHubSecretSync>(&CreateGitHubSecretSyncWire {
                name: creation.name,
                description: creation.description,
                project_id: project_id.as_str().to_owned(),
                connection_id: creation.connection_id,
                environment: creation.environment.as_str().to_owned(),
                secret_path: creation.secret_path.as_str().to_owned(),
                is_auto_sync_enabled: creation.is_auto_sync_enabled,
                destination_config: creation.destination,
                sync_options: creation.options.into(),
            })
            .await?)
    }

    /// Update one exact GitHub secret sync after an audited scope preflight.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn update_github_secret_sync(
        &self,
        project_id: &ProjectId,
        sync_id: &str,
        change: GitHubSecretSyncChange,
    ) -> Result<Value, ResourceError> {
        self.get_github_secret_sync(project_id, sync_id).await?;
        let wire = UpdateGitHubSecretSyncWire {
            sync_id: sync_id.to_owned(),
            name: change.name,
            description: description_change_wire(change.description),
            connection_id: change.connection_id,
            environment: change
                .environment
                .map(|environment| environment.as_str().to_owned()),
            secret_path: change
                .secret_path
                .map(|secret_path| secret_path.as_str().to_owned()),
            is_auto_sync_enabled: change.is_auto_sync_enabled,
            destination_config: change.destination,
            sync_options: change.options.map(Into::into),
        };
        Ok(self
            .execute_mutation::<UpdateGitHubSecretSync>(&wire)
            .await?)
    }

    /// Delete one exact GitHub secret sync, optionally removing destination secrets.
    ///
    /// The provider sync is scope-checked before the single delete attempt.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn delete_github_secret_sync(
        &self,
        project_id: &ProjectId,
        sync_id: &str,
        remove_secrets: bool,
    ) -> Result<Value, ResourceError> {
        self.get_github_secret_sync(project_id, sync_id).await?;
        Ok(self
            .execute_mutation::<DeleteGitHubSecretSync>(&DeleteGitHubSecretSyncWire {
                sync_id: sync_id.to_owned(),
                remove_secrets,
            })
            .await?)
    }

    /// Trigger one manual outbound GitHub secret sync.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn run_github_secret_sync(
        &self,
        project_id: &ProjectId,
        sync_id: &str,
    ) -> Result<Value, ResourceError> {
        self.get_github_secret_sync(project_id, sync_id).await?;
        Ok(self
            .execute_mutation::<RunGitHubSecretSync>(&GitHubSecretSyncActionWire {
                sync_id: sync_id.to_owned(),
            })
            .await?)
    }

    /// Remove previously synchronized GitHub destination secrets.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn remove_github_secret_sync_secrets(
        &self,
        project_id: &ProjectId,
        sync_id: &str,
    ) -> Result<Value, ResourceError> {
        self.get_github_secret_sync(project_id, sync_id).await?;
        Ok(self
            .execute_mutation::<RemoveGitHubSecretSyncSecrets>(&GitHubSecretSyncActionWire {
                sync_id: sync_id.to_owned(),
            })
            .await?)
    }

    /// List a local page of app connections.
    ///
    /// Infisical records this GET as an audit event, so it is sent exactly once.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_app_connections(
        &self,
        project_id: Option<&ProjectId>,
        page: PageRequest,
    ) -> Result<Page<Value>, ResourceError> {
        let reply = self
            .execute_observable_read::<ListAppConnections>(&ListAppConnectionsQuery {
                project_id: project_id.map(|project_id| project_id.as_str().to_owned()),
            })
            .await?;
        local_page("appConnections.list", reply, "appConnections", page)
    }

    /// List a local page of secret syncs.
    ///
    /// Infisical records this GET as an audit event, so it is sent exactly once.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_secret_syncs(
        &self,
        project_id: &ProjectId,
        page: PageRequest,
    ) -> Result<Page<Value>, ResourceError> {
        let reply = self
            .execute_observable_read::<ListSecretSyncs>(&ProjectInventoryQuery {
                project_id: project_id.as_str().to_owned(),
            })
            .await?;
        local_page("secretSyncs.list", reply, "secretSyncs", page)
    }

    /// List a local page of secret rotations.
    ///
    /// Infisical records this GET as an audit event, so it is sent exactly once.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_secret_rotations(
        &self,
        project_id: &ProjectId,
        page: PageRequest,
    ) -> Result<Page<Value>, ResourceError> {
        let reply = self
            .execute_observable_read::<ListSecretRotations>(&ProjectInventoryQuery {
                project_id: project_id.as_str().to_owned(),
            })
            .await?;
        local_page("secretRotations.list", reply, "secretRotations", page)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, header, method, path, query_param},
    };

    use super::{
        AppAutomationInputError, AppConnectionRoute, AutomationDescriptionChange,
        GitHubAppConnectionChange, GitHubAppConnectionCreation, GitHubAppConnectionCredentials,
        GitHubInstance, GitHubSecretSyncChange, GitHubSecretSyncCreation,
        GitHubSecretSyncDestination, GitHubSecretSyncOptions, GitHubSecretSyncSource,
        GitHubSyncVisibility,
    };
    use crate::{
        ApiErrorKind, EnvironmentSlug, InfisicalClient, PageRequest, ProjectId, ResourceError,
        SecretPath, SecretValue,
        test_support::{mount_login, settings},
    };

    const PROJECT_ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const CONNECTION_ID: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const FOLDER_ID: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    const ENVIRONMENT_ID: &str = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
    const SYNC_ID: &str = "11111111-1111-4111-8111-111111111111";
    const GATEWAY_ID: &str = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";

    #[tokio::test]
    async fn inventory_lists_return_every_field_from_the_exact_routes() {
        let server = MockServer::start().await;
        mount_login(&server, "inventory-token").await;
        Mock::given(method("GET"))
            .and(path("/api/v1/app-connections"))
            .and(header("authorization", "Bearer inventory-token"))
            .and(query_param("projectId", PROJECT_ID))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "appConnections": [app_connection_fixture(PROJECT_ID)]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/secret-syncs"))
            .and(header("authorization", "Bearer inventory-token"))
            .and(query_param("projectId", PROJECT_ID))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "secretSyncs": [secret_sync_fixture(PROJECT_ID)]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/secret-rotations"))
            .and(header("authorization", "Bearer inventory-token"))
            .and(query_param("projectId", PROJECT_ID))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "secretRotations": [secret_rotation_fixture(PROJECT_ID)]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let project_id = ProjectId::new(PROJECT_ID).unwrap();
        let page = PageRequest::new(0, 10).unwrap();
        let connections = client
            .list_app_connections(Some(&project_id), page)
            .await
            .unwrap();
        let syncs = client.list_secret_syncs(&project_id, page).await.unwrap();
        let rotations = client
            .list_secret_rotations(&project_id, page)
            .await
            .unwrap();

        assert_eq!(connections.items, [app_connection_fixture(PROJECT_ID)]);
        assert_eq!(syncs.items, [secret_sync_fixture(PROJECT_ID)]);
        assert_eq!(rotations.items, [secret_rotation_fixture(PROJECT_ID)]);
    }

    #[tokio::test]
    async fn observable_inventory_read_is_never_replayed_after_authentication_rejection() {
        let server = MockServer::start().await;
        mount_login(&server, "rejected-token").await;
        Mock::given(method("GET"))
            .and(path("/api/v1/app-connections"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "message": "expired"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let error = InfisicalClient::new(settings(&server))
            .unwrap()
            .list_app_connections(None, PageRequest::new(0, 10).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ResourceError::Client(crate::ClientError::Api(ref failure))
                if failure.kind() == ApiErrorKind::Authentication
        ));
    }

    #[test]
    fn github_inputs_validate_closed_credentials_destinations_and_templates() {
        let credentials = GitHubAppConnectionCredentials::personal_access_token(
            SecretValue::new("github-canary-token"),
            GitHubInstance::Server("github.example.com".to_owned()),
        )
        .unwrap();
        let serialized = serde_json::to_value(&credentials).unwrap();
        assert_eq!(serialized["instanceType"], "server");
        assert_eq!(serialized["host"], "github.example.com");
        assert_eq!(serialized["personalAccessToken"], "github-canary-token");

        assert!(
            GitHubAppConnectionCredentials::oauth(
                SecretValue::new(""),
                GitHubInstance::Cloud { host: None }
            )
            .is_err()
        );
        assert!(
            GitHubAppConnectionCredentials::oauth(
                SecretValue::new("code"),
                GitHubInstance::Server("https://github.example.com/path".to_owned())
            )
            .is_err()
        );
        assert!(
            GitHubSecretSyncOptions::new(Some("{{environment}}/{{secretKey}}".to_owned()), false)
                .is_ok()
        );
        for invalid in [
            "{{environment}}",
            "{{secretKey}}/{{secretKey}}",
            "{{secretKey}}.value",
            "{{unknown}}/{{secretKey}}",
        ] {
            assert!(
                GitHubSecretSyncOptions::new(Some(invalid.to_owned()), false).is_err(),
                "accepted invalid key schema {invalid}"
            );
        }
        assert!(
            super::validate_github_destination(&GitHubSecretSyncDestination::Organization {
                org: "platform".to_owned(),
                visibility: GitHubSyncVisibility::Selected,
                selected_repository_ids: Some(vec![10, 20]),
            })
            .is_ok()
        );
        assert!(
            super::validate_github_destination(&GitHubSecretSyncDestination::Organization {
                org: "platform".to_owned(),
                visibility: GitHubSyncVisibility::Selected,
                selected_repository_ids: Some(vec![10, 10]),
            })
            .is_err()
        );

        let source = || {
            GitHubSecretSyncSource::new(
                CONNECTION_ID,
                EnvironmentSlug::new("prod").unwrap(),
                SecretPath::new("/apps").unwrap(),
            )
            .unwrap()
        };
        let invalid_options = || GitHubSecretSyncOptions {
            key_schema: Some("{{unknown}}".to_owned()),
            disable_secret_deletion: false,
        };
        assert_eq!(
            GitHubSecretSyncCreation::new(
                "github-actions",
                None,
                source(),
                true,
                GitHubSecretSyncDestination::Repository {
                    owner: "platform".to_owned(),
                    repo: "api".to_owned(),
                },
                invalid_options(),
            )
            .unwrap_err(),
            AppAutomationInputError::InvalidKeySchema
        );
        assert_eq!(
            GitHubSecretSyncChange::new(
                None,
                AutomationDescriptionChange::Keep,
                None,
                None,
                None,
                None,
                None,
                Some(invalid_options()),
            )
            .unwrap_err(),
            AppAutomationInputError::InvalidKeySchema
        );
    }

    #[test]
    fn github_credentials_validate_and_serialize_each_closed_variant() {
        let app = GitHubAppConnectionCredentials::github_app(
            SecretValue::new("app-code"),
            "installation-42",
            GitHubInstance::Cloud { host: None },
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&app).unwrap(),
            json!({
                "code": "app-code",
                "installationId": "installation-42",
                "instanceType": "cloud"
            })
        );
        let oauth = GitHubAppConnectionCredentials::oauth(
            SecretValue::new("oauth-code"),
            GitHubInstance::Server("github.example.com".to_owned()),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&oauth).unwrap(),
            json!({
                "code": "oauth-code",
                "instanceType": "server",
                "host": "github.example.com"
            })
        );
        let enterprise_cloud = GitHubAppConnectionCredentials::oauth(
            SecretValue::new("enterprise-cloud-code"),
            GitHubInstance::Cloud {
                host: Some("octocat.ghe.com".to_owned()),
            },
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&enterprise_cloud).unwrap(),
            json!({
                "code": "enterprise-cloud-code",
                "instanceType": "cloud",
                "host": "octocat.ghe.com"
            })
        );
        for installation_id in [
            String::new(),
            " padded".to_owned(),
            "line\nbreak".to_owned(),
        ] {
            assert_eq!(
                GitHubAppConnectionCredentials::github_app(
                    SecretValue::new("app-code"),
                    installation_id,
                    GitHubInstance::Cloud { host: None },
                )
                .unwrap_err(),
                AppAutomationInputError::InvalidInstallationId
            );
        }
    }

    #[test]
    fn github_input_text_and_route_predicates_enforce_each_boundary() {
        for (name, valid) in [
            ("github-primary", true),
            ("", false),
            ("-github", false),
            ("github-", false),
            ("github--primary", false),
            ("GitHub", false),
            ("github_primary", false),
        ] {
            assert_eq!(
                super::validate_automation_name(name).is_ok(),
                valid,
                "{name}"
            );
        }
        assert!(super::validate_automation_name(&"x".repeat(super::MAX_NAME_BYTES)).is_ok());
        assert!(super::validate_automation_name(&"x".repeat(super::MAX_NAME_BYTES + 1)).is_err());

        assert!(super::validate_input_description(None).is_ok());
        assert!(super::validate_input_description(Some("")).is_ok());
        assert!(super::validate_input_description(Some("description")).is_ok());
        assert!(super::validate_input_description(Some(" padded")).is_err());
        assert!(super::validate_input_description(Some("line\nbreak")).is_err());
        assert!(
            super::validate_input_description(Some(&"x".repeat(super::MAX_DESCRIPTION_BYTES + 1)))
                .is_err()
        );

        assert!(super::validate_app_connection_route(&AppConnectionRoute::Direct).is_ok());
        assert!(
            super::validate_app_connection_route(&AppConnectionRoute::Gateway(
                GATEWAY_ID.to_owned()
            ))
            .is_ok()
        );
        for route in [
            AppConnectionRoute::Gateway("not-a-uuid".to_owned()),
            AppConnectionRoute::GatewayPool("not-a-uuid".to_owned()),
        ] {
            assert_eq!(
                super::validate_app_connection_route(&route).unwrap_err(),
                AppAutomationInputError::InvalidGatewayReference
            );
        }
    }

    #[test]
    fn github_destinations_enforce_each_scope_and_selection_invariant() {
        let repository = |owner: &str, repo: &str| GitHubSecretSyncDestination::Repository {
            owner: owner.to_owned(),
            repo: repo.to_owned(),
        };
        let environment = |env: &str| GitHubSecretSyncDestination::RepositoryEnvironment {
            owner: "platform".to_owned(),
            repo: "api".to_owned(),
            env: env.to_owned(),
        };
        assert!(super::validate_github_destination(&repository("platform", "api")).is_ok());
        assert!(super::validate_github_destination(&environment("prod")).is_ok());
        for invalid in [
            repository("", "api"),
            repository("platform", ""),
            repository(" platform", "api"),
            environment(""),
        ] {
            assert_eq!(
                super::validate_github_destination(&invalid).unwrap_err(),
                AppAutomationInputError::InvalidDestination
            );
        }

        let organization = |visibility, ids| GitHubSecretSyncDestination::Organization {
            org: "platform".to_owned(),
            visibility,
            selected_repository_ids: ids,
        };
        for valid in [
            organization(GitHubSyncVisibility::All, None),
            organization(GitHubSyncVisibility::Private, Some(Vec::new())),
            organization(GitHubSyncVisibility::Selected, Some(vec![1, 2])),
        ] {
            assert!(super::validate_github_destination(&valid).is_ok());
        }
        for invalid in [
            organization(GitHubSyncVisibility::All, Some(vec![1])),
            organization(GitHubSyncVisibility::Selected, None),
            organization(GitHubSyncVisibility::Selected, Some(Vec::new())),
            organization(GitHubSyncVisibility::Selected, Some(vec![0])),
            organization(GitHubSyncVisibility::Selected, Some(vec![1, 1])),
        ] {
            assert_eq!(
                super::validate_github_destination(&invalid).unwrap_err(),
                AppAutomationInputError::InvalidSelectedRepositories
            );
        }
    }

    #[test]
    fn github_key_schema_rejects_each_invalid_class() {
        assert!(super::validate_github_key_schema("").is_err());
        for invalid in [
            "{{environment}}",
            "{{secretKey}}/{{secretKey}}",
            "{{secretKey}}.value",
            "{{unknown}}/{{secretKey}}",
        ] {
            assert!(
                super::validate_github_key_schema(invalid).is_err(),
                "{invalid}"
            );
        }
    }

    #[tokio::test]
    async fn github_app_connection_create_and_get_use_typed_contracts() {
        let server = MockServer::start().await;
        mount_login(&server, "github-token").await;
        let create_response = github_connection_fixture(PROJECT_ID);
        Mock::given(method("POST"))
            .and(path("/api/v1/app-connections/github"))
            .and(header("authorization", "Bearer github-token"))
            .and(body_json(json!({
                "name": "github-primary",
                "description": "GitHub connection",
                "projectId": PROJECT_ID,
                "method": "pat",
                "credentials": {
                    "personalAccessToken": "first-pat",
                    "instanceType": "cloud"
                },
                "isPlatformManagedCredentials": false,
                "isAutoRotationEnabled": false,
                "gatewayId": null,
                "gatewayPoolId": null
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "appConnection": create_response
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/app-connections/github/{CONNECTION_ID}"
            )))
            .and(header("authorization", "Bearer github-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "appConnection": github_connection_fixture(PROJECT_ID)
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let project_id = ProjectId::new(PROJECT_ID).unwrap();
        let created = client
            .create_github_app_connection(
                GitHubAppConnectionCreation::new(
                    "github-primary",
                    Some("GitHub connection".to_owned()),
                    Some(project_id),
                    GitHubAppConnectionCredentials::personal_access_token(
                        SecretValue::new("first-pat"),
                        GitHubInstance::Cloud { host: None },
                    )
                    .unwrap(),
                    AppConnectionRoute::Direct,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            created["appConnection"],
            github_connection_fixture(PROJECT_ID)
        );
        let exact = client
            .get_github_app_connection(CONNECTION_ID)
            .await
            .unwrap();
        assert_eq!(exact["appConnection"]["id"], CONNECTION_ID);
    }

    #[tokio::test]
    async fn github_app_connection_update_and_delete_use_exact_typed_routes() {
        let server = MockServer::start().await;
        mount_login(&server, "github-token").await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/app-connections/github/{CONNECTION_ID}"
            )))
            .and(header("authorization", "Bearer github-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "appConnection": github_connection_fixture(PROJECT_ID)
            })))
            .expect(1)
            .mount(&server)
            .await;
        let mut updated = github_connection_fixture(PROJECT_ID);
        updated["description"] = Value::Null;
        updated["gatewayId"] = json!(GATEWAY_ID);
        updated["credentials"] = json!({
            "instanceType": "server",
            "host": "github.example.com"
        });
        Mock::given(method("PATCH"))
            .and(path(format!(
                "/api/v1/app-connections/github/{CONNECTION_ID}"
            )))
            .and(body_json(json!({
                "description": null,
                "credentials": {
                    "personalAccessToken": "replacement-pat",
                    "instanceType": "server",
                    "host": "github.example.com"
                },
                "gatewayId": GATEWAY_ID,
                "gatewayPoolId": null
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "appConnection": updated
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!(
                "/api/v1/app-connections/github/{CONNECTION_ID}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "appConnection": github_connection_fixture(PROJECT_ID)
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client = InfisicalClient::new(settings(&server)).unwrap();
        let updated = client
            .update_github_app_connection(
                CONNECTION_ID,
                GitHubAppConnectionChange::new(
                    None,
                    AutomationDescriptionChange::Clear,
                    Some(
                        GitHubAppConnectionCredentials::personal_access_token(
                            SecretValue::new("replacement-pat"),
                            GitHubInstance::Server("github.example.com".to_owned()),
                        )
                        .unwrap(),
                    ),
                    Some(AppConnectionRoute::Gateway(GATEWAY_ID.to_owned())),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(updated["appConnection"]["gatewayId"], GATEWAY_ID);
        let deleted = client
            .delete_github_app_connection(CONNECTION_ID)
            .await
            .unwrap();
        assert_eq!(deleted["appConnection"]["id"], CONNECTION_ID);
        let requests = server.received_requests().await.unwrap();
        let delete = requests
            .iter()
            .find(|request| request.method.as_str() == "DELETE")
            .unwrap();
        assert_eq!(delete.body, [] as [u8; 0]);
    }

    #[tokio::test]
    async fn github_app_connection_rotation_uses_the_exact_bodyless_route() {
        let server = MockServer::start().await;
        mount_login(&server, "github-token").await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/app-connections/github/{CONNECTION_ID}/rotate-credentials"
            )))
            .and(header("authorization", "Bearer github-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "appConnection": github_connection_fixture(PROJECT_ID)
            })))
            .expect(1)
            .mount(&server)
            .await;

        let rotated = InfisicalClient::new(settings(&server))
            .unwrap()
            .rotate_github_app_connection_credentials(CONNECTION_ID)
            .await
            .unwrap();
        assert_eq!(rotated["appConnection"]["id"], CONNECTION_ID);
        let requests = server.received_requests().await.unwrap();
        let rotation = requests
            .iter()
            .find(|request| request.url.path().ends_with("/rotate-credentials"))
            .unwrap();
        assert_eq!(rotation.body, [] as [u8; 0]);
    }

    #[tokio::test]
    async fn github_sync_create_uses_complete_typed_contract() {
        let server = MockServer::start().await;
        mount_login(&server, "inventory-token").await;
        Mock::given(method("POST"))
            .and(path("/api/v1/secret-syncs/github"))
            .and(body_json(json!({
                "name": "github-actions",
                "description": "CI variables",
                "projectId": PROJECT_ID,
                "connectionId": CONNECTION_ID,
                "environment": "prod",
                "secretPath": "/apps",
                "isAutoSyncEnabled": true,
                "destinationConfig": {
                    "scope": "repository",
                    "owner": "platform",
                    "repo": "api"
                },
                "syncOptions": {
                    "initialSyncBehavior": "overwrite-destination",
                    "keySchema": "{{environment}}/{{secretKey}}",
                    "disableSecretDeletion": false
                }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "secretSync": github_sync_fixture(PROJECT_ID)
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let project_id = ProjectId::new(PROJECT_ID).unwrap();
        let created = client
            .create_github_secret_sync(&project_id, github_sync_creation())
            .await
            .unwrap();
        assert_eq!(created["secretSync"]["id"], SYNC_ID);
    }

    #[tokio::test]
    async fn github_sync_update_validates_exact_scope() {
        let server = MockServer::start().await;
        mount_login(&server, "inventory-token").await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/secret-syncs/github/{SYNC_ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "secretSync": github_sync_fixture(PROJECT_ID)
            })))
            .expect(2)
            .mount(&server)
            .await;
        let mut updated_sync = github_sync_fixture(PROJECT_ID);
        updated_sync["isAutoSyncEnabled"] = json!(false);
        Mock::given(method("PATCH"))
            .and(path(format!("/api/v1/secret-syncs/github/{SYNC_ID}")))
            .and(body_json(json!({ "isAutoSyncEnabled": false })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "secretSync": updated_sync
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let project_id = ProjectId::new(PROJECT_ID).unwrap();
        let updated = client
            .update_github_secret_sync(
                &project_id,
                SYNC_ID,
                GitHubSecretSyncChange::new(
                    None,
                    AutomationDescriptionChange::Keep,
                    None,
                    None,
                    None,
                    Some(false),
                    None,
                    None,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(updated["secretSync"]["isAutoSyncEnabled"], false);
        let other_project = ProjectId::new(CONNECTION_ID).unwrap();
        let refused = client
            .delete_github_secret_sync(&other_project, SYNC_ID, true)
            .await;
        assert!(matches!(refused, Err(ResourceError::Precondition(_))));
    }

    #[tokio::test]
    async fn github_sync_jobs_and_deletion_send_no_json_body() {
        let server = MockServer::start().await;
        mount_login(&server, "inventory-token").await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/secret-syncs/github/{SYNC_ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "secretSync": github_sync_fixture(PROJECT_ID)
            })))
            .expect(3)
            .mount(&server)
            .await;
        for action in ["sync-secrets", "remove-secrets"] {
            Mock::given(method("POST"))
                .and(path(format!(
                    "/api/v1/secret-syncs/github/{SYNC_ID}/{action}"
                )))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "secretSync": github_sync_fixture(PROJECT_ID)
                })))
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("DELETE"))
            .and(path(format!("/api/v1/secret-syncs/github/{SYNC_ID}")))
            .and(query_param("removeSecrets", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "secretSync": github_sync_fixture(PROJECT_ID)
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let project_id = ProjectId::new(PROJECT_ID).unwrap();
        client
            .run_github_secret_sync(&project_id, SYNC_ID)
            .await
            .unwrap();
        client
            .remove_github_secret_sync_secrets(&project_id, SYNC_ID)
            .await
            .unwrap();
        client
            .delete_github_secret_sync(&project_id, SYNC_ID, true)
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        for request in requests.iter().filter(|request| {
            request.url.path().contains("/secret-syncs/github/")
                && matches!(request.method.as_str(), "POST" | "DELETE")
        }) {
            assert!(request.body.is_empty(), "action unexpectedly sent a body");
        }
    }

    fn app_connection_fixture(project_id: &str) -> Value {
        json!({
            "id": CONNECTION_ID,
            "name": "github-primary",
            "description": "GitHub connection",
            "app": "github",
            "method": "access-token",
            "version": 1,
            "orgId": "ffffffff-ffff-4fff-8fff-ffffffffffff",
            "projectId": project_id,
            "createdAt": "2026-07-20T12:00:00.000Z",
            "updatedAt": "2026-07-20T12:00:01.000Z",
            "isPlatformManagedCredentials": false,
            "isAutoRotationEnabled": false,
            "gatewayId": null,
            "gatewayPoolId": null,
            "credentialsHash": "must-not-cross",
            "configuration": { "secret": "must-not-cross" }
        })
    }

    fn github_connection_fixture(project_id: &str) -> Value {
        let mut fixture = app_connection_fixture(project_id);
        fixture["method"] = json!("pat");
        fixture["credentials"] = json!({ "instanceType": "cloud" });
        fixture
    }

    fn secret_sync_fixture(project_id: &str) -> Value {
        json!({
            "id": "11111111-1111-4111-8111-111111111111",
            "name": "github-actions",
            "description": "CI variables",
            "destination": "github",
            "version": 1,
            "projectId": project_id,
            "folderId": FOLDER_ID,
            "connectionId": CONNECTION_ID,
            "connection": { "id": CONNECTION_ID, "name": "github-primary", "app": "github" },
            "environment": { "id": ENVIRONMENT_ID, "name": "Production", "slug": "prod" },
            "folder": { "id": FOLDER_ID, "path": "/apps" },
            "isAutoSyncEnabled": true,
            "syncStatus": "succeeded",
            "lastSyncedAt": "2026-07-20T12:01:00.000Z",
            "importStatus": null,
            "lastImportedAt": null,
            "removeStatus": null,
            "lastRemovedAt": null,
            "createdAt": "2026-07-20T12:00:00.000Z",
            "updatedAt": "2026-07-20T12:01:00.000Z",
            "destinationConfig": { "repository": "must-not-cross" },
            "syncOptions": { "keySchema": "must-not-cross" },
            "lastSyncMessage": "must-not-cross"
        })
    }

    fn github_sync_fixture(project_id: &str) -> Value {
        let mut fixture = secret_sync_fixture(project_id);
        fixture["destinationConfig"] = json!({
            "scope": "repository",
            "owner": "platform",
            "repo": "api"
        });
        fixture["syncOptions"] = json!({
            "initialSyncBehavior": "overwrite-destination",
            "keySchema": "{{environment}}/{{secretKey}}",
            "disableSecretDeletion": false
        });
        fixture
    }

    fn github_sync_creation_for(environment: &str) -> GitHubSecretSyncCreation {
        GitHubSecretSyncCreation::new(
            "github-actions",
            Some("CI variables".to_owned()),
            GitHubSecretSyncSource::new(
                CONNECTION_ID,
                EnvironmentSlug::new(environment).unwrap(),
                SecretPath::new("/apps").unwrap(),
            )
            .unwrap(),
            true,
            GitHubSecretSyncDestination::Repository {
                owner: "platform".to_owned(),
                repo: "api".to_owned(),
            },
            GitHubSecretSyncOptions::new(Some("{{environment}}/{{secretKey}}".to_owned()), false)
                .unwrap(),
        )
        .unwrap()
    }

    fn github_sync_creation() -> GitHubSecretSyncCreation {
        github_sync_creation_for("prod")
    }

    fn secret_rotation_fixture(project_id: &str) -> Value {
        json!({
            "id": "22222222-2222-4222-8222-222222222222",
            "name": "database-password",
            "description": "Database credential rotation",
            "type": "postgres-credentials",
            "projectId": project_id,
            "folderId": FOLDER_ID,
            "connectionId": CONNECTION_ID,
            "connection": { "id": CONNECTION_ID, "name": "postgres-primary", "app": "postgres" },
            "environment": { "id": ENVIRONMENT_ID, "name": "Production", "slug": "prod" },
            "folder": { "id": FOLDER_ID, "path": "/apps" },
            "isAutoRotationEnabled": true,
            "activeIndex": 1,
            "rotationInterval": 30,
            "rotateAtUtc": { "hours": 3, "minutes": 15 },
            "rotationStatus": "success",
            "lastRotationAttemptedAt": "2026-07-20T12:01:00.000Z",
            "lastRotatedAt": "2026-07-20T12:01:00.000Z",
            "nextRotationAt": "2026-08-19T03:15:00.000Z",
            "isLastRotationManual": false,
            "createdAt": "2026-07-20T12:00:00.000Z",
            "updatedAt": "2026-07-20T12:01:00.000Z",
            "parameters": { "username": "must-not-cross" },
            "secretsMapping": { "password": "must-not-cross" },
            "lastRotationMessage": "must-not-cross"
        })
    }
}
