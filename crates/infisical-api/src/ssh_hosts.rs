use std::net::IpAddr;

use reqwest::Method;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::{
    InfisicalClient, MutationOperation, ObservableReadOperation, ResourceError,
    SshCertificateAuthorityId, SshProjectId, SshPublicKey,
    client::{ApiVersion, Endpoint, sealed},
    reply::require,
    ssh_certificate_templates::{valid_host_pattern, valid_user_pattern},
};

// Infisical's own limits (`ssh-host-router.ts`).
const MAX_SSH_ALIAS_BYTES: usize = 64;

/// Input validation failures for SSH hosts and host groups.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum SshHostInputError {
    #[error("SSH host and host-group IDs must be UUIDs")]
    InvalidId,
    #[error("SSH hostnames must be bounded fully qualified domain names")]
    InvalidHostname,
    #[error("SSH host aliases must be empty or lowercase slugs up to 64 bytes")]
    InvalidAlias,
    #[error("SSH host durations must be canonical positive durations")]
    InvalidDuration,
    #[error("SSH host-group names must be lowercase slugs")]
    InvalidGroupName,
    #[error("SSH login mappings must be bounded, unique, and contain valid principals")]
    InvalidLoginMappings,
}

/// A validated SSH host identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct SshHostId(
    #[schemars(regex(
        pattern = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    ))]
    String,
);

impl SshHostId {
    /// Validate a UUID before it reaches an SSH host URL path.
    ///
    /// # Errors
    ///
    /// Returns an error when the value is not a UUID.
    pub fn new(value: impl Into<String>) -> Result<Self, SshHostInputError> {
        let value = value.into();
        if !crate::resources::is_uuid(&value) {
            return Err(SshHostInputError::InvalidId);
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    /// Borrow the canonical identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A validated SSH host-group identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct SshHostGroupId(
    #[schemars(regex(
        pattern = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    ))]
    String,
);

impl SshHostGroupId {
    /// Validate a UUID before it reaches an SSH host-group URL path.
    ///
    /// # Errors
    ///
    /// Returns an error when the value is not a UUID.
    pub fn new(value: impl Into<String>) -> Result<Self, SshHostInputError> {
        let value = value.into();
        if !crate::resources::is_uuid(&value) {
            return Err(SshHostInputError::InvalidId);
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    /// Borrow the canonical identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A canonical positive SSH host lifetime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct SshHostDuration(#[schemars(regex(pattern = r"^[1-9][0-9]*(?:ms|s|m|h|d|w|y)$"))] String);

impl SshHostDuration {
    /// Validate an integer duration using `ms`, `s`, `m`, `h`, `d`, `w`, or `y`.
    ///
    /// # Errors
    ///
    /// Returns an error for zero, malformed, non-canonical, or excessive values.
    pub fn new(value: impl Into<String>) -> Result<Self, SshHostInputError> {
        let value = value.into();
        if host_duration_millis(&value).is_none() {
            return Err(SshHostInputError::InvalidDuration);
        }
        Ok(Self(value))
    }

    /// Borrow the canonical duration.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Bounded principal selectors allowed to use one host login account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SshAllowedPrincipals {
    /// Canonical bounded Infisical usernames.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usernames: Vec<String>,
    /// Canonical bounded Infisical group slugs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

/// One canonical SSH login mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SshLoginMapping {
    /// Bounded operating-system account.
    #[schemars(regex(pattern = r"^[A-Za-z_][A-Za-z0-9_-]{0,31}$"))]
    pub login_user: String,
    /// Bounded users and groups allowed to assume the account.
    pub allowed_principals: SshAllowedPrincipals,
}

impl SshLoginMapping {
    /// Validate and canonicalize one direct login mapping.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsafe login account or malformed principal selectors.
    pub fn new(
        login_user: impl Into<String>,
        usernames: Vec<String>,
        groups: Vec<String>,
    ) -> Result<Self, SshHostInputError> {
        let login_user = login_user.into();
        let allowed_principals = canonical_principals(usernames, groups)?;
        if !valid_user_pattern(&login_user) || login_user == "*" {
            return Err(SshHostInputError::InvalidLoginMappings);
        }
        Ok(Self {
            login_user,
            allowed_principals,
        })
    }
}

/// Complete input for registering an SSH host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshHostCreation {
    hostname: String,
    alias: String,
    user_cert_ttl: SshHostDuration,
    host_cert_ttl: SshHostDuration,
    login_mappings: Vec<SshLoginMapping>,
    user_ssh_ca_id: SshCertificateAuthorityId,
    host_ssh_ca_id: SshCertificateAuthorityId,
}

impl SshHostCreation {
    /// Validate a complete host definition with explicit user and host CAs.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsafe hostname, alias, or login-mapping set.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        hostname: impl Into<String>,
        alias: impl Into<String>,
        user_cert_ttl: SshHostDuration,
        host_cert_ttl: SshHostDuration,
        login_mappings: Vec<SshLoginMapping>,
        user_ssh_ca_id: SshCertificateAuthorityId,
        host_ssh_ca_id: SshCertificateAuthorityId,
    ) -> Result<Self, SshHostInputError> {
        let hostname = hostname.into();
        Ok(Self {
            hostname: validate_hostname(&hostname)?,
            alias: validate_slug(alias.into(), true)?,
            user_cert_ttl,
            host_cert_ttl,
            login_mappings: canonical_mappings(login_mappings)?,
            user_ssh_ca_id,
            host_ssh_ca_id,
        })
    }
}

/// Full replacement of every mutable SSH host field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshHostReplacement {
    hostname: String,
    alias: String,
    user_cert_ttl: SshHostDuration,
    host_cert_ttl: SshHostDuration,
    login_mappings: Vec<SshLoginMapping>,
}

impl SshHostReplacement {
    /// Validate a complete replacement for the host's mutable fields.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsafe hostname, alias, or login-mapping set.
    pub fn new(
        hostname: impl Into<String>,
        alias: impl Into<String>,
        user_cert_ttl: SshHostDuration,
        host_cert_ttl: SshHostDuration,
        login_mappings: Vec<SshLoginMapping>,
    ) -> Result<Self, SshHostInputError> {
        let hostname = hostname.into();
        Ok(Self {
            hostname: validate_hostname(&hostname)?,
            alias: validate_slug(alias.into(), true)?,
            user_cert_ttl,
            host_cert_ttl,
            login_mappings: canonical_mappings(login_mappings)?,
        })
    }
}

/// Complete SSH host-group policy used for creation or replacement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshHostGroupPolicy {
    name: String,
    login_mappings: Vec<SshLoginMapping>,
}

impl SshHostGroupPolicy {
    /// Validate one complete host-group policy.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsafe group name or login-mapping set.
    pub fn new(
        name: impl Into<String>,
        login_mappings: Vec<SshLoginMapping>,
    ) -> Result<Self, SshHostInputError> {
        Ok(Self {
            name: validate_slug(name.into(), false)?,
            login_mappings: canonical_mappings(login_mappings)?,
        })
    }
}

/// Membership filter for one SSH host group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum SshHostGroupMembershipFilter {
    /// Return only current members.
    #[serde(rename = "group-members")]
    Members,
    /// Return only hosts that are not current members.
    #[serde(rename = "non-group-members")]
    NonMembers,
}

fn host_duration_millis(value: &str) -> Option<u64> {
    let digit_count = value.bytes().take_while(u8::is_ascii_digit).count();
    if digit_count == 0 || value.starts_with('0') {
        return None;
    }
    let amount = value[..digit_count].parse::<u64>().ok()?;
    let multiplier = match &value[digit_count..] {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        "w" => 604_800_000,
        "y" => 31_536_000_000,
        _ => return None,
    };
    let millis = amount.checked_mul(multiplier)?;
    Some(millis)
}

fn validate_hostname(value: &str) -> Result<String, SshHostInputError> {
    if value != value.trim()
        || value == "*"
        || value.starts_with("*.")
        || value.parse::<IpAddr>().is_ok()
        || !valid_host_pattern(value)
    {
        return Err(SshHostInputError::InvalidHostname);
    }
    Ok(value.to_ascii_lowercase())
}

fn validate_slug(value: String, allow_empty: bool) -> Result<String, SshHostInputError> {
    let valid = (allow_empty && value.is_empty())
        || (!value.is_empty()
            && value.len() <= MAX_SSH_ALIAS_BYTES
            && value.split('-').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            }));
    if !valid {
        return Err(if allow_empty {
            SshHostInputError::InvalidAlias
        } else {
            SshHostInputError::InvalidGroupName
        });
    }
    Ok(value)
}

fn valid_username(value: &str) -> bool {
    !value.is_empty() && value == value.trim() && !value.chars().any(char::is_control)
}

fn valid_group_name(value: &str) -> bool {
    !value.is_empty()
        && value.split('-').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

fn canonical_principals(
    mut usernames: Vec<String>,
    mut groups: Vec<String>,
) -> Result<SshAllowedPrincipals, SshHostInputError> {
    if usernames.iter().any(|value| !valid_username(value))
        || groups.iter().any(|value| !valid_group_name(value))
    {
        return Err(SshHostInputError::InvalidLoginMappings);
    }
    usernames.sort_unstable();
    groups.sort_unstable();
    if usernames.windows(2).any(|pair| pair[0] == pair[1])
        || groups.windows(2).any(|pair| pair[0] == pair[1])
        || usernames.len() + groups.len() == 0
    {
        return Err(SshHostInputError::InvalidLoginMappings);
    }
    Ok(SshAllowedPrincipals { usernames, groups })
}

fn canonical_mappings(
    mut mappings: Vec<SshLoginMapping>,
) -> Result<Vec<SshLoginMapping>, SshHostInputError> {
    mappings.sort_unstable_by(|left, right| left.login_user.cmp(&right.login_user));
    if mappings
        .windows(2)
        .any(|pair| pair[0].login_user == pair[1].login_user)
    {
        return Err(SshHostInputError::InvalidLoginMappings);
    }
    Ok(mappings)
}

#[derive(Serialize)]
struct ProjectQuery {
    #[serde(skip_serializing)]
    project_id: SshProjectId,
}

#[derive(Serialize)]
struct ExactHostQuery {
    #[serde(skip_serializing)]
    host_id: SshHostId,
}

#[derive(Serialize)]
struct ExactGroupQuery {
    #[serde(skip_serializing)]
    group_id: SshHostGroupId,
}

#[derive(Serialize)]
struct GroupMembersQuery {
    #[serde(skip_serializing)]
    group_id: SshHostGroupId,
    filter: SshHostGroupMembershipFilter,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LoginMappingRequest {
    login_user: String,
    allowed_principals: SshAllowedPrincipals,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateHostRequest {
    project_id: String,
    hostname: String,
    alias: String,
    user_cert_ttl: String,
    host_cert_ttl: String,
    login_mappings: Vec<LoginMappingRequest>,
    user_ssh_ca_id: String,
    host_ssh_ca_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReplaceHostRequest {
    #[serde(skip_serializing)]
    host_id: SshHostId,
    hostname: String,
    alias: String,
    user_cert_ttl: String,
    host_cert_ttl: String,
    login_mappings: Vec<LoginMappingRequest>,
}

#[derive(Serialize)]
struct DeleteHostRequest {
    #[serde(skip_serializing)]
    host_id: SshHostId,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IssueHostCertificateRequest {
    #[serde(skip_serializing)]
    host_id: SshHostId,
    public_key: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateGroupRequest {
    project_id: String,
    name: String,
    login_mappings: Vec<LoginMappingRequest>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReplaceGroupRequest {
    #[serde(skip_serializing)]
    group_id: SshHostGroupId,
    name: String,
    login_mappings: Vec<LoginMappingRequest>,
}

#[derive(Serialize)]
struct DeleteGroupRequest {
    #[serde(skip_serializing)]
    group_id: SshHostGroupId,
}

#[derive(Serialize)]
struct GroupMembershipMutationRequest {
    #[serde(skip_serializing)]
    group_id: SshHostGroupId,
    #[serde(skip_serializing)]
    host_id: SshHostId,
}

struct ListHosts;
impl sealed::Sealed for ListHosts {}
impl ObservableReadOperation for ListHosts {
    type Query = ProjectQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["projects", query.project_id.as_str(), "ssh-hosts"],
        )
    }
}

struct GetHost;
impl sealed::Sealed for GetHost {}
impl ObservableReadOperation for GetHost {
    type Query = ExactHostQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(ApiVersion::V1, ["ssh", "hosts", query.host_id.as_str()])
    }
}

struct GetUserCaPublicKey;
impl sealed::Sealed for GetUserCaPublicKey {}
impl ObservableReadOperation for GetUserCaPublicKey {
    type Query = ExactHostQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["ssh", "hosts", query.host_id.as_str(), "user-ca-public-key"],
        )
    }
}

struct GetHostCaPublicKey;
impl sealed::Sealed for GetHostCaPublicKey {}
impl ObservableReadOperation for GetHostCaPublicKey {
    type Query = ExactHostQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["ssh", "hosts", query.host_id.as_str(), "host-ca-public-key"],
        )
    }
}

struct ListGroups;
impl sealed::Sealed for ListGroups {}
impl ObservableReadOperation for ListGroups {
    type Query = ProjectQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["projects", query.project_id.as_str(), "ssh-host-groups"],
        )
    }
}

struct GetGroup;
impl sealed::Sealed for GetGroup {}
impl ObservableReadOperation for GetGroup {
    type Query = ExactGroupQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["ssh", "host-groups", query.group_id.as_str()],
        )
    }
}

struct ListGroupMembers;
impl sealed::Sealed for ListGroupMembers {}
impl ObservableReadOperation for ListGroupMembers {
    type Query = GroupMembersQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["ssh", "host-groups", query.group_id.as_str(), "hosts"],
        )
    }
}

macro_rules! host_mutation {
    ($name:ident, $input:ty, $method:expr, $segments:expr) => {
        struct $name;
        impl sealed::Sealed for $name {}
        impl MutationOperation for $name {
            type Input = $input;
            type Output = Value;

            fn method() -> Method {
                $method
            }

            fn endpoint(input: &Self::Input) -> Endpoint {
                Endpoint::from_segments(ApiVersion::V1, ($segments)(input))
            }
        }
    };
}

host_mutation!(
    CreateHost,
    CreateHostRequest,
    Method::POST,
    |_input: &CreateHostRequest| vec!["ssh".to_owned(), "hosts".to_owned()]
);
host_mutation!(
    ReplaceHost,
    ReplaceHostRequest,
    Method::PATCH,
    |input: &ReplaceHostRequest| vec![
        "ssh".to_owned(),
        "hosts".to_owned(),
        input.host_id.as_str().to_owned()
    ]
);
host_mutation!(
    DeleteHost,
    DeleteHostRequest,
    Method::DELETE,
    |input: &DeleteHostRequest| vec![
        "ssh".to_owned(),
        "hosts".to_owned(),
        input.host_id.as_str().to_owned()
    ]
);
host_mutation!(
    IssueHostCertificate,
    IssueHostCertificateRequest,
    Method::POST,
    |input: &IssueHostCertificateRequest| vec![
        "ssh".to_owned(),
        "hosts".to_owned(),
        input.host_id.as_str().to_owned(),
        "issue-host-cert".to_owned()
    ]
);
host_mutation!(
    CreateGroup,
    CreateGroupRequest,
    Method::POST,
    |_input: &CreateGroupRequest| vec!["ssh".to_owned(), "host-groups".to_owned()]
);
host_mutation!(
    ReplaceGroup,
    ReplaceGroupRequest,
    Method::PATCH,
    |input: &ReplaceGroupRequest| vec![
        "ssh".to_owned(),
        "host-groups".to_owned(),
        input.group_id.as_str().to_owned()
    ]
);
host_mutation!(
    DeleteGroup,
    DeleteGroupRequest,
    Method::DELETE,
    |input: &DeleteGroupRequest| vec![
        "ssh".to_owned(),
        "host-groups".to_owned(),
        input.group_id.as_str().to_owned()
    ]
);

macro_rules! membership_mutation {
    ($name:ident, $method:expr) => {
        struct $name;
        impl sealed::Sealed for $name {}
        impl MutationOperation for $name {
            type Input = GroupMembershipMutationRequest;
            type Output = Value;

            fn method() -> Method {
                $method
            }

            fn endpoint(input: &Self::Input) -> Endpoint {
                Endpoint::from_segments(
                    ApiVersion::V1,
                    [
                        "ssh",
                        "host-groups",
                        input.group_id.as_str(),
                        "hosts",
                        input.host_id.as_str(),
                    ],
                )
            }

            fn sends_json_body() -> bool {
                false
            }
        }
    };
}

membership_mutation!(AddGroupMember, Method::POST);
membership_mutation!(RemoveGroupMember, Method::DELETE);

fn mapping_requests(mappings: &[SshLoginMapping]) -> Vec<LoginMappingRequest> {
    mappings
        .iter()
        .map(|mapping| LoginMappingRequest {
            login_user: mapping.login_user.clone(),
            allowed_principals: mapping.allowed_principals.clone(),
        })
        .collect()
}

impl InfisicalClient {
    /// List the SSH hosts of one project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    pub async fn list_ssh_hosts(&self, project_id: &SshProjectId) -> Result<Value, ResourceError> {
        Ok(self
            .execute_observable_read::<ListHosts>(&ProjectQuery {
                project_id: project_id.clone(),
            })
            .await?)
    }

    /// Get one SSH host of the stated project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    pub async fn get_ssh_host(
        &self,
        project_id: &SshProjectId,
        host_id: &SshHostId,
    ) -> Result<Value, ResourceError> {
        let reply = self
            .execute_observable_read::<GetHost>(&ExactHostQuery {
                host_id: host_id.clone(),
            })
            .await?;
        require("sshHosts.get", &reply, "/projectId", project_id.as_str())?;
        Ok(reply)
    }

    /// Register one SSH host beneath two explicit active CAs.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    /// The change is sent exactly once.
    pub async fn create_ssh_host(
        &self,
        project_id: &SshProjectId,
        creation: &SshHostCreation,
    ) -> Result<Value, ResourceError> {
        let call = "sshHosts.create";
        self.require_active_ssh_ca(call, project_id, &creation.user_ssh_ca_id)
            .await?;
        if creation.user_ssh_ca_id != creation.host_ssh_ca_id {
            self.require_active_ssh_ca(call, project_id, &creation.host_ssh_ca_id)
                .await?;
        }
        Ok(self
            .execute_mutation::<CreateHost>(&CreateHostRequest {
                project_id: project_id.as_str().to_owned(),
                hostname: creation.hostname.clone(),
                alias: creation.alias.clone(),
                user_cert_ttl: creation.user_cert_ttl.as_str().to_owned(),
                host_cert_ttl: creation.host_cert_ttl.as_str().to_owned(),
                login_mappings: mapping_requests(&creation.login_mappings),
                user_ssh_ca_id: creation.user_ssh_ca_id.as_str().to_owned(),
                host_ssh_ca_id: creation.host_ssh_ca_id.as_str().to_owned(),
            })
            .await?)
    }

    /// Replace every mutable field on one exact SSH host.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    /// The change is sent exactly once.
    pub async fn replace_ssh_host(
        &self,
        project_id: &SshProjectId,
        host_id: &SshHostId,
        replacement: &SshHostReplacement,
    ) -> Result<Value, ResourceError> {
        self.get_ssh_host(project_id, host_id).await?;
        Ok(self
            .execute_mutation::<ReplaceHost>(&ReplaceHostRequest {
                host_id: host_id.clone(),
                hostname: replacement.hostname.clone(),
                alias: replacement.alias.clone(),
                user_cert_ttl: replacement.user_cert_ttl.as_str().to_owned(),
                host_cert_ttl: replacement.host_cert_ttl.as_str().to_owned(),
                login_mappings: mapping_requests(&replacement.login_mappings),
            })
            .await?)
    }

    /// Delete one exact SSH host.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    /// The change is sent exactly once.
    pub async fn delete_ssh_host(
        &self,
        project_id: &SshProjectId,
        host_id: &SshHostId,
    ) -> Result<Value, ResourceError> {
        self.get_ssh_host(project_id, host_id).await?;
        Ok(self
            .execute_mutation::<DeleteHost>(&DeleteHostRequest {
                host_id: host_id.clone(),
            })
            .await?)
    }

    /// Get the public key of the user CA linked to one exact host.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    pub async fn get_ssh_host_user_ca_public_key(
        &self,
        project_id: &SshProjectId,
        host_id: &SshHostId,
    ) -> Result<Value, ResourceError> {
        self.get_ssh_host(project_id, host_id).await?;
        let public_key = self
            .execute_observable_read::<GetUserCaPublicKey>(&ExactHostQuery {
                host_id: host_id.clone(),
            })
            .await?;
        Ok(json!({ "publicKey": public_key }))
    }

    /// Get the public key of the host CA linked to one exact host.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    pub async fn get_ssh_host_host_ca_public_key(
        &self,
        project_id: &SshProjectId,
        host_id: &SshHostId,
    ) -> Result<Value, ResourceError> {
        self.get_ssh_host(project_id, host_id).await?;
        let public_key = self
            .execute_observable_read::<GetHostCaPublicKey>(&ExactHostQuery {
                host_id: host_id.clone(),
            })
            .await?;
        Ok(json!({ "publicKey": public_key }))
    }

    /// Issue a host certificate with the policy of the host.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    /// The change is sent exactly once and is never retried after an ambiguous result.
    pub async fn issue_ssh_host_certificate(
        &self,
        project_id: &SshProjectId,
        host_id: &SshHostId,
        public_key: &SshPublicKey,
    ) -> Result<Value, ResourceError> {
        let call = "sshHosts.hostCertificate.issue";
        let host = self.get_ssh_host(project_id, host_id).await?;
        // Infisical signs for an authority that is not active.
        let ca_id =
            SshCertificateAuthorityId::new(host["hostSshCaId"].as_str().unwrap_or_default())
                .map_err(|error| {
                    ResourceError::Precondition(format!(
                        "{call} needs the host's `hostSshCaId`: {error}, got {}",
                        host["hostSshCaId"]
                    ))
                })?;
        self.require_active_ssh_ca(call, project_id, &ca_id).await?;
        Ok(self
            .execute_mutation::<IssueHostCertificate>(&IssueHostCertificateRequest {
                host_id: host_id.clone(),
                public_key: public_key.as_str().to_owned(),
            })
            .await?)
    }

    /// List the SSH host groups of one project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    pub async fn list_ssh_host_groups(
        &self,
        project_id: &SshProjectId,
    ) -> Result<Value, ResourceError> {
        Ok(self
            .execute_observable_read::<ListGroups>(&ProjectQuery {
                project_id: project_id.clone(),
            })
            .await?)
    }

    /// Get one SSH host group of the stated project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    pub async fn get_ssh_host_group(
        &self,
        project_id: &SshProjectId,
        group_id: &SshHostGroupId,
    ) -> Result<Value, ResourceError> {
        let reply = self
            .execute_observable_read::<GetGroup>(&ExactGroupQuery {
                group_id: group_id.clone(),
            })
            .await?;
        require(
            "sshHostGroups.get",
            &reply,
            "/projectId",
            project_id.as_str(),
        )?;
        Ok(reply)
    }

    /// Create one complete SSH host-group policy.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    /// The change is sent exactly once.
    pub async fn create_ssh_host_group(
        &self,
        project_id: &SshProjectId,
        policy: &SshHostGroupPolicy,
    ) -> Result<Value, ResourceError> {
        Ok(self
            .execute_mutation::<CreateGroup>(&CreateGroupRequest {
                project_id: project_id.as_str().to_owned(),
                name: policy.name.clone(),
                login_mappings: mapping_requests(&policy.login_mappings),
            })
            .await?)
    }

    /// Replace every mutable field on one exact SSH host group.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    /// The change is sent exactly once.
    pub async fn replace_ssh_host_group(
        &self,
        project_id: &SshProjectId,
        group_id: &SshHostGroupId,
        policy: &SshHostGroupPolicy,
    ) -> Result<Value, ResourceError> {
        self.get_ssh_host_group(project_id, group_id).await?;
        Ok(self
            .execute_mutation::<ReplaceGroup>(&ReplaceGroupRequest {
                group_id: group_id.clone(),
                name: policy.name.clone(),
                login_mappings: mapping_requests(&policy.login_mappings),
            })
            .await?)
    }

    /// Delete one exact SSH host group.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    /// The change is sent exactly once.
    pub async fn delete_ssh_host_group(
        &self,
        project_id: &SshProjectId,
        group_id: &SshHostGroupId,
    ) -> Result<Value, ResourceError> {
        self.get_ssh_host_group(project_id, group_id).await?;
        Ok(self
            .execute_mutation::<DeleteGroup>(&DeleteGroupRequest {
                group_id: group_id.clone(),
            })
            .await?)
    }

    /// List the member or non-member hosts of one host group.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    pub async fn list_ssh_host_group_members(
        &self,
        project_id: &SshProjectId,
        group_id: &SshHostGroupId,
        filter: SshHostGroupMembershipFilter,
    ) -> Result<Value, ResourceError> {
        self.get_ssh_host_group(project_id, group_id).await?;
        Ok(self
            .execute_observable_read::<ListGroupMembers>(&GroupMembersQuery {
                group_id: group_id.clone(),
                filter,
            })
            .await?)
    }

    async fn mutate_ssh_host_group_membership<O>(
        &self,
        project_id: &SshProjectId,
        group_id: &SshHostGroupId,
        host_id: &SshHostId,
    ) -> Result<Value, ResourceError>
    where
        O: MutationOperation<Input = GroupMembershipMutationRequest, Output = Value>,
    {
        tokio::try_join!(
            self.get_ssh_host_group(project_id, group_id),
            self.get_ssh_host(project_id, host_id)
        )?;
        Ok(self
            .execute_mutation::<O>(&GroupMembershipMutationRequest {
                group_id: group_id.clone(),
                host_id: host_id.clone(),
            })
            .await?)
    }

    /// Add one exact host to one exact host group.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    /// The change is sent exactly once.
    pub async fn add_ssh_host_group_member(
        &self,
        project_id: &SshProjectId,
        group_id: &SshHostGroupId,
        host_id: &SshHostId,
    ) -> Result<Value, ResourceError> {
        self.mutate_ssh_host_group_membership::<AddGroupMember>(project_id, group_id, host_id)
            .await
    }

    /// Remove one exact host from one exact host group.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated project does not match.
    /// The change is sent exactly once.
    pub async fn remove_ssh_host_group_member(
        &self,
        project_id: &SshProjectId,
        group_id: &SshHostGroupId,
        host_id: &SshHostId,
    ) -> Result<Value, ResourceError> {
        self.mutate_ssh_host_group_membership::<RemoveGroupMember>(project_id, group_id, host_id)
            .await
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
        SshHostCreation, SshHostDuration, SshHostGroupId, SshHostGroupMembershipFilter,
        SshHostGroupPolicy, SshHostId, SshHostInputError, SshLoginMapping, canonical_mappings,
        canonical_principals, validate_hostname,
    };
    use crate::{
        InfisicalClient, SshCertificateAuthorityId, SshProjectId,
        test_support::{mount_login, settings},
    };

    const PROJECT_ID: &str = "11111111-1111-4111-8111-111111111111";
    const HOST_ID: &str = "22222222-2222-4222-8222-222222222222";
    const GROUP_ID: &str = "33333333-3333-4333-8333-333333333333";
    const USER_CA_ID: &str = "44444444-4444-4444-8444-444444444444";
    const HOST_CA_ID: &str = "55555555-5555-4555-8555-555555555555";

    fn public_key() -> &'static str {
        include_str!("../test-fixtures/ssh-ed25519-public-key.txt").trim()
    }

    fn ca_json(id: &str) -> Value {
        json!({
            "ca": {
                "id": id,
                "projectId": PROJECT_ID,
                "friendlyName": format!("ca-{}", &id[..8]),
                "status": "active",
                "keyAlgorithm": "ED25519",
                "keySource": "internal",
                "publicKey": public_key()
            }
        })
    }

    fn host_json(id: &str, hostname: &str) -> Value {
        json!({
            "id": id,
            "projectId": PROJECT_ID,
            "hostname": hostname,
            "alias": null,
            "userCertTtl": "8h",
            "hostCertTtl": "1y",
            "userSshCaId": USER_CA_ID,
            "hostSshCaId": HOST_CA_ID,
            "loginMappings": [
                {
                    "loginUser": "deploy",
                    "allowedPrincipals": {
                        "usernames": ["z@example.com", "a@example.com"]
                    },
                    "source": "host"
                },
                {
                    "loginUser": "ops",
                    "allowedPrincipals": {
                        "groups": ["ops-team"]
                    },
                    "source": "hostGroup"
                }
            ]
        })
    }

    fn group_json() -> Value {
        json!({
            "id": GROUP_ID,
            "projectId": PROJECT_ID,
            "name": "ops-team",
            "loginMappings": [
                {
                    "loginUser": "ops",
                    "allowedPrincipals": {
                        "groups": ["ops-team"]
                    }
                }
            ]
        })
    }

    fn project_id() -> SshProjectId {
        SshProjectId::new(PROJECT_ID).unwrap()
    }

    fn host_id() -> SshHostId {
        SshHostId::new(HOST_ID).unwrap()
    }

    fn group_id() -> SshHostGroupId {
        SshHostGroupId::new(GROUP_ID).unwrap()
    }

    #[test]
    fn host_coordinates_and_durations_are_canonical_and_bounded() {
        for valid in ["host.example.com", "a-b.example.com"] {
            assert_eq!(validate_hostname(valid).unwrap(), valid);
        }
        for invalid in [
            "localhost",
            "*",
            "*.example.com",
            "192.0.2.1",
            " padded.example.com",
        ] {
            assert_eq!(
                validate_hostname(invalid).unwrap_err(),
                SshHostInputError::InvalidHostname
            );
        }
        for valid in ["1ms", "1s", "1m", "8h", "1d", "1w", "1y", "10y"] {
            assert!(SshHostDuration::new(valid).is_ok(), "{valid}");
        }
        for invalid in ["", "0h", "01h", "1month"] {
            assert_eq!(
                SshHostDuration::new(invalid).unwrap_err(),
                SshHostInputError::InvalidDuration,
                "{invalid}"
            );
        }
    }

    #[test]
    fn login_mapping_policy_canonicalizes_and_rejects_ambiguity() {
        let mapping = SshLoginMapping::new(
            "deploy",
            vec!["z@example.com".into(), "a@example.com".into()],
            vec!["ops-team".into()],
        )
        .unwrap();
        assert_eq!(
            mapping.allowed_principals.usernames,
            ["a@example.com", "z@example.com"]
        );
        assert!(
            SshLoginMapping::new("root", vec!["same".into(), "same".into()], Vec::new()).is_err()
        );
        assert!(SshLoginMapping::new("*", vec!["user".into()], Vec::new()).is_err());
        assert!(
            canonical_mappings(vec![
                SshLoginMapping::new("deploy", vec!["one".into()], Vec::new()).unwrap(),
                SshLoginMapping::new("deploy", vec!["two".into()], Vec::new()).unwrap(),
            ])
            .is_err()
        );
        assert!(SshHostGroupPolicy::new("ops-team", vec![mapping]).is_ok());
        assert!(SshHostGroupPolicy::new("Ops Team", Vec::new()).is_err());
    }

    #[test]
    fn login_mapping_cardinality_boundaries_are_enforced() {
        assert!(canonical_principals(Vec::new(), Vec::new()).is_err());
        assert!(
            canonical_principals(vec!["user@example.com".into()], vec!["Ops Team".into()]).is_err()
        );
        assert!(
            canonical_principals(
                vec!["user@example.com".into()],
                vec!["ops-team".into(), "ops-team".into()],
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn host_inventory_is_returned_unchanged() {
        let server = MockServer::start().await;
        mount_login(&server, "ssh-host-test-token").await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/projects/{PROJECT_ID}/ssh-hosts")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "hosts": [
                    host_json("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "z.example.com"),
                    host_json(HOST_ID, "a.example.com")
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let hosts = client.list_ssh_hosts(&project_id()).await.unwrap();

        assert_eq!(
            hosts["hosts"][0],
            host_json("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "z.example.com")
        );
        assert_eq!(hosts["hosts"][1], host_json(HOST_ID, "a.example.com"));
    }

    #[tokio::test]
    async fn host_creation_preflights_explicit_cas_and_returns_the_reply() {
        let server = MockServer::start().await;
        mount_login(&server, "ssh-host-test-token").await;
        for ca_id in [USER_CA_ID, HOST_CA_ID] {
            Mock::given(method("GET"))
                .and(path(format!("/api/v1/ssh/ca/{ca_id}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(ca_json(ca_id)))
                .expect(1)
                .mount(&server)
                .await;
        }
        let expected_body = json!({
            "projectId": PROJECT_ID,
            "hostname": "node.example.com",
            "alias": "",
            "userCertTtl": "8h",
            "hostCertTtl": "1y",
            "loginMappings": [{
                "loginUser": "deploy",
                "allowedPrincipals": {"usernames": ["a@example.com"]}
            }],
            "userSshCaId": USER_CA_ID,
            "hostSshCaId": HOST_CA_ID
        });
        let mut response = host_json(HOST_ID, "node.example.com");
        response["loginMappings"] = json!([{
            "loginUser": "deploy",
            "allowedPrincipals": {"usernames": ["a@example.com"]},
            "source": "host"
        }]);
        Mock::given(method("POST"))
            .and(path("/api/v1/ssh/hosts"))
            .and(body_json(expected_body))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .expect(1)
            .mount(&server)
            .await;

        let creation = SshHostCreation::new(
            "node.example.com",
            "",
            SshHostDuration::new("8h").unwrap(),
            SshHostDuration::new("1y").unwrap(),
            vec![SshLoginMapping::new("deploy", vec!["a@example.com".into()], Vec::new()).unwrap()],
            SshCertificateAuthorityId::new(USER_CA_ID).unwrap(),
            SshCertificateAuthorityId::new(HOST_CA_ID).unwrap(),
        )
        .unwrap();
        let client = InfisicalClient::new(settings(&server)).unwrap();

        let host = client
            .create_ssh_host(&project_id(), &creation)
            .await
            .unwrap();
        assert_eq!(host["id"], HOST_ID);
        assert_eq!(host["hostSshCaId"], HOST_CA_ID);
    }

    #[tokio::test]
    async fn group_membership_replies_are_unchanged_and_changes_are_bodyless() {
        let server = MockServer::start().await;
        mount_login(&server, "ssh-host-test-token").await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/ssh/host-groups/{GROUP_ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(group_json()))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/ssh/hosts/{HOST_ID}")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(host_json(HOST_ID, "node.example.com")),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/ssh/host-groups/{GROUP_ID}/hosts")))
            .and(query_param("filter", "group-members"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "hosts": [{
                    "id": HOST_ID,
                    "hostname": "node.example.com",
                    "alias": null,
                    "isPartOfGroup": true,
                    "joinedGroupAt": "2026-07-23T12:00:00.000Z"
                }],
                "totalCount": 1
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/ssh/host-groups/{GROUP_ID}/hosts/{HOST_ID}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": HOST_ID,
                "projectId": PROJECT_ID,
                "hostname": "node.example.com",
                "alias": null,
                "userCertTtl": "8h",
                "hostCertTtl": "1y",
                "userSshCaId": USER_CA_ID,
                "hostSshCaId": HOST_CA_ID,
                "loginMappings": []
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let members = client
            .list_ssh_host_group_members(
                &project_id(),
                &group_id(),
                SshHostGroupMembershipFilter::Members,
            )
            .await
            .unwrap();
        assert_eq!(members["totalCount"], 1);
        assert_eq!(members["hosts"][0]["isPartOfGroup"], true);

        let changed = client
            .add_ssh_host_group_member(&project_id(), &group_id(), &host_id())
            .await
            .unwrap();
        assert_eq!(changed["userCertTtl"], "8h");

        let requests = server.received_requests().await.unwrap();
        let mutation = requests
            .iter()
            .find(|request| {
                request.method.as_str() == "POST"
                    && request.url.path()
                        == format!("/api/v1/ssh/host-groups/{GROUP_ID}/hosts/{HOST_ID}")
            })
            .unwrap();
        assert_eq!(mutation.body, [] as [u8; 0]);
    }
}
