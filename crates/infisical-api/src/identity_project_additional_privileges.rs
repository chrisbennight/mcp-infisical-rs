use reqwest::Method;
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

use crate::{
    AdditionalPrivilegeId, IdentityId, InfisicalClient, MutationOperation, Page, PageRequest,
    ProjectId, ProjectSlug, ReadOperation, ResourceError, RolePermission,
    client::{ApiVersion, Endpoint, sealed},
    reply::{listed, local_page},
    resources::utc_timestamp_millis,
};

// Infisical's own limits (`identity-project-additional-privilege-router.ts`).
const MAX_ADDITIONAL_PRIVILEGE_SLUG_BYTES: usize = 60;

/// Validation failures for identity project additional-privilege inputs.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum AdditionalPrivilegeInputError {
    /// A slug was outside the canonical subset accepted by Infisical.
    #[error(
        "additional privilege slug must contain 1 to 60 lowercase letters or numbers separated by single hyphens"
    )]
    InvalidSlug,
    /// A temporary duration was zero or beyond the local request bound.
    #[error("temporary privilege duration must be at least 1 second")]
    InvalidDuration,
    /// A start time was not a canonical UTC timestamp at seconds precision.
    #[error("temporary privilege start time must use canonical YYYY-MM-DDTHH:MM:SSZ UTC form")]
    InvalidStartTime,
    /// A permission rule omitted a bounded subject.
    #[error("each additional privilege permission must contain one subject")]
    InvalidPermissionSubject,
    /// A permission rule omitted actions or exceeded the action bound.
    #[error("each additional privilege permission must contain at least one action")]
    InvalidPermissionActions,
}

/// Stable slug for one identity project additional privilege.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct AdditionalPrivilegeSlug(String);

impl AdditionalPrivilegeSlug {
    /// Validate a canonical Infisical additional-privilege slug.
    ///
    /// # Errors
    ///
    /// Returns an error for empty, oversized, padded, or non-canonical text.
    pub fn new(value: impl Into<String>) -> Result<Self, AdditionalPrivilegeInputError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > MAX_ADDITIONAL_PRIVILEGE_SLUG_BYTES
            || value.split('-').any(|segment| {
                segment.is_empty()
                    || !segment
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            })
        {
            return Err(AdditionalPrivilegeInputError::InvalidSlug);
        }
        Ok(Self(value))
    }

    /// Borrow the validated slug.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Canonical UTC start time for a temporary additional privilege.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct AdditionalPrivilegeStartTime(String);

impl AdditionalPrivilegeStartTime {
    /// Validate a UTC timestamp at seconds precision.
    ///
    /// # Errors
    ///
    /// Returns an error unless the timestamp is a real calendar instant in
    /// canonical `YYYY-MM-DDTHH:MM:SSZ` form.
    pub fn new(value: impl Into<String>) -> Result<Self, AdditionalPrivilegeInputError> {
        let value = value.into();
        if !is_canonical_utc_timestamp(&value) {
            return Err(AdditionalPrivilegeInputError::InvalidStartTime);
        }
        Ok(Self(value))
    }

    /// Borrow the validated timestamp.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_canonical_utc_timestamp(value: &str) -> bool {
    value.len() == 20 && utc_timestamp_millis(value).is_some()
}

/// Permanent or scheduled temporary lifetime for an additional privilege.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdditionalPrivilegeLifetime {
    /// The privilege remains active until changed or deleted.
    Permanent,
    /// The privilege begins at one UTC instant and lasts for a bounded duration.
    Temporary {
        /// Positive lifetime in seconds.
        duration_seconds: u32,
        /// Scheduled UTC activation time.
        start_time: AdditionalPrivilegeStartTime,
    },
}

impl AdditionalPrivilegeLifetime {
    /// Construct a bounded scheduled temporary lifetime.
    ///
    /// # Errors
    ///
    /// Returns an error when the duration is zero.
    pub fn temporary(
        duration_seconds: u32,
        start_time: AdditionalPrivilegeStartTime,
    ) -> Result<Self, AdditionalPrivilegeInputError> {
        if duration_seconds == 0 {
            return Err(AdditionalPrivilegeInputError::InvalidDuration);
        }
        Ok(Self::Temporary {
            duration_seconds,
            start_time,
        })
    }
}

/// Complete settings for one new identity project additional privilege.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdditionalPrivilegeCreation {
    slug: Option<AdditionalPrivilegeSlug>,
    permissions: Vec<RolePermission>,
    lifetime: AdditionalPrivilegeLifetime,
}

impl AdditionalPrivilegeCreation {
    /// Validate one creation request before it reaches Infisical.
    ///
    /// Omitting the slug asks Infisical to generate one.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed permission rules.
    pub fn new(
        slug: Option<AdditionalPrivilegeSlug>,
        permissions: Vec<RolePermission>,
        lifetime: AdditionalPrivilegeLifetime,
    ) -> Result<Self, AdditionalPrivilegeInputError> {
        validate_permissions(&permissions)?;
        Ok(Self {
            slug,
            permissions,
            lifetime,
        })
    }
}

/// Complete mutable state for one identity project additional privilege.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdditionalPrivilegeChange {
    slug: AdditionalPrivilegeSlug,
    permissions: Option<Vec<RolePermission>>,
    lifetime: AdditionalPrivilegeLifetime,
}

impl AdditionalPrivilegeChange {
    /// Validate one update request before it reaches Infisical.
    ///
    /// `None` leaves permissions unchanged; `Some([])` removes every permission.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed permission rules.
    pub fn new(
        slug: AdditionalPrivilegeSlug,
        permissions: Option<Vec<RolePermission>>,
        lifetime: AdditionalPrivilegeLifetime,
    ) -> Result<Self, AdditionalPrivilegeInputError> {
        if let Some(permissions) = &permissions {
            validate_permissions(permissions)?;
        }
        Ok(Self {
            slug,
            permissions,
            lifetime,
        })
    }
}

pub(crate) fn validate_permissions(
    permissions: &[RolePermission],
) -> Result<(), AdditionalPrivilegeInputError> {
    for permission in permissions {
        let valid_subject = permission.subject.as_deref().is_some_and(|subject| {
            !subject.is_empty()
                && subject.trim() == subject
                && !subject.chars().any(char::is_control)
        });
        if !valid_subject {
            return Err(AdditionalPrivilegeInputError::InvalidPermissionSubject);
        }
        if permission.action.is_empty()
            || permission.action.iter().any(|action| {
                action.is_empty() || action.trim() != action || action.chars().any(char::is_control)
            })
        {
            return Err(AdditionalPrivilegeInputError::InvalidPermissionActions);
        }
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListPrivilegesQuery {
    identity_id: IdentityId,
    project_id: ProjectId,
}

#[derive(Serialize)]
struct GetPrivilegeQuery {
    #[serde(skip_serializing)]
    privilege_id: AdditionalPrivilegeId,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GetPrivilegeBySlugQuery {
    identity_id: IdentityId,
    project_slug: ProjectSlug,
    #[serde(skip_serializing)]
    privilege_slug: AdditionalPrivilegeSlug,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum LifetimeRequest {
    Permanent(PermanentLifetimeRequest),
    Temporary(TemporaryLifetimeRequest),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct PermanentLifetimeRequest {
    is_temporary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct TemporaryLifetimeRequest {
    is_temporary: bool,
    temporary_mode: TemporaryMode,
    temporary_range: String,
    temporary_access_start_time: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum TemporaryMode {
    Relative,
}

impl From<&AdditionalPrivilegeLifetime> for LifetimeRequest {
    fn from(lifetime: &AdditionalPrivilegeLifetime) -> Self {
        match lifetime {
            AdditionalPrivilegeLifetime::Permanent => Self::Permanent(PermanentLifetimeRequest {
                is_temporary: false,
            }),
            AdditionalPrivilegeLifetime::Temporary {
                duration_seconds,
                start_time,
            } => Self::Temporary(TemporaryLifetimeRequest {
                is_temporary: true,
                temporary_mode: TemporaryMode::Relative,
                temporary_range: format!("{duration_seconds}s"),
                temporary_access_start_time: start_time.as_str().to_owned(),
            }),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreatePrivilegeRequest {
    identity_id: IdentityId,
    project_id: ProjectId,
    #[serde(skip_serializing_if = "Option::is_none")]
    slug: Option<AdditionalPrivilegeSlug>,
    permissions: Vec<RolePermission>,
    #[serde(rename = "type")]
    lifetime: LifetimeRequest,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdatePrivilegeRequest {
    #[serde(skip_serializing)]
    privilege_id: AdditionalPrivilegeId,
    slug: AdditionalPrivilegeSlug,
    #[serde(skip_serializing_if = "Option::is_none")]
    permissions: Option<Vec<RolePermission>>,
    #[serde(rename = "type")]
    lifetime: LifetimeRequest,
}

#[derive(Serialize)]
struct DeletePrivilegeRequest {
    #[serde(skip_serializing)]
    privilege_id: AdditionalPrivilegeId,
}

struct ListPrivileges;
impl sealed::Sealed for ListPrivileges {}
impl ReadOperation for ListPrivileges {
    type Query = ListPrivilegesQuery;
    type Output = Value;

    fn endpoint(_query: &Self::Query) -> Endpoint {
        Endpoint::from_static(ApiVersion::V2, "identity-project-additional-privilege")
    }
}

struct GetPrivilege;
impl sealed::Sealed for GetPrivilege {}
impl ReadOperation for GetPrivilege {
    type Query = GetPrivilegeQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V2,
            [
                "identity-project-additional-privilege",
                query.privilege_id.as_str(),
            ],
        )
    }
}

struct GetPrivilegeBySlug;
impl sealed::Sealed for GetPrivilegeBySlug {}
impl ReadOperation for GetPrivilegeBySlug {
    type Query = GetPrivilegeBySlugQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V2,
            [
                "identity-project-additional-privilege",
                "slug",
                query.privilege_slug.as_str(),
            ],
        )
    }
}

struct CreatePrivilege;
impl sealed::Sealed for CreatePrivilege {}
impl MutationOperation for CreatePrivilege {
    type Input = CreatePrivilegeRequest;
    type Output = Value;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(_input: &Self::Input) -> Endpoint {
        Endpoint::from_static(ApiVersion::V2, "identity-project-additional-privilege")
    }
}

struct UpdatePrivilege;
impl sealed::Sealed for UpdatePrivilege {}
impl MutationOperation for UpdatePrivilege {
    type Input = UpdatePrivilegeRequest;
    type Output = Value;

    fn method() -> Method {
        Method::PATCH
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V2,
            [
                "identity-project-additional-privilege",
                input.privilege_id.as_str(),
            ],
        )
    }
}

struct DeletePrivilege;
impl sealed::Sealed for DeletePrivilege {}
impl MutationOperation for DeletePrivilege {
    type Input = DeletePrivilegeRequest;
    type Output = Value;

    fn method() -> Method {
        Method::DELETE
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V2,
            [
                "identity-project-additional-privilege",
                input.privilege_id.as_str(),
            ],
        )
    }
}

impl InfisicalClient {
    /// Check that Infisical lists the privilege for this identity in this project.
    async fn find_additional_privilege(
        &self,
        call: &str,
        project_id: &ProjectId,
        identity_id: &IdentityId,
        field: &str,
        expected: &str,
    ) -> Result<(), ResourceError> {
        let reply = self
            .execute_read::<ListPrivileges>(&ListPrivilegesQuery {
                identity_id: identity_id.clone(),
                project_id: project_id.clone(),
            })
            .await?;
        listed(call, &reply, "privileges", field, expected).map(drop)
    }

    /// List a locally bounded page of additional privileges for one identity in one project.
    ///
    /// # Errors
    ///
    /// Returns a typed client, scope-validation, or pagination error.
    pub async fn list_identity_project_additional_privileges(
        &self,
        project_id: &ProjectId,
        identity_id: &IdentityId,
        page: PageRequest,
    ) -> Result<Page<Value>, ResourceError> {
        let reply = self
            .execute_read::<ListPrivileges>(&ListPrivilegesQuery {
                identity_id: identity_id.clone(),
                project_id: project_id.clone(),
            })
            .await?;
        local_page(
            "identityProjectAdditionalPrivileges.list",
            reply,
            "privileges",
            page,
        )
    }

    /// Get one additional privilege by exact ID and verify its owning scope.
    ///
    /// # Errors
    ///
    /// Returns a typed client or scope-validation error.
    pub async fn get_identity_project_additional_privilege(
        &self,
        project_id: &ProjectId,
        identity_id: &IdentityId,
        privilege_id: &AdditionalPrivilegeId,
    ) -> Result<Value, ResourceError> {
        self.find_additional_privilege(
            "identityProjectAdditionalPrivileges.get",
            project_id,
            identity_id,
            "id",
            privilege_id.as_str(),
        )
        .await?;
        Ok(self
            .execute_read::<GetPrivilege>(&GetPrivilegeQuery {
                privilege_id: privilege_id.clone(),
            })
            .await?)
    }

    /// Get one additional privilege by exact slug and verify its owning scope.
    ///
    /// # Errors
    ///
    /// Returns a typed client or scope-validation error.
    pub async fn get_identity_project_additional_privilege_by_slug(
        &self,
        project_id: &ProjectId,
        project_slug: &ProjectSlug,
        identity_id: &IdentityId,
        privilege_slug: &AdditionalPrivilegeSlug,
    ) -> Result<Value, ResourceError> {
        self.find_additional_privilege(
            "identityProjectAdditionalPrivileges.getBySlug",
            project_id,
            identity_id,
            "slug",
            privilege_slug.as_str(),
        )
        .await?;
        Ok(self
            .execute_read::<GetPrivilegeBySlug>(&GetPrivilegeBySlugQuery {
                identity_id: identity_id.clone(),
                project_slug: project_slug.clone(),
                privilege_slug: privilege_slug.clone(),
            })
            .await?)
    }

    /// Create one permanent or scheduled temporary additional privilege.
    ///
    /// # Errors
    ///
    /// Returns a typed client or scope-validation error. The mutation is sent once.
    pub async fn create_identity_project_additional_privilege(
        &self,
        project_id: &ProjectId,
        identity_id: &IdentityId,
        creation: AdditionalPrivilegeCreation,
    ) -> Result<Value, ResourceError> {
        Ok(self
            .execute_mutation::<CreatePrivilege>(&CreatePrivilegeRequest {
                identity_id: identity_id.clone(),
                project_id: project_id.clone(),
                slug: creation.slug,
                permissions: creation.permissions,
                lifetime: LifetimeRequest::from(&creation.lifetime),
            })
            .await?)
    }

    /// Replace one privilege's slug and lifetime, optionally replacing all permissions.
    ///
    /// The current privilege is read and scope-validated before the mutation.
    ///
    /// # Errors
    ///
    /// Returns a typed client or scope-validation error. The mutation is sent once.
    pub async fn update_identity_project_additional_privilege(
        &self,
        project_id: &ProjectId,
        identity_id: &IdentityId,
        privilege_id: &AdditionalPrivilegeId,
        change: AdditionalPrivilegeChange,
    ) -> Result<Value, ResourceError> {
        self.find_additional_privilege(
            "identityProjectAdditionalPrivileges.update",
            project_id,
            identity_id,
            "id",
            privilege_id.as_str(),
        )
        .await?;
        Ok(self
            .execute_mutation::<UpdatePrivilege>(&UpdatePrivilegeRequest {
                privilege_id: privilege_id.clone(),
                slug: change.slug,
                permissions: change.permissions,
                lifetime: LifetimeRequest::from(&change.lifetime),
            })
            .await?)
    }

    /// Delete one exact privilege after a scope-validated preflight.
    ///
    /// # Errors
    ///
    /// Returns a typed client, or scope-validation error. The mutation is sent once.
    pub async fn delete_identity_project_additional_privilege(
        &self,
        project_id: &ProjectId,
        identity_id: &IdentityId,
        privilege_id: &AdditionalPrivilegeId,
    ) -> Result<Value, ResourceError> {
        self.find_additional_privilege(
            "identityProjectAdditionalPrivileges.delete",
            project_id,
            identity_id,
            "id",
            privilege_id.as_str(),
        )
        .await?;
        Ok(self
            .execute_mutation::<DeletePrivilege>(&DeletePrivilegeRequest {
                privilege_id: privilege_id.clone(),
            })
            .await?)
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
        AdditionalPrivilegeChange, AdditionalPrivilegeCreation, AdditionalPrivilegeId,
        AdditionalPrivilegeInputError, AdditionalPrivilegeLifetime, AdditionalPrivilegeSlug,
        AdditionalPrivilegeStartTime, IdentityId, InfisicalClient, PageRequest, ProjectId,
        ProjectSlug, RolePermission,
        test_support::{mount_login, settings},
    };

    fn permission(subject: Option<&str>, actions: &[&str]) -> RolePermission {
        RolePermission {
            subject: subject.map(str::to_owned),
            action: actions.iter().map(|action| (*action).to_owned()).collect(),
            conditions: None,
            inverted: false,
        }
    }

    fn serialized_privilege() -> Value {
        serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../testdata/infisical-v0.160.12/identity-project-additional-privilege.json"
        )))
        .unwrap()
    }

    fn summary(id: &str, slug: &str, _project_id: &str, _identity_id: &str) -> Value {
        let mut privilege = serialized_privilege();
        privilege["id"] = json!(id);
        privilege["slug"] = json!(slug);
        privilege.as_object_mut().unwrap().remove("permissions");
        privilege
    }

    fn exact(id: &str, slug: &str, _project_id: &str, _identity_id: &str) -> Value {
        let mut privilege = serialized_privilege();
        privilege["id"] = json!(id);
        privilege["slug"] = json!(slug);
        privilege["permissions"] = json!([{
            "subject": "secrets",
            "action": ["read"],
            "inverted": false
        }]);
        privilege
    }

    fn exact_without_permissions(
        id: &str,
        slug: &str,
        project_id: &str,
        identity_id: &str,
    ) -> Value {
        let mut privilege = exact(id, slug, project_id, identity_id);
        privilege["permissions"] = json!([]);
        privilege
    }

    fn temporary_exact(id: &str, slug: &str, project_id: &str, identity_id: &str) -> Value {
        let mut privilege = exact(id, slug, project_id, identity_id);
        privilege["isTemporary"] = json!(true);
        privilege["temporaryMode"] = json!("relative");
        privilege["temporaryRange"] = json!("3600s");
        privilege["temporaryAccessStartTime"] = json!("2026-07-20T12:00:00.000Z");
        privilege["temporaryAccessEndTime"] = json!("2026-07-20T13:00:00.000Z");
        privilege
    }

    #[test]
    fn inputs_reject_noncanonical_schedules_and_unbounded_permissions() {
        assert_eq!(
            AdditionalPrivilegeSlug::new("Bad Slug").unwrap_err(),
            AdditionalPrivilegeInputError::InvalidSlug
        );
        assert_eq!(
            AdditionalPrivilegeStartTime::new("2025-02-29T12:00:00Z").unwrap_err(),
            AdditionalPrivilegeInputError::InvalidStartTime
        );
        assert!(AdditionalPrivilegeStartTime::new("2024-02-29T12:00:00Z").is_ok());
        for timestamp in [
            "not-a-timestamp",
            "2026-04-31T12:00:00Z",
            "2026-07-20T24:00:00Z",
            "2026-07-20T12:60:00Z",
            "2026-07-20T12:00:60Z",
        ] {
            assert_eq!(
                AdditionalPrivilegeStartTime::new(timestamp).unwrap_err(),
                AdditionalPrivilegeInputError::InvalidStartTime
            );
        }
        let start = AdditionalPrivilegeStartTime::new("2026-07-20T12:00:00Z").unwrap();
        assert_eq!(
            AdditionalPrivilegeLifetime::temporary(0, start).unwrap_err(),
            AdditionalPrivilegeInputError::InvalidDuration
        );
        assert_eq!(
            AdditionalPrivilegeCreation::new(
                None,
                vec![permission(None, &["read"])],
                AdditionalPrivilegeLifetime::Permanent,
            )
            .unwrap_err(),
            AdditionalPrivilegeInputError::InvalidPermissionSubject
        );
        assert_eq!(
            AdditionalPrivilegeChange::new(
                AdditionalPrivilegeSlug::new("auditor").unwrap(),
                Some(vec![permission(Some("secrets"), &[])]),
                AdditionalPrivilegeLifetime::Permanent,
            )
            .unwrap_err(),
            AdditionalPrivilegeInputError::InvalidPermissionActions
        );
        let mut deny_rule = permission(Some("secrets"), &["read"]);
        deny_rule.inverted = true;
        assert!(
            AdditionalPrivilegeCreation::new(
                None,
                vec![deny_rule],
                AdditionalPrivilegeLifetime::Permanent,
            )
            .is_ok()
        );
    }

    #[test]
    fn schedules_validate_every_canonical_component_and_calendar_branch() {
        for separator in [4, 7, 10, 13, 16, 19] {
            let mut timestamp = b"2026-07-20T12:00:00Z".to_vec();
            timestamp[separator] = b'X';
            assert_eq!(
                AdditionalPrivilegeStartTime::new(String::from_utf8(timestamp).unwrap())
                    .unwrap_err(),
                AdditionalPrivilegeInputError::InvalidStartTime
            );
        }

        for timestamp in [
            "2026-02-28T12:00:00Z",
            "2026-04-30T12:00:00Z",
            "2026-06-30T12:00:00Z",
            "2026-09-30T12:00:00Z",
            "2026-11-30T12:00:00Z",
        ] {
            assert!(AdditionalPrivilegeStartTime::new(timestamp).is_ok());
        }
    }

    #[test]
    fn timestamp_millis_preserves_calendar_and_clock_deltas() {
        const SECOND: i64 = 1_000;
        const MINUTE: i64 = 60 * SECOND;
        const HOUR: i64 = 60 * MINUTE;
        const DAY: i64 = 24 * HOUR;

        assert_eq!(
            super::utc_timestamp_millis("0001-01-01T00:00:00.000Z"),
            Some(0)
        );
        assert_eq!(
            super::utc_timestamp_millis("1970-01-01T00:00:00.000Z"),
            Some(62_135_596_800_000)
        );
        for (start, end, elapsed) in [
            ("0001-01-01T00:00:00.000Z", "0001-01-01T00:00:00.001Z", 1),
            (
                "2026-07-20T12:00:00.000Z",
                "2026-07-20T12:00:01.000Z",
                SECOND,
            ),
            (
                "2026-07-20T12:00:00.000Z",
                "2026-07-20T12:01:00.000Z",
                MINUTE,
            ),
            ("2026-07-20T12:00:00.000Z", "2026-07-20T13:00:00.000Z", HOUR),
            ("2026-07-20T00:00:00.000Z", "2026-07-21T00:00:00.000Z", DAY),
            (
                "2025-01-01T00:00:00.000Z",
                "2025-02-01T00:00:00.000Z",
                31 * DAY,
            ),
            (
                "2025-01-01T00:00:00.000Z",
                "2025-03-01T00:00:00.000Z",
                59 * DAY,
            ),
            (
                "2024-01-01T00:00:00.000Z",
                "2024-03-01T00:00:00.000Z",
                60 * DAY,
            ),
            ("2024-01-31T00:00:00.000Z", "2024-02-01T00:00:00.000Z", DAY),
            ("2025-02-28T00:00:00.000Z", "2025-03-01T00:00:00.000Z", DAY),
            (
                "2024-02-28T00:00:00.000Z",
                "2024-03-01T00:00:00.000Z",
                2 * DAY,
            ),
            (
                "1899-03-01T00:00:00.000Z",
                "1900-03-01T00:00:00.000Z",
                365 * DAY,
            ),
            (
                "1999-03-01T00:00:00.000Z",
                "2000-03-01T00:00:00.000Z",
                366 * DAY,
            ),
            (
                "2024-03-01T00:00:00.000Z",
                "2025-03-01T00:00:00.000Z",
                365 * DAY,
            ),
        ] {
            let start = super::utc_timestamp_millis(start).unwrap();
            let end = super::utc_timestamp_millis(end).unwrap();
            assert_eq!(end - start, elapsed);
        }
        assert!(super::utc_timestamp_millis("2026-12-31T23:59:59.999Z").is_some());
    }

    #[test]
    fn permission_subjects_are_checked() {
        for subject in [
            String::new(),
            " padded".to_owned(),
            "control\u{7}".to_owned(),
        ] {
            let rule = permission(Some(&subject), &["read"]);
            assert_eq!(
                AdditionalPrivilegeCreation::new(
                    None,
                    vec![rule],
                    AdditionalPrivilegeLifetime::Permanent,
                )
                .unwrap_err(),
                AdditionalPrivilegeInputError::InvalidPermissionSubject
            );
        }
    }

    #[test]
    fn permission_actions_are_checked() {
        let valid_rule = permission(Some("secrets"), &["read"]);

        let mut no_actions = valid_rule.clone();
        no_actions.action = Vec::new();
        assert_eq!(
            AdditionalPrivilegeCreation::new(
                None,
                vec![no_actions],
                AdditionalPrivilegeLifetime::Permanent,
            )
            .unwrap_err(),
            AdditionalPrivilegeInputError::InvalidPermissionActions
        );
        for action in [
            String::new(),
            " padded".to_owned(),
            "control\u{7}".to_owned(),
        ] {
            let mut rule = valid_rule.clone();
            rule.action = vec![action];
            assert_eq!(
                AdditionalPrivilegeCreation::new(
                    None,
                    vec![rule],
                    AdditionalPrivilegeLifetime::Permanent,
                )
                .unwrap_err(),
                AdditionalPrivilegeInputError::InvalidPermissionActions
            );
        }
    }

    #[tokio::test]
    async fn list_and_exact_reads_use_the_scoped_v2_contracts() {
        let server = MockServer::start().await;
        mount_login(&server, "privilege-read-token").await;
        Mock::given(method("GET"))
            .and(path("/api/v2/identity-project-additional-privilege"))
            .and(query_param("projectId", "project-1"))
            .and(query_param("identityId", "identity-1"))
            .and(header("authorization", "Bearer privilege-read-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "privileges": [
                    summary("privilege-1", "auditor", "project-1", "identity-1"),
                    summary("privilege-2", "operator", "project-1", "identity-1")
                ]
            })))
            .expect(3)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/api/v2/identity-project-additional-privilege/privilege-1",
            ))
            .and(header("authorization", "Bearer privilege-read-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "privilege": exact("privilege-1", "auditor", "project-1", "identity-1")
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/api/v2/identity-project-additional-privilege/slug/auditor",
            ))
            .and(query_param("projectSlug", "payments"))
            .and(query_param("identityId", "identity-1"))
            .and(header("authorization", "Bearer privilege-read-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "privilege": exact("privilege-1", "auditor", "project-1", "identity-1")
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let project_id = ProjectId::new("project-1").unwrap();
        let identity_id = IdentityId::new("identity-1").unwrap();
        let privilege_id = AdditionalPrivilegeId::new("privilege-1").unwrap();
        let slug = AdditionalPrivilegeSlug::new("auditor").unwrap();
        let page = client
            .list_identity_project_additional_privileges(
                &project_id,
                &identity_id,
                PageRequest::new(1, 1).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(page.items[0]["slug"], "operator");
        assert_eq!(page.total, Some(2));
        let by_id = client
            .get_identity_project_additional_privilege(&project_id, &identity_id, &privilege_id)
            .await
            .unwrap();
        let expected = json!({
            "privilege": exact("privilege-1", "auditor", "project-1", "identity-1")
        });
        assert_eq!(by_id, expected);
        let by_slug = client
            .get_identity_project_additional_privilege_by_slug(
                &project_id,
                &ProjectSlug::new("payments").unwrap(),
                &identity_id,
                &slug,
            )
            .await
            .unwrap();
        assert_eq!(by_slug, expected);
    }

    #[tokio::test]
    async fn creates_permanent_and_temporary_privileges_once() {
        let server = MockServer::start().await;
        mount_login(&server, "privilege-create-token").await;
        let permission_body = json!([{
            "subject": "secrets",
            "action": ["read"],
            "inverted": false
        }]);
        for (body, slug, response) in [
            (
                json!({
                    "projectId": "project-1",
                    "identityId": "identity-1",
                    "slug": "auditor",
                    "permissions": permission_body,
                    "type": { "isTemporary": false }
                }),
                "auditor",
                exact("privilege-1", "auditor", "project-1", "identity-1"),
            ),
            (
                json!({
                    "projectId": "project-1",
                    "identityId": "identity-1",
                    "slug": "temporary-auditor",
                    "permissions": permission_body,
                    "type": {
                        "isTemporary": true,
                        "temporaryMode": "relative",
                        "temporaryRange": "3600s",
                        "temporaryAccessStartTime": "2026-07-20T12:00:00Z"
                    }
                }),
                "temporary-auditor",
                temporary_exact(
                    "privilege-2",
                    "temporary-auditor",
                    "project-1",
                    "identity-1",
                ),
            ),
        ] {
            Mock::given(method("POST"))
                .and(path("/api/v2/identity-project-additional-privilege"))
                .and(header("authorization", "Bearer privilege-create-token"))
                .and(body_json(body))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "privilege": response
                })))
                .expect(1)
                .mount(&server)
                .await;
            assert_ne!(slug, "");
        }

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let project_id = ProjectId::new("project-1").unwrap();
        let identity_id = IdentityId::new("identity-1").unwrap();
        let rules = vec![permission(Some("secrets"), &["read"])];
        client
            .create_identity_project_additional_privilege(
                &project_id,
                &identity_id,
                AdditionalPrivilegeCreation::new(
                    Some(AdditionalPrivilegeSlug::new("auditor").unwrap()),
                    rules.clone(),
                    AdditionalPrivilegeLifetime::Permanent,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let lifetime = AdditionalPrivilegeLifetime::temporary(
            3_600,
            AdditionalPrivilegeStartTime::new("2026-07-20T12:00:00Z").unwrap(),
        )
        .unwrap();
        client
            .create_identity_project_additional_privilege(
                &project_id,
                &identity_id,
                AdditionalPrivilegeCreation::new(
                    Some(AdditionalPrivilegeSlug::new("temporary-auditor").unwrap()),
                    rules,
                    lifetime,
                )
                .unwrap(),
            )
            .await
            .unwrap();
    }

    async fn mount_update_and_delete_fixtures(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/api/v2/identity-project-additional-privilege"))
            .and(query_param("projectId", "project-1"))
            .and(query_param("identityId", "identity-1"))
            .and(header("authorization", "Bearer privilege-admin-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "privileges": [
                    summary("privilege-1", "auditor", "project-1", "identity-1")
                ]
            })))
            .expect(3)
            .mount(server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(
                "/api/v2/identity-project-additional-privilege/privilege-1",
            ))
            .and(body_json(json!({
                "slug": "operator",
                "permissions": [],
                "type": { "isTemporary": false }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "privilege": exact_without_permissions(
                    "privilege-1",
                    "operator",
                    "project-1",
                    "identity-1"
                )
            })))
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(
                "/api/v2/identity-project-additional-privilege/privilege-1",
            ))
            .and(body_json(json!({
                "slug": "operator-preserved",
                "type": { "isTemporary": false }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "privilege": exact(
                    "privilege-1",
                    "operator-preserved",
                    "project-1",
                    "identity-1"
                )
            })))
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(
                "/api/v2/identity-project-additional-privilege/privilege-1",
            ))
            .and(body_json(json!({})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "privilege": exact("privilege-1", "operator", "project-1", "identity-1")
            })))
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn update_and_delete_preflight_scope_and_mutate_once() {
        let server = MockServer::start().await;
        mount_login(&server, "privilege-admin-token").await;
        mount_update_and_delete_fixtures(&server).await;
        let client = InfisicalClient::new(settings(&server)).unwrap();
        let project_id = ProjectId::new("project-1").unwrap();
        let identity_id = IdentityId::new("identity-1").unwrap();
        let privilege_id = AdditionalPrivilegeId::new("privilege-1").unwrap();
        let replaced = client
            .update_identity_project_additional_privilege(
                &project_id,
                &identity_id,
                &privilege_id,
                AdditionalPrivilegeChange::new(
                    AdditionalPrivilegeSlug::new("operator").unwrap(),
                    Some(Vec::new()),
                    AdditionalPrivilegeLifetime::Permanent,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replaced["privilege"]["permissions"], json!([]));
        client
            .update_identity_project_additional_privilege(
                &project_id,
                &identity_id,
                &privilege_id,
                AdditionalPrivilegeChange::new(
                    AdditionalPrivilegeSlug::new("operator-preserved").unwrap(),
                    None,
                    AdditionalPrivilegeLifetime::Permanent,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        client
            .delete_identity_project_additional_privilege(&project_id, &identity_id, &privilege_id)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn mismatched_preflight_scope_blocks_the_mutation() {
        let server = MockServer::start().await;
        mount_login(&server, "privilege-scope-token").await;
        Mock::given(method("GET"))
            .and(path("/api/v2/identity-project-additional-privilege"))
            .and(query_param("projectId", "project-1"))
            .and(query_param("identityId", "identity-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "privileges": []
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(
                "/api/v2/identity-project-additional-privilege/privilege-1",
            ))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let result = client
            .update_identity_project_additional_privilege(
                &ProjectId::new("project-1").unwrap(),
                &IdentityId::new("identity-1").unwrap(),
                &AdditionalPrivilegeId::new("privilege-1").unwrap(),
                AdditionalPrivilegeChange::new(
                    AdditionalPrivilegeSlug::new("operator").unwrap(),
                    None,
                    AdditionalPrivilegeLifetime::Permanent,
                )
                .unwrap(),
            )
            .await;
        assert_eq!(
            result.unwrap_err().to_string(),
            "identityProjectAdditionalPrivileges.update needs a record with `id` privilege-1 \
             in `privileges`, got 0 other records"
        );
    }
}
