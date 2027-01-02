use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{
    InfisicalClient, MutationOperation, Page, PageRequest, ProjectId, ReadOperation, ResourceError,
    RoleId,
    client::{ApiVersion, Endpoint, sealed},
    reply::local_page,
};

/// One normalized permission rule returned by Infisical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RolePermission {
    /// Resource family constrained by the rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Allowed or denied actions in the rule.
    pub action: Vec<String>,
    /// Optional upstream condition expression.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conditions: Option<Value>,
    /// Whether the rule denies rather than grants its actions.
    #[serde(default)]
    pub inverted: bool,
}

/// Validated organization or project role slug.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct RoleSlug(
    #[serde(deserialize_with = "parse_role_slug")]
    #[schemars(regex(pattern = r"^[a-z0-9]+(?:[-_][a-z0-9]+)*$"), length(min = 1))]
    String,
);

fn parse_role_slug<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    RoleSlug::new(String::deserialize(deserializer)?)
        .map(|slug| slug.0)
        .map_err(serde::de::Error::custom)
}

impl RoleSlug {
    /// Validate a role slug accepted by the pinned read routes.
    ///
    /// # Errors
    ///
    /// Returns an error for empty, oversized, padded, or non-canonical slugs.
    pub fn new(value: impl Into<String>) -> Result<Self, RoleInputError> {
        let value = value.into();
        let bytes = value.as_bytes();
        if value.is_empty()
            || value.trim() != value
            || !bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            || !bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            || bytes
                .windows(2)
                .any(|pair| matches!(pair[0], b'-' | b'_') && matches!(pair[1], b'-' | b'_'))
            || !value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
            })
        {
            return Err(RoleInputError::InvalidSlug);
        }
        Ok(Self(value))
    }

    /// Borrow the validated slug.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validation failures for role discovery and administration inputs.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum RoleInputError {
    /// Role slug is outside the pinned route's safe input subset.
    #[error(
        "role slug must contain lowercase ASCII letters or numbers separated by single hyphens or underscores"
    )]
    InvalidSlug,
    /// The proposed slug is reserved or outside the mutation schema.
    #[error(
        "choose a non-reserved slug of up to 64 lowercase letters or numbers separated by single hyphens"
    )]
    ReservedSlug,
    /// Create requires a name, slug and permissions. Updates require at least one field.
    #[error(
        "supply a nonempty role name, slug and permissions on create, and at least one change on update"
    )]
    MissingFields,
    /// The pinned permission parser would discard part of this rule.
    #[error(
        "check whether this subject supports deny rules and the supplied condition fields and operators"
    )]
    UnsupportedCondition,
    /// Common permission limits also apply to custom roles.
    #[error("supply rules that each have a subject and at least one action")]
    InvalidPermissions,
}

fn is_builtin_project_role(slug: &str) -> bool {
    matches!(
        slug,
        "admin"
            | "member"
            | "viewer"
            | "no-access"
            | "ssh-host-bootstrapper"
            | "cryptographic-operator"
    )
}

fn is_builtin_organization_role(slug: &str) -> bool {
    matches!(slug, "admin" | "member" | "no-access")
}

#[derive(Serialize)]
struct ProjectRolesQuery {
    #[serde(skip_serializing)]
    project_id: String,
}

struct ListProjectRoles;

impl sealed::Sealed for ListProjectRoles {}

impl ReadOperation for ListProjectRoles {
    type Query = ProjectRolesQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "projects".to_owned(),
                query.project_id.clone(),
                "roles".to_owned(),
            ],
        )
    }
}

#[derive(Serialize)]
struct ProjectRoleQuery {
    #[serde(skip_serializing)]
    project_id: String,
    #[serde(skip_serializing)]
    role_slug: String,
}

struct GetProjectRole;

impl sealed::Sealed for GetProjectRole {}

impl ReadOperation for GetProjectRole {
    type Query = ProjectRoleQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "projects".to_owned(),
                query.project_id.clone(),
                "roles".to_owned(),
                "slug".to_owned(),
                query.role_slug.clone(),
            ],
        )
    }
}

#[derive(Serialize)]
struct OrganizationRolesQuery;

struct ListOrganizationRoles;

impl sealed::Sealed for ListOrganizationRoles {}

impl ReadOperation for ListOrganizationRoles {
    type Query = OrganizationRolesQuery;
    type Output = Value;

    fn endpoint(_query: &Self::Query) -> Endpoint {
        Endpoint::from_static(ApiVersion::V1, "organization/roles")
    }
}

#[derive(Serialize)]
struct OrganizationRoleQuery {
    #[serde(skip_serializing)]
    role_slug: String,
}

struct GetOrganizationRole;

impl sealed::Sealed for GetOrganizationRole {}

impl ReadOperation for GetOrganizationRole {
    type Query = OrganizationRoleQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "organization".to_owned(),
                "roles".to_owned(),
                "slug".to_owned(),
                query.role_slug.clone(),
            ],
        )
    }
}

impl InfisicalClient {
    /// List a locally bounded page of built-in and custom project roles.
    ///
    /// # Errors
    ///
    /// Returns a typed client or pagination error.
    pub async fn list_project_roles(
        &self,
        project_id: &ProjectId,
        page: PageRequest,
    ) -> Result<Page<Value>, ResourceError> {
        let response = self
            .execute_read::<ListProjectRoles>(&ProjectRolesQuery {
                project_id: project_id.as_str().to_owned(),
            })
            .await?;
        local_page("projectRoles.list", response, "roles", page)
    }

    /// Get one project role by its stable slug, including its permissions.
    ///
    /// # Errors
    ///
    /// Returns a typed client error.
    pub async fn get_project_role(
        &self,
        project_id: &ProjectId,
        role_slug: &RoleSlug,
    ) -> Result<Value, ResourceError> {
        let response = self
            .execute_read::<GetProjectRole>(&ProjectRoleQuery {
                project_id: project_id.as_str().to_owned(),
                role_slug: role_slug.as_str().to_owned(),
            })
            .await?;
        Ok(response)
    }

    /// List a locally bounded page of built-in and custom organization roles.
    ///
    /// The pinned route derives the organization from the authenticated identity.
    ///
    /// # Errors
    ///
    /// Returns a typed client or pagination error.
    pub async fn list_organization_roles(
        &self,
        page: PageRequest,
    ) -> Result<Page<Value>, ResourceError> {
        let response = self
            .execute_read::<ListOrganizationRoles>(&OrganizationRolesQuery)
            .await?;
        local_page("organizationRoles.list", response, "roles", page)
    }

    /// Get one organization role by its stable slug, including its permissions.
    ///
    /// The pinned route derives the organization from the authenticated identity.
    ///
    /// # Errors
    ///
    /// Returns a typed client error.
    pub async fn get_organization_role(
        &self,
        role_slug: &RoleSlug,
    ) -> Result<Value, ResourceError> {
        let response = self
            .execute_read::<GetOrganizationRole>(&OrganizationRoleQuery {
                role_slug: role_slug.as_str().to_owned(),
            })
            .await?;
        Ok(response)
    }
}

mod mutations;
pub use mutations::{RoleFields, RoleMutation};

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    use super::{RoleInputError, RoleSlug, is_builtin_organization_role, is_builtin_project_role};
    use crate::{
        InfisicalClient, PageRequest, ProjectId,
        test_support::{mount_login, settings},
    };

    #[tokio::test]
    async fn role_discovery_returns_every_field_infisical_sent() {
        let server = MockServer::start().await;
        mount_login(&server, "role-token").await;

        Mock::given(method("GET"))
            .and(path("/api/v1/projects/project-1/roles"))
            .and(header("authorization", "Bearer role-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "roles": [
                    role_fixture("random-built-in-id", "Admin", "admin", "projectId", "project-1", false),
                    role_fixture("custom-id", "Deployer", "deployer", "projectId", "project-1", false)
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/projects/project-1/roles/slug/deployer"))
            .and(header("authorization", "Bearer role-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "role": role_fixture("custom-id", "Deployer", "deployer", "projectId", "project-1", true)
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/organization/roles"))
            .and(header("authorization", "Bearer role-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "roles": [role_fixture("dummy-id", "No Access", "no-access", "orgId", "org-1", false)]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/organization/roles/slug/auditor"))
            .and(header("authorization", "Bearer role-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "role": role_fixture("custom-org-id", "Auditor", "auditor", "orgId", "org-1", true)
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let project_id = ProjectId::new("project-1").unwrap();
        let project_roles = client
            .list_project_roles(&project_id, PageRequest::new(1, 1).unwrap())
            .await
            .unwrap();
        assert_eq!(
            project_roles.items,
            [role_fixture(
                "custom-id",
                "Deployer",
                "deployer",
                "projectId",
                "project-1",
                false
            )]
        );
        assert_eq!(project_roles.total, Some(2));
        assert_eq!(project_roles.next, None);

        let project_role = client
            .get_project_role(&project_id, &RoleSlug::new("deployer").unwrap())
            .await
            .unwrap();
        assert_eq!(
            project_role["role"],
            role_fixture(
                "custom-id",
                "Deployer",
                "deployer",
                "projectId",
                "project-1",
                true
            )
        );

        let organization_roles = client
            .list_organization_roles(PageRequest::new(0, 1).unwrap())
            .await
            .unwrap();
        assert_eq!(organization_roles.items[0]["slug"], "no-access");

        let organization_role = client
            .get_organization_role(&RoleSlug::new("auditor").unwrap())
            .await
            .unwrap();
        assert_eq!(organization_role["role"]["orgId"], "org-1");
    }

    #[test]
    fn role_slugs_reject_ambiguous_or_unbounded_inputs() {
        for invalid in [
            "",
            "Admin",
            " padded",
            "bad/slug",
            "-admin",
            "admin-",
            "bad--slug",
            "bad-_slug",
        ] {
            assert_eq!(RoleSlug::new(invalid), Err(RoleInputError::InvalidSlug));
        }
        assert_eq!(
            RoleSlug::new("release_manager").unwrap().as_str(),
            "release_manager"
        );
    }

    #[test]
    fn built_in_classification_matches_the_pinned_role_sets() {
        for slug in [
            "admin",
            "member",
            "viewer",
            "no-access",
            "ssh-host-bootstrapper",
            "cryptographic-operator",
        ] {
            assert!(is_builtin_project_role(slug), "{slug}");
        }
        assert!(!is_builtin_project_role("deployer"));

        for slug in ["admin", "member", "no-access"] {
            assert!(is_builtin_organization_role(slug), "{slug}");
        }
        assert!(!is_builtin_organization_role("auditor"));
        assert!(!is_builtin_organization_role("viewer"));
    }

    fn role_fixture(
        id: &str,
        name: &str,
        slug: &str,
        scope_key: &str,
        scope_id: &str,
        include_permissions: bool,
    ) -> serde_json::Value {
        let mut role = json!({
            "id": id,
            "name": name,
            "slug": slug,
            "description": null,
            "createdAt": "2026-01-01T00:00:00.000Z",
            "updatedAt": "2026-01-01T00:00:00.000Z"
        });
        role[scope_key] = json!(scope_id);
        if include_permissions {
            role["permissions"] = json!([{
                "subject": "secrets",
                "action": ["read"],
                "conditions": { "environment": "prod" },
                "inverted": false
            }]);
        }
        role
    }
}
