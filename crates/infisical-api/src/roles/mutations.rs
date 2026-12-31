use reqwest::Method;
use serde::Serialize;
use serde_json::Value;

use super::{
    ApiVersion, Endpoint, InfisicalClient, MutationOperation, ProjectId, ResourceError, Role,
    RoleId, RoleInputError, RolePermission, RoleResponse, RoleSlug, is_builtin_organization_role,
    is_builtin_project_role, sealed,
};
use crate::identity_project_additional_privileges::validate_permissions;

/// Fields to set on a custom role. Omitted fields are never sent in a patch.
#[derive(Default, Serialize)]
pub struct RoleFields {
    /// New display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// New slug, distinct from the immutable target ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slug: Option<RoleSlug>,
    /// New description, or an empty string to clear it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Entire new permission set, including any deny rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<RolePermission>>,
}

/// Validated request. Without a project the authenticated organization owns the role.
#[derive(Serialize)]
pub struct RoleMutation {
    #[serde(skip)]
    project: Option<ProjectId>,
    #[serde(skip)]
    id: Option<RoleId>,
    #[serde(flatten)]
    fields: Option<RoleFields>,
}

impl RoleMutation {
    /// Prepare a creation without an ID or a patch with a durable custom ID.
    ///
    /// # Errors
    /// Rejects incomplete creations, empty patches and lossy permission rules.
    pub fn save(
        project: Option<ProjectId>,
        id: Option<RoleId>,
        fields: RoleFields,
    ) -> Result<Self, RoleInputError> {
        let RoleFields {
            name,
            slug,
            description,
            permissions,
        } = &fields;
        if (id.is_none() && (name.is_none() || slug.is_none() || permissions.is_none()))
            || (name.is_none() && slug.is_none() && description.is_none() && permissions.is_none())
            || name
                .as_ref()
                .is_some_and(|name| name.trim().is_empty() || name.trim() != name)
        {
            return Err(RoleInputError::MissingFields);
        }
        // The role table stores both fields in varchar(255) columns.
        if [name, description]
            .into_iter()
            .flatten()
            .any(|value| value.chars().count() > 255)
        {
            return Err(RoleInputError::MetadataTooLong);
        }
        if let Some(slug) = slug {
            let slug = slug.as_str();
            if slug.len() > 64
                || slug.contains('_')
                || slug == "custom"
                || if project.is_some() {
                    is_builtin_project_role(slug)
                } else {
                    is_builtin_organization_role(slug)
                }
            {
                return Err(RoleInputError::ReservedSlug);
            }
        }
        if let Some(rules) = permissions {
            validate_permissions(rules).map_err(|_| RoleInputError::InvalidPermissions)?;
            for rule in rules {
                validate_rule(project.is_some(), rule)?;
            }
        }
        Ok(Self {
            project,
            id,
            fields: Some(fields),
        })
    }

    /// Target an existing custom role without sending a request body.
    #[must_use]
    pub fn delete(project: Option<ProjectId>, id: RoleId) -> Self {
        Self {
            project,
            id: Some(id),
            fields: None,
        }
    }

    fn endpoint(&self) -> Endpoint {
        let mut segments = match &self.project {
            Some(project) => vec!["projects", project.as_str(), "roles"],
            None => vec!["organization", "roles"],
        };
        if let Some(id) = &self.id {
            segments.push(id.as_str());
        }
        Endpoint::from_segments(ApiVersion::V1, segments)
    }
}

// Infisical strips unrecognized condition keys and unsupported deny flags before
// storing the role. Check only those lossy fields. Infisical validates actions.
fn validate_rule(project: bool, rule: &RolePermission) -> Result<(), RoleInputError> {
    if !rule.inverted && rule.conditions.is_none() {
        return Ok(());
    }
    let subject = rule.subject.as_deref().unwrap_or_default();
    let fields: &[&str] = match (project, subject) {
        (_, "app-connections") => &["connectionId"],
        (true, "certificate-profiles") => &["slug"],
        (
            true,
            "certificate-policies"
            | "certificate-authorities"
            | "certificate-templates"
            | "pki-subscribers"
            | "mcp-endpoints",
        ) => &["name"],
        (true, "certificates") => &[
            "commonName",
            "altNames",
            "serialNumber",
            "friendlyName",
            "status",
            "metadata",
        ],
        (true, "pki-syncs") => &["name", "subscriberName"],
        (true, "ssh-hosts") => &["hostname"],
        (true, "member") => &[
            "userEmail",
            "assignableRole",
            "assignableSubject",
            "assignableAction",
        ],
        (true, "identity") => &[
            "identityId",
            "assignableRole",
            "assignableSubject",
            "assignableAction",
        ],
        (true, "groups") => &["groupName", "assignableRole"],
        (true, "pam-accounts") => &[
            "resourceName",
            "accountName",
            "resourceType",
            "domainName",
            "domainType",
            "metadata",
        ],
        (true, "pam-resources") => &["name", "resourceType", "metadata"],
        (true, "pam-domains") => &["name", "domainType", "metadata"],
        (true, "secret-folders" | "secret-imports" | "honey-tokens" | "commits") => {
            &["environment", "secretPath"]
        }
        (true, "secret-syncs" | "secret-rotation" | "secret-event-subscriptions") => {
            &["environment", "secretPath", "connectionId"]
        }
        (true, "dynamic-secrets") => &["environment", "secretPath", "metadata"],
        (true, "secrets") => &[
            "environment",
            "secretPath",
            "secretName",
            "secretTags",
            "eventType",
        ],
        _ => return Err(RoleInputError::UnsupportedCondition),
    };
    if let Some(value) = &rule.conditions {
        let conditions = value
            .as_object()
            .ok_or(RoleInputError::UnsupportedCondition)?;
        for (field, value) in conditions {
            if !fields.contains(&field.as_str()) || !supported_operators(subject, field, value) {
                return Err(RoleInputError::UnsupportedCondition);
            }
        }
    }
    Ok(())
}

fn supported_operators(subject: &str, field: &str, value: &Value) -> bool {
    let Some(operators) = value.as_object() else {
        return value.is_string();
    };
    if field == "metadata" {
        return operators.len() == 1
            && operators
                .get("$elemMatch")
                .and_then(Value::as_object)
                .is_some_and(|pairs| {
                    pairs.iter().all(|(key, value)| {
                        matches!(key.as_str(), "key" | "value")
                            && value.as_object().is_some_and(|ops| {
                                ops.keys().all(|op| {
                                    matches!(op.as_str(), "$eq" | "$in")
                                        || (op == "$ne" && subject != "certificates")
                                })
                            })
                    })
                });
    }
    let allowed: &[&str] = match (subject, field) {
        (_, "secretTags") => &["$in", "$all"],
        (_, "connectionId" | "identityId" | "assignableRole" | "eventType")
        | ("secret-folders", "environment") => &["$eq", "$ne", "$in"],
        ("ssh-hosts" | "pki-subscribers", _) => &["$eq", "$glob", "$in"],
        _ => &["$eq", "$ne", "$in", "$glob"],
    };
    operators.keys().all(|op| allowed.contains(&op.as_str()))
}

macro_rules! role_operation {
    ($op:ident,$method:ident) => {
        struct $op;
        impl sealed::Sealed for $op {}
        impl MutationOperation for $op {
            type Input = RoleMutation;
            type Output = RoleResponse;
            fn method() -> Method {
                Method::$method
            }
            fn endpoint(input: &Self::Input) -> Endpoint {
                input.endpoint()
            }
            fn sends_json_body() -> bool {
                Method::$method != Method::DELETE
            }
        }
    };
}
role_operation!(CreateRole, POST);
role_operation!(UpdateRole, PATCH);
role_operation!(DeleteRole, DELETE);

impl InfisicalClient {
    /// Submit exactly one custom role mutation and check the returned definition.
    ///
    /// # Errors
    /// Returns a transport, upstream or response error. Check current state before retrying.
    pub async fn mutate_role(&self, input: &RoleMutation) -> Result<Role, ResourceError> {
        let response = match (&input.id, &input.fields) {
            (_, None) => self.execute_mutation::<DeleteRole>(input).await?,
            (Some(_), _) => self.execute_mutation::<UpdateRole>(input).await?,
            (None, _) => self.execute_mutation::<CreateRole>(input).await?,
        };
        let role = match &input.project {
            Some(project) => response.role.into_project(project)?,
            None => response.role.into_organization()?,
        };
        let id = role
            .summary
            .role_id
            .as_deref()
            .ok_or(ResourceError::InvalidRoleResponse)?;
        if RoleId::new(id).is_err()
            || input
                .id
                .as_ref()
                .is_some_and(|expected| expected.as_str() != id)
            || input.fields.as_ref().is_some_and(|fields| {
                fields
                    .slug
                    .as_ref()
                    .is_some_and(|slug| slug.as_str() != role.summary.slug)
                    || fields
                        .name
                        .as_ref()
                        .is_some_and(|name| name != &role.summary.name)
                    || fields
                        .permissions
                        .as_ref()
                        .is_some_and(|rules| rules != &role.permissions)
            })
        {
            return Err(ResourceError::InvalidRoleResponse);
        }
        Ok(role)
    }
}
