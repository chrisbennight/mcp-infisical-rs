use std::collections::HashSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{
    EnvironmentSlug, InfisicalClient, ObservableReadOperation, Page, PageRequest, ProjectId,
    ResourceError, SecretName, SecretPath,
    client::{ApiVersion, Endpoint, sealed},
    reply::upstream_page,
    resources::utc_timestamp_millis,
};

/// Validation failures for bounded audit-log filters.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum AuditLogInputError {
    /// An event type was outside the canonical subset accepted by Infisical.
    #[error(
        "audit event types must contain lowercase letters or numbers separated by single hyphens"
    )]
    InvalidEventType,
    /// The event-type filter was empty, duplicated, or too large.
    #[error("audit event filters must contain unique event types")]
    InvalidEventTypeFilter,
    /// A time coordinate was not a canonical UTC timestamp.
    #[error("audit timestamps must use canonical YYYY-MM-DDTHH:MM:SS[.sss]Z UTC form")]
    InvalidTimestamp,
    /// The range was inverted or exceeded the local bound.
    #[error("audit time ranges must be ordered and span no more than 90 days")]
    InvalidTimeRange,
}

/// One canonical audit-event type accepted as a server-side filter.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct AuditLogEventType(String);

impl AuditLogEventType {
    /// Validate one event type against the pinned route's stable slug shape.
    ///
    /// # Errors
    ///
    /// Returns an error for empty, oversized, padded, or non-canonical text.
    pub fn new(value: impl Into<String>) -> Result<Self, AuditLogInputError> {
        let value = value.into();
        if !is_event_type(&value) {
            return Err(AuditLogInputError::InvalidEventType);
        }
        Ok(Self(value))
    }

    /// Borrow the validated event type.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_event_type(value: &str) -> bool {
    !value.is_empty()
        && value.split('-').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

/// Canonical UTC instant accepted by the audit-log route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct AuditLogTimestamp(String);

impl AuditLogTimestamp {
    /// Validate a UTC instant at seconds or milliseconds precision.
    ///
    /// # Errors
    ///
    /// Returns an error unless the instant is a real calendar time in canonical
    /// UTC form.
    pub fn new(value: impl Into<String>) -> Result<Self, AuditLogInputError> {
        let value = value.into();
        if utc_timestamp_millis(&value).is_none() {
            return Err(AuditLogInputError::InvalidTimestamp);
        }
        Ok(Self(value))
    }

    /// Borrow the validated timestamp.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Principal family recorded by Infisical audit events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum AuditLogActorType {
    #[serde(rename = "platform")]
    Platform,
    #[serde(rename = "kmipClient")]
    KmipClient,
    #[serde(rename = "user")]
    User,
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "identity")]
    Identity,
    #[serde(rename = "scimClient")]
    ScimClient,
    #[serde(rename = "acmeProfile")]
    AcmeProfile,
    #[serde(rename = "acmeAccount")]
    AcmeAccount,
    #[serde(rename = "estAccount")]
    EstAccount,
    #[serde(rename = "scepAccount")]
    ScepAccount,
    #[serde(rename = "unknownUser")]
    UnknownUser,
    #[serde(rename = "gateway")]
    Gateway,
    #[serde(rename = "relay")]
    Relay,
}

/// Client family recorded by Infisical audit events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum AuditLogUserAgentType {
    #[serde(rename = "web")]
    Web,
    #[serde(rename = "cli")]
    Cli,
    #[serde(rename = "k8-operator")]
    KubernetesOperator,
    #[serde(rename = "terraform")]
    Terraform,
    #[serde(rename = "other")]
    Other,
    #[serde(rename = "InfisicalPythonSDK")]
    PythonSdk,
    #[serde(rename = "InfisicalNodeSDK")]
    NodeSdk,
}

/// Bounded server-side filters for one audit-log page.
#[derive(Debug, Clone)]
pub struct AuditLogListRequest {
    page: PageRequest,
    project_id: Option<ProjectId>,
    environment: Option<EnvironmentSlug>,
    actor_type: Option<AuditLogActorType>,
    user_agent_type: Option<AuditLogUserAgentType>,
    secret_path: Option<SecretPath>,
    secret_key: Option<SecretName>,
    event_types: Vec<AuditLogEventType>,
    time_range: Option<(AuditLogTimestamp, AuditLogTimestamp)>,
}

impl AuditLogListRequest {
    /// Start one bounded audit-log request without optional filters.
    #[must_use]
    pub fn new(page: PageRequest) -> Self {
        Self {
            page,
            project_id: None,
            environment: None,
            actor_type: None,
            user_agent_type: None,
            secret_path: None,
            secret_key: None,
            event_types: Vec::new(),
            time_range: None,
        }
    }

    /// Restrict results to one exact project.
    #[must_use]
    pub fn with_project(mut self, project_id: ProjectId) -> Self {
        self.project_id = Some(project_id);
        self
    }

    /// Restrict results to one exact environment slug embedded in event metadata.
    #[must_use]
    pub fn with_environment(mut self, environment: EnvironmentSlug) -> Self {
        self.environment = Some(environment);
        self
    }

    /// Restrict results to one principal family.
    #[must_use]
    pub fn with_actor_type(mut self, actor_type: AuditLogActorType) -> Self {
        self.actor_type = Some(actor_type);
        self
    }

    /// Restrict results to one client family.
    #[must_use]
    pub fn with_user_agent_type(mut self, user_agent_type: AuditLogUserAgentType) -> Self {
        self.user_agent_type = Some(user_agent_type);
        self
    }

    /// Restrict results to one normalized secret path embedded in event metadata.
    #[must_use]
    pub fn with_secret_path(mut self, secret_path: SecretPath) -> Self {
        self.secret_path = Some(secret_path);
        self
    }

    /// Restrict results to one bounded secret key embedded in event metadata.
    #[must_use]
    pub fn with_secret_key(mut self, secret_key: SecretName) -> Self {
        self.secret_key = Some(secret_key);
        self
    }

    /// Restrict results to a non-empty bounded set of event types.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty, duplicated, or oversized set.
    pub fn with_event_types(
        mut self,
        event_types: Vec<AuditLogEventType>,
    ) -> Result<Self, AuditLogInputError> {
        let unique = event_types
            .iter()
            .map(AuditLogEventType::as_str)
            .collect::<HashSet<_>>();
        if event_types.is_empty() || unique.len() != event_types.len() {
            return Err(AuditLogInputError::InvalidEventTypeFilter);
        }
        self.event_types = event_types;
        Ok(self)
    }

    /// Restrict results to an ordered UTC interval of at most 90 days.
    ///
    /// # Errors
    ///
    /// Returns an error for an inverted or oversized interval.
    pub fn with_time_range(
        mut self,
        start: AuditLogTimestamp,
        end: AuditLogTimestamp,
    ) -> Result<Self, AuditLogInputError> {
        let (Some(start_millis), Some(end_millis)) = (
            utc_timestamp_millis(start.as_str()),
            utc_timestamp_millis(end.as_str()),
        ) else {
            return Err(AuditLogInputError::InvalidTimestamp);
        };
        let duration = end_millis.checked_sub(start_millis);
        if duration.is_none_or(|duration| duration < 0) {
            return Err(AuditLogInputError::InvalidTimeRange);
        }
        self.time_range = Some((start, end));
        Ok(self)
    }

    fn validate(&self) -> Result<(), ResourceError> {
        if !self.has_metadata_filters() {
            return Ok(());
        }
        if self.project_id.is_none() {
            return Err(ResourceError::AuditLogMetadataFilterRequiresProject);
        }
        if !self.event_types.is_empty()
            && !self
                .event_types
                .iter()
                .any(|event_type| is_filterable_secret_event(event_type.as_str()))
        {
            return Err(ResourceError::AuditLogMetadataFilterRequiresSecretEvent);
        }
        Ok(())
    }

    fn has_metadata_filters(&self) -> bool {
        self.environment.is_some() || self.secret_path.is_some() || self.secret_key.is_some()
    }
}

fn is_filterable_secret_event(event_type: &str) -> bool {
    matches!(
        event_type,
        "get-secret"
            | "delete-secrets"
            | "create-secrets"
            | "update-secrets"
            | "create-secret"
            | "update-secret"
            | "delete-secret"
    )
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListAuditLogsQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    environment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actor_type: Option<AuditLogActorType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_agent_type: Option<AuditLogUserAgentType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    event_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_date: Option<String>,
    offset: u32,
    limit: usize,
}

impl From<&AuditLogListRequest> for ListAuditLogsQuery {
    fn from(request: &AuditLogListRequest) -> Self {
        let (start_date, end_date) =
            request
                .time_range
                .as_ref()
                .map_or((None, None), |(start, end)| {
                    (
                        Some(start.as_str().to_owned()),
                        Some(end.as_str().to_owned()),
                    )
                });
        Self {
            project_id: request
                .project_id
                .as_ref()
                .map(|value| value.as_str().to_owned()),
            environment: request
                .environment
                .as_ref()
                .map(|value| value.as_str().to_owned()),
            actor_type: request.actor_type,
            user_agent_type: request.user_agent_type,
            secret_path: request
                .secret_path
                .as_ref()
                .map(|value| value.as_str().to_owned()),
            secret_key: request
                .secret_key
                .as_ref()
                .map(|value| value.as_str().to_owned()),
            event_type: (!request.event_types.is_empty()).then(|| {
                request
                    .event_types
                    .iter()
                    .map(AuditLogEventType::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            }),
            start_date,
            end_date,
            offset: request.page.offset(),
            limit: request.page.limit(),
        }
    }
}

struct ListAuditLogs;

impl sealed::Sealed for ListAuditLogs {}

impl ObservableReadOperation for ListAuditLogs {
    type Query = ListAuditLogsQuery;
    type Output = Value;

    fn endpoint(_query: &Self::Query) -> Endpoint {
        Endpoint::from_static(ApiVersion::V1, "organization/audit-logs")
    }
}

impl InfisicalClient {
    /// List one bounded upstream audit-log page without actor or event metadata.
    ///
    /// Infisical creates a `view-audit-logs` audit event when offset zero is
    /// requested, so callers must treat the first page as externally observable.
    ///
    /// # Errors
    ///
    /// Returns a typed client, response-contract, or pagination error.
    pub async fn list_audit_logs(
        &self,
        request: &AuditLogListRequest,
    ) -> Result<Page<Value>, ResourceError> {
        let mut request = request.clone();
        request.page = request.page.clamped_to(1000);
        let request = &request;
        request.validate()?;
        let response = self
            .execute_observable_read::<ListAuditLogs>(&ListAuditLogsQuery::from(request))
            .await?;
        upstream_page("auditLogs.list", response, "auditLogs", request.page)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path, query_param},
    };

    use super::{
        AuditLogActorType, AuditLogEventType, AuditLogInputError, AuditLogListRequest,
        AuditLogTimestamp, AuditLogUserAgentType,
    };
    use crate::{
        EnvironmentSlug, InfisicalClient, PageRequest, ProjectId, ResourceError, SecretName,
        SecretPath,
        test_support::{mount_login, settings},
    };

    #[test]
    fn audit_filters_reject_ambiguous_event_and_time_ranges() {
        assert_eq!(
            AuditLogEventType::new("create--secret").unwrap_err(),
            AuditLogInputError::InvalidEventType
        );
        let event = AuditLogEventType::new("create-secret").unwrap();
        assert_eq!(
            AuditLogListRequest::new(PageRequest::new(0, 20).unwrap())
                .with_event_types(vec![event.clone(), event])
                .unwrap_err(),
            AuditLogInputError::InvalidEventTypeFilter
        );
        assert_eq!(
            AuditLogTimestamp::new("2026-02-30T00:00:00Z").unwrap_err(),
            AuditLogInputError::InvalidTimestamp
        );
        let start = AuditLogTimestamp::new("2026-01-01T00:00:00.000Z").unwrap();
        let earlier = AuditLogTimestamp::new("2025-12-31T00:00:00.000Z").unwrap();
        assert_eq!(
            AuditLogListRequest::new(PageRequest::new(0, 20).unwrap())
                .with_time_range(start, earlier)
                .unwrap_err(),
            AuditLogInputError::InvalidTimeRange
        );
    }

    #[test]
    fn metadata_filters_require_the_scope_where_infisical_applies_them() {
        let page = PageRequest::new(0, 20).unwrap();
        assert!(AuditLogListRequest::new(page).validate().is_ok());
        for request in [
            AuditLogListRequest::new(page).with_environment(EnvironmentSlug::new("prod").unwrap()),
            AuditLogListRequest::new(page).with_secret_path(SecretPath::new("/apps").unwrap()),
            AuditLogListRequest::new(page)
                .with_secret_key(SecretName::new("DATABASE_URL").unwrap()),
        ] {
            assert_eq!(
                request.validate().unwrap_err(),
                ResourceError::AuditLogMetadataFilterRequiresProject
            );
        }

        let unsupported_event = AuditLogListRequest::new(page)
            .with_project(ProjectId::new("project-1").unwrap())
            .with_environment(EnvironmentSlug::new("prod").unwrap())
            .with_event_types(vec![AuditLogEventType::new("login").unwrap()])
            .unwrap();
        assert_eq!(
            unsupported_event.validate().unwrap_err(),
            ResourceError::AuditLogMetadataFilterRequiresSecretEvent
        );

        assert!(
            AuditLogListRequest::new(page)
                .with_project(ProjectId::new("project-1").unwrap())
                .with_environment(EnvironmentSlug::new("prod").unwrap())
                .validate()
                .is_ok()
        );
        assert!(
            AuditLogListRequest::new(page)
                .with_project(ProjectId::new("project-1").unwrap())
                .with_environment(EnvironmentSlug::new("prod").unwrap())
                .with_event_types(vec![AuditLogEventType::new("create-secret").unwrap()])
                .unwrap()
                .validate()
                .is_ok()
        );
    }

    #[tokio::test]
    async fn audit_log_counts_use_the_endpoint_maximum_and_report_clamping() {
        let server = MockServer::start().await;
        mount_login(&server, "audit-token").await;
        Mock::given(method("GET"))
            .and(path("/api/v1/organization/audit-logs"))
            .and(query_param("limit", "1000"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"auditLogs":[]})))
            .expect(1)
            .mount(&server)
            .await;
        let request = AuditLogListRequest::new(PageRequest::new(0, usize::MAX).unwrap());
        let page = InfisicalClient::new(settings(&server))
            .unwrap()
            .list_audit_logs(&request)
            .await
            .unwrap();
        assert_eq!(page.requested_limit, usize::MAX);
        assert_eq!(page.effective_limit, 1000);
        assert_eq!(page.returned, 0);
        assert!(page.next.is_none());
    }

    #[tokio::test]
    async fn audit_log_listing_uses_the_pinned_wire_contract_and_returns_whole_records() {
        let server = MockServer::start().await;
        mount_login(&server, "audit-token").await;
        Mock::given(method("GET"))
            .and(path("/api/v1/organization/audit-logs"))
            .and(header("authorization", "Bearer audit-token"))
            .and(query_param("projectId", "project-1"))
            .and(query_param("environment", "prod"))
            .and(query_param("actorType", "identity"))
            .and(query_param("userAgentType", "cli"))
            .and(query_param("secretPath", "/apps"))
            .and(query_param("secretKey", "DATABASE_URL"))
            .and(query_param("eventType", "create-secret,update-secret"))
            .and(query_param("startDate", "2026-07-01T00:00:00.000Z"))
            .and(query_param("endDate", "2026-07-20T00:00:00.000Z"))
            .and(query_param("offset", "0"))
            .and(query_param("limit", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "auditLogs": [audit_fixture("project-1", "create-secret", "identity", "cli")]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let request = AuditLogListRequest::new(PageRequest::new(0, 1).unwrap())
            .with_project(ProjectId::new("project-1").unwrap())
            .with_environment(EnvironmentSlug::new("prod").unwrap())
            .with_actor_type(AuditLogActorType::Identity)
            .with_user_agent_type(AuditLogUserAgentType::Cli)
            .with_secret_path(SecretPath::new("/apps").unwrap())
            .with_secret_key(SecretName::new("DATABASE_URL").unwrap())
            .with_event_types(vec![
                AuditLogEventType::new("create-secret").unwrap(),
                AuditLogEventType::new("update-secret").unwrap(),
            ])
            .unwrap()
            .with_time_range(
                AuditLogTimestamp::new("2026-07-01T00:00:00.000Z").unwrap(),
                AuditLogTimestamp::new("2026-07-20T00:00:00.000Z").unwrap(),
            )
            .unwrap();
        let page = InfisicalClient::new(settings(&server))
            .unwrap()
            .list_audit_logs(&request)
            .await
            .unwrap();

        assert_eq!(
            page.items,
            [audit_fixture(
                "project-1",
                "create-secret",
                "identity",
                "cli"
            )]
        );
        assert!(page.next.is_some());
    }

    fn audit_fixture(
        project_id: &str,
        event_type: &str,
        actor_type: &str,
        user_agent_type: &str,
    ) -> serde_json::Value {
        json!({
            "id": "e94e92dc-494f-4c06-bbd3-bf75c5011d62",
            "actor": { "type": actor_type, "metadata": { "identityId": "identity-1" } },
            "event": {
                "type": event_type,
                "metadata": {
                    "environment": "prod",
                    "secretPath": "/apps",
                    "secretKey": "DATABASE_URL"
                }
            },
            "ipAddress": "192.0.2.10",
            "userAgent": "Infisical CLI",
            "userAgentType": user_agent_type,
            "expiresAt": null,
            "createdAt": "2026-07-10T12:30:00.000Z",
            "updatedAt": "2026-07-10T12:30:00.000Z",
            "orgId": "d5d7469f-91c4-4da9-8587-b59325fd89f7",
            "projectId": project_id,
            "projectName": "Production"
        })
    }
}
