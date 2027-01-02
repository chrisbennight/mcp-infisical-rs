use std::collections::HashSet;

use reqwest::Method;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{
    CertificateAuthorityProjectId, InfisicalClient, MutationOperation, ObservableReadBodyOperation,
    ObservableReadOperation, Page, PageRequest, ResourceError,
    client::{ApiVersion, Endpoint, sealed},
    reply::upstream_page,
    resources::{is_text, is_uuid, utc_timestamp_millis},
};

/// Input validation failures for certificate-request observation.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CertificateRequestInputError {
    #[error("certificate-request ID must be a UUID")]
    InvalidId,
    #[error("certificate-request search must be trimmed and control-free")]
    InvalidSearch,
    #[error("certificate-request profile filters must contain bounded unique UUIDs")]
    InvalidProfileFilter,
    #[error("certificate-request date filters must be timestamps in ascending order")]
    InvalidDateRange,
    #[error("certificate-request sort order requires a sort field")]
    InvalidSort,
}

/// Canonical certificate-request UUID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct CertificateRequestId(String);

impl CertificateRequestId {
    /// Validate one exact certificate-request identifier.
    ///
    /// # Errors
    ///
    /// Returns an error when the value is not a UUID.
    pub fn new(value: impl Into<String>) -> Result<Self, CertificateRequestInputError> {
        let value = value.into();
        if !is_uuid(&value) {
            return Err(CertificateRequestInputError::InvalidId);
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    /// Borrow the canonical identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Certificate enrollment state returned by the pinned request routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CertificateRequestStatus {
    PendingApproval,
    Pending,
    PendingValidation,
    Issued,
    Failed,
    Rejected,
}

/// Supported certificate-request inventory sort field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum CertificateRequestSort {
    CreatedAt,
    UpdatedAt,
    Status,
    CommonName,
}

/// Sort direction for certificate-request inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CertificateRequestSortOrder {
    Asc,
    Desc,
}

/// One bounded project-scoped certificate-request search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRequestListRequest {
    project_id: CertificateAuthorityProjectId,
    page: PageRequest,
    search: Option<String>,
    status: Option<CertificateRequestStatus>,
    from_date: Option<String>,
    to_date: Option<String>,
    profile_ids: Option<Vec<String>>,
    sort_by: Option<CertificateRequestSort>,
    sort_order: Option<CertificateRequestSortOrder>,
}

impl CertificateRequestListRequest {
    /// Validate pagination, filters, dates, and sorting before search.
    ///
    /// # Errors
    ///
    /// Returns an error for ambiguous text, duplicate identifiers, invalid dates,
    /// or a sort direction without a sort field.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        project_id: CertificateAuthorityProjectId,
        page: PageRequest,
        search: Option<String>,
        status: Option<CertificateRequestStatus>,
        from_date: Option<String>,
        to_date: Option<String>,
        profile_ids: Option<Vec<String>>,
        sort_by: Option<CertificateRequestSort>,
        sort_order: Option<CertificateRequestSortOrder>,
    ) -> Result<Self, CertificateRequestInputError> {
        if search
            .as_deref()
            .is_some_and(|value| value.is_empty() || !is_text(value) || value != value.trim())
        {
            return Err(CertificateRequestInputError::InvalidSearch);
        }
        let from_millis = from_date.as_deref().and_then(utc_timestamp_millis);
        let to_millis = to_date.as_deref().and_then(utc_timestamp_millis);
        if from_date.is_some() != from_millis.is_some()
            || to_date.is_some() != to_millis.is_some()
            || from_millis
                .zip(to_millis)
                .is_some_and(|(from, to)| from > to)
        {
            return Err(CertificateRequestInputError::InvalidDateRange);
        }
        let profile_ids = normalize_profile_ids(profile_ids)?;
        if sort_order.is_some() && sort_by.is_none() {
            return Err(CertificateRequestInputError::InvalidSort);
        }
        Ok(Self {
            project_id,
            page,
            search,
            status,
            from_date,
            to_date,
            profile_ids,
            sort_by,
            sort_order,
        })
    }
}

fn normalize_profile_ids(
    values: Option<Vec<String>>,
) -> Result<Option<Vec<String>>, CertificateRequestInputError> {
    let Some(values) = values else {
        return Ok(None);
    };
    if values.is_empty() || values.iter().any(|value| !is_uuid(value)) {
        return Err(CertificateRequestInputError::InvalidProfileFilter);
    }
    let values = values
        .into_iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<Vec<_>>();
    if values.iter().collect::<HashSet<_>>().len() != values.len() {
        return Err(CertificateRequestInputError::InvalidProfileFilter);
    }
    Ok(Some(values))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SearchCertificateRequestsBody {
    project_id: String,
    offset: u32,
    limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    search: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<CertificateRequestStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    from_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    to_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_ids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sort_by: Option<CertificateRequestSort>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sort_order: Option<CertificateRequestSortOrder>,
}

struct SearchCertificateRequests;
impl sealed::Sealed for SearchCertificateRequests {}
impl ObservableReadBodyOperation for SearchCertificateRequests {
    type Input = SearchCertificateRequestsBody;
    type Output = Value;

    fn endpoint(_input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "cert-manager",
                "certificates",
                "certificate-requests",
                "search",
            ],
        )
    }
}

#[derive(Serialize)]
struct CertificateRequestTarget {
    #[serde(skip_serializing)]
    request_id: CertificateRequestId,
}

struct GetCertificateRequestResult;
impl sealed::Sealed for GetCertificateRequestResult {}
impl ObservableReadOperation for GetCertificateRequestResult {
    type Query = CertificateRequestTarget;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "cert-manager".to_owned(),
                "certificates".to_owned(),
                "certificate-requests".to_owned(),
                query.request_id.as_str().to_owned(),
            ],
        )
    }
}

struct CancelCertificateRequest;
impl sealed::Sealed for CancelCertificateRequest {}
impl MutationOperation for CancelCertificateRequest {
    type Input = CertificateRequestTarget;
    type Output = Value;

    fn method() -> Method {
        Method::POST
    }

    fn endpoint(input: &Self::Input) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            [
                "cert-manager".to_owned(),
                "certificates".to_owned(),
                "certificate-requests".to_owned(),
                input.request_id.as_str().to_owned(),
                "cancel".to_owned(),
            ],
        )
    }

    fn sends_json_body() -> bool {
        false
    }
}

impl InfisicalClient {
    /// Search one page of certificate requests.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_certificate_requests(
        &self,
        mut request: CertificateRequestListRequest,
    ) -> Result<Page<Value>, ResourceError> {
        request.page = request.page.clamped_to(100);
        let reply = self
            .execute_observable_read_body::<SearchCertificateRequests>(
                &SearchCertificateRequestsBody {
                    project_id: request.project_id.as_str().to_owned(),
                    offset: request.page.offset(),
                    limit: request.page.limit(),
                    search: request.search,
                    status: request.status,
                    from_date: request.from_date,
                    to_date: request.to_date,
                    profile_ids: request.profile_ids,
                    sort_by: request.sort_by,
                    sort_order: request.sort_order,
                },
            )
            .await?;
        upstream_page(
            "certificateRequests.list",
            reply,
            "certificateRequests",
            request.page,
        )
    }

    /// Find one certificate request of a project.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_certificate_request(
        &self,
        project_id: &CertificateAuthorityProjectId,
        request_id: &CertificateRequestId,
    ) -> Result<Value, ResourceError> {
        // The direct route would also return the private key, so search for the request.
        let mut next = Some(PageRequest::new(0, 100)?);
        while let Some(page) = next {
            let page = self
                .list_certificate_requests(CertificateRequestListRequest {
                    project_id: project_id.clone(),
                    page,
                    search: None,
                    status: None,
                    from_date: None,
                    to_date: None,
                    profile_ids: None,
                    sort_by: Some(CertificateRequestSort::CreatedAt),
                    sort_order: Some(CertificateRequestSortOrder::Asc),
                })
                .await?;
            for request in page.items {
                if request["id"] == request_id.as_str() {
                    return Ok(request);
                }
            }
            next = page.next;
        }
        Err(ResourceError::InvalidCertificateRequestScope)
    }

    /// Reveal the certificate material of one request.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn reveal_certificate_request_material(
        &self,
        project_id: &CertificateAuthorityProjectId,
        request_id: &CertificateRequestId,
    ) -> Result<Value, ResourceError> {
        self.get_certificate_request(project_id, request_id).await?;
        Ok(self
            .execute_observable_read::<GetCertificateRequestResult>(&CertificateRequestTarget {
                request_id: request_id.clone(),
            })
            .await?)
    }

    /// Cancel one certificate request.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn cancel_certificate_request(
        &self,
        project_id: &CertificateAuthorityProjectId,
        request_id: &CertificateRequestId,
    ) -> Result<Value, ResourceError> {
        self.get_certificate_request(project_id, request_id).await?;
        Ok(self
            .execute_mutation::<CancelCertificateRequest>(&CertificateRequestTarget {
                request_id: request_id.clone(),
            })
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
        CertificateRequestId, CertificateRequestListRequest, CertificateRequestSort,
        CertificateRequestSortOrder, CertificateRequestStatus,
    };
    use crate::{
        CertificateAuthorityProjectId, InfisicalClient, PageRequest,
        test_support::{mount_login, settings},
    };

    const PROJECT_ID: &str = "11111111-1111-4111-8111-111111111111";
    const REQUEST_ID: &str = "22222222-2222-4222-8222-222222222222";
    const CERTIFICATE_ID: &str = "33333333-3333-4333-8333-333333333333";
    const PROFILE_ID: &str = "44444444-4444-4444-8444-444444444444";
    const CREATED_AT: &str = "2026-07-21T12:00:00.000Z";
    const UPDATED_AT: &str = "2026-07-21T12:00:01.000Z";
    const SERIAL: &str = "A1B2";

    fn project_id() -> CertificateAuthorityProjectId {
        CertificateAuthorityProjectId::new(PROJECT_ID).unwrap()
    }

    fn request_id() -> CertificateRequestId {
        CertificateRequestId::new(REQUEST_ID).unwrap()
    }

    fn certificate_fixture() -> &'static str {
        include_str!("../test-fixtures/profile-cert.txt")
            .strip_suffix('\n')
            .unwrap()
    }

    fn private_key_fixture() -> &'static str {
        include_str!("../test-fixtures/profile-private-key.txt")
            .strip_suffix('\n')
            .unwrap()
    }

    fn request_value(status: &str) -> Value {
        let issued = status == "issued";
        json!({
            "id": REQUEST_ID,
            "status": status,
            "commonName": "api.example.test",
            "altNames": "api.example.test,www.example.test",
            "profileId": PROFILE_ID,
            "profileName": "api-profile",
            "caId": null,
            "certificateId": issued.then_some(CERTIFICATE_ID),
            "approvalRequestId": null,
            "errorMessage": "upstream text",
            "pendingMessage": "upstream text",
            "createdAt": CREATED_AT,
            "updatedAt": UPDATED_AT,
            "certificate": issued.then(|| json!({
                "id": CERTIFICATE_ID,
                "serialNumber": SERIAL,
                "status": "active"
            }))
        })
    }

    async fn mount_exact_inventory(server: &MockServer, status: &str) {
        let mut request = request_value(status);
        if status == "issued" {
            request["commonName"] = json!("certificate-profile.example");
            request["altNames"] = Value::Null;
        }
        Mock::given(method("POST"))
            .and(path(
                "/api/v1/cert-manager/certificates/certificate-requests/search",
            ))
            .and(body_json(json!({
                "projectId": PROJECT_ID,
                "offset": 0,
                "limit": 100,
                "sortBy": "createdAt",
                "sortOrder": "asc"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificateRequests": [request],
                "totalCount": 1
            })))
            .expect(1)
            .mount(server)
            .await;
    }

    #[test]
    fn request_inputs_reject_ambiguous_filters_and_dates() {
        assert!(CertificateRequestId::new("not-an-id").is_err());
        let page = PageRequest::new(0, 20).unwrap();
        assert!(
            CertificateRequestListRequest::new(
                project_id(),
                page,
                Some(" api".to_owned()),
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            CertificateRequestListRequest::new(
                project_id(),
                page,
                None,
                None,
                Some(UPDATED_AT.to_owned()),
                Some(CREATED_AT.to_owned()),
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            CertificateRequestListRequest::new(
                project_id(),
                page,
                None,
                None,
                None,
                None,
                Some(vec![PROFILE_ID.to_owned(), PROFILE_ID.to_owned()]),
                None,
                None,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn search_sends_every_filter_and_returns_the_records() {
        let server = MockServer::start().await;
        mount_login(&server, "request-list-token").await;
        Mock::given(method("POST"))
            .and(path(
                "/api/v1/cert-manager/certificates/certificate-requests/search",
            ))
            .and(body_json(json!({
                "projectId": PROJECT_ID,
                "offset": 0,
                "limit": 20,
                "search": "api.example",
                "status": "issued",
                "fromDate": CREATED_AT,
                "toDate": UPDATED_AT,
                "profileIds": [PROFILE_ID],
                "sortBy": "updatedAt",
                "sortOrder": "desc"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "certificateRequests": [request_value("issued")],
                "totalCount": 1
            })))
            .expect(1)
            .mount(&server)
            .await;

        let request = CertificateRequestListRequest::new(
            project_id(),
            PageRequest::new(0, 20).unwrap(),
            Some("api.example".to_owned()),
            Some(CertificateRequestStatus::Issued),
            Some(CREATED_AT.to_owned()),
            Some(UPDATED_AT.to_owned()),
            Some(vec![PROFILE_ID.to_owned()]),
            Some(CertificateRequestSort::UpdatedAt),
            Some(CertificateRequestSortOrder::Desc),
        )
        .unwrap();
        let page = InfisicalClient::new(settings(&server))
            .unwrap()
            .list_certificate_requests(request)
            .await
            .unwrap();
        assert_eq!(page.items, [request_value("issued")]);
    }

    #[tokio::test]
    async fn reveal_returns_the_reply_after_finding_the_request() {
        let server = MockServer::start().await;
        mount_login(&server, "request-result-token").await;
        mount_exact_inventory(&server, "issued").await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/cert-manager/certificates/certificate-requests/{REQUEST_ID}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "issued",
                "certificate": certificate_fixture(),
                "certificateId": CERTIFICATE_ID,
                "privateKey": private_key_fixture(),
                "serialNumber": SERIAL,
                "commonName": "certificate-profile.example",
                "createdAt": CREATED_AT,
                "updatedAt": UPDATED_AT
            })))
            .expect(1)
            .mount(&server)
            .await;

        let material = InfisicalClient::new(settings(&server))
            .unwrap()
            .reveal_certificate_request_material(&project_id(), &request_id())
            .await
            .unwrap();
        assert_eq!(material["status"], "issued");
        assert_eq!(material["certificateId"], CERTIFICATE_ID);
        assert_eq!(material["privateKey"], private_key_fixture());
    }

    #[tokio::test]
    async fn cancellation_sends_one_request_without_a_body() {
        let server = MockServer::start().await;
        mount_login(&server, "request-cancel-token").await;
        mount_exact_inventory(&server, "pending_validation").await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/cert-manager/certificates/certificate-requests/{REQUEST_ID}/cancel"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "failed",
                "cancelled": true,
                "errorMessage": "Cancelled by identity operator"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let receipt = InfisicalClient::new(settings(&server))
            .unwrap()
            .cancel_certificate_request(&project_id(), &request_id())
            .await
            .unwrap();
        assert_eq!(receipt["cancelled"], true);
        assert_eq!(receipt["errorMessage"], "Cancelled by identity operator");
        let requests = server.received_requests().await.unwrap();
        let cancellation = requests
            .iter()
            .find(|request| request.url.path().ends_with("/cancel"))
            .unwrap();
        assert_eq!(cancellation.body, [] as [u8; 0]);
    }
}
