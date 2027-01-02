use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    ClientError, InfisicalClient, Page, PageRequest, ProjectId, ReadOperation, ResourceError,
    client::{ApiVersion, Endpoint, sealed},
    reply::local_page,
};

/// The project fields that other reads and changes check first.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Project {
    pub(crate) id: String,
    #[serde(rename = "type")]
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) environments: Vec<Environment>,
}

/// One environment of a project that another read or change checks first.
#[derive(Clone, Deserialize)]
pub(crate) struct Environment {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) slug: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListProjectsQuery {
    include_roles: bool,
}

struct ListProjects;

impl sealed::Sealed for ListProjects {}

impl ReadOperation for ListProjects {
    type Query = ListProjectsQuery;
    type Output = Value;

    fn endpoint(_query: &Self::Query) -> Endpoint {
        Endpoint::from_static(ApiVersion::V1, "projects")
    }
}

#[derive(Serialize)]
struct GetProjectQuery {
    #[serde(skip_serializing)]
    project_id: String,
}

struct GetProject;

impl sealed::Sealed for GetProject {}

impl ReadOperation for GetProject {
    type Query = GetProjectQuery;
    type Output = Value;

    fn endpoint(query: &Self::Query) -> Endpoint {
        Endpoint::from_segments(
            ApiVersion::V1,
            ["projects".to_owned(), query.project_id.clone()],
        )
    }
}

impl InfisicalClient {
    /// List the projects visible to the Universal Auth identity.
    ///
    /// Infisical's pinned project endpoint is not paginated, so the HTTP body
    /// remains protected by the client's response-size bound and this method
    /// exposes only the requested local page.
    ///
    /// # Errors
    ///
    /// Returns a typed client or pagination error.
    pub async fn list_projects(&self, page: PageRequest) -> Result<Page<Value>, ResourceError> {
        let response = self
            .execute_read::<ListProjects>(&ListProjectsQuery {
                include_roles: false,
            })
            .await?;
        local_page("projects.list", response, "projects", page)
    }

    /// Get one project by its validated identifier.
    ///
    /// # Errors
    ///
    /// Returns a typed client error.
    pub async fn get_project(&self, project_id: &ProjectId) -> Result<Value, ResourceError> {
        let response = self
            .execute_read::<GetProject>(&GetProjectQuery {
                project_id: project_id.as_str().to_owned(),
            })
            .await?;
        Ok(response)
    }

    /// Read the project fields that another read or change checks first.
    pub(crate) async fn checked_project(
        &self,
        project_id: &ProjectId,
    ) -> Result<Option<Project>, ResourceError> {
        let mut reply = self.get_project(project_id).await?;
        serde_json::from_value(
            reply
                .get_mut("project")
                .map(Value::take)
                .unwrap_or_default(),
        )
        .map_err(|error| {
            ClientError::InvalidResponse(format!("`project` of this project read: {error}")).into()
        })
    }

    /// List environments embedded in one project response.
    ///
    /// The rest of the reply, with the project under `project`, stands beside the page.
    ///
    /// # Errors
    ///
    /// Returns a typed client or pagination error.
    pub async fn list_environments(
        &self,
        project_id: &ProjectId,
        page: PageRequest,
    ) -> Result<Page<Value>, ResourceError> {
        let mut reply = self.get_project(project_id).await?;
        let environments = reply
            .get_mut("project")
            .and_then(Value::as_object_mut)
            .and_then(|project| project.remove("environments"))
            .unwrap_or_default();
        if let Value::Object(fields) = &mut reply {
            fields.insert("environments".to_owned(), environments);
        }
        local_page("environments.list", reply, "environments", page)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path, query_param},
    };

    use crate::{
        InfisicalClient, PageRequest, ProjectId,
        test_support::{mount_login, settings},
    };

    #[tokio::test]
    async fn projects_and_embedded_environments_follow_the_pinned_wire_contract() {
        let server = MockServer::start().await;
        mount_login(&server, "read-token").await;
        Mock::given(method("GET"))
            .and(path("/api/v1/projects"))
            .and(query_param("includeRoles", "false"))
            .and(header("authorization", "Bearer read-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "projects": [
                    project_fixture("project-1", "alpha", &[]),
                    project_fixture(
                        "project-2",
                        "bravo",
                        &[json!({ "id": "env-1", "name": "Production", "slug": "prod" })]
                    ),
                    project_fixture("project-3", "charlie", &[])
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/projects/project-2"))
            .and(header("authorization", "Bearer read-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "project": project_fixture(
                    "project-2",
                    "bravo",
                    &[
                        json!({ "id": "env-1", "name": "Production", "slug": "prod" }),
                        json!({ "id": "env-2", "name": "Staging", "slug": "staging" })
                    ]
                )
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = InfisicalClient::new(settings(&server)).unwrap();
        let projects = client
            .list_projects(PageRequest::new(1, 1).unwrap())
            .await
            .unwrap();
        assert_eq!(projects.items[0]["id"], "project-2");
        assert_eq!(projects.total, Some(3));
        assert_eq!(projects.next, Some(PageRequest::new(2, 1).unwrap()));

        let project_id = ProjectId::new("project-2").unwrap();
        let environments = client
            .list_environments(&project_id, PageRequest::new(0, 1).unwrap())
            .await
            .unwrap();
        assert_eq!(
            environments.items,
            [json!({ "id": "env-1", "name": "Production", "slug": "prod" })]
        );
        assert_eq!(environments.other["project"]["slug"], "bravo");
        assert_eq!(environments.total, Some(2));
        assert_eq!(environments.next, Some(PageRequest::new(1, 1).unwrap()));
    }

    fn project_fixture(
        id: &str,
        slug: &str,
        environments: &[serde_json::Value],
    ) -> serde_json::Value {
        json!({
            "id": id,
            "_id": id,
            "name": slug,
            "slug": slug,
            "type": "secret-manager",
            "orgId": "org-1",
            "description": null,
            "environments": environments,
            "deletedEnvironments": []
        })
    }
}
