//! Explicit collection projections; these reduce MCP output, not upstream bytes.

use infisical_api::{Environment, Page, Project};
use schemars::JsonSchema;
use serde::Serialize;

#[derive(Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProjectSummary {
    /// Opaque project identifier for exact subsequent operations.
    id: String,
    /// Human-readable project name.
    name: String,
    /// Stable project slug.
    slug: String,
    /// Infisical project family.
    #[serde(rename = "type")]
    project_type: String,
    /// Owning organization identifier.
    org_id: String,
    /// Project description; omitted unless includeDetails is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    /// Embedded environments; omitted unless includeDetails is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    environments: Option<Vec<Environment>>,
}

pub(crate) fn projects(page: Page<Project>, details: bool) -> Page<ProjectSummary> {
    Page {
        items: page
            .items
            .into_iter()
            .map(|project| ProjectSummary {
                id: project.id,
                name: project.name,
                slug: project.slug,
                project_type: project.project_type,
                org_id: project.org_id,
                description: details.then_some(project.description).flatten(),
                environments: details.then_some(project.environments),
            })
            .collect(),
        next: page.next,
        total: page.total,
        requested_limit: page.requested_limit,
        effective_limit: page.effective_limit,
        returned: page.returned,
        other: page.other,
    }
}
