//! Local operation search and pagination.

use super::{
    CallToolRequestParams, CallToolResult, JsonSchema, Map, McpError, OperationDefinition,
    OperationProfile, SchemaDocument, ToolTier, Value, described_operations, parse_arguments,
    structured,
};
use serde::{Deserialize, Serialize};

/// Tier an `operations_list` caller can filter by.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
enum OperationTierFilter {
    Read,
    ReadAudited,
    Write,
    Destroy,
}

impl OperationTierFilter {
    const fn tier(self) -> ToolTier {
        match self {
            Self::Read => ToolTier::Read,
            Self::ReadAudited => ToolTier::ReadAudited,
            Self::Write => ToolTier::Write,
            Self::Destroy => ToolTier::Destroy,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct OperationsListInput {
    /// Filter by executor tier.
    tier: Option<OperationTierFilter>,
    /// Name prefix, such as secrets.
    name_prefix: Option<String>,
    /// Search names, descriptions and aliases.
    #[schemars(length(min = 1))]
    query: Option<String>,
    /// Offset; retain search filters.
    #[serde(default)]
    offset: usize,
    /// Maximum records.
    #[serde(default = "default_discovery_limit")]
    #[schemars(range(min = 1))]
    limit: usize,
    /// Return full descriptions.
    #[serde(default)]
    full_descriptions: bool,
    /// Include each argument schema.
    #[serde(default)]
    include_input_schema: bool,
}

const fn default_discovery_limit() -> usize {
    10
}

#[derive(Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct OperationSummary {
    /// Operation name.
    name: &'static str,
    /// Serving executor.
    executor: &'static str,
    /// Operation tier.
    tier: &'static str,
    /// Purpose.
    description: String,
    /// Optional argument schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<SchemaDocument>")]
    input_schema: Option<&'static Map<String, Value>>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct OperationsListOutput {
    /// Matches ranked by relevance, then name.
    operations: Vec<OperationSummary>,
    /// Total enabled operations.
    total: usize,
    /// Total matches.
    matched: usize,
    /// Next offset, if more matches exist.
    #[serde(skip_serializing_if = "Option::is_none")]
    next_offset: Option<usize>,
}

#[cfg(test)]
pub(super) fn dispatch_operations_list(
    params: &mut CallToolRequestParams,
) -> Result<CallToolResult, McpError> {
    dispatch_operations_list_for_profile(params, OperationProfile::Full)
}

pub(super) fn dispatch_operations_list_for_profile(
    params: &mut CallToolRequestParams,
    profile: OperationProfile,
) -> Result<CallToolResult, McpError> {
    let input = parse_arguments::<OperationsListInput>(
        params,
        "operations_list arguments do not match the declared schema",
    )?;
    if input.limit == 0 {
        return Err(McpError::invalid_params("limit must be positive", None));
    }
    let terms = input
        .query
        .as_deref()
        .map(crate::discovery::query_terms)
        .transpose()
        .map_err(|message| McpError::invalid_params(message, None))?
        .unwrap_or_default();
    let described = described_operations();
    let mut matching: Vec<_> = described
        .iter()
        .filter(|operation| profile.allows(operation.policy))
        .filter(|operation| {
            input
                .tier
                .is_none_or(|filter| operation.tier == filter.tier())
        })
        .filter(|operation| {
            input
                .name_prefix
                .as_ref()
                .is_none_or(|prefix| operation.name.starts_with(prefix))
        })
        .filter_map(|operation| {
            operation
                .search
                .score(&terms)
                .map(|score| (operation, score))
        })
        .collect();
    matching.sort_by(|(left, left_score), (right, right_score)| {
        right_score
            .cmp(left_score)
            .then_with(|| left.name.cmp(right.name))
    });
    let total = described
        .iter()
        .filter(|operation| profile.allows(operation.policy))
        .count();
    operation_page(&input, matching, total)
}

fn operation_page(
    input: &OperationsListInput,
    matching: Vec<(&'static OperationDefinition, u32)>,
    total: usize,
) -> Result<CallToolResult, McpError> {
    let matched = matching.len();
    let operations: Vec<_> = matching
        .into_iter()
        .skip(input.offset)
        .take(input.limit)
        .map(|(operation, _)| OperationSummary {
            name: operation.name,
            executor: operation.tier.executor(),
            tier: operation.tier.slug(),
            description: if input.full_descriptions {
                operation.description.to_owned()
            } else {
                crate::discovery::brief(operation.description)
            },
            input_schema: input
                .include_input_schema
                .then(|| operation.input_schema().as_ref()),
        })
        .collect();
    let next = input.offset.saturating_add(operations.len());
    structured(OperationsListOutput {
        operations,
        total,
        matched,
        next_offset: (next < matched).then_some(next),
    })
}
