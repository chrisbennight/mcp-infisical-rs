//! Local operation search and pagination.

use super::{
    CallToolRequestParams, CallToolResult, JsonSchema, MAX_TOOL_RESULT_BYTES, Map, McpError,
    OperationDefinition, OperationProfile, ResultByteCounter, SchemaDocument, ToolTier, Value,
    described_operations, parse_arguments, structured, tool_result_bytes,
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
    #[schemars(length(max = 64))]
    name_prefix: Option<String>,
    /// Search names, descriptions and aliases.
    #[schemars(length(min = 1, max = 128))]
    query: Option<String>,
    /// Offset; retain search filters.
    #[serde(default)]
    #[schemars(range(max = 10_000))]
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
    if input
        .name_prefix
        .as_ref()
        .is_some_and(|prefix| prefix.chars().count() > 64)
    {
        return Err(McpError::invalid_params(
            "namePrefix must contain at most 64 characters",
            None,
        ));
    }
    if input.limit == 0 || input.offset > 10_000 {
        return Err(McpError::invalid_params(
            "limit must be positive; offset must not exceed 10000",
            None,
        ));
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
    let mut page = OperationsListOutput {
        operations: Vec::new(),
        total,
        matched,
        // Reserve the widest possible continuation offset before adding rows.
        next_offset: Some(matched),
    };
    let sizing_error = |_| McpError::internal_error("could not size the discovery page", None);
    // The complete catalog without schemas fits in one response, checked in tests.
    let mut bytes = if input.include_input_schema {
        tool_result_bytes(&structured(&page)?).map_err(sizing_error)?
    } else {
        0
    };
    for (operation, _) in matching.into_iter().skip(input.offset).take(input.limit) {
        let row = OperationSummary {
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
        };
        if row.input_schema.is_none() {
            page.operations.push(row);
            continue;
        }
        // Count the row once as JSON and once escaped inside the compatibility
        // string. Its two enclosing quotes cover both array separators.
        let json = serde_json::to_string(&row).map_err(sizing_error)?;
        let mut escaped = ResultByteCounter::default();
        serde_json::to_writer(&mut escaped, &json).map_err(sizing_error)?;
        bytes += json.len() + escaped.0;
        if bytes > MAX_TOOL_RESULT_BYTES {
            if page.operations.is_empty() {
                return Err(McpError::invalid_params(
                    "One operation exceeds the result limit. Omit includeInputSchema and fullDescriptions, then use operations_describe with includeOutputSchema false.",
                    None,
                ));
            }
            break;
        }
        page.operations.push(row);
    }
    let next = input.offset + page.operations.len();
    page.next_offset = (next < matched).then_some(next);
    structured(page)
}
