use std::collections::HashSet;

use reqwest::Method;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{
    CertificateAuthorityProjectId, CodeSignerId, InfisicalClient, MutationOperation,
    ObservableReadOperation, Page, PageRequest, ResourceError,
    client::{ApiVersion, Endpoint, sealed},
    reply::upstream_page,
    resources::{is_bounded_text, is_uuid, utc_timestamp_millis},
};

// Infisical's own limits (`signer-routers`).
const MAX_POLICY_STEP_NAME_BYTES: usize = 64;
const MAX_REQUEST_JUSTIFICATION_BYTES: usize = 2_048;

/// Input validation failures for code-signer governance operations.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum SignerGovernanceInputError {
    #[error("code-signer member ID must be a UUID")]
    InvalidMemberId,
    #[error("code-signer approval-request ID must be a UUID")]
    InvalidRequestId,
    #[error("approval policy must contain sequentially numbered valid steps")]
    InvalidPolicySteps,
    #[error("approval policy approvers must be unique member UUIDs and cannot be empty")]
    InvalidPolicyApprovers,
    #[error("approval policy constraints are missing, unbounded, or non-canonical")]
    InvalidPolicyConstraints,
    #[error("signing approval request justification must be trimmed and contain 1 to 2048 bytes")]
    InvalidRequestJustification,
    #[error("signing approval request limits or UTC window are missing or invalid")]
    InvalidRequestLimits,
}

/// A validated user, machine-identity, or group UUID used by signer governance.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct CodeSignerMemberId(String);

impl CodeSignerMemberId {
    /// Validate a member identifier before it reaches a signer-membership route.
    ///
    /// # Errors
    ///
    /// Returns an error when the value is not a UUID.
    pub fn new(value: impl Into<String>) -> Result<Self, SignerGovernanceInputError> {
        let value = value.into();
        if !is_uuid(&value) {
            return Err(SignerGovernanceInputError::InvalidMemberId);
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    /// Borrow the canonical identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A validated signing approval-request UUID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct CodeSignerApprovalRequestId(String);

impl CodeSignerApprovalRequestId {
    /// Validate an approval-request identifier before it reaches a signer route.
    ///
    /// # Errors
    ///
    /// Returns an error when the value is not a UUID.
    pub fn new(value: impl Into<String>) -> Result<Self, SignerGovernanceInputError> {
        let value = value.into();
        if !is_uuid(&value) {
            return Err(SignerGovernanceInputError::InvalidRequestId);
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    /// Borrow the canonical identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Principal family attached directly to a code signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CodeSignerMemberKind {
    /// Human user.
    User,
    /// Machine identity.
    Identity,
    /// Organization group.
    Group,
}

impl CodeSignerMemberKind {
    const fn path_segment(self) -> &'static str {
        match self {
            Self::User => "users",
            Self::Identity => "identities",
            Self::Group => "groups",
        }
    }
}

/// Principal families for which Infisical exposes effective group-derived membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CodeSignerEffectiveMemberKind {
    /// Human users, direct and group-derived.
    User,
    /// Machine identities, direct and group-derived.
    Identity,
}

impl CodeSignerEffectiveMemberKind {
    const fn path_segment(self) -> &'static str {
        match self {
            Self::User => "effective-users",
            Self::Identity => "effective-identities",
        }
    }
}

/// Built-in signer role accepted by the pinned membership routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CodeSignerRole {
    /// Full signer administration.
    Admin,
    /// Signing and approval-request operation.
    Operator,
    /// Read-only auditing.
    Auditor,
}

/// Signing limits attached to a signer approval policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CodeSignerApprovalPolicyConstraints {
    /// Maximum successful signings granted by one approval.
    pub max_signings: Option<u32>,
    /// Canonical positive duration such as `30m`, `8h`, or `7d`.
    pub max_window_duration: Option<String>,
}

/// One validated replacement policy step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignerApprovalPolicyStepChange {
    step_number: u16,
    name: Option<String>,
    required_approvals: u16,
    approver_user_ids: Vec<CodeSignerMemberId>,
    approver_group_ids: Vec<CodeSignerMemberId>,
}

impl CodeSignerApprovalPolicyStepChange {
    /// Build one sequential approval step with unique user and group approvers.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid numbering, names, thresholds, or approver sets.
    pub fn new(
        step_number: u16,
        name: Option<String>,
        required_approvals: u16,
        approver_user_ids: Vec<CodeSignerMemberId>,
        approver_group_ids: Vec<CodeSignerMemberId>,
    ) -> Result<Self, SignerGovernanceInputError> {
        let approver_count = approver_user_ids.len() + approver_group_ids.len();
        let mut unique = HashSet::new();
        if step_number == 0
            || name.as_deref().is_some_and(|name| {
                name.is_empty()
                    || crate::resources::text_length(name) > MAX_POLICY_STEP_NAME_BYTES
                    || name.trim() != name
                    || name.chars().any(char::is_control)
            })
            || required_approvals == 0
            || approver_count == 0
            || approver_user_ids
                .iter()
                .chain(&approver_group_ids)
                .any(|id| !unique.insert(id.as_str()))
            || (approver_group_ids.is_empty()
                && usize::from(required_approvals) > approver_user_ids.len())
        {
            return Err(SignerGovernanceInputError::InvalidPolicyApprovers);
        }
        Ok(Self {
            step_number,
            name,
            required_approvals,
            approver_user_ids,
            approver_group_ids,
        })
    }
}

/// Complete validated replacement for an existing signer approval policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignerApprovalPolicyReplacement {
    steps: Vec<CodeSignerApprovalPolicyStepChange>,
    constraints: CodeSignerApprovalPolicyConstraints,
}

impl CodeSignerApprovalPolicyReplacement {
    /// Validate one complete policy replacement.
    ///
    /// Empty steps disable approvals. Non-empty steps require at least one finite grant limit.
    ///
    /// # Errors
    ///
    /// Returns an error for non-sequential steps or invalid constraints.
    pub fn new(
        steps: Vec<CodeSignerApprovalPolicyStepChange>,
        constraints: CodeSignerApprovalPolicyConstraints,
    ) -> Result<Self, SignerGovernanceInputError> {
        if steps
            .iter()
            .enumerate()
            .any(|(index, step)| usize::from(step.step_number) != index + 1)
        {
            return Err(SignerGovernanceInputError::InvalidPolicySteps);
        }
        if constraints.max_signings.is_some_and(|value| value == 0)
            || constraints
                .max_window_duration
                .as_deref()
                .is_some_and(|value| !valid_policy_duration(value))
            || (!steps.is_empty()
                && constraints.max_signings.is_none()
                && constraints.max_window_duration.is_none())
        {
            return Err(SignerGovernanceInputError::InvalidPolicyConstraints);
        }
        Ok(Self { steps, constraints })
    }
}

/// Public status filter accepted by signer approval-request listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CodeSignerApprovalRequestStatusFilter {
    /// Awaiting approvals.
    Pending,
    /// Approved with a grant.
    Approved,
    /// Approval window expired.
    Expired,
    /// Rejected or cancelled.
    Revoked,
}

/// Caller or grantee family represented in approval and operation history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CodeSignerOperationActorKind {
    /// Human user.
    User,
    /// Machine identity.
    Identity,
}

/// Optional bounded UTC window requested for signing authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CodeSignerApprovalRequestWindow {
    /// Optional explicit window start; omission lets Infisical use the current time.
    pub start: Option<String>,
    /// Required window end when a window is requested.
    pub end: String,
}

/// Validated input for opening a signing approval request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignerApprovalRequestCreation {
    justification: String,
    requested_signings: Option<u32>,
    requested_window: Option<CodeSignerApprovalRequestWindow>,
}

impl CodeSignerApprovalRequestCreation {
    /// Validate one request for a finite signing count, time window, or both.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid justification, counts, or UTC windows.
    pub fn new(
        justification: String,
        requested_signings: Option<u32>,
        requested_window: Option<CodeSignerApprovalRequestWindow>,
    ) -> Result<Self, SignerGovernanceInputError> {
        if !is_bounded_text(&justification, MAX_REQUEST_JUSTIFICATION_BYTES)
            || justification.trim() != justification
        {
            return Err(SignerGovernanceInputError::InvalidRequestJustification);
        }
        if requested_signings.is_none() && requested_window.is_none()
            || requested_signings.is_some_and(|value| value == 0)
            || requested_window.as_ref().is_some_and(|window| {
                let Some(end) = utc_timestamp_millis(&window.end) else {
                    return true;
                };
                window.start.as_deref().is_some_and(|start| {
                    utc_timestamp_millis(start).is_none_or(|start| start >= end)
                })
            })
        {
            return Err(SignerGovernanceInputError::InvalidRequestLimits);
        }
        Ok(Self {
            justification,
            requested_signings,
            requested_window,
        })
    }
}

/// Validated input for an administrator to pre-approve one signer member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignerPreApprovalCreation {
    grantee_kind: CodeSignerOperationActorKind,
    grantee_id: CodeSignerMemberId,
    request: CodeSignerApprovalRequestCreation,
}

impl CodeSignerPreApprovalCreation {
    /// Build a pre-approval for one exact user or machine identity.
    #[must_use]
    pub const fn new(
        grantee_kind: CodeSignerOperationActorKind,
        grantee_id: CodeSignerMemberId,
        request: CodeSignerApprovalRequestCreation,
    ) -> Self {
        Self {
            grantee_kind,
            grantee_id,
            request,
        }
    }
}

/// One bounded request-list query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignerApprovalRequestListRequest {
    /// Exact owning Certificate Manager project.
    project_id: CertificateAuthorityProjectId,
    /// Exact owning signer.
    signer_id: CodeSignerId,
    /// Bounded pagination coordinates.
    page: PageRequest,
    /// Optional normalized status filters.
    statuses: Vec<CodeSignerApprovalRequestStatusFilter>,
}

impl CodeSignerApprovalRequestListRequest {
    /// Build one bounded request-list query with unique status filters.
    ///
    /// # Errors
    ///
    /// Returns an error when status filters repeat.
    pub fn new(
        project_id: CertificateAuthorityProjectId,
        signer_id: CodeSignerId,
        page: PageRequest,
        statuses: Vec<CodeSignerApprovalRequestStatusFilter>,
    ) -> Result<Self, SignerGovernanceInputError> {
        let unique = statuses.iter().copied().collect::<HashSet<_>>();
        if statuses.len() > 4 || unique.len() != statuses.len() {
            return Err(SignerGovernanceInputError::InvalidRequestLimits);
        }
        Ok(Self {
            project_id,
            signer_id,
            page,
            statuses,
        })
    }
}

/// Signing-operation outcome filter and result status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CodeSignerOperationStatus {
    /// Signing succeeded.
    Success,
    /// Signing failed after authorization.
    Failed,
    /// Signing was denied by governance.
    Denied,
}

/// One bounded operation-history query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignerSigningOperationListRequest {
    /// Exact owning Certificate Manager project.
    project_id: CertificateAuthorityProjectId,
    /// Exact owning signer.
    signer_id: CodeSignerId,
    /// Bounded pagination coordinates.
    page: PageRequest,
    /// Optional exact status filter.
    status: Option<CodeSignerOperationStatus>,
}

impl CodeSignerSigningOperationListRequest {
    /// Build one bounded operation-history query.
    #[must_use]
    pub const fn new(
        project_id: CertificateAuthorityProjectId,
        signer_id: CodeSignerId,
        page: PageRequest,
        status: Option<CodeSignerOperationStatus>,
    ) -> Self {
        Self {
            project_id,
            signer_id,
            page,
            status,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignerMembershipTarget {
    #[serde(skip)]
    signer_id: CodeSignerId,
    #[serde(skip)]
    member_kind: CodeSignerMemberKind,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EffectiveMembersTarget {
    #[serde(skip)]
    signer_id: CodeSignerId,
    #[serde(skip)]
    member_kind: CodeSignerEffectiveMemberKind,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AddUserMemberRequest {
    #[serde(skip)]
    signer_id: CodeSignerId,
    user_ids: Vec<String>,
    emails: Vec<String>,
    role: CodeSignerRole,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AddIdentityMemberRequest {
    #[serde(skip)]
    signer_id: CodeSignerId,
    identity_id: String,
    role: CodeSignerRole,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AddGroupMemberRequest {
    #[serde(skip)]
    signer_id: CodeSignerId,
    group_id: String,
    role: CodeSignerRole,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateMemberRoleRequest {
    #[serde(skip)]
    signer_id: CodeSignerId,
    #[serde(skip)]
    member_kind: CodeSignerMemberKind,
    #[serde(skip)]
    member_id: CodeSignerMemberId,
    role: CodeSignerRole,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RemoveMemberRequest {
    #[serde(skip)]
    signer_id: CodeSignerId,
    #[serde(skip)]
    member_kind: CodeSignerMemberKind,
    #[serde(skip)]
    member_id: CodeSignerMemberId,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyStepRequest {
    step_number: u16,
    name: Option<String>,
    required_approvals: u16,
    approver_user_ids: Vec<String>,
    approver_group_ids: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyConstraintsWire {
    max_signings: Option<u32>,
    max_window_duration: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyTarget {
    #[serde(skip)]
    signer_id: CodeSignerId,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReplacePolicyRequest {
    #[serde(skip)]
    signer_id: CodeSignerId,
    steps: Vec<PolicyStepRequest>,
    constraints: PolicyConstraintsWire,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListApprovalRequestsQuery {
    #[serde(skip)]
    signer_id: CodeSignerId,
    #[serde(skip_serializing_if = "Option::is_none")]
    statuses: Option<String>,
    offset: u32,
    limit: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateApprovalRequestWire {
    #[serde(skip)]
    signer_id: CodeSignerId,
    justification: String,
    requested_signings: Option<u32>,
    requested_window_start: Option<String>,
    requested_window_end: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PreApproveRequestWire {
    #[serde(skip)]
    signer_id: CodeSignerId,
    grantee_user_id: Option<String>,
    grantee_identity_id: Option<String>,
    justification: String,
    requested_signings: Option<u32>,
    requested_window_start: Option<String>,
    requested_window_end: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevokeApprovalRequestWire {
    #[serde(skip)]
    signer_id: CodeSignerId,
    #[serde(skip)]
    request_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListSigningOperationsQuery {
    #[serde(skip)]
    signer_id: CodeSignerId,
    offset: u32,
    limit: usize,
    status: Option<CodeSignerOperationStatus>,
}

macro_rules! governance_read {
    ($operation:ident, $query:ty, $output:ty, $segments:expr) => {
        struct $operation;
        impl sealed::Sealed for $operation {}
        impl ObservableReadOperation for $operation {
            type Query = $query;
            type Output = $output;

            fn endpoint(query: &Self::Query) -> Endpoint {
                Endpoint::from_segments(ApiVersion::V1, ($segments)(query))
            }
        }
    };
}

governance_read!(
    ListSignerMembers,
    SignerMembershipTarget,
    Value,
    |query: &SignerMembershipTarget| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        query.signer_id.as_str().to_owned(),
        query.member_kind.path_segment().to_owned()
    ]
);
governance_read!(
    GetSignerApprovalPolicy,
    PolicyTarget,
    Value,
    |query: &PolicyTarget| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        query.signer_id.as_str().to_owned(),
        "approval-policy".to_owned()
    ]
);
governance_read!(
    ListSignerApprovalRequests,
    ListApprovalRequestsQuery,
    Value,
    |query: &ListApprovalRequestsQuery| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        query.signer_id.as_str().to_owned(),
        "requests".to_owned()
    ]
);
governance_read!(
    ListSignerSigningOperations,
    ListSigningOperationsQuery,
    Value,
    |query: &ListSigningOperationsQuery| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        query.signer_id.as_str().to_owned(),
        "operations".to_owned()
    ]
);
governance_read!(
    GetSignerPermissions,
    SignerMembershipTarget,
    Value,
    |query: &SignerMembershipTarget| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        query.signer_id.as_str().to_owned(),
        "permissions".to_owned()
    ]
);
governance_read!(
    ListEffectiveSignerMembers,
    EffectiveMembersTarget,
    Value,
    |query: &EffectiveMembersTarget| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        query.signer_id.as_str().to_owned(),
        query.member_kind.path_segment().to_owned()
    ]
);

macro_rules! governance_mutation {
    ($operation:ident, $input:ty, $output:ty, $method:expr, $segments:expr) => {
        struct $operation;
        impl sealed::Sealed for $operation {}
        impl MutationOperation for $operation {
            type Input = $input;
            type Output = $output;

            fn method() -> Method {
                $method
            }

            fn endpoint(input: &Self::Input) -> Endpoint {
                Endpoint::from_segments(ApiVersion::V1, ($segments)(input))
            }
        }
    };
}

governance_mutation!(
    AddSignerUserMember,
    AddUserMemberRequest,
    Value,
    Method::POST,
    |input: &AddUserMemberRequest| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned(),
        "users".to_owned()
    ]
);
governance_mutation!(
    ReplaceSignerApprovalPolicy,
    ReplacePolicyRequest,
    Value,
    Method::PUT,
    |input: &ReplacePolicyRequest| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned(),
        "approval-policy".to_owned()
    ]
);
governance_mutation!(
    CreateSignerApprovalRequest,
    CreateApprovalRequestWire,
    Value,
    Method::POST,
    |input: &CreateApprovalRequestWire| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned(),
        "requests".to_owned()
    ]
);
governance_mutation!(
    PreApproveSignerRequest,
    PreApproveRequestWire,
    Value,
    Method::POST,
    |input: &PreApproveRequestWire| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned(),
        "requests".to_owned(),
        "pre-approve".to_owned()
    ]
);
governance_mutation!(
    RevokeSignerApprovalRequest,
    RevokeApprovalRequestWire,
    Value,
    Method::POST,
    |input: &RevokeApprovalRequestWire| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned(),
        "requests".to_owned(),
        input.request_id.clone(),
        "revoke".to_owned()
    ]
);
governance_mutation!(
    AddSignerIdentityMember,
    AddIdentityMemberRequest,
    Value,
    Method::POST,
    |input: &AddIdentityMemberRequest| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned(),
        "identities".to_owned()
    ]
);
governance_mutation!(
    AddSignerGroupMember,
    AddGroupMemberRequest,
    Value,
    Method::POST,
    |input: &AddGroupMemberRequest| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned(),
        "groups".to_owned()
    ]
);
governance_mutation!(
    UpdateSignerMemberRole,
    UpdateMemberRoleRequest,
    Value,
    Method::PATCH,
    |input: &UpdateMemberRoleRequest| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned(),
        input.member_kind.path_segment().to_owned(),
        input.member_id.as_str().to_owned()
    ]
);
governance_mutation!(
    RemoveSignerMember,
    RemoveMemberRequest,
    Value,
    Method::DELETE,
    |input: &RemoveMemberRequest| [
        "cert-manager".to_owned(),
        "signers".to_owned(),
        input.signer_id.as_str().to_owned(),
        input.member_kind.path_segment().to_owned(),
        input.member_id.as_str().to_owned()
    ]
);

fn valid_policy_duration(value: &str) -> bool {
    if value.is_empty() || value.trim() != value {
        return false;
    }
    let digit_count = value.bytes().take_while(u8::is_ascii_digit).count();
    if digit_count == 0 || value.as_bytes()[0] == b'0' {
        return false;
    }
    matches!(&value[digit_count..], "ms" | "s" | "m" | "h" | "d" | "w")
}

fn policy_request(replacement: &CodeSignerApprovalPolicyReplacement) -> Vec<PolicyStepRequest> {
    replacement
        .steps
        .iter()
        .map(|step| PolicyStepRequest {
            step_number: step.step_number,
            name: step.name.clone(),
            required_approvals: step.required_approvals,
            approver_user_ids: step
                .approver_user_ids
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
            approver_group_ids: step
                .approver_group_ids
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
        })
        .collect()
}

impl InfisicalClient {
    /// List the direct memberships of one signer.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_code_signer_members(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
        member_kind: CodeSignerMemberKind,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        Ok(self
            .execute_observable_read::<ListSignerMembers>(&SignerMembershipTarget {
                signer_id: signer_id.clone(),
                member_kind,
            })
            .await?)
    }

    /// List the direct and group-derived users or identities of one signer.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_code_signer_effective_members(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
        member_kind: CodeSignerEffectiveMemberKind,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        Ok(self
            .execute_observable_read::<ListEffectiveSignerMembers>(&EffectiveMembersTarget {
                signer_id: signer_id.clone(),
                member_kind,
            })
            .await?)
    }

    /// Get the effective signer permissions of the authenticated Infisical identity.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_code_signer_permissions(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        Ok(self
            .execute_observable_read::<GetSignerPermissions>(&SignerMembershipTarget {
                signer_id: signer_id.clone(),
                member_kind: CodeSignerMemberKind::Identity,
            })
            .await?)
    }

    /// Get the approval policy of one signer.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn get_code_signer_approval_policy(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        Ok(self
            .execute_observable_read::<GetSignerApprovalPolicy>(&PolicyTarget {
                signer_id: signer_id.clone(),
            })
            .await?)
    }

    /// Replace all approval steps and signing limits of one signer.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn replace_code_signer_approval_policy(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
        replacement: CodeSignerApprovalPolicyReplacement,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        Ok(self
            .execute_mutation::<ReplaceSignerApprovalPolicy>(&ReplacePolicyRequest {
                signer_id: signer_id.clone(),
                steps: policy_request(&replacement),
                constraints: PolicyConstraintsWire {
                    max_signings: replacement.constraints.max_signings,
                    max_window_duration: replacement.constraints.max_window_duration,
                },
            })
            .await?)
    }

    /// List one page of approval requests of one signer.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_code_signer_approval_requests(
        &self,
        mut request: CodeSignerApprovalRequestListRequest,
    ) -> Result<Page<Value>, ResourceError> {
        request.page = request.page.clamped_to(100);
        self.get_code_signer(&request.project_id, &request.signer_id)
            .await?;
        let statuses = (!request.statuses.is_empty()).then(|| {
            request
                .statuses
                .iter()
                .map(|status| match status {
                    CodeSignerApprovalRequestStatusFilter::Pending => "pending",
                    CodeSignerApprovalRequestStatusFilter::Approved => "approved",
                    CodeSignerApprovalRequestStatusFilter::Expired => "expired",
                    // The pinned public router expands this UI value to rejected and cancelled.
                    CodeSignerApprovalRequestStatusFilter::Revoked => "revoked",
                })
                .collect::<Vec<_>>()
                .join(",")
        });
        let reply = self
            .execute_observable_read::<ListSignerApprovalRequests>(&ListApprovalRequestsQuery {
                signer_id: request.signer_id.clone(),
                statuses,
                offset: request.page.offset(),
                limit: request.page.limit(),
            })
            .await?;
        upstream_page(
            "codeSigners.approvalRequests.list",
            reply,
            "requests",
            request.page,
        )
    }

    /// Open one finite signing approval request for the authenticated identity.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn create_code_signer_approval_request(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
        creation: CodeSignerApprovalRequestCreation,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        let (requested_window_start, requested_window_end) = creation
            .requested_window
            .map_or((None, None), |window| (window.start, Some(window.end)));
        Ok(self
            .execute_mutation::<CreateSignerApprovalRequest>(&CreateApprovalRequestWire {
                signer_id: signer_id.clone(),
                justification: creation.justification,
                requested_signings: creation.requested_signings,
                requested_window_start,
                requested_window_end,
            })
            .await?)
    }

    /// Pre-approve finite signing authority for one user or machine identity.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn pre_approve_code_signer_request(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
        creation: CodeSignerPreApprovalCreation,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        let grantee_id = Some(creation.grantee_id.as_str().to_owned());
        let (grantee_user_id, grantee_identity_id) = match creation.grantee_kind {
            CodeSignerOperationActorKind::User => (grantee_id, None),
            CodeSignerOperationActorKind::Identity => (None, grantee_id),
        };
        let (requested_window_start, requested_window_end) = creation
            .request
            .requested_window
            .map_or((None, None), |window| (window.start, Some(window.end)));
        Ok(self
            .execute_mutation::<PreApproveSignerRequest>(&PreApproveRequestWire {
                signer_id: signer_id.clone(),
                grantee_user_id,
                grantee_identity_id,
                justification: creation.request.justification,
                requested_signings: creation.request.requested_signings,
                requested_window_start,
                requested_window_end,
            })
            .await?)
    }

    /// Revoke one pending or active signing approval request.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn revoke_code_signer_approval_request(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
        request_id: &CodeSignerApprovalRequestId,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        Ok(self
            .execute_mutation::<RevokeSignerApprovalRequest>(&RevokeApprovalRequestWire {
                signer_id: signer_id.clone(),
                request_id: request_id.as_str().to_owned(),
            })
            .await?)
    }

    /// List one page of signing-operation history.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn list_code_signer_signing_operations(
        &self,
        mut request: CodeSignerSigningOperationListRequest,
    ) -> Result<Page<Value>, ResourceError> {
        request.page = request.page.clamped_to(100);
        self.get_code_signer(&request.project_id, &request.signer_id)
            .await?;
        let reply = self
            .execute_observable_read::<ListSignerSigningOperations>(&ListSigningOperationsQuery {
                signer_id: request.signer_id.clone(),
                offset: request.page.offset(),
                limit: request.page.limit(),
                status: request.status,
            })
            .await?;
        upstream_page(
            "codeSigners.operations.list",
            reply,
            "operations",
            request.page,
        )
    }

    /// Add one direct user, identity, or group membership.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn add_code_signer_member(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
        member_kind: CodeSignerMemberKind,
        member_id: &CodeSignerMemberId,
        role: CodeSignerRole,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        Ok(match member_kind {
            CodeSignerMemberKind::User => {
                self.execute_mutation::<AddSignerUserMember>(&AddUserMemberRequest {
                    signer_id: signer_id.clone(),
                    user_ids: vec![member_id.as_str().to_owned()],
                    emails: Vec::new(),
                    role,
                })
                .await?
            }
            CodeSignerMemberKind::Identity => {
                self.execute_mutation::<AddSignerIdentityMember>(&AddIdentityMemberRequest {
                    signer_id: signer_id.clone(),
                    identity_id: member_id.as_str().to_owned(),
                    role,
                })
                .await?
            }
            CodeSignerMemberKind::Group => {
                self.execute_mutation::<AddSignerGroupMember>(&AddGroupMemberRequest {
                    signer_id: signer_id.clone(),
                    group_id: member_id.as_str().to_owned(),
                    role,
                })
                .await?
            }
        })
    }

    /// Change the built-in role of one direct member.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn update_code_signer_member_role(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
        member_kind: CodeSignerMemberKind,
        member_id: &CodeSignerMemberId,
        role: CodeSignerRole,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        Ok(self
            .execute_mutation::<UpdateSignerMemberRole>(&UpdateMemberRoleRequest {
                signer_id: signer_id.clone(),
                member_kind,
                member_id: member_id.clone(),
                role,
            })
            .await?)
    }

    /// Remove one direct signer member.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails or the stated target does not match.
    pub async fn remove_code_signer_member(
        &self,
        project_id: &CertificateAuthorityProjectId,
        signer_id: &CodeSignerId,
        member_kind: CodeSignerMemberKind,
        member_id: &CodeSignerMemberId,
    ) -> Result<Value, ResourceError> {
        self.get_code_signer(project_id, signer_id).await?;
        Ok(self
            .execute_mutation::<RemoveSignerMember>(&RemoveMemberRequest {
                signer_id: signer_id.clone(),
                member_kind,
                member_id: member_id.clone(),
            })
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, method, path, query_param},
    };

    use super::*;
    use crate::test_support::{mount_login, settings};

    const PROJECT_ID: &str = "11111111-1111-4111-8111-111111111111";
    const SIGNER_ID: &str = "22222222-2222-4222-8222-222222222222";
    const MEMBER_ID: &str = "33333333-3333-4333-8333-333333333333";
    const MEMBERSHIP_ID: &str = "44444444-4444-4444-8444-444444444444";
    const CERTIFICATE_ID: &str = "55555555-5555-4555-8555-555555555555";
    const POLICY_ID: &str = "66666666-6666-4666-8666-666666666666";
    const REQUEST_ID: &str = "77777777-7777-4777-8777-777777777777";
    const OTHER_ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const CREATED_AT: &str = "2026-07-20T12:00:00.000Z";
    const NOT_AFTER: &str = "2036-07-20T12:00:00.000Z";

    fn project_id() -> CertificateAuthorityProjectId {
        CertificateAuthorityProjectId::new(PROJECT_ID).unwrap()
    }

    fn signer_id() -> CodeSignerId {
        CodeSignerId::new(SIGNER_ID).unwrap()
    }

    fn member_id() -> CodeSignerMemberId {
        CodeSignerMemberId::new(MEMBER_ID).unwrap()
    }

    fn signer_value() -> Value {
        json!({
            "id": SIGNER_ID,
            "projectId": PROJECT_ID,
            "name": "release-signer",
            "description": null,
            "status": "active",
            "certificateId": CERTIFICATE_ID,
            "approvalPolicyId": POLICY_ID,
            "lastSignedAt": null,
            "createdAt": CREATED_AT,
            "updatedAt": CREATED_AT,
            "caId": null,
            "commonName": null,
            "certificateTtlDays": null,
            "certificateRenewBeforeDays": null,
            "certificateFailureReason": null,
            "keyAlgorithm": "RSA_2048",
            "certificateCommonName": "release.example.test",
            "certificateSerialNumber": "53D112612118759DA8F4154E67C467098521A0C5",
            "certificateNotBefore": CREATED_AT,
            "certificateNotAfter": NOT_AFTER,
            "certificateKeyAlgorithm": "RSA_2048",
            "certificateStatus": "active",
            "certificateCaId": null,
            "approvalPolicyName": "release approvals"
        })
    }

    fn member_value(kind: CodeSignerMemberKind, role: &str) -> Value {
        let (user_id, identity_id, group_id) = match kind {
            CodeSignerMemberKind::User => (Some(MEMBER_ID), None, None),
            CodeSignerMemberKind::Identity => (None, Some(MEMBER_ID), None),
            CodeSignerMemberKind::Group => (None, None, Some(MEMBER_ID)),
        };
        json!({
            "membershipId": MEMBERSHIP_ID,
            "signerId": SIGNER_ID,
            "actorUserId": user_id,
            "actorIdentityId": identity_id,
            "actorGroupId": group_id,
            "role": role,
            "customRoleId": null,
            "createdAt": CREATED_AT,
            "updatedAt": CREATED_AT,
            "details": {
                "name": "Release operator",
                "email": "release@example.test",
                "username": null,
                "authMethod": null,
                "slug": null
            }
        })
    }

    fn approval_request_value(status: &str) -> Value {
        json!({
            "id": REQUEST_ID,
            "projectId": PROJECT_ID,
            "organizationId": "99999999-9999-4999-8999-999999999999",
            "policyId": POLICY_ID,
            "requesterId": null,
            "requesterName": "release-identity",
            "requesterEmail": "",
            "type": "cert-code-signing",
            "status": status,
            "justification": "Publish the verified release",
            "currentStep": 1,
            "requestData": {
                "version": 1,
                "requestData": {
                    "signerId": SIGNER_ID,
                    "signerName": "release-signer",
                    "approvalPolicyId": POLICY_ID,
                    "justification": "Publish the verified release",
                    "requestedSignings": 2,
                    "requestedWindowStart": CREATED_AT,
                    "requestedWindowEnd": "2026-07-20T13:00:00.000Z"
                }
            },
            "expiresAt": null,
            "createdAt": CREATED_AT,
            "updatedAt": CREATED_AT,
            "machineIdentityId": MEMBER_ID,
            "scopeType": "pki-signer",
            "scopeId": SIGNER_ID,
            "maxSignings": null,
            "usedSignings": 0,
            "grantStatus": null
        })
    }

    async fn mount_signer(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/cert-manager/signers/{SIGNER_ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(signer_value()))
            .mount(server)
            .await;
    }

    fn approval_creation() -> CodeSignerApprovalRequestCreation {
        CodeSignerApprovalRequestCreation::new(
            "Publish the verified release".to_owned(),
            Some(2),
            Some(CodeSignerApprovalRequestWindow {
                start: Some(CREATED_AT.to_owned()),
                end: "2026-07-20T13:00:00.000Z".to_owned(),
            }),
        )
        .unwrap()
    }

    fn pre_approval_creation() -> CodeSignerPreApprovalCreation {
        CodeSignerPreApprovalCreation::new(
            CodeSignerOperationActorKind::Identity,
            member_id(),
            approval_creation(),
        )
    }

    fn replacement_policy() -> CodeSignerApprovalPolicyReplacement {
        CodeSignerApprovalPolicyReplacement::new(
            vec![
                CodeSignerApprovalPolicyStepChange::new(
                    1,
                    Some("Release approval".to_owned()),
                    1,
                    vec![member_id()],
                    Vec::new(),
                )
                .unwrap(),
            ],
            CodeSignerApprovalPolicyConstraints {
                max_signings: Some(1),
                max_window_duration: Some("1h".to_owned()),
            },
        )
        .unwrap()
    }

    #[test]
    fn policy_and_request_inputs_require_finite_coherent_authority() {
        let step = CodeSignerApprovalPolicyStepChange::new(
            1,
            Some("Release approval".to_owned()),
            1,
            vec![member_id()],
            Vec::new(),
        )
        .unwrap();
        assert!(
            CodeSignerApprovalPolicyReplacement::new(
                vec![step.clone()],
                CodeSignerApprovalPolicyConstraints {
                    max_signings: Some(2),
                    max_window_duration: Some("1h".to_owned()),
                }
            )
            .is_ok()
        );
        assert!(
            CodeSignerApprovalPolicyReplacement::new(
                vec![step],
                CodeSignerApprovalPolicyConstraints {
                    max_signings: None,
                    max_window_duration: None,
                }
            )
            .is_err()
        );
        assert!(
            CodeSignerApprovalRequestCreation::new(
                "Publish the verified release".to_owned(),
                Some(2),
                Some(CodeSignerApprovalRequestWindow {
                    start: Some(CREATED_AT.to_owned()),
                    end: "2026-07-20T13:00:00.000Z".to_owned(),
                })
            )
            .is_ok()
        );
        assert!(
            CodeSignerApprovalRequestCreation::new(
                "Publish the verified release".to_owned(),
                None,
                None
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn the_revoked_filter_returns_rejected_and_cancelled_requests() {
        let server = MockServer::start().await;
        mount_login(&server, "governance-token").await;
        mount_signer(&server).await;
        let mut cancelled = approval_request_value("cancelled");
        cancelled["id"] = json!(OTHER_ID);
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/cert-manager/signers/{SIGNER_ID}/requests"
            )))
            .and(query_param("statuses", "revoked"))
            .and(query_param("offset", "0"))
            .and(query_param("limit", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "requests": [approval_request_value("rejected"), cancelled],
                "totalCount": 2
            })))
            .expect(1)
            .mount(&server)
            .await;
        let request = CodeSignerApprovalRequestListRequest::new(
            project_id(),
            signer_id(),
            PageRequest::new(0, 2).unwrap(),
            vec![CodeSignerApprovalRequestStatusFilter::Revoked],
        )
        .unwrap();

        let page = InfisicalClient::new(settings(&server))
            .unwrap()
            .list_code_signer_approval_requests(request)
            .await
            .unwrap();

        assert_eq!(page.items[0]["status"], "rejected");
        assert_eq!(page.items[1]["status"], "cancelled");
    }

    #[tokio::test]
    async fn adding_one_user_binds_project_signer_member_and_role() {
        let server = MockServer::start().await;
        mount_login(&server, "governance-token").await;
        mount_signer(&server).await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/cert-manager/signers/{SIGNER_ID}/users"
            )))
            .and(body_json(json!({
                "userIds": [MEMBER_ID],
                "emails": [],
                "role": "operator"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "memberships": [member_value(CodeSignerMemberKind::User, "operator")],
                "skipped": [],
                "unresolved": []
            })))
            .expect(1)
            .mount(&server)
            .await;

        let membership = InfisicalClient::new(settings(&server))
            .unwrap()
            .add_code_signer_member(
                &project_id(),
                &signer_id(),
                CodeSignerMemberKind::User,
                &member_id(),
                CodeSignerRole::Operator,
            )
            .await
            .unwrap();

        assert_eq!(
            membership["memberships"][0],
            member_value(CodeSignerMemberKind::User, "operator")
        );
    }

    #[tokio::test]
    async fn every_read_and_change_returns_the_reply() {
        let server = MockServer::start().await;
        mount_login(&server, "governance-token").await;
        mount_signer(&server).await;
        let reply = json!({
            "operations": [{"dataHash": "abc", "errorMessage": "why", "clientMetadata": {"tool": "x"}}],
            "totalCount": 1,
            "data": {"permissions": [[["sign"], "signer", {"id": "x"}]], "memberships": []},
            "newField": [null]
        });
        let base = format!("/api/v1/cert-manager/signers/{SIGNER_ID}");
        for (verb, suffix) in [
            ("GET", "identities".to_owned()),
            ("GET", "effective-identities".to_owned()),
            ("GET", "permissions".to_owned()),
            ("GET", "approval-policy".to_owned()),
            ("GET", "operations".to_owned()),
            ("PUT", "approval-policy".to_owned()),
            ("POST", "requests".to_owned()),
            ("POST", "requests/pre-approve".to_owned()),
            ("POST", format!("requests/{OTHER_ID}/revoke")),
            ("PATCH", format!("identities/{MEMBER_ID}")),
            ("DELETE", format!("identities/{MEMBER_ID}")),
        ] {
            Mock::given(method(verb))
                .and(path(format!("{base}/{suffix}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(&reply))
                .expect(1)
                .mount(&server)
                .await;
        }
        let client = InfisicalClient::new(settings(&server)).unwrap();
        let (project, signer, member) = (project_id(), signer_id(), member_id());
        let kind = CodeSignerMemberKind::Identity;
        let operations = client
            .list_code_signer_signing_operations(CodeSignerSigningOperationListRequest::new(
                project_id(),
                signer_id(),
                PageRequest::new(0, 20).unwrap(),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(operations.items[0], reply["operations"][0]);
        for result in [
            client
                .list_code_signer_members(&project, &signer, kind)
                .await,
            client
                .list_code_signer_effective_members(
                    &project,
                    &signer,
                    CodeSignerEffectiveMemberKind::Identity,
                )
                .await,
            client.get_code_signer_permissions(&project, &signer).await,
            client
                .get_code_signer_approval_policy(&project, &signer)
                .await,
            client
                .replace_code_signer_approval_policy(&project, &signer, replacement_policy())
                .await,
            client
                .create_code_signer_approval_request(&project, &signer, approval_creation())
                .await,
            client
                .pre_approve_code_signer_request(&project, &signer, pre_approval_creation())
                .await,
            client
                .revoke_code_signer_approval_request(
                    &project,
                    &signer,
                    &CodeSignerApprovalRequestId::new(OTHER_ID).unwrap(),
                )
                .await,
            client
                .update_code_signer_member_role(
                    &project,
                    &signer,
                    kind,
                    &member,
                    CodeSignerRole::Auditor,
                )
                .await,
            client
                .remove_code_signer_member(&project, &signer, kind, &member)
                .await,
        ] {
            assert_eq!(result.unwrap(), reply);
        }
    }
}
