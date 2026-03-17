// src/approve.rs
//
// This module implements the propose→approve→commit state machine so femto-claw can safely require human approval before any tool execution.

pub mod approve {
    // This imports HashSet so we can check approver membership in O(1) time.
    use std::collections::HashSet;

    // This imports serde so we can serialize and deserialize approval state deterministically.
    use serde::{Deserialize, Serialize};

    // This imports thiserror so we can define explicit errors for safe approval handling.
    use thiserror::Error;

    // This imports Value so we can store the proposal JSON blob without coupling to specific proposal versions.
    use serde_json::Value;

    // This defines all approval-related errors so callers can handle them securely.
    #[derive(Debug, Error)]
    pub enum ApprovalError {
        // This error is returned when a user without approval rights tries to approve or reject.
        #[error("user is not authorized to approve")]
        NotAuthorized,

        // This error is returned when there is no pending proposal to approve or reject.
        #[error("no pending proposal")]
        NoPendingProposal,

        // This error is returned when the proposal id does not match the pending proposal id.
        #[error("proposal id mismatch")]
        ProposalIdMismatch,

        // This error is returned when the approval state is invalid for the requested transition.
        #[error("invalid state transition: {0}")]
        InvalidTransition(String),
    }

    // This enum represents the lifecycle state of a proposal within a session.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub enum ProposalStatus {
        // This indicates no proposal is currently pending in the session.
        None,
        // This indicates a proposal exists and is waiting for approval.
        Proposed,
        // This indicates the proposal was approved and is ready to commit.
        Approved,
        // This indicates the proposal was rejected and should not be executed.
        Rejected,
        // This indicates the proposal was executed.
        Executed,
        // This indicates the proposal execution was verified as correct.
        Verified,
        // This indicates the proposal execution failed.
        Failed,
    }

    // This struct stores the pending proposal and its lifecycle status for a single session.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ApprovalState {
        // This stores the current proposal id, if any, so we can enforce correct approvals.
        pub proposal_id: Option<String>,
        // This stores the current proposal JSON so we can re-render and execute deterministically.
        pub proposal_json: Option<Value>,
        // This stores the current status of the proposal within the lifecycle.
        pub status: ProposalStatus,
        // This stores who approved or rejected the proposal, if applicable, for auditability.
        pub approved_by: Option<i64>,
        // This stores when the proposal was approved or rejected, in milliseconds since epoch, for auditability.
        pub approved_at_ms: Option<u128>,
        // This stores an optional human note associated with approval or rejection for compliance workflows.
        pub approval_note: Option<String>,
    }

    // This impl provides a safe default approval state.
    impl Default for ApprovalState {
        // This returns an empty state where no proposal is pending.
        fn default() -> Self {
            // This constructs a state with no proposal and a None status.
            Self {
                proposal_id: None,
                proposal_json: None,
                status: ProposalStatus::None,
                approved_by: None,
                approved_at_ms: None,
                approval_note: None,
            }
        }
    }

    // This struct checks whether a user is allowed to approve proposals.
    #[derive(Debug, Clone)]
    pub struct ApproverPolicy {
        // This set stores the allowed approver Telegram user IDs for quick membership checks.
        approvers: HashSet<i64>,
    }

    // This impl provides authorization checks and construction helpers for approver policy.
    impl ApproverPolicy {
        // This creates an approver policy from a list of Telegram user IDs.
        pub fn new(approver_user_ids: &[i64]) -> Self {
            // This collects the ids into a hash set so we can check authorization efficiently.
            let approvers = approver_user_ids.iter().copied().collect::<HashSet<i64>>();
            // This returns the policy object used to authorize approvals.
            Self { approvers }
        }

        // This returns true if the actor is authorized to approve or reject proposals.
        pub fn is_approver(&self, actor_user_id: i64) -> bool {
            // This checks membership in the approver set to decide authorization.
            self.approvers.contains(&actor_user_id)
        }
    }

    // This function sets a new pending proposal, moving the state to Proposed.
    pub fn set_proposal(state: &mut ApprovalState, proposal_id: String, proposal_json: Value) -> Result<(), ApprovalError> {
        // This prevents overwriting an existing pending proposal unless the previous one is completed.
        if state.status == ProposalStatus::Proposed || state.status == ProposalStatus::Approved {
            // This returns an error so callers can reject concurrent proposals without losing state.
            return Err(ApprovalError::InvalidTransition("cannot replace an active proposal".to_string()));
        }

        // This stores the new proposal id so future approvals must refer to this exact proposal.
        state.proposal_id = Some(proposal_id);
        // This stores the proposal JSON so the system can re-render and execute the same payload after approval.
        state.proposal_json = Some(proposal_json);
        // This sets status to Proposed so the UI can show approve/reject actions.
        state.status = ProposalStatus::Proposed;
        // This clears any previous approval metadata so each proposal has clean audit fields.
        state.approved_by = None;
        // This clears any previous approval timestamp so audit data remains correct.
        state.approved_at_ms = None;
        // This clears any previous approval note to avoid leaking prior approval context.
        state.approval_note = None;

        // This returns success once the new proposal is safely stored.
        Ok(())
    }

    // This function rejects the pending proposal, requiring authorization and correct proposal id.
    pub fn reject(
        policy: &ApproverPolicy,
        state: &mut ApprovalState,
        actor_user_id: i64,
        proposal_id: &str,
        note: Option<String>,
    ) -> Result<(), ApprovalError> {
        // This enforces that only authorized approvers can reject proposals.
        if !policy.is_approver(actor_user_id) {
            // This returns NotAuthorized so callers can deny the action without ambiguity.
            return Err(ApprovalError::NotAuthorized);
        }

        // This ensures a proposal exists before we attempt to reject it.
        if state.status != ProposalStatus::Proposed {
            // This returns NoPendingProposal so the UI can explain there is nothing to reject.
            return Err(ApprovalError::NoPendingProposal);
        }

        // This ensures the provided proposal id matches the pending proposal id to prevent race conditions.
        if state.proposal_id.as_deref() != Some(proposal_id) {
            // This returns a mismatch error so approvals cannot target the wrong proposal.
            return Err(ApprovalError::ProposalIdMismatch);
        }

        // This sets status to Rejected so the system will not execute the proposal.
        state.status = ProposalStatus::Rejected;
        // This records who rejected the proposal for auditability.
        state.approved_by = Some(actor_user_id);
        // This records the current time for auditability using a millisecond timestamp.
        state.approved_at_ms = Some(now_ms()?);
        // This stores an optional rejection note to support compliance workflows.
        state.approval_note = note;

        // This returns success once rejection is recorded.
        Ok(())
    }

    // This function approves the pending proposal, requiring authorization and correct proposal id.
    pub fn approve(
        policy: &ApproverPolicy,
        state: &mut ApprovalState,
        actor_user_id: i64,
        proposal_id: &str,
        note: Option<String>,
    ) -> Result<(), ApprovalError> {
        // This enforces that only authorized approvers can approve proposals.
        if !policy.is_approver(actor_user_id) {
            // This returns NotAuthorized so callers can deny the action without ambiguity.
            return Err(ApprovalError::NotAuthorized);
        }

        // This ensures a proposal is in Proposed status before approval.
        if state.status != ProposalStatus::Proposed {
            // This returns NoPendingProposal because only Proposed proposals can be approved.
            return Err(ApprovalError::NoPendingProposal);
        }

        // This ensures the provided proposal id matches the pending proposal id to prevent approving the wrong action.
        if state.proposal_id.as_deref() != Some(proposal_id) {
            // This returns a mismatch error so approvals cannot target the wrong proposal.
            return Err(ApprovalError::ProposalIdMismatch);
        }

        // This sets status to Approved so the executor may commit the tool call.
        state.status = ProposalStatus::Approved;
        // This records who approved the proposal for auditability.
        state.approved_by = Some(actor_user_id);
        // This records when the proposal was approved for auditability.
        state.approved_at_ms = Some(now_ms()?);
        // This stores an optional approval note for governance workflows.
        state.approval_note = note;

        // This returns success once approval is recorded.
        Ok(())
    }

    // This function marks an approved proposal as executed after tool execution completes.
    pub fn mark_executed(state: &mut ApprovalState, proposal_id: &str) -> Result<(), ApprovalError> {
        // This ensures the current status is Approved before moving to Executed.
        if state.status != ProposalStatus::Approved {
            // This returns an explicit error because marking executed from other states is unsafe.
            return Err(ApprovalError::InvalidTransition("can only mark executed from Approved".to_string()));
        }

        // This ensures the proposal id matches to prevent mixing results between proposals.
        if state.proposal_id.as_deref() != Some(proposal_id) {
            // This returns a mismatch error to preserve deterministic state transitions.
            return Err(ApprovalError::ProposalIdMismatch);
        }

        // This transitions the state to Executed to indicate the tool call has been performed.
        state.status = ProposalStatus::Executed;

        // This returns success after the state is updated.
        Ok(())
    }

    // This function marks an executed proposal as verified after a read-back check succeeds.
    pub fn mark_verified(state: &mut ApprovalState, proposal_id: &str) -> Result<(), ApprovalError> {
        // This ensures the current status is Executed before moving to Verified.
        if state.status != ProposalStatus::Executed {
            // This returns an explicit error because verification must follow execution.
            return Err(ApprovalError::InvalidTransition("can only mark verified from Executed".to_string()));
        }

        // This ensures the proposal id matches to prevent verifying the wrong proposal.
        if state.proposal_id.as_deref() != Some(proposal_id) {
            // This returns a mismatch error so verification cannot target a different proposal.
            return Err(ApprovalError::ProposalIdMismatch);
        }

        // This transitions the state to Verified to indicate the action was confirmed.
        state.status = ProposalStatus::Verified;

        // This returns success after verification state is set.
        Ok(())
    }

    // This function marks a proposal as failed if tool execution fails.
    pub fn mark_failed(state: &mut ApprovalState, proposal_id: &str) -> Result<(), ApprovalError> {
        // This ensures the proposal id matches so failures are associated with the correct proposal.
        if state.proposal_id.as_deref() != Some(proposal_id) {
            // This returns a mismatch error so we do not corrupt state with unrelated failures.
            return Err(ApprovalError::ProposalIdMismatch);
        }

        // This transitions the state to Failed so the UI can report and require a new proposal.
        state.status = ProposalStatus::Failed;

        // This returns success after failure state is recorded.
        Ok(())
    }

    // This helper returns the current wall-clock time in milliseconds for audit timestamps.
    fn now_ms() -> Result<u128, ApprovalError> {
        // This imports SystemTime so we can timestamp approvals without external dependencies.
        use std::time::SystemTime;
        // This imports UNIX_EPOCH so we can compute milliseconds since epoch.
        use std::time::UNIX_EPOCH;

        // This reads the current system time from the OS.
        let now = SystemTime::now();
        // This converts the time into a duration since epoch, failing if the clock is invalid.
        let dur = now.duration_since(UNIX_EPOCH).map_err(|_| ApprovalError::InvalidTransition("invalid system clock".to_string()))?;
        // This returns milliseconds since epoch for stable audit timestamps.
        Ok(dur.as_millis())
    }
}
