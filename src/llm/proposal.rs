// src/llm/proposal.rs
//
// This module defines the normalized Proposal type and validation rules that remain constant across LLM providers.

pub mod proposal {
    // This imports Deserialize so we can deserialize provider output into a typed proposal.
    use serde::Deserialize;

    // This imports Value so tool arguments can stay structured without creating many nested Rust types.
    use serde_json::Value;

    // This imports thiserror so we can define a precise validation error type.
    use thiserror::Error;

    // This defines a conservative maximum summary length to keep messages safe and small.
    const MAX_SUMMARY_CHARS: usize = 400;

    // This defines allowed risk levels to keep approvals consistent and predictable.
    const ALLOWED_RISK_LEVELS: [&str; 3] = ["low", "medium", "high"];

    // This struct is the strict output we expect the model to produce for propose→approve→commit.
    #[derive(Debug, Clone, Deserialize)]
    pub struct Proposal {
        // This is the tool name the system should execute after approval (e.g., "erpnext.customer.create").
        pub tool: String,
        // This is the JSON argument object to pass into the tool execution boundary.
        pub args: Value,
        // This is a short human-readable explanation shown to approvers for safe decision-making.
        pub summary: String,
        // This indicates the risk level so the system can apply stricter approvals for higher risk actions.
        pub risk_level: String,
    }

    // This defines all validation errors so provider outputs cannot bypass safety checks.
    #[derive(Debug, Error)]
    pub enum ProposalValidationError {
        // This error is returned when the tool name is empty.
        #[error("tool must not be empty")]
        EmptyTool,

        // This error is returned when the tool is not in the installed tool registry.
        #[error("unknown tool: {0}")]
        UnknownTool(String),

        // This error is returned when summary is empty.
        #[error("summary must not be empty")]
        EmptySummary,

        // This error is returned when summary is too long.
        #[error("summary too long")]
        SummaryTooLong,

        // This error is returned when risk_level is invalid.
        #[error("risk_level must be low|medium|high")]
        InvalidRisk,

        // This error is returned when args is not an object.
        #[error("args must be a JSON object")]
        ArgsNotObject,
    }

    // This validates a proposal against local business rules and installed tools.
    pub fn validate_proposal(proposal: &Proposal, available_tools: &[(String, String)]) -> Result<(), ProposalValidationError> {
        if proposal.tool.trim().is_empty() {
            return Err(ProposalValidationError::EmptyTool);
        }

        let tool_exists = available_tools.iter().any(|(name, _)| name == &proposal.tool);
        if !tool_exists {
            return Err(ProposalValidationError::UnknownTool(proposal.tool.clone()));
        }

        if proposal.summary.trim().is_empty() {
            return Err(ProposalValidationError::EmptySummary);
        }

        if proposal.summary.chars().count() > MAX_SUMMARY_CHARS {
            return Err(ProposalValidationError::SummaryTooLong);
        }

        let risk = proposal.risk_level.trim().to_lowercase();
        if !ALLOWED_RISK_LEVELS.iter().any(|x| *x == risk) {
            return Err(ProposalValidationError::InvalidRisk);
        }

        if !proposal.args.is_object() {
            return Err(ProposalValidationError::ArgsNotObject);
        }

        Ok(())
    }
}
