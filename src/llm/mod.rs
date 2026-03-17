// src/llm/mod.rs
//
// This module defines a production-grade, dyn-free provider architecture for LLM proposal generation.
// Provider selection happens via configuration, implemented as an enum dispatch (no trait objects).

pub mod proposal;
pub mod providers;

use std::time::Duration;

use secrecy::SecretString;
use thiserror::Error;

pub use crate::llm::proposal::proposal::Proposal;
use crate::llm::proposal::proposal::ProposalValidationError;

use crate::llm::providers::anthropic::anthropic::AnthropicProvider;

#[derive(Debug, Error)]
pub enum LlmError {
    #[error("provider error: {0}")]
    Provider(String),

    #[error("proposal validation error: {0}")]
    Validation(#[from] ProposalValidationError),
}

#[derive(Debug, Clone)]
pub struct AnthropicConfig {
    pub base_url: String,
    pub model: String,
    pub api_key: SecretString,
    pub anthropic_version: String,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub enum LlmProviderImpl {
    Anthropic(AnthropicProvider),
}

impl LlmProviderImpl {
    pub fn from_anthropic(cfg: AnthropicConfig) -> Result<Self, LlmError> {
        let p = AnthropicProvider::new(cfg).map_err(LlmError::Provider)?;
        Ok(LlmProviderImpl::Anthropic(p))
    }

    pub async fn generate_proposal(
        &self,
        system_instructions: &str,
        user_text: &str,
        available_tools: &[(String, String)],
    ) -> Result<Proposal, LlmError> {
        match self {
            LlmProviderImpl::Anthropic(p) => p.generate_proposal(system_instructions, user_text, available_tools).await,
        }
    }
}
