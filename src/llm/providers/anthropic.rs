// src/llm/providers/anthropic.rs
//
// This module implements the Anthropic Claude provider using the Messages API with structured output constraints.

pub mod anthropic {
    // This imports Value so we can parse provider responses and handle JSON schema output.
    use serde_json::Value;

    // This imports ExposeSecret so we can use the API key only at the last moment.
    use secrecy::ExposeSecret;

    // This imports reqwest Client so we can call Claude’s HTTPS API securely over TLS.
    use reqwest::Client;

    // This imports reqwest headers so we can set required Claude headers safely.
    use reqwest::header;

    // This imports Proposal and validation so we can return stable proposals.
    use crate::llm::proposal::proposal::{Proposal, validate_proposal};

    // This imports provider error type so we can return consistent failures.
    use crate::llm::LlmError;
    use crate::llm::AnthropicConfig;

    // This defines a safe max_tokens value for proposals so responses stay bounded.
    const PROPOSAL_MAX_TOKENS: u32 = 512;

    #[derive(Debug, Clone)]
    pub struct AnthropicProvider {
        cfg: AnthropicConfig,
        http: Client,
    }

    impl AnthropicProvider {
        pub fn new(cfg: AnthropicConfig) -> Result<Self, String> {
            let http = Client::builder()
                .timeout(cfg.timeout)
                .build()
                .map_err(|e| format!("failed to build http client: {}", e))?;
            Ok(Self { cfg, http })
        }

        fn extract_first_text(resp: &Value) -> Option<String> {
            let content = resp.get("content")?.as_array()?;
            for part in content {
                if part.get("type")?.as_str()? == "text" {
                    return part.get("text")?.as_str().map(|s| s.to_string());
                }
            }
            None
        }

        fn truncate_string(s: &str, max_chars: usize) -> String {
            if s.chars().count() <= max_chars {
                return s.to_string();
            }
            let truncated: String = s.chars().take(max_chars).collect();
            format!("{}…", truncated)
        }

        fn render_tools_catalog(available_tools: &[(String, String)]) -> String {
            let mut out = String::new();
            for (name, desc) in available_tools {
                out.push_str(&format!("- {}: {}\n", name, Self::truncate_string(desc, 140)));
            }
            out
        }

        fn proposal_json_schema() -> Value {
            serde_json::json!({
                "type": "object",
                "properties": {
                    "tool": { "type": "string" },
                    "args": { "type": "object" },
                    "summary": { "type": "string" },
                    "risk_level": { "type": "string", "enum": ["low", "medium", "high"] }
                },
                "required": ["tool", "args", "summary", "risk_level"],
                "additionalProperties": false
            })
        }

        async fn generate_internal(
            &self,
            system_instructions: &str,
            user_text: &str,
            available_tools: &[(String, String)],
        ) -> Result<Proposal, LlmError> {
            let url = format!("{}/v1/messages", self.cfg.base_url.trim_end_matches('/'));

            let tools_catalog = Self::render_tools_catalog(available_tools);
            let instructions = format!(
                "{}\n\nAvailable tools (choose exactly one tool name from this list):\n{}\n\nOutput ONLY JSON.",
                system_instructions, tools_catalog
            );

            let proposal_schema = Self::proposal_json_schema();

            let body = serde_json::json!({
                "model": self.cfg.model,
                "max_tokens": PROPOSAL_MAX_TOKENS,
                "system": instructions,
                "messages": [
                    { "role": "user", "content": user_text }
                ],
                "output_config": {
                    "format": {
                        "type": "json_schema",
                        "schema": proposal_schema
                    }
                }
            });

            let resp = self.http
                .post(url)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-api-key", self.cfg.api_key.expose_secret())
                .header("anthropic-version", &self.cfg.anthropic_version)
                .json(&body)
                .send()
                .await
                .map_err(|e| LlmError::Provider(format!("request failed: {}", e)))?;

            let status = resp.status();
            let resp_text = resp.text().await.map_err(|e| LlmError::Provider(format!("read body failed: {}", e)))?;

            if !status.is_success() {
                return Err(LlmError::Provider(format!("http status {} body {}", status.as_u16(), Self::truncate_string(&resp_text, 2000))));
            }

            let resp_json: Value = serde_json::from_str(&resp_text).map_err(|e| LlmError::Provider(format!("parse response json failed: {}", e)))?;

            if let Some(sr) = resp_json.get("stop_reason").and_then(|x| x.as_str()) {
                if sr == "refusal" {
                    let msg = Self::extract_first_text(&resp_json).unwrap_or_else(|| "refused".to_string());
                    return Err(LlmError::Provider(format!("refusal: {}", msg)));
                }
            }

            let content_text = Self::extract_first_text(&resp_json).ok_or_else(|| LlmError::Provider("missing content text".to_string()))?;

            let proposal_value: Value = serde_json::from_str(&content_text).map_err(|e| LlmError::Provider(format!("output not valid json: {}", e)))?;
            let proposal: Proposal = serde_json::from_value(proposal_value).map_err(|e| LlmError::Provider(format!("output not matching schema: {}", e)))?;

            validate_proposal(&proposal, available_tools)?;
            Ok(proposal)
        }
    }

    impl AnthropicProvider {
        pub async fn generate_proposal(
            &self,
            system_instructions: &str,
            user_text: &str,
            available_tools: &[(String, String)],
        ) -> Result<Proposal, LlmError> {
            self.generate_internal(system_instructions, user_text, available_tools).await
        }
    }
}
