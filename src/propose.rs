// src/propose.rs
//
// This module calls Anthropic Claude (Messages API) to generate a strict JSON proposal describing what tool to run,
// while keeping the LLM on the safe “proposal-only” side of the deterministic boundary.

pub mod propose {
    // This imports Duration so we can set network timeouts to avoid hanging requests.
    use std::time::Duration;

    // This imports Deserialize so we can deserialize Claude’s proposal JSON into a typed struct.
    use serde::Deserialize;

    // This imports Value so we can keep tool arguments structured without bloating types.
    use serde_json::Value;

    // This imports SecretString so API keys are protected from accidental logging.
    use secrecy::SecretString;

    // This imports ExposeSecret so we can use the API key only at the last moment.
    use secrecy::ExposeSecret;

    // This imports thiserror so we can define typed, explicit errors for secure failure handling.
    use thiserror::Error;

    // This imports reqwest Client so we can call Claude’s HTTPS API securely over TLS.
    use reqwest::Client;

    // This imports reqwest headers so we can set required Claude headers safely.
    use reqwest::header;

    // This defines a conservative maximum number of characters we will accept for proposal summary to prevent abuse.
    const MAX_SUMMARY_CHARS: usize = 400;

    // This defines allowed risk levels to keep approvals consistent and predictable.
    const ALLOWED_RISK_LEVELS: [&str; 3] = ["low", "medium", "high"];

    // This defines a safe max_tokens value for proposals so responses stay bounded.
    const PROPOSAL_MAX_TOKENS: u32 = 512;

    // This struct is the strict output we expect the model to produce for propose→approve→commit.
    #[derive(Debug, Clone, Deserialize)]
    pub struct Proposal {
        // This is the tool name the system should execute after approval (e.g., "erpnext.customer.create").
        pub tool: String,
        // This is the JSON argument object to pass into the tool execution boundary.
        pub args: Value,
        // This is a short human-readable explanation shown to approvers for safe decision-making.
        pub summary: String,
        // This indicates the risk level so the UI can apply stricter approvals for higher risk actions.
        pub risk_level: String,
    }

    // This defines all proposal-generation errors so callers can handle failures without guesswork.
    #[derive(Debug, Error)]
    pub enum ProposeError {
        // This error is returned when the request to Claude fails at the network layer.
        #[error("llm request failed: {0}")]
        Request(#[from] reqwest::Error),

        // This error is returned when Claude returns a non-success HTTP status.
        #[error("llm returned non-success status: {status}, body={body}")]
        HttpStatus {
            // This is the HTTP status code returned by the provider.
            status: u16,
            // This is a bounded body string used for diagnostics without unbounded memory growth.
            body: String,
        },

        // This error is returned when the response JSON cannot be parsed.
        #[error("failed to parse llm response JSON: {0}")]
        ParseResponse(#[from] serde_json::Error),

        // This error is returned when Claude did not return a text content block.
        #[error("llm response did not contain content text")]
        MissingContentText,

        // This error is returned when the returned content text is not valid JSON.
        #[error("llm content text was not valid JSON: {0}")]
        ParseOutputJson(serde_json::Error),

        // This error is returned when Claude refuses for safety reasons.
        #[error("llm refused request: {0}")]
        Refusal(String),

        // This error is returned when the proposal is missing required fields or violates safety constraints.
        #[error("invalid proposal: {0}")]
        InvalidProposal(String),
    }

    // This struct holds the minimal configuration needed to call Claude for proposals.
    #[derive(Debug, Clone)]
    pub struct LlmClientConfig {
        // This is the base URL for the Anthropic API (e.g., "https://api.anthropic.com").
        pub base_url: String,
        // This is the Claude model id (e.g., "claude-sonnet-4-6").
        pub model: String,
        // This is the Anthropic API key used to authenticate requests.
        pub api_key: SecretString,
        // This is the network timeout used to avoid wedging the bot under provider slowness.
        pub timeout: Duration,
        // This is the required Anthropic version header value (default "2023-06-01").
        pub anthropic_version: String,
    }

    // This struct wraps an HTTP client and provider settings for generating proposals.
    #[derive(Debug, Clone)]
    pub struct LlmClient {
        // This stores the immutable configuration used for every request.
        cfg: LlmClientConfig,
        // This is the underlying HTTP client reused across calls for efficiency and stability.
        http: Client,
    }

    // This impl defines how to build and use an LLM client for single-agent proposal generation.
    impl LlmClient {
        // This function creates a new Claude client with safe defaults and strict timeouts.
        pub fn new(cfg: LlmClientConfig) -> Result<Self, ProposeError> {
            let http = Client::builder()
                .timeout(cfg.timeout)
                .build()?;
            Ok(Self { cfg, http })
        }

        // This function requests a proposal from Claude using Messages API with output_config.format json_schema.
        pub async fn generate_proposal(
            &self,
            system_instructions: &str,
            user_text: &str,
            available_tools: &[(String, String)],
        ) -> Result<Proposal, ProposeError> {
            // This builds the Messages API URL.
            let url = format!("{}/v1/messages", self.cfg.base_url.trim_end_matches('/'));

            // This builds a compact tool catalog string so the model only chooses from installed tools.
            let tools_catalog = render_tools_catalog(available_tools);

            // This builds strict instructions telling the model to output JSON matching our schema.
            let instructions = format!(
                "{}\n\nAvailable tools (choose exactly one tool name from this list):\n{}\n\nOutput ONLY JSON.",
                system_instructions, tools_catalog
            );

            // This defines the JSON schema for proposals so Claude is constrained to valid output.
            let proposal_schema = proposal_json_schema();

            // This builds the Messages API body using output_config.format json_schema.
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

            // This sends the HTTP request to Claude.
            let resp = self.http
                .post(url)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-api-key", self.cfg.api_key.expose_secret())
                .header("anthropic-version", &self.cfg.anthropic_version)
                .json(&body)
                .send()
                .await?;

            let status = resp.status();
            let resp_text = resp.text().await?;

            if !status.is_success() {
                let body = truncate_string(&resp_text, 4000);
                return Err(ProposeError::HttpStatus { status: status.as_u16(), body });
            }

            let resp_json: Value = serde_json::from_str(&resp_text)?;

            // Refusals can return 200 but set stop_reason to "refusal".
            if let Some(sr) = resp_json.get("stop_reason").and_then(|x| x.as_str()) {
                if sr == "refusal" {
                    let msg = extract_first_text(&resp_json).unwrap_or_else(|| "refused".to_string());
                    return Err(ProposeError::Refusal(msg));
                }
            }

            let content_text = extract_first_text(&resp_json).ok_or(ProposeError::MissingContentText)?;

            let proposal_value: Value = serde_json::from_str(&content_text).map_err(ProposeError::ParseOutputJson)?;
            let proposal: Proposal = serde_json::from_value(proposal_value)?;

            validate_proposal(&proposal, available_tools)?;
            Ok(proposal)
        }
    }

    // This function extracts the first text block from Claude’s response.content array.
    fn extract_first_text(resp: &Value) -> Option<String> {
        let content = resp.get("content")?.as_array()?;
        for part in content {
            if part.get("type")?.as_str()? == "text" {
                return part.get("text")?.as_str().map(|s| s.to_string());
            }
        }
        None
    }

    // This function renders a compact list of tools for the model to choose from.
    fn render_tools_catalog(available_tools: &[(String, String)]) -> String {
        let mut out = String::new();
        for (name, desc) in available_tools {
            out.push_str(&format!("- {}: {}\n", name, truncate_string(desc, 140)));
        }
        out
    }

    // This function defines the JSON schema for proposals.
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

    // This function validates a parsed proposal using strict rules beyond JSON schema.
    fn validate_proposal(proposal: &Proposal, available_tools: &[(String, String)]) -> Result<(), ProposeError> {
        if proposal.tool.trim().is_empty() {
            return Err(ProposeError::InvalidProposal("tool must not be empty".to_string()));
        }

        let tool_exists = available_tools.iter().any(|(name, _)| name == &proposal.tool);
        if !tool_exists {
            return Err(ProposeError::InvalidProposal(format!("unknown tool: {}", proposal.tool)));
        }

        if proposal.summary.trim().is_empty() {
            return Err(ProposeError::InvalidProposal("summary must not be empty".to_string()));
        }

        if proposal.summary.chars().count() > MAX_SUMMARY_CHARS {
            return Err(ProposeError::InvalidProposal("summary too long".to_string()));
        }

        let risk = proposal.risk_level.trim().to_lowercase();
        if !ALLOWED_RISK_LEVELS.iter().any(|x| *x == risk) {
            return Err(ProposeError::InvalidProposal("risk_level must be low|medium|high".to_string()));
        }

        Ok(())
    }

    // This helper truncates a string to a maximum number of characters for safe logging and display.
    fn truncate_string(s: &str, max_chars: usize) -> String {
        if s.chars().count() <= max_chars {
            return s.to_string();
        }
        let truncated: String = s.chars().take(max_chars).collect();
        format!("{}…", truncated)
    }
}
