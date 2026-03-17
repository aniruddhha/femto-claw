// src/config.rs
//
// This module defines how femto-claw reads configuration from a TOML file and loads secrets securely from
// environment variables or mounted secret files (Docker/Kubernetes secrets).

pub mod config {
    // This imports Path so we can accept file paths for loading configuration and secret files.
    use std::path::Path;
    // This imports PathBuf so we can store owned paths inside configuration structs.
    use std::path::PathBuf;

    // This imports fs so we can read secret files from disk securely.
    use std::fs;

    // This imports Deserialize so TOML text can be parsed into Rust structs.
    use serde::Deserialize;

    // This imports SecretString so secrets are harder to accidentally log or print.
    use secrecy::SecretString;

    // This imports ExposeSecret so we can use secret values only when needed.
    use secrecy::ExposeSecret;

    // This imports thiserror so we can define typed errors for safe failure handling.
    use thiserror::Error;

    // This defines how femto-claw should load a secret without embedding it in the config file.
    #[derive(Debug, Clone, Deserialize)]
    #[serde(tag = "kind", rename_all = "lowercase")]
    pub enum SecretSource {
        // This loads a secret from an environment variable name.
        Env {
            // This is the environment variable name to read.
            var: String,
        },
        // This loads a secret from a file path (recommended for Docker/Kubernetes secrets).
        File {
            // This is the file path to read the secret from.
            path: PathBuf,
        },
    }

    // This impl provides secure secret loading helpers.
    impl SecretSource {
        // This loads a SecretString from the configured source, trimming trailing newlines.
        pub fn load(&self) -> Result<SecretString, ConfigError> {
            match self {
                SecretSource::Env { var } => {
                    let v = std::env::var(var).map_err(|_| {
                        ConfigError::Invalid(format!("missing secret env var: {}", var))
                    })?;
                    let trimmed = v.trim().to_string();
                    if trimmed.is_empty() {
                        return Err(ConfigError::Invalid(format!("secret env var is empty: {}", var)));
                    }
                    Ok(SecretString::new(trimmed))
                }
                SecretSource::File { path } => {
                    let text = fs::read_to_string(path).map_err(ConfigError::ReadFile)?;
                    let trimmed = text.trim().to_string();
                    if trimmed.is_empty() {
                        return Err(ConfigError::Invalid(format!("secret file is empty: {:?}", path)));
                    }
                    Ok(SecretString::new(trimmed))
                }
            }
        }
    }

    // This defines all configuration-related errors in one place so startup can fail fast and safely.
    #[derive(Debug, Error)]
    pub enum ConfigError {
        // This error is returned when a required file cannot be read.
        #[error("failed to read file: {0}")]
        ReadFile(std::io::Error),

        // This error is returned when the TOML text cannot be parsed into expected structures.
        #[error("failed to parse config TOML: {0}")]
        ParseToml(toml::de::Error),

        // This error is returned when parsed config is invalid or missing required values.
        #[error("invalid config: {0}")]
        Invalid(String),
    }

    // This struct holds the Telegram bot configuration needed to receive and send messages.
    #[derive(Debug, Clone, Deserialize)]
    pub struct TelegramConfig {
        // This declares where to load the Telegram bot token from (env or file).
        pub bot_token: SecretSource,
        // This is the public HTTPS URL where Telegram will deliver webhook updates for this bot.
        pub webhook_public_url: String,
        // This declares where to load the Telegram webhook secret token from (env or file).
        pub webhook_secret_token: SecretSource,
        // This is the local address femto-claw will bind to for receiving webhook HTTP requests (e.g., 0.0.0.0:8080).
        pub bind_addr: String,
        // This is the maximum webhook request body size in bytes to prevent abuse.
        pub max_body_bytes: Option<usize>,
    }

    // This struct holds the LLM configuration used only for proposal generation (never direct execution).
    #[derive(Debug, Clone, Deserialize)]
    pub struct LlmConfig {
        // This selects which LLM provider implementation to use (e.g., "anthropic").
        pub provider: String,
        // This is the base URL of the LLM API endpoint (supports vendor-neutral gateways).
        pub base_url: String,
        // This is the model name to request from the provider.
        pub model: String,
        // This declares where to load the LLM API key from (env or file).
        pub api_key: SecretSource,
        // This is the request timeout (seconds) to avoid hanging calls that block the bot.
        pub timeout_seconds: Option<u64>,
    }

    // This struct holds authorization settings that define who can approve proposals.
    #[derive(Debug, Clone, Deserialize)]
    pub struct AuthzConfig {
        // This list contains Telegram user IDs that are allowed to approve “commit” actions.
        pub approver_user_ids: Vec<i64>,
    }

    // This struct holds tool runtime configuration such as where manifests live and how to invoke Docker.
    #[derive(Debug, Clone, Deserialize)]
    pub struct ToolsConfig {
        // This directory contains tool manifest JSON files that define what tools are installed.
        pub tools_dir: PathBuf,
        // This path points to the docker binary used to run isolated tool containers.
        pub docker_binary: PathBuf,
        // This directory is where femto-claw creates per-session workspaces for tool execution.
        pub workspace_base_dir: PathBuf,
    }

    // This struct holds file-system paths used by femto-claw to persist session state and audit logs.
    #[derive(Debug, Clone, Deserialize)]
    pub struct StorageConfig {
        // This path points to the SQLite database file used for sessions, messages, proposals, and approvals.
        pub sqlite_path: PathBuf,
        // This file is where femto-claw writes an append-only global audit log (JSONL) when enabled.
        pub global_audit_log: PathBuf,
        // This controls whether femto-claw mirrors audit events to a JSONL file (default true).
        pub audit_file_enabled: Option<bool>,
    }

    // This struct is the top-level configuration object loaded from femto-claw.toml.
    #[derive(Debug, Clone, Deserialize)]
    pub struct Config {
        // This section controls Telegram connectivity and message transport.
        pub telegram: TelegramConfig,
        // This section controls which LLM provider and model are used for proposal generation.
        pub llm: LlmConfig,
        // This section controls who is allowed to approve proposals.
        pub authz: AuthzConfig,
        // This section controls tool runtime settings like manifest directory and docker binary location.
        pub tools: ToolsConfig,
        // This section controls where state and audit logs are stored.
        pub storage: StorageConfig,
    }

    // This struct contains resolved secrets loaded into memory as SecretString so runtime code never touches raw sources.
    #[derive(Debug, Clone)]
    pub struct ResolvedSecrets {
        // This is the resolved Telegram bot token.
        pub telegram_bot_token: SecretString,
        // This is the resolved Telegram webhook secret token.
        pub telegram_webhook_secret: SecretString,
        // This is the resolved LLM API key.
        pub llm_api_key: SecretString,
    }

    // This function loads configuration from a TOML file and returns it after validation.
    pub fn load_from_file(path: &Path) -> Result<Config, ConfigError> {
        let toml_text = fs::read_to_string(path).map_err(ConfigError::ReadFile)?;
        let cfg: Config = toml::from_str(&toml_text).map_err(ConfigError::ParseToml)?;
        validate(&cfg)?;
        Ok(cfg)
    }

    // This function loads all secrets defined by SecretSource into memory as SecretString.
    pub fn resolve_secrets(cfg: &Config) -> Result<ResolvedSecrets, ConfigError> {
        let telegram_bot_token = cfg.telegram.bot_token.load()?;
        let telegram_webhook_secret = cfg.telegram.webhook_secret_token.load()?;
        let llm_api_key = cfg.llm.api_key.load()?;
        Ok(ResolvedSecrets { telegram_bot_token, telegram_webhook_secret, llm_api_key })
    }

    // This function validates the parsed configuration to ensure required fields are present and safe.
    fn validate(cfg: &Config) -> Result<(), ConfigError> {
        if cfg.telegram.webhook_public_url.trim().is_empty() {
            return Err(ConfigError::Invalid("telegram.webhook_public_url must not be empty".to_string()));
        }
        if cfg.telegram.bind_addr.trim().is_empty() {
            return Err(ConfigError::Invalid("telegram.bind_addr must not be empty".to_string()));
        }
        if cfg.llm.provider.trim().is_empty() {
            return Err(ConfigError::Invalid("llm.provider must not be empty".to_string()));
        }
        if cfg.llm.base_url.trim().is_empty() {
            return Err(ConfigError::Invalid("llm.base_url must not be empty".to_string()));
        }
        if cfg.llm.model.trim().is_empty() {
            return Err(ConfigError::Invalid("llm.model must not be empty".to_string()));
        }
        if cfg.authz.approver_user_ids.is_empty() {
            return Err(ConfigError::Invalid("authz.approver_user_ids must not be empty".to_string()));
        }
        if cfg.tools.tools_dir.as_os_str().is_empty() {
            return Err(ConfigError::Invalid("tools.tools_dir must not be empty".to_string()));
        }
        if cfg.tools.docker_binary.as_os_str().is_empty() {
            return Err(ConfigError::Invalid("tools.docker_binary must not be empty".to_string()));
        }
        if cfg.tools.workspace_base_dir.as_os_str().is_empty() {
            return Err(ConfigError::Invalid("tools.workspace_base_dir must not be empty".to_string()));
        }
        if cfg.storage.sqlite_path.as_os_str().is_empty() {
            return Err(ConfigError::Invalid("storage.sqlite_path must not be empty".to_string()));
        }
        if cfg.storage.global_audit_log.as_os_str().is_empty() {
            return Err(ConfigError::Invalid("storage.global_audit_log must not be empty".to_string()));
        }

        // Ensure directories exist for tools and workspaces
        ensure_dir_exists(&cfg.tools.tools_dir)?;
        ensure_dir_exists(&cfg.tools.workspace_base_dir)?;

        // Ensure SQLite parent exists
        if let Some(parent) = cfg.storage.sqlite_path.parent() {
            ensure_dir_exists(parent)?;
        } else {
            return Err(ConfigError::Invalid("storage.sqlite_path must include a parent directory".to_string()));
        }

        // Ensure audit parent exists
        if let Some(parent) = cfg.storage.global_audit_log.parent() {
            ensure_dir_exists(parent)?;
        } else {
            return Err(ConfigError::Invalid("storage.global_audit_log must include a parent directory".to_string()));
        }

        Ok(())
    }

    // This helper creates a directory if it does not exist, failing safely on errors.
    fn ensure_dir_exists(dir: &Path) -> Result<(), ConfigError> {
        if dir.exists() {
            return Ok(());
        }
        fs::create_dir_all(dir).map_err(|e| ConfigError::Invalid(format!("failed to create dir {:?}: {}", dir, e)))?;
        Ok(())
    }

    // This prevents unused-import warnings after ExposeSecret is used in this module.
    #[allow(dead_code)]
    fn _do_not_log_secrets(secrets: &ResolvedSecrets) {
        let _ = secrets.telegram_bot_token.expose_secret();
    }
}
