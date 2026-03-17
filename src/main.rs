// src/main.rs
//
// This file wires femto-claw modules into a minimal webhook-first Telegram bot that can:
// 1) load config,
// 2) initialize SQLite schema,
// 3) set Telegram webhook,
// 4) receive webhook updates,
// 5) store messages and proposals in SQLite,
// 6) present approve/reject buttons,
// 7) on approval, execute the proposed tool in Docker and report the result.

// This declares modules so the compiler can find them.
mod config;
mod audit;
mod db;
mod session;
mod tools;
mod llm;
mod approve;
mod telegram;
mod workspace;

// This imports Path so we can load configuration from a file path.
use std::path::Path;
// This imports Duration so we can set strict network timeouts.
use std::time::Duration;

// This imports serde_json::json so we can build structured audit metadata.
use serde_json::json;

// This imports tokio mpsc so we can receive webhook updates from the HTTP server.
use tokio::sync::mpsc;

// This imports the config loader so we can read femto-claw.toml.
use config::config::{load_from_file, resolve_secrets};
// This imports the audit logger so we can record system events immutably.
use audit::audit::{AuditEvent, AuditSink};
// This imports the database wrapper so we can initialize schema.
use db::db::Db;
// This imports the session store so we can persist sessions/messages/proposals.
use session::session::{SessionStore, SessionMessage};
use llm::{LlmProviderImpl, AnthropicConfig};
// This imports the LLM client so we can generate proposals from user messages.
// This imports approver policy so approvals are restricted.
use approve::approve::ApproverPolicy;
// This imports Telegram client and webhook server so we can register webhook and receive updates.
use telegram::telegram::{TelegramClient, TelegramClientConfig, serve_webhook, Update, InlineKeyboardButton, InlineKeyboardMarkup};
// This imports tool registry and executor so approved proposals can be executed inside Docker.
use tools::tools::{ToolRegistry, ToolCall, execute_tool};
use workspace::workspace::get_or_create_session_workspace;

// This selects the default configuration file name used by femto-claw.
const DEFAULT_CONFIG_FILE: &str = "femto-claw.toml";

// This defines the callback action prefix for approval.
const CB_APPROVE: &str = "approve";
// This defines the callback action prefix for rejection.
const CB_REJECT: &str = "reject";

// This returns the current time in milliseconds since epoch for database timestamps.
fn make_nonce(chat_id: i64, proposal_id: &str) -> String {
    use blake3::Hasher;
    let mut h = Hasher::new();
    h.update(chat_id.to_string().as_bytes());
    h.update(&[0u8]);
    h.update(proposal_id.as_bytes());
    h.update(&[0u8]);
    h.update(now_ms().to_string().as_bytes());
    h.finalize().to_hex().to_string()
}

fn now_ms() -> u128 {
    use std::time::SystemTime;
    use std::time::UNIX_EPOCH;
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    dur.as_millis()
}

// This is the async entrypoint so we can run the HTTP server and call external APIs safely.
#[tokio::main]
async fn main() {
    // This chooses the config path (default file in current working directory) to keep the system tiny.
    let cfg_path = Path::new(DEFAULT_CONFIG_FILE);

    // This loads and validates configuration from disk so runtime starts in a safe state.
    let cfg = match load_from_file(cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {}", e);
            std::process::exit(2);
        }
    };

    // This resolves secrets from env/files so no API keys live in femto-claw.toml.
    let secrets = match resolve_secrets(&cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("secret resolution error: {}", e);
            std::process::exit(5);
        }
    };

    // This initializes the global audit logger so we can record immutable activity.
    let audit = AuditSink::new(cfg.storage.sqlite_path.clone(), cfg.storage.global_audit_log.clone(), cfg.storage.audit_file_enabled.unwrap_or(true));

    // This records a startup audit event so operators can see when the process began.
    let _ = audit.log(&AuditEvent::new("startup", None, json!({ "app": "femto-claw" })).unwrap());

    // This initializes the SQLite database schema so persistence works from the first request.
    let db = Db::new(cfg.storage.sqlite_path.clone());
    let init_res = db.init_schema();
    if init_res.is_err() {
        eprintln!("database schema init failed");
        std::process::exit(3);
    }

    // This creates a session store backed by the SQLite file for all session operations.
    let store = SessionStore::new(cfg.storage.sqlite_path.clone());

    // This builds the Telegram Bot API client with a strict timeout for reliability.
    let tg_client = TelegramClient::new(TelegramClientConfig {
        bot_token: secrets.telegram_bot_token.clone(),
        timeout: Duration::from_secs(15),
    }).unwrap();

    // This registers the webhook with Telegram so updates are delivered to our public URL.
    let _ = tg_client.set_webhook(&cfg.telegram.webhook_public_url, &secrets.telegram_webhook_secret).await;

    // This creates an mpsc channel so the webhook HTTP server can forward updates to the app loop.
    let (tx, mut rx) = mpsc::channel::<Update>(256);

    // This starts the webhook server in a background task so the main loop can process updates.
    {
        let bind_addr = cfg.telegram.bind_addr.clone();
        let webhook_secret = secrets.telegram_webhook_secret.clone();
        let max_body = cfg.telegram.max_body_bytes;
        tokio::spawn(async move {
            let _ = serve_webhook(&bind_addr, &webhook_secret, max_body, tx).await;
        });
    }

    // This builds the LLM client used to generate strict JSON proposals.
    let llm = if cfg.llm.provider.trim().to_lowercase() == "anthropic" {
        LlmProviderImpl::from_anthropic(AnthropicConfig {
            base_url: cfg.llm.base_url.clone(),
            model: cfg.llm.model.clone(),
            api_key: secrets.llm_api_key.clone(),
            anthropic_version: "2023-06-01".to_string(),
            timeout: Duration::from_secs(cfg.llm.timeout_seconds.unwrap_or(30)),
        }).unwrap()
    } else {
        eprintln!("unsupported llm.provider: {}", cfg.llm.provider);
        std::process::exit(6);
    };

    // This builds the approver policy from config so only authorized users can approve commits.
    let approver_policy = ApproverPolicy::new(&cfg.authz.approver_user_ids);

    // This loads the tool registry once at startup so tool lookup is fast and deterministic.
    let tool_registry = match ToolRegistry::load_from_dir(&cfg.tools.tools_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("tool registry load failed: {}", e);
            std::process::exit(4);
        }
    };

    // This defines fixed system instructions that force the model to propose only and never execute.
    let system_instructions = "You are femto-claw. You MUST output only JSON matching the schema. Choose exactly one tool from the list. Never include secrets. Only propose actions; execution requires human approval.";

    // This loops forever receiving validated Telegram updates from the webhook server.
    while let Some(update) = rx.recv().await {
        // This handles callback query updates for approve/reject button clicks.
        if let Some(cb) = update.callback_query {
            let data = match cb.data { Some(d) => d, None => continue };
            let _ = tg_client.answer_callback_query(&cb.id, "received").await;
            let msg = match cb.message { Some(m) => m, None => continue };
            let chat_id = msg.chat.id;
            let parts: Vec<&str> = data.split(':').collect();
            if parts.len() != 3 {
                let _ = tg_client.send_message(chat_id, "Invalid action.").await;
                continue;
            }
            let action = parts[0];
            let proposal_id = parts[1];
            let nonce = parts[2];

            // This enforces authorization using ApproverPolicy before writing approvals to SQLite.
            if !approver_policy.is_approver(cb.from.id) {
                let _ = tg_client.send_message(chat_id, "Not authorized to approve.").await;
                continue;
            }

            let rec = match store.load_proposal_with_session(proposal_id) {
                Ok(r) => r,
                Err(_) => {
                    let _ = tg_client.send_message(chat_id, "Proposal not found or not pending.").await;
                    continue;
                }
            };
            if rec.nonce != nonce {
                let _ = tg_client.send_message(chat_id, "Invalid or expired action.").await;
                continue;
            }

            if action == CB_APPROVE {
                let _ = store.mark_approved(proposal_id, cb.from.id, now_ms(), None);
                let rec = match store.load_proposal_with_session(proposal_id) {
                    Ok(r) => r,
                    Err(_) => {
                        let _ = tg_client.send_message(chat_id, "Proposal not found.").await;
                        continue;
                    }
                };
                let proposal = rec.proposal;
                let workspace_dir = match get_or_create_session_workspace(&cfg.tools.workspace_base_dir, &rec.session_id) {
                    Ok(p) => p,
                    Err(_) => {
                        let _ = tg_client.send_message(chat_id, "Could not prepare workspace.").await;
                        continue;
                    }
                };
                let call = ToolCall {
                    id: format!("{}_{}", chat_id, proposal_id),
                    tool: proposal.tool.clone(),
                    args: proposal.args.clone(),
                    session_id: rec.session_id.clone(),
                    dry_run: false,
                };
                let result = execute_tool(&tool_registry, &cfg.tools.tools_dir, &cfg.tools.docker_binary, &workspace_dir, &call);
                match result {
                    Ok(r) => { let _ = tg_client.send_message(chat_id, &format!("Executed. ok={}, data={}", r.ok, r.data)).await; }
                    Err(e) => { let _ = tg_client.send_message(chat_id, &format!("Execution failed: {}", e)).await; }
                }
                continue;
            }

            if action == CB_REJECT {
                let _ = store.mark_rejected(proposal_id, cb.from.id, now_ms(), None);
                let _ = tg_client.send_message(chat_id, "Rejected.").await;
                continue;
            }

            let _ = tg_client.send_message(chat_id, "Unknown action.").await;
            continue;
        }

        // This handles message updates for proposal generation.
        if let Some(msg) = update.message {
            let chat_id = msg.chat.id;
            let user_id = msg.from.as_ref().map(|u| u.id).unwrap_or(0);
            let text = match msg.text { Some(t) => t, None => continue };

            // This opens or creates a session record in SQLite.
            let session = match store.open_or_create_session("telegram", &chat_id.to_string(), now_ms()) {
                Ok(s) => s,
                Err(_) => continue,
            };

            // This inserts the incoming message into SQLite for persistence.
            let sm = SessionMessage { ts_ms: (msg.date as u128) * 1000, user_id: user_id.to_string(), text: text.clone() };
            let _ = store.insert_message(&session.session_id, &sm);

            // This builds the tool list for the LLM by reading installed manifests.
            let available_tools: Vec<(String, String)> = tool_registry.all().iter().map(|m| (m.name.clone(), m.description.clone())).collect();

            // This generates a proposal via LLM.
            let proposal = match llm.generate_proposal(system_instructions, &text, &available_tools).await {
                Ok(r) => r,
                Err(e) => { let _ = tg_client.send_message(chat_id, &format!("Could not generate proposal: {}", e)).await; continue; }
            };

            // This allocates a new proposal id from SQLite.
            let proposal_id = match store.next_proposal_id(&session.session_id) {
                Ok(pid) => pid,
                Err(_) => { let _ = tg_client.send_message(chat_id, "Could not allocate proposal id.").await; continue; }
            };

            // This stores the proposal in SQLite.
            let nonce = make_nonce(chat_id, &proposal_id);
            let _ = store.store_proposal(&session.session_id, &proposal_id, &proposal, &nonce, now_ms());

            // This formats the proposal message text.
            let body = format!("PROPOSAL {}\nTool: {}\nRisk: {}\nSummary: {}", proposal_id, proposal.tool, proposal.risk_level, proposal.summary);

            // This builds the inline keyboard.
            let keyboard = InlineKeyboardMarkup {
                inline_keyboard: vec![vec![
                    InlineKeyboardButton { text: "✅ Approve".to_string(), callback_data: format!("{}:{}:{}", CB_APPROVE, proposal_id, nonce) },
                    InlineKeyboardButton { text: "❌ Reject".to_string(), callback_data: format!("{}:{}:{}", CB_REJECT, proposal_id, nonce) },
                ]],
            };

            // This sends the proposal with approve/reject buttons.
            let _ = tg_client.send_message_with_inline_keyboard(chat_id, &body, keyboard).await;
        }
    }
}
