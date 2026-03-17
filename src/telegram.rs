// src/telegram.rs
//
// This module provides Telegram webhook ingestion (HTTP server) and Telegram API helpers
// so femto-claw can receive updates efficiently and respond back to chats with inline approval buttons.

pub mod telegram {
    // This imports Arc so we can share webhook state across request handlers safely.
    use std::sync::Arc;
    // This imports Duration so we can enforce strict timeouts for outbound Telegram API calls.
    use std::time::Duration;

    // This imports mpsc so we can forward validated updates to the application without tight coupling.
    use tokio::sync::mpsc;

    // This imports Deserialize so we can parse Telegram updates from JSON.
    use serde::Deserialize;
    // This imports Serialize so we can send inline keyboard JSON to Telegram.
    use serde::Serialize;

    // This imports SecretString so secrets are protected from accidental logging.
    use secrecy::SecretString;
    // This imports ExposeSecret so we can use secret values only at the last moment.
    use secrecy::ExposeSecret;

    // This imports thiserror so we can define typed errors for secure Telegram operations.
    use thiserror::Error;

    // This imports reqwest Client so we can call Telegram HTTPS APIs securely.
    use reqwest::Client;
    // This imports reqwest header types so we can set headers safely.
    use reqwest::header;

    // This imports axum Router so we can serve a webhook endpoint efficiently.
    use axum::Router;
    // This imports axum routing helpers so we can map POST routes to handlers.
    use axum::routing::{get, post};

    // This imports axum State extractor so we can access shared webhook state in handlers.
    use axum::extract::State;
    // This imports HeaderMap so we can read the Telegram secret header for verification.
    use axum::http::HeaderMap;
    // This imports Bytes so we can parse the raw request body without unnecessary copies.
    use axum::body::Bytes;

    // This imports IntoResponse so we can return HTTP responses easily.
    use axum::response::IntoResponse;
    // This imports StatusCode so we can return explicit HTTP error codes for invalid requests.
    use axum::http::StatusCode;

    // This imports DefaultBodyLimit so we can cap webhook request sizes to prevent abuse.
    use axum::extract::DefaultBodyLimit;

    // This defines a hard cap for webhook request bodies to keep memory usage bounded even if config is wrong.
    const HARD_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

    // This defines the header name Telegram uses to pass the webhook verification secret token.
    const TELEGRAM_SECRET_HEADER: &str = "x-telegram-bot-api-secret-token";

    // This defines all Telegram-related errors so callers can handle failures deterministically.
    #[derive(Debug, Error)]
    pub enum TelegramError {
        // This error is returned when building the HTTP client fails.
        #[error("failed to build http client: {0}")]
        ClientBuild(#[from] reqwest::Error),

        // This error is returned when Telegram API returns a non-success status.
        #[error("telegram api returned non-success status: {status}, body={body}")]
        ApiStatus {
            // This stores the numeric status code for stable diagnostics.
            status: u16,
            // This stores a bounded body string so logs do not explode.
            body: String,
        },
    }

    // This struct represents a minimal Telegram update payload used by femto-claw.
    #[derive(Debug, Clone, Deserialize)]
    pub struct Update {
        // This is Telegram’s update id which can be used for de-duplication.
        pub update_id: i64,
        // This is the message payload when the update contains a message.
        pub message: Option<Message>,
        // This is the callback query payload when an inline button is clicked.
        pub callback_query: Option<CallbackQuery>,
    }

    // This struct represents a minimal Telegram message payload.
    #[derive(Debug, Clone, Deserialize)]
    pub struct Message {
        // This is the message id inside the chat.
        pub message_id: i64,
        // This is the chat object that identifies where the message was sent.
        pub chat: Chat,
        // This is the sender user object, if present.
        pub from: Option<User>,
        // This is the plain text body, if present.
        pub text: Option<String>,
        // This is the message timestamp in seconds since epoch.
        pub date: i64,
    }

    // This struct represents a minimal Telegram callback query payload.
    #[derive(Debug, Clone, Deserialize)]
    pub struct CallbackQuery {
        // This is Telegram’s callback query id.
        pub id: String,
        // This is the user who clicked the button.
        pub from: User,
        // This is the original message, if present.
        pub message: Option<Message>,
        // This is the callback data string that we set when creating inline buttons.
        pub data: Option<String>,
    }

    // This struct represents a minimal Telegram chat payload.
    #[derive(Debug, Clone, Deserialize)]
    pub struct Chat {
        // This is the chat id which we use for replies and session mapping.
        pub id: i64,
        // This is the chat type.
        #[serde(rename = "type")]
        pub chat_type: String,
    }

    // This struct represents a minimal Telegram user payload.
    #[derive(Debug, Clone, Deserialize)]
    pub struct User {
        // This is the Telegram user id used for approvals and auditing.
        pub id: i64,
        // This is the user’s first name shown by Telegram.
        pub first_name: String,
        // This is the optional username.
        pub username: Option<String>,
    }

    // This struct stores shared webhook state for request verification and forwarding.
    #[derive(Clone)]
    struct WebhookState {
        // This stores the expected secret token to validate Telegram webhook requests.
        secret_token: String,
        // This sends validated updates into the application pipeline.
        tx: mpsc::Sender<Update>,
    }

    // This function starts an HTTP webhook server and forwards validated updates into the provided channel.
    pub async fn serve_webhook(
        bind_addr: &str,
        webhook_secret_token: &SecretString,
        max_body_bytes: Option<usize>,
        tx: mpsc::Sender<Update>,
    ) -> Result<(), TelegramError> {
        // This selects a safe request body size limit using config while enforcing a hard cap.
        let limit = max_body_bytes.unwrap_or(1024 * 1024).min(HARD_MAX_BODY_BYTES);

        // This stores the secret token as a plain string for comparisons during request handling.
        let secret = webhook_secret_token.expose_secret().to_string();

        // This builds shared state so handlers can verify requests and forward updates.
        let state = WebhookState { secret_token: secret, tx };

        // This builds an axum router with a single webhook endpoint.
        let app = Router::new()
            // This routes POST /telegram/webhook to our webhook handler.
            .route("/telegram/webhook", post(webhook_handler))
            // This exposes a health endpoint for liveness checks without requiring Telegram headers.
            .route("/health", get(health_handler))
            // This caps the request size to prevent abuse.
            .layer(DefaultBodyLimit::max(limit))
            // This installs shared state for handlers.
            .with_state(Arc::new(state));

        // This parses the bind address into a socket address to start listening.
        let addr: std::net::SocketAddr = bind_addr.parse().expect("bind_addr must be a valid socket address");

        // This binds a TCP listener so the server can accept HTTP requests.
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap();

        // This serves the router on the listener until shutdown (shutdown wiring is added later).
        axum::serve(listener, app).await;

        // This returns success when the server stops.
        Ok(())
    }

    // This handler verifies the Telegram secret header, parses the update JSON, and forwards the update.
    async fn webhook_handler(
        State(state): State<Arc<WebhookState>>,
        headers: HeaderMap,
        body: Bytes,
    ) -> impl IntoResponse {
        // This reads the secret header value from the incoming request.
        let got = headers.get(TELEGRAM_SECRET_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("");

        // This rejects the request if the secret does not match, blocking unauthenticated callers.
        if got != state.secret_token {
            // This returns 401 Unauthorized so invalid callers do not get accepted.
            return (StatusCode::UNAUTHORIZED, "invalid webhook secret");
        }

        // This parses the request body into a Telegram Update struct.
        let parsed: Result<Update, _> = serde_json::from_slice(&body);

        // This rejects malformed JSON to avoid crashing on invalid input.
        let update = match parsed {
            // This accepts the parsed update.
            Ok(u) => u,
            // This returns 400 Bad Request for invalid JSON.
            Err(_) => return (StatusCode::BAD_REQUEST, "invalid json"),
        };

        // This forwards the update to the application without blocking the webhook response.
        let _ = state.tx.try_send(update);

        // This returns 200 OK quickly so Telegram does not retry.
        (StatusCode::OK, "ok")
    }

    // This handler returns 200 OK so load balancers can check liveness.
    async fn health_handler() -> impl IntoResponse {
        // This returns OK with a short body.
        (StatusCode::OK, "ok")
    }

    // This struct represents one inline keyboard button.
    #[derive(Debug, Clone, Serialize)]
    pub struct InlineKeyboardButton {
        // This is the button label shown to the user.
        pub text: String,
        // This is the callback data returned to the bot when the user clicks.
        pub callback_data: String,
    }

    // This struct represents an inline keyboard markup payload.
    #[derive(Debug, Clone, Serialize)]
    pub struct InlineKeyboardMarkup {
        // This is the 2D array of buttons (rows → buttons).
        pub inline_keyboard: Vec<Vec<InlineKeyboardButton>>,
    }

    // This struct holds configuration for calling Telegram’s Bot API.
    #[derive(Debug, Clone)]
    pub struct TelegramClientConfig {
        // This is the bot token used to authenticate Bot API requests.
        pub bot_token: SecretString,
        // This is the network timeout for Bot API requests.
        pub timeout: Duration,
    }

    // This struct provides safe helper methods for Telegram Bot API calls.
    #[derive(Debug, Clone)]
    pub struct TelegramClient {
        // This stores immutable client configuration including the bot token.
        cfg: TelegramClientConfig,
        // This is the reusable HTTP client for outbound requests.
        http: Client,
    }

    // This impl provides minimal Bot API methods needed by femto-claw.
    impl TelegramClient {
        // This constructs a Telegram client with a strict timeout.
        pub fn new(cfg: TelegramClientConfig) -> Result<Self, TelegramError> {
            // This builds an HTTP client with a strict global timeout.
            let http = Client::builder()
                // This sets the timeout to prevent indefinite hangs.
                .timeout(cfg.timeout)
                // This builds the client and returns an error if it fails.
                .build()?;

            // This returns the ready client.
            Ok(Self { cfg, http })
        }

        // This builds the Telegram Bot API base URL including the bot token.
        fn api_base(&self) -> String {
            // This formats the base URL so all calls authenticate with the correct bot token.
            format!("https://api.telegram.org/bot{}", self.cfg.bot_token.expose_secret())
        }

        // This registers the webhook URL and secret with Telegram.
        pub async fn set_webhook(&self, public_url: &str, secret_token: &SecretString) -> Result<(), TelegramError> {
            // This builds the setWebhook URL.
            let url = format!("{}/setWebhook", self.api_base());

            // This builds the JSON body for webhook registration.
            let body = serde_json::json!({
                "url": public_url,
                "secret_token": secret_token.expose_secret()
            });

            // This sends the webhook registration request.
            let resp = self.http
                // This starts a POST request.
                .post(url)
                // This declares JSON content.
                .header(header::CONTENT_TYPE, "application/json")
                // This attaches the JSON body.
                .json(&body)
                // This sends the request.
                .send()
                .await?;

            // This stores the HTTP status.
            let status = resp.status();
            // This reads the response body as text.
            let text = resp.text().await?;

            // This returns an error if Telegram did not accept the registration.
            if !status.is_success() {
                // This truncates body for safe diagnostics.
                let body = truncate_string(&text, 2000);
                // This returns a structured status error.
                return Err(TelegramError::ApiStatus { status: status.as_u16(), body });
            }

            // This returns success when webhook is registered.
            Ok(())
        }

        // This sends a plain text message to a chat.
        pub async fn send_message(&self, chat_id: i64, text: &str) -> Result<(), TelegramError> {
            // This builds the sendMessage URL.
            let url = format!("{}/sendMessage", self.api_base());

            // This builds the JSON body for sending a message.
            let body = serde_json::json!({
                "chat_id": chat_id,
                "text": text
            });

            // This sends the message request.
            let resp = self.http
                // This starts a POST request.
                .post(url)
                // This declares JSON content.
                .header(header::CONTENT_TYPE, "application/json")
                // This attaches the JSON body.
                .json(&body)
                // This sends the request.
                .send()
                .await?;

            // This stores the HTTP status.
            let status = resp.status();
            // This reads the response body text.
            let text = resp.text().await?;

            // This returns an error if Telegram did not accept the message.
            if !status.is_success() {
                // This truncates body for safe diagnostics.
                let body = truncate_string(&text, 2000);
                // This returns a structured status error.
                return Err(TelegramError::ApiStatus { status: status.as_u16(), body });
            }

            // This returns success when Telegram accepts the message.
            Ok(())
        }

        // This sends a message with an inline keyboard, used for approve/reject workflows.
        pub async fn send_message_with_inline_keyboard(
            &self,
            chat_id: i64,
            text: &str,
            keyboard: InlineKeyboardMarkup,
        ) -> Result<(), TelegramError> {
            // This builds the sendMessage URL.
            let url = format!("{}/sendMessage", self.api_base());

            // This builds the JSON body including reply_markup for inline keyboard buttons.
            let body = serde_json::json!({
                "chat_id": chat_id,
                "text": text,
                "reply_markup": keyboard
            });

            // This sends the message request to Telegram.
            let resp = self.http
                // This starts a POST request.
                .post(url)
                // This declares JSON content.
                .header(header::CONTENT_TYPE, "application/json")
                // This attaches the JSON body.
                .json(&body)
                // This sends the request.
                .send()
                .await?;

            // This stores the HTTP status.
            let status = resp.status();
            // This reads the response body text.
            let text = resp.text().await?;

            // This returns an error if Telegram did not accept the message.
            if !status.is_success() {
                // This truncates body for safe diagnostics.
                let body = truncate_string(&text, 2000);
                // This returns a structured status error.
                return Err(TelegramError::ApiStatus { status: status.as_u16(), body });
            }

            // This returns success when Telegram accepts the message with buttons.
            Ok(())
        }

        // This answers a callback query so Telegram stops showing a loading spinner.
        pub async fn answer_callback_query(&self, callback_query_id: &str, text: &str) -> Result<(), TelegramError> {
            // This builds the answerCallbackQuery URL.
            let url = format!("{}/answerCallbackQuery", self.api_base());

            // This builds the JSON body to answer the callback query.
            let body = serde_json::json!({
                "callback_query_id": callback_query_id,
                "text": text,
                "show_alert": false
            });

            // This sends the callback answer request.
            let resp = self.http
                // This starts a POST request.
                .post(url)
                // This declares JSON content.
                .header(header::CONTENT_TYPE, "application/json")
                // This attaches the JSON body.
                .json(&body)
                // This sends the request.
                .send()
                .await?;

            // This stores the HTTP status.
            let status = resp.status();
            // This reads the response body as text.
            let text = resp.text().await?;

            // This returns an error if Telegram did not accept the callback answer.
            if !status.is_success() {
                // This truncates body for safe diagnostics.
                let body = truncate_string(&text, 2000);
                // This returns a structured status error.
                return Err(TelegramError::ApiStatus { status: status.as_u16(), body });
            }

            // This returns success when Telegram accepts the callback answer.
            Ok(())
        }
    }

    // This helper truncates strings for safe diagnostics.
    fn truncate_string(s: &str, max_chars: usize) -> String {
        // This returns the input if it is already short enough.
        if s.chars().count() <= max_chars {
            // This avoids allocation for short strings.
            return s.to_string();
        }

        // This takes only max_chars characters to avoid splitting UTF-8 bytes.
        let truncated: String = s.chars().take(max_chars).collect();

        // This appends an ellipsis to indicate truncation.
        format!("{}…", truncated)
    }
}
