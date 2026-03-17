// src/session.rs
//
// This module stores sessions, messages, proposals, and approvals in SQLite so femto-claw can persist safely and query efficiently.

pub mod session {
    // This imports PathBuf so we can store session ids and paths cleanly.
    use std::path::PathBuf;

    // This imports serde for serializing proposals args into JSON strings.
    use serde::{Deserialize, Serialize};

    // This imports rusqlite Connection so we can execute SQL statements.
    use rusqlite::Connection;

    // This imports rusqlite params so we can bind values safely into SQL.
    use rusqlite::params;

    // This imports thiserror so we can define explicit errors for session store operations.
    use thiserror::Error;

    // This imports blake3 so we can compute stable session identifiers.
    use blake3::Hasher;

    // This imports the Proposal type so we can store tool/args/summary/risk deterministically.
    use crate::llm::proposal::proposal::Proposal;

    // This defines all session-store errors so callers can handle failures safely.
    #[derive(Debug, Error)]
    pub enum SessionError {
        // This error is returned when identifiers are invalid.
        #[error("invalid identifiers: {0}")]
        Invalid(String),

        // This error is returned when a SQLite operation fails.
        #[error("sqlite error: {0}")]
        Sqlite(#[from] rusqlite::Error),

        // This error is returned when JSON serialization fails.
        #[error("json error: {0}")]
        Json(#[from] serde_json::Error),
    }

    // This struct represents a resolved session row.
    #[derive(Debug, Clone)]
    pub struct Session {
        // This is the stable session id used as primary key.
        pub session_id: String,
        // This is the channel name (e.g., telegram).
        pub channel: String,
        // This is the chat id within the channel.
        pub chat_id: String,
    }

    // This struct represents a proposal loaded from SQLite along with its session id.
    #[derive(Debug, Clone)]
    pub struct ProposalRecord {
        // This is the session id that owns the proposal.
        pub session_id: String,
        // This is the nonce that must match callback data to prevent replay.
        pub nonce: String,
        // This is the proposal payload used for tool execution.
        pub proposal: Proposal,
    }

    // This struct represents a message to be stored in SQLite.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct SessionMessage {
        // This is the message timestamp in milliseconds since epoch.
        pub ts_ms: u128,
        // This is the user id string for audit and approvals.
        pub user_id: String,
        // This is the message text.
        pub text: String,
    }

    // This struct provides SQLite-backed session operations.
    #[derive(Debug, Clone)]
    pub struct SessionStore {
        // This stores the database path so we can open connections per operation.
        db_path: PathBuf,
    }

    // This impl provides methods to manage sessions, messages, and proposals in SQLite.
    impl SessionStore {
        // This constructs a session store that will open SQLite connections to the provided database file.
        pub fn new(db_path: PathBuf) -> Self {
            // This stores the path so operations can open connections on demand.
            Self { db_path }
        }

        // This opens a new SQLite connection with safe pragmas enabled.
        fn open_conn(&self) -> Result<Connection, SessionError> {
            // This opens the SQLite database file, creating it if missing.
            let conn = Connection::open(&self.db_path)?;
            // This enforces foreign keys so referential integrity holds.
            conn.pragma_update(None, "foreign_keys", "ON")?;
            // This enables WAL for concurrency and crash safety.
            conn.pragma_update(None, "journal_mode", "WAL")?;
            // This sets a busy timeout so concurrent operations wait instead of failing.
            conn.busy_timeout(std::time::Duration::from_secs(5))?;
            // This returns the configured connection.
            Ok(conn)
        }

        // This computes a stable session id from channel and chat_id.
        pub fn compute_session_id(channel: &str, chat_id: &str) -> Result<String, SessionError> {
            // This rejects empty channel values.
            if channel.trim().is_empty() {
                return Err(SessionError::Invalid("channel must not be empty".to_string()));
            }
            // This rejects empty chat id values.
            if chat_id.trim().is_empty() {
                return Err(SessionError::Invalid("chat_id must not be empty".to_string()));
            }
            // This creates a blake3 hasher for stable deterministic ids.
            let mut hasher = Hasher::new();
            // This hashes the channel to separate different sources.
            hasher.update(channel.as_bytes());
            // This hashes a separator to avoid concatenation collisions.
            hasher.update(&[0u8]);
            // This hashes the chat id to isolate per chat.
            hasher.update(chat_id.as_bytes());
            // This finalizes the digest.
            let digest = hasher.finalize();
            // This returns the hex digest string.
            Ok(digest.to_hex().to_string())
        }

        // This opens or creates a session row for the given channel and chat_id.
        pub fn open_or_create_session(&self, channel: &str, chat_id: &str, created_at_ms: u128) -> Result<Session, SessionError> {
            // This computes the deterministic session id.
            let session_id = Self::compute_session_id(channel, chat_id)?;

            // This opens a database connection.
            let conn = self.open_conn()?;

            // This inserts the session row if it does not already exist.
            conn.execute(
                "INSERT OR IGNORE INTO sessions(session_id, channel, chat_id, created_at_ms) VALUES (?1, ?2, ?3, ?4)",
                params![session_id, channel, chat_id, created_at_ms as i64]
            )?;

            // This ensures a counter row exists for proposal ids.
            conn.execute(
                "INSERT OR IGNORE INTO session_counters(session_id, proposal_counter) VALUES (?1, 0)",
                params![session_id]
            )?;

            // This returns the session object.
            Ok(Session { session_id, channel: channel.to_string(), chat_id: chat_id.to_string() })
        }

        // This appends a message to the messages table for the given session id.
        pub fn insert_message(&self, session_id: &str, msg: &SessionMessage) -> Result<(), SessionError> {
            // This opens a database connection.
            let conn = self.open_conn()?;
            // This inserts the message row safely with bound parameters.
            conn.execute(
                "INSERT INTO messages(session_id, ts_ms, user_id, text) VALUES (?1, ?2, ?3, ?4)",
                params![session_id, msg.ts_ms as i64, msg.user_id, msg.text]
            )?;
            // This returns success after insertion.
            Ok(())
        }

        // This allocates the next proposal id for a session using an atomic update.
        pub fn next_proposal_id(&self, session_id: &str) -> Result<String, SessionError> {
            // This opens a database connection.
            let mut conn = self.open_conn()?;
            // This starts a transaction so counter increment is atomic.
            let tx = conn.transaction()?;
            // This increments the counter for the session.
            tx.execute(
                "UPDATE session_counters SET proposal_counter = proposal_counter + 1 WHERE session_id = ?1",
                params![session_id]
            )?;
            // This reads back the current counter value.
            let counter: i64 = tx.query_row(
                "SELECT proposal_counter FROM session_counters WHERE session_id = ?1",
                params![session_id],
                |row| row.get(0)
            )?;
            // This commits the transaction so the counter increment is durable.
            tx.commit()?;
            // This returns a proposal id string.
            Ok(format!("P{}", counter))
        }

        // This stores a proposal row as Proposed so it can be approved or rejected later.
        pub fn store_proposal(&self, session_id: &str, proposal_id: &str, proposal: &Proposal, nonce: &str, created_at_ms: u128) -> Result<(), SessionError> {
            // This serializes args to JSON for storage.
            let args_json = serde_json::to_string(&proposal.args)?;
            // This inserts the proposal row with status Proposed.
            let conn = self.open_conn()?;
            conn.execute(
                "INSERT INTO proposals(proposal_id, session_id, tool, args_json, summary, risk_level, status, nonce, created_at_ms, status_updated_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'proposed', ?7, ?8, ?9)",
                params![proposal_id, session_id, proposal.tool, args_json, proposal.summary, proposal.risk_level, nonce, created_at_ms as i64, created_at_ms as i64]
            )?;
            Ok(())
        }

        // This loads a proposal by id and returns it along with the owning session id.
        pub fn load_proposal_with_session(&self, proposal_id: &str) -> Result<ProposalRecord, SessionError> {
            // This opens a database connection.
            let conn = self.open_conn()?;
            // This queries the proposal row and returns session_id plus proposal fields.
            let (session_id, nonce, tool, args_json, summary, risk_level, status): (String, String, String, String, String, String, String) = conn.query_row(
                "SELECT session_id, nonce, tool, args_json, summary, risk_level, status FROM proposals WHERE proposal_id = ?1",
                params![proposal_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?))
            )?;
            if status != "proposed" {
                return Err(SessionError::Invalid(format!("proposal status is not proposed: {}", status)));
            }

            // This parses the args JSON into a Value for deterministic tool execution.
            let args = serde_json::from_str(&args_json)?;
            // This builds the proposal struct.
            let proposal = Proposal { tool, args, summary, risk_level };
            // This returns the proposal record including session id.
            Ok(ProposalRecord { session_id, nonce, proposal })
        }

        // This sets proposal status to approved and records approver metadata.
        pub fn mark_approved(&self, proposal_id: &str, approved_by: i64, approved_at_ms: u128, note: Option<String>) -> Result<(), SessionError> {
            let conn = self.open_conn()?;
            conn.execute(
                "UPDATE proposals SET status='approved', approved_by=?2, approved_at_ms=?3, approval_note=?4, status_updated_at_ms=?5 WHERE proposal_id=?1",
                params![proposal_id, approved_by, approved_at_ms as i64, note, approved_at_ms as i64]
            )?;
            Ok(())
        }

        // This sets proposal status to rejected and records approver metadata.
        pub fn mark_rejected(&self, proposal_id: &str, rejected_by: i64, rejected_at_ms: u128, note: Option<String>) -> Result<(), SessionError> {
            let conn = self.open_conn()?;
            conn.execute(
                "UPDATE proposals SET status='rejected', approved_by=?2, approved_at_ms=?3, approval_note=?4, status_updated_at_ms=?5 WHERE proposal_id=?1",
                params![proposal_id, rejected_by, rejected_at_ms as i64, note, rejected_at_ms as i64]
            )?;
            Ok(())
        }
    }
}
