// src/audit.rs
//
// This module implements an industry-standard audit strategy:
// - Store audit events in SQLite for queryability (admin UI, reporting).
// - Optionally mirror audit events to an append-only JSONL file for export and incident response.

pub mod audit {
    // This imports Path so callers can reference file paths safely.
    use std::path::Path;
    // This imports PathBuf so we can store an owned audit log file path.
    use std::path::PathBuf;

    // This imports OpenOptions so we can append to a JSONL file without truncating it.
    use std::fs::OpenOptions;
    // This imports Write so we can write JSONL lines to disk.
    use std::io::Write;

    // This imports SystemTime so we can timestamp audit events.
    use std::time::SystemTime;
    // This imports UNIX_EPOCH so we can express timestamps as milliseconds since epoch.
    use std::time::UNIX_EPOCH;

    // This imports rusqlite so we can insert audit events into SQLite.
    use rusqlite::Connection;
    // This imports rusqlite params so we can bind values safely into SQL.
    use rusqlite::params;

    // This imports serde_json Value so the audit payload can be structured and extensible.
    use serde_json::Value;

    // This imports thiserror so we can return typed errors for safe auditing.
    use thiserror::Error;

    // This defines all audit logging errors so callers can fail loudly when audit breaks.
    #[derive(Debug, Error)]
    pub enum AuditError {
        // This error is returned when we cannot open the audit file for appending.
        #[error("failed to open audit file: {0}")]
        OpenFile(std::io::Error),

        // This error is returned when we cannot write the audit file.
        #[error("failed to write audit file: {0}")]
        WriteFile(std::io::Error),

        // This error is returned when we cannot open or use SQLite.
        #[error("sqlite error: {0}")]
        Sqlite(#[from] rusqlite::Error),

        // This error is returned when JSON serialization fails.
        #[error("json error: {0}")]
        Json(#[from] serde_json::Error),

        // This error is returned when the system time cannot be read.
        #[error("failed to read system time")]
        Time,
    }

    // This struct represents a single audit event, stored in SQLite and optionally mirrored to JSONL.
    #[derive(Debug, Clone)]
    pub struct AuditEvent {
        // This is the event type string (e.g., "proposal_created", "tool_execute_failed").
        pub event_type: String,
        // This is the timestamp in milliseconds since the Unix epoch.
        pub ts_ms: u128,
        // This optionally identifies the session the event belongs to.
        pub session_id: Option<String>,
        // This optionally identifies the actor user id (as string) for governance.
        pub actor_user_id: Option<String>,
        // This optionally identifies the proposal id associated with this event.
        pub proposal_id: Option<String>,
        // This optionally identifies the tool call id associated with this event.
        pub tool_call_id: Option<String>,
        // This optionally stores an outcome label (e.g., "ok", "denied", "failed").
        pub outcome: Option<String>,
        // This is structured metadata for the event that remains machine-readable.
        pub data: Value,
    }

    // This impl provides constructors and serialization for audit events.
    impl AuditEvent {
        // This creates a new audit event with the current timestamp and structured metadata.
        pub fn new(event_type: impl Into<String>, session_id: Option<String>, data: Value) -> Result<Self, AuditError> {
            let now = SystemTime::now();
            let dur = now.duration_since(UNIX_EPOCH).map_err(|_| AuditError::Time)?;
            let ts_ms = dur.as_millis();
            Ok(Self {
                event_type: event_type.into(),
                ts_ms,
                session_id,
                actor_user_id: None,
                proposal_id: None,
                tool_call_id: None,
                outcome: None,
                data,
            })
        }

        // This sets the actor user id for the event.
        pub fn with_actor_user_id(mut self, actor_user_id: Option<String>) -> Self {
            self.actor_user_id = actor_user_id;
            self
        }

        // This sets the proposal id for the event.
        pub fn with_proposal_id(mut self, proposal_id: Option<String>) -> Self {
            self.proposal_id = proposal_id;
            self
        }

        // This sets the tool call id for the event.
        pub fn with_tool_call_id(mut self, tool_call_id: Option<String>) -> Self {
            self.tool_call_id = tool_call_id;
            self
        }

        // This sets an outcome label for the event.
        pub fn with_outcome(mut self, outcome: Option<String>) -> Self {
            self.outcome = outcome;
            self
        }

        // This converts the event into a compact JSONL line for file mirroring.
        pub fn to_json_line(&self) -> Result<String, AuditError> {
            let obj = serde_json::json!({
                "event_type": self.event_type,
                "ts_ms": self.ts_ms,
                "session_id": self.session_id,
                "actor_user_id": self.actor_user_id,
                "proposal_id": self.proposal_id,
                "tool_call_id": self.tool_call_id,
                "outcome": self.outcome,
                "data": self.data
            });
            let mut line = serde_json::to_string(&obj)?;
            line.push('\n');
            Ok(line)
        }
    }

    // This struct writes audit events to SQLite and optionally mirrors them to a JSONL file.
    #[derive(Debug, Clone)]
    pub struct AuditSink {
        // This stores the SQLite database path so we can open connections on demand.
        sqlite_path: PathBuf,
        // This stores the JSONL file path used for file mirroring.
        file_path: PathBuf,
        // This controls whether JSONL file mirroring is enabled.
        file_enabled: bool,
    }

    // This impl provides safe audit logging methods.
    impl AuditSink {
        // This creates a new audit sink.
        pub fn new(sqlite_path: PathBuf, file_path: PathBuf, file_enabled: bool) -> Self {
            Self { sqlite_path, file_path, file_enabled }
        }

        // This logs an event into SQLite and optionally mirrors to JSONL.
        pub fn log(&self, event: &AuditEvent) -> Result<(), AuditError> {
            self.log_sqlite(event)?;
            if self.file_enabled {
                self.log_file(event)?;
            }
            Ok(())
        }

        // This inserts an audit event row into SQLite.
        fn log_sqlite(&self, event: &AuditEvent) -> Result<(), AuditError> {
            let conn = Connection::open(&self.sqlite_path)?;
            conn.pragma_update(None, "foreign_keys", "ON")?;
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn.busy_timeout(std::time::Duration::from_secs(5))?;

            let data_json = serde_json::to_string(&event.data)?;

            conn.execute(
                "INSERT INTO audit_events(ts_ms, event_type, session_id, actor_user_id, proposal_id, tool_call_id, outcome, data_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    event.ts_ms as i64,
                    &event.event_type,
                    &event.session_id,
                    &event.actor_user_id,
                    &event.proposal_id,
                    &event.tool_call_id,
                    &event.outcome,
                    data_json
                ]
            )?;
            Ok(())
        }

        // This appends an audit event line to the JSONL file.
        fn log_file(&self, event: &AuditEvent) -> Result<(), AuditError> {
            let line = event.to_json_line()?;
            let mut file = OpenOptions::new()
                .write(true)
                .append(true)
                .create(true)
                .open(&self.file_path)
                .map_err(AuditError::OpenFile)?;
            file.write_all(line.as_bytes()).map_err(AuditError::WriteFile)?;
            file.flush().map_err(AuditError::WriteFile)?;
            Ok(())
        }

        // This returns whether file mirroring is enabled.
        pub fn file_enabled(&self) -> bool {
            self.file_enabled
        }

        // This returns the JSONL file path.
        pub fn file_path(&self) -> &Path {
            &self.file_path
        }
    }
}
