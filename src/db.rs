// src/db.rs
//
// This module provides a small SQLite wrapper that initializes schema and offers a shared connection factory.

pub mod db {
    // This imports Path so we can accept a filesystem path for the SQLite database.
    use std::path::Path;
    // This imports PathBuf so we can store owned paths inside the database handle.
    use std::path::PathBuf;

    // This imports rusqlite Connection so we can open and use a SQLite database file.
    use rusqlite::Connection;

    // This imports rusqlite params macro so we can bind values safely into SQL statements.
    use rusqlite::params;

    // This imports thiserror so we can define explicit errors for database operations.
    use thiserror::Error;

    // This defines all database-related errors so callers can fail safely and explicitly.
    #[derive(Debug, Error)]
    pub enum DbError {
        // This error is returned when opening the SQLite database fails.
        #[error("failed to open sqlite database: {0}")]
        Open(#[from] rusqlite::Error),

        // This error is returned when schema initialization fails.
        #[error("failed to initialize schema: {0}")]
        Init(rusqlite::Error),
    }

    // This struct holds the database path and can open connections on demand.
    #[derive(Debug, Clone)]
    pub struct Db {
        // This stores the path to the SQLite database file for later connection opens.
        path: PathBuf,
    }

    // This impl provides construction and initialization methods for the database.
    impl Db {
        // This creates a new database handle pointing to a SQLite file path.
        pub fn new(path: PathBuf) -> Self {
            // This stores the path so future connections are opened to the same database.
            Self { path }
        }

        // This opens a new rusqlite Connection to the configured database file.
        pub fn open_conn(&self) -> Result<Connection, DbError> {
            // This opens the SQLite database file, creating it if it does not exist.
            let conn = Connection::open(&self.path)?;
            // This enables foreign key enforcement so referential integrity is guaranteed.
            conn.pragma_update(None, "foreign_keys", "ON")?;
            // This enables WAL mode to improve concurrency and crash safety.
            conn.pragma_update(None, "journal_mode", "WAL")?;
            // This sets a busy timeout so concurrent access does not fail immediately.
            conn.busy_timeout(std::time::Duration::from_secs(5))?;
            // This returns the configured connection.
            Ok(conn)
        }

        // This initializes the database schema if it does not exist.
        pub fn init_schema(&self) -> Result<(), DbError> {
            // This opens a connection so we can execute schema statements.
            let conn = self.open_conn()?;

            // This attempts forward migrations for existing databases without failing startup.
            let _ = conn.execute("ALTER TABLE proposals ADD COLUMN nonce TEXT NOT NULL DEFAULT ''", params![]);
            let _ = conn.execute("ALTER TABLE proposals ADD COLUMN status_updated_at_ms INTEGER NOT NULL DEFAULT 0", params![]);

            // This creates the sessions table to map channel+chat to a session id.
            conn.execute_batch(
                "BEGIN;
                 CREATE TABLE IF NOT EXISTS sessions (
                   session_id TEXT PRIMARY KEY,
                   channel TEXT NOT NULL,
                   chat_id TEXT NOT NULL,
                   created_at_ms INTEGER NOT NULL
                 );
                 CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_channel_chat ON sessions(channel, chat_id);

                 CREATE TABLE IF NOT EXISTS messages (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   session_id TEXT NOT NULL,
                   ts_ms INTEGER NOT NULL,
                   user_id TEXT NOT NULL,
                   text TEXT NOT NULL,
                   FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                 );
                 CREATE INDEX IF NOT EXISTS idx_messages_session_ts ON messages(session_id, ts_ms);

                 CREATE TABLE IF NOT EXISTS proposals (
                   proposal_id TEXT PRIMARY KEY,
                   session_id TEXT NOT NULL,
                   tool TEXT NOT NULL,
                   args_json TEXT NOT NULL,
                   summary TEXT NOT NULL,
                   risk_level TEXT NOT NULL,
                   status TEXT NOT NULL,
                   created_at_ms INTEGER NOT NULL,
                   approved_by INTEGER,
                   approved_at_ms INTEGER,
                   approval_note TEXT,
                   FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                 );
                 CREATE INDEX IF NOT EXISTS idx_proposals_session_created ON proposals(session_id, created_at_ms);
                 CREATE INDEX IF NOT EXISTS idx_proposals_status ON proposals(status);

                 CREATE TABLE IF NOT EXISTS audit_events (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   ts_ms INTEGER NOT NULL,
                   event_type TEXT NOT NULL,
                   session_id TEXT,
                   actor_user_id TEXT,
                   proposal_id TEXT,
                   tool_call_id TEXT,
                   outcome TEXT,
                   data_json TEXT NOT NULL,
                   FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE SET NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts_ms);
                 CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_events(event_type);
                 CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(session_id);
                 CREATE INDEX IF NOT EXISTS idx_audit_proposal ON audit_events(proposal_id);
                 CREATE INDEX IF NOT EXISTS idx_audit_tool_call ON audit_events(tool_call_id);

                 CREATE TABLE IF NOT EXISTS session_counters (
                   session_id TEXT PRIMARY KEY,
                   proposal_counter INTEGER NOT NULL,
                   FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                 );
                 COMMIT;"
            )?;

            // This returns success when schema is ready.
            Ok(())
        }

        // This returns the underlying database path for diagnostics.
        pub fn path(&self) -> &Path {
            // This returns the stored path reference so callers can display it.
            &self.path
        }
    }
}
