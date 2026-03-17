// src/workspace.rs
//
// This module creates per-session filesystem workspaces used for tool execution while keeping session state in SQLite.

pub mod workspace {
    // This imports Path so we can accept a base directory path for workspaces.
    use std::path::Path;
    // This imports PathBuf so we can return an owned path to the caller.
    use std::path::PathBuf;

    // This imports fs so we can create directories safely.
    use std::fs;

    // This imports thiserror so we can define explicit errors for workspace creation.
    use thiserror::Error;

    // This defines all workspace-related errors so callers can handle failures safely.
    #[derive(Debug, Error)]
    pub enum WorkspaceError {
        // This error is returned when creating a workspace directory fails.
        #[error("failed to create workspace directory: {0}")]
        CreateDir(std::io::Error),

        // This error is returned when the session id is invalid for filesystem use.
        #[error("invalid session id")]
        InvalidSessionId,
    }

    // This function returns a safe filesystem directory for a given session id, creating it if missing.
    pub fn get_or_create_session_workspace(base_dir: &Path, session_id: &str) -> Result<PathBuf, WorkspaceError> {
        // This rejects an empty session id to prevent writing outside intended directories.
        if session_id.trim().is_empty() {
            return Err(WorkspaceError::InvalidSessionId);
        }

        // This creates a directory name from the session id without path separators.
        let safe = session_id.replace('/', "_").replace('\\', "_");

        // This builds the full workspace path under the base directory.
        let dir = base_dir.join(safe);

        // This creates the directory and parents if missing to ensure tool runs can mount it.
        fs::create_dir_all(&dir).map_err(WorkspaceError::CreateDir)?;

        // This returns the workspace directory path to the caller.
        Ok(dir)
    }
}
