// src/tools.rs
//
// This module loads tool manifests from disk and executes tools in isolated Docker containers so femto-claw can remain tiny and secure.

pub mod tools {
    // This imports Path so we can accept filesystem paths for tool manifest directories and workspaces.
    use std::path::Path;
    // This imports fs so we can read manifest files from disk.
    use std::fs;

    // This imports Command so we can run Docker without adding heavyweight dependencies.
    use std::process::Command;
    // This imports Stdio so we can control how tool processes receive input and emit output.
    use std::process::Stdio;

    // This imports serde so we can deserialize tool manifests from JSON.
    use serde::Deserialize;

    // This imports thiserror so we can define a small typed error enum for tool loading and execution failures.
    use thiserror::Error;

    // This imports serde_json::Value so tool arguments and results can remain structured without bloating the core.
    use serde_json::Value;

    // This defines the maximum stdout/stderr bytes we will keep from tool runs to prevent memory abuse.
    const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

    // This defines a conservative tool timeout to prevent hung containers from blocking the bot.
    const TOOL_TIMEOUT_SECS: u64 = 60;

    // This defines all tool-related errors in one place so callers can fail safely and explicitly.
    #[derive(Debug, Error)]
    pub enum ToolError {
        // This error is returned when tool manifests cannot be read from disk.
        #[error("failed to read tool manifest: {0}")]
        ReadManifest(std::io::Error),

        // This error is returned when tool manifests cannot be parsed as JSON.
        #[error("failed to parse tool manifest JSON: {0}")]
        ParseManifest(serde_json::Error),

        // This error is returned when the manifest directory cannot be listed.
        #[error("failed to list tool directory: {0}")]
        ListDir(std::io::Error),

        // This error is returned when a tool cannot be found by name.
        #[error("tool not found: {0}")]
        NotFound(String),

        // This error is returned when a manifest is missing required fields or contains unsafe values.
        #[error("invalid tool manifest: {0}")]
        Invalid(String),

        // This error is returned when tool execution exceeds the configured timeout.
        #[error("tool execution timed out")]
        ToolTimeout,

        // This error is returned when Docker cannot be executed.
        #[error("failed to execute docker: {0}")]
        DockerExec(std::io::Error),

        // This error is returned when the Docker process exits with a non-zero status.
        #[error("tool execution failed: exit_code={exit_code}, stderr={stderr}")]
        ToolFailed {
            // This captures the exit code so operators can diagnose failures deterministically.
            exit_code: i32,
            // This captures a bounded stderr string so we can report errors without leaking unlimited data.
            stderr: String,
        },

        // This error is returned when a tool call cannot be serialized to JSON.
        #[error("failed to serialize tool call JSON: {0}")]
        SerializeCall(serde_json::Error),

        // This error is returned when tool output JSON cannot be parsed.
        #[error("failed to parse tool output JSON: {0}")]
        ParseOutput(serde_json::Error),

        // This error is returned when tool output is too large to safely keep in memory.
        #[error("tool output too large")]
        OutputTooLarge,
    }

    // This struct describes a tool capability requirement, which the core will enforce before execution.
    #[derive(Debug, Clone, Deserialize)]
    pub struct CapabilityRequirement {
        // This is the capability name that must be granted (e.g., "NET_ERPNext", "FS_WORKSPACE").
        pub name: String,
    }

    // This struct describes how to run the tool inside Docker.
    #[derive(Debug, Clone, Deserialize)]
    pub struct DockerRunner {
        // This is the Docker image name that contains the tool implementation.
        pub image: String,
        // This optional list provides additional docker run arguments, controlled by manifest.
        pub extra_run_args: Option<Vec<String>>,
        // This optional command and arguments are executed inside the container after the image.
        pub command: Option<Vec<String>>,
    }

    // This struct is the tool manifest loaded from tools/*.json files.
    #[derive(Debug, Clone, Deserialize)]
    pub struct ToolManifest {
        // This is the unique tool name used in proposals (e.g., "erpnext.customer.create").
        pub name: String,
        // This is a human-readable description shown to approvers.
        pub description: String,
        // This optional JSON schema describes valid tool arguments for strict validation.
        pub args_schema: Option<Value>,
        // This defines required capabilities so femto-claw can enforce least privilege.
        pub required_capabilities: Option<Vec<CapabilityRequirement>>,
        // This defines how to run the tool using Docker isolation.
        pub docker: DockerRunner,
    }

    // This struct represents a tool invocation request that femto-claw will send to a tool container.
    #[derive(Debug, Clone)]
    pub struct ToolCall {
        // This is a unique call id so results can be correlated in logs and audits.
        pub id: String,
        // This is the tool name to execute.
        pub tool: String,
        // This is the structured JSON argument object for the tool.
        pub args: Value,
        // This is the session id for isolation and auditing.
        pub session_id: String,
        // This indicates whether the tool should run in dry-run mode (no external writes).
        pub dry_run: bool,
    }

    // This struct represents a tool execution result returned by the tool container.
    #[derive(Debug, Clone)]
    pub struct ToolResult {
        // This indicates whether the tool executed successfully.
        pub ok: bool,
        // This contains structured data returned by the tool on success.
        pub data: Value,
    }

    // This struct is an internal tool registry loaded from a manifest directory.
    #[derive(Debug, Clone)]
    pub struct ToolRegistry {
        // This stores the loaded manifests so lookups are fast and deterministic.
        manifests: Vec<ToolManifest>,
    }

    // This impl provides manifest loading and tool lookup functionality.
    impl ToolRegistry {
        // This loads all tool manifests from a directory so femto-claw can discover tools without code changes.
        pub fn load_from_dir(dir: &Path) -> Result<Self, ToolError> {
            // This reads directory entries so we can parse each *.json manifest file.
            let entries = fs::read_dir(dir).map_err(ToolError::ListDir)?;

            // This creates an empty manifest list to be filled by parsing each file.
            let mut manifests: Vec<ToolManifest> = Vec::new();

            // This iterates over each directory entry to locate JSON manifest files.
            for entry in entries {
                // This unwraps the directory entry or returns an error if listing fails mid-way.
                let entry = entry.map_err(ToolError::ListDir)?;
                // This gets the file path so we can decide whether to parse it.
                let path = entry.path();

                // This skips non-files to avoid treating directories or symlinks as manifests.
                if !path.is_file() {
                    // This continues scanning the directory so only real files are loaded.
                    continue;
                }

                // This checks the extension so only JSON manifest files are considered.
                if path.extension().and_then(|s| s.to_str()) != Some("json") {
                    // This continues scanning without parsing unrelated files.
                    continue;
                }

                // This reads the manifest file text so we can deserialize it as JSON.
                let text = fs::read_to_string(&path).map_err(ToolError::ReadManifest)?;

                // This deserializes the JSON into a ToolManifest struct.
                let manifest: ToolManifest = serde_json::from_str(&text).map_err(ToolError::ParseManifest)?;

                // This validates the manifest to reject unsafe or incomplete tool definitions.
                validate_manifest(&manifest)?;

                // This adds the validated manifest to the registry list.
                manifests.push(manifest);
            }

            // This returns a registry that can resolve tools by name at runtime.
            Ok(Self { manifests })
        }

        // This looks up a tool manifest by its name so proposals can be executed deterministically.
        pub fn get(&self, name: &str) -> Option<&ToolManifest> {
            // This searches the manifest list for an exact name match.
            self.manifests.iter().find(|m| m.name == name)
        }

        // This returns all manifests so UIs can display what tools are installed.
        pub fn all(&self) -> &[ToolManifest] {
            // This returns a slice of manifests to avoid copying large structures.
            &self.manifests
        }
    }

    // This function validates a tool manifest for safe execution.
    fn validate_manifest(m: &ToolManifest) -> Result<(), ToolError> {
        // This rejects empty tool names to ensure stable routing and auditing.
        if m.name.trim().is_empty() {
            // This returns an explicit error because empty names break tool resolution.
            return Err(ToolError::Invalid("tool name must not be empty".to_string()));
        }

        // This rejects empty descriptions so approvers can understand what they are approving.
        if m.description.trim().is_empty() {
            // This returns an explicit error because missing descriptions harm safe approvals.
            return Err(ToolError::Invalid(format!("tool {}: description must not be empty", m.name)));
        }

        // This rejects empty docker image strings to prevent executing an undefined container.
        if m.docker.image.trim().is_empty() {
            // This returns an explicit error because missing image names break isolation.
            return Err(ToolError::Invalid(format!("tool {}: docker.image must not be empty", m.name)));
        }

        // This rejects suspicious whitespace in the image field to reduce injection risk.
        if m.docker.image.split_whitespace().count() != 1 {
            // This returns an explicit error because docker image names should not contain spaces.
            return Err(ToolError::Invalid(format!("tool {}: docker.image must not contain spaces", m.name)));
        }

        // This rejects empty docker command lists if provided to prevent undefined behavior.
        if let Some(cmd) = &m.docker.command {
            if cmd.is_empty() {
                return Err(ToolError::Invalid(format!("tool {}: docker.command must not be empty when provided", m.name)));
            }
        }

        // This returns success if all manifest constraints are satisfied.
        Ok(())
    }

    // This function executes a tool call by launching a Docker container and exchanging JSON via stdin/stdout.
    pub fn execute_tool(
        registry: &ToolRegistry,
        _tools_dir: &Path,
        docker_binary: &Path,
        workspace_dir: &Path,
        call: &ToolCall,
    ) -> Result<ToolResult, ToolError> {
        // This resolves the tool manifest from the registry to determine how to run the tool safely.
        let manifest = registry.get(&call.tool).ok_or_else(|| ToolError::NotFound(call.tool.clone()))?;

        // This builds a stable container name prefix for observability without leaking sensitive content.
        let container_name = format!("femto_claw_{}_{}", sanitize_name(&call.tool), sanitize_name(&call.id));

        // This serializes the tool call request to JSON so tools receive structured arguments.
        let req_json = serde_json::json!({
            "id": call.id,
            "tool": call.tool,
            "args": call.args,
            "context": {
                "session_id": call.session_id,
                "dry_run": call.dry_run
            }
        });

        // This converts the JSON request into bytes so it can be streamed to the tool container stdin.
        let req_bytes = serde_json::to_vec(&req_json).map_err(ToolError::SerializeCall)?;

        // This rejects oversized requests to avoid memory and transport abuse.
        if req_bytes.len() > MAX_CAPTURE_BYTES {
            // This returns an explicit error because extremely large tool args are unsafe.
            return Err(ToolError::OutputTooLarge);
        }

        // This builds the base docker run command arguments to ensure isolation and automatic cleanup.
        let mut args: Vec<String> = Vec::new();

        // This sets docker subcommand to run a container.
        args.push("run".to_string());
        // This keeps STDIN open so we can send the JSON tool call into the container.
        args.push("-i".to_string());
        // This drops all Linux capabilities to reduce container privilege.
        args.push("--cap-drop=ALL".to_string());
        // This prevents privilege escalation inside the container.
        args.push("--security-opt=no-new-privileges".to_string());
        // This makes the root filesystem read-only so tools cannot modify the image layers.
        args.push("--read-only".to_string());
        // This mounts an in-memory /tmp so tools have temporary space without writing to disk.
        args.push("--tmpfs".to_string());
        // This sets /tmp as a tmpfs mount.
        args.push("/tmp".to_string());
        // This ensures the container is removed after exit to prevent disk bloat.
        args.push("--rm".to_string());
        // This disables network by default to enforce least privilege unless the environment grants it later.
        args.push("--network".to_string());
        // This sets the network mode to none to prevent unexpected outbound calls from tools.
        args.push("none".to_string());
        // This sets a deterministic container name for debugging and audit correlation.
        args.push("--name".to_string());
        // This provides the container name string.
        args.push(container_name);

        // This mounts the session workspace directory read-write so tools can read inputs and write outputs if needed.
        args.push("-v".to_string());
        // This binds the workspace path into /workspace inside the container for deterministic access.
        args.push(format!("{}:/workspace", workspace_dir.display()));

        // This sets the working directory inside the container so relative paths resolve under /workspace.
        args.push("-w".to_string());
        // This sets the workdir to /workspace inside the container.
        args.push("/workspace".to_string());

        // This reads any extra docker run args from the manifest to support future capability extensions.
        if let Some(extra) = &manifest.docker.extra_run_args {
            // This appends each extra argument to the docker run invocation.
            for a in extra {
                // This appends the configured argument exactly as listed in the manifest.
                args.push(a.clone());
            }
        }

        // This adds the image name so docker interprets it as the container image.
        args.push(manifest.docker.image.clone());

        // This appends an optional command so the container runs the intended tool entrypoint.
        if let Some(cmd) = &manifest.docker.command {
            for c in cmd {
                args.push(c.clone());
            }
        }

        // This executes the docker command with piped stdin/stdout/stderr for JSON IPC.
        let mut child = Command::new(docker_binary)
            // This passes all docker run arguments to the docker binary.
            .args(&args)
            // This sets stdin to piped so we can send the JSON tool call to the container.
            .stdin(Stdio::piped())
            // This sets stdout to piped so we can read the JSON tool result from the container.
            .stdout(Stdio::piped())
            // This sets stderr to piped so we can capture bounded error messages on failure.
            .stderr(Stdio::piped())
            // This spawns the docker process and returns a child handle for interaction.
            .spawn()
            .map_err(ToolError::DockerExec)?;

        // This writes the request bytes into the tool container stdin so the tool receives its inputs.
        if let Some(mut stdin) = child.stdin.take() {
            // This writes the request JSON bytes to the container so it can execute deterministically.
            use std::io::Write as _;
            // This writes all bytes so partial writes do not corrupt the request payload.
            stdin.write_all(&req_bytes).map_err(ToolError::DockerExec)?;
        }

        // This waits for the docker process to exit while enforcing a hard timeout.
        let output = wait_with_timeout(child, TOOL_TIMEOUT_SECS)?;

        // This rejects overly large stdout to prevent memory abuse from malicious tools.
        if output.stdout.len() > MAX_CAPTURE_BYTES {
            // This returns an error because we do not keep unbounded tool output.
            return Err(ToolError::OutputTooLarge);
        }

        // This rejects overly large stderr to prevent memory abuse from malicious tools.
        if output.stderr.len() > MAX_CAPTURE_BYTES {
            // This returns an error because we do not keep unbounded error output.
            return Err(ToolError::OutputTooLarge);
        }

        // This checks whether the tool executed successfully by inspecting the process exit status.
        if !output.status.success() {
            // This extracts an exit code for deterministic troubleshooting.
            let code = output.status.code().unwrap_or(-1);
            // This converts stderr to a safe UTF-8 string, replacing invalid bytes.
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            // This returns a structured error so the caller can report failures safely.
            return Err(ToolError::ToolFailed { exit_code: code, stderr });
        }

        // This converts stdout bytes to string so we can parse the JSON tool result.
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();

        // This parses stdout into JSON so we can produce a structured ToolResult.
        let v: Value = serde_json::from_str(&stdout).map_err(ToolError::ParseOutput)?;

        // This extracts the ok flag and fails if it is missing or not a boolean.
        let ok = match v.get("ok").and_then(|x| x.as_bool()) {
            Some(b) => b,
            None => return Err(ToolError::Invalid("missing or invalid ok field".to_string())),
        };

        // This extracts the data field and fails if it is missing.
        let data = match v.get("data") {
            Some(d) => d.clone(),
            None => return Err(ToolError::Invalid("missing data field".to_string())),
        };

        // This returns the structured tool result to the caller for audit and user messaging.
        Ok(ToolResult { ok, data })
    }

    // This helper waits for a child process to exit, enforcing a timeout to prevent hangs.
    fn wait_with_timeout(mut child: std::process::Child, timeout_secs: u64) -> Result<std::process::Output, ToolError> {
        // This imports Instant so we can measure elapsed wall time for the timeout.
        use std::time::Instant;
        // This imports Duration so we can sleep between polls without busy-waiting.
        use std::time::Duration;

        // This records the start time so we can enforce a maximum runtime.
        let start = Instant::now();
        // This loops until the process exits or the timeout is exceeded.
        loop {
            // This checks whether the process has exited without blocking.
            match child.try_wait().map_err(ToolError::DockerExec)? {
                // This handles the case where the child has exited.
                Some(_) => {
                    // This collects stdout/stderr output after exit for parsing.
                    return child.wait_with_output().map_err(ToolError::DockerExec);
                }
                // This handles the case where the child is still running.
                None => {
                    // This checks whether we have exceeded the timeout.
                    if start.elapsed() > Duration::from_secs(timeout_secs) {
                        // This attempts to kill the child to avoid leaving a runaway container process.
                        let _ = child.kill();
                        // This waits after kill to reap the process and avoid zombies.
                        let _ = child.wait();
                        // This returns a timeout error so the caller can report it safely.
                        return Err(ToolError::ToolTimeout);
                    }
                    // This sleeps briefly to avoid consuming CPU while waiting.
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    // This helper sanitizes strings to safe docker container name segments.
    fn sanitize_name(input: &str) -> String {
        // This keeps only ASCII alphanumeric and underscore characters to reduce injection risk.
        let mut out = String::new();
        // This iterates over each character to filter the input safely.
        for ch in input.chars() {
            // This keeps letters and digits so the name remains readable.
            if ch.is_ascii_alphanumeric() {
                // This appends the allowed character to the output.
                out.push(ch);
            } else {
                // This replaces all other characters with underscore to keep docker name safe.
                out.push('_');
            }
        }
        // This truncates long names to a safe length so docker name limits are respected.
        out.chars().take(48).collect()
    }
}
