use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use thiserror::Error;

/// Captured stdout, stderr, and exit status from an external OS command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        self.status_code == 0
    }
}

/// Errors produced when executing OS networking commands (`pfctl`, `route`, `ifconfig`, `networksetup`, `scutil`).
#[derive(Debug, Error)]
pub enum ExecError {
    #[error("failed to spawn command '{program}': {source}")]
    Spawn {
        program: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write stdin to '{program}': {source}")]
    Stdin {
        program: String,
        #[source]
        source: std::io::Error,
    },
    #[error("command '{program}' failed with exit code {status_code}: {stderr}")]
    NonZero {
        program: String,
        status_code: i32,
        stderr: String,
    },
}

/// Mockable command execution boundary for rootless unit testing.
pub trait CommandRunner: Send + Sync {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin: Option<&str>,
    ) -> Result<CommandOutput, ExecError>;
}

/// Production command runner invoking macOS system utilities directly.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsCommandRunner;

impl CommandRunner for OsCommandRunner {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin_data: Option<&str>,
    ) -> Result<CommandOutput, ExecError> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd.spawn().map_err(|source| ExecError::Spawn {
            program: program.to_string(),
            source,
        })?;

        if let Some(input) = stdin_data {
            if let Some(mut child_stdin) = child.stdin.take() {
                child_stdin
                    .write_all(input.as_bytes())
                    .map_err(|source| ExecError::Stdin {
                        program: program.to_string(),
                        source,
                    })?;
            }
        }

        let output = child.wait_with_output().map_err(|source| ExecError::Spawn {
            program: program.to_string(),
            source,
        })?;

        Ok(CommandOutput {
            status_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Atomically writes `contents` to `path` via a sibling temporary file and rename,
/// ensuring `0600` permissions on Unix so crash-recovery state cannot be corrupted or tampered with.
pub fn write_file_atomic(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::fs::OpenOptions;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state");
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.{nanos}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);

    std::fs::rename(&tmp_path, path)?;
    Ok(())
}
