use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use pvpn_core::SanitizedOvpn;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};

use crate::net_exec::write_file_atomic;

/// Default connection handshake timeout for OpenVPN subprocesses (25 s).
pub const DEFAULT_OPENVPN_CONNECT_TIMEOUT: Duration = Duration::from_secs(25);

/// Grace period between `SIGTERM` and `SIGKILL` during OpenVPN teardown (3 s).
pub const OPENVPN_SIGKILL_GRACE: Duration = Duration::from_secs(3);

/// Parsed lifecycle events emitted by Homebrew `openvpn` stdout/stderr logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OvpnLogEvent {
    OpenedUtun(String),
    Connected,
    FatalError(String),
}

/// Errors produced by `OpenVpnSupervisor`.
#[derive(Debug, Error)]
pub enum OvpnError {
    #[error("Homebrew openvpn binary is not installed (expected /opt/homebrew/sbin/openvpn or /usr/local/sbin/openvpn)")]
    OpenVpnNotInstalled,
    #[error("OpenVPN connection timed out after {0:?}")]
    ConnectTimeout(Duration),
    #[error("OpenVPN reported fatal error: {0}")]
    FatalLog(String),
    #[error("OpenVPN exited unexpectedly before completing handshake (code: {0:?})")]
    UnexpectedExit(Option<i32>),
    #[error("I/O error supervising OpenVPN: {0}")]
    Io(#[from] std::io::Error),
}

/// Parses a single OpenVPN log line into a structured lifecycle event.
pub fn parse_openvpn_log_line(line: &str) -> Option<OvpnLogEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(idx) = trimmed.find("Opened utun device ") {
        let rest = &trimmed[idx + "Opened utun device ".len()..];
        if let Some(iface) = rest.split_whitespace().next() {
            if iface.starts_with("utun")
                && iface[4..].chars().all(|c| c.is_ascii_digit())
                && iface.len() > 4
            {
                return Some(OvpnLogEvent::OpenedUtun(iface.to_string()));
            }
        }
    }

    if trimmed.contains("Initialization Sequence Completed") {
        return Some(OvpnLogEvent::Connected);
    }

    if trimmed.contains("AUTH_FAILED")
        || trimmed.contains("TLS Error")
        || trimmed.contains("Exiting due to fatal error")
        || trimmed.contains("Cannot resolve host address")
        || trimmed.contains("Options error:")
    {
        return Some(OvpnLogEvent::FatalError(trimmed.to_string()));
    }

    None
}

/// Locates the Homebrew-installed `openvpn` binary on Apple Silicon or Intel macOS.
pub fn find_homebrew_openvpn() -> Option<PathBuf> {
    let candidates = [
        Path::new("/opt/homebrew/sbin/openvpn"),
        Path::new("/usr/local/sbin/openvpn"),
    ];
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .map(Path::to_path_buf)
}

/// Running OpenVPN subprocess handle with bounded `SIGTERM -> 3s -> SIGKILL` teardown
/// and automatic `0600` temp-file cleanup.
pub struct ActiveOpenVpn {
    pub utun_iface: String,
    pub pid: u32,
    ovpn_path: PathBuf,
    auth_path: PathBuf,
    stop_tx: Option<oneshot::Sender<()>>,
    done_rx: Option<oneshot::Receiver<()>>,
    exit_rx: Option<oneshot::Receiver<Option<i32>>>,
}

impl std::fmt::Debug for ActiveOpenVpn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveOpenVpn")
            .field("utun_iface", &self.utun_iface)
            .field("pid", &self.pid)
            .finish()
    }
}

impl ActiveOpenVpn {
    /// Creates a mock/synthetic `ActiveOpenVpn` handle for unit tests.
    pub fn new_mock(
        utun_iface: String,
        exit_rx: Option<oneshot::Receiver<Option<i32>>>,
    ) -> (Self, oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (stop_tx, stop_rx) = oneshot::channel();
        let (done_tx, done_rx) = oneshot::channel();
        let handle = Self {
            utun_iface,
            pid: 0,
            ovpn_path: PathBuf::new(),
            auth_path: PathBuf::new(),
            stop_tx: Some(stop_tx),
            done_rx: Some(done_rx),
            exit_rx,
        };
        (handle, stop_rx, done_tx)
    }

    /// Takes the unexpected-exit notification receiver (fires if OpenVPN crashes mid-session).
    pub fn take_exit_rx(&mut self) -> Option<oneshot::Receiver<Option<i32>>> {
        self.exit_rx.take()
    }

    /// Gracefully stops the OpenVPN process (`SIGTERM` -> 3 s wait -> `SIGKILL`)
    /// and removes temporary `active.ovpn` and `auth.txt` files.
    pub async fn stop(&mut self) -> Result<(), OvpnError> {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(rx) = self.done_rx.take() {
            let _ = rx.await;
        }
        cleanup_temp_files(&self.ovpn_path, &self.auth_path);
        Ok(())
    }
}

impl Drop for ActiveOpenVpn {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if self.pid > 0 {
            unsafe {
                libc::kill(self.pid as libc::pid_t, libc::SIGTERM);
            }
        }
        cleanup_temp_files(&self.ovpn_path, &self.auth_path);
    }
}

fn cleanup_temp_files(ovpn_path: &Path, auth_path: &Path) {
    if !ovpn_path.as_os_str().is_empty() {
        let _ = std::fs::remove_file(ovpn_path);
    }
    if !auth_path.as_os_str().is_empty() {
        let _ = std::fs::remove_file(auth_path);
    }
}

async fn terminate_child(child: &mut Child) {
    if let Some(pid) = child.id() {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
    }
    match tokio::time::timeout(OPENVPN_SIGKILL_GRACE, child.wait()).await {
        Ok(_) => {}
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }
}

/// Trait abstracting OpenVPN process spawning so `DaemonController` can be unit-tested rootlessly.
pub trait OpenVpnLauncher: Send + Sync {
    fn launch(
        &self,
        ovpn: &SanitizedOvpn,
        run_dir: &Path,
    ) -> Pin<Box<dyn Future<Output = Result<ActiveOpenVpn, OvpnError>> + Send + '_>>;
}

/// Production supervisor for Homebrew `openvpn`.
#[derive(Debug, Clone, Default)]
pub struct OpenVpnSupervisor {
    bin_override: Option<PathBuf>,
    connect_timeout: Option<Duration>,
}

impl OpenVpnSupervisor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_binary(bin_path: PathBuf) -> Self {
        Self {
            bin_override: Some(bin_path),
            connect_timeout: None,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// Starts OpenVPN using the default 25-second handshake timeout.
    pub async fn start(
        ovpn: &SanitizedOvpn,
        bin_path: &Path,
        run_dir: &Path,
    ) -> Result<ActiveOpenVpn, OvpnError> {
        Self::start_with_timeout(ovpn, bin_path, run_dir, DEFAULT_OPENVPN_CONNECT_TIMEOUT).await
    }

    /// Starts OpenVPN with an explicit handshake timeout, writing `0600` config/auth files
    /// and enforcing `--script-security 0` and `--pull-filter ignore dhcp-option`.
    pub async fn start_with_timeout(
        ovpn: &SanitizedOvpn,
        bin_path: &Path,
        run_dir: &Path,
        connect_timeout: Duration,
    ) -> Result<ActiveOpenVpn, OvpnError> {
        if !bin_path.is_file() {
            return Err(OvpnError::OpenVpnNotInstalled);
        }

        let ovpn_path = run_dir.join("active.ovpn");
        let auth_path = run_dir.join("auth.txt");

        write_file_atomic(&ovpn_path, ovpn.config_text.as_bytes())?;
        write_file_atomic(&auth_path, b"vpn\nvpn\n")?;

        let mut cmd = Command::new(bin_path);
        cmd.arg("--config")
            .arg(&ovpn_path)
            .arg("--dev")
            .arg("utun")
            .arg("--script-security")
            .arg("0")
            .arg("--pull-filter")
            .arg("ignore")
            .arg("dhcp-option")
            .arg("--verb")
            .arg("3")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                cleanup_temp_files(&ovpn_path, &auth_path);
                return Err(OvpnError::Io(e));
            }
        };

        let pid = child.id().unwrap_or(0);
        let (line_tx, mut line_rx) = mpsc::channel::<String>(128);

        if let Some(stdout) = child.stdout.take() {
            let tx = line_tx.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    if tx.send(line).await.is_err() {
                        break;
                    }
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let tx = line_tx.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    if tx.send(line).await.is_err() {
                        break;
                    }
                }
            });
        }
        drop(line_tx);

        let mut utun_iface: Option<String> = None;
        let mut connected = false;

        let wait_result: Result<(), OvpnError> = tokio::time::timeout(connect_timeout, async {
            while let Some(line) = line_rx.recv().await {
                if let Some(ev) = parse_openvpn_log_line(&line) {
                    match ev {
                        OvpnLogEvent::OpenedUtun(iface) => {
                            utun_iface = Some(iface);
                        }
                        OvpnLogEvent::Connected => {
                            connected = true;
                            if utun_iface.is_some() {
                                return Ok(());
                            }
                        }
                        OvpnLogEvent::FatalError(msg) => {
                            return Err(OvpnError::FatalLog(msg));
                        }
                    }
                }
            }
            let status = child.wait().await.ok().and_then(|s| s.code());
            Err(OvpnError::UnexpectedExit(status))
        })
        .await
        .map_err(|_| OvpnError::ConnectTimeout(connect_timeout))
        .and_then(|inner| inner);

        if let Err(err) = wait_result {
            terminate_child(&mut child).await;
            cleanup_temp_files(&ovpn_path, &auth_path);
            return Err(err);
        }

        let iface = match utun_iface {
            Some(i) if connected => i,
            _ => {
                terminate_child(&mut child).await;
                cleanup_temp_files(&ovpn_path, &auth_path);
                return Err(OvpnError::UnexpectedExit(None));
            }
        };

        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let (exit_tx, exit_rx) = oneshot::channel::<Option<i32>>();
        let bg_ovpn_path = ovpn_path.clone();
        let bg_auth_path = auth_path.clone();

        tokio::spawn(async move {
            // Drain any remaining log lines in the background so child never blocks on pipe full.
            tokio::spawn(async move {
                while line_rx.recv().await.is_some() {}
            });

            tokio::select! {
                _ = &mut stop_rx => {
                    terminate_child(&mut child).await;
                    cleanup_temp_files(&bg_ovpn_path, &bg_auth_path);
                    let _ = done_tx.send(());
                }
                status = child.wait() => {
                    let code = status.ok().and_then(|s| s.code());
                    cleanup_temp_files(&bg_ovpn_path, &bg_auth_path);
                    let _ = exit_tx.send(code);
                    let _ = done_tx.send(());
                }
            }
        });

        Ok(ActiveOpenVpn {
            utun_iface: iface,
            pid,
            ovpn_path,
            auth_path,
            stop_tx: Some(stop_tx),
            done_rx: Some(done_rx),
            exit_rx: Some(exit_rx),
        })
    }
}

impl OpenVpnLauncher for OpenVpnSupervisor {
    fn launch(
        &self,
        ovpn: &SanitizedOvpn,
        run_dir: &Path,
    ) -> Pin<Box<dyn Future<Output = Result<ActiveOpenVpn, OvpnError>> + Send + '_>> {
        let ovpn = ovpn.clone();
        let run_dir = run_dir.to_path_buf();
        Box::pin(async move {
            let bin = self
                .bin_override
                .clone()
                .or_else(find_homebrew_openvpn)
                .ok_or(OvpnError::OpenVpnNotInstalled)?;
            let timeout = self
                .connect_timeout
                .unwrap_or(DEFAULT_OPENVPN_CONNECT_TIMEOUT);
            Self::start_with_timeout(&ovpn, &bin, &run_dir, timeout).await
        })
    }
}
