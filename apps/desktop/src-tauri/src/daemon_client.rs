use std::path::{Path, PathBuf};
use std::time::Duration;

use pvpn_core::{DaemonEvent, DaemonRequest, DaemonResponse, MAX_IPC_FRAME_BYTES};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use zeroize::Zeroize;

/// Default privileged daemon Unix domain socket path on macOS.
pub const DEFAULT_DAEMON_SOCKET_PATH: &str = "/var/run/pvpn/daemon.sock";

/// Default timeout for a single request/response exchange with `pvpn-daemon`.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Typed errors returned by [`DaemonClient`].
#[derive(Debug, Error)]
pub enum ClientError {
    #[error(
        "DaemonUnavailable: pvpn-daemon socket at '{path}' is not reachable ({reason}). Run `sudo bash scripts/install-daemon.sh` to install and start the daemon."
    )]
    DaemonUnavailable { path: PathBuf, reason: String },

    #[error("IPC frame exceeded maximum allowed size ({MAX_IPC_FRAME_BYTES} bytes)")]
    FrameTooLarge,

    #[error("timed out waiting for pvpn-daemon response")]
    Timeout,

    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("IPC JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("daemon returned error ({code}): {message}")]
    DaemonError { code: String, message: String },

    #[error("unexpected response from pvpn-daemon")]
    UnexpectedResponse,
}

/// Async Unix domain socket client for communicating with `pvpn-daemon`.
#[derive(Debug, Clone)]
pub struct DaemonClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl DaemonClient {
    /// Creates a new client targeting `socket_path` with [`DEFAULT_IO_TIMEOUT`].
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: DEFAULT_IO_TIMEOUT,
        }
    }

    /// Creates a new client with a custom I/O timeout.
    pub fn with_timeout(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout,
        }
    }

    /// Creates a new client targeting [`DEFAULT_DAEMON_SOCKET_PATH`].
    pub fn default_path() -> Self {
        Self::new(DEFAULT_DAEMON_SOCKET_PATH)
    }

    /// Returns the configured Unix domain socket path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Opens a fresh connection to the daemon Unix socket, returning
    /// [`ClientError::DaemonUnavailable`] cleanly when the socket is missing or refused.
    async fn connect_stream(&self) -> Result<UnixStream, ClientError> {
        UnixStream::connect(&self.socket_path)
            .await
            .map_err(|err| ClientError::DaemonUnavailable {
                path: self.socket_path.clone(),
                reason: err.to_string(),
            })
    }

    /// Sends one newline-delimited JSON-RPC [`DaemonRequest`] and awaits one [`DaemonResponse`].
    pub async fn send(&self, request: &DaemonRequest) -> Result<DaemonResponse, ClientError> {
        let mut encoded = serde_json::to_string(request)?;
        encoded.push('\n');

        if encoded.len() > MAX_IPC_FRAME_BYTES {
            encoded.zeroize();
            return Err(ClientError::FrameTooLarge);
        }

        let exchange = async {
            let stream = self.connect_stream().await?;
            let (read_half, mut write_half) = stream.into_split();

            let write_res = write_half.write_all(encoded.as_bytes()).await;
            encoded.zeroize();
            write_res?;
            write_half.flush().await?;

            let mut limited = BufReader::new(read_half.take((MAX_IPC_FRAME_BYTES + 1) as u64));
            let mut line = String::new();
            let bytes_read = limited.read_line(&mut line).await?;
            if bytes_read == 0 {
                return Err(ClientError::DaemonUnavailable {
                    path: self.socket_path.clone(),
                    reason: "daemon closed connection before replying".to_string(),
                });
            }
            if bytes_read > MAX_IPC_FRAME_BYTES {
                return Err(ClientError::FrameTooLarge);
            }

            let response: DaemonResponse = serde_json::from_str(line.trim())?;
            Ok(response)
        };

        tokio::time::timeout(self.timeout, exchange)
            .await
            .map_err(|_| ClientError::Timeout)?
    }

    /// Returns `true` if `pvpn-daemon` responds with `DaemonResponse::Pong`.
    pub async fn ping(&self) -> bool {
        matches!(self.send(&DaemonRequest::Ping).await, Ok(DaemonResponse::Pong))
    }

    /// Spawns a background task that subscribes to `DaemonRequest::SubscribeEvents`
    /// with automatic backoff reconnects and forwards every received [`DaemonEvent`]
    /// to `on_event`.
    pub fn spawn_event_forwarder<F>(self, mut on_event: F) -> tokio::task::JoinHandle<()>
    where
        F: FnMut(DaemonEvent) + Send + 'static,
    {
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            let max_backoff = Duration::from_secs(5);

            loop {
                match self.connect_stream().await {
                    Ok(stream) => {
                        backoff = Duration::from_secs(1);
                        let (read_half, mut write_half) = stream.into_split();

                        let subscribe_line = match serde_json::to_string(&DaemonRequest::SubscribeEvents)
                        {
                            Ok(mut s) => {
                                s.push('\n');
                                s
                            }
                            Err(_) => {
                                tokio::time::sleep(backoff).await;
                                continue;
                            }
                        };

                        if write_half.write_all(subscribe_line.as_bytes()).await.is_err()
                            || write_half.flush().await.is_err()
                        {
                            tokio::time::sleep(backoff).await;
                            continue;
                        }

                        let mut reader = BufReader::new(read_half);
                        loop {
                            let mut line = String::new();
                            let read_res = (&mut reader)
                                .take((MAX_IPC_FRAME_BYTES + 1) as u64)
                                .read_line(&mut line)
                                .await;

                            match read_res {
                                Ok(0) => break, // Daemon disconnected; reconnect after backoff.
                                Ok(n) if n > MAX_IPC_FRAME_BYTES => break,
                                Ok(_) => {
                                    let trimmed = line.trim();
                                    if trimmed.is_empty() {
                                        continue;
                                    }
                                    if let Ok(event) = serde_json::from_str::<DaemonEvent>(trimmed) {
                                        on_event(event);
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                    Err(_) => {
                        // Daemon not running yet; retry silently with bounded backoff.
                    }
                }

                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(max_backoff);
            }
        })
    }
}
