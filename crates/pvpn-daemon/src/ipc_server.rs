use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pvpn_core::{DaemonRequest, DaemonResponse, MAX_IPC_FRAME_BYTES};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::state::DaemonController;

#[derive(Debug, Error)]
pub enum IpcServerError {
    #[error("IPC socket I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcRejectReason {
    PermissionDenied,
    FrameTooLarge,
}

/// Verifies the peer's effective UID on a Unix domain socket via `getpeereid()`.
pub fn verify_peer_uid(stream: &UnixStream, allowed_uid: u32) -> Result<u32, IpcRejectReason> {
    let mut euid: libc::uid_t = u32::MAX;
    let mut egid: libc::gid_t = u32::MAX;
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc != 0 {
        return Err(IpcRejectReason::PermissionDenied);
    }
    if euid != allowed_uid {
        return Err(IpcRejectReason::PermissionDenied);
    }
    Ok(euid)
}

/// Reads a single newline-delimited frame enforcing `max_bytes` (256 KB) before parsing.
pub async fn read_bounded_frame<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> Result<Option<String>, IpcRejectReason> {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes + 1) as u64);
    let n = limited
        .read_until(b'\n', &mut buf)
        .await
        .map_err(|_| IpcRejectReason::FrameTooLarge)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(IpcRejectReason::FrameTooLarge);
    }
    let line = String::from_utf8(buf).map_err(|_| IpcRejectReason::FrameTooLarge)?;
    Ok(Some(line))
}

/// UID-authenticated Unix domain socket JSON-RPC server.
pub struct IpcServer {
    listener: UnixListener,
    socket_path: PathBuf,
    allowed_uid: u32,
    controller: Arc<DaemonController>,
}

impl IpcServer {
    pub fn bind(
        socket_path: &Path,
        allowed_uid: u32,
        controller: Arc<DaemonController>,
    ) -> Result<Self, IpcServerError> {
        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        if socket_path.exists() {
            let _ = std::fs::remove_file(socket_path);
        }

        let listener = UnixListener::bind(socket_path)?;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660))?;

        Ok(Self {
            listener,
            socket_path: socket_path.to_path_buf(),
            allowed_uid,
            controller,
        })
    }

    pub async fn run(&self) -> Result<(), IpcServerError> {
        loop {
            let (stream, _) = self.listener.accept().await?;
            let allowed_uid = self.allowed_uid;
            let controller = Arc::clone(&self.controller);
            tokio::spawn(async move {
                handle_client(stream, allowed_uid, controller).await;
            });
        }
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

async fn write_json_line<W: AsyncWriteExt + Unpin, T: serde::Serialize>(
    writer: &mut W,
    val: &T,
) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(val)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await
}

async fn handle_client(
    mut stream: UnixStream,
    allowed_uid: u32,
    controller: Arc<DaemonController>,
) {
    // Reject unauthorized peer UIDs immediately before reading any bytes.
    if verify_peer_uid(&stream, allowed_uid).is_err() {
        let err_resp = DaemonResponse::Error {
            code: "PermissionDenied".to_string(),
            message: "peer UID is not authorized to access pvpn-daemon".to_string(),
        };
        let _ = write_json_line(&mut stream, &err_resp).await;
        let _ = stream.shutdown().await;
        return;
    }

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    loop {
        let line = match read_bounded_frame(&mut reader, MAX_IPC_FRAME_BYTES).await {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(IpcRejectReason::FrameTooLarge) => {
                let err_resp = DaemonResponse::Error {
                    code: "FrameTooLarge".to_string(),
                    message: format!("IPC frame exceeded max size of {MAX_IPC_FRAME_BYTES} bytes"),
                };
                let _ = write_json_line(&mut write_half, &err_resp).await;
                let _ = write_half.shutdown().await;
                break;
            }
            Err(IpcRejectReason::PermissionDenied) => break,
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: DaemonRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = DaemonResponse::Error {
                    code: "InvalidRequest".to_string(),
                    message: format!("malformed JSON-RPC request: {e}"),
                };
                if write_json_line(&mut write_half, &err_resp).await.is_err() {
                    break;
                }
                continue;
            }
        };

        if matches!(req, DaemonRequest::SubscribeEvents) {
            if write_json_line(&mut write_half, &DaemonResponse::Ok)
                .await
                .is_err()
            {
                break;
            }
            let mut rx = controller.subscribe_events();
            while let Ok(ev) = rx.recv().await {
                if write_json_line(&mut write_half, &ev).await.is_err() {
                    break;
                }
            }
            break;
        }

        let resp = controller.handle_request(req).await;
        if write_json_line(&mut write_half, &resp).await.is_err() {
            break;
        }
    }
}
