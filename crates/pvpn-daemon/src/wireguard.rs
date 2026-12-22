use std::future::Future;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use bytes::BytesMut;
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{Tunn, TunnResult};
use gotatun::packet::{Packet, WgKind};
use gotatun::x25519;
use pvpn_core::{TunnelStats, WireGuardConnectConfig};
use thiserror::Error;
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, Mutex};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

/// Threshold (seconds) after which a WireGuard tunnel with no handshake is considered degraded (T19).
pub const STALE_HANDSHAKE_SECS: u64 = 180;

const AF_INET_HEADER: [u8; 4] = [0, 0, 0, libc::AF_INET as u8];
const AF_INET6_HEADER: [u8; 4] = [0, 0, 0, libc::AF_INET6 as u8];

#[derive(Debug, Error)]
pub enum WgError {
    #[error("invalid WireGuard key: {0}")]
    InvalidKey(String),
    #[error("invalid WireGuard configuration: {0}")]
    InvalidConfig(String),
    #[error("failed to allocate macOS utun device: {0}")]
    UtunAlloc(std::io::Error),
    #[error("UDP socket error: {0}")]
    Socket(std::io::Error),
    #[error("WireGuard tunnel already running")]
    AlreadyRunning,
}

/// Decodes and validates a standard Base64-encoded 32-byte WireGuard key.
/// Returns `Zeroizing<[u8; 32]>` so secret key material is wiped on drop.
pub fn decode_wg_key(b64: &str) -> Result<Zeroizing<[u8; 32]>, WgError> {
    let trimmed = b64.trim();
    if trimmed.is_empty() {
        return Err(WgError::InvalidKey("key is empty".to_string()));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| WgError::InvalidKey(format!("base64 decode failed: {e}")))?;

    if decoded.len() != 32 {
        return Err(WgError::InvalidKey(format!(
            "expected 32-byte key, got {} bytes",
            decoded.len()
        )));
    }

    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&decoded);
    Ok(key)
}

/// Validates WireGuard configuration fields (including 32-byte base64 keys) before touching `utun`.
pub fn validate_wireguard_config(cfg: &WireGuardConnectConfig) -> Result<(), WgError> {
    if cfg.endpoint_port == 0 {
        return Err(WgError::InvalidConfig(
            "endpoint_port must be > 0".to_string(),
        ));
    }
    let _priv = decode_wg_key(&cfg.private_key)?;
    let _pub = decode_wg_key(&cfg.server_public_key)?;
    Ok(())
}

/// Evaluates whether a WireGuard tunnel's handshake is stale (> 180 s).
pub fn is_handshake_stale(
    connected_secs: u64,
    last_handshake_unix: Option<i64>,
    now_unix: i64,
) -> bool {
    match last_handshake_unix {
        Some(ts) => now_unix.saturating_sub(ts) > STALE_HANDSHAKE_SECS as i64,
        None => connected_secs > STALE_HANDSHAKE_SECS,
    }
}

/// Atomic throughput and handshake counters shared with the packet loop.
#[derive(Debug)]
pub struct WgCounters {
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    /// `0` means no handshake observed yet.
    pub last_handshake_unix: AtomicI64,
    pub started_at: Instant,
}

impl WgCounters {
    pub fn new() -> Self {
        Self {
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            last_handshake_unix: AtomicI64::new(0),
            started_at: Instant::now(),
        }
    }

    pub fn snapshot(&self) -> TunnelStats {
        let hs = self.last_handshake_unix.load(Ordering::Relaxed);
        TunnelStats {
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bps: 0,
            tx_bps: 0,
            uptime_secs: self.started_at.elapsed().as_secs(),
            last_handshake_unix: if hs > 0 { Some(hs) } else { None },
        }
    }
}

impl Default for WgCounters {
    fn default() -> Self {
        Self::new()
    }
}

/// Handle returned when a WireGuard engine starts a tunnel.
#[derive(Debug, Clone)]
pub struct ActiveWgTunnel {
    pub utun_iface: String,
    counters: Arc<WgCounters>,
}

impl ActiveWgTunnel {
    pub fn new(utun_iface: String, counters: Arc<WgCounters>) -> Self {
        Self {
            utun_iface,
            counters,
        }
    }

    pub fn stats(&self) -> TunnelStats {
        self.counters.snapshot()
    }

    pub fn is_handshake_stale(&self) -> bool {
        let snap = self.counters.snapshot();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        is_handshake_stale(snap.uptime_secs, snap.last_handshake_unix, now_unix)
    }
}

/// Abstraction over pure-Rust WireGuard implementations (`gotatun`, `boringtun`, or mock engines in tests).
pub trait WireGuardEngine: Send + Sync {
    fn start(
        &self,
        cfg: WireGuardConnectConfig,
    ) -> Pin<Box<dyn Future<Output = Result<ActiveWgTunnel, WgError>> + Send + '_>>;

    fn stats(&self) -> TunnelStats;

    fn stop(&self) -> Pin<Box<dyn Future<Output = Result<(), WgError>> + Send + '_>>;
}

struct RunningGotaTun {
    counters: Arc<WgCounters>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

/// Pure-Rust WireGuard engine backed by `gotatun` over a macOS `utun` kernel control socket.
pub struct GotaTunEngine {
    running: Mutex<Option<RunningGotaTun>>,
    last_counters: std::sync::Mutex<Option<Arc<WgCounters>>>,
}

impl GotaTunEngine {
    pub fn new() -> Self {
        Self {
            running: Mutex::new(None),
            last_counters: std::sync::Mutex::new(None),
        }
    }
}

impl Default for GotaTunEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl WireGuardEngine for GotaTunEngine {
    fn start(
        &self,
        cfg: WireGuardConnectConfig,
    ) -> Pin<Box<dyn Future<Output = Result<ActiveWgTunnel, WgError>> + Send + '_>> {
        Box::pin(async move {
            validate_wireguard_config(&cfg)?;

            let mut guard = self.running.lock().await;
            if guard.is_some() {
                return Err(WgError::AlreadyRunning);
            }

            // Decode keys into zeroizing buffers; never written to disk.
            let priv_bytes = decode_wg_key(&cfg.private_key)?;
            let peer_pub_bytes = decode_wg_key(&cfg.server_public_key)?;

            let static_private = x25519::StaticSecret::from(*priv_bytes);
            let static_public = x25519::PublicKey::from(&static_private);
            let peer_public = x25519::PublicKey::from(*peer_pub_bytes);

            let (utun_fd, utun_iface) = open_macos_utun().map_err(WgError::UtunAlloc)?;
            let bind_addr = match cfg.endpoint_ip {
                std::net::IpAddr::V4(_) => "0.0.0.0:0",
                std::net::IpAddr::V6(_) => "[::]:0",
            };
            let udp = UdpSocket::bind(bind_addr).await.map_err(WgError::Socket)?;
            let endpoint = SocketAddr::new(cfg.endpoint_ip, cfg.endpoint_port);
            udp.connect(endpoint).await.map_err(WgError::Socket)?;

            let mtu = cfg.mtu.unwrap_or(1420);
            let keepalive = cfg.persistent_keepalive_secs.or(Some(25));
            let rate_limiter = Arc::new(RateLimiter::new(&static_public, 100));
            let tunn = Tunn::new(
                static_private,
                peer_public,
                None,
                keepalive,
                IndexTable::from_os_rng(),
                rate_limiter,
            );

            let counters = Arc::new(WgCounters::new());
            let (shutdown_tx, shutdown_rx) = oneshot::channel();

            let loop_counters = Arc::clone(&counters);
            let task = tokio::spawn(async move {
                run_gotatun_loop(tunn, utun_fd, udp, mtu, loop_counters, shutdown_rx).await;
            });

            *self.last_counters.lock().unwrap() = Some(Arc::clone(&counters));
            *guard = Some(RunningGotaTun {
                counters: Arc::clone(&counters),
                shutdown_tx: Some(shutdown_tx),
                task,
            });

            Ok(ActiveWgTunnel::new(utun_iface, counters))
        })
    }

    fn stats(&self) -> TunnelStats {
        self.last_counters
            .lock()
            .unwrap()
            .as_ref()
            .map(|c| c.snapshot())
            .unwrap_or_default()
    }

    fn stop(&self) -> Pin<Box<dyn Future<Output = Result<(), WgError>> + Send + '_>> {
        Box::pin(async move {
            let mut guard = self.running.lock().await;
            if let Some(mut running) = guard.take() {
                if let Some(tx) = running.shutdown_tx.take() {
                    let _ = tx.send(());
                }
                let _ = running.task.await;
                let _ = &running.counters;
            }
            *self.last_counters.lock().unwrap() = None;
            Ok(())
        })
    }
}

async fn run_gotatun_loop(
    mut tunn: Tunn,
    utun_fd: OwnedFd,
    udp: UdpSocket,
    mtu: u16,
    counters: Arc<WgCounters>,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    // SAFETY: `utun_fd` is an exclusively owned, non-blocking `OwnedFd` that remains valid for the lifetime of `AsyncFd`.
    let async_utun = match unsafe { AsyncFd::register(utun_fd) } {
        Ok(fd) => fd,
        Err(e) => {
            tracing::error!("failed to register utun fd with tokio reactor: {e}");
            return;
        }
    };

    // Initiate WireGuard handshake immediately on startup.
    if let Some(init_pkt) = tunn.format_handshake_initiation(false) {
        let bytes = init_pkt.into_bytes();
        let _ = udp.send(bytes.as_ref()).await;
    }

    let mut udp_buf = vec![0u8; 65_536];
    let mut tun_buf = vec![0u8; 65_536];
    let mut timer = tokio::time::interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                break;
            }
            _ = timer.tick() => {
                if let Ok(Some(pkt)) = tunn.update_timers() {
                    send_wg_kind(&udp, pkt, &counters).await;
                }
                update_handshake_timestamp(&tunn, &counters);
            }
            recv_res = udp.recv(&mut udp_buf) => {
                match recv_res {
                    Ok(n) if n > 0 => {
                        counters.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        let raw = Packet::from_bytes(BytesMut::from(&udp_buf[..n]));
                        if let Ok(wg_pkt) = raw.try_into_wg() {
                            match tunn.handle_incoming_packet(wg_pkt) {
                                TunnResult::WriteToNetwork(out_pkt) => {
                                    send_wg_kind(&udp, out_pkt, &counters).await;
                                    // Flush any queued packets after handshake completes.
                                    for queued in tunn.get_queued_packets(|| mtu) {
                                        send_wg_kind(&udp, queued, &counters).await;
                                    }
                                }
                                TunnResult::WriteToTunnel(ip_pkt) => {
                                    write_utun_packet(&async_utun, ip_pkt.as_ref()).await;
                                }
                                TunnResult::Done | TunnResult::Err(_) => {}
                            }
                            update_handshake_timestamp(&tunn, &counters);
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::debug!("WireGuard UDP recv error: {e}");
                    }
                }
            }
            tun_ready = async_utun.readable() => {
                let Ok(mut guard) = tun_ready else {
                    break;
                };
                match guard.try_io(|inner| read_utun_raw(inner.get_ref().as_raw_fd(), &mut tun_buf)) {
                    Ok(Ok(n)) if n > 4 => {
                        let ip_payload = &tun_buf[4..n];
                        let pkt = Packet::from_bytes(BytesMut::from(ip_payload));
                        if let Some(out_pkt) = tunn.handle_outgoing_packet(pkt, || mtu) {
                            send_wg_kind(&udp, out_pkt, &counters).await;
                        }
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        tracing::debug!("WireGuard utun read error: {e}");
                    }
                    Err(_would_block) => {}
                }
            }
        }
    }
}

async fn send_wg_kind(udp: &UdpSocket, pkt: WgKind, counters: &WgCounters) {
    let bytes = match pkt {
        WgKind::HandshakeInit(p) => p.into_bytes(),
        WgKind::HandshakeResp(p) => p.into_bytes(),
        WgKind::CookieReply(p) => p.into_bytes(),
        WgKind::Data(p) => p.into_bytes(),
    };
    if let Ok(sent) = udp.send(bytes.as_ref()).await {
        counters.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
    }
}

fn update_handshake_timestamp(tunn: &Tunn, counters: &WgCounters) {
    if let Some(age) = tunn.time_since_last_handshake() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let hs_ts = now.saturating_sub(age.as_secs() as i64);
        if hs_ts > 0 {
            counters
                .last_handshake_unix
                .store(hs_ts, Ordering::Relaxed);
        }
    }
}

fn read_utun_raw(fd: i32, buf: &mut [u8]) -> std::io::Result<usize> {
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

async fn write_utun_packet(async_utun: &AsyncFd<OwnedFd>, ip_payload: &[u8]) {
    if ip_payload.is_empty() {
        return;
    }
    let version = ip_payload[0] >> 4;
    let header = match version {
        4 => AF_INET_HEADER,
        6 => AF_INET6_HEADER,
        _ => return,
    };

    let mut frame = Vec::with_capacity(4 + ip_payload.len());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(ip_payload);

    if let Ok(mut guard) = async_utun.writable().await {
        let _ = guard.try_io(|inner| {
            let n = unsafe {
                libc::write(
                    inner.get_ref().as_raw_fd(),
                    frame.as_ptr() as *const libc::c_void,
                    frame.len(),
                )
            };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        });
    }
}

#[cfg(target_os = "macos")]
fn open_macos_utun() -> std::io::Result<(OwnedFd, String)> {
    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
    const UTUN_OPT_IFNAME: libc::c_int = 2;

    let fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let mut info: libc::ctl_info = unsafe { std::mem::zeroed() };
    let copy_len = UTUN_CONTROL_NAME.len().min(info.ctl_name.len());
    unsafe {
        std::ptr::copy_nonoverlapping(
            UTUN_CONTROL_NAME.as_ptr() as *const libc::c_char,
            info.ctl_name.as_mut_ptr(),
            copy_len,
        );
    }

    if unsafe { libc::ioctl(owned.as_raw_fd(), libc::CTLIOCGINFO, &mut info) } < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let addr = libc::sockaddr_ctl {
        sc_len: std::mem::size_of::<libc::sockaddr_ctl>() as u8,
        sc_family: libc::AF_SYSTEM as u8,
        ss_sysaddr: libc::AF_SYS_CONTROL as u16,
        sc_id: info.ctl_id,
        sc_unit: 0, // Kernel auto-assigns next available utunN
        sc_reserved: [0; 5],
    };

    if unsafe {
        libc::connect(
            owned.as_raw_fd(),
            &addr as *const libc::sockaddr_ctl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error());
    }

    let mut ifname = [0u8; 32];
    let mut ifname_len = ifname.len() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            owned.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            ifname.as_mut_ptr() as *mut libc::c_void,
            &mut ifname_len,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error());
    }

    let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(std::io::Error::last_os_error());
    }

    let nul_pos = ifname.iter().position(|&b| b == 0).unwrap_or(ifname.len());
    let name = String::from_utf8_lossy(&ifname[..nul_pos]).into_owned();
    Ok((owned, name))
}

#[cfg(not(target_os = "macos"))]
fn open_macos_utun() -> std::io::Result<(OwnedFd, String)> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "utun allocation is only supported on macOS",
    ))
}
