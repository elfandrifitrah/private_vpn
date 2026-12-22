use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use pvpn_core::{
    ActiveNodeInfo, ConnectionState, DaemonEvent, DaemonRequest, DaemonResponse, KillSwitchMode,
    OpenVpnConnectConfig, Region, SanitizedOvpn, TransportProto, TrustLevel, TunnelProtocol,
    TunnelStats, WireGuardConnectConfig,
};
use tokio::sync::{broadcast, Mutex};

use crate::dns::DnsManager;
use crate::net_exec::CommandRunner;
use crate::openvpn::{ActiveOpenVpn, OpenVpnLauncher};
use crate::pf::{PfKillSwitch, PfRuleSpec};
use crate::routes::RouteManager;
use crate::wireguard::{validate_wireguard_config, ActiveWgTunnel, WireGuardEngine};

/// Filesystem paths owned by `pvpn-daemon`.
#[derive(Debug, Clone)]
pub struct DaemonPaths {
    pub run_dir: PathBuf,
    pub socket_path: PathBuf,
    pub original_net_path: PathBuf,
    pub pf_token_path: PathBuf,
}

impl DaemonPaths {
    pub fn production() -> Self {
        Self::in_dir(Path::new("/var/run/pvpn"))
    }

    pub fn in_dir(dir: &Path) -> Self {
        Self {
            run_dir: dir.to_path_buf(),
            socket_path: dir.join("daemon.sock"),
            original_net_path: dir.join("original_net.json"),
            pf_token_path: dir.join("pf_token"),
        }
    }
}

enum ActiveTunnel {
    WireGuard {
        tunnel: ActiveWgTunnel,
        endpoint: (IpAddr, u16, TransportProto),
    },
    OpenVpn {
        process: ActiveOpenVpn,
        endpoint: (IpAddr, u16, TransportProto),
        started_at: Instant,
    },
}

impl ActiveTunnel {
    fn utun_iface(&self) -> &str {
        match self {
            ActiveTunnel::WireGuard { tunnel, .. } => &tunnel.utun_iface,
            ActiveTunnel::OpenVpn { process, .. } => &process.utun_iface,
        }
    }

    fn endpoint(&self) -> (IpAddr, u16, TransportProto) {
        match self {
            ActiveTunnel::WireGuard { endpoint, .. } => *endpoint,
            ActiveTunnel::OpenVpn { endpoint, .. } => *endpoint,
        }
    }
}

struct ControllerInner {
    state: ConnectionState,
    kill_switch: KillSwitchMode,
    active_node: Option<ActiveNodeInfo>,
    active_tunnel: Option<ActiveTunnel>,
    generation: u64,
    last_rx_bytes: u64,
    last_tx_bytes: u64,
    last_stats: TunnelStats,
}

impl Default for ControllerInner {
    fn default() -> Self {
        Self {
            state: ConnectionState::Disconnected,
            kill_switch: KillSwitchMode::Off,
            active_node: None,
            active_tunnel: None,
            generation: 0,
            last_rx_bytes: 0,
            last_tx_bytes: 0,
            last_stats: TunnelStats::default(),
        }
    }
}

/// Serialized daemon state machine coordinating WireGuard, OpenVPN, `pf`, DNS, and routes.
pub struct DaemonController {
    paths: DaemonPaths,
    pf: PfKillSwitch,
    dns: DnsManager,
    routes: RouteManager,
    wg: Arc<dyn WireGuardEngine>,
    ovpn: Arc<dyn OpenVpnLauncher>,
    inner: Arc<Mutex<ControllerInner>>,
    events_tx: broadcast::Sender<DaemonEvent>,
}

impl DaemonController {
    pub fn new(
        paths: DaemonPaths,
        runner: Arc<dyn CommandRunner>,
        wg: Arc<dyn WireGuardEngine>,
        ovpn: Arc<dyn OpenVpnLauncher>,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(128);
        Self {
            paths,
            pf: PfKillSwitch::new(Arc::clone(&runner)),
            dns: DnsManager::new(Arc::clone(&runner)),
            routes: RouteManager::new(runner),
            wg,
            ovpn,
            inner: Arc::new(Mutex::new(ControllerInner::default())),
            events_tx,
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<DaemonEvent> {
        self.events_tx.subscribe()
    }

    /// Startup crash recovery: restores leftover `original_net.json`, flushes `com.privatevpn.killswitch`,
    /// releases `pf_token`, and deletes any orphaned OpenVPN temp files.
    pub async fn recover_dirty_state(&self) -> Result<(), String> {
        let _guard = self.inner.lock().await;

        let mut errors = Vec::new();
        if self.paths.original_net_path.exists() {
            if let Err(e) = self.dns.restore_from_snapshot(&self.paths.original_net_path) {
                errors.push(format!("DNS recovery failed: {e}"));
            }
        }

        if self.paths.pf_token_path.exists() {
            if let Err(e) = self.pf.disable(&self.paths.pf_token_path) {
                errors.push(format!("pf recovery failed: {e}"));
            }
        }

        let _ = std::fs::remove_file(self.paths.run_dir.join("active.ovpn"));
        let _ = std::fs::remove_file(self.paths.run_dir.join("auth.txt"));

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    /// Handles a single JSON-RPC request under the serialized controller mutex.
    pub async fn handle_request(&self, req: DaemonRequest) -> DaemonResponse {
        match req {
            DaemonRequest::Ping => DaemonResponse::Pong,
            DaemonRequest::Status => {
                let inner = self.inner.lock().await;
                Self::status_response(&inner)
            }
            DaemonRequest::ConnectWireGuard(cfg) => self.connect_wireguard(cfg).await,
            DaemonRequest::ConnectOpenVpn(cfg) => self.connect_openvpn(cfg).await,
            DaemonRequest::Disconnect => self.disconnect().await,
            DaemonRequest::SetKillSwitch { mode } => self.set_kill_switch(mode).await,
            DaemonRequest::SubscribeEvents => DaemonResponse::Ok,
        }
    }

    /// Periodic 1-second stats and WireGuard handshake staleness check (T19).
    pub async fn tick_stats_and_health(&self) {
        let mut inner = self.inner.lock().await;
        let (mut stats, wg_stale) = match inner.active_tunnel {
            Some(ActiveTunnel::WireGuard { ref tunnel, .. }) => {
                (tunnel.stats(), tunnel.is_handshake_stale())
            }
            Some(ActiveTunnel::OpenVpn { started_at, .. }) => (
                TunnelStats {
                    uptime_secs: started_at.elapsed().as_secs(),
                    ..Default::default()
                },
                false,
            ),
            None => return,
        };

        stats.rx_bps = stats.rx_bytes.saturating_sub(inner.last_rx_bytes);
        stats.tx_bps = stats.tx_bytes.saturating_sub(inner.last_tx_bytes);
        inner.last_rx_bytes = stats.rx_bytes;
        inner.last_tx_bytes = stats.tx_bytes;
        inner.last_stats = stats;

        let _ = self.events_tx.send(DaemonEvent::StatsUpdated { stats });

        if wg_stale && inner.state == ConnectionState::Connected {
            inner.state = ConnectionState::Degraded {
                message: "WireGuard handshake stale (>180s); tunnel may be blocked or unreachable"
                    .to_string(),
            };
            self.emit_state_changed(&inner);
        }
    }

    /// Refreshes the pinned VPN endpoint host route when macOS switches Wi-Fi or wakes (T27)
    /// without dropping active `pf` kill switch rules.
    pub async fn handle_gateway_change(&self, new_gateway: IpAddr) -> Result<(), String> {
        let inner = self.inner.lock().await;
        let Some(ref active) = inner.active_tunnel else {
            return Ok(());
        };
        let (endpoint_ip, _, _) = active.endpoint();
        self.routes
            .refresh_endpoint_host_route(endpoint_ip, new_gateway)
            .map_err(|e| e.to_string())
    }

    async fn connect_wireguard(&self, cfg: WireGuardConnectConfig) -> DaemonResponse {
        if let Err(e) = validate_wireguard_config(&cfg) {
            return DaemonResponse::Error {
                code: "InvalidConfig".to_string(),
                message: e.to_string(),
            };
        }

        let mut inner = self.inner.lock().await;
        let new_endpoint = (cfg.endpoint_ip, cfg.endpoint_port, TransportProto::Udp);
        let switching = inner.active_tunnel.is_some();
        let effective_ks = if cfg.kill_switch.is_enabled() || (switching && inner.kill_switch.is_enabled()) {
            KillSwitchMode::On
        } else {
            KillSwitchMode::Off
        };

        inner.kill_switch = effective_ks;
        inner.state = if switching {
            ConnectionState::Switching
        } else {
            ConnectionState::Connecting
        };
        self.emit_state_changed(&inner);

        // If switching under kill switch, allow BOTH old and new endpoints before tearing down old tunnel.
        if effective_ks.is_enabled() {
            let mut endpoints = Vec::new();
            let old_tun = if let Some(ref old) = inner.active_tunnel {
                endpoints.push(old.endpoint());
                Some(old.utun_iface().to_string())
            } else {
                None
            };
            endpoints.push(new_endpoint);

            let spec = PfRuleSpec {
                tun_iface: old_tun,
                allowed_endpoints: endpoints,
                block_ipv6: true,
            };
            if let Err(e) = self.pf.enable_or_update(&spec, &self.paths.pf_token_path) {
                inner.state = ConnectionState::Error {
                    message: format!("failed to enable pf kill switch: {e}"),
                };
                self.emit_state_changed(&inner);
                return Self::status_response(&inner);
            }
        }

        // Stop any existing tunnel cleanly before starting the new one.
        self.stop_active_tunnel_locked(&mut inner).await;

        // Discover physical gateway before applying routes/DNS.
        let gateway = match self.resolve_physical_gateway() {
            Ok(gw) => gw,
            Err(e) => {
                inner.state = ConnectionState::Error { message: e };
                self.emit_state_changed(&inner);
                return Self::status_response(&inner);
            }
        };

        // Start WireGuard engine (allocates utun and keeps private key in memory only).
        let tunnel = match self.wg.start(cfg.clone()).await {
            Ok(t) => t,
            Err(e) => {
                inner.state = ConnectionState::Error {
                    message: format!("WireGuard start failed: {e}"),
                };
                self.emit_state_changed(&inner);
                return Self::status_response(&inner);
            }
        };
        let utun_iface = tunnel.utun_iface.clone();

        if let Err(e) = self
            .dns
            .snapshot_and_apply(&cfg.dns_servers, &self.paths.original_net_path)
        {
            let _ = self.wg.stop().await;
            inner.state = ConnectionState::Error {
                message: format!("DNS apply failed: {e}"),
            };
            self.emit_state_changed(&inner);
            return Self::status_response(&inner);
        }

        if let Err(e) = self.routes.apply_wireguard_routes(
            &utun_iface,
            cfg.client_address,
            cfg.server_address,
            cfg.endpoint_ip,
            gateway,
            cfg.mtu,
        ) {
            let _ = self.wg.stop().await;
            let _ = self.dns.restore_from_snapshot(&self.paths.original_net_path);
            inner.state = ConnectionState::Error {
                message: format!("route setup failed: {e}"),
            };
            self.emit_state_changed(&inner);
            return Self::status_response(&inner);
        }

        // Narrow pf rules to the new utun and endpoint only (never disabling pf during switch).
        if effective_ks.is_enabled() {
            let spec = PfRuleSpec {
                tun_iface: Some(utun_iface.clone()),
                allowed_endpoints: vec![new_endpoint],
                block_ipv6: true,
            };
            if let Err(e) = self.pf.enable_or_update(&spec, &self.paths.pf_token_path) {
                inner.state = ConnectionState::Error {
                    message: format!("pf rule update failed: {e}"),
                };
                self.emit_state_changed(&inner);
                return Self::status_response(&inner);
            }
        }

        inner.generation = inner.generation.wrapping_add(1);
        inner.last_rx_bytes = 0;
        inner.last_tx_bytes = 0;
        inner.last_stats = TunnelStats::default();
        inner.active_tunnel = Some(ActiveTunnel::WireGuard {
            tunnel,
            endpoint: new_endpoint,
        });
        inner.active_node = Some(ActiveNodeInfo {
            name: "Private US Anchor (Oracle)".to_string(),
            region: Region::Usa,
            country_short: "US".to_string(),
            exit_ip: cfg.endpoint_ip,
            trust: TrustLevel::PrivateAnchor,
            protocol: TunnelProtocol::WireGuard,
            utun_iface: Some(utun_iface),
        });
        inner.state = ConnectionState::Connected;
        self.emit_state_changed(&inner);

        Self::status_response(&inner)
    }

    async fn connect_openvpn(&self, cfg: OpenVpnConnectConfig) -> DaemonResponse {
        let mut inner = self.inner.lock().await;
        let new_endpoint = (cfg.remote_ip, cfg.remote_port, cfg.proto);
        let switching = inner.active_tunnel.is_some();
        let effective_ks = if cfg.kill_switch.is_enabled() || (switching && inner.kill_switch.is_enabled()) {
            KillSwitchMode::On
        } else {
            KillSwitchMode::Off
        };

        inner.kill_switch = effective_ks;
        inner.state = if switching {
            ConnectionState::Switching
        } else {
            ConnectionState::Connecting
        };
        self.emit_state_changed(&inner);

        // Atomic swap: add new OpenVPN endpoint to pf BEFORE stopping old tunnel.
        if effective_ks.is_enabled() {
            let mut endpoints = Vec::new();
            let old_tun = if let Some(ref old) = inner.active_tunnel {
                endpoints.push(old.endpoint());
                Some(old.utun_iface().to_string())
            } else {
                None
            };
            endpoints.push(new_endpoint);

            let spec = PfRuleSpec {
                tun_iface: old_tun,
                allowed_endpoints: endpoints,
                block_ipv6: true,
            };
            if let Err(e) = self.pf.enable_or_update(&spec, &self.paths.pf_token_path) {
                inner.state = ConnectionState::Error {
                    message: format!("failed to update pf kill switch: {e}"),
                };
                self.emit_state_changed(&inner);
                return Self::status_response(&inner);
            }
        }

        // Stop previous tunnel cleanly.
        self.stop_active_tunnel_locked(&mut inner).await;

        let sanitized = SanitizedOvpn {
            config_text: cfg.sanitized_ovpn.clone(),
            remote_ip: cfg.remote_ip,
            remote_port: cfg.remote_port,
            proto: cfg.proto,
        };

        let mut active_ovpn = match self.ovpn.launch(&sanitized, &self.paths.run_dir).await {
            Ok(p) => p,
            Err(e) => {
                inner.state = ConnectionState::Error {
                    message: format!("OpenVPN start failed: {e}"),
                };
                self.emit_state_changed(&inner);
                return Self::status_response(&inner);
            }
        };

        let utun_iface = active_ovpn.utun_iface.clone();
        let exit_rx = active_ovpn.take_exit_rx();

        if let Err(e) = self
            .dns
            .snapshot_and_apply(&cfg.dns_servers, &self.paths.original_net_path)
        {
            let _ = active_ovpn.stop().await;
            inner.state = ConnectionState::Error {
                message: format!("DNS apply failed: {e}"),
            };
            self.emit_state_changed(&inner);
            return Self::status_response(&inner);
        }

        // Update pf to allow the new OpenVPN utun and narrow endpoint list to new_endpoint.
        if effective_ks.is_enabled() {
            let spec = PfRuleSpec {
                tun_iface: Some(utun_iface.clone()),
                allowed_endpoints: vec![new_endpoint],
                block_ipv6: true,
            };
            if let Err(e) = self.pf.enable_or_update(&spec, &self.paths.pf_token_path) {
                inner.state = ConnectionState::Error {
                    message: format!("pf rule update failed: {e}"),
                };
                self.emit_state_changed(&inner);
                return Self::status_response(&inner);
            }
        }

        inner.generation = inner.generation.wrapping_add(1);
        let gen = inner.generation;
        inner.last_rx_bytes = 0;
        inner.last_tx_bytes = 0;
        inner.last_stats = TunnelStats::default();
        inner.active_tunnel = Some(ActiveTunnel::OpenVpn {
            process: active_ovpn,
            endpoint: new_endpoint,
            started_at: Instant::now(),
        });
        inner.active_node = Some(ActiveNodeInfo {
            name: cfg.host_name,
            region: cfg.region,
            country_short: cfg.country_short,
            exit_ip: cfg.remote_ip,
            trust: TrustLevel::PublicRelay,
            protocol: TunnelProtocol::OpenVpn,
            utun_iface: Some(utun_iface),
        });
        inner.state = ConnectionState::Connected;
        self.emit_state_changed(&inner);

        // Watch for unexpected mid-session OpenVPN exit (T21: emit Error, keep pf active!).
        if let Some(rx) = exit_rx {
            let inner_arc = Arc::clone(&self.inner);
            let events_tx = self.events_tx.clone();
            tokio::spawn(async move {
                if let Ok(exit_code) = rx.await {
                    let mut guard = inner_arc.lock().await;
                    if guard.generation == gen && guard.active_tunnel.is_some() {
                        let msg = format!(
                            "OpenVPN process exited unexpectedly mid-session (code: {exit_code:?})"
                        );
                        guard.active_tunnel = None;
                        guard.active_node = None;
                        guard.state = ConnectionState::Error {
                            message: msg.clone(),
                        };
                        let _ = events_tx.send(DaemonEvent::ErrorOccurred { message: msg });
                        let _ = events_tx.send(DaemonEvent::StateChanged {
                            state: guard.state.clone(),
                            kill_switch: guard.kill_switch,
                            active_node: None,
                        });
                    }
                }
            });
        }

        Self::status_response(&inner)
    }

    async fn disconnect(&self) -> DaemonResponse {
        let mut inner = self.inner.lock().await;
        inner.state = ConnectionState::Disconnecting;
        self.emit_state_changed(&inner);

        self.stop_active_tunnel_locked(&mut inner).await;

        let _ = self.dns.restore_from_snapshot(&self.paths.original_net_path);
        let _ = self.pf.disable(&self.paths.pf_token_path);

        inner.kill_switch = KillSwitchMode::Off;
        inner.active_node = None;
        inner.last_rx_bytes = 0;
        inner.last_tx_bytes = 0;
        inner.last_stats = TunnelStats::default();
        inner.state = ConnectionState::Disconnected;
        self.emit_state_changed(&inner);

        Self::status_response(&inner)
    }

    async fn set_kill_switch(&self, mode: KillSwitchMode) -> DaemonResponse {
        let mut inner = self.inner.lock().await;
        if mode.is_enabled() {
            let (tun_iface, allowed_endpoints) = match inner.active_tunnel {
                Some(ref active) => (
                    Some(active.utun_iface().to_string()),
                    vec![active.endpoint()],
                ),
                None => (None, Vec::new()),
            };
            let spec = PfRuleSpec {
                tun_iface,
                allowed_endpoints,
                block_ipv6: true,
            };
            if let Err(e) = self.pf.enable_or_update(&spec, &self.paths.pf_token_path) {
                return DaemonResponse::Error {
                    code: "PfError".to_string(),
                    message: e.to_string(),
                };
            }
            inner.kill_switch = KillSwitchMode::On;
        } else {
            if let Err(e) = self.pf.disable(&self.paths.pf_token_path) {
                return DaemonResponse::Error {
                    code: "PfError".to_string(),
                    message: e.to_string(),
                };
            }
            inner.kill_switch = KillSwitchMode::Off;
        }

        self.emit_state_changed(&inner);
        Self::status_response(&inner)
    }

    async fn stop_active_tunnel_locked(&self, inner: &mut ControllerInner) {
        if let Some(active) = inner.active_tunnel.take() {
            inner.generation = inner.generation.wrapping_add(1);
            match active {
                ActiveTunnel::WireGuard { tunnel, endpoint } => {
                    let _ = self
                        .routes
                        .restore_wireguard_routes(&tunnel.utun_iface, endpoint.0);
                    let _ = self.wg.stop().await;
                }
                ActiveTunnel::OpenVpn { mut process, .. } => {
                    let _ = process.stop().await;
                }
            }
        }
    }

    fn resolve_physical_gateway(&self) -> Result<IpAddr, String> {
        if self.paths.original_net_path.exists() {
            if let Ok(raw) = std::fs::read_to_string(&self.paths.original_net_path) {
                if let Ok(snap) = serde_json::from_str::<crate::dns::OriginalNetworkState>(&raw) {
                    return Ok(snap.default_gateway);
                }
            }
        }
        self.routes
            .discover_default_gateway()
            .map(|(gw, _)| gw)
            .map_err(|e| format!("failed to discover default gateway: {e}"))
    }

    fn emit_state_changed(&self, inner: &ControllerInner) {
        let _ = self.events_tx.send(DaemonEvent::StateChanged {
            state: inner.state.clone(),
            kill_switch: inner.kill_switch,
            active_node: inner.active_node.clone(),
        });
    }

    fn status_response(inner: &ControllerInner) -> DaemonResponse {
        DaemonResponse::Status {
            state: inner.state.clone(),
            kill_switch: inner.kill_switch,
            active_node: inner.active_node.clone(),
            stats: inner.last_stats,
        }
    }
}
