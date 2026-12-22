use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pvpn_core::{
    fetch_or_load_catalog, load_catalog_cache, probe_relays, select_fastest_in_region,
    vetted_backup_providers, ActiveNodeInfo, BackupProviderInfo, ConnectionState, DaemonEvent,
    DaemonRequest, DaemonResponse, FastestTarget, KillSwitchMode, OpenVpnConnectConfig, Region,
    RelayCatalog, RelayNode, TransportProto, TrustLevel, TunnelProtocol, TunnelStats,
    WireGuardConnectConfig, DEFAULT_PROBE_MAX_CONCURRENCY, DEFAULT_PROBE_TIMEOUT, VPNGATE_API_URL,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use tokio::sync::Mutex;

use crate::daemon_client::{ClientError, DaemonClient};
use crate::keychain::{
    default_oracle_config_path, default_relays_cache_path, is_oracle_us_configured,
    load_oracle_us_config_from, load_oracle_us_private_key, save_oracle_us_config_to,
    MacOsKeychainStore, OracleUsConfig, SecretStore,
};

/// Tauri event name emitted whenever daemon connection state or stats change.
pub const PVPN_STATE_EVENT: &str = "pvpn://state";

/// Daemon-managed OpenVPN auth file path injected by the `.ovpn` sanitizer.
const DAEMON_OVPN_AUTH_PATH: &str = "/var/run/pvpn/auth.txt";

/// UI-facing connection state enum matching `apps/desktop/src/types.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UiConnectionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Switching,
    Disconnecting,
    Degraded,
    Error,
}

/// UI-facing transport protocol matching `apps/desktop/src/types.ts` (`"Udp" | "Tcp"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiTransportProto {
    Udp,
    Tcp,
}

impl From<TransportProto> for UiTransportProto {
    fn from(proto: TransportProto) -> Self {
        match proto {
            TransportProto::Udp => UiTransportProto::Udp,
            TransportProto::Tcp => UiTransportProto::Tcp,
        }
    }
}

/// UI-facing tunnel protocol matching `apps/desktop/src/types.ts` (`"WireGuard" | "OpenVpn"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiTunnelProtocol {
    WireGuard,
    OpenVpn,
}

impl From<TunnelProtocol> for UiTunnelProtocol {
    fn from(proto: TunnelProtocol) -> Self {
        match proto {
            TunnelProtocol::WireGuard => UiTunnelProtocol::WireGuard,
            TunnelProtocol::OpenVpn => UiTunnelProtocol::OpenVpn,
        }
    }
}

/// UI-facing active node metadata matching `apps/desktop/src/types.ts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiActiveNodeInfo {
    pub id: String,
    pub label: String,
    pub region: Region,
    pub country_short: String,
    pub country_long: String,
    pub ip: String,
    pub trust: TrustLevel,
    pub protocol: UiTunnelProtocol,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_type: Option<String>,
}

/// UI-facing connection snapshot returned by commands and emitted on `pvpn://state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    pub state: UiConnectionState,
    pub kill_switch_enabled: bool,
    pub active_node: Option<UiActiveNodeInfo>,
    pub exit_ip: Option<String>,
    pub dns_servers: Vec<String>,
    pub stats: TunnelStats,
    pub error_message: Option<String>,
    pub daemon_connected: bool,
    pub oracle_us_configured: bool,
}

impl ConnectionSnapshot {
    pub fn disconnected(daemon_connected: bool, oracle_us_configured: bool, error: Option<String>) -> Self {
        Self {
            state: UiConnectionState::Disconnected,
            kill_switch_enabled: false,
            active_node: None,
            exit_ip: None,
            dns_servers: Vec::new(),
            stats: TunnelStats::default(),
            error_message: error,
            daemon_connected,
            oracle_us_configured,
        }
    }
}

/// UI-facing relay node matching `apps/desktop/src/types.ts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiRelayNode {
    pub id: String,
    pub host_name: String,
    pub ip: String,
    pub port: u16,
    pub proto: UiTransportProto,
    pub region: Region,
    pub country_short: String,
    pub country_long: String,
    pub score: u64,
    pub reported_ping_ms: Option<u32>,
    pub measured_ping_ms: Option<u32>,
    pub speed_bps: u64,
    pub sessions: u32,
    pub uptime_ms: u64,
    pub log_type: String,
    pub operator: String,
    pub trust: TrustLevel,
}

impl From<&RelayNode> for UiRelayNode {
    fn from(r: &RelayNode) -> Self {
        Self {
            id: r.id.clone(),
            host_name: r.host_name.clone(),
            ip: r.ip.to_string(),
            port: r.port,
            proto: UiTransportProto::from(r.proto),
            region: r.region,
            country_short: r.country_short.clone(),
            country_long: r.country_long.clone(),
            score: r.score,
            reported_ping_ms: r.reported_ping_ms,
            measured_ping_ms: r.measured_ping_ms,
            speed_bps: r.speed_bps,
            sessions: r.sessions,
            uptime_ms: r.uptime_ms,
            log_type: r.log_type.clone(),
            operator: r.operator.clone(),
            trust: r.trust,
        }
    }
}

/// UI-facing vetted backup provider info matching `apps/desktop/src/types.ts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiBackupProviderInfo {
    pub name: String,
    pub monthly_quota: String,
    pub countries: Vec<String>,
    pub covered_regions: Vec<Region>,
    pub notes: String,
    pub url: String,
}

impl From<&BackupProviderInfo> for UiBackupProviderInfo {
    fn from(b: &BackupProviderInfo) -> Self {
        Self {
            name: b.name.to_string(),
            monthly_quota: b.monthly_quota.to_string(),
            countries: b.countries.iter().map(|s| (*s).to_string()).collect(),
            covered_regions: b.regions.to_vec(),
            notes: b.notes.to_string(),
            url: b.url.to_string(),
        }
    }
}

/// Group of relays belonging to one of the 8 regions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionGroup {
    pub region: Region,
    pub relays: Vec<UiRelayNode>,
}

/// UI-facing 8-region catalog payload matching `apps/desktop/src/types.ts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionCatalogPayload {
    pub fetched_at_unix: i64,
    pub from_cache: bool,
    pub oracle_us_configured: bool,
    pub regions: Vec<RegionGroup>,
    pub backup_providers: Vec<UiBackupProviderInfo>,
}

/// UI-facing diagnostics report matching `apps/desktop/src/types.ts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub daemon_reachable: bool,
    pub openvpn_installed: bool,
    pub openvpn_path: Option<String>,
    pub exit_ip: Option<String>,
    pub dns_servers: Vec<String>,
    pub dns_leak_ok: bool,
    pub notes: Vec<String>,
}

/// Shared desktop application state managed by Tauri.
pub struct AppState {
    pub daemon: DaemonClient,
    pub secret_store: Arc<dyn SecretStore>,
    pub oracle_config_path: PathBuf,
    pub relays_cache_path: PathBuf,
    pub http_client: reqwest::Client,
    pub catalog: Mutex<Option<RelayCatalog>>,
    pub last_snapshot: Mutex<ConnectionSnapshot>,
}

impl AppState {
    pub fn new_default() -> Self {
        let oracle_config_path = default_oracle_config_path()
            .unwrap_or_else(|_| PathBuf::from("oracle_us.json"));
        let relays_cache_path = default_relays_cache_path()
            .unwrap_or_else(|_| PathBuf::from("relays_cache.json"));
        let secret_store: Arc<dyn SecretStore> = Arc::new(MacOsKeychainStore);
        let oracle_configured = is_oracle_us_configured(&oracle_config_path, secret_store.as_ref());
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            daemon: DaemonClient::default_path(),
            secret_store,
            oracle_config_path,
            relays_cache_path,
            http_client,
            catalog: Mutex::new(None),
            last_snapshot: Mutex::new(ConnectionSnapshot::disconnected(
                false,
                oracle_configured,
                None,
            )),
        }
    }

    pub fn oracle_us_configured(&self) -> bool {
        is_oracle_us_configured(&self.oracle_config_path, self.secret_store.as_ref())
    }

    fn map_connection_state(state: &ConnectionState) -> (UiConnectionState, Option<String>) {
        match state {
            ConnectionState::Disconnected => (UiConnectionState::Disconnected, None),
            ConnectionState::Connecting => (UiConnectionState::Connecting, None),
            ConnectionState::Connected => (UiConnectionState::Connected, None),
            ConnectionState::Degraded { message } => {
                (UiConnectionState::Degraded, Some(message.clone()))
            }
            ConnectionState::Switching => (UiConnectionState::Switching, None),
            ConnectionState::Disconnecting => (UiConnectionState::Disconnecting, None),
            ConnectionState::Error { message } => (UiConnectionState::Error, Some(message.clone())),
        }
    }

    fn map_active_node(node: &ActiveNodeInfo, catalog: Option<&RelayCatalog>) -> UiActiveNodeInfo {
        if node.trust == TrustLevel::PrivateAnchor {
            return UiActiveNodeInfo {
                id: "oracle-us-anchor".to_string(),
                label: node.name.clone(),
                region: node.region,
                country_short: node.country_short.clone(),
                country_long: "United States".to_string(),
                ip: node.exit_ip.to_string(),
                trust: node.trust,
                protocol: UiTunnelProtocol::from(node.protocol),
                operator: Some("Self-hosted Oracle Cloud".to_string()),
                log_type: Some("No logs".to_string()),
            };
        }

        let matched_relay = catalog.and_then(|cat| {
            cat.relays
                .iter()
                .find(|r| r.ip == node.exit_ip || r.host_name == node.name || r.id == node.name)
        });

        match matched_relay {
            Some(relay) => UiActiveNodeInfo {
                id: relay.id.clone(),
                label: if relay.host_name.is_empty() {
                    node.name.clone()
                } else {
                    relay.host_name.clone()
                },
                region: relay.region,
                country_short: relay.country_short.clone(),
                country_long: relay.country_long.clone(),
                ip: relay.ip.to_string(),
                trust: relay.trust,
                protocol: UiTunnelProtocol::from(node.protocol),
                operator: Some(relay.operator.clone()),
                log_type: Some(relay.log_type.clone()),
            },
            None => UiActiveNodeInfo {
                id: node.name.clone(),
                label: node.name.clone(),
                region: node.region,
                country_short: node.country_short.clone(),
                country_long: node.country_short.clone(),
                ip: node.exit_ip.to_string(),
                trust: node.trust,
                protocol: UiTunnelProtocol::from(node.protocol),
                operator: None,
                log_type: None,
            },
        }
    }

    fn dns_for_node(node: Option<&ActiveNodeInfo>) -> Vec<String> {
        match node {
            Some(n) if n.trust == TrustLevel::PrivateAnchor => vec!["10.10.0.1".to_string()],
            Some(_) => vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()],
            None => Vec::new(),
        }
    }

    fn snapshot_from_status(
        &self,
        state: ConnectionState,
        kill_switch: KillSwitchMode,
        active_node: Option<ActiveNodeInfo>,
        stats: TunnelStats,
        catalog: Option<&RelayCatalog>,
    ) -> ConnectionSnapshot {
        let (ui_state, error_message) = Self::map_connection_state(&state);
        let exit_ip = active_node.as_ref().map(|n| n.exit_ip.to_string());
        let dns_servers = Self::dns_for_node(active_node.as_ref());
        let ui_node = active_node
            .as_ref()
            .map(|n| Self::map_active_node(n, catalog));

        ConnectionSnapshot {
            state: ui_state,
            kill_switch_enabled: kill_switch.is_enabled(),
            active_node: ui_node,
            exit_ip,
            dns_servers,
            stats,
            error_message,
            daemon_connected: true,
            oracle_us_configured: self.oracle_us_configured(),
        }
    }

    /// Applies an incoming [`DaemonEvent`] to the cached snapshot and returns the updated snapshot.
    pub async fn apply_daemon_event(&self, event: DaemonEvent) -> ConnectionSnapshot {
        let catalog_guard = self.catalog.lock().await;
        let mut snap = self.last_snapshot.lock().await;
        snap.daemon_connected = true;
        snap.oracle_us_configured = self.oracle_us_configured();

        match event {
            DaemonEvent::StateChanged {
                state,
                kill_switch,
                active_node,
            } => {
                let (ui_state, error_message) = Self::map_connection_state(&state);
                snap.state = ui_state;
                snap.kill_switch_enabled = kill_switch.is_enabled();
                snap.exit_ip = active_node.as_ref().map(|n| n.exit_ip.to_string());
                snap.dns_servers = Self::dns_for_node(active_node.as_ref());
                snap.active_node = active_node
                    .as_ref()
                    .map(|n| Self::map_active_node(n, catalog_guard.as_ref()));
                snap.error_message = error_message;
                if ui_state == UiConnectionState::Disconnected {
                    snap.stats = TunnelStats::default();
                }
            }
            DaemonEvent::StatsUpdated { stats } => {
                snap.stats = stats;
            }
            DaemonEvent::ErrorOccurred { message } => {
                snap.state = UiConnectionState::Error;
                snap.error_message = Some(message);
            }
        }

        snap.clone()
    }

    /// Queries `pvpn-daemon` for current status; returns a disconnected snapshot with
    /// `daemon_connected = false` and a clear error message if the daemon is unavailable.
    pub async fn get_status_inner(&self) -> ConnectionSnapshot {
        let oracle_configured = self.oracle_us_configured();
        match self.daemon.send(&DaemonRequest::Status).await {
            Ok(DaemonResponse::Status {
                state,
                kill_switch,
                active_node,
                stats,
            }) => {
                let catalog_guard = self.catalog.lock().await;
                let snap = self.snapshot_from_status(
                    state,
                    kill_switch,
                    active_node,
                    stats,
                    catalog_guard.as_ref(),
                );
                *self.last_snapshot.lock().await = snap.clone();
                snap
            }
            Ok(DaemonResponse::Error { code, message }) => {
                let snap = ConnectionSnapshot::disconnected(
                    true,
                    oracle_configured,
                    Some(format!("{code}: {message}")),
                );
                *self.last_snapshot.lock().await = snap.clone();
                snap
            }
            Ok(_) => {
                let snap = ConnectionSnapshot::disconnected(
                    true,
                    oracle_configured,
                    Some("Unexpected response from pvpn-daemon".to_string()),
                );
                *self.last_snapshot.lock().await = snap.clone();
                snap
            }
            Err(err) => {
                let snap = ConnectionSnapshot::disconnected(
                    false,
                    oracle_configured,
                    Some(err.to_string()),
                );
                *self.last_snapshot.lock().await = snap.clone();
                snap
            }
        }
    }

    fn build_catalog_payload(&self, catalog: Option<&RelayCatalog>) -> RegionCatalogPayload {
        let (fetched_at_unix, from_cache, relays) = match catalog {
            Some(c) => (c.fetched_at_unix, c.from_cache, c.relays.as_slice()),
            None => (0, false, &[][..]),
        };

        let regions = Region::all()
            .iter()
            .map(|&region| {
                let region_relays = relays
                    .iter()
                    .filter(|r| r.region == region)
                    .map(UiRelayNode::from)
                    .collect();
                RegionGroup {
                    region,
                    relays: region_relays,
                }
            })
            .collect();

        let backup_providers = vetted_backup_providers()
            .iter()
            .map(UiBackupProviderInfo::from)
            .collect();

        RegionCatalogPayload {
            fetched_at_unix,
            from_cache,
            oracle_us_configured: self.oracle_us_configured(),
            regions,
            backup_providers,
        }
    }

    /// Returns the in-memory catalog, loading from `relays_cache.json` if not yet loaded.
    pub async fn list_regions_inner(&self) -> RegionCatalogPayload {
        let mut guard = self.catalog.lock().await;
        if guard.is_none() {
            if let Ok(cached) = load_catalog_cache(&self.relays_cache_path) {
                *guard = Some(cached);
            }
        }
        self.build_catalog_payload(guard.as_ref())
    }

    /// Fetches the live VPN Gate catalog (falling back to cache on ISP block / network failure)
    /// and optionally probes relay TCP latency.
    pub async fn refresh_relays_inner(&self, probe_latency: bool) -> Result<RegionCatalogPayload, String> {
        let mut catalog = fetch_or_load_catalog(
            &self.http_client,
            VPNGATE_API_URL,
            &self.relays_cache_path,
            DAEMON_OVPN_AUTH_PATH,
        )
        .await
        .map_err(|e| e.to_string())?;

        if probe_latency && !catalog.relays.is_empty() {
            let _reachable = probe_relays(
                &mut catalog.relays,
                DEFAULT_PROBE_TIMEOUT,
                DEFAULT_PROBE_MAX_CONCURRENCY,
            )
            .await;
        }

        let payload = self.build_catalog_payload(Some(&catalog));
        *self.catalog.lock().await = Some(catalog);
        Ok(payload)
    }

    /// Connects to the user's private Oracle Cloud US WireGuard anchor.
    /// The private key is read from Keychain into a `Zeroizing` buffer and held in memory
    /// strictly for the duration of the IPC request.
    pub async fn connect_private_us_inner(&self, kill_switch: bool) -> Result<ConnectionSnapshot, String> {
        let cfg = load_oracle_us_config_from(&self.oracle_config_path)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| {
                "Oracle US anchor is not configured yet. Open Settings to save your endpoint and keys."
                    .to_string()
            })?;

        let endpoint_ip: IpAddr = cfg
            .endpoint_ip
            .parse()
            .map_err(|_| format!("Invalid Oracle US endpoint IP '{}'", cfg.endpoint_ip))?;

        let private_key = load_oracle_us_private_key(self.secret_store.as_ref())
            .map_err(|e| e.to_string())?
            .ok_or_else(|| {
                "Oracle US WireGuard private key not found in macOS Keychain. Re-save it in Settings."
                    .to_string()
            })?;

        let wg_request = DaemonRequest::ConnectWireGuard(WireGuardConnectConfig {
            endpoint_ip,
            endpoint_port: cfg.port,
            server_public_key: cfg.server_public_key,
            private_key: (*private_key).clone(),
            client_address: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)),
            server_address: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1))],
            persistent_keepalive_secs: Some(25),
            mtu: Some(1420),
            kill_switch: KillSwitchMode::from(kill_switch),
        });

        // Drop the local Keychain copy immediately; wg_request zeroizes its copy on drop too.
        drop(private_key);

        let resp = self.daemon.send(&wg_request).await.map_err(|e| e.to_string())?;
        drop(wg_request);

        self.handle_mutating_response(resp).await
    }

    /// Connects to the fastest available server in `region` (pinning Private Oracle US Anchor
    /// for `Region::Usa` when configured).
    pub async fn connect_region_fastest_inner(
        &self,
        region: Region,
        kill_switch: bool,
    ) -> Result<ConnectionSnapshot, String> {
        let oracle_configured = self.oracle_us_configured();

        // Ensure catalog is populated (from memory or cache) before selecting public relays.
        {
            let mut guard = self.catalog.lock().await;
            if guard.is_none() {
                if let Ok(cached) = load_catalog_cache(&self.relays_cache_path) {
                    *guard = Some(cached);
                }
            }
        }

        let target_relay_id: Option<String> = {
            let guard = self.catalog.lock().await;
            let relays = guard.as_ref().map(|c| c.relays.as_slice()).unwrap_or(&[]);
            match select_fastest_in_region(region, oracle_configured, relays) {
                Some(FastestTarget::PrivateUsAnchor) => None,
                Some(FastestTarget::PublicRelay(relay)) => Some(relay.id.clone()),
                None => {
                    return Err(format!(
                        "No live relays available in {}. Try refreshing relays or check Backup Free Apps.",
                        region.display_name()
                    ));
                }
            }
        };

        match target_relay_id {
            None => self.connect_private_us_inner(kill_switch).await,
            Some(relay_id) => self.connect_relay_inner(&relay_id, kill_switch).await,
        }
    }

    /// Connects to a specific VPN Gate OpenVPN relay by `relay_id`.
    pub async fn connect_relay_inner(
        &self,
        relay_id: &str,
        kill_switch: bool,
    ) -> Result<ConnectionSnapshot, String> {
        let relay: RelayNode = {
            let mut guard = self.catalog.lock().await;
            if guard.is_none() {
                if let Ok(cached) = load_catalog_cache(&self.relays_cache_path) {
                    *guard = Some(cached);
                }
            }
            guard
                .as_ref()
                .and_then(|c| c.relays.iter().find(|r| r.id == relay_id).cloned())
                .ok_or_else(|| format!("Relay '{relay_id}' not found in catalog. Refresh relays and try again."))?
        };

        let ovpn_req = DaemonRequest::ConnectOpenVpn(OpenVpnConnectConfig {
            relay_id: relay.id,
            host_name: relay.host_name,
            region: relay.region,
            country_short: relay.country_short,
            remote_ip: relay.ip,
            remote_port: relay.port,
            proto: relay.proto,
            sanitized_ovpn: relay.sanitized_ovpn,
            dns_servers: vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
            ],
            kill_switch: KillSwitchMode::from(kill_switch),
        });

        let resp = self.daemon.send(&ovpn_req).await.map_err(|e| e.to_string())?;
        self.handle_mutating_response(resp).await
    }

    /// Disconnects the active VPN tunnel.
    pub async fn disconnect_inner(&self) -> Result<ConnectionSnapshot, String> {
        let resp = self
            .daemon
            .send(&DaemonRequest::Disconnect)
            .await
            .map_err(|e| e.to_string())?;
        self.handle_mutating_response(resp).await
    }

    /// Enables or disables the macOS `pf` kill switch.
    pub async fn set_kill_switch_inner(&self, enabled: bool) -> Result<ConnectionSnapshot, String> {
        let resp = self
            .daemon
            .send(&DaemonRequest::SetKillSwitch {
                mode: KillSwitchMode::from(enabled),
            })
            .await
            .map_err(|e| e.to_string())?;
        self.handle_mutating_response(resp).await
    }

    /// Saves Oracle US WireGuard settings (private key to Keychain, non-secret fields to JSON).
    pub fn save_oracle_us_config_inner(
        &self,
        endpoint_ip: String,
        port: u16,
        server_public_key: String,
        client_private_key: String,
    ) -> Result<(), String> {
        let cfg = OracleUsConfig {
            endpoint_ip,
            port,
            server_public_key,
        };
        save_oracle_us_config_to(
            &self.oracle_config_path,
            self.secret_store.as_ref(),
            &cfg,
            &client_private_key,
        )
        .map_err(|e| e.to_string())
    }

    /// Runs local diagnostics: daemon reachability, Homebrew `openvpn` check, exit IP, and DNS check.
    pub async fn run_diagnostics_inner(&self) -> DiagnosticsReport {
        let mut notes = Vec::new();
        let daemon_reachable = self.daemon.ping().await;
        if !daemon_reachable {
            notes.push(
                "DaemonUnavailable: pvpn-daemon is not running. Install it with `sudo bash scripts/install-daemon.sh`."
                    .to_string(),
            );
        }

        let openvpn_path = find_homebrew_openvpn().map(|p| p.to_string_lossy().into_owned());
        let openvpn_installed = openvpn_path.is_some();
        if !openvpn_installed {
            notes.push(
                "Homebrew OpenVPN not found at /opt/homebrew/sbin/openvpn or /usr/local/sbin/openvpn. Install with `brew install openvpn`."
                    .to_string(),
            );
        }

        let snapshot = self.get_status_inner().await;
        let exit_ip = match self.fetch_public_exit_ip().await {
            Some(ip) => Some(ip),
            None => snapshot.exit_ip.clone(),
        };

        let dns_servers = read_macos_dns_servers().await;
        let dns_leak_ok = evaluate_dns_leak_ok(&snapshot, &dns_servers);
        if !dns_leak_ok {
            notes.push(
                "Active tunnel DNS does not match expected VPN resolvers (10.10.0.1 for Private US or 1.1.1.1/9.9.9.9 for Public Relay)."
                    .to_string(),
            );
        }

        DiagnosticsReport {
            daemon_reachable,
            openvpn_installed,
            openvpn_path,
            exit_ip,
            dns_servers,
            dns_leak_ok,
            notes,
        }
    }

    async fn fetch_public_exit_ip(&self) -> Option<String> {
        let resp = tokio::time::timeout(
            Duration::from_secs(4),
            self.http_client.get("https://api.ipify.org").send(),
        )
        .await
        .ok()?
        .ok()?;
        let text = resp.text().await.ok()?;
        let trimmed = text.trim();
        trimmed.parse::<IpAddr>().ok().map(|ip| ip.to_string())
    }

    async fn handle_mutating_response(&self, resp: DaemonResponse) -> Result<ConnectionSnapshot, String> {
        match resp {
            DaemonResponse::Status {
                state,
                kill_switch,
                active_node,
                stats,
            } => {
                let catalog_guard = self.catalog.lock().await;
                let snap = self.snapshot_from_status(
                    state,
                    kill_switch,
                    active_node,
                    stats,
                    catalog_guard.as_ref(),
                );
                *self.last_snapshot.lock().await = snap.clone();
                Ok(snap)
            }
            DaemonResponse::Ok => Ok(self.get_status_inner().await),
            DaemonResponse::Error { code, message } => Err(format!("{code}: {message}")),
            _ => Err(ClientError::UnexpectedResponse.to_string()),
        }
    }
}

fn find_homebrew_openvpn() -> Option<PathBuf> {
    const CANDIDATES: [&str; 2] = [
        "/opt/homebrew/sbin/openvpn",
        "/usr/local/sbin/openvpn",
    ];
    CANDIDATES
        .iter()
        .map(Path::new)
        .find(|p| p.is_file())
        .map(Path::to_path_buf)
}

async fn read_macos_dns_servers() -> Vec<String> {
    let output = tokio::process::Command::new("scutil")
        .arg("--dns")
        .output()
        .await;

    let Ok(out) = output else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut servers = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nameserver[") {
            if let Some((_, ip_part)) = rest.split_once(':') {
                let ip = ip_part.trim();
                if ip.parse::<IpAddr>().is_ok() && !servers.iter().any(|s| s == ip) {
                    servers.push(ip.to_string());
                }
            }
        }
    }
    servers
}

fn evaluate_dns_leak_ok(snapshot: &ConnectionSnapshot, dns_servers: &[String]) -> bool {
    if snapshot.state != UiConnectionState::Connected {
        return true;
    }
    if dns_servers.is_empty() {
        return false;
    }
    match snapshot.active_node.as_ref().map(|n| n.trust) {
        Some(TrustLevel::PrivateAnchor) => dns_servers.iter().all(|s| s == "10.10.0.1"),
        Some(TrustLevel::PublicRelay) => dns_servers
            .iter()
            .all(|s| s == "1.1.1.1" || s == "9.9.9.9"),
        None => true,
    }
}

fn emit_snapshot(app: &AppHandle, snapshot: &ConnectionSnapshot) {
    let _ = app.emit(PVPN_STATE_EVENT, snapshot);
}

#[tauri::command]
pub async fn get_status(state: State<'_, Arc<AppState>>) -> Result<ConnectionSnapshot, String> {
    Ok(state.get_status_inner().await)
}

#[tauri::command]
pub async fn list_regions(state: State<'_, Arc<AppState>>) -> Result<RegionCatalogPayload, String> {
    Ok(state.list_regions_inner().await)
}

#[tauri::command]
pub async fn refresh_relays(
    state: State<'_, Arc<AppState>>,
    probe_latency: bool,
) -> Result<RegionCatalogPayload, String> {
    state.refresh_relays_inner(probe_latency).await
}

#[tauri::command]
pub async fn connect_private_us(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    kill_switch: bool,
) -> Result<ConnectionSnapshot, String> {
    let snap = state.connect_private_us_inner(kill_switch).await?;
    emit_snapshot(&app, &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn connect_region_fastest(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    region: Region,
    kill_switch: bool,
) -> Result<ConnectionSnapshot, String> {
    let snap = state.connect_region_fastest_inner(region, kill_switch).await?;
    emit_snapshot(&app, &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn connect_relay(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    relay_id: String,
    kill_switch: bool,
) -> Result<ConnectionSnapshot, String> {
    let snap = state.connect_relay_inner(&relay_id, kill_switch).await?;
    emit_snapshot(&app, &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn disconnect(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<ConnectionSnapshot, String> {
    let snap = state.disconnect_inner().await?;
    emit_snapshot(&app, &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn set_kill_switch(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<ConnectionSnapshot, String> {
    let snap = state.set_kill_switch_inner(enabled).await?;
    emit_snapshot(&app, &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn save_oracle_us_config(
    state: State<'_, Arc<AppState>>,
    endpoint_ip: String,
    port: u16,
    server_public_key: String,
    client_private_key: String,
) -> Result<(), String> {
    state.save_oracle_us_config_inner(endpoint_ip, port, server_public_key, client_private_key)
}

#[tauri::command]
pub async fn run_diagnostics(state: State<'_, Arc<AppState>>) -> Result<DiagnosticsReport, String> {
    Ok(state.run_diagnostics_inner().await)
}
