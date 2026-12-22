pub mod ipc;
pub mod ovpn_sanitizer;
pub mod prober;
pub mod regions;
pub mod vpngate;

pub use ipc::{
    ActiveNodeInfo, ConnectionState, DaemonEvent, DaemonRequest, DaemonResponse, KillSwitchMode,
    OpenVpnConnectConfig, TransportProto, TunnelProtocol, TunnelStats, WireGuardConnectConfig,
    MAX_IPC_FRAME_BYTES,
};
pub use ovpn_sanitizer::{sanitize_ovpn, SanitizeError, SanitizedOvpn};
pub use prober::{
    probe_relays, select_fastest_in_region, FastestTarget, DEFAULT_PROBE_MAX_CONCURRENCY,
    DEFAULT_PROBE_TIMEOUT,
};
pub use regions::{vetted_backup_providers, BackupProviderInfo, Region, TrustLevel};
pub use vpngate::{
    fetch_or_load_catalog, load_catalog_cache, parse_vpngate_csv, save_catalog_atomic,
    CatalogError, RelayCatalog, RelayNode, VPNGATE_API_URL,
};
