use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::regions::{Region, TrustLevel};

/// Maximum allowed newline-delimited JSON-RPC frame size on `/var/run/pvpn/daemon.sock` (256 KB).
pub const MAX_IPC_FRAME_BYTES: usize = 256 * 1024;

/// Transport layer protocol for VPN endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportProto {
    Udp,
    Tcp,
}

impl TransportProto {
    pub fn as_str(&self) -> &'static str {
        match self {
            TransportProto::Udp => "udp",
            TransportProto::Tcp => "tcp",
        }
    }
}

impl fmt::Display for TransportProto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kill switch enforcement mode managed by the daemon's macOS `pf` anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchMode {
    #[default]
    Off,
    On,
}

impl KillSwitchMode {
    pub fn is_enabled(&self) -> bool {
        matches!(self, KillSwitchMode::On)
    }
}

impl From<bool> for KillSwitchMode {
    fn from(enabled: bool) -> Self {
        if enabled {
            KillSwitchMode::On
        } else {
            KillSwitchMode::Off
        }
    }
}

/// WireGuard connection parameters sent over UID-verified Unix socket in memory only.
///
/// The `private_key` field is redacted in `Debug` output and zeroized on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardConnectConfig {
    pub endpoint_ip: IpAddr,
    pub endpoint_port: u16,
    pub server_public_key: String,
    pub private_key: String,
    pub client_address: IpAddr,
    pub server_address: IpAddr,
    pub dns_servers: Vec<IpAddr>,
    pub persistent_keepalive_secs: Option<u16>,
    pub mtu: Option<u16>,
    pub kill_switch: KillSwitchMode,
}

impl fmt::Debug for WireGuardConnectConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardConnectConfig")
            .field("endpoint_ip", &self.endpoint_ip)
            .field("endpoint_port", &self.endpoint_port)
            .field("server_public_key", &self.server_public_key)
            .field("private_key", &"[REDACTED]")
            .field("client_address", &self.client_address)
            .field("server_address", &self.server_address)
            .field("dns_servers", &self.dns_servers)
            .field("persistent_keepalive_secs", &self.persistent_keepalive_secs)
            .field("mtu", &self.mtu)
            .field("kill_switch", &self.kill_switch)
            .finish()
    }
}

impl Drop for WireGuardConnectConfig {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

/// Sanitized OpenVPN connection parameters sent to `pvpn-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenVpnConnectConfig {
    pub relay_id: String,
    pub host_name: String,
    pub region: Region,
    pub country_short: String,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub proto: TransportProto,
    pub sanitized_ovpn: String,
    pub dns_servers: Vec<IpAddr>,
    pub kill_switch: KillSwitchMode,
}

/// High-level daemon connection lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ConnectionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Degraded {
        message: String,
    },
    Switching,
    Disconnecting,
    Error {
        message: String,
    },
}

/// Live tunnel throughput and handshake counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TunnelStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub uptime_secs: u64,
    pub last_handshake_unix: Option<i64>,
}

/// Tunnel protocol currently active in the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelProtocol {
    WireGuard,
    OpenVpn,
}

/// Metadata describing the currently active or connecting VPN node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveNodeInfo {
    pub name: String,
    pub region: Region,
    pub country_short: String,
    pub exit_ip: IpAddr,
    pub trust: TrustLevel,
    pub protocol: TunnelProtocol,
    pub utun_iface: Option<String>,
}

/// Client-to-daemon JSON-RPC request frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum DaemonRequest {
    Ping,
    Status,
    ConnectWireGuard(WireGuardConnectConfig),
    ConnectOpenVpn(OpenVpnConnectConfig),
    Disconnect,
    SetKillSwitch { mode: KillSwitchMode },
    SubscribeEvents,
}

/// Daemon-to-client JSON-RPC response frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum DaemonResponse {
    Ok,
    Pong,
    Status {
        state: ConnectionState,
        kill_switch: KillSwitchMode,
        active_node: Option<ActiveNodeInfo>,
        stats: TunnelStats,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Asynchronous event pushed by `pvpn-daemon` to subscribed desktop clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", content = "payload", rename_all = "snake_case")]
pub enum DaemonEvent {
    StateChanged {
        state: ConnectionState,
        kill_switch: KillSwitchMode,
        active_node: Option<ActiveNodeInfo>,
    },
    StatsUpdated {
        stats: TunnelStats,
    },
    ErrorOccurred {
        message: String,
    },
}
