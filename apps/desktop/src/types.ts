/**
 * Tauri v2 Command & Event Contract for Private VPN Desktop (`apps/desktop/src-tauri`).
 *
 * Rust `serde` payload structs use default `snake_case` field names and `PascalCase` unit enums.
 * Tauri v2 `#[tauri::command]` JS invoke arguments use default `camelCase` keys matching Rust
 * `snake_case` parameter names:
 *
 * Commands:
 *  - `get_status`              -> args: none -> returns `ConnectionSnapshot`
 *  - `list_regions`            -> args: none -> returns `RegionCatalogPayload`
 *  - `refresh_relays`          -> args: `{ probeLatency: boolean }` -> returns `RegionCatalogPayload`
 *  - `connect_private_us`      -> args: `{ killSwitch: boolean }` -> returns `ConnectionSnapshot`
 *  - `connect_region_fastest`  -> args: `{ region: Region; killSwitch: boolean }` -> returns `ConnectionSnapshot`
 *  - `connect_relay`           -> args: `{ relayId: string; killSwitch: boolean }` -> returns `ConnectionSnapshot`
 *  - `disconnect`              -> args: none -> returns `ConnectionSnapshot`
 *  - `set_kill_switch`         -> args: `{ enabled: boolean }` -> returns `ConnectionSnapshot`
 *  - `save_oracle_us_config`   -> args: `{ endpointIp: string; port: number; serverPublicKey: string; clientPrivateKey: string }` -> returns `void`
 *  - `run_diagnostics`         -> args: none -> returns `DiagnosticsReport`
 *
 * Events:
 *  - `pvpn://state`            -> payload: `ConnectionSnapshot`
 */

export type Region =
  | "Usa"
  | "NorthAmerica"
  | "Europe"
  | "MiddleEast"
  | "Latam"
  | "AsiaPacific"
  | "Australia"
  | "NewZealand";

export const ALL_REGIONS: readonly Region[] = [
  "Usa",
  "NorthAmerica",
  "Europe",
  "MiddleEast",
  "Latam",
  "AsiaPacific",
  "Australia",
  "NewZealand",
] as const;

export const REGION_LABELS: Record<Region, string> = {
  Usa: "USA",
  NorthAmerica: "North America",
  Europe: "Europe",
  MiddleEast: "Middle East",
  Latam: "LATAM",
  AsiaPacific: "Asia Pacific",
  Australia: "Australia",
  NewZealand: "New Zealand",
};

export type TrustLevel = "PrivateAnchor" | "PublicRelay";

export type ConnectionState =
  | "Disconnected"
  | "Connecting"
  | "Connected"
  | "Degraded"
  | "Switching"
  | "Disconnecting"
  | "Error";

export type TransportProto = "Udp" | "Tcp";

export type TunnelProtocol = "WireGuard" | "OpenVpn";

export interface TunnelStats {
  rx_bps: number;
  tx_bps: number;
  rx_bytes: number;
  tx_bytes: number;
  uptime_secs: number;
  last_handshake_unix: number | null;
}

export interface ActiveNodeInfo {
  id: string;
  label: string;
  region: Region;
  country_short: string;
  country_long: string;
  ip: string;
  trust: TrustLevel;
  protocol: TunnelProtocol;
  operator?: string;
  log_type?: string;
}

export interface ConnectionSnapshot {
  state: ConnectionState;
  kill_switch_enabled: boolean;
  active_node: ActiveNodeInfo | null;
  exit_ip: string | null;
  dns_servers: string[];
  stats: TunnelStats;
  error_message: string | null;
  daemon_connected: boolean;
  oracle_us_configured: boolean;
}

export interface RelayNode {
  id: string;
  host_name: string;
  ip: string;
  port: number;
  proto: TransportProto;
  region: Region;
  country_short: string;
  country_long: string;
  score: number;
  reported_ping_ms: number | null;
  measured_ping_ms: number | null;
  speed_bps: number;
  sessions: number;
  uptime_ms: number;
  log_type: string;
  operator: string;
  trust: TrustLevel;
}

export interface BackupProviderInfo {
  name: string;
  monthly_quota: string;
  countries: string[];
  covered_regions: Region[];
  notes: string;
  url: string;
}

export interface RegionGroup {
  region: Region;
  relays: RelayNode[];
}

export interface RegionCatalogPayload {
  fetched_at_unix: number;
  from_cache: boolean;
  oracle_us_configured: boolean;
  regions: RegionGroup[];
  backup_providers: BackupProviderInfo[];
}

export interface DiagnosticsReport {
  daemon_reachable: boolean;
  openvpn_installed: boolean;
  openvpn_path: string | null;
  exit_ip: string | null;
  dns_servers: string[];
  dns_leak_ok: boolean;
  notes: string[];
}

export interface SaveOracleUsConfigArgs {
  endpointIp: string;
  port: number;
  serverPublicKey: string;
  clientPrivateKey: string;
}

export interface RefreshRelaysArgs {
  probeLatency: boolean;
}

export interface ConnectPrivateUsArgs {
  killSwitch: boolean;
}

export interface ConnectRegionFastestArgs {
  region: Region;
  killSwitch: boolean;
}

export interface ConnectRelayArgs {
  relayId: string;
  killSwitch: boolean;
}

export interface SetKillSwitchArgs {
  enabled: boolean;
}

export const PVPN_STATE_EVENT = "pvpn://state" as const;

export const DEFAULT_BACKUP_PROVIDERS: BackupProviderInfo[] = [
  {
    name: "Windscribe Free",
    monthly_quota: "10 GB/mo",
    countries: ["US", "CA", "UK", "FR", "DE", "NL", "CH", "NO", "RO", "HK"],
    covered_regions: ["Usa", "NorthAmerica", "Europe", "AsiaPacific"],
    notes:
      "Vetted non-P2P free tier. Reliable fallback for North America, Europe, and Hong Kong when public relays are slow.",
    url: "https://windscribe.com",
  },
  {
    name: "PrivadoVPN Free",
    monthly_quota: "10 GB/mo",
    countries: ["US", "CA", "MX", "AR", "BR", "UK", "FR", "DE", "NL", "CH"],
    covered_regions: ["Usa", "NorthAmerica", "Latam", "Europe"],
    notes:
      "Swiss-based free tier with strong coverage for LATAM (AR, BR), Mexico, and Europe.",
    url: "https://privadovpn.com",
  },
];
