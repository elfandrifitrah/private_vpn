# Private macOS VPN (Rust + Tauri v2) Design Spec

Date: 2026-12-22
Owner: Elfandri Fitrah
Target location: `~/Documents/private-vpn-rs`

## 1. Intent and Why

Build a personal, non-commercial macOS VPN client in Rust with a lightweight native desktop feel similar to Proton VPN, at $0 recurring monthly cost.

Primary uses:
- Daily privacy on home and public Wi-Fi, plus bypassing Indonesian ISP blocks, routed through a private server Elfandri owns.
- Occasional geo-switching across 8 regions: USA, Europe, Middle East, North America, LATAM, Asia Pacific, Australia, and New Zealand.

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Keep ongoing cost strictly at $0/month (no paid VPS fleet, no $99/year Apple Developer Program account).
- Run a private always-free WireGuard anchor on Oracle Cloud Always Free in the USA (10 TB/month outbound transfer) with server-side ad, tracker, and malware DNS blocking.
- Provide easy 8-region switching inside one lightweight macOS app (~35 to 60 MB RAM) using Tauri v2 (macOS system WKWebView) plus a menu bar tray icon.
- Pull live public OpenVPN relays from VPN Gate for the other 7 regions, map them into all 8 regions, benchmark live latency, and offer 1-click "Fastest in Region" connect.
- Document vetted free-tier backup apps (Windscribe Free and PrivadoVPN Free) inside the app for North America, Europe, LATAM, and Hong Kong when volunteer relays are slow or unavailable.
- Ship the v1 security pack: macOS `pf` firewall kill switch, DNS leak protection, IPv6 leak blocking, and a privileged `launchd` daemon so daily switching needs no `sudo` password prompt.

### Non-Goals
- No iOS or Android clients in v1 (scope narrowed to macOS only).
- No App Store packaging, Apple notarization, or `NetworkExtension` entitlement.
- No multi-user auth, accounts, billing, or commercialization.
- No custom OpenVPN protocol implementation in Rust (delegates to Homebrew `openvpn`).
- No per-app split tunneling in v1 (per-app rules on macOS require Apple `NetworkExtension`).

### Anti-Goals
- Never rely on P2P residential-proxy free VPNs (such as Urban VPN) that turn this Mac into an exit node for strangers.
- Never run raw, unsanitized `.ovpn` files from volunteer feeds under root privileges (prevents arbitrary script execution).
- Never leave macOS DNS or `pf` firewall rules broken after a daemon crash, force-quit, or sleep/wake cycle.
- Never drop the kill switch between switching tunnels, and never leak IPv6 traffic over an IPv4-only tunnel.
- Never expose the Oracle VM DNS resolver (port 53) or AdGuard Home admin UI (port 3000) to the public internet.

## 3. Hard Constraints

- Platform: macOS (Apple Silicon and Intel; Homebrew already present, `rustc 1.100.1` and `cargo 1.100.1` installed; `openvpn` installed via `brew install openvpn`).
- Budget: $0/month hosting and $0 Apple developer fees.
- Privacy boundary: Only the Oracle US WireGuard node is private. VPN Gate relays are volunteer-run and logged according to each operator's policy, so the UI must clearly label every node as either `Private Anchor` or `Public Relay`.
- Oracle Cloud Always Free limits: One permanent home region per account (USA, recommending US West San Jose or Phoenix for lower latency from WIB, ~170 to 190 ms). Outbound transfer is 10 TB/month free. Idle Ampere A1 instances can be reclaimed after 7 days under 20% usage unless using AMD Micro (`VM.Standard.E2.1.Micro`) or upgrading the account to Pay-As-You-Go while staying strictly inside Always Free shapes (with a $1 billing alert).

## 4. Approaches Considered

### Infrastructure Hosting
1. **Near-$0 hybrid (Oracle free anchor + on-demand hourly cloud VPS for 7 regions):** Private in all 8 regions at pennies per session, but requires a cloud payment card and ~60-second boot wait. Rejected to stay strictly $0.
2. **Strict $0 cloud only (1 to 2 free VMs):** Zero ongoing cost, but drops private and fallback coverage for 6 to 7 regions. Rejected because 8-region switching is required.
3. **Always-on 8-region VPS fleet:** Instant private switching across all 8 regions, costs ~$30 to $50/month. Rejected on cost.
4. **Chosen: Strict $0 hybrid (Oracle Cloud Always Free USA anchor + live VPN Gate OpenVPN relays + vetted Windscribe and PrivadoVPN free backups).** Matches $0 budget, gives private daily US traffic, and covers all 8 regions with explicit trust labels.

### macOS App UI
1. **Pure Rust menu bar + egui/iced:** ~15 to 25 MB RAM, harder to reach Proton-level layout polish quickly.
2. **Menu bar + ratatui TUI:** ~5 to 15 MB RAM, terminal-centric.
3. **Existing third-party free apps (AmneziaVPN or WireGuard + OpenVPN Connect):** Zero build work, lacks unified live 8-region latency switcher and custom macOS `pf` kill switch integration.
4. **Chosen: Tauri v2 desktop window + menu bar tray (Rust backend + macOS system WKWebView).** Gives Proton-style UI polish without Electron overhead (~35 to 60 MB RAM), keeps all privileged and networking logic in Rust, and needs no Apple Developer account.

### Tunnel Engine
1. **Managed external binaries for both (`amneziawg-go` + `openvpn`):** Adds Go runtime overhead and extra binary management.
2. **Pure Rust WireGuard only:** Single clean protocol, drops VPN Gate OpenVPN relays.
3. **Chosen: Pure Rust WireGuard (`gotatun`, with `boringtun` behind an internal trait) over macOS `utun` for the Oracle US anchor + managed Homebrew `openvpn` subprocess for VPN Gate relays**, unified inside one privileged Rust `launchd` daemon.

## 5. System Architecture

The project is split into three independent units inside one repository at `~/Documents/private-vpn-rs`:

```text
private-vpn-rs/
├── Cargo.toml                  # Rust workspace (pvpn-core, pvpn-daemon, apps/desktop/src-tauri)
├── infra/
│   └── oracle-us/
│       ├── cloud-init.yaml     # Provision WireGuard + AdGuard Home + nftables on Ubuntu 24.04
│       └── setup-oracle-us.md  # Step-by-step OCI account, firewall, and idle-reclamation guide
├── crates/
│   ├── pvpn-core/              # Shared IPC protocol, 8-region mapper, VPN Gate parser, .ovpn sanitizer, TCP ping prober
│   └── pvpn-daemon/            # Root launchd daemon: utun WireGuard, openvpn supervisor, routing, DNS, pf kill switch
├── apps/
│   └── desktop/                # Tauri v2 macOS app + menu bar tray + Vite/TypeScript/React/Tailwind UI
└── scripts/
    ├── install-daemon.sh       # Installs pvpn-daemon binary + launchd plist (one-time sudo)
    ├── uninstall-daemon.sh     # Cleanly removes launchd plist, pf anchor, and restores network
    └── pvpn-recover.sh         # Standalone emergency network/DNS/pf reset script
```

### 5.1 Cloud Anchor (`infra/oracle-us`)
- **Shape:** Oracle Cloud Always Free Ubuntu 24.04 LTS on `VM.Standard.E2.1.Micro` (1 GB RAM, AMD) or `VM.Standard.A1.Flex` (1 OCPU, 6 GB RAM).
- **WireGuard server (`wg0`):** Subnet `10.10.0.0/24`, server address `10.10.0.1/24`, Mac peer `10.10.0.2/32`. Listens on UDP port `443` (default, avoids strict hotel/office Wi-Fi blocks on `51820`).
- **Ad and tracker DNS blocking (AdGuard Home):**
  - Bound strictly to `10.10.0.1:53` (DNS) and `10.10.0.1:3000` (admin UI).
  - OCI Security List and host `ufw`/`nftables` allow ONLY SSH (22, key-only) and WireGuard (UDP 443) from the public internet. Port 53 and 3000 are unreachable outside `wg0`.
  - Upstream DNS: Cloudflare `1.1.1.1` / Quad9 `9.9.9.9` over DNS-over-HTTPS (DoH), with OISD / AdGuard DNS filter lists enabled.
- **No-log posture:** Disable WireGuard debug logs; set AdGuard Home query log retention to off or 24 hours max in memory.

### 5.2 Shared Core (`crates/pvpn-core`)
- **Region taxonomy (`Region` enum):** Exact deterministic ISO-3166 alpha-2 mapping into the 8 requested regions:
  - `Usa`: `US` (always pins the Private Oracle US Anchor at index 0, followed by optional US public relays)
  - `NorthAmerica`: `CA`, `MX`
  - `Europe`: `GB`, `DE`, `FR`, `NL`, `CH`, `SE`, `NO`, `FI`, `DK`, `IE`, `ES`, `PT`, `IT`, `AT`, `BE`, `PL`, `CZ`, `RO`, `BG`, `GR`, `UA`, `EE`, `LV`, `LT`, `HU`, `SK`, `HR`, `RS`, `IS`, `LU`, `MD`
  - `MiddleEast`: `AE`, `SA`, `IL`, `QA`, `KW`, `BH`, `OM`, `JO`, `TR`, `EG`, `LB`, `IQ`
  - `Latam`: `BR`, `AR`, `CL`, `CO`, `PE`, `UY`, `PY`, `EC`, `VE`, `BO`, `CR`, `PA`, `GT`, `DO`, `SV`, `HN`, `NI`, `PR`
  - `AsiaPacific`: `SG`, `JP`, `KR`, `TW`, `HK`, `ID`, `MY`, `TH`, `VN`, `PH`, `IN`, `BD`, `PK`, `LK`, `KH`, `MN`, `KZ`
  - `Australia`: `AU`
  - `NewZealand`: `NZ`
- **VPN Gate ingestion:** Fetches `https://www.vpngate.net/api/iphone/`, skips `#` comment lines, parses the 15-column CSV (`HostName`, `IP`, `Score`, `Ping`, `Speed`, `CountryLong`, `CountryShort`, `NumVpnSessions`, `Uptime`, `TotalUsers`, `TotalTraffic`, `LogType`, `Operator`, `Message`, `OpenVPN_ConfigData_Base64`), decodes Base64, caches parsed catalog to `~/Library/Application Support/private-vpn/relays_cache.json`.
  - If an Indonesian ISP blocks `vpngate.net` directly before connecting, the UI loads the last cached snapshot with a stale-age banner and offers a 1-click "Refresh via Private US Anchor" action.
- **Strict `.ovpn` sanitizer (security boundary):**
  - Parses line-by-line and allows ONLY safe OpenVPN client directives (`client`, `dev`, `proto`, `remote`, `resolv-retry`, `nobind`, `persist-key`, `persist-tun`, `cipher`, `data-ciphers`, `data-ciphers-fallback`, `auth`, `verb`, `remote-cert-tls`, `key-direction`, `auth-nocache`) plus inline blocks `<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`.
  - Strips all script, hook, plugin, and environment directives (`script-security`, `up`, `down`, `route-up`, `ipchange`, `plugin`, `setenv`, `auth-user-pass` file paths).
  - Rewrites `remote <hostname> <port>` to the explicit CSV `IP` address to bypass DNS/SNI blocks on `.opengw.net`.
  - Appends `script-security 0` and injects explicit `auth-user-pass` pointing to a daemon-owned `0600` file containing `vpn\nvpn` only if required.
  - Rejects configs missing valid `<ca>` or `remote <valid_ip> <port>`.
- **Latency prober:** Runs bounded concurrent TCP connect probes (`tokio::net::TcpStream::connect` with 1500 ms timeout, max 24 concurrent) against each relay's exact `IP:port` to compute real WIB round-trip latency and rank "Fastest in Region".

### 5.3 Privileged Daemon (`crates/pvpn-daemon`)
- **Lifecycle:** Installed as `/Library/LaunchDaemons/com.privatevpn.daemon.plist`, running as `root` with low memory footprint (~8 to 15 MB).
- **IPC security:** Listens on `/var/run/pvpn/daemon.sock` (`0660`, `root:staff`). On every accepted connection, verifies client peer UID via `getpeereid()` matches the configured installing user UID stored in `/etc/pvpn/owner_uid`. Enforces a 256 KB max line frame size and newline-delimited JSON-RPC (`DaemonRequest`, `DaemonResponse`, `DaemonEvent`).
- **State machine:** Single `tokio::sync::Mutex` around `DaemonState` (`Disconnected`, `Connecting`, `Connected`, `Switching`, `Disconnecting`, `Error`) so rapid clicks cannot spawn duplicate `openvpn` processes or leak `utun` interfaces.
- **WireGuard engine:** Internal `WireGuardEngine` trait implemented with `gotatun` (fallback `boringtun`) binding directly to a macOS `utun` device. Receives the private key in memory over the authenticated Unix socket and never writes it to disk.
- **OpenVPN supervisor:** Spawns `/opt/homebrew/sbin/openvpn` (or `/usr/local/sbin/openvpn`) with `--config /var/run/pvpn/active.ovpn --dev utun --script-security 0 --pull-filter ignore "dhcp-option" --verb 3`. Reads stdout/stderr to capture the kernel-allocated device name (`Opened utun device utunN`) and `Initialization Sequence Completed`, tracks PID, and sends `SIGTERM` followed by `SIGKILL` after 3 s on disconnect or drop. OpenVPN manages its own `utunN` IP and `redirect-gateway` routes while `pvpn-daemon` owns DNS (`1.1.1.1, 9.9.9.9`) and the `pf` kill switch allowlist for `utunN`.
- **Routing and DNS:**
  - Before modifying host state, snapshots current default gateway, primary network service (`networksetup -listallnetworkservices`), and DNS servers to `/var/run/pvpn/original_net.json`.
  - For WireGuard (`gotatun`/`boringtun`): configures the opened `utunN` with `ifconfig utunN 10.10.0.2 10.10.0.1 up`, adds a host route for the active Oracle US endpoint IP via the physical gateway, then routes `0.0.0.0/1` and `128.0.0.0/1` through `utunN`.
  - Sets macOS DNS via `scutil` / `networksetup` to `10.10.0.1` (for Oracle US private anchor) or `1.1.1.1, 9.9.9.9` over the tunnel (for VPN Gate relays).
  - Restores `original_net.json` on clean disconnect, `SIGTERM`/`SIGINT`, and on daemon startup if a prior crash left a dirty state file behind.
- **macOS `pf` Kill Switch (`com.privatevpn.killswitch` anchor):**
  - `install-daemon.sh` backs up `/etc/pf.conf` to `/etc/pf.conf.pvpn.bak` and registers `anchor "com.privatevpn.killswitch"` once. Runtime updates pipe rules into `pfctl -a com.privatevpn.killswitch -f -` and enable `pf` using reference-counted tokens (`pfctl -E` saved to `/var/run/pvpn/pf_token`, released with `pfctl -X <token>`).
  - Permits: `lo0`, local LAN RFC1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) + DHCP (UDP 67/68), traffic strictly to the active VPN server `IP:port`, and all traffic over the active `utunN`.
  - Blocks all other outbound IPv4, blocks all outbound non-tunnel DNS (UDP/TCP 53), and blocks all non-loopback/non-link-local IPv6 (`fe80::/10` allowed) while the tunnel is IPv4-only.
  - During `Switching`, updates the `pf` endpoint allowlist to include the new server before tearing down the old tunnel so traffic never leaks between hops.
- **Network change recovery:** Watches `State:/Network/Global/IPv4` for Wi-Fi switches or sleep/wake, refreshes the endpoint host route, and reconnects stalled tunnels cleanly.

### 5.4 Desktop App and Menu Bar Tray (`apps/desktop`)
- **Tauri v2 Rust host (`src-tauri`):**
  - Unprivileged macOS app; holds WireGuard private key in macOS Keychain via `keyring` crate (`service = "com.privatevpn.wireguard"`).
  - Connects to `/var/run/pvpn/daemon.sock`, subscribes to live stats (`rx_bps`, `tx_bps`, uptime, handshake age, active IP), and bridges them to the frontend via Tauri commands and events.
  - Registers a macOS menu bar tray icon showing connection state, Quick Connect (Private US), an 8-region submenu ("Fastest in Region"), Kill Switch toggle, Disconnect, and Open Window.
- **Frontend (`src/`, built with Vite + TypeScript + React + Tailwind CSS, matching Elfandri's existing web stack):**
  - **Main view:** Connection banner with explicit `PRIVATE ANCHOR` (green) vs `PUBLIC RELAY` (amber) trust badge, live down/up sparkline, current exit IP, and 1-click Disconnect / Kill Switch switch.
  - **Region list:** 8 collapsible region rows (USA pinned at top with Oracle Private Anchor first), each with a 1-click "Fastest" button and expandable country/relay sub-list showing ping (ms), speed (Mbps), sessions, uptime, and operator log policy.
  - **Backup Free Apps drawer:** Static reference card showing verified free-tier regions for Windscribe Free (10 GB/mo: US, CA, UK, FR, DE, NL, CH, NO, RO, HK) and PrivadoVPN Free (10 GB/mo: US, CA, MX, AR, BR, UK, FR, DE, NL, CH) for days when volunteer relays in those regions are slow.
  - **Settings & Diagnostics tab:** Oracle US WireGuard config form (saves private key to Keychain), daemon status indicator, AdGuard Home link (`http://10.10.0.1:3000`, active only when connected to Private US), DNS leak self-test, and network recovery instructions.

## 6. Builder Calls Made

The following implementation details were settled in this design and can be adjusted before coding:
- **Frontend framework inside Tauri v2:** Vite + TypeScript + React + Tailwind CSS (matches existing `video_generator_app` stack; stays within the 35 to 60 MB WKWebView budget).
- **Private key storage:** macOS Keychain via `keyring` crate; daemon holds the key only in memory for the active tunnel.
- **Server-side ad blocking:** AdGuard Home bound strictly to `10.10.0.1:53` and `10.10.0.1:3000` inside `wg0` (fits comfortably in 1 GB RAM on `VM.Standard.E2.1.Micro` and gives a toggleable Proton NetShield-style UI).
- **Mexico (`MX`) grouping:** Placed in `NorthAmerica` alongside `CA`, keeping `USA` (`US`) as its own top region and South/Central America in `Latam`.
- **WireGuard UDP port:** Default UDP `443` on Oracle US to pass restrictive Wi-Fi firewalls cleanly.
- **Emergency safety net:** Standalone `scripts/pvpn-recover.sh` ships alongside the daemon so macOS DNS and `pf` can always be reset in one terminal command even if the app is deleted.

## 7. What Is Left to the Builder

- Exact Tailwind visual styling, dark/light theme tokens, and tray icon SVG artwork.
- Internal helper decomposition inside `crates/pvpn-daemon` for `scutil`/`route`/`pfctl` command wrappers (behind mockable traits for unit testing without root).
- Exact `gotatun` crate version resolution at `cargo add` time (falling back to `boringtun` behind `WireGuardEngine` if `gotatun` hits a macOS build incompatibility).
