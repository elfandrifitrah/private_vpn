# private-vpn-rs

Personal macOS VPN client in Rust and Tauri v2 with a private Oracle Cloud US WireGuard anchor, internal AdGuard Home DNS blocking, and live 8-region VPN Gate OpenVPN switching at $0/month.

![macOS](https://img.shields.io/badge/platform-macOS-black?style=flat-square)
![Rust](https://img.shields.io/badge/rust-2021-orange?style=flat-square)
![Tauri v2](https://img.shields.io/badge/tauri-v2-24C8D8?style=flat-square)
![License: MIT](https://img.shields.io/badge/license-MIT-green?style=flat-square)
![Cost: $0/month](https://img.shields.io/badge/cost-%240%2Fmonth-blue?style=flat-square)

## Why and what it does

Most free VPN apps trade away privacy, cap bandwidth, or route strangers through your Mac as a residential proxy. Paid multi-region VPS fleets solve that, but cost $30 to $50/month.

`private-vpn-rs` takes a $0/month hybrid approach for macOS:

- Private daily traffic runs over WireGuard (`gotatun`) to a personal Oracle Cloud Always Free VM in the USA (10 TB/month outbound transfer, UDP 443) with AdGuard Home bound strictly to `10.10.0.1:53` for ad, tracker, and malware DNS blocking.
- Occasional geo-switching pulls live OpenVPN relays from VPN Gate across 8 regions (USA, North America, Europe, Middle East, LATAM, Asia Pacific, Australia, New Zealand), benchmarks each relay over concurrent TCP probes (1500 ms timeout, max 24 concurrent), and connects to the fastest server in any region in one click.
- A 4-step first-run onboarding wizard checks Homebrew `openvpn`, verifies the privileged daemon, saves your Oracle US WireGuard config to macOS Keychain, and explains emergency recovery.
- A privileged `launchd` daemon (`pvpn-daemon`) manages tunnels, routing, DNS snapshots, IPv6 leak blocking, and a macOS `pf` firewall kill switch so daily switching needs no `sudo` prompt.
- A Tauri v2 desktop window and menu bar tray run on the macOS system WKWebView with a ~35 to 60 MB target RAM footprint.

## Trust model

Every node in the UI is labeled by trust level. P2P residential-proxy VPNs (such as Urban VPN) are excluded by design.

| Tier | Provider / Engine | Privacy boundary | Intended use |
| --- | --- | --- | --- |
| `Private Anchor` | Oracle Cloud Always Free US (`gotatun` WireGuard + AdGuard Home) | Self-hosted VM you control; DNS (`10.10.0.1:53`) and admin UI (`10.10.0.1:3000`) are unreachable from the public internet | Daily privacy, home and public Wi-Fi, ISP bypass |
| `Public Relay` | VPN Gate volunteer relays (sanitized Homebrew `openvpn`) | Volunteer-operated servers that log according to each operator's policy | Occasional geo-switching across 8 regions |
| `Backup Free Apps` | Windscribe Free (10 GB/mo) and PrivadoVPN Free (10 GB/mo) | Separate vetted third-party apps listed in the in-app drawer; no P2P exit-node sharing | Fallback for North America, Europe, LATAM, and Hong Kong when public relays are slow |

## Architecture

```mermaid
flowchart LR
    UI["Desktop App (Tauri v2 + macOS Keychain)"]
    IPC["UID-verified Unix Socket (/var/run/pvpn/daemon.sock)"]
    DAEMON["pvpn-daemon (root launchd: gotatun WireGuard, sanitized openvpn, pf kill switch, DNS/route snapshot)"]
    ANCHOR["Oracle US Anchor (wg0 UDP 443 + internal AdGuard Home)"]
    RELAYS["VPN Gate Relays (8-region OpenVPN)"]

    UI <--> IPC
    IPC <--> DAEMON
    DAEMON -->|Private Anchor| ANCHOR
    DAEMON -->|Public Relay| RELAYS
```

## Repository layout

```text
private-vpn-rs/
├── Cargo.toml                        # Rust workspace (pvpn-core, pvpn-daemon, apps/desktop/src-tauri)
├── infra/
│   └── oracle-us/
│       ├── cloud-init.yaml           # WireGuard + AdGuard Home + nftables on Ubuntu 24.04
│       ├── setup-oracle-us.md        # OCI Always Free provisioning, firewall, and idle-reclamation guide
│       └── verify-cloud-init.sh      # Static security and syntax checks for cloud-init.yaml
├── crates/
│   ├── pvpn-core/                    # IPC protocol, 8-region mapper, VPN Gate parser, .ovpn sanitizer, TCP prober
│   └── pvpn-daemon/                  # Root launchd daemon: gotatun WireGuard, openvpn supervisor, routes, DNS, pf
├── apps/
│   └── desktop/                      # Tauri v2 macOS app, menu bar tray, React/TypeScript/Tailwind UI
├── scripts/
│   ├── com.privatevpn.daemon.plist.tmpl
│   ├── install-daemon.sh             # One-time sudo installer for pvpn-daemon, launchd plist, and pf anchor
│   ├── uninstall-daemon.sh           # Removes daemon, pf anchor, and restores network settings
│   └── pvpn-recover.sh               # Standalone emergency pf and DNS reset script
└── docs/
    └── superpowers/
        ├── specs/                    # System design specification
        └── plans/                    # Implementation plan and test matrix
```

## Quick start

### Prerequisites

- macOS (Apple Silicon or Intel)
- Homebrew OpenVPN: `brew install openvpn`
- Rust toolchain (`cargo` and `rustc`)
- Node.js and `pnpm`

### 1. Install the privileged daemon

Run the installer once with `sudo`. It builds `pvpn-daemon` in release mode if needed, installs `/usr/local/libexec/pvpn-daemon`, backs up `/etc/pf.conf` to `/etc/pf.conf.pvpn.bak`, registers the `com.privatevpn.killswitch` anchor, and loads `/Library/LaunchDaemons/com.privatevpn.daemon.plist`.

```bash
sudo bash scripts/install-daemon.sh
```

### 2. Run the desktop app

Install frontend dependencies and build the web assets:

```bash
pnpm --dir apps/desktop install
pnpm --dir apps/desktop build
```

Run as a standalone release binary:

```bash
cargo run --release -p private-vpn-desktop --features tauri/custom-protocol
```

Or package a native `.app` bundle:

```bash
pnpm --dir apps/desktop tauri build
```

### 3. Provision the Oracle Cloud US anchor (optional)

You can use the 8-region VPN Gate switcher immediately without a cloud server. To enable the private US WireGuard anchor and AdGuard Home DNS blocking, follow [infra/oracle-us/setup-oracle-us.md](infra/oracle-us/setup-oracle-us.md).

## Security and recovery

- **Strict `.ovpn` sanitizer:** Volunteer configs are parsed line-by-line against an allowlist of safe OpenVPN client directives and inline certificate blocks (`<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`). Script, hook, plugin, and environment directives are stripped, `remote` hosts are rewritten to the verified CSV IP address, and `script-security 0` is enforced.
- **Keychain-only secret storage:** The WireGuard private key is stored in macOS Keychain via `keyring` (`service = "com.privatevpn.wireguard"`). The desktop app sends it over the local Unix socket on connect, and `pvpn-daemon` holds it only in memory for the active tunnel.
- **UID-verified IPC:** `/var/run/pvpn/daemon.sock` (`0660`, `root:staff`) checks the connecting peer UID via `getpeereid()` against `/etc/pvpn/owner_uid` on every connection and caps JSON-RPC line frames at 256 KB.
- **Emergency recovery:** If a crash or forced reboot leaves macOS DNS or `pf` rules stuck, reset networking in one command:

```bash
sudo bash scripts/pvpn-recover.sh
```

To remove the daemon, `launchd` plist, and `pf` anchor completely and restore `/etc/pf.conf` from backup:

```bash
sudo bash scripts/uninstall-daemon.sh
```

## Testing

Verify the Oracle Cloud `cloud-init.yaml` security rules:

```bash
bash infra/oracle-us/verify-cloud-init.sh
```

Run all Rust unit and integration tests across the workspace:

```bash
cargo test --workspace
```

Run the frontend Vitest suite:

```bash
pnpm --dir apps/desktop test -- --run
```

For full manual and automated verification steps, see [docs/superpowers/plans/2026-12-22-private-vpn-test-matrix.md](docs/superpowers/plans/2026-12-22-private-vpn-test-matrix.md).

## License

MIT. See [LICENSE](LICENSE).
