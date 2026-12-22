# Private macOS VPN Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a $0-cost, lightweight, personal macOS VPN desktop app and privileged Rust daemon with a private Oracle Cloud US WireGuard anchor (including AdGuard Home ad/tracker DNS blocking), live VPN Gate OpenVPN switching across 8 regions, macOS `pf` kill switch, and menu bar tray control.

**Architecture:** One Rust Cargo workspace at `~/Documents/private-vpn-rs` split into three layers: Oracle Cloud Always Free provisioning (`infra/oracle-us`), a shared library (`pvpn-core`) plus root `launchd` daemon (`pvpn-daemon`) managing pure-Rust WireGuard (`gotatun`/`boringtun` over `utun`), Homebrew `openvpn`, `pf`, and macOS DNS, and an unprivileged Tauri v2 macOS app (`apps/desktop`) with Keychain key storage and menu bar quick-switching.

**Tech Stack:** Rust 1.100+, Tokio, `gotatun` (fallback `boringtun`), `reqwest`, `serde`, `keyring`, Homebrew `openvpn`, macOS `pfctl`/`scutil`/`route`/`launchd`, Tauri v2, Vite, TypeScript, React, Tailwind CSS, Vitest, Ubuntu 24.04 cloud-init + WireGuard + AdGuard Home.

**Spec:** `docs/superpowers/specs/2026-12-22-private-vpn-design.md`

**Test Matrix:** `docs/superpowers/plans/2026-12-22-private-vpn-test-matrix.md` (30 automated test cases T01 to T30 plus 6 live macOS verification checks)

## Global Constraints

- Platform: macOS only in v1 (Apple Silicon and Intel; zero $99/year Apple Developer account or `NetworkExtension` entitlement).
- Cost: Strictly $0/month recurring infrastructure and tooling.
- Regions: Exactly 8 regions mapped deterministically (`Usa`, `NorthAmerica`, `Europe`, `MiddleEast`, `Latam`, `AsiaPacific`, `Australia`, `NewZealand`).
- Trust labeling: Every server node carries `TrustLevel::PrivateAnchor` (Oracle US WireGuard) or `TrustLevel::PublicRelay` (VPN Gate OpenVPN) and the UI displays the distinction explicitly.
- Key secrecy: WireGuard private key lives in macOS Keychain (`service = "com.privatevpn.wireguard"`), passes over UID-verified Unix socket in memory only, and is never written to disk by the daemon.
- Server hardening: Oracle US AdGuard Home binds strictly to `10.10.0.1:53` and `10.10.0.1:3000` inside `wg0`; public firewall allows only SSH (22, key-only) and WireGuard (UDP 443).
- Memory budget: Tauri v2 desktop window plus `pvpn-daemon` targets 35 to 60 MB combined RSS during idle and active tunneling.
- No P2P residential-proxy VPN integrations (such as Urban VPN).

## Review Focus

1. **Malicious or malformed VPN Gate `.ovpn` payload:** Untrusted volunteer configs containing `script-security 2`, `up /bin/sh`, `plugin`, `setenv`, path-based `auth-user-pass`, or invalid base64 must be stripped or rejected before `openvpn` ever reads them (pinned by tests in Task 3).
2. **Daemon crash, `SIGKILL`, or Mac sleep/wake under active kill switch:** Dirty `/var/run/pvpn/original_net.json` and `/var/run/pvpn/pf_token` files left by an abrupt exit must be detected and cleanly rolled back on next daemon boot and by `scripts/pvpn-recover.sh` (pinned by tests in Task 5 and Task 7).
3. **IPv6 and DNS leak during live tunnel switch (`WireGuard <-> OpenVPN`):** Switching between two active nodes must add the new server endpoint to the `pf` allowlist before dropping the previous tunnel, keep non-loopback IPv6 blocked for IPv4-only tunnels, and block outbound non-tunnel port 53 (pinned by tests in Task 5 and Task 7).
4. **ISP block on `vpngate.net` or zero live relays in a region (e.g., Middle East or New Zealand):** Fetch failure must load `relays_cache.json` with its timestamp instead of crashing, and empty regions must render a clear empty state with backup app guidance (pinned by tests in Task 3 and Task 9).
5. **Privilege boundary and rapid-click IPC races on `/var/run/pvpn/daemon.sock`:** Connections from a non-owner UID or frames over 256 KB must be rejected before parsing, and concurrent connect/switch requests must serialize cleanly without orphaned `openvpn` PIDs or leaked `utun` interfaces (pinned by tests in Task 7).

---

## File Structure

- `Cargo.toml`: Workspace definition (`crates/pvpn-core`, `crates/pvpn-daemon`, `apps/desktop/src-tauri`).
- `infra/oracle-us/cloud-init.yaml`: Ubuntu 24.04 cloud-init installing WireGuard (`wg0`, UDP 443, `10.10.0.1/24`), `ufw`, and AdGuard Home bound to `10.10.0.1`.
- `infra/oracle-us/setup-oracle-us.md`: Operator checklist for Oracle Cloud Always Free US West account setup, VCN security list, key exchange, and idle-reclamation prevention.
- `infra/oracle-us/verify-cloud-init.sh`: Local static verification script for `cloud-init.yaml` security invariants.
- `crates/pvpn-core/src/regions.rs`: `Region` enum, `TrustLevel` enum, ISO-3166 alpha-2 lookup table, and vetted free backup app metadata.
- `crates/pvpn-core/src/ipc.rs`: Typed JSON-RPC messages (`DaemonRequest`, `DaemonResponse`, `DaemonEvent`, `TunnelStats`, `ConnectionState`, `MAX_IPC_FRAME_BYTES`).
- `crates/pvpn-core/src/ovpn_sanitizer.rs`: Strict directive allowlist parser, hostname-to-IP rewriter, and `.ovpn` validator.
- `crates/pvpn-core/src/vpngate.rs`: VPN Gate 15-column CSV parser, HTTP fetcher, and local cache reader/writer (`relays_cache.json`).
- `crates/pvpn-core/src/prober.rs`: Bounded concurrent TCP connect latency prober (1500 ms timeout, max 24 concurrent) and per-region fastest selector.
- `crates/pvpn-daemon/src/net_exec.rs`: `CommandRunner` trait abstracting `pfctl`, `route`, `ifconfig`, `scutil`, and `networksetup` for rootless unit tests.
- `crates/pvpn-daemon/src/pf.rs`: `com.privatevpn.killswitch` rule generator, atomic endpoint swap, and reference-counted `pfctl -E` / `-X` manager.
- `crates/pvpn-daemon/src/dns.rs`: macOS primary service discovery, `original_net.json` snapshot/restore, and DNS override.
- `crates/pvpn-daemon/src/routes.rs`: Default gateway discovery, WireGuard `utun` address and split-default (`0.0.0.0/1`, `128.0.0.0/1`) route setup/teardown.
- `crates/pvpn-daemon/src/wireguard.rs`: `WireGuardEngine` trait + `GotaTunEngine` (`boringtun` fallback) over macOS `utun` with live byte counters.
- `crates/pvpn-daemon/src/openvpn.rs`: Homebrew `openvpn` process supervisor, `utunN` log parser, and bounded teardown.
- `crates/pvpn-daemon/src/state.rs`: Serialized connection state machine coordinating WireGuard, OpenVPN, `pf`, DNS, and routes.
- `crates/pvpn-daemon/src/ipc_server.rs`: Unix domain socket listener (`/var/run/pvpn/daemon.sock`) with `getpeereid()` UID enforcement and 256 KB line cap.
- `crates/pvpn-daemon/src/net_watch.rs`: macOS default-gateway watcher triggering endpoint route refresh after Wi-Fi changes or wake.
- `crates/pvpn-daemon/src/main.rs`: Daemon entrypoint, dirty-state startup recovery, and `SIGTERM`/`SIGINT` graceful cleanup.
- `scripts/install-daemon.sh`, `scripts/uninstall-daemon.sh`, `scripts/pvpn-recover.sh`, `scripts/com.privatevpn.daemon.plist.tmpl`: One-time root install, clean uninstall, and emergency network reset.
- `apps/desktop/src-tauri/src/{keychain,daemon_client,tray,commands,lib,main}.rs`: Unprivileged Tauri v2 backend, Keychain storage, IPC client, and macOS menu bar tray.
- `apps/desktop/src/{types.ts,App.tsx,components/*}`: Lightweight React + Tailwind UI for status, 8-region switcher, backup app reference, and diagnostics.

---

### Task 1: Oracle Cloud Always Free USA Anchor Provisioning

**Files:**
- Create: `infra/oracle-us/cloud-init.yaml`
- Create: `infra/oracle-us/setup-oracle-us.md`
- Test: `infra/oracle-us/verify-cloud-init.sh`

**Interfaces:**
- Consumes: None
- Produces: `infra/oracle-us/cloud-init.yaml` provisioning WireGuard (`10.10.0.1/24`, UDP `443`, peer `10.10.0.2/32`) and AdGuard Home (`10.10.0.1:53`, `10.10.0.1:3000`); operator guide yielding server public key, endpoint IP, and client private key.

- [ ] **Step 1: Write the failing static verification script**

Create `infra/oracle-us/verify-cloud-init.sh` checking that `infra/oracle-us/cloud-init.yaml`:
- Parses as valid YAML via `python3 -c 'import yaml; yaml.safe_load(open("infra/oracle-us/cloud-init.yaml"))'`.
- Configures WireGuard `ListenPort = 443` and subnet `10.10.0.1/24`.
- Binds AdGuard Home DNS (`10.10.0.1`) and HTTP UI (`10.10.0.1:3000`) exclusively to `10.10.0.1` (never `0.0.0.0`).
- Configures `ufw` to allow only `22/tcp` and `443/udp` publicly, and allows `53` and `3000` only `in on wg0`.
- Enables `net.ipv4.ip_forward=1` and disables SSH password auth (`PasswordAuthentication no`).

- [ ] **Step 2: Run verification script to confirm it fails**

Run: `bash infra/oracle-us/verify-cloud-init.sh`
Expected: FAIL because `infra/oracle-us/cloud-init.yaml` does not exist yet.

- [ ] **Step 3: Author `infra/oracle-us/cloud-init.yaml` and `infra/oracle-us/setup-oracle-us.md`**

In `infra/oracle-us/cloud-init.yaml`:
- Install `wireguard`, `ufw`, and AdGuard Home pinned release tarball with checksum check.
- Generate server WireGuard keypair in `/etc/wireguard` (`0600`), template `/etc/wireguard/wg0.conf` (`Address = 10.10.0.1/24`, `ListenPort = 443`, NAT masquerade via primary interface), and configure `AdGuardHome.yaml` bound to `10.10.0.1:53` and `10.10.0.1:3000` with DoH upstreams (`https://dns.cloudflare.com/dns-query`, `https://dns.quad9.net/dns-query`) and OISD/AdGuard filter lists.
- Lock `ufw` default deny incoming; allow `22/tcp`, `443/udp`, and `in on wg0 to 10.10.0.1 port 53` and `3000`.
- Disable `systemd-resolved` stub listener conflict on `10.10.0.1:53`.

In `infra/oracle-us/setup-oracle-us.md`:
- Document selecting US West (San Jose or Phoenix) as permanent OCI home region, choosing `VM.Standard.E2.1.Micro` (or `VM.Standard.A1.Flex`), setting OCI VCN Ingress Rule for UDP `443` only (plus SSH), upgrading to Pay-As-You-Go with a $1 budget alert to prevent 7-day idle reclamation while staying $0 inside Always Free limits, and fetching the peer public key + client config values.

- [ ] **Step 4: Run verification script to confirm it passes**

Run: `bash infra/oracle-us/verify-cloud-init.sh`
Expected: PASS (exit code 0, all security assertions printed OK).

- [ ] **Step 5: Commit**

```bash
git init
git add infra/oracle-us/
git commit -m "feat(infra): add Oracle Cloud Always Free US anchor cloud-init and guide"
```

---

### Task 2: Rust Workspace, 8-Region Taxonomy, and IPC Protocol (`pvpn-core`)

**Files:**
- Create: `Cargo.toml`
- Create: `crates/pvpn-core/Cargo.toml`
- Create: `crates/pvpn-core/src/lib.rs`
- Create: `crates/pvpn-core/src/regions.rs`
- Create: `crates/pvpn-core/src/ipc.rs`
- Test: `crates/pvpn-core/tests/regions_and_ipc.rs`

**Interfaces:**
- Consumes: None
- Produces:
  - `Region` enum (`Usa`, `NorthAmerica`, `Europe`, `MiddleEast`, `Latam`, `AsiaPacific`, `Australia`, `NewZealand`), `Region::from_iso2(code: &str) -> Option<Region>`, `Region::all() -> &'static [Region]`
  - `TrustLevel` enum (`PrivateAnchor`, `PublicRelay`)
  - `BackupProviderInfo` struct + `vetted_backup_providers() -> &'static [BackupProviderInfo]`
  - `MAX_IPC_FRAME_BYTES: usize = 256 * 1024`
  - `WireGuardConnectConfig`, `OpenVpnConnectConfig`, `DaemonRequest`, `DaemonResponse`, `DaemonEvent`, `ConnectionState`, `TunnelStats`, `KillSwitchMode`

- [ ] **Step 1: Scaffold Cargo workspace and write failing tests**

Create root `Cargo.toml` (workspace members `crates/pvpn-core` first; add daemon and desktop as created) and `crates/pvpn-core/tests/regions_and_ipc.rs` testing:
- `test_iso2_maps_all_eight_regions`: asserts `"US" -> Usa`, `"CA" -> NorthAmerica`, `"MX" -> NorthAmerica`, `"DE" -> Europe`, `"AE" -> MiddleEast`, `"BR" -> Latam`, `"SG" -> AsiaPacific`, `"AU" -> Australia`, `"NZ" -> NewZealand`, lowercase `"jp" -> AsiaPacific`, unknown `"ZZ" -> None`.
- `test_ipc_roundtrip_and_zero_debug_key_leak`: serializes/deserializes `DaemonRequest::ConnectWireGuard` and asserts `format!("{:?}", cfg)` redacts `private_key` (never leaks raw base64 key into debug logs).
- `test_vetted_backup_providers_excludes_p2p`: asserts Windscribe Free and PrivadoVPN Free are present and no Urban VPN entry exists.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p pvpn-core --test regions_and_ipc`
Expected: FAIL with unresolved imports for `Region`, `DaemonRequest`, `vetted_backup_providers`.

- [ ] **Step 3: Implement `regions.rs`, `ipc.rs`, and `lib.rs`**

- Implement the exact ISO-3166 alpha-2 lookup table from Section 5.2 of the spec in `crates/pvpn-core/src/regions.rs`.
- Implement all IPC structs/enums in `crates/pvpn-core/src/ipc.rs` with custom `Debug` redaction on `WireGuardConnectConfig.private_key` and `MAX_IPC_FRAME_BYTES = 262_144`.
- Re-export modules in `crates/pvpn-core/src/lib.rs`.

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p pvpn-core --test regions_and_ipc`
Expected: PASS (3 passed, 0 failed).

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/pvpn-core/
git commit -m "feat(core): add 8-region taxonomy, vetted backups, and redacted IPC schema"
```

---

### Task 3: VPN Gate CSV Parser, Cache Fallback, and Strict `.ovpn` Sanitizer (`pvpn-core`)

**Files:**
- Create: `crates/pvpn-core/src/ovpn_sanitizer.rs`
- Create: `crates/pvpn-core/src/vpngate.rs`
- Modify: `crates/pvpn-core/src/lib.rs`
- Test: `crates/pvpn-core/tests/vpngate_and_sanitizer.rs`

**Interfaces:**
- Consumes: `Region`, `TrustLevel` from Task 2
- Produces:
  - `SanitizedOvpn { config_text: String, remote_ip: IpAddr, remote_port: u16, proto: TransportProto }`
  - `sanitize_ovpn(raw_ovpn: &str, expected_ip: IpAddr, auth_file_path: &str) -> Result<SanitizedOvpn, SanitizeError>`
  - `RelayNode { id: String, host_name: String, ip: IpAddr, port: u16, proto: TransportProto, region: Region, country_short: String, country_long: String, score: u64, reported_ping_ms: Option<u32>, measured_ping_ms: Option<u32>, speed_bps: u64, sessions: u32, uptime_ms: u64, log_type: String, operator: String, trust: TrustLevel, sanitized_ovpn: String }`
  - `RelayCatalog { fetched_at_unix: i64, from_cache: bool, relays: Vec<RelayNode> }`
  - `parse_vpngate_csv(csv_text: &str, auth_file_path: &str) -> Vec<RelayNode>`
  - `fetch_or_load_catalog(client: &reqwest::Client, url: &str, cache_path: &Path, auth_file_path: &str) -> Result<RelayCatalog, CatalogError>`

- [ ] **Step 1: Write failing tests covering Review Focus #1 and #4**

Create `crates/pvpn-core/tests/vpngate_and_sanitizer.rs`:
- `test_sanitizer_strips_script_injection_and_pins_ip`: feeds `.ovpn` containing `script-security 2`, `up "/bin/sh -c id"`, `plugin evil.so`, `setenv FOO bar`, `tls-verify`, `route-up`, `management`, `remote public-vpn-1.opengw.net 1195`, plus valid `<ca>` block; asserts output contains `remote 203.0.113.10 1195` and `script-security 0`, and contains NONE of the unsafe directives or `.opengw.net`.
- `test_sanitizer_handles_uppercase_crlf_comments_and_multiple_remotes`: feeds uppercase `SCRIPT-SECURITY 2`, `UP /tmp/x`, `\r\n` line endings, `#`/`;` comments, and two `remote` lines; asserts unsafe directives stripped and only one IP-pinned `remote` line remains (T06).
- `test_sanitizer_rejects_missing_ca_or_bad_port`: asserts `Err(SanitizeError::MissingCa)` and `Err(SanitizeError::MissingRemote)` (T07).
- `test_parse_vpngate_csv_handles_comments_duplicates_and_bad_base64`: feeds multi-row fixture with `*vpn_servers`, `#HostName,...`, valid JP/AE rows, duplicate IP rows, invalid IP row, and truncated base64; asserts valid deduplicated `RelayNode`s and no panic (T08).
- `test_fetch_falls_back_to_cache_and_handles_corrupt_cache`: verifies fallback to valid `relays_cache.json` (`from_cache == true`) on unreachable URL, and returns typed `CatalogError::CacheCorrupt` without panicking when cache JSON is truncated (T09, T10).

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p pvpn-core --test vpngate_and_sanitizer`
Expected: FAIL with unresolved functions `sanitize_ovpn`, `parse_vpngate_csv`, `fetch_or_load_catalog`.

- [ ] **Step 3: Implement `ovpn_sanitizer.rs` and `vpngate.rs`**

- In `ovpn_sanitizer.rs`: implement strict directive allowlist from Section 5.2 of the spec, inline PEM block parser (`<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`), hostname-to-IP rewrite, `script-security 0` append, and explicit `auth-user-pass <auth_file_path>`.
- In `vpngate.rs`: parse 15-column CSV skipping `*` and `#` prefix lines, decode Base64, run `sanitize_ovpn`, map `CountryShort` via `Region::from_iso2`, serialize/load atomic JSON cache on fetch error.

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p pvpn-core --test vpngate_and_sanitizer`
Expected: PASS (4 passed, 0 failed).

- [ ] **Step 5: Commit**

```bash
git add crates/pvpn-core/
git commit -m "feat(core): add strict .ovpn sanitizer and VPN Gate CSV catalog with cache fallback"
```

---

### Task 4: Concurrent TCP Latency Prober and Fastest-in-Region Selector (`pvpn-core`)

**Files:**
- Create: `crates/pvpn-core/src/prober.rs`
- Modify: `crates/pvpn-core/src/lib.rs`
- Test: `crates/pvpn-core/tests/prober.rs`

**Interfaces:**
- Consumes: `RelayNode`, `Region`, `TrustLevel` from Tasks 2 and 3
- Produces:
  - `probe_relays(relays: &mut [RelayNode], timeout: Duration, max_concurrency: usize) -> usize` (async; updates `measured_ping_ms`, returns count of reachable relays)
  - `select_fastest_in_region<'a>(region: Region, private_us_configured: bool, relays: &'a [RelayNode]) -> Option<FastestTarget<'a>>`
  - `FastestTarget<'a>` enum (`PrivateUsAnchor`, `PublicRelay(&'a RelayNode)`)

- [ ] **Step 1: Write failing tests**

Create `crates/pvpn-core/tests/prober.rs`:
- `test_probe_measures_local_tcp_listener_and_marks_closed_port_none`: binds a local `tokio::net::TcpListener`, probes one relay targeting it and one targeting a closed port with 300 ms timeout; asserts listener relay gets `Some(ms)` (`ms < 300`) and unreachable relay gets `None`.
- `test_fastest_in_region_pins_private_anchor_for_usa`: asserts `select_fastest_in_region(Region::Usa, true, &relays)` always returns `Some(FastestTarget::PrivateUsAnchor)` even if a public US relay has lower ping.
- `test_fastest_in_region_picks_lowest_measured_ping_then_highest_speed`: asserts among Europe relays, reachable lowest `measured_ping_ms` wins, ties break by higher `speed_bps`, and empty region returns `None`.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p pvpn-core --test prober`
Expected: FAIL with unresolved `probe_relays` and `select_fastest_in_region`.

- [ ] **Step 3: Implement `prober.rs`**

- Use `tokio::sync::Semaphore::new(max_concurrency)` (default 24) and `tokio::time::timeout(timeout, TcpStream::connect((ip, port)))` (default 1500 ms) so probing never needs raw ICMP root privileges.
- Implement `select_fastest_in_region` pinning `PrivateUsAnchor` for `Region::Usa` when configured, then sorting public relays by `(measured_ping_ms.is_none(), measured_ping_ms, Reverse(speed_bps), Reverse(score))`.

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p pvpn-core --test prober`
Expected: PASS (3 passed, 0 failed).

- [ ] **Step 5: Commit**

```bash
git add crates/pvpn-core/
git commit -m "feat(core): add bounded concurrent TCP prober and fastest-in-region selector"
```

---

### Task 5: macOS `pf` Kill Switch, DNS Leak Protection, and Crash Recovery (`pvpn-daemon`)

**Files:**
- Create: `crates/pvpn-daemon/Cargo.toml`
- Create: `crates/pvpn-daemon/src/net_exec.rs`
- Create: `crates/pvpn-daemon/src/pf.rs`
- Create: `crates/pvpn-daemon/src/dns.rs`
- Create: `crates/pvpn-daemon/src/routes.rs`
- Modify: `Cargo.toml` (add `crates/pvpn-daemon`)
- Test: `crates/pvpn-daemon/tests/pf_dns_routes.rs`

**Interfaces:**
- Consumes: `TransportProto` from Task 3
- Produces:
  - `CommandRunner` trait (`run(&self, program: &str, args: &[&str], stdin: Option<&str>) -> Result<CommandOutput, ExecError>`) + `OsCommandRunner`
  - `PfRuleSpec { tun_iface: Option<String>, allowed_endpoints: Vec<(IpAddr, u16, TransportProto)>, block_ipv6: bool }`
  - `render_pf_anchor_rules(spec: &PfRuleSpec) -> String`
  - `PfKillSwitch::enable_or_update(&self, spec: &PfRuleSpec, token_path: &Path) -> Result<(), PfError>`
  - `PfKillSwitch::disable(&self, token_path: &Path) -> Result<(), PfError>`
  - `OriginalNetworkState { service_name: String, default_gateway: IpAddr, dns_servers: Vec<String> }`
  - `DnsManager::snapshot_and_apply(...)`, `DnsManager::restore_from_snapshot(snapshot_path: &Path) -> Result<bool, DnsError>`
  - `RouteManager::apply_wireguard_routes(...)`, `RouteManager::restore_wireguard_routes(...)`

- [ ] **Step 1: Write failing tests covering Review Focus #2 and #3**

Create `crates/pvpn-daemon/tests/pf_dns_routes.rs` using a `MockCommandRunner`:
- `test_pf_rules_block_non_tunnel_dns_and_ipv6_and_allow_dual_endpoints_during_switch`: renders rules with `tun_iface = Some("utun4")`, two endpoints (old US WireGuard UDP 443 + new JP OpenVPN TCP 1195), `block_ipv6 = true`; asserts output allows `lo0`, RFC1918 LAN, DHCP 67/68, both endpoints, and `utun4`, and blocks outbound `inet6 all` (after `fe80::/10`) plus non-tunnel `port 53` and default `block drop out quick all`.
- `test_pf_token_enable_and_release`: simulates `pfctl -E` returning `Token : 123456789`, verifies token persisted to temp `pf_token`, then `disable()` invokes `pfctl -a com.privatevpn.killswitch -F all` and `pfctl -X 123456789` and removes `pf_token`.
- `test_dns_snapshot_persists_and_recovers_static_dhcp_and_multi_interface`: mocks `networksetup` returning static DNS (`192.168.1.1`), DHCP default (`"There aren't any DNS Servers set on Wi-Fi."`), and an active Ethernet primary route ahead of Wi-Fi; verifies correct primary service selected, DNS switched to `10.10.0.1`, and `restore_from_snapshot` restores static IPs verbatim and DHCP default via `"Empty"` before deleting the snapshot (T15, T16).
- `test_wireguard_routes_add_endpoint_host_route_and_split_defaults`: verifies exact `ifconfig`, `route add -host`, `route add -net 0.0.0.0/1`, `route add -net 128.0.0.0/1` invocations and reverse teardown.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p pvpn-daemon --test pf_dns_routes`
Expected: FAIL with missing crate/modules.

- [ ] **Step 3: Implement `net_exec.rs`, `pf.rs`, `dns.rs`, and `routes.rs`**

- Implement `render_pf_anchor_rules` matching Section 5.3 ruleset order (quick allow loopback/LAN/DHCP/endpoints/`utunN`, then quick drop non-tunnel port 53, IPv6, and remaining outbound IPv4).
- Implement atomic file writes for `original_net.json` and `pf_token` (`write` temp + `rename`) so partial writes cannot corrupt crash recovery.
- Parse `pfctl -E` stderr/stdout for `Token : <digits>` and release via `pfctl -X <token>`.

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p pvpn-daemon --test pf_dns_routes`
Expected: PASS (4 passed, 0 failed).

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/pvpn-daemon/
git commit -m "feat(daemon): add macOS pf kill switch, DNS snapshot/restore, and route manager"
```

---

### Task 6: Pure Rust WireGuard Engine (`gotatun`/`boringtun`) and OpenVPN Supervisor (`crates/pvpn-daemon`)

**Files:**
- Create: `crates/pvpn-daemon/src/wireguard.rs`
- Create: `crates/pvpn-daemon/src/openvpn.rs`
- Modify: `crates/pvpn-daemon/Cargo.toml`
- Test: `crates/pvpn-daemon/tests/tunnel_engines.rs`

**Interfaces:**
- Consumes: `WireGuardConnectConfig`, `TunnelStats` from Task 2; `SanitizedOvpn` from Task 3
- Produces:
  - `WireGuardEngine` trait (`start(cfg: WireGuardConnectConfig) -> Result<ActiveWgTunnel, WgError>`, `stats() -> TunnelStats`, `stop() -> Result<(), WgError>`)
  - `GotaTunEngine` (implementing `WireGuardEngine` over macOS `utun` via `gotatun`, falling back to `boringtun` behind the same trait if needed)
  - `OpenVpnSupervisor::start(ovpn: &SanitizedOvpn, bin_path: &Path, run_dir: &Path) -> Result<ActiveOpenVpn, OvpnError>`
  - `parse_openvpn_log_line(line: &str) -> Option<OvpnLogEvent>` (`OpenedUtun(String)`, `Connected`, `FatalError(String)`)
  - `find_homebrew_openvpn() -> Option<PathBuf>` (checks `/opt/homebrew/sbin/openvpn` then `/usr/local/sbin/openvpn`)

- [ ] **Step 1: Write failing tests**

Create `crates/pvpn-daemon/tests/tunnel_engines.rs`:
- `test_parse_openvpn_utun_and_connected_events`: asserts `"Opened utun device utun6"` -> `Some(OvpnLogEvent::OpenedUtun("utun6"))`, `"Initialization Sequence Completed"` -> `Some(OvpnLogEvent::Connected)`, `"AUTH_FAILED"` -> `Some(OvpnLogEvent::FatalError(_))`.
- `test_openvpn_supervisor_writes_0600_config_handles_timeout_crash_and_missing_bin`: runs supervisor against mock scripts simulating normal connect, 25 s connect hang, mid-session non-zero exit, and missing binary path; verifies `0600` perms, `--script-security 0`, `--pull-filter ignore dhcp-option`, `SIGTERM` -> `SIGKILL` cleanup, mid-session crash event, and typed `OpenVpnNotInstalled` error (T21).
- `test_wireguard_config_validation_zeroize_and_stale_handshake`: verifies 32-byte base64 key validation before touching `utun`, private key zeroization on drop, and `Degraded` state emission when handshake age exceeds 180 s (T18, T19).

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p pvpn-daemon --test tunnel_engines`
Expected: FAIL with missing `wireguard` and `openvpn` modules.

- [ ] **Step 3: Implement `wireguard.rs` and `openvpn.rs`**

- In `wireguard.rs`: implement `WireGuardEngine` trait and `GotaTunEngine` allocating a macOS `utun` socket, keeping the private key strictly in memory (zeroized on drop via `zeroize` crate), driving UDP socket <-> `utun` packet loop on Tokio, and tracking `rx_bytes` / `tx_bytes` / `last_handshake_unix` atomically.
- In `openvpn.rs`: write sanitized `.ovpn` and `vpn\nvpn` auth file with `0600` permissions inside `/var/run/pvpn/`, spawn Homebrew `openvpn` with `--config`, `--dev utun`, `--script-security 0`, `--pull-filter ignore dhcp-option`, `--verb 3`, parse stdout/stderr with a 25-second connect timeout, and enforce `SIGTERM` -> 3 s wait -> `SIGKILL` plus file removal on stop.

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p pvpn-daemon --test tunnel_engines`
Expected: PASS (3 passed, 0 failed).

- [ ] **Step 5: Commit**

```bash
git add crates/pvpn-daemon/
git commit -m "feat(daemon): add pure-Rust WireGuard utun engine and sanitized OpenVPN supervisor"
```

---

### Task 7: Daemon State Machine, UID-Verified Unix Socket IPC, Network Watch, and Install Scripts

**Files:**
- Create: `crates/pvpn-daemon/src/state.rs`
- Create: `crates/pvpn-daemon/src/ipc_server.rs`
- Create: `crates/pvpn-daemon/src/net_watch.rs`
- Create: `crates/pvpn-daemon/src/main.rs`
- Create: `scripts/com.privatevpn.daemon.plist.tmpl`
- Create: `scripts/install-daemon.sh`
- Create: `scripts/uninstall-daemon.sh`
- Create: `scripts/pvpn-recover.sh`
- Test: `crates/pvpn-daemon/tests/daemon_ipc_and_state.rs`

**Interfaces:**
- Consumes: `DaemonRequest`, `DaemonResponse`, `DaemonEvent`, `MAX_IPC_FRAME_BYTES` from Task 2; `PfKillSwitch`, `DnsManager`, `RouteManager` from Task 5; `WireGuardEngine`, `OpenVpnSupervisor` from Task 6
- Produces:
  - `DaemonController` handling all `DaemonRequest` variants under a single `tokio::sync::Mutex`
  - Unix socket server at `/var/run/pvpn/daemon.sock` authenticating client UID via `getpeereid()` against `/etc/pvpn/owner_uid`
  - `pvpn-daemon` binary + `install-daemon.sh`, `uninstall-daemon.sh`, `pvpn-recover.sh`

- [ ] **Step 1: Write failing tests covering Review Focus #2, #3, and #5**

Create `crates/pvpn-daemon/tests/daemon_ipc_and_state.rs`:
- `test_ipc_rejects_unauthorized_uid`: starts `ipc_server` configured with `allowed_uid = current_uid + 1`, connects from current process, asserts immediate disconnect with `PermissionDenied` before any JSON is handled.
- `test_ipc_rejects_oversized_frame_over_256kb`: sends 300 KB line without newline, asserts connection closed with `FrameTooLarge` error.
- `test_concurrent_connect_requests_serialize_without_orphan_tunnel`: fires 5 concurrent `ConnectWireGuard` / `ConnectOpenVpn` calls against mocked engines; asserts only 1 tunnel stays active at the end and every superseded tunnel received `stop()`.
- `test_atomic_switch_keeps_pf_killswitch_active_across_wg_to_ovpn`: connects mock WireGuard, switches to mock OpenVPN with kill switch enabled; asserts `pf` was NEVER disabled between tunnels and included both endpoints during the swap window.
- `test_startup_recovery_cleans_dirty_snapshot_and_pf_token`: seeds temp run dir with leftover `original_net.json` and `pf_token`, runs `DaemonController::recover_dirty_state()`, asserts DNS restored, `pf` anchor flushed, token released (T26).
- `test_net_watch_gateway_change_refreshes_endpoint_route_without_dropping_pf`: simulates gateway change `192.168.1.1 -> 172.20.10.1` on Wi-Fi switch or wake; asserts endpoint host route updated while `pf` kill switch stays uninterrupted (T27).
- `test_install_script_pf_anchor_injection_is_idempotent`: runs `pf.conf` patch logic twice against a temporary fixture and verifies `anchor "com.privatevpn.killswitch"` appears exactly once (T28).

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p pvpn-daemon --test daemon_ipc_and_state`
Expected: FAIL with missing `state`, `ipc_server`, `net_watch` modules.

- [ ] **Step 3: Implement daemon modules and shell scripts**

- Implement `state.rs` (single mutex state machine, atomic `Switching` flow, startup crash recovery, periodic 1 s stats broadcast).
- Implement `ipc_server.rs` (`UnixListener`, `getpeereid()` peer UID verification on macOS, `take(MAX_IPC_FRAME_BYTES as u64 + 1)` bounded reader).
- Implement `net_watch.rs` (watches `State:/Network/Global/IPv4` changes via `scutil` / `system-configuration` to refresh endpoint host routes after Wi-Fi switch or sleep/wake).
- Implement `main.rs` (runs dirty-state recovery on boot, installs `SIGTERM`/`SIGINT` handlers to disconnect and restore network cleanly).
- Author `scripts/install-daemon.sh` (verifies `brew --prefix openvpn`, builds/copies `pvpn-daemon` to `/usr/local/libexec/pvpn-daemon`, records `SUDO_USER` UID into `/etc/pvpn/owner_uid`, backs up `/etc/pf.conf` to `/etc/pf.conf.pvpn.bak`, appends `anchor "com.privatevpn.killswitch"`, installs and loads LaunchDaemon), `scripts/uninstall-daemon.sh`, and standalone `scripts/pvpn-recover.sh` (flushes `com.privatevpn.killswitch`, releases `pf_token`, restores DNS from `original_net.json` or DHCP `"Empty"`).

- [ ] **Step 4: Run tests and shellcheck/syntax verification**

Run: `cargo test -p pvpn-daemon && bash -n scripts/install-daemon.sh scripts/uninstall-daemon.sh scripts/pvpn-recover.sh`
Expected: PASS (all unit and integration tests pass; all scripts pass syntax check).

- [ ] **Step 5: Commit**

```bash
git add crates/pvpn-daemon/ scripts/
git commit -m "feat(daemon): add serialized state machine, UID-verified IPC, net watcher, and scripts"
```

---

### Task 8: Tauri v2 Backend, macOS Keychain Storage, and Menu Bar Tray (`apps/desktop/src-tauri`)

**Files:**
- Create: `apps/desktop/src-tauri/Cargo.toml`
- Create: `apps/desktop/src-tauri/tauri.conf.json`
- Create: `apps/desktop/src-tauri/src/keychain.rs`
- Create: `apps/desktop/src-tauri/src/daemon_client.rs`
- Create: `apps/desktop/src-tauri/src/tray.rs`
- Create: `apps/desktop/src-tauri/src/commands.rs`
- Create: `apps/desktop/src-tauri/src/lib.rs`
- Create: `apps/desktop/src-tauri/src/main.rs`
- Modify: `Cargo.toml` (add `apps/desktop/src-tauri`)
- Test: `apps/desktop/src-tauri/tests/daemon_client_and_keychain.rs`

**Interfaces:**
- Consumes: `pvpn-core` (all IPC, region, VPN Gate, and prober APIs)
- Produces: Tauri v2 invoke commands:
  - `get_status() -> ConnectionSnapshot`
  - `list_regions() -> RegionCatalogPayload` (8 regions, relays, cache age, backup providers)
  - `refresh_relays(probe_latency: bool) -> RegionCatalogPayload`
  - `connect_private_us(kill_switch: bool) -> ConnectionSnapshot`
  - `connect_region_fastest(region: Region, kill_switch: bool) -> ConnectionSnapshot`
  - `connect_relay(relay_id: String, kill_switch: bool) -> ConnectionSnapshot`
  - `disconnect() -> ConnectionSnapshot`
  - `set_kill_switch(enabled: bool) -> ConnectionSnapshot`
  - `save_oracle_us_config(endpoint_ip: String, port: u16, server_public_key: String, client_private_key: String) -> ()`
  - `run_diagnostics() -> DiagnosticsReport` (daemon reachable, `openvpn` installed, exit IP check, DNS server check)

- [ ] **Step 1: Write failing tests for daemon IPC client and Keychain wrapper**

Create `apps/desktop/src-tauri/tests/daemon_client_and_keychain.rs`:
- `test_daemon_client_connects_and_receives_status_over_unix_socket`: binds a mock `UnixListener` in tempdir, verifies `DaemonClient::send(DaemonRequest::Status)` returns typed `DaemonResponse::Status`.
- `test_save_oracle_config_never_writes_private_key_to_json_file`: saves non-secret config (`endpoint_ip`, `port`, `server_public_key`) via a mock `SecretStore` trait and verifies the on-disk JSON config file does not contain the private key string (T29).
- `test_daemon_client_returns_typed_unavailable_when_socket_missing`: points `DaemonClient` at a nonexistent socket path and asserts `Err(ClientError::DaemonUnavailable)` without panic (T29).

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p private-vpn-desktop --test daemon_client_and_keychain`
Expected: FAIL with missing crate/modules.

- [ ] **Step 3: Implement Tauri v2 Rust host**

- `keychain.rs`: `SecretStore` trait + `MacOsKeychainStore` using `keyring` (`service = "com.privatevpn.wireguard"`, `account = "oracle-us-private-key"`), plus non-secret JSON config at `~/Library/Application Support/private-vpn/oracle_us.json`.
- `daemon_client.rs`: Async Unix socket client with reconnect and event forwarder (`app.emit("pvpn://state", event)`).
- `tray.rs`: Tauri v2 `TrayIconBuilder` with status label, Quick Connect (Private US), 8-region submenu ("Fastest in <Region>"), Kill Switch toggle, Disconnect, Open Window, Quit.
- `commands.rs`: Implements all 10 Tauri commands listed under Interfaces; keeps `private_key` in memory strictly during `connect_private_us` IPC send.

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p private-vpn-desktop`
Expected: PASS (all backend unit/integration tests pass; `cargo check -p private-vpn-desktop` succeeds cleanly).

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml apps/desktop/src-tauri/
git commit -m "feat(desktop): add Tauri v2 backend, macOS Keychain secret store, and menu bar tray"
```

---

### Task 9: Lightweight Proton-Style Frontend UI and End-to-End macOS Verification (`apps/desktop/src`)

**Files:**
- Create: `apps/desktop/package.json`
- Create: `apps/desktop/vite.config.ts`
- Create: `apps/desktop/tsconfig.json`
- Create: `apps/desktop/tailwind.config.ts`
- Create: `apps/desktop/index.html`
- Create: `apps/desktop/src/types.ts`
- Create: `apps/desktop/src/components/StatusCard.tsx`
- Create: `apps/desktop/src/components/RegionList.tsx`
- Create: `apps/desktop/src/components/BackupAppsDrawer.tsx`
- Create: `apps/desktop/src/components/SettingsPanel.tsx`
- Create: `apps/desktop/src/App.tsx`
- Create: `apps/desktop/src/main.tsx`
- Test: `apps/desktop/src/__tests__/App.test.tsx`

**Interfaces:**
- Consumes: Tauri v2 commands and `pvpn://state` event stream from Task 8
- Produces: Complete macOS `.app` bundle via `pnpm tauri build`

- [ ] **Step 1: Scaffold Vite + TypeScript + React + Tailwind + Vitest config and write failing UI tests**

Create `apps/desktop/src/__tests__/App.test.tsx` (mocking `@tauri-apps/api/core` `invoke` and `@tauri-apps/api/event` `listen`):
- `renders_private_anchor_and_public_relay_trust_badges`: asserts green `PRIVATE ANCHOR` badge for Oracle US and amber `PUBLIC RELAY` badge when connected to a VPN Gate relay.
- `renders_all_eight_regions_and_handles_empty_region_gracefully`: feeds catalog with 0 relays in `MiddleEast` and `NewZealand`, asserts all 8 region headings render, empty regions show a clear unavailable message + link to Backup Free Apps drawer (Review Focus #4).
- `shows_stale_cache_banner_and_refresh_via_us_anchor_when_offline_cache_used`: asserts `from_cache: true` renders cache timestamp and "Refresh via Private US Anchor" button.
- `kill_switch_toggle_invokes_set_kill_switch_and_missing_daemon_shows_setup_banner`: toggles Kill Switch UI control (`invoke("set_kill_switch", { enabled: true })`) and verifies `DaemonUnavailable` renders the `install-daemon.sh` setup banner cleanly (T30).

- [ ] **Step 2: Run Vitest to verify failure**

Run: `cd apps/desktop && pnpm test -- --run`
Expected: FAIL because components do not exist yet.

- [ ] **Step 3: Implement UI components**

- `StatusCard.tsx`: Connection state, `PRIVATE ANCHOR` vs `PUBLIC RELAY` badge, exit IP, live rx/tx speed, session timer, Quick Connect / Disconnect, Kill Switch toggle.
- `RegionList.tsx`: 8 collapsible region rows (`Usa` pinned first with Private Oracle US Anchor at top), 1-click "Fastest" button per region, expandable relay table with measured ping (ms), speed (Mbps), sessions, and operator log policy.
- `BackupAppsDrawer.tsx`: Verified Windscribe Free (10 GB/mo: US, CA, UK, FR, DE, NL, CH, NO, RO, HK) and PrivadoVPN Free (10 GB/mo: US, CA, MX, AR, BR, UK, FR, DE, NL, CH) quick reference.
- `SettingsPanel.tsx`: Oracle US WireGuard config form (endpoint IP, UDP port 443, server public key, private key saved straight to Keychain), AdGuard Home link (`http://10.10.0.1:3000`, enabled only on Private US), daemon health check, DNS leak test button, and `scripts/pvpn-recover.sh` copyable command.

- [ ] **Step 4: Run frontend tests, TypeScript check, and full Rust + Tauri build**

Run: `cd apps/desktop && pnpm test -- --run && pnpm tsc --noEmit && cd ../.. && cargo test --workspace`
Expected: PASS (all Vitest tests, TypeScript check, and Cargo workspace tests green).

- [ ] **Step 5: Live macOS end-to-end verification checklist (run once Oracle US VM and Homebrew `openvpn` are ready)**

1. Install prerequisites: `brew install openvpn` and `sudo bash scripts/install-daemon.sh`.
2. Build release app: `cd apps/desktop && pnpm tauri build`.
3. Connect to Private US Anchor: verify `curl -4 https://ifconfig.me` returns Oracle US IP, `dig +short google.com` hits `10.10.0.1`, `http://10.10.0.1:3000` opens AdGuard Home UI, and an ad domain (e.g., `doubleclick.net`) resolves to `0.0.0.0`.
4. Switch directly to a VPN Gate relay (e.g., Europe or Asia Pacific) with Kill Switch ON: verify zero packets leak to ISP IP, `curl -6 --max-time 3 https://ifconfig.me` fails (IPv6 blocked), and DNS does not leak local ISP resolvers.
5. Kill switch crash test: `sudo kill -9 $(pgrep pvpn-daemon)`, confirm outbound traffic stays blocked, then run `sudo bash scripts/pvpn-recover.sh` and confirm normal internet and original DNS restore cleanly.
6. Footprint check: verify `ps -o rss,comm -p $(pgrep -f "pvpn-daemon|PrivateVPN")` stays near or below 60 MB combined RSS.

- [ ] **Step 6: Commit**

```bash
git add apps/desktop/
git commit -m "feat(desktop): add lightweight Proton-style UI, tests, and macOS build config"
```
