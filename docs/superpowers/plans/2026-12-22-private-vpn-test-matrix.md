# Private macOS VPN Test Case and Edge-Case Matrix

Date: 2026-12-22
Plan: `docs/superpowers/plans/2026-12-22-private-vpn-plan.md`
Spec: `docs/superpowers/specs/2026-12-22-private-vpn-design.md`

## 1. Automated Unit and Integration Test Matrix

| ID | Task | Area | Test Case / Edge Case | Input or Condition | Expected Result |
|----|------|------|-----------------------|--------------------|-----------------|
| T01 | 1 | Infra | `cloud-init.yaml` security invariants | Static YAML + shell check | Valid YAML; `wg0` UDP 443 (`10.10.0.1/24`); AdGuard bound only to `10.10.0.1:53` and `10.10.0.1:3000`; `ufw` public allows only `22/tcp` and `443/udp`; SSH password auth disabled |
| T02 | 2 | Regions | Exact 8-region ISO-3166 mapping | `US`, `CA`, `MX`, `DE`, `AE`, `BR`, `SG`, `AU`, `NZ`, lowercase `jp`, unknown `ZZ` | Deterministic match to each of 8 regions; lowercase normalized; unknown returns `None` |
| T03 | 2 | IPC | Secret redaction in logs and debug output | `format!("{:?}", WireGuardConnectConfig)` | Private key replaced with `[REDACTED]`; round-trip JSON serde preserves exact fields |
| T04 | 2 | Backups | Vetted backup provider list | Call `vetted_backup_providers()` | Contains Windscribe Free and PrivadoVPN Free; excludes P2P apps such as Urban VPN |
| T05 | 3 | Sanitizer | Reject shell/script injection in `.ovpn` | `.ovpn` with `script-security 2`, `up "/bin/sh -c id"`, `plugin evil.so`, `setenv`, `tls-verify`, `route-up`, `management`, path-based `auth-user-pass` | All unsafe directives stripped; `script-security 0` and daemon auth file appended |
| T06 | 3 | Sanitizer | Case-insensitive, CRLF, and comment bypasses | Uppercase `SCRIPT-SECURITY 2`, `UP /tmp/x`, `\r\n` line endings, `#` / `;` comments, multiple `remote` lines | All uppercase/CRLF unsafe lines stripped; only single pinned `remote <csv_ip> <port>` remains |
| T07 | 3 | Sanitizer | Missing required crypto or invalid remote | `.ovpn` missing `<ca>` block, bad port `0`, or invalid IP | Returns `Err(SanitizeError::MissingCa)` or `Err(SanitizeError::MissingRemote)` |
| T08 | 3 | VPN Gate | CSV comments, malformed rows, duplicate IPs | `*vpn_servers`, `#HostName`, valid JP/AE rows, truncated Base64 row, invalid IP row, duplicate IP | Valid rows parsed cleanly; malformed rows skipped without panic; duplicates deduplicated by highest score |
| T09 | 3 | Cache | ISP blocks `vpngate.net` directly | Unreachable URL (`http://127.0.0.1:1`) with existing `relays_cache.json` | Returns cached catalog with `from_cache = true` and original `fetched_at_unix` |
| T10 | 3 | Cache | Corrupt or truncated cache file on disk | Invalid JSON in `relays_cache.json` during offline fallback | Returns typed `CatalogError::CacheCorrupt` (no panic) and resets bad cache cleanly on next live fetch |
| T11 | 4 | Prober | Bounded TCP latency probe | Local `TcpListener` + closed port, 300 ms timeout, concurrency cap | Open listener gets `Some(ms)`; closed/hung port gets `None`; concurrency never exceeds semaphore cap |
| T12 | 4 | Selector | Private anchor priority and tie-breaking | `Region::Usa` with `private_us_configured = true`; `Region::Europe` with ties; empty `Region::MiddleEast` | `Usa` always picks `PrivateUsAnchor`; Europe sorts by measured ping then speed then score; empty region returns `None` |
| T13 | 5 | `pf` | Kill switch ruleset and atomic dual-endpoint swap | Active `utun4`, two endpoints (WG UDP 443 + OVPN TCP 1195), `block_ipv6 = true` | Allows `lo0`, RFC1918 LAN, DHCP 67/68, both endpoints, `utun4`; drops non-tunnel port 53, non-link-local IPv6, and remaining outbound IPv4 |
| T14 | 5 | `pf` | Token-based enable and non-destructive disable | `pfctl -E` returns `Token : 123456789` | Token written atomically to `pf_token`; disable flushes only `com.privatevpn.killswitch` and calls `pfctl -X 123456789` without globally disabling `pf` |
| T15 | 5 | DNS | Static DNS vs DHCP `"Empty"` restore | Service with `192.168.1.1` AND service returning `"There aren't any DNS Servers set on Wi-Fi."` | Static DNS restored verbatim; DHCP-default service restored via `networksetup -setdnsservers <svc> Empty` |
| T16 | 5 | DNS | Multi-interface primary service selection | Active `Wi-Fi` plus `USB 10/100/1000 LAN` with primary route on Ethernet | Snapshots and restores the interface matching the current default route, not hardcoded `Wi-Fi` |
| T17 | 5 | Routes | WireGuard `utun` IP and split-default routes | `utun5`, endpoint `198.51.100.5`, gateway `192.168.1.1` | Runs `ifconfig utun5 10.10.0.2 10.10.0.1 up`, endpoint host route, `0.0.0.0/1`, `128.0.0.0/1`; teardown deletes in reverse order |
| T18 | 6 | WireGuard | Key validation and zeroization | Bad base64 key, wrong length (<32 bytes), valid 32-byte key | Rejects malformed keys before allocating `utun`; private key zeroized on drop |
| T19 | 6 | WireGuard | Stale handshake detection | No WireGuard handshake reply after 180 s (e.g., server reboot or UDP 443 blocked) | Emits `ConnectionState::Degraded` / reconnect warning rather than showing green healthy status |
| T20 | 6 | OpenVPN | Log parser for `utun` allocation and auth errors | `"Opened utun device utun6"`, `"Initialization Sequence Completed"`, `"AUTH_FAILED"`, `"TLS Error"` | Maps each line accurately to `OpenedUtun("utun6")`, `Connected`, or `FatalError` |
| T21 | 6 | OpenVPN | `0600` temp files, connect timeout, mid-session crash | Mock binary hanging >25 s; mock binary exiting non-zero mid-session; missing Homebrew binary | Temp files `0600` removed on exit; timeout sends `SIGTERM` then `SIGKILL` after 3 s; mid-session crash emits `Error` while keeping `pf` kill switch active; missing binary returns `OpenVpnNotInstalled` |
| T22 | 7 | IPC | Unauthorized UID rejection | Peer UID differs from `/etc/pvpn/owner_uid` | Socket closed immediately with `PermissionDenied` before reading JSON |
| T23 | 7 | IPC | Oversized frame defense | 300 KB line exceeding `MAX_IPC_FRAME_BYTES` (256 KB) | Rejected with `FrameTooLarge` and connection dropped without OOM |
| T24 | 7 | State | Rapid concurrent connect/switch serialization | 5 simultaneous `ConnectWireGuard` / `ConnectOpenVpn` calls | Serialized under single lock; exactly 1 active tunnel at end; every replaced tunnel receives `stop()` |
| T25 | 7 | State | Atomic `WireGuard <-> OpenVPN` kill switch continuity | Switch active tunnel with Kill Switch ON | `pf` never disabled during switch; new endpoint added to `pf` before old tunnel teardown |
| T26 | 7 | Recovery | Startup rollback after prior `SIGKILL` crash | Seeded leftover `original_net.json` and `pf_token` on boot | Startup recovery restores DNS, flushes `com.privatevpn.killswitch`, releases token, removes dirty files |
| T27 | 7 | NetWatch | Wi-Fi switch and sleep/wake gateway change | Gateway event changes `192.168.1.1` -> `172.20.10.1` | Updates endpoint host route to new gateway without dropping active `pf` rules; reconnects stalled OpenVPN socket |
| T28 | 7 | Scripts | Idempotent install and clean uninstall | Run `install-daemon.sh` twice against temp `pf.conf` fixture | Anchor line appears once (no duplicate entries); `uninstall-daemon.sh` restores original `pf.conf` |
| T29 | 8 | Desktop | Keychain secrecy and missing-daemon handling | Save Oracle config via mock `SecretStore`; start client when `daemon.sock` absent | On-disk JSON never contains private key; missing socket returns typed `DaemonUnavailable` error without panic |
| T30 | 9 | UI | Trust badges, empty regions, stale cache, tray sync | Render Private Anchor vs Public Relay; 0 relays in `MiddleEast`/`NewZealand`; `from_cache = true`; daemon not running | Correct green/amber trust badges; empty regions show Backup Free Apps shortcut; stale banner offers "Refresh via Private US Anchor"; missing daemon shows install instructions |

## 2. Live macOS End-to-End Verification Checklist (Manual Gate Before Release)

1. **Private US Anchor + AdGuard Home (Oracle Cloud):**
   - Connect to Private US Anchor.
   - Verify `curl -4 https://ifconfig.me` equals the Oracle US public IP.
   - Verify `scutil --dns` lists `10.10.0.1` as primary resolver.
   - Verify `dig +short doubleclick.net @10.10.0.1` returns `0.0.0.0` and `http://10.10.0.1:3000` loads AdGuard Home.
   - From outside the VPN (mobile hotspot without VPN), verify `nc -zvu <oracle_ip> 53` and `nc -zv <oracle_ip> 3000` time out (not publicly exposed).
2. **Direct Switch Under Kill Switch (`USA -> Europe / Asia Pacific`):**
   - Enable Kill Switch, run a continuous ping/HTTP loop in a second terminal, and switch from Oracle US WireGuard to a VPN Gate relay.
   - Confirm zero packets escape via your local Indonesian ISP IP during the transition.
3. **IPv6 and DNS Leak Checks:**
   - While connected to either WireGuard or VPN Gate, verify `curl -6 --max-time 3 https://ifconfig.me` fails (IPv6 blocked) and an external DNS leak test shows only your VPN DNS (never IndiHome/Telkomsel/local ISP resolvers).
4. **Wi-Fi Switch and Mac Sleep/Wake:**
   - While connected, switch from home Wi-Fi to phone hotspot (and test lid-close sleep for 2 minutes).
   - Confirm route recovers automatically without traffic leaking or requiring manual terminal fixes.
5. **Kill Switch Crash and Recovery (`SIGKILL`):**
   - With Kill Switch ON, run `sudo kill -9 $(pgrep pvpn-daemon)`.
   - Confirm outbound internet stays blocked (no silent leak).
   - Run `sudo bash scripts/pvpn-recover.sh` and confirm normal internet and original DNS return immediately.
6. **Memory and CPU Footprint Check:**
   - Measure `ps -o rss,pcpu,comm -p $(pgrep -f "pvpn-daemon|PrivateVPN")` during idle and a 50 MB download.
   - Confirm combined RSS stays near or below 60 MB and does not climb across 10 consecutive region switches.
