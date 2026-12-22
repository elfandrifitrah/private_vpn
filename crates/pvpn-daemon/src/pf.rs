use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use pvpn_core::TransportProto;
use thiserror::Error;

use crate::net_exec::{write_file_atomic, CommandRunner, ExecError};

/// macOS `pf` anchor name registered in `/etc/pf.conf`.
pub const PF_ANCHOR_NAME: &str = "com.privatevpn.killswitch";

/// Declarative specification for rendering the `com.privatevpn.killswitch` `pf` anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfRuleSpec {
    pub tun_iface: Option<String>,
    pub allowed_endpoints: Vec<(IpAddr, u16, TransportProto)>,
    pub block_ipv6: bool,
}

#[derive(Debug, Error)]
pub enum PfError {
    #[error("pfctl command execution error: {0}")]
    Exec(#[from] ExecError),
    #[error("pfctl failed (exit {status_code}): {stderr}")]
    PfctlFailed { status_code: i32, stderr: String },
    #[error("failed to parse pfctl -E reference token from output: {0}")]
    MissingToken(String),
    #[error("I/O error accessing pf token file: {0}")]
    Io(#[from] std::io::Error),
}

/// Renders macOS `pf` anchor rules matching the security invariants:
/// 1. Permit loopback (`lo0`).
/// 2. Permit all traffic over the active VPN `utunN` interface (when present).
/// 3. Block all remaining outbound port 53 (UDP/TCP) to prevent non-tunnel DNS leaks (including LAN router DNS).
/// 4. Permit DHCP (UDP 67/68) and RFC1918 LAN subnets.
/// 5. Permit IPv6 link-local (`fe80::/10`).
/// 6. Permit each allowed VPN server endpoint `(ip, port, proto)` (supports dual endpoints during atomic switching).
/// 7. Block all other outbound IPv6 when `block_ipv6` is true.
/// 8. Block all remaining outbound traffic by default.
pub fn render_pf_anchor_rules(spec: &PfRuleSpec) -> String {
    let mut rules = String::new();
    rules.push_str("# Managed by pvpn-daemon (anchor: com.privatevpn.killswitch)\n");

    // 1. Loopback
    rules.push_str("pass quick on lo0 all\n");

    // 2. Active VPN tunnel interface (allows tunnel DNS + all tunneled traffic)
    if let Some(ref iface) = spec.tun_iface {
        let clean_iface = iface.trim();
        if !clean_iface.is_empty()
            && clean_iface
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            rules.push_str(&format!("pass quick on {clean_iface} all\n"));
        }
    }

    // 3. Block non-tunnel outbound DNS (UDP and TCP port 53)
    rules.push_str("block drop out quick proto { udp, tcp } from any to any port 53\n");

    // 4. DHCP (UDP 67/68) and RFC1918 local LAN
    rules.push_str("pass out quick inet proto udp from any port 68 to any port 67 keep state\n");
    rules.push_str("pass in quick inet proto udp from any port 67 to any port 68 keep state\n");
    rules.push_str("pass out quick inet from any to 10.0.0.0/8 keep state\n");
    rules.push_str("pass out quick inet from any to 172.16.0.0/12 keep state\n");
    rules.push_str("pass out quick inet from any to 192.168.0.0/16 keep state\n");
    rules.push_str("pass in quick inet from 10.0.0.0/8 to any keep state\n");
    rules.push_str("pass in quick inet from 172.16.0.0/12 to any keep state\n");
    rules.push_str("pass in quick inet from 192.168.0.0/16 to any keep state\n");

    // 5. Link-local IPv6 (always permitted before global IPv6 drop)
    rules.push_str("pass quick inet6 from fe80::/10 to fe80::/10\n");

    // 6. Explicitly allowlisted VPN server endpoints
    for (ip, port, proto) in &spec.allowed_endpoints {
        let family = match ip {
            IpAddr::V4(_) => "inet",
            IpAddr::V6(_) => "inet6",
        };
        rules.push_str(&format!(
            "pass out quick {family} proto {} from any to {ip} port {port} keep state\n",
            proto.as_str()
        ));
    }

    // 7. Block non-link-local IPv6 when tunneling IPv4-only
    if spec.block_ipv6 {
        rules.push_str("block drop out quick inet6 all\n");
    }

    // 8. Default drop all remaining outbound traffic
    rules.push_str("block drop out quick all\n");

    rules
}

/// Parses the numeric reference token from `pfctl -E` output (e.g. `Token : 123456789`).
pub fn parse_pf_enable_token(stdout: &str, stderr: &str) -> Option<String> {
    for text in [stderr, stdout] {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("Token") {
                if let Some(after_colon) = rest.trim_start().strip_prefix(':') {
                    let token = after_colon.trim();
                    if !token.is_empty() && token.chars().all(|c| c.is_ascii_digit()) {
                        return Some(token.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Manages macOS `pf` kill switch anchor rules and reference-counted `pfctl -E` / `-X` tokens.
#[derive(Clone)]
pub struct PfKillSwitch {
    runner: Arc<dyn CommandRunner>,
}

impl PfKillSwitch {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }

    /// Atomically loads the rendered anchor rules via `pfctl -a com.privatevpn.killswitch -f -`
    /// and ensures a reference-counted `pfctl -E` token is held and persisted to `token_path`.
    pub fn enable_or_update(&self, spec: &PfRuleSpec, token_path: &Path) -> Result<(), PfError> {
        let rules = render_pf_anchor_rules(spec);
        let load_out = self
            .runner
            .run("pfctl", &["-a", PF_ANCHOR_NAME, "-f", "-"], Some(&rules))?;
        if !load_out.success() {
            return Err(PfError::PfctlFailed {
                status_code: load_out.status_code,
                stderr: load_out.stderr,
            });
        }

        let has_existing_token = token_path.exists()
            && std::fs::read_to_string(token_path)
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);

        if !has_existing_token {
            let enable_out = self.runner.run("pfctl", &["-E"], None)?;
            if !enable_out.success() {
                return Err(PfError::PfctlFailed {
                    status_code: enable_out.status_code,
                    stderr: enable_out.stderr,
                });
            }
            let token = parse_pf_enable_token(&enable_out.stdout, &enable_out.stderr).ok_or_else(
                || {
                    PfError::MissingToken(format!(
                        "stdout='{}' stderr='{}'",
                        enable_out.stdout.trim(),
                        enable_out.stderr.trim()
                    ))
                },
            )?;
            write_file_atomic(token_path, format!("{token}\n").as_bytes())?;
        }

        Ok(())
    }

    /// Flushes `com.privatevpn.killswitch`, releases any persisted `pfctl -E` token via `pfctl -X`,
    /// and deletes `token_path`.
    pub fn disable(&self, token_path: &Path) -> Result<(), PfError> {
        let flush_out = self
            .runner
            .run("pfctl", &["-a", PF_ANCHOR_NAME, "-F", "all"], None)?;
        if !flush_out.success() {
            return Err(PfError::PfctlFailed {
                status_code: flush_out.status_code,
                stderr: flush_out.stderr,
            });
        }

        if token_path.exists() {
            let token = std::fs::read_to_string(token_path)?;
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                let release_out = self.runner.run("pfctl", &["-X", trimmed], None)?;
                if !release_out.success() {
                    return Err(PfError::PfctlFailed {
                        status_code: release_out.status_code,
                        stderr: release_out.stderr,
                    });
                }
            }
            let _ = std::fs::remove_file(token_path);
        }

        Ok(())
    }
}
