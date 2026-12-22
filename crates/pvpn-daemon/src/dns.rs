use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::net_exec::{write_file_atomic, CommandRunner, ExecError};
use crate::routes::parse_default_route;

/// Snapshot of the host's pre-VPN macOS network service, default gateway, and DNS servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginalNetworkState {
    pub service_name: String,
    pub default_gateway: IpAddr,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Error)]
pub enum DnsError {
    #[error("command execution error: {0}")]
    Exec(#[from] ExecError),
    #[error("command '{program}' failed (exit {status_code}): {stderr}")]
    CommandFailed {
        program: String,
        status_code: i32,
        stderr: String,
    },
    #[error("unable to determine default gateway or primary network service: {0}")]
    Discovery(String),
    #[error("I/O error accessing DNS snapshot: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid DNS snapshot JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Maps a BSD interface name (e.g., `en0`) to its macOS Network Service name (e.g., `Wi-Fi`)
/// from `networksetup -listallhardwareports` output.
pub fn parse_hardware_port_for_device(output: &str, device: &str) -> Option<String> {
    let mut current_port: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(port) = trimmed.strip_prefix("Hardware Port:") {
            current_port = Some(port.trim().to_string());
        } else if let Some(dev) = trimmed.strip_prefix("Device:") {
            if dev.trim() == device {
                return current_port.clone();
            }
        }
    }
    None
}

/// Parses `networksetup -getdnsservers <service>` output.
/// Returns an empty vector when macOS reports DHCP-assigned default ("There aren't any DNS Servers set...").
pub fn parse_dns_servers_output(output: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("There aren't any DNS Servers") {
            continue;
        }
        if trimmed.parse::<IpAddr>().is_ok() {
            servers.push(trimmed.to_string());
        }
    }
    servers
}

/// Manages macOS DNS snapshot, override, and crash-safe restoration via `networksetup`.
#[derive(Clone)]
pub struct DnsManager {
    runner: Arc<dyn CommandRunner>,
}

impl DnsManager {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }

    /// Discovers the primary active macOS network service and default gateway.
    pub fn discover_primary_service(&self) -> Result<(String, IpAddr), DnsError> {
        let route_out = self.runner.run("route", &["-n", "get", "default"], None)?;
        if !route_out.success() {
            return Err(DnsError::CommandFailed {
                program: "route".to_string(),
                status_code: route_out.status_code,
                stderr: route_out.stderr,
            });
        }

        let (gateway, iface) = parse_default_route(&route_out.stdout).ok_or_else(|| {
            DnsError::Discovery(format!(
                "could not parse gateway/interface from route output: {}",
                route_out.stdout.trim()
            ))
        })?;

        let hw_out = self
            .runner
            .run("networksetup", &["-listallhardwareports"], None)?;
        if !hw_out.success() {
            return Err(DnsError::CommandFailed {
                program: "networksetup".to_string(),
                status_code: hw_out.status_code,
                stderr: hw_out.stderr,
            });
        }

        let service_name = parse_hardware_port_for_device(&hw_out.stdout, &iface).ok_or_else(
            || DnsError::Discovery(format!("no hardware port matched device '{iface}'")),
        )?;

        Ok((service_name, gateway))
    }

    /// Snapshots the host's original DNS configuration atomically to `snapshot_path`
    /// (preserving any existing snapshot during live tunnel switches) and applies `dns_servers`.
    pub fn snapshot_and_apply(
        &self,
        dns_servers: &[IpAddr],
        snapshot_path: &Path,
    ) -> Result<OriginalNetworkState, DnsError> {
        let snapshot = if snapshot_path.exists() {
            let raw = std::fs::read_to_string(snapshot_path)?;
            serde_json::from_str::<OriginalNetworkState>(&raw)?
        } else {
            let (service_name, default_gateway) = self.discover_primary_service()?;
            let get_dns = self
                .runner
                .run("networksetup", &["-getdnsservers", &service_name], None)?;
            if !get_dns.success() {
                return Err(DnsError::CommandFailed {
                    program: "networksetup".to_string(),
                    status_code: get_dns.status_code,
                    stderr: get_dns.stderr,
                });
            }

            let original_dns = parse_dns_servers_output(&get_dns.stdout);
            let state = OriginalNetworkState {
                service_name,
                default_gateway,
                dns_servers: original_dns,
            };

            let json = serde_json::to_vec_pretty(&state)?;
            write_file_atomic(snapshot_path, &json)?;
            state
        };

        let dns_strings: Vec<String> = if dns_servers.is_empty() {
            vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()]
        } else {
            dns_servers.iter().map(|ip| ip.to_string()).collect()
        };

        let mut args: Vec<&str> = Vec::with_capacity(2 + dns_strings.len());
        args.push("-setdnsservers");
        args.push(&snapshot.service_name);
        for s in &dns_strings {
            args.push(s.as_str());
        }

        let set_out = self.runner.run("networksetup", &args, None)?;
        if !set_out.success() {
            return Err(DnsError::CommandFailed {
                program: "networksetup".to_string(),
                status_code: set_out.status_code,
                stderr: set_out.stderr,
            });
        }

        Ok(snapshot)
    }

    /// Restores macOS DNS servers from `snapshot_path` and removes the snapshot file.
    /// Returns `Ok(true)` if a snapshot existed and was restored, or `Ok(false)` if none existed.
    pub fn restore_from_snapshot(&self, snapshot_path: &Path) -> Result<bool, DnsError> {
        if !snapshot_path.exists() {
            return Ok(false);
        }

        let raw = std::fs::read_to_string(snapshot_path)?;
        let snapshot: OriginalNetworkState = serde_json::from_str(&raw)?;

        let mut args: Vec<&str> = Vec::new();
        args.push("-setdnsservers");
        args.push(&snapshot.service_name);
        if snapshot.dns_servers.is_empty() {
            args.push("Empty");
        } else {
            for s in &snapshot.dns_servers {
                args.push(s.as_str());
            }
        }

        let set_out = self.runner.run("networksetup", &args, None)?;
        if !set_out.success() {
            return Err(DnsError::CommandFailed {
                program: "networksetup".to_string(),
                status_code: set_out.status_code,
                stderr: set_out.stderr,
            });
        }

        let _ = std::fs::remove_file(snapshot_path);
        Ok(true)
    }
}
