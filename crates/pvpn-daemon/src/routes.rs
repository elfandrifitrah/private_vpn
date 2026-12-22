use std::net::IpAddr;
use std::sync::Arc;

use thiserror::Error;

use crate::net_exec::{CommandRunner, ExecError};

#[derive(Debug, Error)]
pub enum RouteError {
    #[error("command execution error: {0}")]
    Exec(#[from] ExecError),
    #[error("command '{program}' failed (exit {status_code}): {stderr}")]
    CommandFailed {
        program: String,
        status_code: i32,
        stderr: String,
    },
    #[error("unable to parse default gateway from route output: {0}")]
    ParseDefaultRoute(String),
}

/// Parses `route -n get default` output into `(gateway_ip, interface_name)`.
pub fn parse_default_route(output: &str) -> Option<(IpAddr, String)> {
    let mut gateway: Option<IpAddr> = None;
    let mut interface: Option<String> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                gateway = Some(ip);
            }
        } else if let Some(rest) = trimmed.strip_prefix("interface:") {
            let iface = rest.trim();
            if !iface.is_empty() {
                interface = Some(iface.to_string());
            }
        }
    }

    match (gateway, interface) {
        (Some(gw), Some(iface)) => Some((gw, iface)),
        _ => None,
    }
}

/// Manages macOS interface addresses and split-default routing for WireGuard `utun` tunnels.
#[derive(Clone)]
pub struct RouteManager {
    runner: Arc<dyn CommandRunner>,
}

impl RouteManager {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }

    /// Discovers the current default IPv4 gateway and BSD interface via `route -n get default`.
    pub fn discover_default_gateway(&self) -> Result<(IpAddr, String), RouteError> {
        let out = self.runner.run("route", &["-n", "get", "default"], None)?;
        if !out.success() {
            return Err(RouteError::CommandFailed {
                program: "route".to_string(),
                status_code: out.status_code,
                stderr: out.stderr,
            });
        }
        parse_default_route(&out.stdout)
            .ok_or_else(|| RouteError::ParseDefaultRoute(out.stdout.trim().to_string()))
    }

    /// Configures `utun_iface` address, pins the VPN endpoint host route via `physical_gateway`,
    /// and installs split-default routes (`0.0.0.0/1` and `128.0.0.0/1`) through `utun_iface`.
    pub fn apply_wireguard_routes(
        &self,
        utun_iface: &str,
        client_ip: IpAddr,
        server_ip: IpAddr,
        endpoint_ip: IpAddr,
        physical_gateway: IpAddr,
        mtu: Option<u16>,
    ) -> Result<(), RouteError> {
        let client_str = client_ip.to_string();
        let server_str = server_ip.to_string();
        let endpoint_str = endpoint_ip.to_string();
        let gw_str = physical_gateway.to_string();
        let mtu_str = mtu.map(|m| m.to_string());

        let mut ifconfig_args = vec![utun_iface, "inet", &client_str, &server_str];
        if let Some(ref m) = mtu_str {
            ifconfig_args.push("mtu");
            ifconfig_args.push(m.as_str());
        }
        ifconfig_args.push("up");

        self.run_checked("ifconfig", &ifconfig_args)?;
        self.run_checked("route", &["-n", "add", "-host", &endpoint_str, &gw_str])?;
        self.run_checked("route", &["-n", "add", "-net", "0.0.0.0/1", "-interface", utun_iface])?;
        self.run_checked(
            "route",
            &["-n", "add", "-net", "128.0.0.0/1", "-interface", utun_iface],
        )?;

        Ok(())
    }

    /// Tears down WireGuard split-default routes, endpoint host route, and brings `utun_iface` down
    /// in reverse order of setup.
    pub fn restore_wireguard_routes(
        &self,
        utun_iface: &str,
        endpoint_ip: IpAddr,
    ) -> Result<(), RouteError> {
        let endpoint_str = endpoint_ip.to_string();
        self.run_checked(
            "route",
            &["-n", "delete", "-net", "128.0.0.0/1", "-interface", utun_iface],
        )?;
        self.run_checked(
            "route",
            &["-n", "delete", "-net", "0.0.0.0/1", "-interface", utun_iface],
        )?;
        self.run_checked("route", &["-n", "delete", "-host", &endpoint_str])?;
        self.run_checked("ifconfig", &[utun_iface, "down"])?;
        Ok(())
    }

    /// Refreshes the pinned endpoint host route after a Wi-Fi switch or wake event.
    pub fn refresh_endpoint_host_route(
        &self,
        endpoint_ip: IpAddr,
        new_gateway: IpAddr,
    ) -> Result<(), RouteError> {
        let endpoint_str = endpoint_ip.to_string();
        let gw_str = new_gateway.to_string();
        let change = self
            .runner
            .run("route", &["-n", "change", "-host", &endpoint_str, &gw_str], None)?;
        if change.success() {
            return Ok(());
        }
        self.run_checked("route", &["-n", "add", "-host", &endpoint_str, &gw_str])
    }

    fn run_checked(&self, program: &str, args: &[&str]) -> Result<(), RouteError> {
        let out = self.runner.run(program, args, None)?;
        if !out.success() {
            return Err(RouteError::CommandFailed {
                program: program.to_string(),
                status_code: out.status_code,
                stderr: out.stderr,
            });
        }
        Ok(())
    }
}
