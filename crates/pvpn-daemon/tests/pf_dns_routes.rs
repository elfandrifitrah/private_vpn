use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use pvpn_core::TransportProto;
use pvpn_daemon::dns::{DnsManager, OriginalNetworkState};
use pvpn_daemon::net_exec::{CommandOutput, CommandRunner, ExecError};
use pvpn_daemon::pf::{render_pf_anchor_rules, PfKillSwitch, PfRuleSpec, PF_ANCHOR_NAME};
use pvpn_daemon::routes::RouteManager;
use tempfile::tempdir;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedCall {
    program: String,
    args: Vec<String>,
    stdin: Option<String>,
}

struct MockCommandRunner {
    calls: Mutex<Vec<RecordedCall>>,
    responses: Mutex<VecDeque<Result<CommandOutput, ExecError>>>,
}

impl MockCommandRunner {
    fn new(responses: Vec<Result<CommandOutput, ExecError>>) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            responses: Mutex::new(VecDeque::from(responses)),
        })
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().unwrap().clone()
    }
}

fn ok_out(stdout: &str, stderr: &str) -> Result<CommandOutput, ExecError> {
    Ok(CommandOutput {
        status_code: 0,
        stdout: stdout.to_string(),
        stderr: stderr.to_string(),
    })
}

impl CommandRunner for MockCommandRunner {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin: Option<&str>,
    ) -> Result<CommandOutput, ExecError> {
        self.calls.lock().unwrap().push(RecordedCall {
            program: program.to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
            stdin: stdin.map(|s| s.to_string()),
        });
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| ok_out("", ""))
    }
}

#[test]
fn test_pf_rules_block_non_tunnel_dns_and_ipv6_and_allow_dual_endpoints_during_switch() {
    let spec = PfRuleSpec {
        tun_iface: Some("utun4".to_string()),
        allowed_endpoints: vec![
            (
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                443,
                TransportProto::Udp,
            ),
            (
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 25)),
                1195,
                TransportProto::Tcp,
            ),
        ],
        block_ipv6: true,
    };

    let rules = render_pf_anchor_rules(&spec);

    // Loopback, RFC1918 LAN, DHCP 67/68, both endpoints, and active utun4 allowed
    assert!(rules.contains("pass quick on lo0 all"), "missing lo0 allow:\n{rules}");
    assert!(rules.contains("10.0.0.0/8"), "missing 10/8 LAN:\n{rules}");
    assert!(rules.contains("172.16.0.0/12"), "missing 172.16/12 LAN:\n{rules}");
    assert!(rules.contains("192.168.0.0/16"), "missing 192.168/16 LAN:\n{rules}");
    assert!(rules.contains("port 67") && rules.contains("port 68"), "missing DHCP:\n{rules}");
    assert!(
        rules.contains("proto udp") && rules.contains("198.51.100.10") && rules.contains("port 443"),
        "missing old US WireGuard endpoint:\n{rules}"
    );
    assert!(
        rules.contains("proto tcp") && rules.contains("203.0.113.25") && rules.contains("port 1195"),
        "missing new JP OpenVPN endpoint:\n{rules}"
    );
    assert!(rules.contains("pass quick on utun4 all"), "missing utun4 allow:\n{rules}");

    // Link-local IPv6 allowed before blocking outbound inet6 all
    let link_local_pos = rules.find("fe80::/10").expect("missing fe80::/10");
    let block_ipv6_pos = rules
        .find("block drop out quick inet6 all")
        .expect("missing ipv6 block");
    assert!(
        link_local_pos < block_ipv6_pos,
        "fe80::/10 must appear before block drop out quick inet6 all"
    );

    // Non-tunnel port 53 blocked after utun4 allow
    let utun_pos = rules.find("pass quick on utun4 all").unwrap();
    let dns_block_pos = rules.find("port 53").expect("missing port 53 block");
    assert!(
        utun_pos < dns_block_pos,
        "utun4 allow must precede non-tunnel port 53 block"
    );

    // Default drop outbound
    assert!(
        rules.contains("block drop out quick all"),
        "missing default outbound drop:\n{rules}"
    );
}

#[test]
fn test_pf_token_enable_and_release() {
    let dir = tempdir().unwrap();
    let token_path = dir.path().join("pf_token");

    let runner = MockCommandRunner::new(vec![
        // pfctl -a com.privatevpn.killswitch -f -
        ok_out("", ""),
        // pfctl -E
        ok_out("", "pf enabled\nToken : 123456789\n"),
        // pfctl -a com.privatevpn.killswitch -F all
        ok_out("", ""),
        // pfctl -X 123456789
        ok_out("", "Token 123456789 released\n"),
    ]);

    let ks = PfKillSwitch::new(runner.clone());
    let spec = PfRuleSpec {
        tun_iface: Some("utun3".to_string()),
        allowed_endpoints: vec![(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            443,
            TransportProto::Udp,
        )],
        block_ipv6: true,
    };

    ks.enable_or_update(&spec, &token_path).unwrap();
    assert_eq!(std::fs::read_to_string(&token_path).unwrap().trim(), "123456789");

    ks.disable(&token_path).unwrap();
    assert!(!token_path.exists(), "pf_token should be removed on disable");

    let calls = runner.calls();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0].program, "pfctl");
    assert_eq!(calls[0].args, vec!["-a", PF_ANCHOR_NAME, "-f", "-"]);
    assert!(calls[0].stdin.as_deref().unwrap().contains("utun3"));

    assert_eq!(calls[1].program, "pfctl");
    assert_eq!(calls[1].args, vec!["-E"]);

    assert_eq!(calls[2].program, "pfctl");
    assert_eq!(calls[2].args, vec!["-a", PF_ANCHOR_NAME, "-F", "all"]);

    assert_eq!(calls[3].program, "pfctl");
    assert_eq!(calls[3].args, vec!["-X", "123456789"]);
}

#[test]
fn test_dns_snapshot_persists_and_recovers_after_crash() {
    let dir = tempdir().unwrap();
    let snapshot_path = dir.path().join("original_net.json");

    let runner = MockCommandRunner::new(vec![
        // route -n get default
        ok_out(
            "   route to: default\n  gateway: 192.168.1.1\n  interface: en0\n",
            "",
        ),
        // networksetup -listallhardwareports
        ok_out(
            "Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: aa:bb:cc:dd:ee:ff\n",
            "",
        ),
        // networksetup -getdnsservers Wi-Fi
        ok_out("192.168.1.1\n", ""),
        // networksetup -setdnsservers Wi-Fi 10.10.0.1
        ok_out("", ""),
        // restore: networksetup -setdnsservers Wi-Fi 192.168.1.1
        ok_out("", ""),
    ]);

    let dns = DnsManager::new(runner.clone());
    let snap = dns
        .snapshot_and_apply(&[IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1))], &snapshot_path)
        .unwrap();

    assert_eq!(snap.service_name, "Wi-Fi");
    assert_eq!(snap.default_gateway, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
    assert_eq!(snap.dns_servers, vec!["192.168.1.1".to_string()]);
    assert!(snapshot_path.exists());

    // Simulate crash recovery reading from disk
    let restored = dns.restore_from_snapshot(&snapshot_path).unwrap();
    assert!(restored);
    assert!(!snapshot_path.exists());

    let calls = runner.calls();
    assert_eq!(
        calls[3].args,
        vec!["-setdnsservers", "Wi-Fi", "10.10.0.1"]
    );
    assert_eq!(
        calls[4].args,
        vec!["-setdnsservers", "Wi-Fi", "192.168.1.1"]
    );

    // Also verify DHCP default ("Empty") restore when networksetup returns "There aren't any DNS Servers..."
    let dhcp_runner = MockCommandRunner::new(vec![
        ok_out("   route to: default\n  gateway: 192.168.1.1\n  interface: en0\n", ""),
        ok_out("Hardware Port: Wi-Fi\nDevice: en0\n", ""),
        ok_out("There aren't any DNS Servers set on Wi-Fi.\n", ""),
        ok_out("", ""),
        ok_out("", ""),
    ]);
    let dhcp_dns = DnsManager::new(dhcp_runner.clone());
    let dhcp_snap = dhcp_dns
        .snapshot_and_apply(&[IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))], &snapshot_path)
        .unwrap();
    assert!(dhcp_snap.dns_servers.is_empty());
    assert!(dhcp_dns.restore_from_snapshot(&snapshot_path).unwrap());
    let calls_after = dhcp_runner.calls();
    assert_eq!(
        calls_after.last().unwrap().args,
        vec!["-setdnsservers", "Wi-Fi", "Empty"]
    );

    // Unused import guard check on OriginalNetworkState roundtrip
    let _ = OriginalNetworkState {
        service_name: "Wi-Fi".to_string(),
        default_gateway: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        dns_servers: vec![],
    };
}

#[test]
fn test_dns_selects_primary_route_interface_not_hardcoded_wifi() {
    let dir = tempdir().unwrap();
    let snapshot_path = dir.path().join("original_net.json");

    let runner = MockCommandRunner::new(vec![
        // Primary route is on USB Ethernet (en5), not Wi-Fi (en0)
        ok_out(
            "   route to: default\n  gateway: 10.0.50.1\n  interface: en5\n",
            "",
        ),
        ok_out(
            "Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: aa:bb:cc:dd:ee:01\n\nHardware Port: USB 10/100/1000 LAN\nDevice: en5\nEthernet Address: aa:bb:cc:dd:ee:05\n",
            "",
        ),
        ok_out("10.0.50.2\n10.0.50.3\n", ""),
        ok_out("", ""),
        ok_out("", ""),
    ]);

    let dns = DnsManager::new(runner.clone());
    let snap = dns
        .snapshot_and_apply(&[IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1))], &snapshot_path)
        .unwrap();

    assert_eq!(snap.service_name, "USB 10/100/1000 LAN");
    assert_eq!(snap.default_gateway, IpAddr::V4(Ipv4Addr::new(10, 0, 50, 1)));
    assert_eq!(snap.dns_servers, vec!["10.0.50.2", "10.0.50.3"]);

    assert!(dns.restore_from_snapshot(&snapshot_path).unwrap());

    let calls = runner.calls();
    assert_eq!(
        calls[3].args,
        vec!["-setdnsservers", "USB 10/100/1000 LAN", "10.10.0.1"]
    );
    assert_eq!(
        calls[4].args,
        vec!["-setdnsservers", "USB 10/100/1000 LAN", "10.0.50.2", "10.0.50.3"]
    );
}

#[test]
fn test_wireguard_routes_add_endpoint_host_route_and_split_defaults() {
    let runner = MockCommandRunner::new(vec![]);
    let routes = RouteManager::new(runner.clone());

    let client_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2));
    let server_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1));
    let endpoint_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let gateway_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));

    routes
        .apply_wireguard_routes("utun5", client_ip, server_ip, endpoint_ip, gateway_ip, Some(1420))
        .unwrap();

    routes.restore_wireguard_routes("utun5", endpoint_ip).unwrap();

    let calls = runner.calls();
    assert_eq!(calls.len(), 8);

    // Setup calls
    assert_eq!(calls[0].program, "ifconfig");
    assert_eq!(
        calls[0].args,
        vec!["utun5", "inet", "10.10.0.2", "10.10.0.1", "mtu", "1420", "up"]
    );
    assert_eq!(calls[1].program, "route");
    assert_eq!(
        calls[1].args,
        vec!["-n", "add", "-host", "198.51.100.10", "192.168.1.1"]
    );
    assert_eq!(calls[2].program, "route");
    assert_eq!(
        calls[2].args,
        vec!["-n", "add", "-net", "0.0.0.0/1", "-interface", "utun5"]
    );
    assert_eq!(calls[3].program, "route");
    assert_eq!(
        calls[3].args,
        vec!["-n", "add", "-net", "128.0.0.0/1", "-interface", "utun5"]
    );

    // Reverse teardown calls
    assert_eq!(calls[4].program, "route");
    assert_eq!(
        calls[4].args,
        vec!["-n", "delete", "-net", "128.0.0.0/1", "-interface", "utun5"]
    );
    assert_eq!(calls[5].program, "route");
    assert_eq!(
        calls[5].args,
        vec!["-n", "delete", "-net", "0.0.0.0/1", "-interface", "utun5"]
    );
    assert_eq!(calls[6].program, "route");
    assert_eq!(
        calls[6].args,
        vec!["-n", "delete", "-host", "198.51.100.10"]
    );
    assert_eq!(calls[7].program, "ifconfig");
    assert_eq!(calls[7].args, vec!["utun5", "down"]);
}
