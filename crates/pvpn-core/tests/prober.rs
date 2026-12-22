use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use pvpn_core::ipc::TransportProto;
use pvpn_core::prober::{probe_relays, select_fastest_in_region, FastestTarget};
use pvpn_core::regions::{Region, TrustLevel};
use pvpn_core::vpngate::RelayNode;
use tokio::net::TcpListener;

fn make_relay(
    id: &str,
    ip: Ipv4Addr,
    port: u16,
    region: Region,
    measured_ping_ms: Option<u32>,
    speed_bps: u64,
    score: u64,
) -> RelayNode {
    RelayNode {
        id: id.to_string(),
        host_name: id.to_string(),
        ip: IpAddr::V4(ip),
        port,
        proto: TransportProto::Tcp,
        region,
        country_short: "XX".to_string(),
        country_long: "Test".to_string(),
        score,
        reported_ping_ms: None,
        measured_ping_ms,
        speed_bps,
        sessions: 5,
        uptime_ms: 100_000,
        log_type: "2weeks".to_string(),
        operator: "TestOp".to_string(),
        trust: TrustLevel::PublicRelay,
        sanitized_ovpn: "client\nscript-security 0\n".to_string(),
    }
}

#[tokio::test]
async fn test_probe_measures_local_tcp_listener_and_marks_closed_port_none() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local listener");
    let open_port = listener.local_addr().expect("listener addr").port();

    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await;
    });

    // Acquire and immediately drop an ephemeral port so it is closed.
    let closed_port = {
        let tmp = std::net::TcpListener::bind("127.0.0.1:0").expect("bind temp listener");
        tmp.local_addr().expect("temp addr").port()
    };

    let mut relays = vec![
        make_relay(
            "open-relay",
            Ipv4Addr::LOCALHOST,
            open_port,
            Region::AsiaPacific,
            None,
            10_000_000,
            100,
        ),
        make_relay(
            "closed-relay",
            Ipv4Addr::LOCALHOST,
            closed_port,
            Region::AsiaPacific,
            Some(999), // should be cleared to None when unreachable
            10_000_000,
            100,
        ),
    ];

    let reachable = probe_relays(&mut relays, Duration::from_millis(300), 24).await;
    accept_task.abort();

    assert_eq!(reachable, 1);
    let open_ping = relays[0]
        .measured_ping_ms
        .expect("open local listener should be reachable");
    assert!(open_ping < 300, "expected < 300ms, got {}ms", open_ping);
    assert_eq!(relays[1].measured_ping_ms, None);
}

#[test]
fn test_fastest_in_region_pins_private_anchor_for_usa() {
    let relays = vec![make_relay(
        "us-public-fast",
        Ipv4Addr::new(198, 51, 100, 1),
        443,
        Region::Usa,
        Some(5),
        1_000_000_000,
        999_999,
    )];

    assert_eq!(
        select_fastest_in_region(Region::Usa, true, &relays),
        Some(FastestTarget::PrivateUsAnchor)
    );

    // When private US anchor is not configured, falls back to fastest public US relay.
    assert_eq!(
        select_fastest_in_region(Region::Usa, false, &relays),
        Some(FastestTarget::PublicRelay(&relays[0]))
    );
}

#[test]
fn test_fastest_in_region_picks_lowest_measured_ping_then_highest_speed() {
    let relays = vec![
        make_relay(
            "eu-unreachable",
            Ipv4Addr::new(198, 51, 100, 10),
            443,
            Region::Europe,
            None,
            900_000_000,
            999_999,
        ),
        make_relay(
            "eu-slow-ping",
            Ipv4Addr::new(198, 51, 100, 11),
            443,
            Region::Europe,
            Some(120),
            500_000_000,
            500_000,
        ),
        make_relay(
            "eu-tie-lower-speed",
            Ipv4Addr::new(198, 51, 100, 12),
            443,
            Region::Europe,
            Some(40),
            100_000_000,
            800_000,
        ),
        make_relay(
            "eu-tie-higher-speed",
            Ipv4Addr::new(198, 51, 100, 13),
            443,
            Region::Europe,
            Some(40),
            250_000_000,
            400_000,
        ),
    ];

    assert_eq!(
        select_fastest_in_region(Region::Europe, true, &relays),
        Some(FastestTarget::PublicRelay(&relays[3]))
    );
    assert_eq!(
        select_fastest_in_region(Region::NewZealand, true, &relays),
        None
    );
}
