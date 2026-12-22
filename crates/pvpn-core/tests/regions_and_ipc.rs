use std::net::{IpAddr, Ipv4Addr};

use pvpn_core::ipc::{
    ConnectionState, DaemonRequest, KillSwitchMode, WireGuardConnectConfig, MAX_IPC_FRAME_BYTES,
};
use pvpn_core::regions::{vetted_backup_providers, Region, TrustLevel};

#[test]
fn test_iso2_maps_all_eight_regions() {
    assert_eq!(Region::all().len(), 8);
    assert_eq!(Region::from_iso2("US"), Some(Region::Usa));
    assert_eq!(Region::from_iso2("CA"), Some(Region::NorthAmerica));
    assert_eq!(Region::from_iso2("MX"), Some(Region::NorthAmerica));
    assert_eq!(Region::from_iso2("DE"), Some(Region::Europe));
    assert_eq!(Region::from_iso2("AE"), Some(Region::MiddleEast));
    assert_eq!(Region::from_iso2("BR"), Some(Region::Latam));
    assert_eq!(Region::from_iso2("SG"), Some(Region::AsiaPacific));
    assert_eq!(Region::from_iso2("AU"), Some(Region::Australia));
    assert_eq!(Region::from_iso2("NZ"), Some(Region::NewZealand));
    assert_eq!(Region::from_iso2("jp"), Some(Region::AsiaPacific));
    assert_eq!(Region::from_iso2("ZZ"), None);
    assert_ne!(TrustLevel::PrivateAnchor, TrustLevel::PublicRelay);
}

#[test]
fn test_ipc_roundtrip_and_zero_debug_key_leak() {
    assert_eq!(MAX_IPC_FRAME_BYTES, 262_144);

    let secret_key = "SUPER_SECRET_BASE64_PRIVATE_KEY_MATERIAL_12345=";
    let cfg = WireGuardConnectConfig {
        endpoint_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        endpoint_port: 443,
        server_public_key: "SERVER_PUB_KEY_BASE64=".to_string(),
        private_key: secret_key.to_string(),
        client_address: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)),
        server_address: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1))],
        persistent_keepalive_secs: Some(25),
        mtu: Some(1420),
        kill_switch: KillSwitchMode::On,
    };

    let debug_str = format!("{:?}", cfg);
    assert!(
        !debug_str.contains(secret_key),
        "Debug output leaked private_key: {}",
        debug_str
    );
    assert!(debug_str.contains("REDACTED"));

    let req = DaemonRequest::ConnectWireGuard(cfg.clone());
    let req_debug = format!("{:?}", req);
    assert!(
        !req_debug.contains(secret_key),
        "DaemonRequest Debug output leaked private_key: {}",
        req_debug
    );

    let json = serde_json::to_string(&req).expect("serialize DaemonRequest");
    let decoded: DaemonRequest = serde_json::from_str(&json).expect("deserialize DaemonRequest");
    assert_eq!(decoded, req);

    let degraded = ConnectionState::Degraded {
        message: "WireGuard handshake stale (>180s)".to_string(),
    };
    let degraded_json = serde_json::to_string(&degraded).expect("serialize ConnectionState::Degraded");
    assert!(degraded_json.contains("\"state\":\"degraded\""));
    let degraded_decoded: ConnectionState =
        serde_json::from_str(&degraded_json).expect("deserialize ConnectionState::Degraded");
    assert_eq!(degraded_decoded, degraded);
}

#[test]
fn test_vetted_backup_providers_excludes_p2p() {
    let providers = vetted_backup_providers();
    assert!(
        providers.iter().any(|p| p.name.contains("Windscribe")),
        "Windscribe Free should be present"
    );
    assert!(
        providers.iter().any(|p| p.name.contains("PrivadoVPN")),
        "PrivadoVPN Free should be present"
    );
    assert!(
        providers
            .iter()
            .all(|p| !p.name.to_ascii_lowercase().contains("urban")),
        "P2P residential-proxy VPNs like Urban VPN must be excluded"
    );
}
