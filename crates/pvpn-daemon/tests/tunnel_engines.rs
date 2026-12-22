use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine;
use pvpn_core::{KillSwitchMode, SanitizedOvpn, TransportProto, WireGuardConnectConfig};
use pvpn_daemon::openvpn::{
    find_homebrew_openvpn, parse_openvpn_log_line, OpenVpnSupervisor, OvpnError, OvpnLogEvent,
};
use pvpn_daemon::wireguard::{
    decode_wg_key, is_handshake_stale, validate_wireguard_config, WgError, STALE_HANDSHAKE_SECS,
};
use tempfile::tempdir;

#[test]
fn test_parse_openvpn_utun_and_connected_events() {
    assert_eq!(
        parse_openvpn_log_line("2026-12-22 10:00:01 Opened utun device utun6"),
        Some(OvpnLogEvent::OpenedUtun("utun6".to_string()))
    );
    assert_eq!(
        parse_openvpn_log_line("2026-12-22 10:00:02 Initialization Sequence Completed"),
        Some(OvpnLogEvent::Connected)
    );
    assert!(matches!(
        parse_openvpn_log_line("AUTH: Received control message: AUTH_FAILED"),
        Some(OvpnLogEvent::FatalError(_))
    ));
    assert!(matches!(
        parse_openvpn_log_line("TLS Error: TLS key negotiation failed to occur within 60 seconds"),
        Some(OvpnLogEvent::FatalError(_))
    ));
    assert_eq!(
        parse_openvpn_log_line("2026-12-22 10:00:00 Peer Connection Initiated with [AF_INET]1.2.3.4"),
        None
    );

    // Smoke check find_homebrew_openvpn does not panic
    let _ = find_homebrew_openvpn();
}

#[tokio::test]
async fn test_openvpn_supervisor_writes_0600_config_and_cleans_up_on_drop() {
    let dir = tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let mock_bin = dir.path().join("mock-openvpn.sh");

    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\necho 'Opened utun device utun7'\necho 'Initialization Sequence Completed'\nsleep 30\n",
        args_log.display()
    );
    std::fs::write(&mock_bin, script).unwrap();
    std::fs::set_permissions(&mock_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let ovpn = SanitizedOvpn {
        config_text: "client\ndev utun\nremote 203.0.113.10 1195\nscript-security 0\n".to_string(),
        remote_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        remote_port: 1195,
        proto: TransportProto::Tcp,
    };

    let mut active = OpenVpnSupervisor::start_with_timeout(
        &ovpn,
        &mock_bin,
        dir.path(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    assert_eq!(active.utun_iface, "utun7");

    // Check 0600 permissions on active.ovpn and auth.txt
    let ovpn_path = dir.path().join("active.ovpn");
    let auth_path = dir.path().join("auth.txt");
    assert_eq!(
        std::fs::metadata(&ovpn_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&auth_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Verify required security flags were passed
    let recorded_args = std::fs::read_to_string(&args_log).unwrap();
    assert!(recorded_args.contains("--script-security\n0"));
    assert!(recorded_args.contains("--pull-filter\nignore\ndhcp-option"));
    assert!(recorded_args.contains("--dev\nutun"));

    let pid = active.pid;
    active.stop().await.unwrap();

    // Verify temp files removed and process exited
    assert!(!ovpn_path.exists());
    assert!(!auth_path.exists());
    // kill(pid, 0) should fail with ESRCH once reaped
    let alive = unsafe { libc::kill(pid as i32, 0) } == 0;
    assert!(!alive, "openvpn child process should be terminated on stop()");
}

#[tokio::test]
async fn test_openvpn_missing_binary_and_connect_timeout() {
    let dir = tempdir().unwrap();
    let ovpn = SanitizedOvpn {
        config_text: "client\nremote 203.0.113.10 1195\nscript-security 0\n".to_string(),
        remote_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        remote_port: 1195,
        proto: TransportProto::Udp,
    };

    // Missing binary -> OpenVpnNotInstalled
    let err = OpenVpnSupervisor::start_with_timeout(
        &ovpn,
        &PathBuf::from("/nonexistent/path/to/openvpn"),
        dir.path(),
        Duration::from_secs(2),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, OvpnError::OpenVpnNotInstalled));

    // Hanging binary -> ConnectTimeout and temp files cleaned up
    let hang_bin = dir.path().join("hang-openvpn.sh");
    std::fs::write(&hang_bin, "#!/bin/sh\nsleep 30\n").unwrap();
    std::fs::set_permissions(&hang_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let timeout_err = OpenVpnSupervisor::start_with_timeout(
        &ovpn,
        &hang_bin,
        dir.path(),
        Duration::from_millis(250),
    )
    .await
    .unwrap_err();
    assert!(matches!(timeout_err, OvpnError::ConnectTimeout(_)));
    assert!(!dir.path().join("active.ovpn").exists());
    assert!(!dir.path().join("auth.txt").exists());
}

#[test]
fn test_wireguard_config_validation_rejects_bad_keys() {
    let valid_key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let short_key = base64::engine::general_purpose::STANDARD.encode([7u8; 16]);

    // Bad base64
    assert!(matches!(
        decode_wg_key("not-valid-base64!!!"),
        Err(WgError::InvalidKey(_))
    ));

    // Wrong length (<32 bytes)
    assert!(matches!(
        decode_wg_key(&short_key),
        Err(WgError::InvalidKey(_))
    ));

    // Valid 32-byte key
    let decoded = decode_wg_key(&valid_key).unwrap();
    assert_eq!(*decoded, [7u8; 32]);

    // Config validation rejects malformed private key or server public key
    let bad_cfg = WireGuardConnectConfig {
        endpoint_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        endpoint_port: 443,
        server_public_key: valid_key.clone(),
        private_key: short_key,
        client_address: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)),
        server_address: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1))],
        persistent_keepalive_secs: Some(25),
        mtu: Some(1420),
        kill_switch: KillSwitchMode::On,
    };
    assert!(matches!(
        validate_wireguard_config(&bad_cfg),
        Err(WgError::InvalidKey(_))
    ));

    let mut good_cfg = bad_cfg.clone();
    good_cfg.private_key = valid_key;
    validate_wireguard_config(&good_cfg).unwrap();

    // T19: Stale handshake detection (>180s)
    assert!(!is_handshake_stale(60, Some(1000), 1100));
    assert!(is_handshake_stale(
        200,
        Some(1000),
        1000 + STALE_HANDSHAKE_SECS as i64 + 1
    ));
    assert!(is_handshake_stale(STALE_HANDSHAKE_SECS + 1, None, 1200));
}
