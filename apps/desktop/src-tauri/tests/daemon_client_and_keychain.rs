use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;

use private_vpn_desktop_lib::daemon_client::{ClientError, DaemonClient};
use private_vpn_desktop_lib::keychain::{
    save_oracle_us_config_to, KeychainError, OracleUsConfig, SecretStore,
    KEYCHAIN_ACCOUNT_ORACLE_US, KEYCHAIN_SERVICE,
};
use pvpn_core::{
    ActiveNodeInfo, ConnectionState, DaemonRequest, DaemonResponse, KillSwitchMode, Region,
    TrustLevel, TunnelProtocol, TunnelStats,
};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

#[derive(Default)]
struct InMemorySecretStore {
    entries: Mutex<HashMap<(String, String), String>>,
}

impl SecretStore for InMemorySecretStore {
    fn set_secret(&self, service: &str, account: &str, secret: &str) -> Result<(), KeychainError> {
        let mut guard = self
            .entries
            .lock()
            .expect("in-memory secret store lock poisoned");
        guard.insert(
            (service.to_string(), account.to_string()),
            secret.to_string(),
        );
        Ok(())
    }

    fn get_secret(&self, service: &str, account: &str) -> Result<Option<String>, KeychainError> {
        let guard = self
            .entries
            .lock()
            .expect("in-memory secret store lock poisoned");
        Ok(guard
            .get(&(service.to_string(), account.to_string()))
            .cloned())
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), KeychainError> {
        let mut guard = self
            .entries
            .lock()
            .expect("in-memory secret store lock poisoned");
        guard.remove(&(service.to_string(), account.to_string()));
        Ok(())
    }
}

#[tokio::test]
async fn test_daemon_client_connects_and_receives_status_over_unix_socket() {
    let dir = tempdir().expect("tempdir");
    let sock_path = dir.path().join("daemon.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind mock unix socket");

    let expected_node = ActiveNodeInfo {
        name: "Oracle US Private Anchor".to_string(),
        region: Region::Usa,
        country_short: "US".to_string(),
        exit_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
        trust: TrustLevel::PrivateAnchor,
        protocol: TunnelProtocol::WireGuard,
        utun_iface: Some("utun5".to_string()),
    };
    let expected_stats = TunnelStats {
        rx_bytes: 12_345,
        tx_bytes: 6_789,
        rx_bps: 100_000,
        tx_bps: 50_000,
        uptime_secs: 42,
        last_handshake_unix: Some(1_766_400_000),
    };

    let server_node = expected_node.clone();
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept client");
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("read request");

        let req: DaemonRequest = serde_json::from_str(line.trim()).expect("parse DaemonRequest");
        assert_eq!(req, DaemonRequest::Status);

        let resp = DaemonResponse::Status {
            state: ConnectionState::Connected,
            kill_switch: KillSwitchMode::On,
            active_node: Some(server_node),
            stats: expected_stats,
        };
        let mut encoded = serde_json::to_string(&resp).expect("serialize DaemonResponse");
        encoded.push('\n');
        write_half
            .write_all(encoded.as_bytes())
            .await
            .expect("write response");
        write_half.flush().await.expect("flush response");
    });

    let client = DaemonClient::new(&sock_path);
    let response = client
        .send(&DaemonRequest::Status)
        .await
        .expect("DaemonClient::send(Status) should succeed");

    server_task.await.expect("mock server finished");

    assert_eq!(
        response,
        DaemonResponse::Status {
            state: ConnectionState::Connected,
            kill_switch: KillSwitchMode::On,
            active_node: Some(expected_node),
            stats: expected_stats,
        }
    );
}

#[test]
fn test_save_oracle_config_never_writes_private_key_to_json_file() {
    let dir = tempdir().expect("tempdir");
    let config_path = dir.path().join("oracle_us.json");
    let store = InMemorySecretStore::default();

    let secret_private_key = "SUPER_SECRET_WIREGUARD_PRIVATE_KEY_BASE64==";
    let config = OracleUsConfig {
        endpoint_ip: "203.0.113.55".to_string(),
        port: 443,
        server_public_key: "SERVER_PUBLIC_KEY_BASE64_EXAMPLE==".to_string(),
    };

    save_oracle_us_config_to(&config_path, &store, &config, secret_private_key)
        .expect("saving oracle config should succeed");

    let on_disk = std::fs::read_to_string(&config_path).expect("read oracle_us.json");
    assert!(
        !on_disk.contains(secret_private_key),
        "oracle_us.json must NEVER contain the WireGuard private key"
    );
    assert!(on_disk.contains("203.0.113.55"));
    assert!(on_disk.contains("443"));
    assert!(on_disk.contains("SERVER_PUBLIC_KEY_BASE64_EXAMPLE=="));

    let stored_secret = store
        .get_secret(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_ORACLE_US)
        .expect("read secret from mock store");
    assert_eq!(stored_secret.as_deref(), Some(secret_private_key));
}

#[tokio::test]
async fn test_daemon_client_returns_typed_unavailable_when_socket_missing() {
    let dir = tempdir().expect("tempdir");
    let missing_sock = dir.path().join("nonexistent-daemon.sock");
    let client = DaemonClient::new(&missing_sock);

    let err = client
        .send(&DaemonRequest::Status)
        .await
        .expect_err("missing socket must return Err(ClientError::DaemonUnavailable)");

    match err {
        ClientError::DaemonUnavailable { path, .. } => {
            assert_eq!(path, missing_sock);
        }
        other => panic!("expected ClientError::DaemonUnavailable, got {other:?}"),
    }
}
