use std::net::{IpAddr, Ipv4Addr};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use pvpn_core::ovpn_sanitizer::{sanitize_ovpn, SanitizeError, TransportProto};
use pvpn_core::regions::{Region, TrustLevel};
use pvpn_core::vpngate::{
    fetch_or_load_catalog, load_catalog_cache, parse_vpngate_csv, CatalogError, RelayCatalog,
    RelayNode,
};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SAMPLE_CA: &str = "<ca>\n-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n</ca>\n";

#[test]
fn test_sanitizer_strips_script_injection_and_pins_ip() {
    let raw = format!(
        concat!(
            "client\n",
            "dev tun\n",
            "proto tcp-client\n",
            "remote public-vpn-1.opengw.net 1195\n",
            "script-security 2\n",
            "up \"/bin/sh -c id\"\n",
            "down /tmp/evil.sh\n",
            "plugin evil.so\n",
            "setenv FOO bar\n",
            "tls-verify /tmp/verify.sh\n",
            "route-up /tmp/route-up.sh\n",
            "management 127.0.0.1 7505\n",
            "auth-user-pass /etc/passwd\n",
            "cipher AES-128-CBC\n",
            "auth SHA1\n",
            "nobind\n",
            "persist-key\n",
            "persist-tun\n",
            "{}"
        ),
        SAMPLE_CA
    );

    let expected_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let sanitized = sanitize_ovpn(&raw, expected_ip, "/var/run/pvpn/auth.txt")
        .expect("valid config with injected directives should sanitize cleanly");

    assert_eq!(sanitized.remote_ip, expected_ip);
    assert_eq!(sanitized.remote_port, 1195);
    assert_eq!(sanitized.proto, TransportProto::Tcp);

    let text = &sanitized.config_text;
    assert!(text.contains("remote 203.0.113.10 1195"), "missing pinned remote IP:\n{}", text);
    assert!(text.contains("script-security 0"), "missing script-security 0:\n{}", text);
    assert!(text.contains("auth-user-pass /var/run/pvpn/auth.txt"), "missing safe auth-user-pass:\n{}", text);
    assert!(text.contains("<ca>"), "missing <ca> block:\n{}", text);

    for forbidden in [
        "up ",
        "down ",
        "plugin",
        "setenv",
        "tls-verify",
        "route-up",
        "management",
        "opengw.net",
        "script-security 2",
        "/etc/passwd",
    ] {
        assert!(
            !text.contains(forbidden),
            "sanitized config must not contain `{}`:\n{}",
            forbidden,
            text
        );
    }
}

#[test]
fn test_sanitizer_handles_uppercase_crlf_comments_and_multiple_remotes() {
    let raw = format!(
        concat!(
            "# leading hash comment\r\n",
            "; leading semicolon comment\r\n",
            "CLIENT\r\n",
            "DEV tun\r\n",
            "PROTO TCP-CLIENT ; inline comment\r\n",
            "REMOTE first-vpn.opengw.net 1195 # trailing comment\r\n",
            "remote second-vpn.opengw.net 443\r\n",
            "SCRIPT-SECURITY 2\r\n",
            "UP /tmp/x\r\n",
            "PLUGIN /tmp/evil.so\r\n",
            "TLS-VERIFY /tmp/verify.sh\r\n",
            "ROUTE-UP /tmp/route.sh\r\n",
            "MANAGEMENT 127.0.0.1 7505\r\n",
            "AUTH-USER-PASS /etc/shadow\r\n",
            "CIPHER AES-128-CBC\r\n",
            "{}"
        ),
        SAMPLE_CA.replace('\n', "\r\n")
    );

    let expected_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let sanitized = sanitize_ovpn(&raw, expected_ip, "/var/run/pvpn/auth.txt")
        .expect("uppercase/CRLF config with comments and multiple remotes should sanitize");

    assert_eq!(sanitized.remote_ip, expected_ip);
    assert_eq!(sanitized.remote_port, 1195);
    assert_eq!(sanitized.proto, TransportProto::Tcp);

    let text = &sanitized.config_text;
    let remote_lines: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("remote "))
        .collect();
    assert_eq!(
        remote_lines,
        vec!["remote 198.51.100.77 1195"],
        "expected exactly one IP-pinned remote line:\n{}",
        text
    );

    let lower = text.to_ascii_lowercase();
    for forbidden in [
        "script-security 2",
        "up /tmp/x",
        "plugin",
        "tls-verify",
        "route-up",
        "management",
        "/etc/shadow",
        "opengw.net",
        "second-vpn",
        "leading hash",
        "leading semicolon",
        "trailing comment",
        "\r",
    ] {
        assert!(
            !lower.contains(forbidden),
            "sanitized config must not contain `{}`:\n{}",
            forbidden,
            text
        );
    }
    assert!(text.contains("script-security 0"));
    assert!(text.contains("auth-user-pass /var/run/pvpn/auth.txt"));
}

#[test]
fn test_sanitizer_rejects_missing_ca_or_bad_port() {
    let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));

    let missing_ca = "client\ndev tun\nproto udp\nremote example.com 1194\n";
    assert_eq!(
        sanitize_ovpn(missing_ca, ip, "/var/run/pvpn/auth.txt"),
        Err(SanitizeError::MissingCa)
    );

    let missing_remote = format!("client\ndev tun\nproto udp\n{}", SAMPLE_CA);
    assert_eq!(
        sanitize_ovpn(&missing_remote, ip, "/var/run/pvpn/auth.txt"),
        Err(SanitizeError::MissingRemote)
    );

    let bad_port = format!("client\nremote example.com 0\n{}", SAMPLE_CA);
    assert!(matches!(
        sanitize_ovpn(&bad_port, ip, "/var/run/pvpn/auth.txt"),
        Err(SanitizeError::InvalidPort(_))
    ));
}

#[test]
fn test_parse_vpngate_csv_handles_comments_duplicates_and_bad_base64() {
    let valid_ovpn = format!(
        "client\ndev tun\nproto udp\nremote vpn1.opengw.net 1194\ncipher AES-128-CBC\n{}",
        SAMPLE_CA
    );
    let encoded = BASE64.encode(valid_ovpn.as_bytes());

    let csv_fixture = format!(
        concat!(
            "*vpn_servers\n",
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n",
            "vpn-jp-high,198.51.100.20,900000,45,50000000,Japan,JP,12,3600000,100,999999,2weeks,Univ Tsukuba,hello,{b64}\n",
            "vpn-jp-low-dup,198.51.100.20,400000,60,25000000,Japan,JP,4,1200000,20,111111,2weeks,DupOp,,{b64}\n",
            "vpn-ae-low,198.51.100.30,500000,-,20000000,United Arab Emirates,AE,5,1800000,50,555555,2weeks,Volunteer AE,,{b64}\n",
            "vpn-ae-high-dup,198.51.100.30,750000,110,30000000,United Arab Emirates,AE,9,2400000,70,777777,2weeks,Volunteer AE 2,,{b64}\n",
            "vpn-bad-ip,999.999.999.999,999999,10,99000000,Germany,DE,1,1000,10,1000,2weeks,BadIpOp,,{b64}\n",
            "vpn-bad-b64,198.51.100.40,100000,20,10000000,Germany,DE,1,1000,10,1000,2weeks,BadOp,,!!!NOT_VALID_BASE64\n",
            "*\n"
        ),
        b64 = encoded
    );

    let relays = parse_vpngate_csv(&csv_fixture, "/var/run/pvpn/auth.txt");
    assert_eq!(relays.len(), 2);

    let jp = &relays[0];
    assert_eq!(jp.host_name, "vpn-jp-high");
    assert_eq!(jp.score, 900_000);
    assert_eq!(jp.region, Region::AsiaPacific);
    assert_eq!(jp.country_short, "JP");
    assert_eq!(jp.reported_ping_ms, Some(45));
    assert_eq!(jp.measured_ping_ms, None);
    assert_eq!(jp.trust, TrustLevel::PublicRelay);
    assert!(jp.sanitized_ovpn.contains("remote 198.51.100.20 1194"));

    let ae = &relays[1];
    assert_eq!(ae.host_name, "vpn-ae-high-dup");
    assert_eq!(ae.score, 750_000);
    assert_eq!(ae.region, Region::MiddleEast);
    assert_eq!(ae.reported_ping_ms, Some(110));
    assert!(ae.sanitized_ovpn.contains("remote 198.51.100.30 1194"));
}

#[tokio::test]
async fn test_fetch_falls_back_to_cache_and_handles_corrupt_cache() {
    let dir = tempdir().expect("create tempdir");
    let cache_path = dir.path().join("relays_cache.json");

    let cached_catalog = RelayCatalog {
        fetched_at_unix: 1_766_390_000,
        from_cache: false,
        relays: vec![RelayNode {
            id: "198.51.100.20:1194:udp".to_string(),
            host_name: "vpn-jp-cached".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            port: 1194,
            proto: TransportProto::Udp,
            region: Region::AsiaPacific,
            country_short: "JP".to_string(),
            country_long: "Japan".to_string(),
            score: 800_000,
            reported_ping_ms: Some(40),
            measured_ping_ms: Some(42),
            speed_bps: 40_000_000,
            sessions: 10,
            uptime_ms: 1_000_000,
            log_type: "2weeks".to_string(),
            operator: "CachedOp".to_string(),
            trust: TrustLevel::PublicRelay,
            sanitized_ovpn: "client\nremote 198.51.100.20 1194\nscript-security 0\n".to_string(),
        }],
    };
    let json = serde_json::to_string_pretty(&cached_catalog).expect("serialize cache");
    std::fs::write(&cache_path, json).expect("write cache");

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(500))
        .build()
        .expect("build reqwest client");

    // T09: Offline fallback returns valid cached catalog with original timestamp.
    let loaded = fetch_or_load_catalog(
        &client,
        "http://127.0.0.1:1/unreachable",
        &cache_path,
        "/var/run/pvpn/auth.txt",
    )
    .await
    .expect("should fall back to cached catalog");

    assert!(loaded.from_cache);
    assert_eq!(loaded.fetched_at_unix, 1_766_390_000);
    assert_eq!(loaded.relays.len(), 1);
    assert_eq!(loaded.relays[0].host_name, "vpn-jp-cached");

    // T10a: Corrupt/truncated cache returns typed CatalogError::CacheCorrupt without panic.
    std::fs::write(&cache_path, "{\"fetched_at_unix\": 123, \"relays\": [")
        .expect("write corrupt cache");

    let err = fetch_or_load_catalog(
        &client,
        "http://127.0.0.1:1/unreachable",
        &cache_path,
        "/var/run/pvpn/auth.txt",
    )
    .await
    .expect_err("corrupt cache must fail with typed error");
    assert!(
        matches!(err, CatalogError::CacheCorrupt(_)),
        "expected CatalogError::CacheCorrupt, got: {:?}",
        err
    );

    // T10b: Next live fetch cleanly overwrites/resets the corrupt cache file.
    let valid_ovpn = format!(
        "client\ndev tun\nproto udp\nremote vpn-live.opengw.net 1194\ncipher AES-128-CBC\n{}",
        SAMPLE_CA
    );
    let encoded = BASE64.encode(valid_ovpn.as_bytes());
    let csv_body = format!(
        concat!(
            "*vpn_servers\n",
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n",
            "vpn-live-jp,198.51.100.88,950000,35,80000000,Japan,JP,15,3600000,100,999999,2weeks,LiveOp,,{}\n",
            "*\n"
        ),
        encoded
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local mock HTTP server");
    let addr = listener.local_addr().expect("local addr");
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept client");
        let mut req_buf = [0u8; 1024];
        let _ = stream.read(&mut req_buf).await;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            csv_body.len(),
            csv_body
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("write HTTP response");
    });

    let live_url = format!("http://{}/api/iphone/", addr);
    let live = fetch_or_load_catalog(&client, &live_url, &cache_path, "/var/run/pvpn/auth.txt")
        .await
        .expect("live fetch should succeed and reset corrupt cache");
    server_task.await.expect("mock server task");

    assert!(!live.from_cache);
    assert_eq!(live.relays.len(), 1);
    assert_eq!(live.relays[0].host_name, "vpn-live-jp");

    let repaired_cache = load_catalog_cache(&cache_path)
        .expect("corrupt cache file must be cleanly replaced on live fetch");
    assert!(repaired_cache.from_cache);
    assert_eq!(repaired_cache.relays.len(), 1);
    assert_eq!(repaired_cache.relays[0].host_name, "vpn-live-jp");
}
