use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use pvpn_core::{
    ConnectionState, DaemonRequest, DaemonResponse, KillSwitchMode, OpenVpnConnectConfig, Region,
    SanitizedOvpn, TransportProto, TunnelStats, WireGuardConnectConfig, MAX_IPC_FRAME_BYTES,
};
use pvpn_daemon::dns::OriginalNetworkState;
use pvpn_daemon::ipc_server::IpcServer;
use pvpn_daemon::net_exec::{CommandOutput, CommandRunner, ExecError};
use pvpn_daemon::openvpn::{ActiveOpenVpn, OpenVpnLauncher, OvpnError};
use pvpn_daemon::state::{DaemonController, DaemonPaths};
use pvpn_daemon::wireguard::{ActiveWgTunnel, WgCounters, WgError, WireGuardEngine};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::oneshot;

#[derive(Debug, Clone)]
struct RecordedCall {
    program: String,
    args: Vec<String>,
    stdin: Option<String>,
}

struct RecordingRunner {
    calls: Mutex<Vec<RecordedCall>>,
    overrides: Mutex<VecDeque<CommandOutput>>,
}

impl RecordingRunner {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            overrides: Mutex::new(VecDeque::new()),
        })
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommandRunner for RecordingRunner {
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

        if let Some(out) = self.overrides.lock().unwrap().pop_front() {
            return Ok(out);
        }

        // Provide sensible default macOS command outputs
        match (program, args) {
            ("pfctl", ["-E"]) => Ok(CommandOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: "pf enabled\nToken : 987654321\n".to_string(),
            }),
            ("route", ["-n", "get", "default"]) => Ok(CommandOutput {
                status_code: 0,
                stdout: "   route to: default\n  gateway: 192.168.1.1\n  interface: en0\n"
                    .to_string(),
                stderr: String::new(),
            }),
            ("networksetup", ["-listallhardwareports"]) => Ok(CommandOutput {
                status_code: 0,
                stdout: "Hardware Port: Wi-Fi\nDevice: en0\n".to_string(),
                stderr: String::new(),
            }),
            ("networksetup", ["-getdnsservers", _]) => Ok(CommandOutput {
                status_code: 0,
                stdout: "192.168.1.1\n".to_string(),
                stderr: String::new(),
            }),
            _ => Ok(CommandOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
        }
    }
}

struct MockWgEngine {
    starts: AtomicUsize,
    stops: AtomicUsize,
    delay: Duration,
    stale_handshake: bool,
}

impl MockWgEngine {
    fn new(delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
            delay,
            stale_handshake: false,
        })
    }

    fn new_stale() -> Arc<Self> {
        Arc::new(Self {
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
            delay: Duration::ZERO,
            stale_handshake: true,
        })
    }
}

impl WireGuardEngine for MockWgEngine {
    fn start(
        &self,
        _cfg: WireGuardConnectConfig,
    ) -> Pin<Box<dyn Future<Output = Result<ActiveWgTunnel, WgError>> + Send + '_>> {
        Box::pin(async move {
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            let n = self.starts.fetch_add(1, Ordering::SeqCst) + 1;
            let counters = Arc::new(WgCounters::new());
            if self.stale_handshake {
                // Handshake timestamp 300s in the past (>180s stale threshold)
                counters.last_handshake_unix.store(1, Ordering::Relaxed);
            }
            Ok(ActiveWgTunnel::new(format!("utun{}", 10 + n), counters))
        })
    }

    fn stats(&self) -> TunnelStats {
        TunnelStats::default()
    }

    fn stop(&self) -> Pin<Box<dyn Future<Output = Result<(), WgError>> + Send + '_>> {
        Box::pin(async move {
            self.stops.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

struct MockOvpnLauncher {
    starts: AtomicUsize,
    stops: Arc<AtomicUsize>,
    delay: Duration,
    crash_tx: Mutex<Option<oneshot::Sender<Option<i32>>>>,
}

impl MockOvpnLauncher {
    fn new(delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            starts: AtomicUsize::new(0),
            stops: Arc::new(AtomicUsize::new(0)),
            delay,
            crash_tx: Mutex::new(None),
        })
    }

    fn trigger_crash(&self, exit_code: Option<i32>) {
        if let Some(tx) = self.crash_tx.lock().unwrap().take() {
            let _ = tx.send(exit_code);
        }
    }
}

impl OpenVpnLauncher for MockOvpnLauncher {
    fn launch(
        &self,
        _ovpn: &SanitizedOvpn,
        _run_dir: &Path,
    ) -> Pin<Box<dyn Future<Output = Result<ActiveOpenVpn, OvpnError>> + Send + '_>> {
        let stops = Arc::clone(&self.stops);
        Box::pin(async move {
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            let n = self.starts.fetch_add(1, Ordering::SeqCst) + 1;
            let (exit_tx, exit_rx) = oneshot::channel();
            *self.crash_tx.lock().unwrap() = Some(exit_tx);
            let (handle, stop_rx, done_tx) =
                ActiveOpenVpn::new_mock(format!("utun{}", 20 + n), Some(exit_rx));
            tokio::spawn(async move {
                let _ = stop_rx.await;
                stops.fetch_add(1, Ordering::SeqCst);
                let _ = done_tx.send(());
            });
            Ok(handle)
        })
    }
}

fn sample_wg_cfg(ks: KillSwitchMode) -> WireGuardConnectConfig {
    let key = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
    WireGuardConnectConfig {
        endpoint_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        endpoint_port: 443,
        server_public_key: key.clone(),
        private_key: key,
        client_address: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)),
        server_address: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1))],
        persistent_keepalive_secs: Some(25),
        mtu: Some(1420),
        kill_switch: ks,
    }
}

fn sample_ovpn_cfg(ks: KillSwitchMode) -> OpenVpnConnectConfig {
    OpenVpnConnectConfig {
        relay_id: "jp-relay-1".to_string(),
        host_name: "vpn-jp-1".to_string(),
        region: Region::AsiaPacific,
        country_short: "JP".to_string(),
        remote_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 25)),
        remote_port: 1195,
        proto: TransportProto::Tcp,
        sanitized_ovpn: "client\ndev utun\nremote 203.0.113.25 1195\nscript-security 0\n"
            .to_string(),
        dns_servers: vec![
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
        ],
        kill_switch: ks,
    }
}

#[tokio::test]
async fn test_ipc_rejects_unauthorized_uid() {
    let dir = tempdir().unwrap();
    let paths = DaemonPaths::in_dir(dir.path());
    let runner = RecordingRunner::new();
    let controller = Arc::new(DaemonController::new(
        paths.clone(),
        runner,
        MockWgEngine::new(Duration::ZERO),
        MockOvpnLauncher::new(Duration::ZERO),
    ));

    let current_uid = unsafe { libc::geteuid() };
    let server = IpcServer::bind(&paths.socket_path, current_uid + 1, controller).unwrap();
    let handle = tokio::spawn(async move {
        let _ = server.run().await;
    });

    let stream = UnixStream::connect(&paths.socket_path).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.unwrap();
    assert!(n > 0, "expected PermissionDenied response frame before close");
    let resp: DaemonResponse = serde_json::from_str(&line).unwrap();
    match resp {
        DaemonResponse::Error { code, .. } => assert_eq!(code, "PermissionDenied"),
        other => panic!("expected PermissionDenied error, got {other:?}"),
    }

    // Stream should now be closed (EOF)
    line.clear();
    let eof = reader.read_line(&mut line).await.unwrap();
    assert_eq!(eof, 0);

    handle.abort();
}

#[tokio::test]
async fn test_ipc_rejects_oversized_frame_over_256kb() {
    let dir = tempdir().unwrap();
    let paths = DaemonPaths::in_dir(dir.path());
    let runner = RecordingRunner::new();
    let controller = Arc::new(DaemonController::new(
        paths.clone(),
        runner,
        MockWgEngine::new(Duration::ZERO),
        MockOvpnLauncher::new(Duration::ZERO),
    ));

    let current_uid = unsafe { libc::geteuid() };
    let server = IpcServer::bind(&paths.socket_path, current_uid, controller).unwrap();
    let handle = tokio::spawn(async move {
        let _ = server.run().await;
    });

    let stream = UnixStream::connect(&paths.socket_path).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    // Send 300 KB without newline (> MAX_IPC_FRAME_BYTES = 256 KB)
    let oversized = vec![b'a'; MAX_IPC_FRAME_BYTES + 44 * 1024];
    let _ = write_half.write_all(&oversized).await;
    let _ = write_half.flush().await;

    let mut line = String::new();
    let n = reader.read_line(&mut line).await.unwrap();
    assert!(n > 0, "expected FrameTooLarge response frame");
    let resp: DaemonResponse = serde_json::from_str(&line).unwrap();
    match resp {
        DaemonResponse::Error { code, .. } => assert_eq!(code, "FrameTooLarge"),
        other => panic!("expected FrameTooLarge error, got {other:?}"),
    }

    handle.abort();
}

#[tokio::test]
async fn test_concurrent_connect_requests_serialize_without_orphan_tunnel() {
    let dir = tempdir().unwrap();
    let paths = DaemonPaths::in_dir(dir.path());
    let runner = RecordingRunner::new();
    let wg = MockWgEngine::new(Duration::from_millis(15));
    let ovpn = MockOvpnLauncher::new(Duration::from_millis(15));

    let controller = Arc::new(DaemonController::new(
        paths,
        runner,
        wg.clone(),
        ovpn.clone(),
    ));

    let mut tasks = Vec::new();
    for i in 0..5 {
        let ctrl = Arc::clone(&controller);
        tasks.push(tokio::spawn(async move {
            if i % 2 == 0 {
                ctrl.handle_request(DaemonRequest::ConnectWireGuard(sample_wg_cfg(
                    KillSwitchMode::Off,
                )))
                .await
            } else {
                ctrl.handle_request(DaemonRequest::ConnectOpenVpn(sample_ovpn_cfg(
                    KillSwitchMode::Off,
                )))
                .await
            }
        }));
    }

    for t in tasks {
        let resp = t.await.unwrap();
        assert!(matches!(resp, DaemonResponse::Status { .. }));
    }

    // 5 total tunnel starts -> 4 superseded tunnels must have received stop(), leaving exactly 1 active.
    let total_starts = wg.starts.load(Ordering::SeqCst) + ovpn.starts.load(Ordering::SeqCst);
    let total_stops = wg.stops.load(Ordering::SeqCst) + ovpn.stops.load(Ordering::SeqCst);
    assert_eq!(total_starts, 5);
    assert_eq!(total_stops, 4);
}

#[tokio::test]
async fn test_atomic_switch_keeps_pf_killswitch_active_across_wg_to_ovpn() {
    let dir = tempdir().unwrap();
    let paths = DaemonPaths::in_dir(dir.path());
    let runner = RecordingRunner::new();
    let controller = DaemonController::new(
        paths,
        runner.clone(),
        MockWgEngine::new(Duration::ZERO),
        MockOvpnLauncher::new(Duration::ZERO),
    );

    let wg_resp = controller
        .handle_request(DaemonRequest::ConnectWireGuard(sample_wg_cfg(
            KillSwitchMode::On,
        )))
        .await;
    assert!(matches!(
        wg_resp,
        DaemonResponse::Status {
            state: ConnectionState::Connected,
            kill_switch: KillSwitchMode::On,
            ..
        }
    ));

    let ovpn_resp = controller
        .handle_request(DaemonRequest::ConnectOpenVpn(sample_ovpn_cfg(
            KillSwitchMode::On,
        )))
        .await;
    assert!(matches!(
        ovpn_resp,
        DaemonResponse::Status {
            state: ConnectionState::Connected,
            kill_switch: KillSwitchMode::On,
            ..
        }
    ));

    let calls = runner.calls();
    // pf must NEVER be flushed (-F all) or released (-X) during an active switch!
    let pf_disabled = calls.iter().any(|c| {
        c.program == "pfctl"
            && (c.args.iter().any(|a| a == "-F") || c.args.iter().any(|a| a == "-X"))
    });
    assert!(
        !pf_disabled,
        "pf kill switch must NEVER be disabled during WG <-> OVPN switch"
    );

    // At least one pfctl rule load must include BOTH endpoints simultaneously (atomic swap window)
    let saw_dual_endpoints = calls.iter().any(|c| {
        c.program == "pfctl"
            && c.stdin
                .as_deref()
                .map(|s| s.contains("198.51.100.10") && s.contains("203.0.113.25"))
                .unwrap_or(false)
    });
    assert!(
        saw_dual_endpoints,
        "pf rules must include both old WG and new OVPN endpoints during atomic switch"
    );
}

#[tokio::test]
async fn test_startup_recovery_cleans_dirty_snapshot_and_pf_token() {
    let dir = tempdir().unwrap();
    let paths = DaemonPaths::in_dir(dir.path());

    // Seed dirty state left by a prior SIGKILL crash
    let dirty_net = OriginalNetworkState {
        service_name: "Wi-Fi".to_string(),
        default_gateway: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        dns_servers: vec!["192.168.1.1".to_string()],
    };
    std::fs::write(
        &paths.original_net_path,
        serde_json::to_string_pretty(&dirty_net).unwrap(),
    )
    .unwrap();
    std::fs::write(&paths.pf_token_path, "555123456\n").unwrap();

    let runner = RecordingRunner::new();
    let controller = DaemonController::new(
        paths.clone(),
        runner.clone(),
        MockWgEngine::new(Duration::ZERO),
        MockOvpnLauncher::new(Duration::ZERO),
    );

    controller.recover_dirty_state().await.unwrap();

    assert!(!paths.original_net_path.exists());
    assert!(!paths.pf_token_path.exists());

    let calls = runner.calls();
    assert!(calls.iter().any(|c| {
        c.program == "networksetup" && c.args == vec!["-setdnsservers", "Wi-Fi", "192.168.1.1"]
    }));
    assert!(calls.iter().any(|c| {
        c.program == "pfctl" && c.args == vec!["-a", "com.privatevpn.killswitch", "-F", "all"]
    }));
    assert!(calls
        .iter()
        .any(|c| c.program == "pfctl" && c.args == vec!["-X", "555123456"]));
}

#[tokio::test]
async fn test_mid_session_openvpn_crash_keeps_pf_active_and_emits_error() {
    let dir = tempdir().unwrap();
    let paths = DaemonPaths::in_dir(dir.path());
    let runner = RecordingRunner::new();
    let ovpn = MockOvpnLauncher::new(Duration::ZERO);
    let controller = DaemonController::new(
        paths,
        runner.clone(),
        MockWgEngine::new(Duration::ZERO),
        ovpn.clone(),
    );

    let _ = controller
        .handle_request(DaemonRequest::ConnectOpenVpn(sample_ovpn_cfg(
            KillSwitchMode::On,
        )))
        .await;

    // Simulate mid-session OpenVPN process crash
    ovpn.trigger_crash(Some(1));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let status = controller.handle_request(DaemonRequest::Status).await;
    match status {
        DaemonResponse::Status {
            state: ConnectionState::Error { message },
            kill_switch,
            ..
        } => {
            assert!(message.contains("OpenVPN"));
            assert_eq!(kill_switch, KillSwitchMode::On);
        }
        other => panic!("expected Error state with KillSwitch On, got {other:?}"),
    }

    // Verify pf was NOT disabled on crash
    let pf_disabled = runner.calls().iter().any(|c| {
        c.program == "pfctl"
            && (c.args.iter().any(|a| a == "-F") || c.args.iter().any(|a| a == "-X"))
    });
    assert!(!pf_disabled, "pf kill switch must stay active after mid-session OpenVPN crash");
}

#[tokio::test]
async fn test_wireguard_stale_handshake_transitions_to_degraded() {
    let dir = tempdir().unwrap();
    let paths = DaemonPaths::in_dir(dir.path());
    let runner = RecordingRunner::new();
    let controller = DaemonController::new(
        paths,
        runner,
        MockWgEngine::new_stale(),
        MockOvpnLauncher::new(Duration::ZERO),
    );

    let _ = controller
        .handle_request(DaemonRequest::ConnectWireGuard(sample_wg_cfg(
            KillSwitchMode::On,
        )))
        .await;

    controller.tick_stats_and_health().await;

    let status = controller.handle_request(DaemonRequest::Status).await;
    assert!(
        matches!(
            status,
            DaemonResponse::Status {
                state: ConnectionState::Degraded { .. },
                ..
            }
        ),
        "expected ConnectionState::Degraded on stale handshake (>180s), got {status:?}"
    );
}

#[tokio::test]
async fn test_net_watch_gateway_change_refreshes_endpoint_route_without_dropping_pf() {
    let dir = tempdir().unwrap();
    let paths = DaemonPaths::in_dir(dir.path());
    let runner = RecordingRunner::new();
    let controller = DaemonController::new(
        paths,
        runner.clone(),
        MockWgEngine::new(Duration::ZERO),
        MockOvpnLauncher::new(Duration::ZERO),
    );

    let _ = controller
        .handle_request(DaemonRequest::ConnectWireGuard(sample_wg_cfg(
            KillSwitchMode::On,
        )))
        .await;

    controller
        .handle_gateway_change(IpAddr::V4(Ipv4Addr::new(172, 20, 10, 1)))
        .await
        .unwrap();

    let calls = runner.calls();
    assert!(calls.iter().any(|c| {
        c.program == "route"
            && c.args == vec!["-n", "change", "-host", "198.51.100.10", "172.20.10.1"]
    }));
    let pf_disabled = calls.iter().any(|c| {
        c.program == "pfctl"
            && (c.args.iter().any(|a| a == "-F") || c.args.iter().any(|a| a == "-X"))
    });
    assert!(!pf_disabled, "pf kill switch must not drop during gateway change");
}

#[test]
fn test_install_and_uninstall_scripts_pf_conf_idempotent() {
    let dir = tempdir().unwrap();
    let pf_conf = dir.path().join("pf.conf");
    let pf_bak = dir.path().join("pf.conf.pvpn.bak");
    let original_content = "scrub-anchor \"com.apple/*\"\nnat-anchor \"com.apple/*\"\n";
    std::fs::write(&pf_conf, original_content).unwrap();

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let install_script = workspace_root.join("scripts/install-daemon.sh");
    let uninstall_script = workspace_root.join("scripts/uninstall-daemon.sh");

    // Run pf-anchor injection twice; anchor must appear exactly once
    for _ in 0..2 {
        let status = std::process::Command::new("bash")
            .arg(&install_script)
            .env("PVPN_PF_ONLY", "1")
            .env("PVPN_PF_CONF", &pf_conf)
            .env("PVPN_PF_BACKUP", &pf_bak)
            .status()
            .unwrap();
        assert!(status.success(), "install-daemon.sh --pf-only failed");
    }

    let updated = std::fs::read_to_string(&pf_conf).unwrap();
    let anchor_count = updated.matches("anchor \"com.privatevpn.killswitch\"").count();
    assert_eq!(anchor_count, 1, "anchor must be injected idempotently once:\n{updated}");

    // Uninstall restores original pf.conf
    let uninstall_status = std::process::Command::new("bash")
        .arg(&uninstall_script)
        .env("PVPN_PF_ONLY", "1")
        .env("PVPN_PF_CONF", &pf_conf)
        .env("PVPN_PF_BACKUP", &pf_bak)
        .status()
        .unwrap();
    assert!(uninstall_status.success(), "uninstall-daemon.sh --pf-only failed");

    let restored = std::fs::read_to_string(&pf_conf).unwrap();
    assert_eq!(restored, original_content);
}
