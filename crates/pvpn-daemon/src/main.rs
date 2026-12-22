use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use pvpn_core::DaemonRequest;
use pvpn_daemon::ipc_server::IpcServer;
use pvpn_daemon::net_exec::OsCommandRunner;
use pvpn_daemon::net_watch::run_network_watcher;
use pvpn_daemon::openvpn::OpenVpnSupervisor;
use pvpn_daemon::state::{DaemonController, DaemonPaths};
use pvpn_daemon::wireguard::GotaTunEngine;

const OWNER_UID_PATH: &str = "/etc/pvpn/owner_uid";

fn resolve_allowed_uid() -> u32 {
    if let Ok(env_uid) = std::env::var("PVPN_OWNER_UID") {
        if let Ok(uid) = env_uid.trim().parse::<u32>() {
            return uid;
        }
    }
    if let Ok(raw) = std::fs::read_to_string(OWNER_UID_PATH) {
        if let Ok(uid) = raw.trim().parse::<u32>() {
            return uid;
        }
    }
    unsafe { libc::geteuid() }
}

fn resolve_paths() -> DaemonPaths {
    if let Ok(dir) = std::env::var("PVPN_RUN_DIR") {
        if !dir.trim().is_empty() {
            return DaemonPaths::in_dir(&PathBuf::from(dir.trim()));
        }
    }
    DaemonPaths::production()
}

#[tokio::main]
async fn main() {
    let paths = resolve_paths();
    let allowed_uid = resolve_allowed_uid();

    let runner = Arc::new(OsCommandRunner);
    let wg = Arc::new(GotaTunEngine::new());
    let ovpn = Arc::new(OpenVpnSupervisor::new());

    let controller = Arc::new(DaemonController::new(
        paths.clone(),
        runner.clone(),
        wg,
        ovpn,
    ));

    // Recover any dirty state left behind by a prior SIGKILL or power loss.
    if let Err(e) = controller.recover_dirty_state().await {
        eprintln!("pvpn-daemon startup dirty-state recovery warning: {e}");
    }

    // 1-second stats broadcast & WireGuard handshake staleness monitor.
    let ticker_ctrl = Arc::clone(&controller);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            ticker_ctrl.tick_stats_and_health().await;
        }
    });

    // macOS default-gateway watcher (Wi-Fi switch & sleep/wake recovery).
    let watch_ctrl = Arc::clone(&controller);
    tokio::spawn(async move {
        run_network_watcher(watch_ctrl, runner).await;
    });

    let server = match IpcServer::bind(&paths.socket_path, allowed_uid, Arc::clone(&controller)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("pvpn-daemon failed to bind IPC socket {:?}: {e}", paths.socket_path);
            std::process::exit(1);
        }
    };

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
    let mut sigint =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).expect("SIGINT handler");

    tokio::select! {
        res = server.run() => {
            if let Err(e) = res {
                eprintln!("pvpn-daemon IPC server exited with error: {e}");
            }
        }
        _ = sigterm.recv() => {
            eprintln!("pvpn-daemon received SIGTERM, cleaning up network state...");
        }
        _ = sigint.recv() => {
            eprintln!("pvpn-daemon received SIGINT, cleaning up network state...");
        }
    }

    let _ = controller.handle_request(DaemonRequest::Disconnect).await;
}
