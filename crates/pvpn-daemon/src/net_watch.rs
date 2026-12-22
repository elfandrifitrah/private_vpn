use std::net::IpAddr;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

use crate::net_exec::CommandRunner;
use crate::routes::RouteManager;
use crate::state::DaemonController;

/// Watches macOS `State:/Network/Global/IPv4` changes via `scutil` and refreshes
/// the active VPN endpoint host route whenever the physical default gateway changes
/// (e.g., Wi-Fi switch or sleep/wake) without dropping active `pf` kill switch rules.
pub async fn run_network_watcher(
    controller: Arc<DaemonController>,
    runner: Arc<dyn CommandRunner>,
) {
    let routes = RouteManager::new(runner);
    let mut last_gateway: Option<IpAddr> = routes.discover_default_gateway().ok().map(|(gw, _)| gw);

    loop {
        if let Ok(mut child) = Command::new("scutil")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin
                    .write_all(b"n.add State:/Network/Global/IPv4\nn.watch\n")
                    .await;
                let _ = stdin.flush().await;
            }

            if let Some(stdout) = child.stdout.take() {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if line.contains("State:/Network/Global/IPv4") || line.contains("changedKey") {
                        if let Ok((new_gw, _)) = routes.discover_default_gateway() {
                            if last_gateway != Some(new_gw) {
                                last_gateway = Some(new_gw);
                                if let Err(e) = controller.handle_gateway_change(new_gw).await {
                                    tracing::warn!("gateway route refresh failed: {e}");
                                }
                            }
                        }
                    }
                }
            }
            let _ = child.wait().await;
        }

        // Backoff before restarting scutil watcher if it exited.
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
