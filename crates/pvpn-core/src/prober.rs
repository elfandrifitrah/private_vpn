use std::cmp::Reverse;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::Semaphore;

use crate::regions::Region;
use crate::vpngate::RelayNode;

/// Default per-relay TCP connect probe timeout (1500 ms).
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

/// Default maximum concurrent TCP connect probes.
pub const DEFAULT_PROBE_MAX_CONCURRENCY: usize = 24;

/// Target selected by `select_fastest_in_region`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastestTarget<'a> {
    /// User's private Oracle Cloud US WireGuard anchor.
    PrivateUsAnchor,
    /// Fastest public VPN Gate OpenVPN relay in the requested region.
    PublicRelay(&'a RelayNode),
}

/// Probes each relay's `ip:port` using bounded concurrent TCP connect attempts.
///
/// Updates `measured_ping_ms` in place (`Some(ms)` on success, `None` on failure
/// or timeout) and returns the number of reachable relays.
pub async fn probe_relays(
    relays: &mut [RelayNode],
    timeout: Duration,
    max_concurrency: usize,
) -> usize {
    if relays.is_empty() {
        return 0;
    }

    let permits = max_concurrency.max(1);
    let semaphore = Arc::new(Semaphore::new(permits));
    let mut handles = Vec::with_capacity(relays.len());

    for (idx, relay) in relays.iter().enumerate() {
        let addr = SocketAddr::new(relay.ip, relay.port);
        let sem = Arc::clone(&semaphore);

        handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return (idx, None);
            };
            let start = Instant::now();
            let result = tokio::time::timeout(timeout, TcpStream::connect(addr)).await;
            let ping = match result {
                Ok(Ok(_stream)) => {
                    let ms = start.elapsed().as_millis();
                    Some(ms.min(u32::MAX as u128) as u32)
                }
                _ => None,
            };
            (idx, ping)
        }));
    }

    let mut reachable = 0usize;
    for handle in handles {
        if let Ok((idx, ping)) = handle.await {
            if ping.is_some() {
                reachable += 1;
            }
            relays[idx].measured_ping_ms = ping;
        }
    }

    reachable
}

/// Selects the fastest target in `region`.
///
/// - For `Region::Usa` when `private_us_configured` is `true`, always pins
///   `FastestTarget::PrivateUsAnchor` regardless of public relay pings.
/// - Otherwise picks the best public relay in `region` ordered by:
///   1. Reachable (`measured_ping_ms.is_some()`) before unreachable
///   2. Lowest `measured_ping_ms`
///   3. Highest `speed_bps`
///   4. Highest `score`
pub fn select_fastest_in_region<'a>(
    region: Region,
    private_us_configured: bool,
    relays: &'a [RelayNode],
) -> Option<FastestTarget<'a>> {
    if region == Region::Usa && private_us_configured {
        return Some(FastestTarget::PrivateUsAnchor);
    }

    relays
        .iter()
        .filter(|r| r.region == region)
        .min_by_key(|r| {
            (
                r.measured_ping_ms.is_none(),
                r.measured_ping_ms,
                Reverse(r.speed_bps),
                Reverse(r.score),
            )
        })
        .map(FastestTarget::PublicRelay)
}
