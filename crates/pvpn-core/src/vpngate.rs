use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ipc::TransportProto;
use crate::ovpn_sanitizer::sanitize_ovpn;
use crate::regions::{Region, TrustLevel};

/// Official VPN Gate public CSV feed URL.
pub const VPNGATE_API_URL: &str = "https://www.vpngate.net/api/iphone/";

/// A sanitized, region-mapped VPN Gate public OpenVPN relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayNode {
    pub id: String,
    pub host_name: String,
    pub ip: IpAddr,
    pub port: u16,
    pub proto: TransportProto,
    pub region: Region,
    pub country_short: String,
    pub country_long: String,
    pub score: u64,
    pub reported_ping_ms: Option<u32>,
    pub measured_ping_ms: Option<u32>,
    pub speed_bps: u64,
    pub sessions: u32,
    pub uptime_ms: u64,
    pub log_type: String,
    pub operator: String,
    pub trust: TrustLevel,
    pub sanitized_ovpn: String,
}

/// Snapshot of parsed VPN Gate relays with fetch timestamp and cache origin flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCatalog {
    pub fetched_at_unix: i64,
    pub from_cache: bool,
    pub relays: Vec<RelayNode>,
}

/// Errors returned when both live VPN Gate fetch and local cache fallback fail.
#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("cached relay catalog is corrupt: {0}")]
    CacheCorrupt(String),
    #[error("failed to fetch VPN Gate catalog ({fetch_error}) and cache fallback failed ({cache_error})")]
    FetchAndCacheFailed {
        fetch_error: String,
        cache_error: String,
    },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Parses the 15-column VPN Gate CSV payload, skipping `*` and `#` lines and
/// silently discarding rows with invalid IPs, unmapped countries, bad Base64,
/// or `.ovpn` configs rejected by `sanitize_ovpn`.
pub fn parse_vpngate_csv(csv_text: &str, auth_file_path: &str) -> Vec<RelayNode> {
    let filtered: String = csv_text
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('*') && !trimmed.starts_with('#')
        })
        .collect::<Vec<_>>()
        .join("\n");

    if filtered.is_empty() {
        return Vec::new();
    }

    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(filtered.as_bytes());

    let mut relays: Vec<RelayNode> = Vec::new();
    let mut index_by_ip: HashMap<IpAddr, usize> = HashMap::new();

    for record in reader.records().flatten() {
        if record.len() < 15 {
            continue;
        }

        let host_name = record[0].trim().to_string();
        let Ok(ip) = record[1].trim().parse::<IpAddr>() else {
            continue;
        };
        let score = record[2].trim().parse::<u64>().unwrap_or(0);
        let reported_ping_ms = record[3].trim().parse::<u32>().ok();
        let speed_bps = record[4].trim().parse::<u64>().unwrap_or(0);
        let country_long = record[5].trim().to_string();
        let country_short = record[6].trim().to_ascii_uppercase();
        let Some(region) = Region::from_iso2(&country_short) else {
            continue;
        };
        let sessions = record[7].trim().parse::<u32>().unwrap_or(0);
        let uptime_ms = record[8].trim().parse::<u64>().unwrap_or(0);
        // Columns 9 (TotalUsers) and 10 (TotalTraffic) are informational only.
        let log_type = record[11].trim().to_string();
        let operator = record[12].trim().to_string();
        // Column 13 (Message) is informational only.
        let b64_clean: String = record[14]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();

        let Ok(ovpn_bytes) = BASE64.decode(b64_clean.as_bytes()) else {
            continue;
        };
        let Ok(raw_ovpn) = String::from_utf8(ovpn_bytes) else {
            continue;
        };
        let Ok(sanitized) = sanitize_ovpn(&raw_ovpn, ip, auth_file_path) else {
            continue;
        };

        let id = format!(
            "{}:{}:{}",
            ip,
            sanitized.remote_port,
            sanitized.proto.as_str()
        );

        let node = RelayNode {
            id,
            host_name,
            ip,
            port: sanitized.remote_port,
            proto: sanitized.proto,
            region,
            country_short,
            country_long,
            score,
            reported_ping_ms,
            measured_ping_ms: None,
            speed_bps,
            sessions,
            uptime_ms,
            log_type,
            operator,
            trust: TrustLevel::PublicRelay,
            sanitized_ovpn: sanitized.config_text,
        };

        if let Some(&existing_idx) = index_by_ip.get(&ip) {
            if node.score > relays[existing_idx].score {
                relays[existing_idx] = node;
            }
        } else {
            index_by_ip.insert(ip, relays.len());
            relays.push(node);
        }
    }

    relays
}

/// Atomically writes `RelayCatalog` JSON to `cache_path` (temp sibling file + rename).
pub fn save_catalog_atomic(cache_path: &Path, catalog: &RelayCatalog) -> Result<(), CatalogError> {
    if let Some(parent) = cache_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let payload = serde_json::to_vec_pretty(catalog)?;
    let tmp_name = format!(
        ".{}.tmp.{}",
        cache_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("relays_cache.json"),
        std::process::id()
    );
    let tmp_path = cache_path.with_file_name(tmp_name);
    std::fs::write(&tmp_path, payload)?;
    std::fs::rename(&tmp_path, cache_path)?;
    Ok(())
}

/// Loads a cached `RelayCatalog` from disk, marking `from_cache = true`.
pub fn load_catalog_cache(cache_path: &Path) -> Result<RelayCatalog, CatalogError> {
    let bytes = std::fs::read(cache_path)?;
    let mut catalog: RelayCatalog = serde_json::from_slice(&bytes)
        .map_err(|err| CatalogError::CacheCorrupt(err.to_string()))?;
    catalog.from_cache = true;
    Ok(catalog)
}

/// Fetches the live VPN Gate CSV feed, sanitizes and caches it atomically, and
/// falls back to `cache_path` (preserving its `fetched_at_unix` timestamp and
/// setting `from_cache = true`) if the network request fails.
pub async fn fetch_or_load_catalog(
    client: &reqwest::Client,
    url: &str,
    cache_path: &Path,
    auth_file_path: &str,
) -> Result<RelayCatalog, CatalogError> {
    let fetch_result: Result<String, reqwest::Error> = async {
        let resp = client.get(url).send().await?.error_for_status()?;
        resp.text().await
    }
    .await;

    match fetch_result {
        Ok(csv_text) => {
            let relays = parse_vpngate_csv(&csv_text, auth_file_path);
            let catalog = RelayCatalog {
                fetched_at_unix: now_unix_secs(),
                from_cache: false,
                relays,
            };
            // Best-effort atomic cache update; live catalog is still returned on write error.
            let _ = save_catalog_atomic(cache_path, &catalog);
            Ok(catalog)
        }
        Err(fetch_err) => match load_catalog_cache(cache_path) {
            Ok(cached) => Ok(cached),
            Err(err @ CatalogError::CacheCorrupt(_)) => Err(err),
            Err(cache_err) => Err(CatalogError::FetchAndCacheFailed {
                fetch_error: fetch_err.to_string(),
                cache_error: cache_err.to_string(),
            }),
        },
    }
}
