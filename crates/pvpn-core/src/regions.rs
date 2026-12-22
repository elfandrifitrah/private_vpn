use serde::{Deserialize, Serialize};

/// The 8 fixed geographic regions supported by PrivateVPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Region {
    Usa,
    NorthAmerica,
    Europe,
    MiddleEast,
    Latam,
    AsiaPacific,
    Australia,
    NewZealand,
}

const ALL_REGIONS: [Region; 8] = [
    Region::Usa,
    Region::NorthAmerica,
    Region::Europe,
    Region::MiddleEast,
    Region::Latam,
    Region::AsiaPacific,
    Region::Australia,
    Region::NewZealand,
];

impl Region {
    /// Returns all 8 regions in deterministic UI display order (USA pinned first).
    pub fn all() -> &'static [Region] {
        &ALL_REGIONS
    }

    /// Maps an ISO-3166 alpha-2 country code (case-insensitive) to one of the 8 regions.
    pub fn from_iso2(code: &str) -> Option<Region> {
        let normalized = code.trim().to_ascii_uppercase();
        match normalized.as_str() {
            "US" => Some(Region::Usa),
            "CA" | "MX" => Some(Region::NorthAmerica),
            "GB" | "DE" | "FR" | "NL" | "CH" | "SE" | "NO" | "FI" | "DK" | "IE" | "ES" | "PT"
            | "IT" | "AT" | "BE" | "PL" | "CZ" | "RO" | "BG" | "GR" | "UA" | "EE" | "LV" | "LT"
            | "HU" | "SK" | "HR" | "RS" | "IS" | "LU" | "MD" => Some(Region::Europe),
            "AE" | "SA" | "IL" | "QA" | "KW" | "BH" | "OM" | "JO" | "TR" | "EG" | "LB" | "IQ" => {
                Some(Region::MiddleEast)
            }
            "BR" | "AR" | "CL" | "CO" | "PE" | "UY" | "PY" | "EC" | "VE" | "BO" | "CR" | "PA"
            | "GT" | "DO" | "SV" | "HN" | "NI" | "PR" => Some(Region::Latam),
            "SG" | "JP" | "KR" | "TW" | "HK" | "ID" | "MY" | "TH" | "VN" | "PH" | "IN" | "BD"
            | "PK" | "LK" | "KH" | "MN" | "KZ" => Some(Region::AsiaPacific),
            "AU" => Some(Region::Australia),
            "NZ" => Some(Region::NewZealand),
            _ => None,
        }
    }

    /// Human-readable label for UI and menu bar rendering.
    pub fn display_name(&self) -> &'static str {
        match self {
            Region::Usa => "USA",
            Region::NorthAmerica => "North America",
            Region::Europe => "Europe",
            Region::MiddleEast => "Middle East",
            Region::Latam => "LATAM",
            Region::AsiaPacific => "Asia Pacific",
            Region::Australia => "Australia",
            Region::NewZealand => "New Zealand",
        }
    }
}

/// Trust boundary label shown explicitly for every server node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrustLevel {
    /// User-owned Oracle Cloud Always Free WireGuard server (private, AdGuard Home DNS).
    PrivateAnchor,
    /// Volunteer-operated public OpenVPN relay from VPN Gate.
    PublicRelay,
}

/// Static metadata for vetted non-P2P free-tier backup VPN apps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupProviderInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub monthly_quota: &'static str,
    pub countries: &'static [&'static str],
    pub regions: &'static [Region],
    pub url: &'static str,
    pub notes: &'static str,
}

const VETTED_BACKUP_PROVIDERS: [BackupProviderInfo; 2] = [
    BackupProviderInfo {
        id: "windscribe-free",
        name: "Windscribe Free",
        monthly_quota: "10 GB/mo",
        countries: &["US", "CA", "UK", "FR", "DE", "NL", "CH", "NO", "RO", "HK"],
        regions: &[
            Region::Usa,
            Region::NorthAmerica,
            Region::Europe,
            Region::AsiaPacific,
        ],
        url: "https://windscribe.com",
        notes: "Non-P2P vetted free tier with 10 GB/month (confirmed email) covering North America, Europe, and Hong Kong.",
    },
    BackupProviderInfo {
        id: "privadovpn-free",
        name: "PrivadoVPN Free",
        monthly_quota: "10 GB/mo",
        countries: &["US", "CA", "MX", "AR", "BR", "UK", "FR", "DE", "NL", "CH"],
        regions: &[
            Region::Usa,
            Region::NorthAmerica,
            Region::Latam,
            Region::Europe,
        ],
        url: "https://privadovpn.com",
        notes: "Non-P2P vetted free tier with 10 GB/month covering North America, LATAM (AR/BR), and Europe.",
    },
];

/// Returns vetted free-tier backup VPN apps (strictly excluding P2P residential-proxy VPNs).
pub fn vetted_backup_providers() -> &'static [BackupProviderInfo] {
    &VETTED_BACKUP_PROVIDERS
}
