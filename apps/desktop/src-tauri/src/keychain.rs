use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

/// macOS Keychain service name for Private VPN WireGuard secrets.
pub const KEYCHAIN_SERVICE: &str = "com.privatevpn.wireguard";

/// macOS Keychain account name for the Oracle US WireGuard client private key.
pub const KEYCHAIN_ACCOUNT_ORACLE_US: &str = "oracle-us-private-key";

/// Non-secret Oracle US configuration filename stored in Application Support.
pub const ORACLE_CONFIG_FILENAME: &str = "oracle_us.json";

/// Cached VPN Gate relay catalog filename stored in Application Support.
pub const RELAYS_CACHE_FILENAME: &str = "relays_cache.json";

/// Errors returned by Keychain or non-secret config persistence operations.
#[derive(Debug, Error)]
pub enum KeychainError {
    #[error("keychain error: {0}")]
    Keyring(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid Oracle US configuration: {0}")]
    InvalidConfig(String),
    #[error("could not resolve user HOME directory")]
    MissingHomeDir,
}

/// Non-secret Oracle Cloud US WireGuard anchor settings persisted to disk.
///
/// The client private key is NEVER stored in this struct or written to disk;
/// it lives exclusively in macOS Keychain via [`SecretStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleUsConfig {
    pub endpoint_ip: String,
    pub port: u16,
    pub server_public_key: String,
}

/// Abstract secret store allowing deterministic unit testing without touching
/// the real macOS Keychain.
pub trait SecretStore: Send + Sync {
    fn set_secret(&self, service: &str, account: &str, secret: &str) -> Result<(), KeychainError>;
    fn get_secret(&self, service: &str, account: &str) -> Result<Option<String>, KeychainError>;
    fn delete_secret(&self, service: &str, account: &str) -> Result<(), KeychainError>;
}

/// Production secret store backed by macOS Keychain via the `keyring` crate.
#[derive(Debug, Default, Clone, Copy)]
pub struct MacOsKeychainStore;

impl SecretStore for MacOsKeychainStore {
    fn set_secret(&self, service: &str, account: &str, secret: &str) -> Result<(), KeychainError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| KeychainError::Keyring(e.to_string()))?;
        entry
            .set_password(secret)
            .map_err(|e| KeychainError::Keyring(e.to_string()))
    }

    fn get_secret(&self, service: &str, account: &str) -> Result<Option<String>, KeychainError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| KeychainError::Keyring(e.to_string()))?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(KeychainError::Keyring(err.to_string())),
        }
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), KeychainError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| KeychainError::Keyring(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(KeychainError::Keyring(err.to_string())),
        }
    }
}

/// Returns `~/Library/Application Support/private-vpn`.
pub fn app_support_dir() -> Result<PathBuf, KeychainError> {
    let home = std::env::var_os("HOME").ok_or(KeychainError::MissingHomeDir)?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("Application Support")
        .join("private-vpn"))
}

/// Returns `~/Library/Application Support/private-vpn/oracle_us.json`.
pub fn default_oracle_config_path() -> Result<PathBuf, KeychainError> {
    Ok(app_support_dir()?.join(ORACLE_CONFIG_FILENAME))
}

/// Returns `~/Library/Application Support/private-vpn/relays_cache.json`.
pub fn default_relays_cache_path() -> Result<PathBuf, KeychainError> {
    Ok(app_support_dir()?.join(RELAYS_CACHE_FILENAME))
}

/// Validates and persists the Oracle US config:
/// - Writes ONLY `client_private_key` to [`SecretStore`] (`KEYCHAIN_SERVICE` / `KEYCHAIN_ACCOUNT_ORACLE_US`).
/// - Writes ONLY non-secret fields (`endpoint_ip`, `port`, `server_public_key`) atomically to `config_path`.
pub fn save_oracle_us_config_to(
    config_path: &Path,
    store: &dyn SecretStore,
    config: &OracleUsConfig,
    client_private_key: &str,
) -> Result<(), KeychainError> {
    let endpoint_ip = config.endpoint_ip.trim();
    if endpoint_ip.parse::<IpAddr>().is_err() {
        return Err(KeychainError::InvalidConfig(format!(
            "endpoint_ip '{}' is not a valid IP address",
            endpoint_ip
        )));
    }
    if config.port == 0 {
        return Err(KeychainError::InvalidConfig(
            "port must be between 1 and 65535".to_string(),
        ));
    }
    let server_public_key = config.server_public_key.trim();
    if server_public_key.is_empty() {
        return Err(KeychainError::InvalidConfig(
            "server_public_key must not be empty".to_string(),
        ));
    }
    let trimmed_private_key = client_private_key.trim();
    if trimmed_private_key.is_empty() {
        return Err(KeychainError::InvalidConfig(
            "client_private_key must not be empty".to_string(),
        ));
    }

    // Store private key in Keychain first so disk config is never written if Keychain fails.
    store.set_secret(
        KEYCHAIN_SERVICE,
        KEYCHAIN_ACCOUNT_ORACLE_US,
        trimmed_private_key,
    )?;

    let sanitized_config = OracleUsConfig {
        endpoint_ip: endpoint_ip.to_string(),
        port: config.port,
        server_public_key: server_public_key.to_string(),
    };

    if let Some(parent) = config_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let payload = serde_json::to_vec_pretty(&sanitized_config)?;
    let tmp_name = format!(
        ".{}.tmp.{}",
        config_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(ORACLE_CONFIG_FILENAME),
        std::process::id()
    );
    let tmp_path = config_path.with_file_name(tmp_name);
    std::fs::write(&tmp_path, payload)?;
    std::fs::rename(&tmp_path, config_path)?;

    Ok(())
}

/// Loads the non-secret Oracle US configuration from `config_path`, if present.
pub fn load_oracle_us_config_from(config_path: &Path) -> Result<Option<OracleUsConfig>, KeychainError> {
    match std::fs::read(config_path) {
        Ok(bytes) => {
            let cfg: OracleUsConfig = serde_json::from_slice(&bytes)?;
            Ok(Some(cfg))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(KeychainError::Io(err)),
    }
}

/// Reads the Oracle US WireGuard client private key from [`SecretStore`], wrapped in
/// [`Zeroizing`] so the memory is scrubbed on drop.
pub fn load_oracle_us_private_key(
    store: &dyn SecretStore,
) -> Result<Option<Zeroizing<String>>, KeychainError> {
    let secret = store.get_secret(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_ORACLE_US)?;
    Ok(secret
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new))
}

/// Returns `true` when both the non-secret JSON config and the Keychain private key exist.
pub fn is_oracle_us_configured(config_path: &Path, store: &dyn SecretStore) -> bool {
    let has_config = matches!(load_oracle_us_config_from(config_path), Ok(Some(_)));
    if !has_config {
        return false;
    }
    matches!(load_oracle_us_private_key(store), Ok(Some(_)))
}
