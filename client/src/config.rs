use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use directories::ProjectDirs;
use pinnace_core::identity::Identity;
use serde::{Deserialize, Serialize};

use crate::cloudflare::CloudflareAuth;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedHost {
    pub id: String,
    pub name: String,
    pub address: String,
    pub host_key: Option<String>,
    pub last_connected_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPrefs {
    pub swap_ctrl_cmd: bool,
    pub swap_alt_option: bool,
    pub audio_enabled: bool,
    pub full_chroma: bool,
    pub max_bitrate_mbps: u32,
    pub max_fps: u32,
    #[serde(default)]
    pub update_mirror: String,
}

impl Default for UserPrefs {
    fn default() -> Self {
        Self {
            swap_ctrl_cmd: cfg!(target_os = "windows"),
            swap_alt_option: false,
            audio_enabled: true,
            full_chroma: false,
            max_bitrate_mbps: 25,
            max_fps: 60,
            update_mirror: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub identity_cert_der_hex: String,
    pub identity_key_der_hex: String,
    #[serde(default)]
    pub saved_hosts: Vec<SavedHost>,
    #[serde(default)]
    pub prefs: UserPrefs,
    #[serde(default)]
    pub tailnet_state: Option<String>,
    #[serde(default)]
    pub cloudflare_auth: Option<CloudflareAuth>,
}

impl AppConfig {
    pub fn default_path() -> PathBuf {
        if let Some(dirs) = ProjectDirs::from("app", "pinnace", "PinnaceDesktop") {
            dirs.config_dir().join("config.json")
        } else {
            PathBuf::from("pinnace-desktop-config.json")
        }
    }

    pub fn load_or_create(path: &Path) -> Result<Self> {
        if path.exists() {
            let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
            if let Ok(cfg) = serde_json::from_str::<AppConfig>(&text) {
                // Validate identity parses cleanly
                if cfg.identity().is_ok() {
                    return Ok(cfg);
                }
            }
        }
        let identity = Identity::generate().context("generating P-256 device identity")?;
        let cfg = Self {
            identity_cert_der_hex: hex::encode(identity.certificate().as_ref()),
            identity_key_der_hex: hex::encode(identity.private_key_der()),
            saved_hosts: Vec::new(),
            prefs: UserPrefs::default(),
            tailnet_state: None,
            cloudflare_auth: None,
        };
        let _ = cfg.save(path);
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
    }

    pub fn identity(&self) -> Result<Identity> {
        let cert = hex::decode(&self.identity_cert_der_hex).context("decoding cert hex")?;
        let key = hex::decode(&self.identity_key_der_hex).context("decoding private key hex")?;
        Identity::from_der(cert, key).map_err(|e| anyhow::anyhow!("invalid saved identity: {e}"))
    }

    pub fn upsert_host(&mut self, name: String, address: String, host_key: Option<String>) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        if let Some(existing) = self.saved_hosts.iter_mut().find(|h| {
            (host_key.is_some() && h.host_key == host_key) || h.address == address
        }) {
            if !name.is_empty() {
                existing.name = name;
            }
            existing.address = address;
            if host_key.is_some() {
                existing.host_key = host_key;
            }
            existing.last_connected_unix = now;
        } else {
            let id = host_key
                .as_deref()
                .map(|k| k.chars().take(12).collect::<String>())
                .unwrap_or_else(|| format!("host-{now}"));
            self.saved_hosts.insert(
                0,
                SavedHost {
                    id,
                    name: if name.is_empty() { address.clone() } else { name },
                    address,
                    host_key,
                    last_connected_unix: now,
                },
            );
        }
        self.saved_hosts.sort_by(|a, b| b.last_connected_unix.cmp(&a.last_connected_unix));
    }

    pub fn remove_host(&mut self, id: &str) {
        self.saved_hosts.retain(|h| h.id != id);
    }

    pub fn pinned_key_for(&self, address: &str) -> Option<String> {
        self.saved_hosts
            .iter()
            .find(|h| h.address == address)
            .and_then(|h| h.host_key.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trip_and_identity() {
        let dir = std::env::temp_dir().join(format!("pinnace-desktop-test-{}", std::process::id()));
        let path = dir.join("config.json");
        let _ = fs::remove_dir_all(&dir);

        let mut cfg = AppConfig::load_or_create(&path).expect("create config");
        let key1 = cfg.identity().expect("valid identity").key().to_owned();
        cfg.upsert_host("My Mac".into(), "192.168.1.10:5988".into(), Some("deadbeef".into()));
        cfg.save(&path).expect("save config");

        let loaded = AppConfig::load_or_create(&path).expect("reload config");
        let key2 = loaded.identity().expect("valid reloaded identity").key().to_owned();
        assert_eq!(key1, key2);
        assert_eq!(loaded.saved_hosts.len(), 1);
        assert_eq!(loaded.saved_hosts[0].name, "My Mac");
        assert_eq!(loaded.pinned_key_for("192.168.1.10:5988").as_deref(), Some("deadbeef"));

        let _ = fs::remove_dir_all(&dir);
    }
}
