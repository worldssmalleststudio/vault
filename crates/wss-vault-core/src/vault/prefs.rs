use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::crypto::atomic_io::write_atomic_secure;
use crate::error::VaultError;
use crate::sync::config::DEFAULT_SYNC_FILENAME;
use crate::sync::detect::DetectedSyncFolder;

/// Non-sensitive UI preferences stored locally in `~/.local/share/wss-vault/prefs.json`.
/// NEVER stores master passphrases, vault keys, or cloud sync credentials.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppPreferences {
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default)]
    pub last_vault_path: Option<String>,
    #[serde(default)]
    pub recent_vault_paths: Vec<String>,
    #[serde(default = "default_auto_lock_seconds")]
    pub auto_lock_seconds: u32,
}

fn default_theme() -> String {
    "dark".to_string()
}

fn default_auto_lock_seconds() -> u32 {
    300
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            last_vault_path: None,
            recent_vault_paths: Vec::new(),
            auto_lock_seconds: default_auto_lock_seconds(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableVaultInfo {
    pub vault_path: PathBuf,
    pub exists: bool,
    pub reason: String,
}

/// Detects whether WSS Vault is running in Portable USB/Pendrive mode relative to `exe_path`.
///
/// Triggers when:
/// 1. `<exe_dir>/wss-vault.wssvault` (or any `*.wssvault` file) sits next to the executable
/// 2. `<exe_dir>/Vault/` directory exists
/// 3. `<exe_dir>/../Vault/` directory exists (e.g. `<USB>/Apps/wss-vault` + `<USB>/Vault/`)
pub fn detect_portable_vault_for_exe(exe_path: &Path) -> Option<PortableVaultInfo> {
    let exe_dir = exe_path.parent()?;

    // 1. Direct sibling `wss-vault.wssvault`
    let sibling_default = exe_dir.join(DEFAULT_SYNC_FILENAME);
    if sibling_default.is_file() {
        return Some(PortableVaultInfo {
            vault_path: sibling_default,
            exists: true,
            reason: "Sibling vault file next to binary".to_string(),
        });
    }

    // 2. Any sibling `*.wssvault` next to binary
    if let Some(found) = first_vault_file_in(exe_dir) {
        return Some(PortableVaultInfo {
            vault_path: found,
            exists: true,
            reason: "Portable vault file next to binary".to_string(),
        });
    }

    // 3. Sibling `Vault/` directory (case-insensitive)
    if let Some(vault_dir) = find_case_insensitive_dir(exe_dir, "vault") {
        let candidate = first_vault_file_in(&vault_dir)
            .unwrap_or_else(|| vault_dir.join(DEFAULT_SYNC_FILENAME));
        let exists = candidate.is_file();
        return Some(PortableVaultInfo {
            vault_path: candidate,
            exists,
            reason: "Portable ./Vault folder".to_string(),
        });
    }

    // 4. Parent-sibling `../Vault/` directory (e.g., USB `/Apps/wss-vault` -> `/Vault/`)
    if let Some(parent_dir) = exe_dir.parent() {
        if let Some(vault_dir) = find_case_insensitive_dir(parent_dir, "vault") {
            let candidate = first_vault_file_in(&vault_dir)
                .unwrap_or_else(|| vault_dir.join(DEFAULT_SYNC_FILENAME));
            let exists = candidate.is_file();
            return Some(PortableVaultInfo {
                vault_path: candidate,
                exists,
                reason: "Portable ../Vault folder".to_string(),
            });
        }
    }

    None
}

/// Detects Portable USB mode for the currently running binary.
pub fn detect_portable_vault() -> Option<PortableVaultInfo> {
    let exe = std::env::current_exe().ok()?;
    detect_portable_vault_for_exe(&exe)
}

/// Returns true when the current executable is running in Portable USB mode.
pub fn is_portable_mode() -> bool {
    detect_portable_vault().is_some()
}

/// Resolves a safe, visible default vault path (NEVER hidden inside `~/.local/share`
/// and NEVER defaulting a new primary vault onto a plugged-in removable USB pendrive):
/// 1. Portable USB vault path ONLY if the binary itself is actively running in Portable Mode
/// 2. Safe local visible path on this computer: `~/Documents/WSSVault/wss-vault.wssvault`
pub fn smart_default_vault_path_in(
    portable: Option<&PortableVaultInfo>,
    _detected_folders: &[DetectedSyncFolder],
    docs_dir: Option<&Path>,
    home_dir: Option<&Path>,
) -> PathBuf {
    if let Some(p) = portable {
        return p.vault_path.clone();
    }

    if let Some(docs) = docs_dir {
        return docs.join("WSSVault").join(DEFAULT_SYNC_FILENAME);
    }

    if let Some(home) = home_dir {
        return home
            .join("Documents")
            .join("WSSVault")
            .join(DEFAULT_SYNC_FILENAME);
    }

    PathBuf::from("WSSVault").join(DEFAULT_SYNC_FILENAME)
}

pub fn default_vault_path() -> PathBuf {
    let portable = detect_portable_vault();
    let home = dirs::home_dir();
    let docs = dirs::document_dir().or_else(|| home.as_ref().map(|h| h.join("Documents")));
    smart_default_vault_path_in(portable.as_ref(), &[], docs.as_deref(), home.as_deref())
}

/// Helper for tests that inject custom filesystem roots.
pub fn smart_default_vault_path_for_roots(
    exe_path: Option<&Path>,
    home_dir: Option<&Path>,
    docs_dir: Option<&Path>,
    media_roots: &[PathBuf],
    env_onedrive: Option<&Path>,
) -> PathBuf {
    let portable = exe_path.and_then(detect_portable_vault_for_exe);
    let detected =
        crate::sync::detect::detect_sync_folders_in(home_dir, docs_dir, media_roots, env_onedrive);
    smart_default_vault_path_in(portable.as_ref(), &detected, docs_dir, home_dir)
}

pub fn app_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("wss-vault")
}

pub fn prefs_path() -> PathBuf {
    app_data_dir().join("prefs.json")
}

pub fn load_preferences() -> AppPreferences {
    let path = prefs_path();
    let Ok(bytes) = fs::read(&path) else {
        return AppPreferences::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub fn save_preferences(prefs: &AppPreferences) -> Result<(), VaultError> {
    if is_portable_mode() {
        // In Portable USB mode, avoid cluttering the host OS filesystem.
        return Ok(());
    }
    let path = prefs_path();
    let bytes = serde_json::to_vec_pretty(prefs)?;
    write_atomic_secure(&path, &bytes)
}

pub fn record_recent_vault(path_str: &str) {
    if is_portable_mode() {
        return;
    }
    let mut prefs = load_preferences();
    prefs.last_vault_path = Some(path_str.to_string());
    prefs.recent_vault_paths.retain(|p| p != path_str);
    prefs.recent_vault_paths.insert(0, path_str.to_string());
    prefs.recent_vault_paths.truncate(6);
    let _ = save_preferences(&prefs);
}

fn first_vault_file_in(dir: &Path) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    let exact = dir.join(DEFAULT_SYNC_FILENAME);
    if exact.is_file() {
        return Some(exact);
    }
    let mut matches: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|ext| ext.to_str())
                    .map(|ext| ext.eq_ignore_ascii_case("wssvault"))
                    .unwrap_or(false)
        })
        .collect();
    matches.sort();
    matches.into_iter().next()
}

fn find_case_insensitive_dir(parent: &Path, target_lower: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(parent).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if name.to_ascii_lowercase() == target_lower {
                    return Some(p);
                }
            }
        }
    }
    None
}
