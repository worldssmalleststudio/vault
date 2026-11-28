use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::crypto::atomic_io::write_atomic_secure;
use crate::error::VaultError;
use crate::sync::config::DEFAULT_SYNC_FILENAME;
use crate::sync::detect::DetectedSyncFolder;

pub const DEFAULT_UI_SCALE: f64 = 1.0;
pub const MIN_UI_SCALE: f64 = 0.85;
pub const MAX_UI_SCALE: f64 = 1.25;

pub fn clamp_ui_scale(scale: f64) -> f64 {
    if !scale.is_finite() {
        DEFAULT_UI_SCALE
    } else {
        scale.clamp(MIN_UI_SCALE, MAX_UI_SCALE)
    }
}

/// Non-sensitive UI preferences stored locally in `~/.local/share/wss-vault/prefs.json`.
/// NEVER stores master passphrases, vault keys, or cloud sync credentials.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppPreferences {
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default)]
    pub last_vault_path: Option<String>,
    #[serde(default)]
    pub recent_vault_paths: Vec<String>,
    #[serde(default = "default_auto_lock_seconds")]
    pub auto_lock_seconds: u32,
    /// Clipboard auto-clear timeout in seconds. 0 means never. Default: 20.
    #[serde(default = "default_clipboard_clear_seconds")]
    pub clipboard_clear_seconds: u64,
    #[serde(default = "default_ui_scale")]
    pub ui_scale: f64,
    /// Opt-in privacy setting to fetch website favicons for domains outside the built-in
    /// offline Simple Icons pack. Defaults to `false` (100% zero-network by default) and is
    /// always forced `false` in Portable USB Mode.
    #[serde(default)]
    pub fetch_favicons: bool,
}

fn default_theme() -> String {
    "dark".to_string()
}

fn default_auto_lock_seconds() -> u32 {
    900
}

fn default_clipboard_clear_seconds() -> u64 {
    20
}

fn default_ui_scale() -> f64 {
    DEFAULT_UI_SCALE
}

impl AppPreferences {
    pub fn effective_ui_scale(&self) -> f64 {
        clamp_ui_scale(self.ui_scale)
    }

    pub fn set_ui_scale(&mut self, scale: f64) {
        self.ui_scale = clamp_ui_scale(scale);
    }

    /// Returns whether online favicon loading is actively allowed.
    /// Always returns `false` in Portable USB Mode so zero host cache files are written.
    pub fn effective_fetch_favicons(&self, portable_mode: bool) -> bool {
        !portable_mode && self.fetch_favicons
    }
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            last_vault_path: None,
            recent_vault_paths: Vec::new(),
            auto_lock_seconds: default_auto_lock_seconds(),
            clipboard_clear_seconds: default_clipboard_clear_seconds(),
            ui_scale: default_ui_scale(),
            fetch_favicons: false,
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

pub fn load_preferences_from(path: &Path) -> AppPreferences {
    let Ok(bytes) = fs::read(path) else {
        return AppPreferences::default();
    };
    let mut prefs: AppPreferences = serde_json::from_slice(&bytes).unwrap_or_default();
    prefs.ui_scale = clamp_ui_scale(prefs.ui_scale);
    prefs
}

pub fn save_preferences_to(path: &Path, prefs: &AppPreferences) -> Result<(), VaultError> {
    let mut sanitized = prefs.clone();
    sanitized.ui_scale = clamp_ui_scale(sanitized.ui_scale);
    let bytes = serde_json::to_vec_pretty(&sanitized)?;
    write_atomic_secure(path, &bytes)
}

pub fn load_preferences() -> AppPreferences {
    load_preferences_from(&prefs_path())
}

pub fn save_preferences(prefs: &AppPreferences) -> Result<(), VaultError> {
    if is_portable_mode() {
        // In Portable USB mode, avoid cluttering the host OS filesystem.
        return Ok(());
    }
    save_preferences_to(&prefs_path(), prefs)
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

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_ui_scale_default_clamping_persistence_and_legacy_compat() {
        // 1. Default is 1.0
        let def = AppPreferences::default();
        assert!((def.ui_scale - 1.0).abs() < f64::EPSILON);
        assert!((def.effective_ui_scale() - 1.0).abs() < f64::EPSILON);

        // 2. Clamping bounds 0.85..=1.25 and non-finite fallback
        assert!((clamp_ui_scale(0.50) - MIN_UI_SCALE).abs() < f64::EPSILON);
        assert!((clamp_ui_scale(2.50) - MAX_UI_SCALE).abs() < f64::EPSILON);
        assert!((clamp_ui_scale(0.95) - 0.95).abs() < f64::EPSILON);
        assert!((clamp_ui_scale(1.10) - 1.10).abs() < f64::EPSILON);
        assert!((clamp_ui_scale(f64::NAN) - DEFAULT_UI_SCALE).abs() < f64::EPSILON);
        assert!((clamp_ui_scale(f64::INFINITY) - DEFAULT_UI_SCALE).abs() < f64::EPSILON);

        // 3. Backward-compatible deserialization of legacy prefs.json missing ui_scale
        let legacy_json = r#"{"theme":"light","auto_lock_seconds":600}"#;
        let legacy: AppPreferences = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.theme, "light");
        assert_eq!(legacy.auto_lock_seconds, 600);
        assert!((legacy.ui_scale - 1.0).abs() < f64::EPSILON);

        // 4. Round-trip persistence & clamping on load/save
        let dir = std::env::temp_dir().join(format!("wss-prefs-scale-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("prefs.json");

        let mut prefs = AppPreferences::default();
        prefs.set_ui_scale(0.95);
        save_preferences_to(&file, &prefs).unwrap();
        let loaded = load_preferences_from(&file);
        assert!((loaded.ui_scale - 0.95).abs() < f64::EPSILON);

        // Out-of-bounds value hand-edited in prefs.json gets clamped safely on load
        std::fs::write(&file, r#"{"theme":"dark","ui_scale":4.2}"#).unwrap();
        let clamped_hi = load_preferences_from(&file);
        assert!((clamped_hi.ui_scale - MAX_UI_SCALE).abs() < f64::EPSILON);

        std::fs::write(&file, r#"{"theme":"dark","ui_scale":0.2}"#).unwrap();
        let clamped_lo = load_preferences_from(&file);
        assert!((clamped_lo.ui_scale - MIN_UI_SCALE).abs() < f64::EPSILON);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_fetch_favicons_default_false_persistence_and_portable_guard() {
        // 1. Strict privacy default: false
        let def = AppPreferences::default();
        assert!(!def.fetch_favicons);
        assert!(!def.effective_fetch_favicons(false));
        assert!(!def.effective_fetch_favicons(true));

        // 2. Legacy prefs.json without fetch_favicons defaults cleanly to false
        let legacy: AppPreferences =
            serde_json::from_str(r#"{"theme":"dark","auto_lock_seconds":300}"#).unwrap();
        assert!(!legacy.fetch_favicons);

        // 3. Opt-in persists cleanly, yet Portable Mode always disables it
        let dir = std::env::temp_dir().join(format!("wss-prefs-fav-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("prefs.json");

        let mut prefs = AppPreferences::default();
        prefs.fetch_favicons = true;
        assert!(prefs.effective_fetch_favicons(false));
        assert!(
            !prefs.effective_fetch_favicons(true),
            "Portable Mode must always disable online favicon fetching"
        );

        save_preferences_to(&file, &prefs).unwrap();
        let loaded = load_preferences_from(&file);
        assert!(loaded.fetch_favicons);
        assert!(loaded.effective_fetch_favicons(false));
        assert!(!loaded.effective_fetch_favicons(true));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_auto_lock_and_clipboard_clear_defaults_persistence_and_legacy_compat() {
        // 1. Defaults: 900s (15 min) auto-lock, 20s clipboard auto-clear
        let def = AppPreferences::default();
        assert_eq!(def.auto_lock_seconds, 900);
        assert_eq!(def.clipboard_clear_seconds, 20);

        // 2. Legacy prefs.json without clipboard_clear_seconds preserves existing auto_lock_seconds
        //    and defaults clipboard_clear_seconds cleanly to 20s
        let legacy: AppPreferences =
            serde_json::from_str(r#"{"theme":"dark","auto_lock_seconds":300}"#).unwrap();
        assert_eq!(legacy.auto_lock_seconds, 300);
        assert_eq!(legacy.clipboard_clear_seconds, 20);

        // Legacy prefs.json missing both fields gets new defaults (900s / 20s)
        let minimal: AppPreferences = serde_json::from_str(r#"{"theme":"light"}"#).unwrap();
        assert_eq!(minimal.auto_lock_seconds, 900);
        assert_eq!(minimal.clipboard_clear_seconds, 20);

        // 3. Round-trip persistence for all clipboard timeout options (20s, 30s, 60s, 2m, Never)
        let dir = std::env::temp_dir().join(format!("wss-prefs-clip-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("prefs.json");

        for secs in [20u64, 30, 60, 120, 0] {
            let mut prefs = AppPreferences::default();
            prefs.clipboard_clear_seconds = secs;
            save_preferences_to(&file, &prefs).unwrap();
            let loaded = load_preferences_from(&file);
            assert_eq!(loaded.clipboard_clear_seconds, secs);
            // Verify Quick PIN is NEVER serialized into prefs.json
            let raw = std::fs::read_to_string(&file).unwrap();
            assert!(!raw.contains("pin"), "prefs.json must never contain PIN fields");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
