use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::sync::config::DEFAULT_SYNC_FILENAME;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DetectedFolderKind {
    Cloud,
    Usb,
    Fallback,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedSyncFolder {
    pub label: String,
    pub kind: DetectedFolderKind,
    pub folder_path: String,
    pub existing_vault_found: bool,
    pub is_recommended: bool,
}

struct RankedCandidate {
    folder: DetectedSyncFolder,
    /// Lower score = higher priority.
    /// 0 = Cloud, 1 = USB Vault-named / Vault subdir, 2 = Generic USB, 3 = Fallback.
    tier: u8,
    order_hint: usize,
}

/// Scans standard OS cloud/sync directories and mounted removable USB drives
/// to recommend smart default BYOC sync destinations without manual path typing.
pub fn detect_sync_folders() -> Vec<DetectedSyncFolder> {
    let home = dirs::home_dir();
    let docs = dirs::document_dir().or_else(|| home.as_ref().map(|h| h.join("Documents")));

    let mut media_roots: Vec<PathBuf> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(user) = std::env::var("USER").or_else(|_| std::env::var("LOGNAME")) {
            let trimmed = user.trim();
            if !trimmed.is_empty() {
                media_roots.push(PathBuf::from("/run/media").join(trimmed));
                media_roots.push(PathBuf::from("/media").join(trimmed));
            }
        }
    }

    let env_onedrive = std::env::var_os("OneDrive")
        .or_else(|| std::env::var_os("OneDriveConsumer"))
        .map(PathBuf::from);

    detect_sync_folders_in(
        home.as_deref(),
        docs.as_deref(),
        &media_roots,
        env_onedrive.as_deref(),
    )
}

/// Deterministic, OS-path-injectable implementation for both runtime detection and unit tests.
pub fn detect_sync_folders_in(
    home_dir: Option<&Path>,
    docs_dir: Option<&Path>,
    media_roots: &[PathBuf],
    env_onedrive: Option<&Path>,
) -> Vec<DetectedSyncFolder> {
    let mut candidates: Vec<RankedCandidate> = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut seq: usize = 0;

    let mut push_candidate = |label: String,
                              kind: DetectedFolderKind,
                              path: PathBuf,
                              tier: u8| {
        let norm = normalize_dedup_path(&path);
        if !seen_paths.insert(norm) {
            return;
        }
        let existing_vault_found = has_existing_vault_file(&path);
        let order_hint = seq;
        seq += 1;
        candidates.push(RankedCandidate {
            folder: DetectedSyncFolder {
                label,
                kind,
                folder_path: path.to_string_lossy().into_owned(),
                existing_vault_found,
                is_recommended: false,
            },
            tier,
            order_hint,
        });
    };

    // 1. Optional Windows %OneDrive% env variable
    if let Some(od) = env_onedrive {
        if od.is_dir() {
            let target = prefer_existing_wssvault_subdir(od);
            push_candidate("OneDrive".to_string(), DetectedFolderKind::Cloud, target, 0);
        }
    }

    // 2. Standard Cloud / Sync folders under home directory (Linux, macOS, Windows)
    if let Some(home) = home_dir {
        // macOS iCloud Drive
        let icloud_mac = home
            .join("Library")
            .join("Mobile Documents")
            .join("com~apple~CloudDocs");
        if icloud_mac.is_dir() {
            let target = prefer_existing_wssvault_subdir(&icloud_mac);
            push_candidate(
                "iCloud Drive".to_string(),
                DetectedFolderKind::Cloud,
                target,
                0,
            );
        }

        // macOS ~/Library/CloudStorage/* (Google Drive, OneDrive, Dropbox, Proton Drive, etc.)
        let cloud_storage = home.join("Library").join("CloudStorage");
        if cloud_storage.is_dir() {
            let mut entries = sorted_child_dirs(&cloud_storage);
            for dir in entries.drain(..) {
                let raw_name = dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("Cloud Storage");
                let label = prettify_cloud_storage_name(raw_name);
                let target = prefer_existing_wssvault_subdir(&dir);
                push_candidate(label, DetectedFolderKind::Cloud, target, 0);
            }
        }

        let standard_cloud_dirs: &[(&str, &str)] = &[
            ("Sync", "Sync"),
            ("Syncthing", "Syncthing"),
            ("Nextcloud", "Nextcloud"),
            ("ownCloud", "ownCloud"),
            ("Dropbox", "Dropbox"),
            ("Google Drive", "Google Drive"),
            ("GoogleDrive", "Google Drive"),
            ("Insync", "Insync"),
            ("OneDrive", "OneDrive"),
            ("Proton Drive", "Proton Drive"),
            ("ProtonDrive", "Proton Drive"),
            ("pCloudDrive", "pCloud Drive"),
            ("iCloudDrive", "iCloud Drive"),
        ];

        for &(rel, label) in standard_cloud_dirs {
            let path = home.join(rel);
            if path.is_dir() {
                let target = prefer_existing_wssvault_subdir(&path);
                push_candidate(label.to_string(), DetectedFolderKind::Cloud, target, 0);
            }
        }
    }

    // 3. Mounted removable USB drives (/run/media/$USER/*, /media/$USER/*)
    for root in media_roots {
        if !root.is_dir() {
            continue;
        }
        for mount in sorted_child_dirs(root) {
            let vol_name = mount
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("USB")
                .to_string();
            let vol_lower = vol_name.to_ascii_lowercase();

            // Check if volume has a dedicated Vault/ subdirectory
            let vault_subdir = find_case_insensitive_subdir(&mount, "vault");
            let is_vault_volume = vol_lower.contains("vault") || vault_subdir.is_some();

            let (target, label, tier) = if let Some(sub) = vault_subdir {
                let label = format!(
                    "USB Vault ({vol_name}/{})",
                    sub.file_name().and_then(|n| n.to_str()).unwrap_or("Vault")
                );
                (sub, label, 1u8)
            } else if is_vault_volume {
                (mount, format!("USB Vault ({vol_name})"), 1u8)
            } else {
                (mount, format!("USB Drive ({vol_name})"), 2u8)
            };

            push_candidate(label, DetectedFolderKind::Usb, target, tier);
        }
    }

    // 4. Fallback destination: <Documents>/WSSVault
    if let Some(docs) = docs_dir {
        let fallback = docs.join("WSSVault");
        push_candidate(
            "Documents / WSSVault".to_string(),
            DetectedFolderKind::Fallback,
            fallback,
            3,
        );
    }

    // Rank strictly:
    // 1. Existing `.wssvault` found FIRST
    // 2. Active Cloud folders (tier 0)
    // 3. USB Vault drives (tier 1) -> Generic USB drives (tier 2)
    // 4. Fallback <Documents>/WSSVault (tier 3)
    candidates.sort_by(|a, b| {
        b.folder
            .existing_vault_found
            .cmp(&a.folder.existing_vault_found)
            .then_with(|| a.tier.cmp(&b.tier))
            .then_with(|| a.order_hint.cmp(&b.order_hint))
    });

    let mut results: Vec<DetectedSyncFolder> =
        candidates.into_iter().map(|c| c.folder).collect();
    if let Some(first) = results.first_mut() {
        first.is_recommended = true;
    }
    results
}

/// Returns only cloud-synced folder candidates (Syncthing, Nextcloud, Google Drive,
/// OneDrive, Dropbox, iCloud, etc.), excluding removable USB drives and local fallbacks.
pub fn detect_cloud_sync_folders() -> Vec<DetectedSyncFolder> {
    let mut folders: Vec<DetectedSyncFolder> = detect_sync_folders()
        .into_iter()
        .filter(|f| f.kind == DetectedFolderKind::Cloud)
        .map(|mut f| {
            f.is_recommended = false;
            f
        })
        .collect();
    if let Some(first) = folders.first_mut() {
        first.is_recommended = true;
    }
    folders
}

/// Returns only currently mounted removable USB drive candidates.
pub fn detect_usb_drives() -> Vec<DetectedSyncFolder> {
    let mut drives: Vec<DetectedSyncFolder> = detect_sync_folders()
        .into_iter()
        .filter(|f| f.kind == DetectedFolderKind::Usb)
        .map(|mut f| {
            f.is_recommended = false;
            f
        })
        .collect();
    if let Some(first) = drives.first_mut() {
        first.is_recommended = true;
    }
    drives
}

/// Extracts the removable mount point root if `path` resides under a standard OS
/// removable media prefix (`/run/media/<user>/<vol>`, `/media/<user>/<vol>`,
/// `/Volumes/<vol>`, `/mnt/<vol>`, or a Windows drive root).
pub fn extract_usb_mount_root(path: &Path) -> Option<PathBuf> {
    use std::path::Component;

    let comps: Vec<Component<'_>> = path.components().collect();
    if comps.is_empty() {
        return None;
    }

    // Windows drive prefix (e.g., E:\Vault -> E:\)
    if let Component::Prefix(_) = comps[0] {
        let mut root = PathBuf::new();
        root.push(comps[0].as_os_str());
        if comps.len() >= 2 && matches!(comps[1], Component::RootDir) {
            root.push(comps[1].as_os_str());
        }
        return Some(root);
    }

    // Unix absolute paths
    if !matches!(comps[0], Component::RootDir) {
        return None;
    }

    let seg = |idx: usize| -> Option<&str> {
        match comps.get(idx) {
            Some(Component::Normal(s)) => s.to_str(),
            _ => None,
        }
    };

    match (seg(1), seg(2), seg(3), seg(4)) {
        // Linux udisks2: /run/media/<user>/<vol>/...
        (Some("run"), Some("media"), Some(user), Some(vol)) => {
            Some(PathBuf::from("/run/media").join(user).join(vol))
        }
        // Linux Debian/Ubuntu: /media/<user>/<vol>/...
        (Some("media"), Some(user), Some(vol), _) => {
            Some(PathBuf::from("/media").join(user).join(vol))
        }
        // macOS: /Volumes/<vol>/...
        (Some("Volumes"), Some(vol), _, _) => Some(PathBuf::from("/Volumes").join(vol)),
        // Linux manual mounts: /mnt/<vol>/...
        (Some("mnt"), Some(vol), _, _) => Some(PathBuf::from("/mnt").join(vol)),
        _ => None,
    }
}

fn is_shallow_removable_prefix(path: &Path) -> bool {
    use std::path::Component;

    let comps: Vec<Component<'_>> = path.components().collect();
    if comps.len() < 2 || !matches!(comps[0], Component::RootDir) {
        return false;
    }
    let seg = |idx: usize| -> Option<&str> {
        match comps.get(idx) {
            Some(Component::Normal(s)) => s.to_str(),
            _ => None,
        }
    };
    matches!(
        (seg(1), seg(2), seg(3), seg(4)),
        (Some("run"), Some("media"), None, None)
            | (Some("run"), Some("media"), Some(_), None)
            | (Some("media"), None, None, None)
            | (Some("media"), Some(_), None, None)
            | (Some("Volumes"), None, None, None)
            | (Some("mnt"), None, None, None)
    )
}

/// Checks whether a configured USB pendrive mirror destination is currently mounted.
///
/// Crucially, this verifies the removable mount root (e.g. `/run/media/<user>/<vol>`)
/// so WSS Vault NEVER creates a ghost local directory inside `/run/media/...` when
/// the USB drive is unplugged.
pub fn is_usb_mirror_mounted(folder_path: &Path) -> bool {
    if folder_path.as_os_str().is_empty() {
        return false;
    }

    if is_shallow_removable_prefix(folder_path) {
        return false;
    }

    if let Some(mount_root) = extract_usb_mount_root(folder_path) {
        if !mount_root.is_dir() {
            return false;
        }
        // On Linux udisks2 (`/run/media/<user>/<vol>`), also verify the mount root is a
        // distinct mounted filesystem from its parent `/run/media/<user>` so a stale empty
        // ghost directory on tmpfs is never mistaken for a plugged-in USB drive.
        #[cfg(target_os = "linux")]
        if mount_root.starts_with("/run/media") {
            use std::os::unix::fs::MetadataExt;
            if let (Ok(m_meta), Some(parent)) = (fs::metadata(&mount_root), mount_root.parent()) {
                if let Ok(p_meta) = fs::metadata(parent) {
                    if m_meta.dev() == p_meta.dev() {
                        return false;
                    }
                }
            }
        }
        return true;
    }

    // For custom or test-simulated USB mirror paths outside standard OS mount roots,
    // require the configured directory itself to exist so removing it simulates unplugging
    // cleanly without ever creating a ghost directory.
    folder_path.is_dir()
}

/// Checks whether a `wss-vault.wssvault` or any `*.wssvault` file already exists directly in `dir`.
pub fn has_existing_vault_file(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    if dir.join(DEFAULT_SYNC_FILENAME).is_file() {
        return true;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if ext.eq_ignore_ascii_case("wssvault") {
                    return true;
                }
            }
        }
    }
    false
}

/// If a cloud folder doesn't hold a `.wssvault` at its root, check if a `WSSVault/`
/// subdirectory exists inside it and prefer that dedicated subfolder.
fn prefer_existing_wssvault_subdir(dir: &Path) -> PathBuf {
    if has_existing_vault_file(dir) {
        return dir.to_path_buf();
    }
    if let Some(sub) = find_case_insensitive_subdir(dir, "wssvault") {
        return sub;
    }
    dir.to_path_buf()
}

fn find_case_insensitive_subdir(parent: &Path, target_lower: &str) -> Option<PathBuf> {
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

fn sorted_child_dirs(parent: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs
}

fn normalize_dedup_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn prettify_cloud_storage_name(raw: &str) -> String {
    if raw.starts_with("GoogleDrive") {
        "Google Drive".to_string()
    } else if raw.starts_with("OneDrive") {
        "OneDrive".to_string()
    } else if raw.starts_with("Dropbox") {
        "Dropbox".to_string()
    } else if raw.starts_with("ProtonDrive") {
        "Proton Drive".to_string()
    } else {
        raw.to_string()
    }
}
