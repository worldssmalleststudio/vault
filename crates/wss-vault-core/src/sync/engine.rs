use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::aead::{
    decrypt_with_key, decrypt_with_passphrase, encrypt_with_key, parse_envelope,
};
use crate::error::VaultError;
use crate::sync::config::{
    SyncBrand, SyncConfig, SyncDestination, SyncDestinationKind, SyncProviderConfig,
    SyncProviderPublicConfig, DEFAULT_AUTO_SYNC_INTERVAL_SECS,
};
use crate::sync::detect::is_usb_mirror_mounted;
use crate::sync::folder::FolderSyncProvider;
use crate::sync::merge::{merge_vault_documents, MergeSummary};
use crate::sync::provider::{ConnectionTestResult, PushOutcome, SyncProvider};
use crate::sync::s3::S3SyncProvider;
use crate::sync::webdav::WebDavSyncProvider;
use crate::vault::models::{VaultDocument, VaultSnapshot, ZeroizingVaultDocument};
use crate::vault::store::{ApplyMergeOutcome, VaultManager};

const DEBOUNCE_MILLIS: u64 = 2500;
const MAX_SYNC_ATTEMPTS: usize = 3;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DestinationSyncState {
    Disabled,
    Syncing,
    Synced { at: Option<String> },
    Unplugged,
    Offline { message: String },
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DestinationStatus {
    pub id: String,
    pub name: String,
    pub kind: SyncDestinationKind,
    pub brand: SyncBrand,
    pub enabled: bool,
    pub is_removable_usb: bool,
    pub target_summary: String,
    pub provider_badge: String,
    pub config: SyncProviderPublicConfig,
    pub state: DestinationSyncState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncStatus {
    pub local_ok: bool,
    pub enabled: bool,
    pub syncing: bool,
    pub auto_sync_on_save: bool,
    pub auto_sync_interval_secs: u64,
    pub last_synced_at: Option<String>,
    pub last_error: Option<String>,
    pub offline: bool,
    pub last_summary: Option<MergeSummary>,
    pub destinations: Vec<DestinationStatus>,
}

impl SyncStatus {
    pub fn disabled() -> Self {
        Self {
            local_ok: false,
            enabled: false,
            syncing: false,
            auto_sync_on_save: true,
            auto_sync_interval_secs: DEFAULT_AUTO_SYNC_INTERVAL_SECS,
            last_synced_at: None,
            last_error: None,
            offline: false,
            last_summary: None,
            destinations: Vec::new(),
        }
    }

    pub fn cloud_count(&self) -> usize {
        self.destinations
            .iter()
            .filter(|d| d.kind == SyncDestinationKind::Cloud && d.enabled)
            .count()
    }

    pub fn synced_cloud_count(&self) -> usize {
        self.destinations
            .iter()
            .filter(|d| {
                d.kind == SyncDestinationKind::Cloud
                    && matches!(d.state, DestinationSyncState::Synced { .. })
            })
            .count()
    }

    pub fn mirror_count(&self) -> usize {
        self.destinations
            .iter()
            .filter(|d| d.kind == SyncDestinationKind::OfflineMirror && d.enabled)
            .count()
    }

    pub fn synced_mirror_count(&self) -> usize {
        self.destinations
            .iter()
            .filter(|d| {
                d.kind == SyncDestinationKind::OfflineMirror
                    && matches!(d.state, DestinationSyncState::Synced { .. })
            })
            .count()
    }

    pub fn unplugged_mirror_count(&self) -> usize {
        self.destinations
            .iter()
            .filter(|d| {
                d.kind == SyncDestinationKind::OfflineMirror
                    && matches!(d.state, DestinationSyncState::Unplugged)
            })
            .count()
    }

    pub fn has_error(&self) -> bool {
        self.destinations
            .iter()
            .any(|d| matches!(d.state, DestinationSyncState::Error { .. }))
    }

    pub fn has_offline(&self) -> bool {
        self.destinations
            .iter()
            .any(|d| matches!(d.state, DestinationSyncState::Offline { .. }))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncNowResponse {
    pub summary: MergeSummary,
    pub snapshot: VaultSnapshot,
    pub status: SyncStatus,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultSyncedPayload {
    pub summary: MergeSummary,
    pub snapshot: VaultSnapshot,
    pub status: SyncStatus,
}

#[derive(Debug, Clone, Default)]
struct DestinationRuntimeState {
    syncing: bool,
    last_synced_at: Option<String>,
    unplugged: bool,
    offline: bool,
    error: Option<String>,
}

#[derive(Default)]
struct SyncRuntimeState {
    syncing: bool,
    per_dest: HashMap<String, DestinationRuntimeState>,
    last_summary: Option<MergeSummary>,
    last_attempt_instant: Option<Instant>,
}

struct SingleTargetSyncOutcome {
    summary: MergeSummary,
    snapshot: VaultSnapshot,
    local_changed: bool,
    synced_at: String,
}

pub struct SyncEngine {
    runtime: Mutex<SyncRuntimeState>,
    op_lock: tokio::sync::Mutex<()>,
    debounce_gen: AtomicU64,
}

impl Default for SyncEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncEngine {
    pub fn new() -> Self {
        Self {
            runtime: Mutex::new(SyncRuntimeState::default()),
            op_lock: tokio::sync::Mutex::new(()),
            debounce_gen: AtomicU64::new(0),
        }
    }

    pub fn build_provider(config: &SyncProviderConfig) -> Result<Box<dyn SyncProvider>, VaultError> {
        match config {
            SyncProviderConfig::Folder(c) => Ok(Box::new(FolderSyncProvider::new(c)?)),
            SyncProviderConfig::S3(c) => Ok(Box::new(S3SyncProvider::new(c)?)),
            SyncProviderConfig::WebDav(c) => Ok(Box::new(WebDavSyncProvider::new(c)?)),
        }
    }

    pub fn mark_locked(&self) {
        self.debounce_gen.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut rt) = self.runtime.lock() {
            *rt = SyncRuntimeState::default();
        }
    }

    pub fn clear_error(&self) {
        if let Ok(mut rt) = self.runtime.lock() {
            for state in rt.per_dest.values_mut() {
                state.error = None;
                state.offline = false;
                state.unplugged = false;
            }
        }
    }

    pub fn get_status(&self, vault: &VaultManager) -> SyncStatus {
        let Some((sync_cfg_opt, doc_last_synced_at)) = vault.get_sync_metadata() else {
            return SyncStatus::disabled();
        };

        let (global_syncing, per_dest, last_summary) = self
            .runtime
            .lock()
            .map(|g| (g.syncing, g.per_dest.clone(), g.last_summary.clone()))
            .unwrap_or_else(|_| (false, HashMap::new(), None));

        let Some(cfg) = sync_cfg_opt else {
            return SyncStatus {
                local_ok: true,
                last_synced_at: doc_last_synced_at,
                ..SyncStatus::disabled()
            };
        };

        let mut dest_statuses = Vec::with_capacity(cfg.destinations.len());
        let mut latest_synced_at: Option<String> = doc_last_synced_at.clone();
        let mut first_error: Option<String> = None;
        let mut any_offline = false;

        for dest in &cfg.destinations {
            let rt_entry = per_dest.get(&dest.id);
            let dest_syncing = rt_entry.map(|r| r.syncing).unwrap_or(false);
            let dest_last_synced = rt_entry.and_then(|r| r.last_synced_at.clone());
            let dest_err = rt_entry.and_then(|r| r.error.clone());
            let dest_offline = rt_entry.map(|r| r.offline).unwrap_or(false);
            let dest_unplugged = rt_entry.map(|r| r.unplugged).unwrap_or(false);

            let state = if !dest.enabled {
                DestinationSyncState::Disabled
            } else if dest_syncing || global_syncing {
                DestinationSyncState::Syncing
            } else if dest_offline {
                any_offline = true;
                let msg = dest_err
                    .clone()
                    .unwrap_or_else(|| "Offline · saved locally".to_string());
                if first_error.is_none() {
                    first_error = Some(msg.clone());
                }
                DestinationSyncState::Offline { message: msg }
            } else if let Some(ref msg) = dest_err {
                if first_error.is_none() {
                    first_error = Some(msg.clone());
                }
                DestinationSyncState::Error {
                    message: msg.clone(),
                }
            } else if dest.is_removable_usb {
                let mounted = dest
                    .provider
                    .folder_path()
                    .map(|p| is_usb_mirror_mounted(Path::new(p)))
                    .unwrap_or(false);
                if dest_unplugged || !mounted {
                    DestinationSyncState::Unplugged
                } else {
                    DestinationSyncState::Synced {
                        at: dest_last_synced.clone(),
                    }
                }
            } else {
                DestinationSyncState::Synced {
                    at: dest_last_synced.clone().or_else(|| doc_last_synced_at.clone()),
                }
            };

            if let Some(ref ts) = dest_last_synced {
                let replace = match &latest_synced_at {
                    None => true,
                    Some(cur) => ts > cur,
                };
                if replace {
                    latest_synced_at = Some(ts.clone());
                }
            }

            dest_statuses.push(DestinationStatus {
                id: dest.id.clone(),
                name: dest.name.clone(),
                kind: dest.kind,
                brand: dest.brand,
                enabled: dest.enabled,
                is_removable_usb: dest.is_removable_usb,
                target_summary: dest.target_summary(),
                provider_badge: dest.provider_badge().to_string(),
                config: SyncProviderPublicConfig::from(&dest.provider),
                state,
            });
        }

        let any_enabled = cfg.has_any_active_target();

        SyncStatus {
            local_ok: true,
            enabled: any_enabled,
            syncing: global_syncing,
            auto_sync_on_save: cfg.auto_sync_on_save,
            auto_sync_interval_secs: cfg.auto_sync_interval_secs,
            last_synced_at: latest_synced_at,
            last_error: first_error,
            offline: any_offline,
            last_summary,
            destinations: dest_statuses,
        }
    }

    pub fn should_run_periodic_sync(&self, vault: &VaultManager) -> bool {
        let Some((Some(cfg), _)) = vault.get_sync_metadata() else {
            return false;
        };
        if !cfg.has_any_active_target() || cfg.auto_sync_interval_secs == 0 {
            return false;
        }
        let Ok(rt) = self.runtime.lock() else {
            return false;
        };
        if rt.syncing {
            return false;
        }
        match rt.last_attempt_instant {
            None => true,
            Some(prev) => prev.elapsed() >= Duration::from_secs(cfg.auto_sync_interval_secs),
        }
    }

    pub async fn test_destination(
        &self,
        vault: &VaultManager,
        dest: &SyncDestination,
    ) -> Result<ConnectionTestResult, VaultError> {
        let mut cloned = dest.clone();
        if let Some((Some(existing), _)) = vault.get_sync_metadata() {
            if let Some(old) = existing.find_destination(&cloned.id) {
                cloned.provider.merge_preserved_secret(Some(&old.provider));
            }
        }
        cloned.normalize();
        cloned.validate()?;

        if cloned.is_removable_usb {
            if let Some(path) = cloned.provider.folder_path() {
                let pb = std::path::PathBuf::from(path);
                let mounted = tokio::task::spawn_blocking(move || is_usb_mirror_mounted(&pb))
                    .await
                    .unwrap_or(false);
                if !mounted {
                    return Err(VaultError::Sync(
                        "USB drive is not currently mounted. Plug it in to test, or save it now and WSS Vault will auto-sync when plugged in."
                            .to_string(),
                    ));
                }
            }
        }

        let provider = Self::build_provider(&cloned.provider)?;
        provider.test_connection().await
    }

    pub async fn test_connection(
        &self,
        vault: &VaultManager,
        mut provider_cfg: SyncProviderConfig,
    ) -> Result<ConnectionTestResult, VaultError> {
        if let Some((Some(existing), _)) = vault.get_sync_metadata() {
            if let Some(first) = existing.destinations.first() {
                provider_cfg.merge_preserved_secret(Some(&first.provider));
            }
        }
        provider_cfg.normalize();
        provider_cfg.validate()?;

        let provider = Self::build_provider(&provider_cfg)?;
        provider.test_connection().await
    }

    /// Executes Unlimited Multi-Target Sync across every enabled Cloud & Offline/USB Mirror:
    /// - Pass 1: Iterates every enabled destination in order. Unplugged removable USB mirrors
    ///   record `DestinationSyncState::Unplugged` quietly without creating ghost directories or
    ///   blocking other destinations. Reachable destinations run conflict-safe pull -> decrypt ->
    ///   item-level merge -> atomic `0o600` local save -> fresh-nonce encrypt (`sync_config = None`
    ///   stripped!) -> conditional push.
    /// - Pass 2 (Full Convergence): If a later destination merged newer items into the local vault,
    ///   immediately re-pushes the converged snapshot to every earlier reachable destination in the
    ///   same run so ALL connected clouds & mounted mirrors finish 100% converged.
    pub async fn sync_all(
        &self,
        vault: &VaultManager,
        background: bool,
    ) -> Result<SyncNowResponse, VaultError> {
        let _guard = self.op_lock.lock().await;

        let initial_clone = vault.snapshot_for_sync()?;
        let active_dests: Vec<SyncDestination> = initial_clone
            .sync_config
            .active_destinations()
            .cloned()
            .collect();

        if active_dests.is_empty() {
            return Err(VaultError::Validation(
                "No sync destinations are enabled for this vault.".to_string(),
            ));
        }

        if let Ok(mut rt) = self.runtime.lock() {
            rt.syncing = true;
            rt.last_attempt_instant = Some(Instant::now());
            for d in &active_dests {
                rt.per_dest.entry(d.id.clone()).or_default().syncing = true;
            }
        }

        let mut total_summary = MergeSummary::default();
        let mut latest_snapshot: Option<VaultSnapshot> = None;
        let mut first_err: Option<VaultError> = None;
        let mut succeeded_indices: Vec<usize> = Vec::new();
        let mut last_local_change_idx: Option<usize> = None;

        // Pass 1: Sync every enabled destination independently
        for (idx, dest) in active_dests.iter().enumerate() {
            match self.execute_destination_sync(vault, dest, background).await {
                DestExecResult::Unplugged => {
                    if let Ok(mut rt) = self.runtime.lock() {
                        let entry = rt.per_dest.entry(dest.id.clone()).or_default();
                        entry.syncing = false;
                        entry.unplugged = true;
                        entry.offline = false;
                        entry.error = None;
                    }
                }
                DestExecResult::Synced(outcome) => {
                    total_summary.accumulate(&outcome.summary);
                    latest_snapshot = Some(outcome.snapshot);
                    if outcome.local_changed {
                        last_local_change_idx = Some(idx);
                    }
                    succeeded_indices.push(idx);
                    if let Ok(mut rt) = self.runtime.lock() {
                        let entry = rt.per_dest.entry(dest.id.clone()).or_default();
                        entry.syncing = false;
                        entry.unplugged = false;
                        entry.offline = false;
                        entry.error = None;
                        entry.last_synced_at = Some(outcome.synced_at);
                    }
                }
                DestExecResult::Failed(err) => {
                    let offline = is_offline_error(&err);
                    if let Ok(mut rt) = self.runtime.lock() {
                        let entry = rt.per_dest.entry(dest.id.clone()).or_default();
                        entry.syncing = false;
                        entry.unplugged = false;
                        entry.offline = offline;
                        entry.error = Some(if offline {
                            format!("Offline · saved locally ({err})")
                        } else {
                            err.to_string()
                        });
                    }
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        // Pass 2: Full Convergence — re-push converged local snapshot to every earlier reachable
        // destination that synced before the last destination which brought newer items.
        if let Some(changed_idx) = last_local_change_idx {
            let earlier: Vec<usize> = succeeded_indices
                .iter()
                .copied()
                .filter(|&i| i < changed_idx)
                .collect();

            for idx in earlier {
                let dest = &active_dests[idx];
                match self.execute_destination_sync(vault, dest, background).await {
                    DestExecResult::Unplugged => {
                        if let Ok(mut rt) = self.runtime.lock() {
                            let entry = rt.per_dest.entry(dest.id.clone()).or_default();
                            entry.syncing = false;
                            entry.unplugged = true;
                            entry.error = None;
                        }
                    }
                    DestExecResult::Synced(outcome) => {
                        total_summary.accumulate(&outcome.summary);
                        latest_snapshot = Some(outcome.snapshot);
                        if let Ok(mut rt) = self.runtime.lock() {
                            let entry = rt.per_dest.entry(dest.id.clone()).or_default();
                            entry.syncing = false;
                            entry.unplugged = false;
                            entry.offline = false;
                            entry.error = None;
                            entry.last_synced_at = Some(outcome.synced_at);
                        }
                    }
                    DestExecResult::Failed(err) => {
                        let offline = is_offline_error(&err);
                        if let Ok(mut rt) = self.runtime.lock() {
                            let entry = rt.per_dest.entry(dest.id.clone()).or_default();
                            entry.syncing = false;
                            entry.offline = offline;
                            entry.error = Some(err.to_string());
                        }
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
        }

        if let Ok(mut rt) = self.runtime.lock() {
            rt.syncing = false;
            rt.last_attempt_instant = Some(Instant::now());
            for state in rt.per_dest.values_mut() {
                state.syncing = false;
            }
            if first_err.is_none() {
                rt.last_summary = Some(total_summary.clone());
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }

        let snapshot = match latest_snapshot {
            Some(s) => s,
            None => vault.get_snapshot()?,
        };
        let status = self.get_status(vault);

        Ok(SyncNowResponse {
            summary: total_summary,
            snapshot,
            status,
        })
    }

    /// Backward-compatible alias for `sync_all`.
    pub async fn sync_now(
        &self,
        vault: &VaultManager,
        background: bool,
    ) -> Result<SyncNowResponse, VaultError> {
        self.sync_all(vault, background).await
    }

    /// Syncs a single configured destination by ID.
    pub async fn sync_single(
        &self,
        vault: &VaultManager,
        destination_id: &str,
        background: bool,
    ) -> Result<SyncNowResponse, VaultError> {
        let _guard = self.op_lock.lock().await;

        let initial_clone = vault.snapshot_for_sync()?;
        let dest = initial_clone
            .sync_config
            .find_destination(destination_id)
            .cloned()
            .ok_or_else(|| {
                VaultError::NotFound(format!("Sync destination {destination_id}"))
            })?;

        if let Ok(mut rt) = self.runtime.lock() {
            rt.syncing = true;
            rt.last_attempt_instant = Some(Instant::now());
            rt.per_dest.entry(dest.id.clone()).or_default().syncing = true;
        }

        let exec = self.execute_destination_sync(vault, &dest, background).await;

        let mut summary = MergeSummary::default();
        let mut latest_snapshot: Option<VaultSnapshot> = None;
        let mut result_err: Option<VaultError> = None;

        match exec {
            DestExecResult::Unplugged => {
                if let Ok(mut rt) = self.runtime.lock() {
                    let entry = rt.per_dest.entry(dest.id.clone()).or_default();
                    entry.syncing = false;
                    entry.unplugged = true;
                    entry.offline = false;
                    entry.error = None;
                }
            }
            DestExecResult::Synced(outcome) => {
                summary = outcome.summary;
                latest_snapshot = Some(outcome.snapshot);
                if let Ok(mut rt) = self.runtime.lock() {
                    let entry = rt.per_dest.entry(dest.id.clone()).or_default();
                    entry.syncing = false;
                    entry.unplugged = false;
                    entry.offline = false;
                    entry.error = None;
                    entry.last_synced_at = Some(outcome.synced_at);
                    rt.last_summary = Some(summary.clone());
                }
            }
            DestExecResult::Failed(err) => {
                let offline = is_offline_error(&err);
                if let Ok(mut rt) = self.runtime.lock() {
                    let entry = rt.per_dest.entry(dest.id.clone()).or_default();
                    entry.syncing = false;
                    entry.unplugged = false;
                    entry.offline = offline;
                    entry.error = Some(if offline {
                        format!("Offline · saved locally ({err})")
                    } else {
                        err.to_string()
                    });
                }
                result_err = Some(err);
            }
        }

        if let Ok(mut rt) = self.runtime.lock() {
            rt.syncing = false;
            rt.last_attempt_instant = Some(Instant::now());
        }

        if let Some(err) = result_err {
            return Err(err);
        }

        let snapshot = match latest_snapshot {
            Some(s) => s,
            None => vault.get_snapshot()?,
        };
        let status = self.get_status(vault);

        Ok(SyncNowResponse {
            summary,
            snapshot,
            status,
        })
    }

    async fn execute_destination_sync(
        &self,
        vault: &VaultManager,
        dest: &SyncDestination,
        background: bool,
    ) -> DestExecResult {
        if dest.is_removable_usb {
            let Some(raw_folder) = dest.provider.folder_path() else {
                return DestExecResult::Failed(VaultError::Validation(
                    "Removable USB destination requires a folder path.".to_string(),
                ));
            };
            let folder_path = std::path::PathBuf::from(raw_folder);
            let mounted = tokio::task::spawn_blocking(move || is_usb_mirror_mounted(&folder_path))
                .await
                .unwrap_or(false);

            if !mounted {
                return DestExecResult::Unplugged;
            }

            let ensure_path = std::path::PathBuf::from(raw_folder);
            let dir_ready = tokio::task::spawn_blocking(move || {
                if !ensure_path.exists() {
                    std::fs::create_dir_all(&ensure_path).map_err(|e| {
                        VaultError::Sync(format!(
                            "Failed to prepare USB mirror folder {}: {e}",
                            ensure_path.display()
                        ))
                    })?;
                }
                Ok::<(), VaultError>(())
            })
            .await
            .map_err(|e| VaultError::Sync(format!("USB mirror task failed: {e}")))
            .and_then(|r| r);

            if let Err(err) = dir_ready {
                return DestExecResult::Failed(err);
            }
        }

        match self
            .sync_single_provider(vault, &dest.provider, background)
            .await
        {
            Ok(outcome) => DestExecResult::Synced(outcome),
            Err(err) => DestExecResult::Failed(err),
        }
    }

    async fn sync_single_provider(
        &self,
        vault: &VaultManager,
        provider_cfg: &SyncProviderConfig,
        background: bool,
    ) -> Result<SingleTargetSyncOutcome, VaultError> {
        for _attempt in 0..MAX_SYNC_ATTEMPTS {
            let clone = vault.snapshot_for_sync()?;
            let provider = Self::build_provider(provider_cfg)?;

            let remote_opt = provider.pull_remote_bytes().await?;
            let now = Utc::now().to_rfc3339();

            match remote_opt {
                None => {
                    let mut local_updated = clone.document.0.clone();
                    local_updated.last_synced_at = Some(now.clone());

                    let mut remote_payload_doc = ZeroizingVaultDocument(local_updated.clone());
                    remote_payload_doc.sync_config = None;
                    let plaintext = Zeroizing::new(serde_json::to_vec(&remote_payload_doc.0)?);
                    let (envelope, _hdr) = encrypt_with_key(
                        &clone.master_key,
                        &clone.salt,
                        &clone.kdf_params,
                        &remote_payload_doc.vault_file_id,
                        &now,
                        &plaintext,
                    )?;

                    match provider.push_remote_bytes(&envelope, None).await? {
                        PushOutcome::PreconditionFailed => continue,
                        PushOutcome::Pushed { .. } => {}
                    }

                    let summary = MergeSummary {
                        pushed_to_remote: local_updated.items.len(),
                        ..MergeSummary::default()
                    };

                    match vault.apply_merged_document(
                        clone.base_revision,
                        local_updated,
                        None,
                        !background,
                    )? {
                        ApplyMergeOutcome::Applied(snapshot) => {
                            return Ok(SingleTargetSyncOutcome {
                                summary,
                                snapshot,
                                local_changed: false,
                                synced_at: now,
                            });
                        }
                        ApplyMergeOutcome::NeedsRemerge => continue,
                    }
                }
                Some(remote_data) => {
                    let (header, _aad, _ct) = parse_envelope(&remote_data.bytes)?;
                    let remote_salt = header.decode_salt()?;

                    let (remote_plaintext, adopt_key) =
                        if remote_salt == clone.salt && header.kdf == clone.kdf_params {
                            let (_h, pt) = decrypt_with_key(&remote_data.bytes, &clone.master_key)
                                .map_err(|_| VaultError::SyncDecryptionFailed)?;
                            (pt, None)
                        } else {
                            let (h, r_key, r_salt, pt) =
                                decrypt_with_passphrase(&remote_data.bytes, &clone.passphrase)
                                    .map_err(|_| VaultError::SyncDecryptionFailed)?;
                            (pt, Some((r_key, r_salt, h.kdf)))
                        };

                    let remote_doc = ZeroizingVaultDocument(
                        serde_json::from_slice::<VaultDocument>(&remote_plaintext).map_err(
                            |e| {
                                VaultError::InvalidFormat(format!(
                                    "Malformed remote vault JSON: {e}"
                                ))
                            },
                        )?,
                    );

                    let mut merge = merge_vault_documents(&clone.document, &remote_doc);
                    merge.document.last_synced_at = Some(now.clone());

                    let (enc_key, enc_salt, enc_kdf) = match &adopt_key {
                        Some((k, s, kdf)) => (k, s, kdf),
                        None => (&clone.master_key, &clone.salt, &clone.kdf_params),
                    };

                    if merge.remote_changed {
                        let mut remote_payload_doc =
                            ZeroizingVaultDocument(merge.document.clone());
                        remote_payload_doc.sync_config = None;
                        let plaintext =
                            Zeroizing::new(serde_json::to_vec(&remote_payload_doc.0)?);
                        let (envelope, _hdr) = encrypt_with_key(
                            enc_key,
                            enc_salt,
                            enc_kdf,
                            &remote_payload_doc.vault_file_id,
                            &now,
                            &plaintext,
                        )?;

                        match provider
                            .push_remote_bytes(&envelope, remote_data.etag.as_deref())
                            .await?
                        {
                            PushOutcome::PreconditionFailed => continue,
                            PushOutcome::Pushed { .. } => {}
                        }
                    }

                    match vault.apply_merged_document(
                        clone.base_revision,
                        merge.document,
                        adopt_key,
                        !background,
                    )? {
                        ApplyMergeOutcome::Applied(snapshot) => {
                            return Ok(SingleTargetSyncOutcome {
                                summary: merge.summary,
                                snapshot,
                                local_changed: merge.local_changed,
                                synced_at: now,
                            });
                        }
                        ApplyMergeOutcome::NeedsRemerge => continue,
                    }
                }
            }
        }

        Err(VaultError::Sync(
            "Remote vault changed concurrently too many times. Please try syncing again."
                .to_string(),
        ))
    }

    /// Bootstraps a vault onto a brand-new machine directly from the Lock Screen,
    /// adding the bootstrapped provider as the first `SyncDestination` inside the restored vault.
    pub async fn bootstrap_from_cloud(
        &self,
        vault: &VaultManager,
        dest_path: &Path,
        passphrase: &str,
        mut config: SyncConfig,
    ) -> Result<VaultSnapshot, VaultError> {
        if passphrase.is_empty() {
            return Err(VaultError::Validation(
                "Master passphrase is required to decrypt the remote vault.".to_string(),
            ));
        }

        config.normalize();
        let dest = config.first_active_destination().cloned().ok_or_else(|| {
            VaultError::Validation(
                "A remote sync destination configuration is required to restore.".to_string(),
            )
        })?;
        dest.validate()?;

        let provider = Self::build_provider(&dest.provider)?;
        let remote = provider.pull_remote_bytes().await?.ok_or_else(|| {
            VaultError::Sync(
                "No remote vault file was found at that location. Verify your path, bucket, or URL."
                    .to_string(),
            )
        })?;

        let (header, master_key, salt, plaintext) =
            decrypt_with_passphrase(&remote.bytes, passphrase)
                .map_err(|_| VaultError::SyncDecryptionFailed)?;

        let mut doc: VaultDocument = serde_json::from_slice(&plaintext).map_err(|e| {
            VaultError::InvalidFormat(format!("Decrypted remote vault JSON is malformed: {e}"))
        })?;

        let now = Utc::now().to_rfc3339();
        doc.last_synced_at = Some(now.clone());
        doc.sync_config = Some(config);

        let snap = vault.install_bootstrapped_session(
            dest_path,
            passphrase,
            master_key,
            salt,
            header.kdf,
            doc,
        )?;

        if let Ok(mut rt) = self.runtime.lock() {
            let mut per_dest = HashMap::new();
            per_dest.insert(
                dest.id,
                DestinationRuntimeState {
                    last_synced_at: Some(now),
                    ..DestinationRuntimeState::default()
                },
            );
            *rt = SyncRuntimeState {
                per_dest,
                last_attempt_instant: Some(Instant::now()),
                ..SyncRuntimeState::default()
            };
        }

        Ok(snap)
    }

    pub fn begin_debounced_sync(&self, vault: &VaultManager) -> Option<(u64, Duration)> {
        let (Some(cfg), _) = vault.get_sync_metadata()? else {
            return None;
        };
        if !cfg.has_any_active_target() || !cfg.auto_sync_on_save {
            return None;
        }
        let gen = self.debounce_gen.fetch_add(1, Ordering::SeqCst) + 1;
        Some((gen, Duration::from_millis(DEBOUNCE_MILLIS)))
    }

    pub fn is_debounce_current(&self, gen: u64) -> bool {
        self.debounce_gen.load(Ordering::SeqCst) == gen
    }
}

enum DestExecResult {
    Unplugged,
    Synced(SingleTargetSyncOutcome),
    Failed(VaultError),
}

fn is_offline_error(err: &VaultError) -> bool {
    match err {
        VaultError::SyncDecryptionFailed | VaultError::Locked | VaultError::Validation(_) => false,
        VaultError::Sync(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("authentication failed")
                || lower.contains("401")
                || lower.contains("403")
                || lower.contains("decryption")
            {
                return false;
            }
            lower.contains("network error")
                || lower.contains("timed out")
                || lower.contains("connection refused")
                || lower.contains("dns")
                || lower.contains("does not exist")
                || lower.contains("unreachable")
                || lower.contains("failed to connect")
        }
        VaultError::Io(_) => true,
        _ => false,
    }
}
