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
    SyncConfig, SyncProviderConfig, SyncProviderPublicConfig, UsbMirrorConfig,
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
pub enum CloudSyncState {
    Disabled,
    Synced { at: Option<String> },
    Syncing,
    Offline { message: String },
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum UsbMirrorState {
    Disabled,
    Synced { at: Option<String>, label: String },
    Unplugged { label: String },
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncStatus {
    /// Always true while a vault is unlocked & persisted locally.
    pub local_ok: bool,
    /// True if at least one sync target (BYOC Cloud or USB Pendrive Mirror) is enabled.
    pub enabled: bool,
    pub cloud_enabled: bool,
    pub cloud_state: CloudSyncState,
    pub usb_state: UsbMirrorState,
    pub usb_mirror: Option<UsbMirrorConfig>,
    pub provider_type: Option<String>,
    pub provider_label: Option<String>,
    pub target_summary: Option<String>,
    pub config: Option<SyncProviderPublicConfig>,
    pub auto_sync_on_save: bool,
    pub auto_sync_interval_secs: u64,
    pub last_synced_at: Option<String>,
    pub last_usb_synced_at: Option<String>,
    pub last_error: Option<String>,
    pub offline: bool,
    pub syncing: bool,
    pub last_summary: Option<MergeSummary>,
}

impl SyncStatus {
    pub fn disabled() -> Self {
        Self {
            local_ok: false,
            enabled: false,
            cloud_enabled: false,
            cloud_state: CloudSyncState::Disabled,
            usb_state: UsbMirrorState::Disabled,
            usb_mirror: None,
            provider_type: None,
            provider_label: None,
            target_summary: None,
            config: None,
            auto_sync_on_save: true,
            auto_sync_interval_secs: 300,
            last_synced_at: None,
            last_usb_synced_at: None,
            last_error: None,
            offline: false,
            syncing: false,
            last_summary: None,
        }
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

#[derive(Default)]
struct SyncRuntimeState {
    syncing: bool,
    cloud_error: Option<String>,
    cloud_offline: bool,
    last_cloud_synced_at: Option<String>,
    usb_error: Option<String>,
    usb_unplugged: bool,
    last_usb_synced_at: Option<String>,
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
            rt.cloud_error = None;
            rt.cloud_offline = false;
            rt.usb_error = None;
            rt.usb_unplugged = false;
        }
    }

    pub fn get_status(&self, vault: &VaultManager) -> SyncStatus {
        let Some((sync_cfg_opt, last_synced_at)) = vault.get_sync_metadata() else {
            return SyncStatus::disabled();
        };

        let (
            syncing,
            cloud_error,
            cloud_offline,
            last_cloud_synced_at,
            usb_error,
            usb_unplugged,
            last_usb_synced_at,
            last_summary,
        ) = self
            .runtime
            .lock()
            .map(|g| {
                (
                    g.syncing,
                    g.cloud_error.clone(),
                    g.cloud_offline,
                    g.last_cloud_synced_at.clone(),
                    g.usb_error.clone(),
                    g.usb_unplugged,
                    g.last_usb_synced_at.clone(),
                    g.last_summary.clone(),
                )
            })
            .unwrap_or((false, None, false, None, None, false, None, None));

        let Some(cfg) = sync_cfg_opt else {
            return SyncStatus {
                local_ok: true,
                last_synced_at,
                ..SyncStatus::disabled()
            };
        };

        let active_cloud = cfg.active_cloud_provider();
        let active_usb = cfg.active_usb_mirror();
        let cloud_enabled = active_cloud.is_some();
        let any_enabled = cfg.has_any_active_target();

        let cloud_synced_ts = last_cloud_synced_at.or_else(|| {
            if cloud_enabled {
                last_synced_at.clone()
            } else {
                None
            }
        });

        let cloud_state = if !cloud_enabled {
            CloudSyncState::Disabled
        } else if syncing {
            CloudSyncState::Syncing
        } else if cloud_offline {
            CloudSyncState::Offline {
                message: cloud_error
                    .clone()
                    .unwrap_or_else(|| "Offline · saved locally".to_string()),
            }
        } else if let Some(ref msg) = cloud_error {
            CloudSyncState::Error {
                message: msg.clone(),
            }
        } else {
            CloudSyncState::Synced {
                at: cloud_synced_ts.clone(),
            }
        };

        let usb_state = match active_usb {
            None => UsbMirrorState::Disabled,
            Some(usb) => {
                let label = usb.display_label();
                if let Some(ref msg) = usb_error {
                    UsbMirrorState::Error {
                        message: msg.clone(),
                    }
                } else if usb_unplugged || !is_usb_mirror_mounted(Path::new(&usb.folder_path)) {
                    UsbMirrorState::Unplugged { label }
                } else {
                    UsbMirrorState::Synced {
                        at: last_usb_synced_at.clone(),
                        label,
                    }
                }
            }
        };

        let combined_error = cloud_error.or(usb_error);

        // Always expose non-secret config for form prefill even if cloud_enabled is false.
        let stored_provider = cfg.provider.as_ref();

        SyncStatus {
            local_ok: true,
            enabled: any_enabled,
            cloud_enabled,
            cloud_state,
            usb_state,
            usb_mirror: cfg.usb_mirror.clone(),
            provider_type: active_cloud.map(|p| p.provider_type().to_string()),
            provider_label: active_cloud.map(|p| p.provider_label().to_string()),
            target_summary: active_cloud.map(|p| p.target_summary()),
            config: stored_provider.map(SyncProviderPublicConfig::from),
            auto_sync_on_save: cfg.auto_sync_on_save,
            auto_sync_interval_secs: cfg.auto_sync_interval_secs,
            last_synced_at: cloud_synced_ts.or(last_synced_at),
            last_usb_synced_at,
            last_error: combined_error,
            offline: cloud_offline,
            syncing,
            last_summary,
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

    pub async fn test_connection(
        &self,
        vault: &VaultManager,
        mut provider_cfg: SyncProviderConfig,
    ) -> Result<ConnectionTestResult, VaultError> {
        // If vault is unlocked and secret was omitted in UI edit form, reuse stored secret.
        if let Some((Some(existing), _)) = vault.get_sync_metadata() {
            provider_cfg.merge_preserved_secret(existing.provider.as_ref());
        }
        provider_cfg.normalize();
        provider_cfg.validate()?;

        let provider = Self::build_provider(&provider_cfg)?;
        provider.test_connection().await
    }

    /// Executes 3-2-1 Multi-Target Sync:
    /// - Step A: Primary BYOC Cloud target (if configured & enabled)
    /// - Step B: Independent USB Pendrive Mirror target (if configured & enabled):
    ///   - If mounted: conflict-safe pull -> merge -> atomic `0o600` push
    ///   - If unplugged: skip quietly (`UsbMirrorState::Unplugged`), NEVER create ghost dirs, NEVER error
    /// - Step C: If USB merge brought in newer items and Cloud is enabled & healthy, re-push to Cloud
    ///   so all 3 copies (`Local`, `Cloud`, `USB`) stay 100% converged.
    pub async fn sync_now(
        &self,
        vault: &VaultManager,
        background: bool,
    ) -> Result<SyncNowResponse, VaultError> {
        let _guard = self.op_lock.lock().await;

        let initial_clone = vault.snapshot_for_sync()?;
        let cloud_cfg = initial_clone.sync_config.active_cloud_provider().cloned();
        let usb_cfg = initial_clone.sync_config.active_usb_mirror().cloned();

        if cloud_cfg.is_none() && usb_cfg.is_none() {
            return Err(VaultError::Validation(
                "No sync targets are enabled for this vault.".to_string(),
            ));
        }

        if let Ok(mut rt) = self.runtime.lock() {
            rt.syncing = true;
            rt.last_attempt_instant = Some(Instant::now());
        }

        let mut total_summary = MergeSummary::default();
        let mut latest_snapshot: Option<VaultSnapshot> = None;

        let mut cloud_err: Option<VaultError> = None;
        let mut cloud_synced_at: Option<String> = None;

        let mut usb_err: Option<VaultError> = None;
        let mut usb_synced_at: Option<String> = None;
        let mut usb_unplugged = false;

        // Step A — Primary BYOC Cloud Target
        if let Some(ref c_cfg) = cloud_cfg {
            match self.sync_single_provider(vault, c_cfg, background).await {
                Ok(outcome) => {
                    total_summary.accumulate(&outcome.summary);
                    latest_snapshot = Some(outcome.snapshot);
                    cloud_synced_at = Some(outcome.synced_at);
                }
                Err(err) => {
                    cloud_err = Some(err);
                }
            }
        }

        // Step B — Independent USB Pendrive Mirror Target
        if let Some(ref u_cfg) = usb_cfg {
            let folder_path = std::path::PathBuf::from(&u_cfg.folder_path);
            let mounted = tokio::task::spawn_blocking(move || is_usb_mirror_mounted(&folder_path))
                .await
                .unwrap_or(false);

            if !mounted {
                // Gracefully skip unplugged USB drive without creating any directory or erroring.
                usb_unplugged = true;
            } else {
                let ensure_path = std::path::PathBuf::from(&u_cfg.folder_path);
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

                match dir_ready {
                    Err(err) => {
                        usb_err = Some(err);
                    }
                    Ok(()) => {
                        let usb_provider_cfg = SyncProviderConfig::Folder(u_cfg.to_folder_config());
                        match self
                            .sync_single_provider(vault, &usb_provider_cfg, background)
                            .await
                        {
                            Ok(usb_outcome) => {
                                total_summary.accumulate(&usb_outcome.summary);
                                latest_snapshot = Some(usb_outcome.snapshot);
                                usb_synced_at = Some(usb_outcome.synced_at);

                                // Step C — Converge back to Cloud if USB brought newer items
                                if usb_outcome.local_changed && cloud_err.is_none() {
                                    if let Some(ref c_cfg) = cloud_cfg {
                                        match self
                                            .sync_single_provider(vault, c_cfg, background)
                                            .await
                                        {
                                            Ok(repush) => {
                                                total_summary.accumulate(&repush.summary);
                                                latest_snapshot = Some(repush.snapshot);
                                                cloud_synced_at = Some(repush.synced_at);
                                            }
                                            Err(err) => {
                                                cloud_err = Some(err);
                                            }
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                usb_err = Some(err);
                            }
                        }
                    }
                }
            }
        }

        // Update runtime state for both targets independently
        if let Ok(mut rt) = self.runtime.lock() {
            rt.syncing = false;
            rt.last_attempt_instant = Some(Instant::now());

            if cloud_cfg.is_some() {
                match &cloud_err {
                    None => {
                        rt.cloud_error = None;
                        rt.cloud_offline = false;
                        if let Some(ts) = cloud_synced_at {
                            rt.last_cloud_synced_at = Some(ts);
                        }
                    }
                    Some(err) => {
                        let offline = is_offline_error(err);
                        rt.cloud_offline = offline;
                        rt.cloud_error = Some(if offline {
                            format!("Offline · saved locally ({err})")
                        } else {
                            err.to_string()
                        });
                    }
                }
            } else {
                rt.cloud_error = None;
                rt.cloud_offline = false;
            }

            if usb_cfg.is_some() {
                rt.usb_unplugged = usb_unplugged;
                match &usb_err {
                    None => {
                        rt.usb_error = None;
                        if let Some(ts) = usb_synced_at {
                            rt.last_usb_synced_at = Some(ts);
                        }
                    }
                    Some(err) => {
                        rt.usb_error = Some(err.to_string());
                    }
                }
            } else {
                rt.usb_error = None;
                rt.usb_unplugged = false;
            }

            if cloud_err.is_none() && usb_err.is_none() {
                rt.last_summary = Some(total_summary.clone());
            }
        }

        if let Some(err) = cloud_err {
            return Err(err);
        }
        if let Some(err) = usb_err {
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
                    // Fresh remote target: upload current encrypted vault directly.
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
                    // Decrypt remote vault envelope; abort immediately if passphrase does not match.
                    let (header, _aad, _ct) = parse_envelope(&remote_data.bytes)?;
                    let remote_salt = header.decode_salt()?;

                    let (remote_plaintext, adopt_key) =
                        if remote_salt == clone.salt && header.kdf == clone.kdf_params {
                            let (_h, pt) = decrypt_with_key(&remote_data.bytes, &clone.master_key)
                                .map_err(|_| VaultError::SyncDecryptionFailed)?;
                            (pt, None)
                        } else {
                            // Remote was created with a different salt (e.g. another independent device
                            // with the same master passphrase). Verify using the session passphrase.
                            let (h, r_key, r_salt, pt) =
                                decrypt_with_passphrase(&remote_data.bytes, &clone.passphrase)
                                    .map_err(|_| VaultError::SyncDecryptionFailed)?;
                            (pt, Some((r_key, r_salt, h.kdf)))
                        };

                    let remote_doc = ZeroizingVaultDocument(
                        serde_json::from_slice::<VaultDocument>(&remote_plaintext).map_err(|e| {
                            VaultError::InvalidFormat(format!("Malformed remote vault JSON: {e}"))
                        })?,
                    );

                    let mut merge = merge_vault_documents(&clone.document, &remote_doc);
                    merge.document.last_synced_at = Some(now.clone());

                    let (enc_key, enc_salt, enc_kdf) = match &adopt_key {
                        Some((k, s, kdf)) => (k, s, kdf),
                        None => (&clone.master_key, &clone.salt, &clone.kdf_params),
                    };

                    if merge.remote_changed {
                        let mut remote_payload_doc = ZeroizingVaultDocument(merge.document.clone());
                        remote_payload_doc.sync_config = None;
                        let plaintext = Zeroizing::new(serde_json::to_vec(&remote_payload_doc.0)?);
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

                    // Persist locally whenever remote brought changes, last_synced_at changed, or key adopted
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

    /// Bootstraps a vault onto a brand-new machine directly from the Lock Screen.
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
        let provider_cfg = config.active_cloud_provider().cloned().ok_or_else(|| {
            VaultError::Validation(
                "A remote cloud provider configuration is required to restore.".to_string(),
            )
        })?;
        provider_cfg.validate()?;

        let provider = Self::build_provider(&provider_cfg)?;
        let remote = provider.pull_remote_bytes().await?.ok_or_else(|| {
            VaultError::Sync(
                "No remote vault file was found at that cloud location. Verify your path, bucket, or URL."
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
            *rt = SyncRuntimeState {
                last_cloud_synced_at: Some(now),
                last_attempt_instant: Some(Instant::now()),
                ..SyncRuntimeState::default()
            };
        }

        Ok(snap)
    }

    /// Advances and returns the debounce generation if auto-sync-on-save is active.
    /// The UI layer sleeps `DEBOUNCE_MILLIS` and then checks `is_debounce_current(gen)`
    /// before triggering a background `sync_now`.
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
