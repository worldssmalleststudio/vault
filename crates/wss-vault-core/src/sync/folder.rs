use std::fs;
use std::path::PathBuf;
use std::time::UNIX_EPOCH;

use async_trait::async_trait;

use crate::crypto::atomic_io::write_atomic_secure;
use crate::error::VaultError;
use crate::sync::config::{FolderSyncConfig, DEFAULT_SYNC_FILENAME};
use crate::sync::provider::{ConnectionTestResult, PushOutcome, RemoteVaultData, SyncProvider};

pub struct FolderSyncProvider {
    folder_path: PathBuf,
    filename: String,
}

impl FolderSyncProvider {
    pub fn new(config: &FolderSyncConfig) -> Result<Self, VaultError> {
        let folder = config.folder_path.trim();
        if folder.is_empty() {
            return Err(VaultError::Validation(
                "Sync folder path cannot be empty.".to_string(),
            ));
        }
        let filename = if config.filename.trim().is_empty() {
            DEFAULT_SYNC_FILENAME.to_string()
        } else {
            config.filename.trim().to_string()
        };
        if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
            return Err(VaultError::Validation(
                "Invalid sync filename.".to_string(),
            ));
        }
        Ok(Self {
            folder_path: PathBuf::from(folder),
            filename,
        })
    }

    pub fn target_path(&self) -> PathBuf {
        self.folder_path.join(&self.filename)
    }

    fn compute_file_etag(meta: &fs::Metadata) -> String {
        let mtime_nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("{mtime_nanos}:{}", meta.len())
    }
}

#[async_trait]
impl SyncProvider for FolderSyncProvider {
    async fn test_connection(&self) -> Result<ConnectionTestResult, VaultError> {
        let folder = self.folder_path.clone();
        let target = self.target_path();

        tokio::task::spawn_blocking(move || {
            if !folder.exists() {
                return Err(VaultError::Sync(format!(
                    "Sync folder does not exist: {}",
                    folder.display()
                )));
            }
            if !folder.is_dir() {
                return Err(VaultError::Sync(format!(
                    "Sync target is not a directory: {}",
                    folder.display()
                )));
            }

            // Verify write permission without disturbing any remote vault file
            let probe = folder.join(format!(".wss-vault-probe-{}", uuid::Uuid::new_v4()));
            fs::write(&probe, b"ok").map_err(|e| {
                VaultError::Sync(format!(
                    "Sync folder is not writable ({}): {e}",
                    folder.display()
                ))
            })?;
            let _ = fs::remove_file(&probe);

            if target.exists() {
                let meta = fs::metadata(&target).map_err(|e| {
                    VaultError::Sync(format!("Cannot inspect remote vault file: {e}"))
                })?;
                let size = meta.len();
                let etag = Self::compute_file_etag(&meta);
                Ok(ConnectionTestResult {
                    reachable: true,
                    remote_exists: true,
                    remote_size_bytes: Some(size),
                    etag: Some(etag),
                    message: format!(
                        "Connected · Remote vault found ({})",
                        human_size(size)
                    ),
                })
            } else {
                Ok(ConnectionTestResult {
                    reachable: true,
                    remote_exists: false,
                    remote_size_bytes: None,
                    etag: None,
                    message: "Connected · Ready to initialize remote vault".to_string(),
                })
            }
        })
        .await
        .map_err(|e| VaultError::Sync(format!("Folder check task failed: {e}")))?
    }

    async fn pull_remote_bytes(&self) -> Result<Option<RemoteVaultData>, VaultError> {
        let target = self.target_path();
        tokio::task::spawn_blocking(move || {
            if !target.exists() {
                return Ok(None);
            }
            let meta = fs::metadata(&target).map_err(|e| {
                VaultError::Sync(format!("Failed to stat synced vault file: {e}"))
            })?;
            let etag = Self::compute_file_etag(&meta);
            let bytes = fs::read(&target).map_err(|e| {
                VaultError::Sync(format!("Failed to read synced vault file: {e}"))
            })?;
            Ok(Some(RemoteVaultData {
                bytes,
                etag: Some(etag),
            }))
        })
        .await
        .map_err(|e| VaultError::Sync(format!("Folder pull task failed: {e}")))?
    }

    async fn push_remote_bytes(
        &self,
        bytes: &[u8],
        expected_etag: Option<&str>,
    ) -> Result<PushOutcome, VaultError> {
        let folder = self.folder_path.clone();
        let target = self.target_path();
        let payload = bytes.to_vec();
        let expected = expected_etag.map(|s| s.to_string());

        tokio::task::spawn_blocking(move || {
            if !folder.exists() {
                fs::create_dir_all(&folder).map_err(|e| {
                    VaultError::Sync(format!(
                        "Failed to create sync folder {}: {e}",
                        folder.display()
                    ))
                })?;
            }

            if let Some(exp) = expected {
                if target.exists() {
                    let meta = fs::metadata(&target).map_err(|e| {
                        VaultError::Sync(format!("Failed to stat remote vault file: {e}"))
                    })?;
                    let current = Self::compute_file_etag(&meta);
                    if current != exp {
                        return Ok(PushOutcome::PreconditionFailed);
                    }
                }
            }

            write_atomic_secure(&target, &payload)?;
            let new_etag = fs::metadata(&target)
                .ok()
                .map(|m| Self::compute_file_etag(&m));
            Ok(PushOutcome::Pushed { etag: new_etag })
        })
        .await
        .map_err(|e| VaultError::Sync(format!("Folder push task failed: {e}")))?
    }
}

pub(crate) fn human_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}
