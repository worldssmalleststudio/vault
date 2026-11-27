use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::VaultError;

pub const DEFAULT_SYNC_FILENAME: &str = "wss-vault.wssvault";
pub const DEFAULT_AUTO_SYNC_INTERVAL_SECS: u64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct FolderSyncConfig {
    #[zeroize(skip)]
    pub folder_path: String,
    #[serde(default = "default_sync_filename")]
    #[zeroize(skip)]
    pub filename: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct S3SyncConfig {
    #[zeroize(skip)]
    pub endpoint_url: String,
    #[serde(default = "default_s3_region")]
    #[zeroize(skip)]
    pub region: String,
    #[zeroize(skip)]
    pub bucket: String,
    #[serde(default = "default_sync_filename")]
    #[zeroize(skip)]
    pub object_key: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    #[serde(default = "default_true")]
    #[zeroize(skip)]
    pub force_path_style: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum WebDavAuthMode {
    #[default]
    Basic,
    Bearer,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct WebDavSyncConfig {
    #[zeroize(skip)]
    pub url: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub auth_mode: WebDavAuthMode,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum SyncProviderConfig {
    Folder(FolderSyncConfig),
    S3(S3SyncConfig),
    WebDav(WebDavSyncConfig),
}

impl Zeroize for SyncProviderConfig {
    fn zeroize(&mut self) {
        match self {
            SyncProviderConfig::Folder(c) => c.zeroize(),
            SyncProviderConfig::S3(c) => c.zeroize(),
            SyncProviderConfig::WebDav(c) => c.zeroize(),
        }
    }
}

impl SyncProviderConfig {
    pub fn provider_type(&self) -> &'static str {
        match self {
            SyncProviderConfig::Folder(_) => "folder",
            SyncProviderConfig::S3(_) => "s3",
            SyncProviderConfig::WebDav(_) => "webdav",
        }
    }

    pub fn provider_label(&self) -> &'static str {
        match self {
            SyncProviderConfig::Folder(_) => "Cloud Folder",
            SyncProviderConfig::S3(_) => "S3 / R2 / B2",
            SyncProviderConfig::WebDav(_) => "WebDAV",
        }
    }

    pub fn target_summary(&self) -> String {
        match self {
            SyncProviderConfig::Folder(c) => {
                let filename = if c.filename.trim().is_empty() {
                    DEFAULT_SYNC_FILENAME
                } else {
                    c.filename.trim()
                };
                let folder = c.folder_path.trim().trim_end_matches(['/', '\\']);
                format!("{folder}/{filename}")
            }
            SyncProviderConfig::S3(c) => {
                let host = url::Url::parse(c.endpoint_url.trim())
                    .ok()
                    .and_then(|u| u.host_str().map(|h| h.to_string()))
                    .unwrap_or_else(|| c.endpoint_url.trim().to_string());
                let key = if c.object_key.trim().is_empty() {
                    DEFAULT_SYNC_FILENAME
                } else {
                    c.object_key.trim()
                };
                format!("{host} / {} / {key}", c.bucket.trim())
            }
            SyncProviderConfig::WebDav(c) => c.url.trim().to_string(),
        }
    }

    pub fn validate(&self) -> Result<(), VaultError> {
        match self {
            SyncProviderConfig::Folder(c) => {
                if c.folder_path.trim().is_empty() {
                    return Err(VaultError::Validation(
                        "Sync folder path cannot be empty.".to_string(),
                    ));
                }
                let filename = c.filename.trim();
                if filename.is_empty()
                    || filename.contains('/')
                    || filename.contains('\\')
                    || filename.contains("..")
                {
                    return Err(VaultError::Validation(
                        "Sync filename must be a simple filename (e.g. wss-vault.wssvault)."
                            .to_string(),
                    ));
                }
                Ok(())
            }
            SyncProviderConfig::S3(c) => {
                let parsed = url::Url::parse(c.endpoint_url.trim()).map_err(|_| {
                    VaultError::Validation(
                        "S3 endpoint URL must be a valid http:// or https:// URL.".to_string(),
                    )
                })?;
                if parsed.scheme() != "https" && parsed.scheme() != "http" {
                    return Err(VaultError::Validation(
                        "S3 endpoint URL must use https:// or http://.".to_string(),
                    ));
                }
                if c.bucket.trim().is_empty() {
                    return Err(VaultError::Validation(
                        "S3 bucket name cannot be empty.".to_string(),
                    ));
                }
                if c.object_key.trim().is_empty() {
                    return Err(VaultError::Validation(
                        "S3 object key cannot be empty.".to_string(),
                    ));
                }
                if c.access_key_id.trim().is_empty() {
                    return Err(VaultError::Validation(
                        "S3 Access Key ID cannot be empty.".to_string(),
                    ));
                }
                if c.secret_access_key.is_empty() {
                    return Err(VaultError::Validation(
                        "S3 Secret Access Key cannot be empty.".to_string(),
                    ));
                }
                Ok(())
            }
            SyncProviderConfig::WebDav(c) => {
                let parsed = url::Url::parse(c.url.trim()).map_err(|_| {
                    VaultError::Validation(
                        "WebDAV URL must be a valid http:// or https:// URL.".to_string(),
                    )
                })?;
                if parsed.scheme() != "https" && parsed.scheme() != "http" {
                    return Err(VaultError::Validation(
                        "WebDAV URL must use https:// or http://.".to_string(),
                    ));
                }
                match c.auth_mode {
                    WebDavAuthMode::Basic => {
                        if c.username.trim().is_empty() || c.password.is_empty() {
                            return Err(VaultError::Validation(
                                "WebDAV Basic Auth requires both username and password."
                                    .to_string(),
                            ));
                        }
                    }
                    WebDavAuthMode::Bearer => {
                        if c.password.trim().is_empty() {
                            return Err(VaultError::Validation(
                                "WebDAV Bearer Auth requires an access token.".to_string(),
                            ));
                        }
                    }
                }
                Ok(())
            }
        }
    }

    pub fn normalize(&mut self) {
        match self {
            SyncProviderConfig::Folder(c) => {
                c.folder_path = c.folder_path.trim().to_string();
                c.filename = if c.filename.trim().is_empty() {
                    DEFAULT_SYNC_FILENAME.to_string()
                } else {
                    c.filename.trim().to_string()
                };
            }
            SyncProviderConfig::S3(c) => {
                c.endpoint_url = c.endpoint_url.trim().trim_end_matches('/').to_string();
                c.region = if c.region.trim().is_empty() {
                    default_s3_region()
                } else {
                    c.region.trim().to_string()
                };
                c.bucket = c.bucket.trim().to_string();
                c.object_key = if c.object_key.trim().is_empty() {
                    DEFAULT_SYNC_FILENAME.to_string()
                } else {
                    c.object_key.trim().trim_start_matches('/').to_string()
                };
                c.access_key_id = c.access_key_id.trim().to_string();
            }
            SyncProviderConfig::WebDav(c) => {
                c.url = c.url.trim().to_string();
                c.username = c.username.trim().to_string();
            }
        }
    }

    /// Preserves an existing stored secret when the user edits non-secret fields
    /// and leaves the secret field blank.
    pub fn merge_preserved_secret(&mut self, existing: Option<&SyncProviderConfig>) {
        let Some(prev) = existing else { return };
        match (self, prev) {
            (SyncProviderConfig::S3(next), SyncProviderConfig::S3(old)) => {
                if next.secret_access_key.is_empty() {
                    next.secret_access_key = old.secret_access_key.clone();
                }
            }
            (SyncProviderConfig::WebDav(next), SyncProviderConfig::WebDav(old)) => {
                if next.password.is_empty() {
                    next.password = old.password.clone();
                }
            }
            _ => {}
        }
    }
}

/// Independent secondary USB / removable pendrive mirror target for 3-2-1 Sync.
/// Safely syncs when the pendrive is mounted and skips quietly when unplugged.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsbMirrorConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub folder_path: String,
    #[serde(default = "default_sync_filename", alias = "filename")]
    pub file_name: String,
    #[serde(default)]
    pub label: Option<String>,
}

impl UsbMirrorConfig {
    pub fn normalize(&mut self) {
        self.folder_path = self.folder_path.trim().to_string();
        self.file_name = if self.file_name.trim().is_empty() {
            DEFAULT_SYNC_FILENAME.to_string()
        } else {
            self.file_name.trim().to_string()
        };
        self.label = self
            .label
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
    }

    pub fn validate(&self) -> Result<(), VaultError> {
        if !self.enabled {
            return Ok(());
        }
        if self.folder_path.trim().is_empty() {
            return Err(VaultError::Validation(
                "USB Mirror folder path cannot be empty when USB Mirror is enabled.".to_string(),
            ));
        }
        let filename = self.file_name.trim();
        if filename.is_empty()
            || filename.contains('/')
            || filename.contains('\\')
            || filename.contains("..")
        {
            return Err(VaultError::Validation(
                "USB Mirror filename must be a simple filename (e.g. wss-vault.wssvault)."
                    .to_string(),
            ));
        }
        Ok(())
    }

    pub fn display_label(&self) -> String {
        if let Some(ref lbl) = self.label {
            if !lbl.trim().is_empty() {
                return lbl.trim().to_string();
            }
        }
        let path = std::path::Path::new(self.folder_path.trim());
        path.file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .map(|name| format!("USB ({name})"))
            .unwrap_or_else(|| "USB Pendrive".to_string())
    }

    pub fn target_summary(&self) -> String {
        let filename = if self.file_name.trim().is_empty() {
            DEFAULT_SYNC_FILENAME
        } else {
            self.file_name.trim()
        };
        let folder = self.folder_path.trim().trim_end_matches(['/', '\\']);
        format!("{folder}/{filename}")
    }

    pub fn to_folder_config(&self) -> FolderSyncConfig {
        FolderSyncConfig {
            folder_path: self.folder_path.trim().to_string(),
            filename: if self.file_name.trim().is_empty() {
                DEFAULT_SYNC_FILENAME.to_string()
            } else {
                self.file_name.trim().to_string()
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncConfig {
    /// Primary BYOC Cloud / Synced Folder target. Optional so USB-only sync works cleanly.
    /// Backward compatible with legacy configs where `"provider"` was always present.
    #[serde(default)]
    pub provider: Option<SyncProviderConfig>,
    /// Whether the primary Cloud target is active. Defaults to `true` for legacy configs.
    #[serde(default = "default_true")]
    pub cloud_enabled: bool,
    /// Optional independent USB pendrive mirror target for 3-2-1 resilience.
    #[serde(default)]
    pub usb_mirror: Option<UsbMirrorConfig>,
    #[serde(default = "default_true")]
    pub auto_sync_on_save: bool,
    #[serde(default = "default_auto_sync_interval")]
    pub auto_sync_interval_secs: u64,
}

impl SyncConfig {
    pub fn cloud_only(provider: SyncProviderConfig) -> Self {
        Self {
            provider: Some(provider),
            cloud_enabled: true,
            usb_mirror: None,
            auto_sync_on_save: true,
            auto_sync_interval_secs: DEFAULT_AUTO_SYNC_INTERVAL_SECS,
        }
    }

    pub fn active_cloud_provider(&self) -> Option<&SyncProviderConfig> {
        if self.cloud_enabled {
            self.provider.as_ref()
        } else {
            None
        }
    }

    pub fn active_usb_mirror(&self) -> Option<&UsbMirrorConfig> {
        self.usb_mirror.as_ref().filter(|u| u.enabled)
    }

    pub fn has_any_active_target(&self) -> bool {
        self.active_cloud_provider().is_some() || self.active_usb_mirror().is_some()
    }

    pub fn normalize(&mut self) {
        if let Some(ref mut p) = self.provider {
            p.normalize();
        }
        if let Some(ref mut u) = self.usb_mirror {
            u.normalize();
        }
    }

    pub fn validate(&self) -> Result<(), VaultError> {
        if let Some(p) = self.active_cloud_provider() {
            p.validate()?;
        }
        if let Some(u) = self.active_usb_mirror() {
            u.validate()?;
        }
        if !self.has_any_active_target() {
            return Err(VaultError::Validation(
                "Enable at least one sync target (BYOC Cloud or USB Pendrive Mirror).".to_string(),
            ));
        }
        Ok(())
    }
}

impl Zeroize for SyncConfig {
    fn zeroize(&mut self) {
        if let Some(ref mut p) = self.provider {
            p.zeroize();
        }
    }
}

impl Drop for SyncConfig {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Non-sensitive UI representation of the configured provider.
/// NEVER includes S3 `secret_access_key` or WebDAV `password`/token.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum SyncProviderPublicConfig {
    Folder {
        folder_path: String,
        filename: String,
    },
    S3 {
        endpoint_url: String,
        region: String,
        bucket: String,
        object_key: String,
        access_key_id: String,
        force_path_style: bool,
        has_secret: bool,
    },
    WebDav {
        url: String,
        username: String,
        auth_mode: WebDavAuthMode,
        has_secret: bool,
    },
}

impl From<&SyncProviderConfig> for SyncProviderPublicConfig {
    fn from(cfg: &SyncProviderConfig) -> Self {
        match cfg {
            SyncProviderConfig::Folder(c) => SyncProviderPublicConfig::Folder {
                folder_path: c.folder_path.clone(),
                filename: c.filename.clone(),
            },
            SyncProviderConfig::S3(c) => SyncProviderPublicConfig::S3 {
                endpoint_url: c.endpoint_url.clone(),
                region: c.region.clone(),
                bucket: c.bucket.clone(),
                object_key: c.object_key.clone(),
                access_key_id: c.access_key_id.clone(),
                force_path_style: c.force_path_style,
                has_secret: !c.secret_access_key.is_empty(),
            },
            SyncProviderConfig::WebDav(c) => SyncProviderPublicConfig::WebDav {
                url: c.url.clone(),
                username: c.username.clone(),
                auth_mode: c.auth_mode,
                has_secret: !c.password.is_empty(),
            },
        }
    }
}

fn default_sync_filename() -> String {
    DEFAULT_SYNC_FILENAME.to_string()
}

fn default_s3_region() -> String {
    "auto".to_string()
}

fn default_true() -> bool {
    true
}

fn default_auto_sync_interval() -> u64 {
    DEFAULT_AUTO_SYNC_INTERVAL_SECS
}
