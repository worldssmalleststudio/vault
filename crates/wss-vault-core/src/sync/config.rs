use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::VaultError;

pub const DEFAULT_SYNC_FILENAME: &str = "wss-vault.wssvault";
pub const DEFAULT_AUTO_SYNC_INTERVAL_SECS: u64 = 300;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyncDestinationKind {
    Cloud,
    OfflineMirror,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyncBrand {
    CloudflareR2,
    AwsS3,
    BackblazeB2,
    MinioS3,
    NextcloudWebDav,
    GenericWebDav,
    GoogleDriveFolder,
    SyncthingFolder,
    UsbDrive,
    LocalFolder,
}

impl SyncBrand {
    pub fn display_name(self) -> &'static str {
        match self {
            SyncBrand::CloudflareR2 => "Cloudflare R2",
            SyncBrand::AwsS3 => "AWS S3",
            SyncBrand::BackblazeB2 => "Backblaze B2",
            SyncBrand::MinioS3 => "MinIO / S3",
            SyncBrand::NextcloudWebDav => "Nextcloud WebDAV",
            SyncBrand::GenericWebDav => "WebDAV",
            SyncBrand::GoogleDriveFolder => "Google Drive Folder",
            SyncBrand::SyncthingFolder => "Syncthing Folder",
            SyncBrand::UsbDrive => "USB Pendrive",
            SyncBrand::LocalFolder => "Local Folder",
        }
    }

    pub fn default_kind(self) -> SyncDestinationKind {
        match self {
            SyncBrand::CloudflareR2
            | SyncBrand::AwsS3
            | SyncBrand::BackblazeB2
            | SyncBrand::MinioS3
            | SyncBrand::NextcloudWebDav
            | SyncBrand::GenericWebDav
            | SyncBrand::GoogleDriveFolder => SyncDestinationKind::Cloud,
            SyncBrand::SyncthingFolder | SyncBrand::UsbDrive | SyncBrand::LocalFolder => {
                SyncDestinationKind::OfflineMirror
            }
        }
    }

    pub fn infer_from_provider(provider: &SyncProviderConfig, is_removable_usb: bool) -> Self {
        match provider {
            SyncProviderConfig::S3(c) => {
                let ep = c.endpoint_url.to_ascii_lowercase();
                if ep.contains("r2.cloudflarestorage.com") {
                    SyncBrand::CloudflareR2
                } else if ep.contains("backblazeb2.com") {
                    SyncBrand::BackblazeB2
                } else if ep.contains("amazonaws.com") {
                    SyncBrand::AwsS3
                } else {
                    SyncBrand::MinioS3
                }
            }
            SyncProviderConfig::WebDav(c) => {
                let u = c.url.to_ascii_lowercase();
                if u.contains("nextcloud") || u.contains("remote.php/dav") {
                    SyncBrand::NextcloudWebDav
                } else {
                    SyncBrand::GenericWebDav
                }
            }
            SyncProviderConfig::Folder(c) => {
                if is_removable_usb {
                    return SyncBrand::UsbDrive;
                }
                Self::infer_from_folder_hint(&c.folder_path, false)
            }
        }
    }

    pub fn infer_from_folder_hint(hint: &str, is_usb: bool) -> Self {
        if is_usb {
            return SyncBrand::UsbDrive;
        }
        let lower = hint.to_ascii_lowercase();
        if lower.contains("google") || lower.contains("gdrive") || lower.contains("insync") {
            SyncBrand::GoogleDriveFolder
        } else if lower.contains("syncthing") || lower.contains("/sync") || lower.contains("\\sync")
        {
            SyncBrand::SyncthingFolder
        } else if lower.contains("nextcloud") || lower.contains("owncloud") {
            SyncBrand::NextcloudWebDav
        } else {
            SyncBrand::LocalFolder
        }
    }
}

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
    #[serde(alias = "webdav")]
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

    pub fn provider_badge(&self) -> &'static str {
        match self {
            SyncProviderConfig::Folder(_) => "Folder",
            SyncProviderConfig::S3(_) => "S3",
            SyncProviderConfig::WebDav(_) => "WebDAV",
        }
    }

    pub fn provider_label(&self) -> &'static str {
        match self {
            SyncProviderConfig::Folder(_) => "Synced Folder",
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

    pub fn folder_path(&self) -> Option<&str> {
        match self {
            SyncProviderConfig::Folder(c) => Some(c.folder_path.as_str()),
            _ => None,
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

/// A single unlimited sync destination (Cloud provider or Offline / USB Mirror).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncDestination {
    #[serde(default = "new_destination_id")]
    pub id: String,
    pub name: String,
    pub kind: SyncDestinationKind,
    pub brand: SyncBrand,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub is_removable_usb: bool,
    pub provider: SyncProviderConfig,
}

impl SyncDestination {
    pub fn new(
        name: impl Into<String>,
        kind: SyncDestinationKind,
        brand: SyncBrand,
        is_removable_usb: bool,
        provider: SyncProviderConfig,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name: name.into(),
            kind,
            brand,
            enabled: true,
            is_removable_usb,
            provider,
        }
    }

    pub fn from_cloud_provider(provider: SyncProviderConfig) -> Self {
        let brand = SyncBrand::infer_from_provider(&provider, false);
        let name = brand.display_name().to_string();
        Self::new(name, SyncDestinationKind::Cloud, brand, false, provider)
    }

    pub fn new_usb_mirror(
        name: impl Into<String>,
        folder_path: impl Into<String>,
        filename: impl Into<String>,
    ) -> Self {
        Self::new(
            name,
            SyncDestinationKind::OfflineMirror,
            SyncBrand::UsbDrive,
            true,
            SyncProviderConfig::Folder(FolderSyncConfig {
                folder_path: folder_path.into(),
                filename: filename.into(),
            }),
        )
    }

    pub fn normalize(&mut self) {
        if self.id.trim().is_empty() {
            self.id = Uuid::new_v4().to_string();
        }
        self.provider.normalize();
        let trimmed = self.name.trim().to_string();
        self.name = if trimmed.is_empty() {
            self.brand.display_name().to_string()
        } else {
            trimmed
        };
        if !matches!(self.provider, SyncProviderConfig::Folder(_)) {
            self.is_removable_usb = false;
        }
    }

    pub fn validate(&self) -> Result<(), VaultError> {
        self.provider.validate()
    }

    pub fn target_summary(&self) -> String {
        self.provider.target_summary()
    }

    pub fn provider_badge(&self) -> &'static str {
        if self.is_removable_usb {
            "USB"
        } else {
            self.provider.provider_badge()
        }
    }
}

impl Zeroize for SyncDestination {
    fn zeroize(&mut self) {
        self.provider.zeroize();
    }
}

/// Legacy single USB pendrive mirror struct retained for transparent migration
/// of pre-v2 `.wssvault` files into `SyncConfig.destinations`.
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

#[derive(Debug, Clone, Deserialize)]
struct SyncConfigRaw {
    #[serde(default)]
    destinations: Vec<SyncDestination>,
    #[serde(default)]
    provider: Option<SyncProviderConfig>,
    #[serde(default = "default_true")]
    cloud_enabled: bool,
    #[serde(default)]
    usb_mirror: Option<UsbMirrorConfig>,
    #[serde(default = "default_true")]
    auto_sync_on_save: bool,
    #[serde(default = "default_auto_sync_interval")]
    auto_sync_interval_secs: u64,
}

/// Unlimited Multi-Target Sync configuration stored encrypted inside the local `.wssvault`.
/// Automatically migrates legacy single `provider` + `usb_mirror` JSON into `destinations` on load.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(from = "SyncConfigRaw")]
pub struct SyncConfig {
    #[serde(default)]
    pub destinations: Vec<SyncDestination>,
    #[serde(default = "default_true")]
    pub auto_sync_on_save: bool,
    #[serde(default = "default_auto_sync_interval")]
    pub auto_sync_interval_secs: u64,
}

impl From<SyncConfigRaw> for SyncConfig {
    fn from(raw: SyncConfigRaw) -> Self {
        let mut destinations = raw.destinations;

        // Backward-compatible migration from legacy single provider + usb_mirror format
        if destinations.is_empty() {
            if let Some(provider) = raw.provider {
                let brand = SyncBrand::infer_from_provider(&provider, false);
                let mut dest = SyncDestination::new(
                    brand.display_name(),
                    SyncDestinationKind::Cloud,
                    brand,
                    false,
                    provider,
                );
                dest.enabled = raw.cloud_enabled;
                destinations.push(dest);
            }
            if let Some(usb) = raw.usb_mirror {
                let mut dest = SyncDestination::new_usb_mirror(
                    usb.display_label(),
                    usb.folder_path,
                    usb.file_name,
                );
                dest.enabled = usb.enabled;
                destinations.push(dest);
            }
        }

        let mut cfg = Self {
            destinations,
            auto_sync_on_save: raw.auto_sync_on_save,
            auto_sync_interval_secs: raw.auto_sync_interval_secs,
        };
        cfg.normalize();
        cfg
    }
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            destinations: Vec::new(),
            auto_sync_on_save: true,
            auto_sync_interval_secs: DEFAULT_AUTO_SYNC_INTERVAL_SECS,
        }
    }
}

impl SyncConfig {
    pub fn single_destination(dest: SyncDestination) -> Self {
        Self {
            destinations: vec![dest],
            auto_sync_on_save: true,
            auto_sync_interval_secs: DEFAULT_AUTO_SYNC_INTERVAL_SECS,
        }
    }

    pub fn cloud_only(provider: SyncProviderConfig) -> Self {
        Self::single_destination(SyncDestination::from_cloud_provider(provider))
    }

    pub fn active_destinations(&self) -> impl Iterator<Item = &SyncDestination> {
        self.destinations.iter().filter(|d| d.enabled)
    }

    pub fn first_active_destination(&self) -> Option<&SyncDestination> {
        self.destinations.iter().find(|d| d.enabled)
    }

    pub fn has_any_active_target(&self) -> bool {
        self.destinations.iter().any(|d| d.enabled)
    }

    pub fn find_destination(&self, id: &str) -> Option<&SyncDestination> {
        self.destinations.iter().find(|d| d.id == id)
    }

    pub fn normalize(&mut self) {
        for dest in &mut self.destinations {
            dest.normalize();
        }
    }

    pub fn validate(&self) -> Result<(), VaultError> {
        for dest in &self.destinations {
            if dest.enabled {
                dest.validate()?;
            }
        }
        Ok(())
    }

    /// Preserves stored secrets for any destination whose ID matches an existing destination
    /// and whose incoming secret field was left blank in an edit form.
    pub fn merge_preserved_secrets(&mut self, existing: Option<&SyncConfig>) {
        let Some(prev) = existing else { return };
        for dest in &mut self.destinations {
            if let Some(old) = prev.find_destination(&dest.id) {
                dest.provider.merge_preserved_secret(Some(&old.provider));
            }
        }
    }
}

impl Zeroize for SyncConfig {
    fn zeroize(&mut self) {
        for dest in &mut self.destinations {
            dest.zeroize();
        }
    }
}

impl Drop for SyncConfig {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Non-sensitive UI representation of a configured provider.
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

fn new_destination_id() -> String {
    Uuid::new_v4().to_string()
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
