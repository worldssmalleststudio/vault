use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::otp::rfc::{LiveOtpCode, OtpConfig};
use crate::sync::config::SyncConfig;

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024; // 10 MiB

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultSettings {
    /// Auto-lock idle timeout in minutes. 0 means never. Default: 15.
    #[serde(default = "default_auto_lock_minutes")]
    pub auto_lock_minutes: u32,
    /// Clipboard auto-clear timeout in seconds. 0 means never. Default: 20.
    #[serde(default = "default_clipboard_clear_seconds")]
    pub clipboard_clear_seconds: u32,
    #[serde(default)]
    pub default_vault_id: Option<String>,
}

fn default_auto_lock_minutes() -> u32 {
    15
}

fn default_clipboard_clear_seconds() -> u32 {
    20
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: default_auto_lock_minutes(),
            clipboard_clear_seconds: default_clipboard_clear_seconds(),
            default_vault_id: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubVault {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub color_tag: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ItemType {
    Login,
    Authenticator,
    BankCard,
    SecureNote,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct BackupCode {
    #[zeroize(skip)]
    pub id: String,
    pub code: String,
    #[zeroize(skip)]
    pub used: bool,
    #[zeroize(skip)]
    pub used_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct EncryptedAttachment {
    #[zeroize(skip)]
    pub id: String,
    #[zeroize(skip)]
    pub filename: String,
    #[zeroize(skip)]
    pub mime_type: String,
    #[zeroize(skip)]
    pub size_bytes: usize,
    #[zeroize(skip)]
    pub added_at: String,
    pub data_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttachmentMeta {
    pub id: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub added_at: String,
}

impl From<&EncryptedAttachment> for AttachmentMeta {
    fn from(att: &EncryptedAttachment) -> Self {
        Self {
            id: att.id.clone(),
            filename: att.filename.clone(),
            mime_type: att.mime_type.clone(),
            size_bytes: att.size_bytes,
            added_at: att.added_at.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct LoginData {
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub totp: Option<OtpConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct AuthenticatorData {
    pub otp: OtpConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct BankCardData {
    #[serde(default)]
    pub institution_name: String,
    #[serde(default)]
    pub account_holder: String,
    #[serde(default)]
    pub customer_id: String,
    #[serde(default)]
    pub netbanking_password: String,
    #[serde(default)]
    pub account_number: String,
    #[serde(default)]
    pub routing_code: String,
    #[serde(default)]
    pub card_number: String,
    #[serde(default)]
    pub expiry: String,
    #[serde(default)]
    pub cvv: String,
    #[serde(default)]
    pub atm_pin: String,
    #[serde(default)]
    pub helpline_phone: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct CustomField {
    #[zeroize(skip)]
    pub id: String,
    #[zeroize(skip)]
    pub label: String,
    pub value: String,
    #[zeroize(skip)]
    pub sensitive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct SecureNoteData {
    #[serde(default)]
    pub document_type: String,
    #[serde(default)]
    pub fields: Vec<CustomField>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ItemData {
    Login(LoginData),
    Authenticator(AuthenticatorData),
    BankCard(BankCardData),
    SecureNote(SecureNoteData),
}

impl Zeroize for ItemData {
    fn zeroize(&mut self) {
        match self {
            ItemData::Login(d) => d.zeroize(),
            ItemData::Authenticator(d) => d.zeroize(),
            ItemData::BankCard(d) => d.zeroize(),
            ItemData::SecureNote(d) => d.zeroize(),
        }
    }
}

impl ItemData {
    pub fn item_type(&self) -> ItemType {
        match self {
            ItemData::Login(_) => ItemType::Login,
            ItemData::Authenticator(_) => ItemType::Authenticator,
            ItemData::BankCard(_) => ItemType::BankCard,
            ItemData::SecureNote(_) => ItemType::SecureNote,
        }
    }

    pub fn otp_config(&self) -> Option<&OtpConfig> {
        match self {
            ItemData::Login(l) => l.totp.as_ref(),
            ItemData::Authenticator(a) => Some(&a.otp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultItem {
    pub id: String,
    pub vault_id: String,
    pub item_type: ItemType,
    pub title: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub backup_codes: Vec<BackupCode>,
    #[serde(default)]
    pub attachments: Vec<EncryptedAttachment>,
    pub data: ItemData,
    pub created_at: String,
    pub updated_at: String,
}

impl Zeroize for VaultItem {
    fn zeroize(&mut self) {
        self.notes.zeroize();
        self.backup_codes.zeroize();
        self.attachments.zeroize();
        self.data.zeroize();
    }
}

/// UI-facing item representation (attachment metadata without base64 blobs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultItemView {
    pub id: String,
    pub vault_id: String,
    pub item_type: ItemType,
    pub title: String,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub notes: String,
    pub backup_codes: Vec<BackupCode>,
    pub attachments: Vec<AttachmentMeta>,
    pub data: ItemData,
    pub created_at: String,
    pub updated_at: String,
}

impl From<&VaultItem> for VaultItemView {
    fn from(item: &VaultItem) -> Self {
        Self {
            id: item.id.clone(),
            vault_id: item.vault_id.clone(),
            item_type: item.item_type,
            title: item.title.clone(),
            favorite: item.favorite,
            tags: item.tags.clone(),
            notes: item.notes.clone(),
            backup_codes: item.backup_codes.clone(),
            attachments: item.attachments.iter().map(AttachmentMeta::from).collect(),
            data: item.data.clone(),
            created_at: item.created_at.clone(),
            updated_at: item.updated_at.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Tombstone {
    pub id: String,
    pub deleted_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultDocument {
    pub schema_version: u32,
    pub vault_file_id: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub settings: VaultSettings,
    pub vaults: Vec<SubVault>,
    pub items: Vec<VaultItem>,
    #[serde(default)]
    pub deleted_vaults: Vec<Tombstone>,
    #[serde(default)]
    pub deleted_items: Vec<Tombstone>,
    #[serde(default)]
    pub sync_revision: u64,
    #[serde(default)]
    pub last_synced_at: Option<String>,
    #[serde(default)]
    pub sync_config: Option<SyncConfig>,
}

impl Zeroize for VaultDocument {
    fn zeroize(&mut self) {
        for item in &mut self.items {
            item.zeroize();
        }
        self.items.clear();
        if let Some(ref mut sc) = self.sync_config {
            sc.zeroize();
        }
        self.sync_config = None;
    }
}

/// Drop guard that ensures a temporary decrypted `VaultDocument` is always zeroized.
pub struct ZeroizingVaultDocument(pub VaultDocument);

impl std::ops::Deref for ZeroizingVaultDocument {
    type Target = VaultDocument;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ZeroizingVaultDocument {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingVaultDocument {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub const CANONICAL_VAULT_ICONS: &[&str] = &[
    "home",
    "briefcase",
    "bank",
    "shield",
    "folder",
    "key",
    "globe",
    "star",
];

pub fn canonical_vault_icon(icon: &str) -> &'static str {
    match icon.trim().to_ascii_lowercase().as_str() {
        "home" | "user" => "home",
        "briefcase" | "work" => "briefcase",
        "bank" | "landmark" | "banking" => "bank",
        "shield" | "shield-alert" | "emergency" => "shield",
        "key" => "key",
        "globe" => "globe",
        "star" => "star",
        _ => "folder",
    }
}

impl VaultDocument {
    pub fn new_default() -> Self {
        let now = Utc::now().to_rfc3339();
        let personal_id = Uuid::new_v4().to_string();
        let starter_vaults = vec![
            SubVault {
                id: personal_id.clone(),
                name: "Personal".to_string(),
                icon: "home".to_string(),
                color_tag: "#E8CE00".to_string(),
                created_at: now.clone(),
                updated_at: now.clone(),
            },
            SubVault {
                id: Uuid::new_v4().to_string(),
                name: "Banking".to_string(),
                icon: "bank".to_string(),
                color_tag: "#2E9E6B".to_string(),
                created_at: now.clone(),
                updated_at: now.clone(),
            },
            SubVault {
                id: Uuid::new_v4().to_string(),
                name: "Work".to_string(),
                icon: "briefcase".to_string(),
                color_tag: "#3B82A6".to_string(),
                created_at: now.clone(),
                updated_at: now.clone(),
            },
            SubVault {
                id: Uuid::new_v4().to_string(),
                name: "Emergency".to_string(),
                icon: "shield".to_string(),
                color_tag: "#D96B43".to_string(),
                created_at: now.clone(),
                updated_at: now.clone(),
            },
        ];

        Self {
            schema_version: SCHEMA_VERSION,
            vault_file_id: Uuid::new_v4().to_string(),
            created_at: now.clone(),
            updated_at: now,
            settings: VaultSettings {
                default_vault_id: Some(personal_id),
                ..VaultSettings::default()
            },
            vaults: starter_vaults,
            items: Vec::new(),
            deleted_vaults: Vec::new(),
            deleted_items: Vec::new(),
            sync_revision: 0,
            last_synced_at: None,
            sync_config: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultItemInput {
    pub vault_id: String,
    pub title: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub backup_codes: Vec<BackupCode>,
    pub data: ItemData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSnapshot {
    pub unlocked: bool,
    pub file_path: Option<String>,
    pub vault_file_id: Option<String>,
    pub settings: VaultSettings,
    pub vaults: Vec<SubVault>,
    pub items: Vec<VaultItemView>,
    pub kdf_summary: Option<String>,
    pub updated_at: Option<String>,
}

impl VaultSnapshot {
    pub fn locked() -> Self {
        Self {
            unlocked: false,
            file_path: None,
            vault_file_id: None,
            settings: VaultSettings::default(),
            vaults: Vec::new(),
            items: Vec::new(),
            kdf_summary: None,
            updated_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveOtpEntry {
    pub item_id: String,
    pub vault_id: String,
    pub item_type: ItemType,
    pub title: String,
    pub issuer: String,
    pub account_name: String,
    pub live: LiveOtpCode,
}
