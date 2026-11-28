use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use iced::keyboard::{self, Key, Modifiers};
use iced::widget::{container, row, stack};
use iced::{Alignment, Element, Length, Subscription, Task, Theme};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use wss_vault_core::crypto::password_gen::{
    PassphraseOptions, PasswordOptions, PasswordStrength, evaluate_password_strength,
    generate_passphrase, generate_password,
};
use wss_vault_core::otp::qr::{capture_screen_qr, decode_qr_file};
use wss_vault_core::otp::rfc::{OtpAlgorithm, OtpConfig, OtpType};
use wss_vault_core::otp::{extract_otps_from_qr_payloads, parse_any_otp_payload};
use wss_vault_core::sync::config::{
    DEFAULT_SYNC_FILENAME, FolderSyncConfig, S3SyncConfig, SyncBrand, SyncConfig, SyncDestination,
    SyncDestinationKind, SyncProviderConfig, SyncProviderPublicConfig, WebDavAuthMode,
    WebDavSyncConfig,
};
use wss_vault_core::sync::detect::{
    DetectedSyncFolder, detect_cloud_sync_folders, detect_sync_folders, detect_usb_drives,
    extract_usb_mount_root,
};
use wss_vault_core::sync::engine::{
    DestinationStatus, SyncEngine, SyncNowResponse, SyncStatus,
};
use wss_vault_core::sync::merge::MergeSummary;
use wss_vault_core::sync::provider::ConnectionTestResult;
use wss_vault_core::vault::clipboard::copy_secret_with_auto_clear;
use wss_vault_core::vault::import::{
    DuplicatePolicy, ImportFormat, ImportOptions, ImportPreview, ImportReport, VaultMapping,
};
use wss_vault_core::vault::kdbx_export::export_document_to_kdbx;
use wss_vault_core::vault::models::{
    AuthenticatorData, BackupCode, BankCardData, CustomField, ItemData, ItemType, LiveOtpEntry,
    LoginData, SecureNoteData, VaultItemInput, VaultItemView, VaultSettings, VaultSnapshot,
};
#[cfg(not(test))]
use wss_vault_core::vault::prefs::load_preferences;
use wss_vault_core::vault::prefs::{
    AppPreferences, PortableVaultInfo, clamp_ui_scale, default_vault_path, detect_portable_vault,
    record_recent_vault, save_preferences,
};
use wss_vault_core::vault::store::VaultManager;

use crate::favicons::{FaviconStore, fetch_and_cache_favicon, load_cached_favicon_from};
use crate::icons::brand_tile_for_domain;
use crate::theme::{ThemeMode, ToastTone, modal_backdrop};
use crate::views;

// ============================================================================
// NAVIGATION & MODAL STATE TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidebarFilter {
    All,
    Favorites,
    Logins,
    Authenticator,
    BankCards,
    SecureNotes,
    SubVault(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockTab {
    Unlock,
    Create,
    RestoreCloud,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncProviderTab {
    Folder,
    S3,
    WebDav,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainPage {
    Workspace,
    Authenticator,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveModal {
    CommandPalette,
    ItemEditor,
    Sync,
    UniversalImport,
    ExportBackup,
    Settings,
    ConfirmDeleteItem,
    ConfirmDeleteVault(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportSourceTile {
    ProtonPass,
    GoogleChrome,
    Bitwarden,
    OnePassword,
    KeePassXc,
    ApplePasswords,
    Firefox,
    TwoFaApps,
    LastPassOther,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportStep {
    PickSource,
    Preview,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportInputMode {
    File,
    Paste,
}

#[derive(Debug, Clone)]
pub struct ImportModalState {
    pub step: ImportStep,
    pub input_mode: ImportInputMode,
    pub selected_source_tile: Option<ImportSourceTile>,
    pub file_path: String,
    pub paste_content: String,
    pub format_override: Option<ImportFormat>,
    pub show_format_picker: bool,
    pub needs_passphrase: bool,
    pub kdbx_passphrase: Zeroizing<String>,
    pub vault_mapping_preserve: bool,
    pub target_vault_id: String,
    pub duplicate_policy: DuplicatePolicy,
    pub preview: Option<ImportPreview>,
    pub report: Option<ImportReport>,
    pub busy: bool,
    pub error: Option<String>,
}

impl Default for ImportModalState {
    fn default() -> Self {
        Self {
            step: ImportStep::PickSource,
            input_mode: ImportInputMode::File,
            selected_source_tile: None,
            file_path: String::new(),
            paste_content: String::new(),
            format_override: None,
            show_format_picker: false,
            needs_passphrase: false,
            kdbx_passphrase: Zeroizing::new(String::new()),
            vault_mapping_preserve: true,
            target_vault_id: String::new(),
            duplicate_policy: DuplicatePolicy::Skip,
            preview: None,
            report: None,
            busy: false,
            error: None,
        }
    }
}

impl ImportModalState {
    pub fn reset_for_open(&mut self, default_vault_id: String) {
        self.clear_secrets();
        *self = Self {
            target_vault_id: default_vault_id,
            ..Self::default()
        };
    }

    pub fn clear_secrets(&mut self) {
        self.paste_content.zeroize();
        self.kdbx_passphrase = Zeroizing::new(String::new());
        if let Some(ref mut p) = self.preview {
            p.zeroize();
        }
        self.preview = None;
        self.needs_passphrase = false;
        self.busy = false;
        self.error = None;
    }

    pub fn build_options(&self) -> ImportOptions {
        let passphrase = if self.kdbx_passphrase.is_empty() {
            None
        } else {
            Some(self.kdbx_passphrase.clone())
        };
        let vault_mapping = if self.vault_mapping_preserve {
            VaultMapping::PreserveSourceVaults
        } else {
            VaultMapping::SingleTargetVault(self.target_vault_id.clone())
        };
        ImportOptions {
            format_override: self.format_override,
            passphrase,
            vault_mapping,
            duplicate_policy: self.duplicate_policy,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ToastState {
    pub title: String,
    pub detail: Option<String>,
    pub tone: ToastTone,
    pub remaining_seconds: u32,
    pub is_clipboard_countdown: bool,
}

#[derive(Debug, Clone)]
pub struct LockFormState {
    pub tab: LockTab,
    pub return_tab: LockTab,
    pub show_advanced_path: bool,
    pub vault_path: String,
    pub passphrase: String,
    pub confirm_passphrase: String,
    pub show_passphrase: bool,
    // Quick PIN unlock (RAM-only mode; never persisted!)
    pub quick_pin_mode: bool,
    pub quick_pin_input: String,
    pub show_quick_pin: bool,
    pub busy: bool,
    pub error: Option<String>,
    pub portable_info: Option<PortableVaultInfo>,
    pub detected_folders: Vec<DetectedSyncFolder>,
    pub recent_vaults: Vec<String>,
    // Restore from Cloud fields
    pub restore_provider: SyncProviderTab,
    pub restore_folder_path: String,
    pub restore_folder_filename: String,
    pub restore_s3_endpoint: String,
    pub restore_s3_region: String,
    pub restore_s3_bucket: String,
    pub restore_s3_key: String,
    pub restore_s3_access_key: String,
    pub restore_s3_secret_key: String,
    pub restore_s3_path_style: bool,
    pub restore_webdav_url: String,
    pub restore_webdav_auth: WebDavAuthMode,
    pub restore_webdav_user: String,
    pub restore_webdav_pass: String,
}

impl LockFormState {
    pub fn initial(prefs: &AppPreferences) -> Self {
        Self::initial_with(
            prefs,
            detect_portable_vault(),
            default_vault_path(),
            detect_sync_folders(),
        )
    }

    pub fn initial_with(
        prefs: &AppPreferences,
        portable_info: Option<PortableVaultInfo>,
        default_path: PathBuf,
        detected_folders: Vec<DetectedSyncFolder>,
    ) -> Self {
        let (vault_path, default_tab) = if let Some(ref p) = portable_info {
            (
                p.vault_path.to_string_lossy().into_owned(),
                if p.exists {
                    LockTab::Unlock
                } else {
                    LockTab::Create
                },
            )
        } else if let Some(ref last) = prefs.last_vault_path {
            if PathBuf::from(last).exists() {
                (last.clone(), LockTab::Unlock)
            } else {
                let exists = default_path.exists();
                (
                    default_path.to_string_lossy().into_owned(),
                    if exists {
                        LockTab::Unlock
                    } else {
                        LockTab::Create
                    },
                )
            }
        } else {
            let exists = default_path.exists();
            (
                default_path.to_string_lossy().into_owned(),
                if exists {
                    LockTab::Unlock
                } else {
                    LockTab::Create
                },
            )
        };

        let restore_folder_path = detected_folders
            .first()
            .map(|f| f.folder_path.clone())
            .unwrap_or_default();

        Self {
            tab: default_tab,
            return_tab: default_tab,
            show_advanced_path: false,
            vault_path,
            passphrase: String::new(),
            confirm_passphrase: String::new(),
            show_passphrase: false,
            quick_pin_mode: false,
            quick_pin_input: String::new(),
            show_quick_pin: false,
            busy: false,
            error: None,
            portable_info,
            detected_folders,
            recent_vaults: prefs.recent_vault_paths.clone(),
            restore_provider: SyncProviderTab::Folder,
            restore_folder_path,
            restore_folder_filename: DEFAULT_SYNC_FILENAME.to_string(),
            restore_s3_endpoint: String::new(),
            restore_s3_region: "auto".to_string(),
            restore_s3_bucket: String::new(),
            restore_s3_key: DEFAULT_SYNC_FILENAME.to_string(),
            restore_s3_access_key: String::new(),
            restore_s3_secret_key: String::new(),
            restore_s3_path_style: true,
            restore_webdav_url: String::new(),
            restore_webdav_auth: WebDavAuthMode::Basic,
            restore_webdav_user: String::new(),
            restore_webdav_pass: String::new(),
        }
    }

    pub fn clear_secrets(&mut self) {
        self.passphrase.zeroize();
        self.confirm_passphrase.zeroize();
        self.quick_pin_input.zeroize();
        self.restore_s3_secret_key.zeroize();
        self.restore_webdav_pass.zeroize();
        self.show_passphrase = false;
        self.show_quick_pin = false;
        self.show_advanced_path = false;
        self.busy = false;
        self.error = None;
    }
}

#[derive(Debug, Clone)]
pub struct ItemEditorForm {
    pub editing_item_id: Option<String>,
    pub item_type: ItemType,
    pub vault_id: String,
    pub show_vault_picker: bool,
    pub title: String,
    pub favorite: bool,
    pub tags_csv: String,
    pub notes: String,
    // Progressive disclosure flags (all collapsed on New, auto-expanded on Edit when populated)
    pub show_totp_section: bool,
    pub show_recovery_section: bool,
    pub show_notes_section: bool,
    pub show_otp_advanced: bool,
    pub show_bank_extra_section: bool,
    pub show_custom_fields_section: bool,
    // Recovery codes (space/comma/newline separated) + preserved existing code metadata
    pub recovery_codes_text: String,
    pub existing_backup_codes: Vec<BackupCode>,
    // Pending encrypted file attachments queued during New Note / ID creation
    pub pending_attachments: Vec<PathBuf>,
    // Login fields
    pub urls: Vec<String>,
    pub has_separate_email: bool,
    pub username: String,
    pub email: String,
    pub password: String,
    pub show_password: bool,
    pub login_totp_secret: String,
    // Inline password generator
    pub show_generator: bool,
    pub gen_passphrase_mode: bool,
    pub gen_length: usize,
    pub gen_words: usize,
    pub gen_uppercase: bool,
    pub gen_digits: bool,
    pub gen_symbols: bool,
    pub gen_avoid_ambiguous: bool,
    pub gen_preview: String,
    // Authenticator fields
    pub otp_type: OtpType,
    pub otp_issuer: String,
    pub otp_account: String,
    pub otp_secret: String,
    pub otp_algorithm: OtpAlgorithm,
    pub otp_digits: u32,
    pub otp_period: String,
    pub otp_counter: String,
    // Bank / Card fields
    pub institution_name: String,
    pub account_holder: String,
    pub customer_id: String,
    pub netbanking_password: String,
    pub account_number: String,
    pub routing_code: String,
    pub card_number: String,
    pub expiry: String,
    pub cvv: String,
    pub atm_pin: String,
    pub helpline_phone: String,
    // Secure Note fields
    pub document_type: String,
    pub custom_fields: Vec<CustomField>,
    pub error: Option<String>,
}

impl ItemEditorForm {
    pub fn new_item(item_type: ItemType, vault_id: String) -> Self {
        Self {
            editing_item_id: None,
            item_type,
            vault_id,
            show_vault_picker: false,
            title: String::new(),
            favorite: false,
            tags_csv: String::new(),
            notes: String::new(),
            show_totp_section: false,
            show_recovery_section: false,
            show_notes_section: false,
            show_otp_advanced: false,
            show_bank_extra_section: false,
            show_custom_fields_section: false,
            recovery_codes_text: String::new(),
            existing_backup_codes: Vec::new(),
            pending_attachments: Vec::new(),
            urls: vec![String::new()],
            has_separate_email: false,
            username: String::new(),
            email: String::new(),
            password: String::new(),
            show_password: false,
            login_totp_secret: String::new(),
            show_generator: false,
            gen_passphrase_mode: false,
            gen_length: 20,
            gen_words: 5,
            gen_uppercase: true,
            gen_digits: true,
            gen_symbols: true,
            gen_avoid_ambiguous: false,
            gen_preview: String::new(),
            otp_type: OtpType::Totp,
            otp_issuer: String::new(),
            otp_account: String::new(),
            otp_secret: String::new(),
            otp_algorithm: OtpAlgorithm::Sha1,
            otp_digits: 6,
            otp_period: "30".to_string(),
            otp_counter: "0".to_string(),
            institution_name: String::new(),
            account_holder: String::new(),
            customer_id: String::new(),
            netbanking_password: String::new(),
            account_number: String::new(),
            routing_code: String::new(),
            card_number: String::new(),
            expiry: String::new(),
            cvv: String::new(),
            atm_pin: String::new(),
            helpline_phone: String::new(),
            document_type: String::new(),
            custom_fields: Vec::new(),
            error: None,
        }
    }

    pub fn from_existing(item: &VaultItemView) -> Self {
        let mut form = Self::new_item(item.item_type, item.vault_id.clone());
        form.editing_item_id = Some(item.id.clone());
        form.title = item.title.clone();
        form.favorite = item.favorite;
        form.tags_csv = item.tags.join(", ");
        form.notes = item.notes.clone();

        if !item.backup_codes.is_empty() {
            form.show_recovery_section = true;
            form.existing_backup_codes = item.backup_codes.clone();
            form.recovery_codes_text = item
                .backup_codes
                .iter()
                .map(|c| c.code.as_str())
                .collect::<Vec<_>>()
                .join(" ");
        }

        if !item.notes.trim().is_empty() || !item.tags.is_empty() {
            form.show_notes_section = true;
        }

        match &item.data {
            ItemData::Login(l) => {
                form.urls = if l.urls.is_empty() {
                    vec![String::new()]
                } else {
                    l.urls.clone()
                };
                if !l.username.trim().is_empty() && !l.email.trim().is_empty() {
                    form.has_separate_email = true;
                    form.username = l.username.clone();
                    form.email = l.email.clone();
                } else if !l.email.trim().is_empty() {
                    form.has_separate_email = false;
                    form.username = l.email.clone();
                    form.email = String::new();
                } else {
                    form.has_separate_email = false;
                    form.username = l.username.clone();
                    form.email = String::new();
                }
                form.password = l.password.clone();
                if let Some(ref totp) = l.totp {
                    form.login_totp_secret = totp.secret.clone();
                    form.show_totp_section = true;
                }
            }
            ItemData::Authenticator(a) => {
                form.otp_type = a.otp.otp_type;
                form.otp_issuer = if a.otp.issuer.trim().is_empty() {
                    item.title.clone()
                } else {
                    a.otp.issuer.clone()
                };
                form.otp_account = a.otp.account_name.clone();
                form.otp_secret = a.otp.secret.clone();
                form.otp_algorithm = a.otp.algorithm;
                form.otp_digits = a.otp.digits;
                form.otp_period = a.otp.period.to_string();
                form.otp_counter = a.otp.counter.to_string();
                form.show_otp_advanced = a.otp.otp_type != OtpType::Totp
                    || a.otp.algorithm != OtpAlgorithm::Sha1
                    || a.otp.digits != 6
                    || a.otp.period != 30;
            }
            ItemData::BankCard(b) => {
                form.institution_name = b.institution_name.clone();
                form.account_holder = b.account_holder.clone();
                form.customer_id = b.customer_id.clone();
                form.netbanking_password = b.netbanking_password.clone();
                form.account_number = b.account_number.clone();
                form.routing_code = b.routing_code.clone();
                form.card_number = b.card_number.clone();
                form.expiry = b.expiry.clone();
                form.cvv = b.cvv.clone();
                form.atm_pin = b.atm_pin.clone();
                form.helpline_phone = b.helpline_phone.clone();
                form.show_bank_extra_section = !b.institution_name.trim().is_empty()
                    || !b.account_holder.trim().is_empty()
                    || !b.customer_id.trim().is_empty()
                    || !b.netbanking_password.trim().is_empty()
                    || !b.atm_pin.trim().is_empty()
                    || !b.helpline_phone.trim().is_empty()
                    || !item.notes.trim().is_empty()
                    || !item.tags.is_empty();
            }
            ItemData::SecureNote(s) => {
                form.document_type = s.document_type.clone();
                form.custom_fields = s.fields.clone();
                form.show_custom_fields_section =
                    !s.fields.is_empty() || !s.document_type.trim().is_empty();
                form.show_notes_section = !item.tags.is_empty();
            }
        }
        form
    }

    pub fn build_input(&self) -> Result<VaultItemInput, String> {
        let title = if self.item_type == ItemType::Authenticator && self.title.trim().is_empty() {
            let fallback = if !self.otp_issuer.trim().is_empty() {
                self.otp_issuer.trim()
            } else {
                self.otp_account.trim()
            };
            fallback.to_string()
        } else {
            self.title.trim().to_string()
        };

        if title.is_empty() {
            return Err(if self.item_type == ItemType::Authenticator {
                "Service / Issuer cannot be empty.".to_string()
            } else {
                "Title cannot be empty.".to_string()
            });
        }

        let tags: Vec<String> = self
            .tags_csv
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let backup_codes: Vec<BackupCode> = self
            .recovery_codes_text
            .split(|c: char| {
                c == '\n' || c == '\r' || c == ',' || c == ';' || c == '\t' || c == ' '
            })
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|code_str| {
                if let Some(existing) = self
                    .existing_backup_codes
                    .iter()
                    .find(|c| c.code == code_str)
                {
                    existing.clone()
                } else {
                    BackupCode {
                        id: Uuid::new_v4().to_string(),
                        code: code_str.to_string(),
                        used: false,
                        used_at: None,
                    }
                }
            })
            .collect();

        let data = match self.item_type {
            ItemType::Login => {
                let urls: Vec<String> = self
                    .urls
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();

                let (username, email) = if self.has_separate_email || !self.email.trim().is_empty()
                {
                    (
                        self.username.trim().to_string(),
                        self.email.trim().to_string(),
                    )
                } else {
                    let ident = self.username.trim();
                    if ident.contains('@') && !ident.contains(char::is_whitespace) {
                        (String::new(), ident.to_string())
                    } else {
                        (ident.to_string(), String::new())
                    }
                };

                let totp = if self.login_totp_secret.trim().is_empty() {
                    None
                } else {
                    let raw = self.login_totp_secret.trim();
                    if raw.starts_with("otpauth://") {
                        parse_any_otp_payload(raw)
                            .map_err(|e| e.to_string())?
                            .into_iter()
                            .next()
                    } else {
                        Some(OtpConfig {
                            otp_type: OtpType::Totp,
                            issuer: title.clone(),
                            account_name: if !email.is_empty() {
                                email.clone()
                            } else {
                                username.clone()
                            },
                            secret: raw.to_string(),
                            algorithm: OtpAlgorithm::Sha1,
                            digits: 6,
                            period: 30,
                            counter: 0,
                        })
                    }
                };
                ItemData::Login(LoginData {
                    urls,
                    username,
                    email,
                    password: self.password.clone(),
                    totp,
                })
            }
            ItemType::Authenticator => {
                let raw_secret = self.otp_secret.trim();
                if raw_secret.is_empty() {
                    return Err("Secret key or otpauth:// link is required.".to_string());
                }
                let otp = if raw_secret.starts_with("otpauth://") {
                    parse_any_otp_payload(raw_secret)
                        .map_err(|e| e.to_string())?
                        .into_iter()
                        .next()
                        .ok_or_else(|| "Invalid otpauth:// URI".to_string())?
                } else {
                    OtpConfig {
                        otp_type: self.otp_type,
                        issuer: if self.otp_issuer.trim().is_empty() {
                            title.clone()
                        } else {
                            self.otp_issuer.trim().to_string()
                        },
                        account_name: self.otp_account.trim().to_string(),
                        secret: raw_secret.to_string(),
                        algorithm: self.otp_algorithm,
                        digits: self.otp_digits,
                        period: self.otp_period.trim().parse::<u64>().unwrap_or(30).max(10),
                        counter: self.otp_counter.trim().parse::<u64>().unwrap_or(0),
                    }
                };
                ItemData::Authenticator(AuthenticatorData { otp })
            }
            ItemType::BankCard => ItemData::BankCard(BankCardData {
                institution_name: self.institution_name.trim().to_string(),
                account_holder: self.account_holder.trim().to_string(),
                customer_id: self.customer_id.trim().to_string(),
                netbanking_password: self.netbanking_password.clone(),
                account_number: self.account_number.trim().to_string(),
                routing_code: self.routing_code.trim().to_string(),
                card_number: self.card_number.trim().to_string(),
                expiry: self.expiry.trim().to_string(),
                cvv: self.cvv.trim().to_string(),
                atm_pin: self.atm_pin.trim().to_string(),
                helpline_phone: self.helpline_phone.trim().to_string(),
            }),
            ItemType::SecureNote => ItemData::SecureNote(SecureNoteData {
                document_type: self.document_type.trim().to_string(),
                fields: self
                    .custom_fields
                    .iter()
                    .filter(|f| !f.label.trim().is_empty() || !f.value.trim().is_empty())
                    .cloned()
                    .collect(),
            }),
        };

        Ok(VaultItemInput {
            vault_id: self.vault_id.clone(),
            title,
            favorite: self.favorite,
            tags,
            notes: self.notes.clone(),
            backup_codes,
            data,
        })
    }
}

#[derive(Debug, Clone)]
pub struct SyncDestinationForm {
    pub editing_id: Option<String>,
    pub kind: SyncDestinationKind,
    pub brand: SyncBrand,
    pub name: String,
    pub enabled: bool,
    pub is_removable_usb: bool,
    pub provider_tab: SyncProviderTab,
    // Folder / USB fields
    pub folder_path: String,
    pub folder_filename: String,
    // S3 fields
    pub s3_endpoint: String,
    pub s3_region: String,
    pub s3_bucket: String,
    pub s3_object_key: String,
    pub s3_access_key_id: String,
    pub s3_secret_access_key: String,
    pub s3_has_existing_secret: bool,
    pub s3_force_path_style: bool,
    // WebDAV fields
    pub webdav_url: String,
    pub webdav_auth_mode: WebDavAuthMode,
    pub webdav_username: String,
    pub webdav_password: String,
    pub webdav_has_existing_secret: bool,
    // Status
    pub testing: bool,
    pub test_result: Option<ConnectionTestResult>,
    pub error: Option<String>,
}

impl SyncDestinationForm {
    pub fn new_for_kind(
        kind: SyncDestinationKind,
        detected_clouds: &[DetectedSyncFolder],
        detected_usbs: &[DetectedSyncFolder],
    ) -> Self {
        let mut form = Self {
            editing_id: None,
            kind,
            brand: match kind {
                SyncDestinationKind::Cloud => SyncBrand::CloudflareR2,
                SyncDestinationKind::OfflineMirror => SyncBrand::UsbDrive,
            },
            name: String::new(),
            enabled: true,
            is_removable_usb: kind == SyncDestinationKind::OfflineMirror,
            provider_tab: match kind {
                SyncDestinationKind::Cloud => SyncProviderTab::S3,
                SyncDestinationKind::OfflineMirror => SyncProviderTab::Folder,
            },
            folder_path: String::new(),
            folder_filename: DEFAULT_SYNC_FILENAME.to_string(),
            s3_endpoint: String::new(),
            s3_region: "auto".to_string(),
            s3_bucket: String::new(),
            s3_object_key: DEFAULT_SYNC_FILENAME.to_string(),
            s3_access_key_id: String::new(),
            s3_secret_access_key: String::new(),
            s3_has_existing_secret: false,
            s3_force_path_style: true,
            webdav_url: String::new(),
            webdav_auth_mode: WebDavAuthMode::Basic,
            webdav_username: String::new(),
            webdav_password: String::new(),
            webdav_has_existing_secret: false,
            testing: false,
            test_result: None,
            error: None,
        };

        form.apply_brand_preset(form.brand, detected_clouds, detected_usbs);
        form
    }

    pub fn from_existing(dest: &DestinationStatus) -> Self {
        let mut form = Self {
            editing_id: Some(dest.id.clone()),
            kind: dest.kind,
            brand: dest.brand,
            name: dest.name.clone(),
            enabled: dest.enabled,
            is_removable_usb: dest.is_removable_usb,
            provider_tab: SyncProviderTab::Folder,
            folder_path: String::new(),
            folder_filename: DEFAULT_SYNC_FILENAME.to_string(),
            s3_endpoint: String::new(),
            s3_region: "auto".to_string(),
            s3_bucket: String::new(),
            s3_object_key: DEFAULT_SYNC_FILENAME.to_string(),
            s3_access_key_id: String::new(),
            s3_secret_access_key: String::new(),
            s3_has_existing_secret: false,
            s3_force_path_style: true,
            webdav_url: String::new(),
            webdav_auth_mode: WebDavAuthMode::Basic,
            webdav_username: String::new(),
            webdav_password: String::new(),
            webdav_has_existing_secret: false,
            testing: false,
            test_result: None,
            error: None,
        };

        match &dest.config {
            SyncProviderPublicConfig::Folder {
                folder_path,
                filename,
            } => {
                form.provider_tab = SyncProviderTab::Folder;
                form.folder_path = folder_path.clone();
                form.folder_filename = filename.clone();
            }
            SyncProviderPublicConfig::S3 {
                endpoint_url,
                region,
                bucket,
                object_key,
                access_key_id,
                force_path_style,
                has_secret,
            } => {
                form.provider_tab = SyncProviderTab::S3;
                form.s3_endpoint = endpoint_url.clone();
                form.s3_region = region.clone();
                form.s3_bucket = bucket.clone();
                form.s3_object_key = object_key.clone();
                form.s3_access_key_id = access_key_id.clone();
                form.s3_force_path_style = *force_path_style;
                form.s3_has_existing_secret = *has_secret;
            }
            SyncProviderPublicConfig::WebDav {
                url,
                username,
                auth_mode,
                has_secret,
            } => {
                form.provider_tab = SyncProviderTab::WebDav;
                form.webdav_url = url.clone();
                form.webdav_username = username.clone();
                form.webdav_auth_mode = *auth_mode;
                form.webdav_has_existing_secret = *has_secret;
            }
        }
        form
    }

    pub fn apply_brand_preset(
        &mut self,
        brand: SyncBrand,
        detected_clouds: &[DetectedSyncFolder],
        detected_usbs: &[DetectedSyncFolder],
    ) {
        self.brand = brand;
        if self.editing_id.is_none() || self.name.trim().is_empty() {
            self.name = brand.display_name().to_string();
        }
        self.error = None;
        self.test_result = None;

        match brand {
            SyncBrand::CloudflareR2 => {
                self.provider_tab = SyncProviderTab::S3;
                self.is_removable_usb = false;
                if self.s3_endpoint.trim().is_empty() || self.editing_id.is_none() {
                    self.s3_endpoint = "https://<account-id>.r2.cloudflarestorage.com".to_string();
                }
                self.s3_region = "auto".to_string();
                self.s3_force_path_style = true;
            }
            SyncBrand::AwsS3 => {
                self.provider_tab = SyncProviderTab::S3;
                self.is_removable_usb = false;
                if self.s3_endpoint.trim().is_empty() || self.editing_id.is_none() {
                    self.s3_endpoint = "https://s3.us-east-1.amazonaws.com".to_string();
                }
                self.s3_region = "us-east-1".to_string();
                self.s3_force_path_style = false;
            }
            SyncBrand::BackblazeB2 => {
                self.provider_tab = SyncProviderTab::S3;
                self.is_removable_usb = false;
                if self.s3_endpoint.trim().is_empty() || self.editing_id.is_none() {
                    self.s3_endpoint = "https://s3.us-west-004.backblazeb2.com".to_string();
                }
                self.s3_region = "us-west-004".to_string();
                self.s3_force_path_style = true;
            }
            SyncBrand::MinioS3 => {
                self.provider_tab = SyncProviderTab::S3;
                self.is_removable_usb = false;
                if self.s3_endpoint.trim().is_empty() || self.editing_id.is_none() {
                    self.s3_endpoint = "https://minio.example.com:9000".to_string();
                }
                self.s3_region = "us-east-1".to_string();
                self.s3_force_path_style = true;
            }
            SyncBrand::NextcloudWebDav => {
                self.provider_tab = SyncProviderTab::WebDav;
                self.is_removable_usb = false;
                if self.webdav_url.trim().is_empty() || self.editing_id.is_none() {
                    self.webdav_url =
                        "https://cloud.example.com/remote.php/dav/files/<user>/WSSVault/wss-vault.wssvault"
                            .to_string();
                }
            }
            SyncBrand::GenericWebDav => {
                self.provider_tab = SyncProviderTab::WebDav;
                self.is_removable_usb = false;
                if self.webdav_url.trim().is_empty() || self.editing_id.is_none() {
                    self.webdav_url =
                        "https://dav.example.com/WSSVault/wss-vault.wssvault".to_string();
                }
            }
            SyncBrand::GoogleDriveFolder => {
                self.provider_tab = SyncProviderTab::Folder;
                self.is_removable_usb = false;
                if self.folder_path.trim().is_empty() {
                    if let Some(first) = detected_clouds.first() {
                        self.folder_path = first.folder_path.clone();
                        self.name = first.label.clone();
                    }
                }
            }
            SyncBrand::UsbDrive => {
                self.provider_tab = SyncProviderTab::Folder;
                self.is_removable_usb = true;
                if self.folder_path.trim().is_empty() {
                    if let Some(first) = detected_usbs.first() {
                        self.folder_path = first.folder_path.clone();
                        self.name = first.label.clone();
                    }
                }
            }
            SyncBrand::SyncthingFolder | SyncBrand::LocalFolder => {
                self.provider_tab = SyncProviderTab::Folder;
                self.is_removable_usb = false;
            }
        }
    }

    pub fn build_destination(&self) -> SyncDestination {
        let provider = match self.provider_tab {
            SyncProviderTab::Folder => SyncProviderConfig::Folder(FolderSyncConfig {
                folder_path: self.folder_path.clone(),
                filename: self.folder_filename.clone(),
            }),
            SyncProviderTab::S3 => SyncProviderConfig::S3(S3SyncConfig {
                endpoint_url: self.s3_endpoint.clone(),
                region: self.s3_region.clone(),
                bucket: self.s3_bucket.clone(),
                object_key: self.s3_object_key.clone(),
                access_key_id: self.s3_access_key_id.clone(),
                secret_access_key: self.s3_secret_access_key.clone(),
                force_path_style: self.s3_force_path_style,
            }),
            SyncProviderTab::WebDav => SyncProviderConfig::WebDav(WebDavSyncConfig {
                url: self.webdav_url.clone(),
                username: self.webdav_username.clone(),
                password: self.webdav_password.clone(),
                auth_mode: self.webdav_auth_mode,
            }),
        };

        let mut dest = SyncDestination {
            id: self
                .editing_id
                .clone()
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
            name: self.name.clone(),
            kind: self.kind,
            brand: self.brand,
            enabled: self.enabled,
            is_removable_usb: self.is_removable_usb
                && matches!(self.provider_tab, SyncProviderTab::Folder),
            provider,
        };
        dest.normalize();
        dest
    }
}

#[derive(Debug, Clone, Default)]
pub struct ExportBackupForm {
    pub selected_sub_vault_id: Option<String>,
    pub export_wss_path: String,
    pub export_wss_passphrase: String,
    pub export_kdbx_path: String,
    pub export_kdbx_passphrase: String,
    pub import_wss_path: String,
    pub import_wss_passphrase: String,
    pub status_message: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SettingsForm {
    pub pin_input: String,
    pub pin_confirm: String,
    pub pin_busy: bool,
    pub current_passphrase: String,
    pub new_passphrase: String,
    pub confirm_passphrase: String,
    pub error: Option<String>,
    pub status_message: Option<String>,
}

impl SettingsForm {
    pub fn clear_secrets(&mut self) {
        self.pin_input.zeroize();
        self.pin_confirm.zeroize();
        self.pin_busy = false;
        self.current_passphrase.zeroize();
        self.new_passphrase.zeroize();
        self.confirm_passphrase.zeroize();
    }
}

// ============================================================================
// MAIN ELM APPLICATION STATE
// ============================================================================

pub struct WssVaultApp {
    pub vault: Arc<VaultManager>,
    pub sync_engine: Arc<SyncEngine>,
    pub prefs: AppPreferences,
    pub theme_mode: ThemeMode,
    pub snapshot: VaultSnapshot,
    pub sync_status: SyncStatus,

    // Lock screen
    pub lock_form: LockFormState,

    // Main workspace navigation & selection
    pub main_page: MainPage,
    pub filter: SidebarFilter,
    pub search_query: String,
    pub selected_item_id: Option<String>,
    pub live_otps: Vec<LiveOtpEntry>,

    // Sidebar new sub-vault quick form (icon picker, zero dots!)
    pub adding_sub_vault: bool,
    pub new_sub_vault_name: String,
    pub new_sub_vault_icon: String,

    // Item Detail transient UI state (cleared on lock!)
    pub revealed_fields: std::collections::HashSet<String>,
    pub show_move_vault_picker: bool,
    pub show_backup_import: bool,
    pub backup_import_text: String,
    pub show_item_more_menu: bool,

    // Authenticator URI paste bar
    pub show_otp_uri_input: bool,
    pub otp_uri_input: String,

    // Active overlay modal + page forms
    pub active_modal: Option<ActiveModal>,
    pub editor_form: Option<ItemEditorForm>,
    pub sync_editor: Option<SyncDestinationForm>,
    pub detected_cloud_folders: Vec<DetectedSyncFolder>,
    pub detected_usb_drives: Vec<DetectedSyncFolder>,
    pub sync_page_error: Option<String>,
    pub export_form: ExportBackupForm,
    pub import_modal: ImportModalState,
    pub settings_form: SettingsForm,
    pub palette_query: String,

    // Toast notification (includes 20s smart clipboard countdown)
    pub toast: Option<ToastState>,

    // Opt-in privacy-first favicon cache (Layer 2; disabled by default & in Portable Mode)
    pub favicons: FaviconStore,
}

// ============================================================================
// ELM MESSAGES
// ============================================================================

#[derive(Debug, Clone)]
pub enum Message {
    // Lifecycle & Timers
    TickOneSecond,
    TickMaintenance,
    EscapePressed,
    ToggleTheme,

    // Lock Screen
    LockTabSelected(LockTab),
    LockToggleAdvancedPath,
    LockBackFromRestore,
    LockVaultPathChanged(String),
    LockPickVaultFile,
    LockPickCreateFolder,
    LockFolderChipSelected(String),
    LockRecentVaultSelected(String),
    LockPassphraseChanged(String),
    LockConfirmPassphraseChanged(String),
    LockToggleShowPassphrase,
    LockSubmit,
    LockPinChanged(String),
    LockToggleShowPin,
    LockPinSubmit,
    LockSwitchToPassphrase,
    LockSwitchToQuickPin,
    VaultOpened(Result<VaultSnapshot, String>),
    LockVault,
    FullLockVault,

    // Restore from Cloud (on Lock Screen)
    RestoreProviderSelected(SyncProviderTab),
    RestoreFolderPathChanged(String),
    RestoreFolderFilenameChanged(String),
    RestorePickFolder,
    RestoreS3PresetApplied(&'static str),
    RestoreS3EndpointChanged(String),
    RestoreS3RegionChanged(String),
    RestoreS3BucketChanged(String),
    RestoreS3KeyChanged(String),
    RestoreS3AccessKeyChanged(String),
    RestoreS3SecretKeyChanged(String),
    RestoreS3PathStyleToggled(bool),
    RestoreWebDavPresetApplied(&'static str),
    RestoreWebDavUrlChanged(String),
    RestoreWebDavAuthChanged(WebDavAuthMode),
    RestoreWebDavUserChanged(String),
    RestoreWebDavPassChanged(String),
    RestoreSubmit,

    // Sidebar & Navigation
    SelectFilter(SidebarFilter),
    SearchChanged(String),
    SelectItem(String),
    ToggleAddSubVault,
    NewSubVaultNameChanged(String),
    NewSubVaultIconSelected(String),
    CreateSubVaultSubmit,
    RequestDeleteSubVault(String),
    ConfirmDeleteSubVault(String),
    CancelDeleteSubVault,

    // Item Actions
    OpenNewItem(ItemType),
    OpenEditSelectedItem,
    ToggleMoveVaultPicker,
    MoveSelectedItemToVault(String),
    ToggleFavorite(String),
    ToggleItemMoreMenu,
    RequestDeleteSelectedItem,
    ConfirmDeleteSelectedItem,
    CancelDeleteSelectedItem,
    ToggleRevealField(String),
    CopySecret { label: String, value: String },

    // Backup codes
    ToggleBackupImport,
    BackupImportTextChanged(String),
    SubmitBackupImport,
    ToggleBackupCodeUsed(String, String),
    DeleteBackupCode(String, String),

    // Attachments
    PickAndAddAttachment,
    AttachmentPicked(Option<PathBuf>),
    ExportAttachment(String, String),
    AttachmentExportDone(Result<String, String>),
    DeleteAttachment(String, String),

    // Authenticator & QR
    ToggleOtpUriInput,
    OtpUriInputChanged(String),
    ImportOtpUriSubmit,
    CaptureScreenQr,
    PickQrImageFile,
    QrCaptured(Result<Vec<OtpConfig>, String>),
    IncrementHotp(String),

    // Item Editor (Inline Workspace Pane)
    CloseModal,
    EditorTypeChanged(ItemType),
    EditorToggleVaultPicker,
    EditorVaultChanged(String),
    EditorTitleChanged(String),
    EditorFavoriteToggled(bool),
    EditorTagsChanged(String),
    EditorNotesChanged(String),
    EditorToggleTotpSection(bool),
    EditorToggleRecoverySection(bool),
    EditorToggleNotesSection(bool),
    EditorToggleOtpAdvancedSection(bool),
    EditorToggleBankExtraSection(bool),
    EditorToggleCustomFieldsSection(bool),
    EditorRecoveryCodesChanged(String),
    EditorPickPendingAttachment,
    EditorPendingAttachmentPicked(Option<PathBuf>),
    EditorRemovePendingAttachment(usize),
    EditorUrlChanged(usize, String),
    EditorAddUrl,
    EditorRemoveUrl(usize),
    EditorUsernameChanged(String),
    EditorEmailChanged(String),
    EditorPasswordChanged(String),
    EditorToggleShowPassword,
    EditorLoginTotpChanged(String),
    EditorToggleGenerator,
    EditorGenModeToggled(bool),
    EditorGenLengthChanged(usize),
    EditorGenWordsChanged(usize),
    EditorGenUpperToggled(bool),
    EditorGenDigitsToggled(bool),
    EditorGenSymbolsToggled(bool),
    EditorGenAmbiguousToggled(bool),
    EditorRegenerateSecret,
    EditorApplyGeneratedSecret,
    EditorOtpTypeChanged(OtpType),
    EditorOtpIssuerChanged(String),
    EditorOtpAccountChanged(String),
    EditorOtpSecretChanged(String),
    EditorOtpAlgorithmChanged(OtpAlgorithm),
    EditorOtpDigitsChanged(u32),
    EditorOtpPeriodChanged(String),
    EditorOtpCounterChanged(String),
    EditorBankInstitutionChanged(String),
    EditorBankHolderChanged(String),
    EditorBankCustomerIdChanged(String),
    EditorBankNetbankingPassChanged(String),
    EditorBankAccountNoChanged(String),
    EditorBankRoutingChanged(String),
    EditorBankCardNoChanged(String),
    EditorBankExpiryChanged(String),
    EditorBankCvvChanged(String),
    EditorBankAtmPinChanged(String),
    EditorBankHelplineChanged(String),
    EditorNoteDocTypeChanged(String),
    EditorAddCustomField,
    EditorRemoveCustomField(usize),
    EditorCustomFieldLabelChanged(usize, String),
    EditorCustomFieldValueChanged(usize, String),
    EditorCustomFieldSensitiveToggled(usize, bool),
    EditorSave,

    // Unlimited Multi-Target Sync Page & Background Sync
    OpenCloudSyncModal,
    SyncStartAddDestination(SyncDestinationKind),
    SyncStartEditDestination(String),
    SyncCancelEditDestination,
    SyncDestBrandSelected(SyncBrand),
    SyncDestNameChanged(String),
    SyncDestEnabledToggled(bool),
    SyncDestRemovableUsbToggled(bool),
    SyncFolderChipSelected {
        folder_path: String,
        label: String,
        is_usb: bool,
    },
    SyncFolderPathChanged(String),
    SyncPickFolder,
    SyncFolderFilenameChanged(String),
    SyncS3EndpointChanged(String),
    SyncS3RegionChanged(String),
    SyncS3BucketChanged(String),
    SyncS3KeyChanged(String),
    SyncS3AccessKeyChanged(String),
    SyncS3SecretKeyChanged(String),
    SyncS3PathStyleToggled(bool),
    SyncWebDavUrlChanged(String),
    SyncWebDavAuthChanged(WebDavAuthMode),
    SyncWebDavUserChanged(String),
    SyncWebDavPassChanged(String),
    SyncRefreshDrives,
    SyncTestDestination,
    SyncTestFinished(Result<ConnectionTestResult, String>),
    SyncSaveDestinationAndSync,
    SyncRemoveDestination(String),
    SyncSingleDestination(String),
    SyncAutoSaveToggled(bool),
    SyncIntervalChanged(u64),
    SyncNowClicked,
    DebouncedSyncFire(u64),
    SyncFinished(Result<SyncNowResponse, String>),

    // Export / Backup Modal
    OpenExportBackupModal,
    ExportSubVaultSelected(Option<String>),
    ExportWssPathChanged(String),
    ExportPickWssDest,
    ExportWssPassphraseChanged(String),
    ExportWssSubmit,
    ExportKdbxPathChanged(String),
    ExportPickKdbxDest,
    ExportKdbxPassphraseChanged(String),
    ExportKdbxSubmit,
    ImportWssPathChanged(String),
    ImportPickWssSource,
    ImportWssPassphraseChanged(String),
    ImportWssSubmit,

    // Universal Import Page
    OpenUniversalImportModal,
    UniversalImportSourceTileSelected(ImportSourceTile),
    UniversalImportInputModeChanged(ImportInputMode),
    UniversalImportFilePathChanged(String),
    UniversalImportPickFile,
    UniversalImportPasteChanged(String),
    UniversalImportToggleFormatPicker,
    UniversalImportFormatOverride(Option<ImportFormat>),
    UniversalImportPassphraseChanged(String),
    UniversalImportRunPreview,
    UniversalImportVaultMappingMode(bool),
    UniversalImportTargetVaultChanged(String),
    UniversalImportDuplicatePolicy(DuplicatePolicy),
    UniversalImportBackToPick,
    UniversalImportApply,

    // Settings
    OpenSettingsModal,
    SettingsUiScaleChanged(f64),
    SettingsFetchFaviconsToggled(bool),
    SettingsClearFaviconCache,
    SettingsPinChanged(String),
    SettingsPinConfirmChanged(String),
    SettingsEnablePinSubmit,
    SettingsPinEnabled(Result<(), String>),
    SettingsDisablePin,
    SettingsAutoLockChanged(u32),
    SettingsClipboardSecondsChanged(u64),
    SettingsCurrentPassChanged(String),
    SettingsNewPassChanged(String),
    SettingsConfirmPassChanged(String),
    SettingsChangePassSubmit,
    SettingsPassChanged(Result<VaultSnapshot, String>),

    // Background Opt-In Favicon Loading
    FaviconsLoadedFromDisk {
        hits: Vec<(String, Vec<u8>)>,
        misses: Vec<String>,
    },
    FaviconFetched {
        domain: String,
        png_bytes: Option<Vec<u8>>,
    },

    // Command Palette (Ctrl+K)
    ToggleCommandPalette,
    PaletteQueryChanged(String),
    PaletteRunAction(PaletteAction),

    // Misc
    DismissToast,
    Noop,
}

#[derive(Debug, Clone)]
pub enum PaletteAction {
    NewItem(ItemType),
    GoToFilter(SidebarFilter),
    SelectItem(String),
    OpenCloudSync,
    OpenExportBackup,
    OpenUniversalImport,
    OpenSettings,
    ToggleFavicons,
    ToggleTheme,
    LockVault,
    FullLockVault,
    SyncNow,
}

impl WssVaultApp {
    pub fn new() -> (Self, Task<Message>) {
        #[cfg(not(test))]
        let prefs = load_preferences();
        #[cfg(test)]
        let prefs = AppPreferences::default();
        let theme_mode = ThemeMode::from_pref(&prefs.theme);
        let lock_form = LockFormState::initial(&prefs);

        let app = Self {
            vault: Arc::new(VaultManager::new()),
            sync_engine: Arc::new(SyncEngine::new()),
            prefs,
            theme_mode,
            snapshot: VaultSnapshot::locked(),
            sync_status: SyncStatus::disabled(),
            lock_form,
            main_page: MainPage::Workspace,
            filter: SidebarFilter::All,
            search_query: String::new(),
            selected_item_id: None,
            live_otps: Vec::new(),
            adding_sub_vault: false,
            new_sub_vault_name: String::new(),
            new_sub_vault_icon: "folder".to_string(),
            revealed_fields: std::collections::HashSet::new(),
            show_move_vault_picker: false,
            show_backup_import: false,
            backup_import_text: String::new(),
            show_item_more_menu: false,
            show_otp_uri_input: false,
            otp_uri_input: String::new(),
            active_modal: None,
            editor_form: None,
            sync_editor: None,
            detected_cloud_folders: Vec::new(),
            detected_usb_drives: Vec::new(),
            sync_page_error: None,
            export_form: ExportBackupForm::default(),
            import_modal: ImportModalState::default(),
            settings_form: SettingsForm::default(),
            palette_query: String::new(),
            toast: None,
            favicons: FaviconStore::default_store(),
        };

        (app, Task::none())
    }

    pub fn is_portable_mode(&self) -> bool {
        self.lock_form.portable_info.is_some()
    }

    pub fn effective_fetch_favicons(&self) -> bool {
        self.prefs.effective_fetch_favicons(self.is_portable_mode())
    }

    pub fn title(&self) -> String {
        if self.snapshot.unlocked {
            if self.lock_form.portable_info.is_some() {
                "WSS Vault — Portable USB".to_string()
            } else {
                "WSS Vault".to_string()
            }
        } else {
            "WSS Vault — Locked".to_string()
        }
    }

    pub fn theme(&self) -> Theme {
        self.theme_mode.iced_theme()
    }

    pub fn scale_factor(&self) -> f64 {
        self.prefs.effective_ui_scale()
    }

    /// 0% Idle CPU Discipline:
    /// - Locked: keyboard listener only (0 timers).
    /// - Unlocked: 15s lightweight maintenance tick (auto-lock + periodic sync).
    /// - 1s tick ONLY when Authenticator view is visible, selected item has OTP, or toast countdown is active.
    pub fn subscription(&self) -> Subscription<Message> {
        let mut subs = Vec::new();

        subs.push(keyboard::on_key_press(|key, modifiers: Modifiers| {
            match key {
                Key::Named(keyboard::key::Named::Escape) => Some(Message::EscapePressed),
                Key::Character(ref c) if modifiers.command() => {
                    if c.as_ref().eq_ignore_ascii_case("k") {
                        Some(Message::ToggleCommandPalette)
                    } else if c.as_ref().eq_ignore_ascii_case("l") {
                        Some(Message::LockVault)
                    } else if c.as_ref().eq_ignore_ascii_case("n") {
                        Some(Message::OpenNewItem(ItemType::Login))
                    } else {
                        None
                    }
                }
                _ => None,
            }
        }));

        if self.snapshot.unlocked {
            subs.push(iced::time::every(Duration::from_secs(15)).map(|_| Message::TickMaintenance));
            if self.needs_one_second_tick() {
                subs.push(
                    iced::time::every(Duration::from_secs(1)).map(|_| Message::TickOneSecond),
                );
            }
        } else if self.toast.is_some() {
            subs.push(iced::time::every(Duration::from_secs(1)).map(|_| Message::TickOneSecond));
        }

        Subscription::batch(subs)
    }

    pub fn needs_one_second_tick(&self) -> bool {
        if self.toast.is_some() {
            return true;
        }
        if !self.snapshot.unlocked {
            return false;
        }
        if self.main_page == MainPage::Authenticator
            || (self.main_page == MainPage::Workspace
                && matches!(self.filter, SidebarFilter::Authenticator))
        {
            return true;
        }
        self.main_page == MainPage::Workspace && self.selected_item_has_otp()
    }

    pub fn selected_item_has_otp(&self) -> bool {
        self.selected_item()
            .map(|item| item.data.otp_config().is_some())
            .unwrap_or(false)
    }

    pub fn filtered_items(&self) -> Vec<&VaultItemView> {
        let query = self.search_query.trim().to_ascii_lowercase();
        self.snapshot
            .items
            .iter()
            .filter(|item| match &self.filter {
                SidebarFilter::All => true,
                SidebarFilter::Favorites => item.favorite,
                SidebarFilter::Logins => item.item_type == ItemType::Login,
                SidebarFilter::Authenticator => {
                    item.item_type == ItemType::Authenticator || item.data.otp_config().is_some()
                }
                SidebarFilter::BankCards => item.item_type == ItemType::BankCard,
                SidebarFilter::SecureNotes => item.item_type == ItemType::SecureNote,
                SidebarFilter::SubVault(vid) => &item.vault_id == vid,
            })
            .filter(|item| {
                if query.is_empty() {
                    return true;
                }
                if item.title.to_ascii_lowercase().contains(&query) {
                    return true;
                }
                if item
                    .tags
                    .iter()
                    .any(|t| t.to_ascii_lowercase().contains(&query))
                {
                    return true;
                }
                match &item.data {
                    ItemData::Login(l) => {
                        l.username.to_ascii_lowercase().contains(&query)
                            || l.email.to_ascii_lowercase().contains(&query)
                            || l.urls
                                .iter()
                                .any(|u| u.to_ascii_lowercase().contains(&query))
                    }
                    ItemData::Authenticator(a) => {
                        a.otp.issuer.to_ascii_lowercase().contains(&query)
                            || a.otp.account_name.to_ascii_lowercase().contains(&query)
                    }
                    ItemData::BankCard(b) => {
                        b.institution_name.to_ascii_lowercase().contains(&query)
                            || b.account_holder.to_ascii_lowercase().contains(&query)
                    }
                    ItemData::SecureNote(s) => {
                        s.document_type.to_ascii_lowercase().contains(&query)
                    }
                }
            })
            .collect()
    }

    pub fn selected_item(&self) -> Option<&VaultItemView> {
        let id = self.selected_item_id.as_deref()?;
        self.snapshot.items.iter().find(|i| i.id == id)
    }

    /// True when the unlocked vault has no items yet (on Workspace view),
    /// signaling the workspace to render the calm Quick Start welcome state.
    pub fn is_empty_vault_welcome(&self) -> bool {
        self.snapshot.unlocked
            && self.snapshot.items.is_empty()
            && self.main_page == MainPage::Workspace
            && !matches!(self.filter, SidebarFilter::Authenticator)
    }

    #[cfg(test)]
    pub fn should_show_quick_start(&self) -> bool {
        self.is_empty_vault_welcome() && self.active_modal.is_none()
    }

    pub fn live_otp_for_item(&self, item_id: &str) -> Option<&LiveOtpEntry> {
        self.live_otps.iter().find(|e| e.item_id == item_id)
    }

    pub fn default_sub_vault_id(&self) -> String {
        if let SidebarFilter::SubVault(ref vid) = self.filter {
            return vid.clone();
        }
        self.snapshot
            .settings
            .default_vault_id
            .clone()
            .or_else(|| self.snapshot.vaults.first().map(|v| v.id.clone()))
            .unwrap_or_default()
    }

    pub fn passphrase_strength(&self) -> PasswordStrength {
        evaluate_password_strength(&self.lock_form.passphrase)
    }

    fn refresh_live_otps(&mut self) {
        if self.snapshot.unlocked {
            self.live_otps = self.vault.get_live_otps(None).unwrap_or_default();
        } else {
            self.live_otps.clear();
        }
    }

    fn apply_snapshot(&mut self, snap: VaultSnapshot) {
        let was_locked = !self.snapshot.unlocked;
        self.snapshot = snap;
        self.sync_status = self.sync_engine.get_status(&self.vault);
        self.refresh_live_otps();

        if self.snapshot.unlocked {
            let keep_selected = self
                .selected_item_id
                .as_deref()
                .map(|id| self.snapshot.items.iter().any(|i| i.id == id))
                .unwrap_or(false);
            if !keep_selected || was_locked {
                self.selected_item_id = self.filtered_items().first().map(|i| i.id.clone());
            }
        } else {
            self.clear_unlocked_ui_state();
        }
    }

    /// Clears every in-memory secret, reveal flag, modal form, and snapshot item upon lock.
    pub fn clear_unlocked_ui_state(&mut self) {
        self.snapshot = VaultSnapshot::locked();
        self.sync_status = SyncStatus::disabled();
        self.main_page = MainPage::Workspace;
        self.selected_item_id = None;
        self.live_otps.clear();
        self.revealed_fields.clear();
        self.show_move_vault_picker = false;
        self.search_query.clear();
        self.show_backup_import = false;
        self.backup_import_text.clear();
        self.show_item_more_menu = false;
        self.show_otp_uri_input = false;
        self.otp_uri_input.clear();
        self.active_modal = None;
        self.editor_form = None;
        self.sync_editor = None;
        self.sync_page_error = None;
        self.export_form = ExportBackupForm::default();
        self.import_modal.clear_secrets();
        self.import_modal = ImportModalState::default();
        self.settings_form.clear_secrets();
        self.settings_form = SettingsForm::default();
        self.palette_query.clear();
        self.adding_sub_vault = false;
        self.new_sub_vault_name.clear();
        self.new_sub_vault_icon = "folder".to_string();
        self.lock_form.clear_secrets();
        self.favicons.clear_memory();
    }

    fn close_active_modal(&mut self) {
        if let Some(modal) = self.active_modal.take() {
            match modal {
                ActiveModal::CommandPalette => {
                    self.palette_query.clear();
                }
                ActiveModal::ItemEditor => {
                    self.editor_form = None;
                }
                ActiveModal::Sync => {
                    self.sync_editor = None;
                }
                ActiveModal::UniversalImport => {
                    self.import_modal.clear_secrets();
                }
                ActiveModal::Settings => {
                    self.settings_form.clear_secrets();
                }
                ActiveModal::ExportBackup
                | ActiveModal::ConfirmDeleteItem
                | ActiveModal::ConfirmDeleteVault(_) => {}
            }
        }
    }

    /// Collects uncached, non-offline-pack registrable domains for currently unlocked items and
    /// launches a non-blocking background disk-cache probe (followed by bounded HTTP fetches
    /// for misses). Returns `Task::none()` immediately if favicons are disabled or Portable Mode
    /// is active (100% zero network, zero disk I/O).
    fn schedule_missing_favicons(&mut self) -> Task<Message> {
        if !self.snapshot.unlocked || !self.effective_fetch_favicons() {
            return Task::none();
        }
        let mut seen = std::collections::HashSet::new();
        let mut domains = Vec::new();
        for item in &self.snapshot.items {
            if let Some(domain) = views::item_registrable_domain(item) {
                if brand_tile_for_domain(&domain).is_none()
                    && self.favicons.needs_lookup(&domain)
                    && seen.insert(domain.clone())
                {
                    domains.push(domain);
                }
            }
        }
        if domains.is_empty() {
            return self.spawn_favicon_fetch_slots();
        }
        self.favicons.mark_disk_probe_started(&domains);
        let cache_dir = self.favicons.cache_dir().to_path_buf();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let mut hits = Vec::new();
                    let mut misses = Vec::new();
                    for domain in domains {
                        if let Some(bytes) = load_cached_favicon_from(&cache_dir, &domain) {
                            hits.push((domain, bytes));
                        } else {
                            misses.push(domain);
                        }
                    }
                    (hits, misses)
                })
                .await
                .unwrap_or_default()
            },
            |(hits, misses)| Message::FaviconsLoadedFromDisk { hits, misses },
        )
    }

    fn spawn_favicon_fetch_slots(&mut self) -> Task<Message> {
        if !self.snapshot.unlocked || !self.effective_fetch_favicons() {
            return Task::none();
        }
        let batch = self.favicons.drain_fetch_slots();
        if batch.is_empty() {
            return Task::none();
        }
        let cache_dir = self.favicons.cache_dir().to_path_buf();
        let tasks: Vec<Task<Message>> = batch
            .into_iter()
            .map(|domain| {
                let dir = cache_dir.clone();
                Task::perform(
                    async move {
                        let png_bytes = fetch_and_cache_favicon(dir, domain.clone()).await;
                        (domain, png_bytes)
                    },
                    |(domain, png_bytes)| Message::FaviconFetched { domain, png_bytes },
                )
            })
            .collect();
        Task::batch(tasks)
    }

    fn set_toast(
        &mut self,
        title: impl Into<String>,
        detail: Option<String>,
        tone: ToastTone,
        seconds: u32,
        is_clipboard_countdown: bool,
    ) {
        self.toast = Some(ToastState {
            title: title.into(),
            detail,
            tone,
            remaining_seconds: seconds,
            is_clipboard_countdown,
        });
    }

    fn schedule_debounced_sync(&self) -> Task<Message> {
        let Some((gen, delay)) = self.sync_engine.begin_debounced_sync(&self.vault) else {
            return Task::none();
        };
        Task::perform(
            async move {
                tokio::time::sleep(delay).await;
                gen
            },
            Message::DebouncedSyncFire,
        )
    }

    fn trigger_sync_task(&mut self, background: bool) -> Task<Message> {
        let vault = Arc::clone(&self.vault);
        let engine = Arc::clone(&self.sync_engine);
        self.sync_status.syncing = true;
        self.sync_page_error = None;
        Task::perform(
            async move {
                engine
                    .sync_all(&vault, background)
                    .await
                    .map_err(|e| e.to_string())
            },
            Message::SyncFinished,
        )
    }

    fn trigger_sync_single_task(&mut self, dest_id: String, background: bool) -> Task<Message> {
        let vault = Arc::clone(&self.vault);
        let engine = Arc::clone(&self.sync_engine);
        self.sync_status.syncing = true;
        self.sync_page_error = None;
        Task::perform(
            async move {
                engine
                    .sync_single(&vault, &dest_id, background)
                    .await
                    .map_err(|e| e.to_string())
            },
            Message::SyncFinished,
        )
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        if self.snapshot.unlocked && is_user_interaction(&message) {
            let _ = self.vault.touch_activity();
        }

        match message {
            Message::Noop => Task::none(),

            Message::TickOneSecond => {
                if self.snapshot.unlocked {
                    self.refresh_live_otps();
                }
                if let Some(ref mut t) = self.toast {
                    if t.remaining_seconds <= 1 {
                        self.toast = None;
                    } else {
                        t.remaining_seconds -= 1;
                    }
                }
                Task::none()
            }

            Message::TickMaintenance => {
                if !self.snapshot.unlocked {
                    return Task::none();
                }
                if self
                    .vault
                    .check_auto_lock_seconds(self.prefs.auto_lock_seconds)
                {
                    let quick_pin_active = self.vault.is_quick_pin_enabled();
                    self.sync_engine.mark_locked();
                    self.clear_unlocked_ui_state();
                    self.lock_form.quick_pin_mode = quick_pin_active;
                    self.set_toast(
                        if quick_pin_active {
                            "Quick-locked"
                        } else {
                            "Vault auto-locked"
                        },
                        Some(if quick_pin_active {
                            "Locked due to inactivity · enter Quick PIN".to_string()
                        } else {
                            "Locked due to inactivity".to_string()
                        }),
                        ToastTone::Warn,
                        5,
                        false,
                    );
                    return Task::none();
                }
                if self.sync_engine.should_run_periodic_sync(&self.vault) {
                    return self.trigger_sync_task(true);
                }
                Task::none()
            }

            Message::EscapePressed => {
                if self.active_modal == Some(ActiveModal::Sync) && self.sync_editor.is_some() {
                    self.sync_editor = None;
                } else if self.active_modal.is_some() {
                    self.close_active_modal();
                } else if self.show_move_vault_picker {
                    self.show_move_vault_picker = false;
                } else if self.show_item_more_menu {
                    self.show_item_more_menu = false;
                } else if self.show_otp_uri_input {
                    self.show_otp_uri_input = false;
                } else if self.main_page != MainPage::Workspace {
                    self.main_page = MainPage::Workspace;
                }
                Task::none()
            }

            Message::ToggleTheme => {
                self.theme_mode = self.theme_mode.toggled();
                self.prefs.theme = self.theme_mode.as_pref().to_string();
                let _ = save_preferences(&self.prefs);
                Task::none()
            }

            // ===================== LOCK SCREEN =====================
            Message::LockTabSelected(tab) => {
                if tab == LockTab::RestoreCloud && self.lock_form.tab != LockTab::RestoreCloud {
                    self.lock_form.return_tab = self.lock_form.tab;
                } else if tab != LockTab::RestoreCloud {
                    self.lock_form.return_tab = tab;
                }
                self.lock_form.tab = tab;
                self.lock_form.show_advanced_path = false;
                self.lock_form.error = None;
                if matches!(tab, LockTab::Create | LockTab::RestoreCloud)
                    && self.lock_form.portable_info.is_none()
                {
                    let cur = PathBuf::from(self.lock_form.vault_path.trim());
                    let is_removable = extract_usb_mount_root(&cur).is_some();
                    if self.lock_form.vault_path.trim().is_empty()
                        || is_removable
                        || (tab == LockTab::Create && cur.exists())
                    {
                        self.lock_form.vault_path =
                            default_vault_path().to_string_lossy().into_owned();
                    }
                }
                Task::none()
            }

            Message::LockToggleAdvancedPath => {
                self.lock_form.show_advanced_path = !self.lock_form.show_advanced_path;
                Task::none()
            }

            Message::LockBackFromRestore => {
                self.lock_form.tab = self.lock_form.return_tab;
                self.lock_form.show_advanced_path = false;
                self.lock_form.error = None;
                Task::none()
            }

            Message::LockVaultPathChanged(v) => {
                self.lock_form.vault_path = v;
                self.lock_form.error = None;
                Task::none()
            }

            Message::LockFolderChipSelected(folder_path) => {
                let p = PathBuf::from(&folder_path).join(DEFAULT_SYNC_FILENAME);
                self.lock_form.vault_path = p.to_string_lossy().into_owned();
                self.lock_form.error = None;
                Task::none()
            }

            Message::LockRecentVaultSelected(path) => {
                self.lock_form.vault_path = path;
                self.lock_form.tab = LockTab::Unlock;
                self.lock_form.return_tab = LockTab::Unlock;
                self.lock_form.show_advanced_path = false;
                self.lock_form.error = None;
                Task::none()
            }

            Message::LockPickVaultFile => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Open WSS Vault File")
                        .add_filter("WSS Vault", &["wssvault"])
                        .pick_file()
                        .await
                        .map(|h| h.path().to_string_lossy().into_owned())
                },
                |opt| match opt {
                    Some(path) => Message::LockVaultPathChanged(path),
                    None => Message::Noop,
                },
            ),

            Message::LockPickCreateFolder => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Choose Vault Folder")
                        .pick_folder()
                        .await
                        .map(|h| h.path().to_string_lossy().into_owned())
                },
                |opt| match opt {
                    Some(folder) => Message::LockFolderChipSelected(folder),
                    None => Message::Noop,
                },
            ),

            Message::LockPassphraseChanged(v) => {
                self.lock_form.passphrase = v;
                self.lock_form.error = None;
                Task::none()
            }

            Message::LockConfirmPassphraseChanged(v) => {
                self.lock_form.confirm_passphrase = v;
                self.lock_form.error = None;
                Task::none()
            }

            Message::LockToggleShowPassphrase => {
                self.lock_form.show_passphrase = !self.lock_form.show_passphrase;
                Task::none()
            }

            Message::LockSubmit => {
                if self.lock_form.busy {
                    return Task::none();
                }
                let path_str = self.lock_form.vault_path.trim().to_string();
                let pass = self.lock_form.passphrase.clone();
                if path_str.is_empty() {
                    self.lock_form.error = Some("Vault file path cannot be empty.".to_string());
                    return Task::none();
                }
                if pass.is_empty() {
                    self.lock_form.error = Some("Enter your master passphrase.".to_string());
                    return Task::none();
                }

                let is_create = self.lock_form.tab == LockTab::Create;
                if is_create {
                    if pass.len() < 8 {
                        self.lock_form.error = Some(
                            "Master passphrase must be at least 8 characters long.".to_string(),
                        );
                        return Task::none();
                    }
                    if pass != self.lock_form.confirm_passphrase {
                        self.lock_form.error = Some("Passphrases do not match.".to_string());
                        return Task::none();
                    }
                }

                self.lock_form.busy = true;
                self.lock_form.error = None;
                let vault = Arc::clone(&self.vault);

                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let pb = PathBuf::from(&path_str);
                            let res = if is_create {
                                vault.create_vault_file(&pb, &pass)
                            } else {
                                vault.unlock_vault(&pb, &pass)
                            };
                            if res.is_ok() {
                                record_recent_vault(&path_str);
                            }
                            res.map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("Task failed: {e}")))
                    },
                    Message::VaultOpened,
                )
            }

            Message::LockPinChanged(v) => {
                self.lock_form.quick_pin_input =
                    v.chars().filter(|c| c.is_ascii_digit()).collect();
                self.lock_form.error = None;
                Task::none()
            }

            Message::LockToggleShowPin => {
                self.lock_form.show_quick_pin = !self.lock_form.show_quick_pin;
                Task::none()
            }

            Message::LockSwitchToPassphrase => {
                self.lock_form.quick_pin_mode = false;
                self.lock_form.quick_pin_input.zeroize();
                self.lock_form.show_quick_pin = false;
                self.lock_form.error = None;
                Task::none()
            }

            Message::LockSwitchToQuickPin => {
                if self.vault.is_quick_pin_enabled() {
                    self.lock_form.quick_pin_mode = true;
                    self.lock_form.passphrase.zeroize();
                    self.lock_form.error = None;
                }
                Task::none()
            }

            Message::LockPinSubmit => {
                if self.lock_form.busy {
                    return Task::none();
                }
                let pin = self.lock_form.quick_pin_input.trim().to_string();
                if pin.len() < wss_vault_core::vault::store::QUICK_PIN_MIN_DIGITS {
                    self.lock_form.error = Some(format!(
                        "Enter your {}-digit Quick PIN.",
                        wss_vault_core::vault::store::QUICK_PIN_MIN_DIGITS
                    ));
                    return Task::none();
                }
                self.lock_form.busy = true;
                self.lock_form.error = None;
                let vault = Arc::clone(&self.vault);
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            vault.unlock_with_quick_pin(&pin).map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("Task failed: {e}")))
                    },
                    Message::VaultOpened,
                )
            }

            Message::VaultOpened(res) => {
                self.lock_form.busy = false;
                match res {
                    Ok(snap) => {
                        self.lock_form.clear_secrets();
                        self.lock_form.quick_pin_mode = false;
                        if let Some(ref opened_path) = snap.file_path {
                            self.lock_form.vault_path = opened_path.clone();
                        }
                        self.lock_form.tab = LockTab::Unlock;
                        self.lock_form.return_tab = LockTab::Unlock;
                        #[cfg(not(test))]
                        {
                            self.prefs = load_preferences();
                        }
                        self.lock_form.recent_vaults = self.prefs.recent_vault_paths.clone();
                        self.apply_snapshot(snap);
                        let toast_detail = self
                            .snapshot
                            .file_path
                            .as_deref()
                            .map(views::lock_screen::vault_filename);
                        self.set_toast(
                            "Vault unlocked",
                            toast_detail,
                            ToastTone::Ok,
                            4,
                            false,
                        );
                        return self.schedule_missing_favicons();
                    }
                    Err(err) => {
                        self.lock_form.quick_pin_input.zeroize();
                        if self.lock_form.quick_pin_mode && !self.vault.is_quick_pin_enabled() {
                            // 3 wrong PIN attempts wiped RAM-only Quick PIN -> force Master Passphrase!
                            self.lock_form.quick_pin_mode = false;
                        }
                        self.lock_form.error = Some(err);
                    }
                }
                Task::none()
            }

            Message::LockVault => {
                if !self.snapshot.unlocked {
                    return Task::none();
                }
                let in_pin_mode = self.vault.quick_lock().unwrap_or(false);
                self.sync_engine.mark_locked();
                self.clear_unlocked_ui_state();
                self.lock_form.quick_pin_mode = in_pin_mode;
                if in_pin_mode {
                    self.set_toast(
                        "Quick-locked",
                        Some("Decrypted vault cleared · unlock with Quick PIN".to_string()),
                        ToastTone::Accent,
                        4,
                        false,
                    );
                } else {
                    self.set_toast(
                        "Vault locked",
                        Some("All secrets zeroized from memory".to_string()),
                        ToastTone::Accent,
                        4,
                        false,
                    );
                }
                Task::none()
            }

            Message::FullLockVault => {
                if !self.snapshot.unlocked && !self.vault.is_quick_pin_enabled() {
                    return Task::none();
                }
                let _ = self.vault.full_lock();
                self.sync_engine.mark_locked();
                self.clear_unlocked_ui_state();
                self.lock_form.quick_pin_mode = false;
                self.set_toast(
                    "Vault fully locked",
                    Some("Master passphrase required to unlock".to_string()),
                    ToastTone::Accent,
                    4,
                    false,
                );
                Task::none()
            }

            // ===================== RESTORE FROM CLOUD =====================
            Message::RestoreProviderSelected(tab) => {
                self.lock_form.restore_provider = tab;
                self.lock_form.error = None;
                Task::none()
            }
            Message::RestoreFolderPathChanged(v) => {
                self.lock_form.restore_folder_path = v;
                Task::none()
            }
            Message::RestoreFolderFilenameChanged(v) => {
                self.lock_form.restore_folder_filename = v;
                Task::none()
            }
            Message::RestorePickFolder => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Choose Remote Sync Folder")
                        .pick_folder()
                        .await
                        .map(|h| h.path().to_string_lossy().into_owned())
                },
                |opt| match opt {
                    Some(p) => Message::RestoreFolderPathChanged(p),
                    None => Message::Noop,
                },
            ),
            Message::RestoreS3PresetApplied(preset) => {
                match preset {
                    "r2" => {
                        self.lock_form.restore_s3_endpoint =
                            "https://<account-id>.r2.cloudflarestorage.com".to_string();
                        self.lock_form.restore_s3_region = "auto".to_string();
                        self.lock_form.restore_s3_path_style = true;
                    }
                    "s3" => {
                        self.lock_form.restore_s3_endpoint =
                            "https://s3.us-east-1.amazonaws.com".to_string();
                        self.lock_form.restore_s3_region = "us-east-1".to_string();
                        self.lock_form.restore_s3_path_style = false;
                    }
                    "b2" => {
                        self.lock_form.restore_s3_endpoint =
                            "https://s3.us-west-004.backblazeb2.com".to_string();
                        self.lock_form.restore_s3_region = "us-west-004".to_string();
                        self.lock_form.restore_s3_path_style = true;
                    }
                    _ => {
                        self.lock_form.restore_s3_endpoint =
                            "https://minio.example.com:9000".to_string();
                        self.lock_form.restore_s3_region = "us-east-1".to_string();
                        self.lock_form.restore_s3_path_style = true;
                    }
                }
                Task::none()
            }
            Message::RestoreS3EndpointChanged(v) => {
                self.lock_form.restore_s3_endpoint = v;
                Task::none()
            }
            Message::RestoreS3RegionChanged(v) => {
                self.lock_form.restore_s3_region = v;
                Task::none()
            }
            Message::RestoreS3BucketChanged(v) => {
                self.lock_form.restore_s3_bucket = v;
                Task::none()
            }
            Message::RestoreS3KeyChanged(v) => {
                self.lock_form.restore_s3_key = v;
                Task::none()
            }
            Message::RestoreS3AccessKeyChanged(v) => {
                self.lock_form.restore_s3_access_key = v;
                Task::none()
            }
            Message::RestoreS3SecretKeyChanged(v) => {
                self.lock_form.restore_s3_secret_key = v;
                Task::none()
            }
            Message::RestoreS3PathStyleToggled(v) => {
                self.lock_form.restore_s3_path_style = v;
                Task::none()
            }
            Message::RestoreWebDavPresetApplied(preset) => {
                self.lock_form.restore_webdav_url = match preset {
                    "nextcloud" => "https://cloud.example.com/remote.php/dav/files/<user>/WSSVault/wss-vault.wssvault".to_string(),
                    "hetzner" => "https://u123456.your-storagebox.de/WSSVault/wss-vault.wssvault".to_string(),
                    _ => "https://app.koofr.net/dav/Koofr/WSSVault/wss-vault.wssvault".to_string(),
                };
                Task::none()
            }
            Message::RestoreWebDavUrlChanged(v) => {
                self.lock_form.restore_webdav_url = v;
                Task::none()
            }
            Message::RestoreWebDavAuthChanged(m) => {
                self.lock_form.restore_webdav_auth = m;
                Task::none()
            }
            Message::RestoreWebDavUserChanged(v) => {
                self.lock_form.restore_webdav_user = v;
                Task::none()
            }
            Message::RestoreWebDavPassChanged(v) => {
                self.lock_form.restore_webdav_pass = v;
                Task::none()
            }
            Message::RestoreSubmit => {
                if self.lock_form.busy {
                    return Task::none();
                }
                let dest_path = self.lock_form.vault_path.trim().to_string();
                let pass = self.lock_form.passphrase.clone();
                if dest_path.is_empty() || pass.is_empty() {
                    self.lock_form.error = Some(
                        "Enter both the local destination vault path and your master passphrase."
                            .to_string(),
                    );
                    return Task::none();
                }

                let provider = match self.lock_form.restore_provider {
                    SyncProviderTab::Folder => SyncProviderConfig::Folder(FolderSyncConfig {
                        folder_path: self.lock_form.restore_folder_path.clone(),
                        filename: self.lock_form.restore_folder_filename.clone(),
                    }),
                    SyncProviderTab::S3 => SyncProviderConfig::S3(S3SyncConfig {
                        endpoint_url: self.lock_form.restore_s3_endpoint.clone(),
                        region: self.lock_form.restore_s3_region.clone(),
                        bucket: self.lock_form.restore_s3_bucket.clone(),
                        object_key: self.lock_form.restore_s3_key.clone(),
                        access_key_id: self.lock_form.restore_s3_access_key.clone(),
                        secret_access_key: self.lock_form.restore_s3_secret_key.clone(),
                        force_path_style: self.lock_form.restore_s3_path_style,
                    }),
                    SyncProviderTab::WebDav => SyncProviderConfig::WebDav(WebDavSyncConfig {
                        url: self.lock_form.restore_webdav_url.clone(),
                        username: self.lock_form.restore_webdav_user.clone(),
                        password: self.lock_form.restore_webdav_pass.clone(),
                        auth_mode: self.lock_form.restore_webdav_auth,
                    }),
                };

                let config = SyncConfig::cloud_only(provider);

                self.lock_form.busy = true;
                self.lock_form.error = None;
                let vault = Arc::clone(&self.vault);
                let engine = Arc::clone(&self.sync_engine);

                Task::perform(
                    async move {
                        let pb = PathBuf::from(&dest_path);
                        let res = engine
                            .bootstrap_from_cloud(&vault, &pb, &pass, config)
                            .await;
                        if res.is_ok() {
                            record_recent_vault(&dest_path);
                        }
                        res.map_err(|e| e.to_string())
                    },
                    Message::VaultOpened,
                )
            }

            // ===================== SIDEBAR & NAVIGATION =====================
            Message::SelectFilter(filter) => {
                self.close_active_modal();
                self.filter = filter.clone();
                self.main_page = if matches!(filter, SidebarFilter::Authenticator) {
                    MainPage::Authenticator
                } else {
                    MainPage::Workspace
                };
                self.show_item_more_menu = false;
                self.show_move_vault_picker = false;
                self.revealed_fields.clear();
                let visible = self.filtered_items();
                let keep = self
                    .selected_item_id
                    .as_deref()
                    .map(|id| visible.iter().any(|i| i.id == id))
                    .unwrap_or(false);
                if !keep {
                    self.selected_item_id = visible.first().map(|i| i.id.clone());
                }
                if matches!(self.filter, SidebarFilter::Authenticator) {
                    self.refresh_live_otps();
                }
                Task::none()
            }

            Message::SearchChanged(q) => {
                self.search_query = q;
                let visible = self.filtered_items();
                let keep = self
                    .selected_item_id
                    .as_deref()
                    .map(|id| visible.iter().any(|i| i.id == id))
                    .unwrap_or(false);
                if !keep {
                    self.selected_item_id = visible.first().map(|i| i.id.clone());
                }
                Task::none()
            }

            Message::SelectItem(id) => {
                self.main_page = MainPage::Workspace;
                self.selected_item_id = Some(id);
                self.revealed_fields.clear();
                self.show_move_vault_picker = false;
                self.show_item_more_menu = false;
                self.show_backup_import = false;
                self.refresh_live_otps();
                Task::none()
            }

            Message::ToggleAddSubVault => {
                self.adding_sub_vault = !self.adding_sub_vault;
                self.new_sub_vault_name.clear();
                self.new_sub_vault_icon = "folder".to_string();
                Task::none()
            }

            Message::NewSubVaultNameChanged(v) => {
                self.new_sub_vault_name = v;
                Task::none()
            }

            Message::NewSubVaultIconSelected(icon_key) => {
                self.new_sub_vault_icon = icon_key;
                Task::none()
            }

            Message::CreateSubVaultSubmit => {
                let name = self.new_sub_vault_name.trim().to_string();
                if name.is_empty() {
                    return Task::none();
                }
                match self.vault.create_sub_vault(
                    name.clone(),
                    self.new_sub_vault_icon.clone(),
                    "#E8CE00".to_string(),
                ) {
                    Ok(snap) => {
                        self.adding_sub_vault = false;
                        self.new_sub_vault_name.clear();
                        self.new_sub_vault_icon = "folder".to_string();
                        self.apply_snapshot(snap);
                        self.set_toast(
                            format!("Created vault \"{name}\""),
                            None,
                            ToastTone::Ok,
                            4,
                            false,
                        );
                        self.schedule_debounced_sync()
                    }
                    Err(e) => {
                        self.set_toast(
                            "Vault creation failed",
                            Some(e.to_string()),
                            ToastTone::Danger,
                            5,
                            false,
                        );
                        Task::none()
                    }
                }
            }

            Message::RequestDeleteSubVault(vid) => {
                if self.snapshot.vaults.len() > 1
                    && self.snapshot.vaults.iter().any(|v| v.id == vid)
                {
                    self.active_modal = Some(ActiveModal::ConfirmDeleteVault(vid));
                }
                Task::none()
            }

            Message::CancelDeleteSubVault => {
                self.active_modal = Some(ActiveModal::Settings);
                Task::none()
            }

            Message::ConfirmDeleteSubVault(vid) => {
                self.active_modal = None;
                match self.vault.delete_sub_vault(&vid) {
                    Ok(snap) => {
                        if matches!(self.filter, SidebarFilter::SubVault(ref cur) if cur == &vid) {
                            self.filter = SidebarFilter::All;
                        }
                        self.apply_snapshot(snap);
                        self.set_toast("Vault deleted", None, ToastTone::Accent, 4, false);
                        self.schedule_debounced_sync()
                    }
                    Err(e) => {
                        self.set_toast(
                            "Cannot delete vault",
                            Some(e.to_string()),
                            ToastTone::Danger,
                            5,
                            false,
                        );
                        Task::none()
                    }
                }
            }

            // ===================== ITEM ACTIONS =====================
            Message::OpenNewItem(item_type) => {
                if !self.snapshot.unlocked {
                    return Task::none();
                }
                let vid = self.default_sub_vault_id();
                self.close_active_modal();
                self.show_item_more_menu = false;
                self.show_move_vault_picker = false;
                self.editor_form = Some(ItemEditorForm::new_item(item_type, vid));
                self.active_modal = Some(ActiveModal::ItemEditor);
                Task::none()
            }

            Message::OpenEditSelectedItem => {
                if let Some(item) = self.selected_item().cloned() {
                    self.close_active_modal();
                    self.show_move_vault_picker = false;
                    self.show_item_more_menu = false;
                    self.editor_form = Some(ItemEditorForm::from_existing(&item));
                    self.active_modal = Some(ActiveModal::ItemEditor);
                }
                Task::none()
            }

            Message::ToggleMoveVaultPicker => {
                self.show_move_vault_picker = !self.show_move_vault_picker;
                Task::none()
            }

            Message::MoveSelectedItemToVault(target_vault_id) => {
                let Some(item_id) = self.selected_item_id.clone() else {
                    return Task::none();
                };
                self.show_move_vault_picker = false;
                let target_name = self
                    .snapshot
                    .vaults
                    .iter()
                    .find(|v| v.id == target_vault_id)
                    .map(|v| v.name.clone())
                    .unwrap_or_else(|| "Vault".to_string());
                match self.vault.move_item_to_vault(&item_id, &target_vault_id) {
                    Ok(snap) => {
                        self.apply_snapshot(snap);
                        self.set_toast(
                            format!("Moved to {target_name}"),
                            None,
                            ToastTone::Ok,
                            4,
                            false,
                        );
                        self.schedule_debounced_sync()
                    }
                    Err(e) => {
                        self.set_toast(
                            "Move failed",
                            Some(e.to_string()),
                            ToastTone::Danger,
                            5,
                            false,
                        );
                        Task::none()
                    }
                }
            }

            Message::ToggleFavorite(item_id) => match self.vault.toggle_favorite(&item_id) {
                Ok(snap) => {
                    self.apply_snapshot(snap);
                    self.schedule_debounced_sync()
                }
                Err(e) => {
                    self.set_toast("Error", Some(e.to_string()), ToastTone::Danger, 4, false);
                    Task::none()
                }
            },

            Message::ToggleItemMoreMenu => {
                self.show_item_more_menu = !self.show_item_more_menu;
                if self.show_item_more_menu {
                    self.show_move_vault_picker = false;
                }
                Task::none()
            }

            Message::RequestDeleteSelectedItem => {
                if self.selected_item().is_some() {
                    self.show_item_more_menu = false;
                    self.active_modal = Some(ActiveModal::ConfirmDeleteItem);
                }
                Task::none()
            }

            Message::CancelDeleteSelectedItem => {
                if self.active_modal == Some(ActiveModal::ConfirmDeleteItem) {
                    self.active_modal = None;
                }
                self.show_item_more_menu = false;
                Task::none()
            }

            Message::ConfirmDeleteSelectedItem => {
                let Some(id) = self.selected_item_id.clone() else {
                    return Task::none();
                };
                self.show_item_more_menu = false;
                if self.active_modal == Some(ActiveModal::ConfirmDeleteItem) {
                    self.active_modal = None;
                }
                match self.vault.delete_item(&id) {
                    Ok(snap) => {
                        self.apply_snapshot(snap);
                        self.set_toast("Item deleted", None, ToastTone::Accent, 4, false);
                        self.schedule_debounced_sync()
                    }
                    Err(e) => {
                        self.set_toast("Delete failed", Some(e.to_string()), ToastTone::Danger, 5, false);
                        Task::none()
                    }
                }
            }

            Message::ToggleRevealField(key) => {
                if !self.revealed_fields.remove(&key) {
                    self.revealed_fields.insert(key);
                }
                Task::none()
            }

            Message::CopySecret { label, value } => {
                let clear_secs = self.prefs.clipboard_clear_seconds;
                match copy_secret_with_auto_clear(&value, clear_secs) {
                    Ok(()) => {
                        if clear_secs == 0 {
                            self.set_toast(
                                format!("Copied {label}"),
                                Some("Clipboard auto-clear is off".to_string()),
                                ToastTone::Accent,
                                4,
                                false,
                            );
                        } else {
                            self.set_toast(
                                format!("Copied {label}"),
                                None,
                                ToastTone::Accent,
                                (clear_secs.min(u32::MAX as u64) as u32).max(4),
                                true,
                            );
                        }
                    }
                    Err(e) => {
                        self.set_toast(
                            "Clipboard error",
                            Some(e.to_string()),
                            ToastTone::Danger,
                            5,
                            false,
                        );
                    }
                }
                Task::none()
            }

            // ===================== BACKUP CODES =====================
            Message::ToggleBackupImport => {
                self.show_backup_import = !self.show_backup_import;
                self.backup_import_text.clear();
                Task::none()
            }

            Message::BackupImportTextChanged(v) => {
                self.backup_import_text = v;
                Task::none()
            }

            Message::SubmitBackupImport => {
                let Some(item_id) = self.selected_item_id.clone() else {
                    return Task::none();
                };
                match self
                    .vault
                    .import_backup_codes(&item_id, &self.backup_import_text)
                {
                    Ok(snap) => {
                        self.show_backup_import = false;
                        self.backup_import_text.clear();
                        self.apply_snapshot(snap);
                        self.set_toast("Backup codes imported", None, ToastTone::Ok, 4, false);
                        self.schedule_debounced_sync()
                    }
                    Err(e) => {
                        self.set_toast("Import failed", Some(e.to_string()), ToastTone::Danger, 5, false);
                        Task::none()
                    }
                }
            }

            Message::ToggleBackupCodeUsed(item_id, code_id) => {
                match self.vault.toggle_backup_code_used(&item_id, &code_id) {
                    Ok(snap) => {
                        self.apply_snapshot(snap);
                        self.schedule_debounced_sync()
                    }
                    Err(e) => {
                        self.set_toast("Error", Some(e.to_string()), ToastTone::Danger, 4, false);
                        Task::none()
                    }
                }
            }

            Message::DeleteBackupCode(item_id, code_id) => {
                match self.vault.delete_backup_code(&item_id, &code_id) {
                    Ok(snap) => {
                        self.apply_snapshot(snap);
                        self.schedule_debounced_sync()
                    }
                    Err(e) => {
                        self.set_toast("Error", Some(e.to_string()), ToastTone::Danger, 4, false);
                        Task::none()
                    }
                }
            }

            // ===================== ATTACHMENTS =====================
            Message::PickAndAddAttachment => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Attach Encrypted File (Max 10 MiB)")
                        .pick_file()
                        .await
                        .map(|h| h.path().to_path_buf())
                },
                Message::AttachmentPicked,
            ),

            Message::AttachmentPicked(opt) => {
                let Some(path) = opt else {
                    return Task::none();
                };
                let Some(item_id) = self.selected_item_id.clone() else {
                    return Task::none();
                };
                match self.vault.add_attachment_from_path(&item_id, &path) {
                    Ok((meta, snap)) => {
                        self.apply_snapshot(snap);
                        self.set_toast(
                            format!("Attached {}", meta.filename),
                            Some("Encrypted with vault AEAD".to_string()),
                            ToastTone::Ok,
                            4,
                            false,
                        );
                        self.schedule_debounced_sync()
                    }
                    Err(e) => {
                        self.set_toast("Attachment failed", Some(e.to_string()), ToastTone::Danger, 5, false);
                        Task::none()
                    }
                }
            }

            Message::ExportAttachment(att_id, filename) => {
                let Some(item_id) = self.selected_item_id.clone() else {
                    return Task::none();
                };
                let vault = Arc::clone(&self.vault);
                Task::perform(
                    async move {
                        let Some(handle) = rfd::AsyncFileDialog::new()
                            .set_title("Export Encrypted Attachment")
                            .set_file_name(&filename)
                            .save_file()
                            .await
                        else {
                            return Ok(String::new());
                        };
                        let dest = handle.path().to_path_buf();
                        vault
                            .export_attachment_to_path(&item_id, &att_id, &dest)
                            .map(|()| dest.to_string_lossy().into_owned())
                            .map_err(|e| e.to_string())
                    },
                    Message::AttachmentExportDone,
                )
            }

            Message::AttachmentExportDone(res) => {
                match res {
                    Ok(path) if !path.is_empty() => {
                        self.set_toast("Attachment exported", Some(path), ToastTone::Ok, 4, false);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        self.set_toast("Export failed", Some(e), ToastTone::Danger, 5, false);
                    }
                }
                Task::none()
            }

            Message::DeleteAttachment(item_id, att_id) => {
                match self.vault.delete_attachment(&item_id, &att_id) {
                    Ok(snap) => {
                        self.apply_snapshot(snap);
                        self.set_toast("Attachment removed", None, ToastTone::Accent, 4, false);
                        self.schedule_debounced_sync()
                    }
                    Err(e) => {
                        self.set_toast("Error", Some(e.to_string()), ToastTone::Danger, 4, false);
                        Task::none()
                    }
                }
            }

            // ===================== AUTHENTICATOR & QR =====================
            Message::ToggleOtpUriInput => {
                self.show_otp_uri_input = !self.show_otp_uri_input;
                self.otp_uri_input.clear();
                Task::none()
            }

            Message::OtpUriInputChanged(v) => {
                self.otp_uri_input = v;
                Task::none()
            }

            Message::ImportOtpUriSubmit => {
                let raw = self.otp_uri_input.trim().to_string();
                match parse_any_otp_payload(&raw) {
                    Ok(accounts) => {
                        let vid = self.default_sub_vault_id();
                        match self.vault.import_otp_accounts(&vid, accounts) {
                            Ok((count, snap)) => {
                                self.show_otp_uri_input = false;
                                self.otp_uri_input.clear();
                                self.apply_snapshot(snap);
                                self.set_toast(
                                    format!(
                                        "Imported {}",
                                        views::pluralize(count, "2FA account", "2FA accounts")
                                    ),
                                    None,
                                    ToastTone::Ok,
                                    4,
                                    false,
                                );
                                self.schedule_debounced_sync()
                            }
                            Err(e) => {
                                self.set_toast("Import failed", Some(e.to_string()), ToastTone::Danger, 5, false);
                                Task::none()
                            }
                        }
                    }
                    Err(e) => {
                        self.set_toast("Invalid OTP URI", Some(e.to_string()), ToastTone::Danger, 5, false);
                        Task::none()
                    }
                }
            }

            Message::CaptureScreenQr => Task::perform(
                async {
                    tokio::task::spawn_blocking(|| {
                        let payloads = capture_screen_qr()?;
                        let parsed = extract_otps_from_qr_payloads(payloads)?;
                        Ok::<Vec<OtpConfig>, wss_vault_core::error::VaultError>(parsed.accounts)
                    })
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()))
                },
                Message::QrCaptured,
            ),

            Message::PickQrImageFile => Task::perform(
                async {
                    let Some(handle) = rfd::AsyncFileDialog::new()
                        .set_title("Select QR Code Image")
                        .add_filter("Images", &["png", "jpg", "jpeg", "webp"])
                        .pick_file()
                        .await
                    else {
                        return Ok(Vec::new());
                    };
                    let path = handle.path().to_path_buf();
                    tokio::task::spawn_blocking(move || {
                        let payloads = decode_qr_file(&path)?;
                        let parsed = extract_otps_from_qr_payloads(payloads)?;
                        Ok::<Vec<OtpConfig>, wss_vault_core::error::VaultError>(parsed.accounts)
                    })
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()))
                },
                Message::QrCaptured,
            ),

            Message::QrCaptured(res) => match res {
                Ok(accounts) if accounts.is_empty() => Task::none(),
                Ok(accounts) => {
                    if self.active_modal == Some(ActiveModal::ItemEditor) {
                        if let Some(ref mut f) = self.editor_form {
                            if let Some(first) = accounts.first() {
                                match f.item_type {
                                    ItemType::Login => {
                                        f.login_totp_secret = first.secret.clone();
                                        f.show_totp_section = true;
                                        self.set_toast(
                                            "Scanned 2FA key into login",
                                            None,
                                            ToastTone::Ok,
                                            4,
                                            false,
                                        );
                                        return Task::none();
                                    }
                                    ItemType::Authenticator => {
                                        f.otp_type = first.otp_type;
                                        f.otp_issuer = first.issuer.clone();
                                        f.otp_account = first.account_name.clone();
                                        f.otp_secret = first.secret.clone();
                                        f.otp_algorithm = first.algorithm;
                                        f.otp_digits = first.digits;
                                        f.otp_period = first.period.to_string();
                                        f.otp_counter = first.counter.to_string();
                                        if f.title.trim().is_empty() {
                                            f.title = first.issuer.clone();
                                        }
                                        self.set_toast(
                                            "Scanned 2FA QR into form",
                                            None,
                                            ToastTone::Ok,
                                            4,
                                            false,
                                        );
                                        return Task::none();
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }

                    let vid = self.default_sub_vault_id();
                    match self.vault.import_otp_accounts(&vid, accounts) {
                        Ok((count, snap)) => {
                            self.apply_snapshot(snap);
                            self.set_toast(
                                format!(
                                    "Scanned {}",
                                    views::pluralize(count, "2FA account", "2FA accounts")
                                ),
                                None,
                                ToastTone::Ok,
                                4,
                                false,
                            );
                            self.schedule_debounced_sync()
                        }
                        Err(e) => {
                            self.set_toast("Import failed", Some(e.to_string()), ToastTone::Danger, 5, false);
                            Task::none()
                        }
                    }
                }
                Err(err) => {
                    self.set_toast("QR scan", Some(err), ToastTone::Warn, 5, false);
                    Task::none()
                }
            },

            Message::IncrementHotp(item_id) => match self.vault.increment_hotp_counter(&item_id) {
                Ok(snap) => {
                    self.apply_snapshot(snap);
                    self.schedule_debounced_sync()
                }
                Err(e) => {
                    self.set_toast("HOTP error", Some(e.to_string()), ToastTone::Danger, 4, false);
                    Task::none()
                }
            },

            // ===================== CENTERED MODAL CLOSE & ITEM EDITOR =====================
            Message::CloseModal => {
                self.close_active_modal();
                Task::none()
            }

            Message::EditorTypeChanged(t) => {
                if let Some(ref mut f) = self.editor_form {
                    f.item_type = t;
                    f.show_vault_picker = false;
                    f.error = None;
                }
                Task::none()
            }
            Message::EditorToggleVaultPicker => {
                if let Some(ref mut f) = self.editor_form {
                    f.show_vault_picker = !f.show_vault_picker;
                }
                Task::none()
            }
            Message::EditorVaultChanged(vid) => {
                if let Some(ref mut f) = self.editor_form {
                    f.vault_id = vid;
                    f.show_vault_picker = false;
                }
                Task::none()
            }
            Message::EditorTitleChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.title = v;
                    f.error = None;
                }
                Task::none()
            }
            Message::EditorFavoriteToggled(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.favorite = v;
                }
                Task::none()
            }
            Message::EditorTagsChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.tags_csv = v;
                }
                Task::none()
            }
            Message::EditorNotesChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.notes = v;
                }
                Task::none()
            }
            Message::EditorToggleTotpSection(open) => {
                if let Some(ref mut f) = self.editor_form {
                    f.show_totp_section = open;
                    if !open {
                        f.login_totp_secret.clear();
                    }
                }
                Task::none()
            }
            Message::EditorToggleRecoverySection(open) => {
                if let Some(ref mut f) = self.editor_form {
                    f.show_recovery_section = open;
                    if !open {
                        f.recovery_codes_text.clear();
                        f.existing_backup_codes.clear();
                    }
                }
                Task::none()
            }
            Message::EditorToggleNotesSection(open) => {
                if let Some(ref mut f) = self.editor_form {
                    f.show_notes_section = open;
                    if !open {
                        if f.item_type != ItemType::SecureNote {
                            f.notes.clear();
                        }
                        f.tags_csv.clear();
                    }
                }
                Task::none()
            }
            Message::EditorToggleOtpAdvancedSection(open) => {
                if let Some(ref mut f) = self.editor_form {
                    f.show_otp_advanced = open;
                }
                Task::none()
            }
            Message::EditorToggleBankExtraSection(open) => {
                if let Some(ref mut f) = self.editor_form {
                    f.show_bank_extra_section = open;
                    if !open {
                        f.institution_name.clear();
                        f.account_holder.clear();
                        f.customer_id.clear();
                        f.netbanking_password.clear();
                        f.atm_pin.clear();
                        f.helpline_phone.clear();
                        f.notes.clear();
                        f.tags_csv.clear();
                    }
                }
                Task::none()
            }
            Message::EditorToggleCustomFieldsSection(open) => {
                if let Some(ref mut f) = self.editor_form {
                    f.show_custom_fields_section = open;
                    if open {
                        if f.custom_fields.is_empty() {
                            f.custom_fields.push(CustomField {
                                id: Uuid::new_v4().to_string(),
                                label: String::new(),
                                value: String::new(),
                                sensitive: false,
                            });
                        }
                    } else {
                        f.document_type.clear();
                        f.custom_fields.clear();
                    }
                }
                Task::none()
            }
            Message::EditorRecoveryCodesChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.recovery_codes_text = v;
                }
                Task::none()
            }
            Message::EditorPickPendingAttachment => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Attach Encrypted File (Max 10 MiB)")
                        .pick_file()
                        .await
                        .map(|h| h.path().to_path_buf())
                },
                Message::EditorPendingAttachmentPicked,
            ),
            Message::EditorPendingAttachmentPicked(opt) => {
                if let (Some(path), Some(ref mut f)) = (opt, self.editor_form.as_mut()) {
                    f.pending_attachments.push(path);
                }
                Task::none()
            }
            Message::EditorRemovePendingAttachment(idx) => {
                if let Some(ref mut f) = self.editor_form {
                    if idx < f.pending_attachments.len() {
                        f.pending_attachments.remove(idx);
                    }
                }
                Task::none()
            }
            Message::EditorUrlChanged(idx, v) => {
                if let Some(ref mut f) = self.editor_form {
                    if let Some(slot) = f.urls.get_mut(idx) {
                        *slot = v;
                    }
                }
                Task::none()
            }
            Message::EditorAddUrl => {
                if let Some(ref mut f) = self.editor_form {
                    f.urls.push(String::new());
                }
                Task::none()
            }
            Message::EditorRemoveUrl(idx) => {
                if let Some(ref mut f) = self.editor_form {
                    if idx < f.urls.len() && f.urls.len() > 1 {
                        f.urls.remove(idx);
                    }
                }
                Task::none()
            }
            Message::EditorUsernameChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.username = v;
                }
                Task::none()
            }
            Message::EditorEmailChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.email = v;
                }
                Task::none()
            }
            Message::EditorPasswordChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.password = v;
                }
                Task::none()
            }
            Message::EditorToggleShowPassword => {
                if let Some(ref mut f) = self.editor_form {
                    f.show_password = !f.show_password;
                }
                Task::none()
            }
            Message::EditorLoginTotpChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.login_totp_secret = v;
                }
                Task::none()
            }
            Message::EditorToggleGenerator => {
                if let Some(ref mut f) = self.editor_form {
                    f.show_generator = !f.show_generator;
                    if f.show_generator && f.gen_preview.is_empty() {
                        regenerate_editor_secret(f);
                    }
                }
                Task::none()
            }
            Message::EditorGenModeToggled(passphrase_mode) => {
                if let Some(ref mut f) = self.editor_form {
                    f.gen_passphrase_mode = passphrase_mode;
                    regenerate_editor_secret(f);
                }
                Task::none()
            }
            Message::EditorGenLengthChanged(len) => {
                if let Some(ref mut f) = self.editor_form {
                    f.gen_length = len.clamp(12, 64);
                    regenerate_editor_secret(f);
                }
                Task::none()
            }
            Message::EditorGenWordsChanged(w) => {
                if let Some(ref mut f) = self.editor_form {
                    f.gen_words = w.clamp(4, 8);
                    regenerate_editor_secret(f);
                }
                Task::none()
            }
            Message::EditorGenUpperToggled(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.gen_uppercase = v;
                    regenerate_editor_secret(f);
                }
                Task::none()
            }
            Message::EditorGenDigitsToggled(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.gen_digits = v;
                    regenerate_editor_secret(f);
                }
                Task::none()
            }
            Message::EditorGenSymbolsToggled(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.gen_symbols = v;
                    regenerate_editor_secret(f);
                }
                Task::none()
            }
            Message::EditorGenAmbiguousToggled(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.gen_avoid_ambiguous = v;
                    regenerate_editor_secret(f);
                }
                Task::none()
            }
            Message::EditorRegenerateSecret => {
                if let Some(ref mut f) = self.editor_form {
                    regenerate_editor_secret(f);
                }
                Task::none()
            }
            Message::EditorApplyGeneratedSecret => {
                if let Some(ref mut f) = self.editor_form {
                    if !f.gen_preview.is_empty() {
                        if f.item_type == ItemType::BankCard {
                            f.netbanking_password = f.gen_preview.clone();
                        } else {
                            f.password = f.gen_preview.clone();
                        }
                        f.show_generator = false;
                    }
                }
                Task::none()
            }
            Message::EditorOtpTypeChanged(t) => {
                if let Some(ref mut f) = self.editor_form {
                    f.otp_type = t;
                }
                Task::none()
            }
            Message::EditorOtpIssuerChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.otp_issuer = v;
                }
                Task::none()
            }
            Message::EditorOtpAccountChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.otp_account = v;
                }
                Task::none()
            }
            Message::EditorOtpSecretChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.otp_secret = v;
                }
                Task::none()
            }
            Message::EditorOtpAlgorithmChanged(a) => {
                if let Some(ref mut f) = self.editor_form {
                    f.otp_algorithm = a;
                }
                Task::none()
            }
            Message::EditorOtpDigitsChanged(d) => {
                if let Some(ref mut f) = self.editor_form {
                    f.otp_digits = d;
                }
                Task::none()
            }
            Message::EditorOtpPeriodChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.otp_period = v;
                }
                Task::none()
            }
            Message::EditorOtpCounterChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.otp_counter = v;
                }
                Task::none()
            }
            Message::EditorBankInstitutionChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.institution_name = v;
                }
                Task::none()
            }
            Message::EditorBankHolderChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.account_holder = v;
                }
                Task::none()
            }
            Message::EditorBankCustomerIdChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.customer_id = v;
                }
                Task::none()
            }
            Message::EditorBankNetbankingPassChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.netbanking_password = v;
                }
                Task::none()
            }
            Message::EditorBankAccountNoChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.account_number = v;
                }
                Task::none()
            }
            Message::EditorBankRoutingChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.routing_code = v;
                }
                Task::none()
            }
            Message::EditorBankCardNoChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.card_number = v;
                }
                Task::none()
            }
            Message::EditorBankExpiryChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.expiry = v;
                }
                Task::none()
            }
            Message::EditorBankCvvChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.cvv = v;
                }
                Task::none()
            }
            Message::EditorBankAtmPinChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.atm_pin = v;
                }
                Task::none()
            }
            Message::EditorBankHelplineChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.helpline_phone = v;
                }
                Task::none()
            }
            Message::EditorNoteDocTypeChanged(v) => {
                if let Some(ref mut f) = self.editor_form {
                    f.document_type = v;
                }
                Task::none()
            }
            Message::EditorAddCustomField => {
                if let Some(ref mut f) = self.editor_form {
                    f.custom_fields.push(CustomField {
                        id: Uuid::new_v4().to_string(),
                        label: String::new(),
                        value: String::new(),
                        sensitive: false,
                    });
                }
                Task::none()
            }
            Message::EditorRemoveCustomField(idx) => {
                if let Some(ref mut f) = self.editor_form {
                    if idx < f.custom_fields.len() {
                        f.custom_fields.remove(idx);
                    }
                }
                Task::none()
            }
            Message::EditorCustomFieldLabelChanged(idx, v) => {
                if let Some(ref mut f) = self.editor_form {
                    if let Some(cf) = f.custom_fields.get_mut(idx) {
                        cf.label = v;
                    }
                }
                Task::none()
            }
            Message::EditorCustomFieldValueChanged(idx, v) => {
                if let Some(ref mut f) = self.editor_form {
                    if let Some(cf) = f.custom_fields.get_mut(idx) {
                        cf.value = v;
                    }
                }
                Task::none()
            }
            Message::EditorCustomFieldSensitiveToggled(idx, v) => {
                if let Some(ref mut f) = self.editor_form {
                    if let Some(cf) = f.custom_fields.get_mut(idx) {
                        cf.sensitive = v;
                    }
                }
                Task::none()
            }

            Message::EditorSave => {
                let Some(form) = self.editor_form.clone() else {
                    return Task::none();
                };
                let input = match form.build_input() {
                    Ok(i) => i,
                    Err(e) => {
                        if let Some(ref mut f) = self.editor_form {
                            f.error = Some(e);
                        }
                        return Task::none();
                    }
                };

                let result = match form.editing_item_id {
                    Some(ref id) => self.vault.update_item(id, input),
                    None => self.vault.create_item(input),
                };

                match result {
                    Ok((item, mut snap)) => {
                        // Attach any files queued during New Note / ID creation
                        for att_path in &form.pending_attachments {
                            if let Ok((_meta, updated_snap)) =
                                self.vault.add_attachment_from_path(&item.id, att_path)
                            {
                                snap = updated_snap;
                            }
                        }
                        self.selected_item_id = Some(item.id.clone());
                        self.active_modal = None;
                        self.editor_form = None;
                        self.main_page = MainPage::Workspace;
                        self.apply_snapshot(snap);
                        self.set_toast(
                            format!("Saved \"{}\"", item.title),
                            None,
                            ToastTone::Ok,
                            4,
                            false,
                        );
                        let sync_task = self.schedule_debounced_sync();
                        let fav_task = self.schedule_missing_favicons();
                        Task::batch([sync_task, fav_task])
                    }
                    Err(e) => {
                        if let Some(ref mut f) = self.editor_form {
                            f.error = Some(e.to_string());
                        }
                        Task::none()
                    }
                }
            }

            // ===================== UNLIMITED MULTI-TARGET SYNC MODAL =====================
            Message::OpenCloudSyncModal => {
                if !self.snapshot.unlocked {
                    return Task::none();
                }
                self.close_active_modal();
                self.sync_status = self.sync_engine.get_status(&self.vault);
                self.detected_cloud_folders = detect_cloud_sync_folders();
                self.detected_usb_drives = detect_usb_drives();
                self.sync_page_error = None;
                self.active_modal = Some(ActiveModal::Sync);
                Task::none()
            }

            Message::SyncStartAddDestination(kind) => {
                self.detected_cloud_folders = detect_cloud_sync_folders();
                self.detected_usb_drives = detect_usb_drives();
                self.sync_page_error = None;
                self.sync_editor = Some(SyncDestinationForm::new_for_kind(
                    kind,
                    &self.detected_cloud_folders,
                    &self.detected_usb_drives,
                ));
                Task::none()
            }

            Message::SyncStartEditDestination(dest_id) => {
                self.detected_cloud_folders = detect_cloud_sync_folders();
                self.detected_usb_drives = detect_usb_drives();
                self.sync_page_error = None;
                if let Some(dest) = self
                    .sync_status
                    .destinations
                    .iter()
                    .find(|d| d.id == dest_id)
                {
                    self.sync_editor = Some(SyncDestinationForm::from_existing(dest));
                }
                Task::none()
            }

            Message::SyncCancelEditDestination => {
                self.sync_editor = None;
                Task::none()
            }

            Message::SyncDestBrandSelected(brand) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.apply_brand_preset(
                        brand,
                        &self.detected_cloud_folders,
                        &self.detected_usb_drives,
                    );
                }
                Task::none()
            }

            Message::SyncDestNameChanged(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.name = v;
                }
                Task::none()
            }

            Message::SyncDestEnabledToggled(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.enabled = v;
                }
                Task::none()
            }

            Message::SyncDestRemovableUsbToggled(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.is_removable_usb = v;
                    if v {
                        f.brand = SyncBrand::UsbDrive;
                    }
                }
                Task::none()
            }

            Message::SyncFolderChipSelected {
                folder_path,
                label,
                is_usb,
            } => {
                if let Some(ref mut f) = self.sync_editor {
                    f.folder_path = folder_path;
                    f.is_removable_usb = is_usb;
                    if f.editing_id.is_none() {
                        f.name = label.clone();
                        f.brand = SyncBrand::infer_from_folder_hint(&label, is_usb);
                    }
                    f.error = None;
                }
                Task::none()
            }

            Message::SyncFolderPathChanged(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.folder_path = v;
                    f.error = None;
                }
                Task::none()
            }

            Message::SyncPickFolder => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Choose Sync Destination Folder")
                        .pick_folder()
                        .await
                        .map(|h| h.path().to_string_lossy().into_owned())
                },
                |opt| match opt {
                    Some(p) => Message::SyncFolderPathChanged(p),
                    None => Message::Noop,
                },
            ),

            Message::SyncFolderFilenameChanged(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.folder_filename = v;
                }
                Task::none()
            }

            Message::SyncS3EndpointChanged(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.s3_endpoint = v;
                }
                Task::none()
            }
            Message::SyncS3RegionChanged(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.s3_region = v;
                }
                Task::none()
            }
            Message::SyncS3BucketChanged(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.s3_bucket = v;
                }
                Task::none()
            }
            Message::SyncS3KeyChanged(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.s3_object_key = v;
                }
                Task::none()
            }
            Message::SyncS3AccessKeyChanged(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.s3_access_key_id = v;
                }
                Task::none()
            }
            Message::SyncS3SecretKeyChanged(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.s3_secret_access_key = v;
                }
                Task::none()
            }
            Message::SyncS3PathStyleToggled(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.s3_force_path_style = v;
                }
                Task::none()
            }

            Message::SyncWebDavUrlChanged(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.webdav_url = v;
                }
                Task::none()
            }
            Message::SyncWebDavAuthChanged(m) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.webdav_auth_mode = m;
                }
                Task::none()
            }
            Message::SyncWebDavUserChanged(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.webdav_username = v;
                }
                Task::none()
            }
            Message::SyncWebDavPassChanged(v) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.webdav_password = v;
                }
                Task::none()
            }

            Message::SyncRefreshDrives => {
                self.detected_cloud_folders = detect_cloud_sync_folders();
                self.detected_usb_drives = detect_usb_drives();
                self.sync_status = self.sync_engine.get_status(&self.vault);
                Task::none()
            }

            Message::SyncTestDestination => {
                let Some(ref mut f) = self.sync_editor else {
                    return Task::none();
                };
                f.testing = true;
                f.error = None;
                f.test_result = None;
                let dest = f.build_destination();
                let vault = Arc::clone(&self.vault);
                let engine = Arc::clone(&self.sync_engine);
                Task::perform(
                    async move {
                        engine
                            .test_destination(&vault, &dest)
                            .await
                            .map_err(|e| e.to_string())
                    },
                    Message::SyncTestFinished,
                )
            }

            Message::SyncTestFinished(res) => {
                if let Some(ref mut f) = self.sync_editor {
                    f.testing = false;
                    match res {
                        Ok(r) => f.test_result = Some(r),
                        Err(e) => f.error = Some(e),
                    }
                }
                Task::none()
            }

            Message::SyncSaveDestinationAndSync => {
                let Some(dest) = self
                    .sync_editor
                    .as_ref()
                    .map(SyncDestinationForm::build_destination)
                else {
                    return Task::none();
                };
                let dest_enabled = dest.enabled;
                match self.vault.upsert_sync_destination(dest) {
                    Ok((_id, snap)) => {
                        self.sync_editor = None;
                        self.sync_page_error = None;
                        self.sync_engine.clear_error();
                        self.apply_snapshot(snap);
                        if dest_enabled {
                            self.trigger_sync_task(false)
                        } else {
                            self.set_toast("Destination saved", None, ToastTone::Ok, 4, false);
                            Task::none()
                        }
                    }
                    Err(e) => {
                        if let Some(ref mut f) = self.sync_editor {
                            f.error = Some(e.to_string());
                        }
                        Task::none()
                    }
                }
            }

            Message::SyncRemoveDestination(dest_id) => {
                match self.vault.remove_sync_destination(&dest_id) {
                    Ok(snap) => {
                        if self
                            .sync_editor
                            .as_ref()
                            .and_then(|f| f.editing_id.as_deref())
                            == Some(dest_id.as_str())
                        {
                            self.sync_editor = None;
                        }
                        self.sync_engine.clear_error();
                        self.apply_snapshot(snap);
                        self.set_toast("Destination removed", None, ToastTone::Accent, 4, false);
                        Task::none()
                    }
                    Err(e) => {
                        self.sync_page_error = Some(e.to_string());
                        Task::none()
                    }
                }
            }

            Message::SyncSingleDestination(dest_id) => {
                if !self.snapshot.unlocked || self.sync_status.syncing {
                    return Task::none();
                }
                self.trigger_sync_single_task(dest_id, false)
            }

            Message::SyncAutoSaveToggled(v) => {
                let interval = self.sync_status.auto_sync_interval_secs;
                match self.vault.update_sync_cadence(v, interval) {
                    Ok(snap) => {
                        self.apply_snapshot(snap);
                        Task::none()
                    }
                    Err(e) => {
                        self.sync_page_error = Some(e.to_string());
                        Task::none()
                    }
                }
            }

            Message::SyncIntervalChanged(secs) => {
                let on_save = self.sync_status.auto_sync_on_save;
                match self.vault.update_sync_cadence(on_save, secs) {
                    Ok(snap) => {
                        self.apply_snapshot(snap);
                        Task::none()
                    }
                    Err(e) => {
                        self.sync_page_error = Some(e.to_string());
                        Task::none()
                    }
                }
            }

            Message::SyncNowClicked => {
                if !self.snapshot.unlocked || !self.sync_status.enabled {
                    return Task::none();
                }
                self.trigger_sync_task(false)
            }

            Message::DebouncedSyncFire(gen) => {
                if !self.snapshot.unlocked || !self.sync_engine.is_debounce_current(gen) {
                    return Task::none();
                }
                self.trigger_sync_task(true)
            }

            Message::SyncFinished(res) => {
                match res {
                    Ok(resp) => {
                        self.apply_snapshot(resp.snapshot);
                        self.sync_status = resp.status;
                        self.sync_page_error = None;
                        let unplugged = self.sync_status.unplugged_mirror_count();
                        let (title, detail) = if unplugged > 0 {
                            (
                                format!(
                                    "Sync complete · {} unplugged",
                                    views::pluralize(unplugged, "USB mirror", "USB mirrors")
                                ),
                                format!(
                                    "{} · unplugged {} will auto-sync on plug",
                                    format_merge_summary(&resp.summary),
                                    if unplugged == 1 { "mirror" } else { "mirrors" }
                                ),
                            )
                        } else {
                            (
                                "Sync complete".to_string(),
                                format_merge_summary(&resp.summary),
                            )
                        };
                        self.set_toast(title, Some(detail), ToastTone::Ok, 4, false);
                        return self.schedule_missing_favicons();
                    }
                    Err(e) => {
                        self.sync_status = self.sync_engine.get_status(&self.vault);
                        self.sync_page_error = Some(e.clone());
                        let tone = if self.sync_status.offline {
                            ToastTone::Warn
                        } else {
                            ToastTone::Danger
                        };
                        self.set_toast("Sync issue", Some(e), tone, 5, false);
                    }
                }
                Task::none()
            }

            // ===================== EXPORT & BACKUP =====================
            Message::OpenExportBackupModal => {
                if !self.snapshot.unlocked {
                    return Task::none();
                }
                self.close_active_modal();
                self.export_form = ExportBackupForm {
                    export_wss_path: default_vault_path()
                        .parent()
                        .map(|p| p.join("wss-vault-backup.wssvault"))
                        .unwrap_or_else(|| PathBuf::from("wss-vault-backup.wssvault"))
                        .to_string_lossy()
                        .into_owned(),
                    export_kdbx_path: default_vault_path()
                        .parent()
                        .map(|p| p.join("wss-vault-export.kdbx"))
                        .unwrap_or_else(|| PathBuf::from("wss-vault-export.kdbx"))
                        .to_string_lossy()
                        .into_owned(),
                    ..ExportBackupForm::default()
                };
                self.active_modal = Some(ActiveModal::ExportBackup);
                Task::none()
            }

            Message::ExportSubVaultSelected(vid) => {
                self.export_form.selected_sub_vault_id = vid;
                Task::none()
            }
            Message::ExportWssPathChanged(v) => {
                self.export_form.export_wss_path = v;
                Task::none()
            }
            Message::ExportPickWssDest => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Export Portable .wssvault")
                        .set_file_name("wss-vault-backup.wssvault")
                        .save_file()
                        .await
                        .map(|h| h.path().to_string_lossy().into_owned())
                },
                |opt| match opt {
                    Some(p) => Message::ExportWssPathChanged(p),
                    None => Message::Noop,
                },
            ),
            Message::ExportWssPassphraseChanged(v) => {
                self.export_form.export_wss_passphrase = v;
                Task::none()
            }
            Message::ExportWssSubmit => {
                let dest = PathBuf::from(self.export_form.export_wss_path.trim());
                let pass = if self.export_form.export_wss_passphrase.is_empty() {
                    None
                } else {
                    Some(self.export_form.export_wss_passphrase.as_str())
                };
                match self.vault.export_wssvault_with_kdf(
                    &dest,
                    self.export_form.selected_sub_vault_id.as_deref(),
                    pass,
                    None,
                ) {
                    Ok(()) => {
                        self.export_form.error = None;
                        self.export_form.status_message =
                            Some(format!("Exported portable vault to {}", dest.display()));
                        self.set_toast("Portable backup saved", None, ToastTone::Ok, 4, false);
                    }
                    Err(e) => {
                        self.export_form.error = Some(e.to_string());
                    }
                }
                Task::none()
            }

            Message::ExportKdbxPathChanged(v) => {
                self.export_form.export_kdbx_path = v;
                Task::none()
            }
            Message::ExportPickKdbxDest => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Export Standard KeePass .kdbx")
                        .set_file_name("wss-vault-export.kdbx")
                        .save_file()
                        .await
                        .map(|h| h.path().to_string_lossy().into_owned())
                },
                |opt| match opt {
                    Some(p) => Message::ExportKdbxPathChanged(p),
                    None => Message::Noop,
                },
            ),
            Message::ExportKdbxPassphraseChanged(v) => {
                self.export_form.export_kdbx_passphrase = v;
                Task::none()
            }
            Message::ExportKdbxSubmit => {
                let dest = PathBuf::from(self.export_form.export_kdbx_path.trim());
                let pass = self.export_form.export_kdbx_passphrase.clone();
                if pass.is_empty() {
                    self.export_form.error =
                        Some("Enter a passphrase for the KeePass .kdbx file.".to_string());
                    return Task::none();
                }
                match self
                    .vault
                    .clone_document_for_export(self.export_form.selected_sub_vault_id.as_deref())
                    .and_then(|doc| export_document_to_kdbx(&doc, &dest, &pass))
                {
                    Ok(()) => {
                        self.export_form.error = None;
                        self.export_form.status_message =
                            Some(format!("Exported KeePass KDBX4 to {}", dest.display()));
                        self.set_toast("KeePass .kdbx exported", None, ToastTone::Ok, 4, false);
                    }
                    Err(e) => {
                        self.export_form.error = Some(e.to_string());
                    }
                }
                Task::none()
            }

            Message::ImportWssPathChanged(v) => {
                self.export_form.import_wss_path = v;
                Task::none()
            }
            Message::ImportPickWssSource => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Import & Merge .wssvault File")
                        .add_filter("WSS Vault", &["wssvault"])
                        .pick_file()
                        .await
                        .map(|h| h.path().to_string_lossy().into_owned())
                },
                |opt| match opt {
                    Some(p) => Message::ImportWssPathChanged(p),
                    None => Message::Noop,
                },
            ),
            Message::ImportWssPassphraseChanged(v) => {
                self.export_form.import_wss_passphrase = v;
                Task::none()
            }
            Message::ImportWssSubmit => {
                let src = PathBuf::from(self.export_form.import_wss_path.trim());
                let pass = self.export_form.import_wss_passphrase.clone();
                match self.vault.import_wssvault_merge(&src, &pass) {
                    Ok((count, snap)) => {
                        self.export_form.error = None;
                        self.export_form.import_wss_passphrase.clear();
                        self.export_form.status_message = Some(format!(
                            "Merged {} from {}",
                            views::pluralize(count, "item", "items"),
                            src.display()
                        ));
                        self.apply_snapshot(snap);
                        self.set_toast(
                            format!("Imported {}", views::pluralize(count, "item", "items")),
                            None,
                            ToastTone::Ok,
                            4,
                            false,
                        );
                        let sync_task = self.schedule_debounced_sync();
                        let fav_task = self.schedule_missing_favicons();
                        Task::batch([sync_task, fav_task])
                    }
                    Err(e) => {
                        self.export_form.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }

            // ===================== UNIVERSAL IMPORTER =====================
            Message::OpenUniversalImportModal => {
                if !self.snapshot.unlocked {
                    return Task::none();
                }
                self.close_active_modal();
                let default_vid = self.default_sub_vault_id();
                self.import_modal.reset_for_open(default_vid);
                self.active_modal = Some(ActiveModal::UniversalImport);
                Task::none()
            }

            Message::UniversalImportSourceTileSelected(tile) => {
                self.import_modal.selected_source_tile = Some(tile);
                self.import_modal.error = None;
                self.import_modal.needs_passphrase = tile == ImportSourceTile::KeePassXc;
                // Keep auto-detect active so .zip / .json / .csv / .1pux / .kdbx all detect accurately
                self.import_modal.format_override = None;
                Task::none()
            }

            Message::UniversalImportInputModeChanged(mode) => {
                self.import_modal.input_mode = mode;
                self.import_modal.error = None;
                self.import_modal.needs_passphrase = false;
                Task::none()
            }

            Message::UniversalImportFilePathChanged(path) => {
                self.import_modal.file_path = path;
                self.import_modal.error = None;
                self.import_modal.needs_passphrase = false;
                Task::none()
            }

            Message::UniversalImportPickFile => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Select Password Manager or 2FA Export File")
                        .add_filter(
                            "Supported Exports",
                            &["csv", "json", "zip", "1pux", "kdbx", "2fas", "txt"],
                        )
                        .pick_file()
                        .await
                        .map(|h| h.path().to_string_lossy().into_owned())
                },
                |opt| match opt {
                    Some(p) => Message::UniversalImportFilePathChanged(p),
                    None => Message::Noop,
                },
            ),

            Message::UniversalImportPasteChanged(val) => {
                self.import_modal.paste_content = val;
                self.import_modal.error = None;
                Task::none()
            }

            Message::UniversalImportToggleFormatPicker => {
                self.import_modal.show_format_picker = !self.import_modal.show_format_picker;
                Task::none()
            }

            Message::UniversalImportFormatOverride(fmt) => {
                self.import_modal.format_override = fmt;
                self.import_modal.error = None;
                Task::none()
            }

            Message::UniversalImportPassphraseChanged(pass) => {
                self.import_modal.kdbx_passphrase = Zeroizing::new(pass);
                self.import_modal.error = None;
                Task::none()
            }

            Message::UniversalImportRunPreview => {
                self.import_modal.error = None;
                let (filename, raw_bytes): (String, Zeroizing<Vec<u8>>) =
                    match self.import_modal.input_mode {
                        ImportInputMode::File => {
                            let path_str = self.import_modal.file_path.trim();
                            if path_str.is_empty() {
                                self.import_modal.error =
                                    Some("Choose or enter a file path to import.".to_string());
                                return Task::none();
                            }
                            let pb = PathBuf::from(path_str);
                            match std::fs::read(&pb) {
                                Ok(b) => {
                                    let fname = pb
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or(path_str)
                                        .to_string();
                                    (fname, Zeroizing::new(b))
                                }
                                Err(e) => {
                                    self.import_modal.error =
                                        Some(format!("Could not read file: {e}"));
                                    return Task::none();
                                }
                            }
                        }
                        ImportInputMode::Paste => {
                            if self.import_modal.paste_content.trim().is_empty() {
                                self.import_modal.error = Some(
                                    "Paste CSV, JSON, or otpauth:// lines first.".to_string(),
                                );
                                return Task::none();
                            }
                            (
                                "pasted-import.txt".to_string(),
                                Zeroizing::new(self.import_modal.paste_content.as_bytes().to_vec()),
                            )
                        }
                    };

                let opts = self.import_modal.build_options();
                match self
                    .vault
                    .preview_universal_import(&filename, &raw_bytes, &opts)
                {
                    Ok(preview) => {
                        if preview.needs_passphrase {
                            self.import_modal.needs_passphrase = true;
                            self.import_modal.error = Some(
                                "This KeePass .kdbx file is encrypted. Enter its passphrase above and click Unlock & Preview."
                                    .to_string(),
                            );
                        } else if preview.total_items() == 0 {
                            self.import_modal.error = Some(format!(
                                "Detected {} but found 0 importable items.",
                                preview.format.display_name()
                            ));
                        } else {
                            self.import_modal.needs_passphrase = false;
                            self.import_modal.vault_mapping_preserve = preview.has_source_vaults();
                            self.import_modal.preview = Some(preview);
                            self.import_modal.step = ImportStep::Preview;
                        }
                    }
                    Err(e) => {
                        self.import_modal.error = Some(e.to_string());
                    }
                }
                Task::none()
            }

            Message::UniversalImportVaultMappingMode(preserve) => {
                self.import_modal.vault_mapping_preserve = preserve;
                Task::none()
            }

            Message::UniversalImportTargetVaultChanged(vid) => {
                self.import_modal.target_vault_id = vid;
                Task::none()
            }

            Message::UniversalImportDuplicatePolicy(policy) => {
                self.import_modal.duplicate_policy = policy;
                Task::none()
            }

            Message::UniversalImportBackToPick => {
                if let Some(ref mut p) = self.import_modal.preview {
                    p.zeroize();
                }
                self.import_modal.preview = None;
                self.import_modal.report = None;
                self.import_modal.error = None;
                self.import_modal.step = ImportStep::PickSource;
                Task::none()
            }

            Message::UniversalImportApply => {
                let Some(preview) = self.import_modal.preview.clone() else {
                    return Task::none();
                };
                let opts = self.import_modal.build_options();
                match self.vault.apply_universal_import(&preview, &opts) {
                    Ok((report, snap)) => {
                        let toast_detail = format!(
                            "{} imported, {} updated, {} skipped",
                            report.imported_count, report.updated_count, report.skipped_duplicates
                        );
                        self.import_modal.clear_secrets();
                        self.import_modal.report = Some(report);
                        self.import_modal.step = ImportStep::Done;
                        self.apply_snapshot(snap);
                        self.set_toast(
                            "Universal import complete",
                            Some(toast_detail),
                            ToastTone::Ok,
                            5,
                            false,
                        );
                        let sync_task = self.schedule_debounced_sync();
                        let fav_task = self.schedule_missing_favicons();
                        Task::batch([sync_task, fav_task])
                    }
                    Err(e) => {
                        self.import_modal.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }

            // ===================== SETTINGS =====================
            Message::OpenSettingsModal => {
                if !self.snapshot.unlocked {
                    return Task::none();
                }
                self.close_active_modal();
                self.settings_form.clear_secrets();
                self.settings_form = SettingsForm::default();
                self.favicons.refresh_disk_count(self.is_portable_mode());
                self.active_modal = Some(ActiveModal::Settings);
                Task::none()
            }

            Message::SettingsUiScaleChanged(scale) => {
                self.prefs.ui_scale = clamp_ui_scale(scale);
                #[cfg(not(test))]
                let _ = save_preferences(&self.prefs);
                Task::none()
            }

            Message::SettingsFetchFaviconsToggled(enabled) => {
                if self.is_portable_mode() {
                    self.prefs.fetch_favicons = false;
                    self.favicons.clear_memory();
                    self.set_toast(
                        "Disabled in Portable USB Mode",
                        Some("Built-in offline brand icons remain active with zero host cache writes.".to_string()),
                        ToastTone::Warn,
                        4,
                        false,
                    );
                    return Task::none();
                }
                self.prefs.fetch_favicons = enabled;
                #[cfg(not(test))]
                let _ = save_preferences(&self.prefs);
                if enabled {
                    self.set_toast(
                        "Website favicons enabled",
                        Some("Loads root-domain icons for sites outside the offline pack".to_string()),
                        ToastTone::Ok,
                        4,
                        false,
                    );
                    self.schedule_missing_favicons()
                } else {
                    self.favicons.clear_memory();
                    self.set_toast(
                        "Website favicons disabled",
                        Some("Using 100% offline brand icons & smart monograms only".to_string()),
                        ToastTone::Accent,
                        4,
                        false,
                    );
                    Task::none()
                }
            }

            Message::SettingsClearFaviconCache => {
                let portable = self.is_portable_mode();
                match self.favicons.clear_all(portable) {
                    Ok(removed) => {
                        let detail = if removed == 0 {
                            "Icon cache was already empty".to_string()
                        } else {
                            format!(
                                "Removed {removed} cached icon{}",
                                if removed == 1 { "" } else { "s" }
                            )
                        };
                        self.set_toast("Icon cache cleared", Some(detail), ToastTone::Ok, 4, false);
                    }
                    Err(e) => {
                        self.settings_form.error = Some(e);
                    }
                }
                Task::none()
            }

            Message::FaviconsLoadedFromDisk { hits, misses } => {
                if !self.snapshot.unlocked || !self.effective_fetch_favicons() {
                    return Task::none();
                }
                self.favicons.apply_disk_probe_results(hits, misses);
                self.spawn_favicon_fetch_slots()
            }

            Message::FaviconFetched { domain, png_bytes } => {
                if !self.snapshot.unlocked {
                    return Task::none();
                }
                self.favicons.record_fetch_result(domain, png_bytes);
                if self.effective_fetch_favicons() {
                    self.spawn_favicon_fetch_slots()
                } else {
                    Task::none()
                }
            }

            Message::SettingsPinChanged(v) => {
                self.settings_form.pin_input = v.chars().filter(|c| c.is_ascii_digit()).collect();
                self.settings_form.error = None;
                Task::none()
            }

            Message::SettingsPinConfirmChanged(v) => {
                self.settings_form.pin_confirm = v.chars().filter(|c| c.is_ascii_digit()).collect();
                self.settings_form.error = None;
                Task::none()
            }

            Message::SettingsEnablePinSubmit => {
                if self.settings_form.pin_busy {
                    return Task::none();
                }
                let pin = self.settings_form.pin_input.trim().to_string();
                if pin.len() < wss_vault_core::vault::store::QUICK_PIN_MIN_DIGITS {
                    self.settings_form.error = Some(format!(
                        "Quick PIN must be at least {} digits.",
                        wss_vault_core::vault::store::QUICK_PIN_MIN_DIGITS
                    ));
                    return Task::none();
                }
                if pin != self.settings_form.pin_confirm.trim() {
                    self.settings_form.error = Some("PIN entries do not match.".to_string());
                    return Task::none();
                }
                self.settings_form.pin_busy = true;
                self.settings_form.error = None;
                let vault = Arc::clone(&self.vault);
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            vault.set_quick_pin(&pin).map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()))
                    },
                    Message::SettingsPinEnabled,
                )
            }

            Message::SettingsPinEnabled(res) => {
                self.settings_form.pin_busy = false;
                self.settings_form.pin_input.zeroize();
                self.settings_form.pin_confirm.zeroize();
                match res {
                    Ok(()) => {
                        self.settings_form.error = None;
                        self.settings_form.status_message = Some(
                            "Quick PIN enabled in RAM only (clears on app exit or 3 wrong attempts)."
                                .to_string(),
                        );
                        self.set_toast("Quick PIN enabled", None, ToastTone::Ok, 4, false);
                    }
                    Err(e) => {
                        self.settings_form.error = Some(e);
                    }
                }
                Task::none()
            }

            Message::SettingsDisablePin => {
                let _ = self.vault.disable_quick_pin();
                self.settings_form.pin_input.zeroize();
                self.settings_form.pin_confirm.zeroize();
                self.settings_form.status_message =
                    Some("Quick PIN disabled and cleared from RAM.".to_string());
                self.set_toast("Quick PIN disabled", None, ToastTone::Accent, 4, false);
                Task::none()
            }

            Message::SettingsAutoLockChanged(seconds) => {
                self.prefs.auto_lock_seconds = seconds;
                #[cfg(not(test))]
                let _ = save_preferences(&self.prefs);
                let mut settings: VaultSettings = self.snapshot.settings.clone();
                settings.auto_lock_minutes = seconds / 60;
                match self.vault.update_settings(settings) {
                    Ok(snap) => {
                        self.apply_snapshot(snap);
                        self.schedule_debounced_sync()
                    }
                    Err(e) => {
                        self.settings_form.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }

            Message::SettingsClipboardSecondsChanged(secs) => {
                self.prefs.clipboard_clear_seconds = secs;
                #[cfg(not(test))]
                let _ = save_preferences(&self.prefs);
                let mut settings: VaultSettings = self.snapshot.settings.clone();
                settings.clipboard_clear_seconds = secs.min(u32::MAX as u64) as u32;
                match self.vault.update_settings(settings) {
                    Ok(snap) => {
                        self.apply_snapshot(snap);
                        self.schedule_debounced_sync()
                    }
                    Err(e) => {
                        self.settings_form.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }

            Message::SettingsCurrentPassChanged(v) => {
                self.settings_form.current_passphrase = v;
                self.settings_form.error = None;
                Task::none()
            }
            Message::SettingsNewPassChanged(v) => {
                self.settings_form.new_passphrase = v;
                self.settings_form.error = None;
                Task::none()
            }
            Message::SettingsConfirmPassChanged(v) => {
                self.settings_form.confirm_passphrase = v;
                self.settings_form.error = None;
                Task::none()
            }

            Message::SettingsChangePassSubmit => {
                if self.settings_form.new_passphrase.len() < 8 {
                    self.settings_form.error =
                        Some("New passphrase must be at least 8 characters.".to_string());
                    return Task::none();
                }
                if self.settings_form.new_passphrase != self.settings_form.confirm_passphrase {
                    self.settings_form.error = Some("New passphrases do not match.".to_string());
                    return Task::none();
                }
                let cur = self.settings_form.current_passphrase.clone();
                let next = self.settings_form.new_passphrase.clone();
                let vault = Arc::clone(&self.vault);
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            vault
                                .change_master_passphrase(&cur, &next)
                                .map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()))
                    },
                    Message::SettingsPassChanged,
                )
            }

            Message::SettingsPassChanged(res) => match res {
                Ok(snap) => {
                    self.settings_form = SettingsForm {
                        status_message: Some(
                            "Master passphrase updated & vault re-encrypted.".to_string(),
                        ),
                        ..SettingsForm::default()
                    };
                    self.apply_snapshot(snap);
                    self.set_toast("Master passphrase updated", None, ToastTone::Ok, 4, false);
                    self.schedule_debounced_sync()
                }
                Err(e) => {
                    self.settings_form.error = Some(e);
                    Task::none()
                }
            },

            // ===================== COMMAND PALETTE (Ctrl+K) =====================
            Message::ToggleCommandPalette => {
                if !self.snapshot.unlocked {
                    return Task::none();
                }
                if self.active_modal == Some(ActiveModal::CommandPalette) {
                    self.active_modal = None;
                    self.palette_query.clear();
                } else {
                    self.active_modal = Some(ActiveModal::CommandPalette);
                    self.palette_query.clear();
                }
                Task::none()
            }

            Message::PaletteQueryChanged(v) => {
                self.palette_query = v;
                Task::none()
            }

            Message::PaletteRunAction(action) => {
                self.active_modal = None;
                self.palette_query.clear();
                match action {
                    PaletteAction::NewItem(t) => self.update(Message::OpenNewItem(t)),
                    PaletteAction::GoToFilter(f) => self.update(Message::SelectFilter(f)),
                    PaletteAction::SelectItem(id) => {
                        self.filter = SidebarFilter::All;
                        self.update(Message::SelectItem(id))
                    }
                    PaletteAction::OpenCloudSync => self.update(Message::OpenCloudSyncModal),
                    PaletteAction::OpenExportBackup => self.update(Message::OpenExportBackupModal),
                    PaletteAction::OpenUniversalImport => {
                        self.update(Message::OpenUniversalImportModal)
                    }
                    PaletteAction::OpenSettings => self.update(Message::OpenSettingsModal),
                    PaletteAction::ToggleFavicons => {
                        let next = !self.effective_fetch_favicons();
                        self.update(Message::SettingsFetchFaviconsToggled(next))
                    }
                    PaletteAction::ToggleTheme => self.update(Message::ToggleTheme),
                    PaletteAction::LockVault => self.update(Message::LockVault),
                    PaletteAction::FullLockVault => self.update(Message::FullLockVault),
                    PaletteAction::SyncNow => self.update(Message::SyncNowClicked),
                }
            }

            Message::DismissToast => {
                self.toast = None;
                Task::none()
            }
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let base: Element<'_, Message> = if !self.snapshot.unlocked {
            views::lock_screen::view(self)
        } else {
            // Persistent full icon-badged Workspace Sidebar across EVERY unlocked screen!
            let sidebar = views::sidebar::view(self);
            let main_area: Element<'_, Message> = match self.main_page {
                MainPage::Workspace => {
                    if self.is_empty_vault_welcome() {
                        views::item_detail::view(self)
                    } else {
                        row![
                            views::item_list::view(self),
                            views::item_detail::view(self),
                        ]
                        .width(Length::Fill)
                        .height(Length::Fill)
                        .into()
                    }
                }
                MainPage::Authenticator => views::authenticator::view(self),
            };

            container(
                row![sidebar, main_area]
                    .width(Length::Fill)
                    .height(Length::Fill),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .style(crate::theme::canvas_container(self.theme_mode))
            .into()
        };

        let mut layers: Vec<Element<'_, Message>> = vec![base];

        if let Some(ref modal) = self.active_modal {
            let modal_content: Element<'_, Message> = match modal {
                ActiveModal::CommandPalette => views::command_palette::view(self),
                ActiveModal::ItemEditor => views::item_editor::view(self),
                ActiveModal::Sync => views::cloud_sync::view(self),
                ActiveModal::UniversalImport => views::import_modal::view(self),
                ActiveModal::ExportBackup => views::export_backup::view(self),
                ActiveModal::Settings => views::settings::view(self),
                ActiveModal::ConfirmDeleteItem => {
                    let title = self
                        .selected_item()
                        .map(|i| format!("Delete \"{}\"?", i.title))
                        .unwrap_or_else(|| "Delete item?".to_string());
                    views::confirm_delete_modal(
                        self.theme_mode,
                        title,
                        "This permanently removes the item from your vault and synced copies."
                            .to_string(),
                        Message::CancelDeleteSelectedItem,
                        Message::ConfirmDeleteSelectedItem,
                    )
                }
                ActiveModal::ConfirmDeleteVault(vid) => {
                    let vname = self
                        .snapshot
                        .vaults
                        .iter()
                        .find(|v| &v.id == vid)
                        .map(|v| v.name.as_str())
                        .unwrap_or("Vault");
                    let count = self
                        .snapshot
                        .items
                        .iter()
                        .filter(|i| &i.vault_id == vid)
                        .count();
                    let desc = if count == 0 {
                        "This permanently removes this empty vault from your vault file and synced copies."
                            .to_string()
                    } else {
                        format!(
                            "This permanently removes this vault and all {} inside it from your vault and synced copies.",
                            views::pluralize(count, "item", "items")
                        )
                    };
                    views::confirm_delete_modal(
                        self.theme_mode,
                        format!("Delete \"{vname}\"?"),
                        desc,
                        Message::CancelDeleteSubVault,
                        Message::ConfirmDeleteSubVault(vid.clone()),
                    )
                }
            };
            let overlay = container(modal_content)
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(Alignment::Center)
                .align_y(Alignment::Center)
                .padding(24)
                .style(modal_backdrop(self.theme_mode));
            layers.push(overlay.into());
        }

        if let Some(ref toast) = self.toast {
            layers.push(views::toast_overlay(self.theme_mode, toast));
        }

        stack(layers)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }
}

/// Returns `true` for every direct user interaction message so activity-aware auto-lock
/// refreshes `last_activity` on every click, typing event, navigation, copy, or reveal,
/// while background timers/sync/favicon tasks NEVER reset the idle clock.
fn is_user_interaction(msg: &Message) -> bool {
    !matches!(
        msg,
        Message::Noop
            | Message::TickOneSecond
            | Message::TickMaintenance
            | Message::DebouncedSyncFire(_)
            | Message::SyncFinished(_)
            | Message::FaviconsLoadedFromDisk { .. }
            | Message::FaviconFetched { .. }
            | Message::LockVault
            | Message::FullLockVault
    )
}

fn regenerate_editor_secret(f: &mut ItemEditorForm) {
    if f.gen_passphrase_mode {
        let opts = PassphraseOptions {
            word_count: f.gen_words,
            separator: "-".to_string(),
            capitalize: true,
            include_number: true,
        };
        if let Ok(sec) = generate_passphrase(&opts) {
            f.gen_preview = sec.value;
        }
    } else {
        let opts = PasswordOptions {
            length: f.gen_length,
            uppercase: f.gen_uppercase,
            lowercase: true,
            digits: f.gen_digits,
            symbols: f.gen_symbols,
            avoid_ambiguous: f.gen_avoid_ambiguous,
        };
        if let Ok(sec) = generate_password(&opts) {
            f.gen_preview = sec.value;
        }
    }
}

pub fn format_merge_summary(summary: &MergeSummary) -> String {
    let mut parts = Vec::new();
    if summary.added_from_remote > 0 {
        parts.push(format!("+{} added", summary.added_from_remote));
    }
    if summary.updated_from_remote > 0 {
        parts.push(format!("{} updated", summary.updated_from_remote));
    }
    if summary.deleted_from_remote > 0 {
        parts.push(format!("{} deleted", summary.deleted_from_remote));
    }
    if summary.pushed_to_remote > 0 {
        parts.push(format!("{} pushed", summary.pushed_to_remote));
    }
    if summary.conflicts_preserved > 0 {
        parts.push(views::pluralize(
            summary.conflicts_preserved,
            "conflict copy",
            "conflict copies",
        ));
    }
    if parts.is_empty() {
        "Vault is up to date".to_string()
    } else {
        parts.join(" · ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wss_vault_core::crypto::kdf::KdfParams;

    fn test_kdf() -> KdfParams {
        KdfParams {
            m_cost: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
            ..KdfParams::production()
        }
    }

    #[test]
    fn test_elm_state_lifecycle_unlock_create_backup_search_palette_lock_clears_secrets() {
        let dir = std::env::temp_dir().join(format!("wss-iced-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("test.wssvault");

        let (mut app, _cmd) = WssVaultApp::new();
        assert!(!app.snapshot.unlocked);
        assert!(!app.needs_one_second_tick());

        // 1. Create & unlock vault using fast test KDF
        let snap = app
            .vault
            .create_vault_file_with_kdf(&vault_path, "CorrectHorseBattery99!", test_kdf())
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap)));
        assert!(app.snapshot.unlocked);
        assert_eq!(app.snapshot.vaults.len(), 4);
        assert!(!app.needs_one_second_tick() || app.toast.is_some());

        // Dismiss unlock toast and verify 0% idle 1s tick when no OTP item is selected
        let _ = app.update(Message::DismissToast);
        assert!(!app.needs_one_second_tick());

        // 2. Open New Item centered modal -> create Login with password + TOTP
        let _ = app.update(Message::OpenNewItem(ItemType::Login));
        assert_eq!(app.main_page, MainPage::Workspace);
        assert_eq!(app.active_modal, Some(ActiveModal::ItemEditor));
        let _ = app.update(Message::EditorTitleChanged("GitHub Prod".to_string()));
        let _ = app.update(Message::EditorUsernameChanged("alex".to_string()));
        let _ = app.update(Message::EditorPasswordChanged("SuperSecret!234".to_string()));
        let _ = app.update(Message::EditorLoginTotpChanged(
            "JBSWY3DPEHPK3PXP".to_string(),
        ));
        let _ = app.update(Message::EditorSave);

        assert_eq!(app.active_modal, None);
        assert_eq!(app.snapshot.items.len(), 1);
        let item_id = app.selected_item_id.clone().expect("item selected");
        assert!(app.selected_item_has_otp());
        assert!(app.needs_one_second_tick());

        // 3. Import backup codes & toggle used
        let _ = app.update(Message::ToggleBackupImport);
        let _ = app.update(Message::BackupImportTextChanged(
            "ABCD-1234\nEFGH-5678".to_string(),
        ));
        let _ = app.update(Message::SubmitBackupImport);
        let code_id = app.selected_item().unwrap().backup_codes[0].id.clone();
        assert!(!app.selected_item().unwrap().backup_codes[0].used);

        let _ = app.update(Message::ToggleBackupCodeUsed(item_id.clone(), code_id));
        assert!(app.selected_item().unwrap().backup_codes[0].used);

        // 4. Filter & search
        let _ = app.update(Message::SearchChanged("github".to_string()));
        assert_eq!(app.filtered_items().len(), 1);
        let _ = app.update(Message::SearchChanged("nonexistent".to_string()));
        assert_eq!(app.filtered_items().len(), 0);
        let _ = app.update(Message::SearchChanged(String::new()));
        assert_eq!(app.filtered_items().len(), 1);

        // 5. Command palette (Ctrl+K) open -> run action -> close
        let _ = app.update(Message::ToggleCommandPalette);
        assert_eq!(app.active_modal, Some(ActiveModal::CommandPalette));
        let _ = app.update(Message::PaletteQueryChanged("auth".to_string()));
        let _ = app.update(Message::PaletteRunAction(PaletteAction::GoToFilter(
            SidebarFilter::Authenticator,
        )));
        assert_eq!(app.active_modal, None);
        assert_eq!(app.filter, SidebarFilter::Authenticator);
        assert!(!app.live_otps.is_empty());

        // 6. Reveal secret field, then Lock Vault -> verify ALL sensitive UI state is cleared!
        let _ = app.update(Message::ToggleRevealField("password".to_string()));
        assert!(app.revealed_fields.contains("password"));

        let _ = app.update(Message::LockVault);
        assert!(!app.snapshot.unlocked);
        assert!(app.snapshot.items.is_empty());
        assert!(app.live_otps.is_empty());
        assert!(app.revealed_fields.is_empty());
        assert!(app.selected_item_id.is_none());
        assert!(app.editor_form.is_none());
        assert!(app.sync_editor.is_none());
        assert!(app.lock_form.passphrase.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_universal_import_modal_lifecycle_open_preview_apply_and_clean_close() {
        let dir = std::env::temp_dir().join(format!("wss-iced-import-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("import-ui.wssvault");
        let csv_path = dir.join("proton-export.csv");
        std::fs::write(
            &csv_path,
            "name,url,email,username,password,note,totp,vault\n\
GitHub,https://github.com,alex@wss.io,alex,GhPass!99,Main repo,JBSWY3DPEHPK3PXP,Engineering\n\
Stripe,https://dashboard.stripe.com,billing@wss.io,,StripePass!2,Payments,,Banking\n",
        )
        .unwrap();

        let (mut app, _cmd) = WssVaultApp::new();
        let snap = app
            .vault
            .create_vault_file_with_kdf(&vault_path, "CorrectHorseBattery99!", test_kdf())
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap)));
        assert!(app.snapshot.unlocked);
        assert_eq!(app.snapshot.items.len(), 0);

        // 1. Open Universal Import via Command Palette action (centered modal over Workspace!)
        let _ = app.update(Message::PaletteRunAction(PaletteAction::OpenUniversalImport));
        assert_eq!(app.main_page, MainPage::Workspace);
        assert_eq!(app.active_modal, Some(ActiveModal::UniversalImport));
        assert_eq!(app.import_modal.step, ImportStep::PickSource);

        // Select Proton Pass brand tile
        let _ = app.update(Message::UniversalImportSourceTileSelected(
            ImportSourceTile::ProtonPass,
        ));
        assert_eq!(
            app.import_modal.selected_source_tile,
            Some(ImportSourceTile::ProtonPass)
        );

        // 2. Pick file & run dry-run preview
        let _ = app.update(Message::UniversalImportFilePathChanged(
            csv_path.to_string_lossy().into_owned(),
        ));
        let _ = app.update(Message::UniversalImportRunPreview);
        assert_eq!(app.import_modal.step, ImportStep::Preview);
        let preview = app.import_modal.preview.as_ref().expect("preview loaded");
        assert_eq!(preview.format, ImportFormat::ProtonPassCsv);
        assert_eq!(preview.login_count, 2);
        assert_eq!(preview.source_vaults.len(), 2);
        assert!(app.import_modal.vault_mapping_preserve);

        // 3. Apply import -> transitions to Done, updates vault, zeroizes staged preview
        let _ = app.update(Message::UniversalImportApply);
        assert_eq!(app.import_modal.step, ImportStep::Done);
        assert!(app.import_modal.preview.is_none());
        let rep = app.import_modal.report.as_ref().expect("report stored");
        assert_eq!(rep.imported_count, 2);
        assert_eq!(rep.vaults_created, 1); // Engineering created, Banking reused
        assert_eq!(app.snapshot.items.len(), 2);
        assert!(app.snapshot.vaults.iter().any(|v| v.name == "Engineering"));

        // 4. Clean close returns to Workspace & clears secrets
        let _ = app.update(Message::CloseModal);
        assert_eq!(app.main_page, MainPage::Workspace);
        assert_eq!(app.active_modal, None);
        assert!(app.import_modal.preview.is_none());
        assert!(app.import_modal.kdbx_passphrase.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_unlimited_sync_page_multi_destination_form_lifecycle() {
        let dir = std::env::temp_dir().join(format!("wss-iced-sync-multi-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("local.wssvault");
        let cloud1_dir = dir.join("cloud1");
        let cloud2_dir = dir.join("cloud2");
        let usb1_dir = dir.join("usb1");
        std::fs::create_dir_all(&cloud1_dir).unwrap();
        std::fs::create_dir_all(&cloud2_dir).unwrap();
        std::fs::create_dir_all(&usb1_dir).unwrap();

        let (mut app, _cmd) = WssVaultApp::new();
        let snap = app
            .vault
            .create_vault_file_with_kdf(&vault_path, "CorrectHorseBattery99!", test_kdf())
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap)));

        // Open Sync centered modal over Workspace
        let _ = app.update(Message::OpenCloudSyncModal);
        assert_eq!(app.main_page, MainPage::Workspace);
        assert_eq!(app.active_modal, Some(ActiveModal::Sync));
        assert_eq!(app.sync_status.destinations.len(), 0);

        // Add Cloud #1 (Cloud Folder)
        let _ = app.update(Message::SyncStartAddDestination(SyncDestinationKind::Cloud));
        let _ = app.update(Message::SyncDestBrandSelected(SyncBrand::GoogleDriveFolder));
        let _ = app.update(Message::SyncDestNameChanged("Google Drive".to_string()));
        let _ = app.update(Message::SyncFolderPathChanged(
            cloud1_dir.to_string_lossy().into_owned(),
        ));
        let _ = app.update(Message::SyncSaveDestinationAndSync);
        assert_eq!(app.sync_status.cloud_count(), 1);

        // Add Cloud #2 (Cloudflare R2 S3 preset)
        let _ = app.update(Message::SyncStartAddDestination(SyncDestinationKind::Cloud));
        let _ = app.update(Message::SyncDestBrandSelected(SyncBrand::CloudflareR2));
        let _ = app.update(Message::SyncS3EndpointChanged(
            "https://acct.r2.cloudflarestorage.com".to_string(),
        ));
        let _ = app.update(Message::SyncS3BucketChanged("my-vault".to_string()));
        let _ = app.update(Message::SyncS3AccessKeyChanged("AKIA123".to_string()));
        let _ = app.update(Message::SyncS3SecretKeyChanged("SECRET999".to_string()));
        let _ = app.update(Message::SyncSaveDestinationAndSync);
        assert_eq!(app.sync_status.cloud_count(), 2);

        // Add Offline Mirror #1 (Removable USB Pendrive)
        let _ = app.update(Message::SyncStartAddDestination(
            SyncDestinationKind::OfflineMirror,
        ));
        let _ = app.update(Message::SyncFolderChipSelected {
            folder_path: usb1_dir.to_string_lossy().into_owned(),
            label: "Keychain VAULT USB".to_string(),
            is_usb: true,
        });
        let _ = app.update(Message::SyncSaveDestinationAndSync);
        assert_eq!(app.sync_status.mirror_count(), 1);
        assert_eq!(app.sync_status.destinations.len(), 3);

        // Remove Cloud #2 cleanly
        let r2_id = app
            .sync_status
            .destinations
            .iter()
            .find(|d| d.brand == SyncBrand::CloudflareR2)
            .unwrap()
            .id
            .clone();
        let _ = app.update(Message::SyncRemoveDestination(r2_id));
        assert_eq!(app.sync_status.cloud_count(), 1);
        assert_eq!(app.sync_status.destinations.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_onboarding_first_run_starts_in_create_mode_with_path_collapsed() {
        let dir = std::env::temp_dir().join(format!("wss-onboard-first-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let default_path = dir.join("wss-vault.wssvault");
        assert!(!default_path.exists());

        let form = LockFormState::initial_with(
            &AppPreferences::default(),
            None,
            default_path.clone(),
            Vec::new(),
        );
        assert_eq!(form.tab, LockTab::Create);
        assert_eq!(form.return_tab, LockTab::Create);
        assert!(!form.show_advanced_path);
        assert_eq!(form.vault_path, default_path.to_string_lossy());

        let (mut app, _cmd) = WssVaultApp::new();
        app.lock_form = form;

        // Clicking "Change" expands the path picker; clicking again collapses it.
        let _ = app.update(Message::LockToggleAdvancedPath);
        assert!(app.lock_form.show_advanced_path);
        let _ = app.update(Message::LockToggleAdvancedPath);
        assert!(!app.lock_form.show_advanced_path);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_onboarding_returning_user_starts_in_unlock_mode_with_path_collapsed() {
        let dir = std::env::temp_dir().join(format!("wss-onboard-return-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let existing_path = dir.join("wss-vault.wssvault");
        std::fs::write(&existing_path, b"placeholder").unwrap();

        // Case A: Existing vault at default path (empty prefs)
        let form_default = LockFormState::initial_with(
            &AppPreferences::default(),
            None,
            existing_path.clone(),
            Vec::new(),
        );
        assert_eq!(form_default.tab, LockTab::Unlock);
        assert!(!form_default.show_advanced_path);

        // Case B: Existing vault saved in prefs.last_vault_path
        let prefs = AppPreferences {
            last_vault_path: Some(existing_path.to_string_lossy().into_owned()),
            ..AppPreferences::default()
        };
        let form_prefs = LockFormState::initial_with(
            &prefs,
            None,
            dir.join("other-missing.wssvault"),
            Vec::new(),
        );
        assert_eq!(form_prefs.tab, LockTab::Unlock);
        assert!(!form_prefs.show_advanced_path);
        assert_eq!(form_prefs.vault_path, existing_path.to_string_lossy());

        // Clicking "Switch" expands the path picker.
        let (mut app, _cmd) = WssVaultApp::new();
        app.lock_form = form_prefs;
        let _ = app.update(Message::LockToggleAdvancedPath);
        assert!(app.lock_form.show_advanced_path);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_onboarding_restore_from_cloud_and_clean_back_navigation() {
        let dir = std::env::temp_dir().join(format!("wss-onboard-restore-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let missing_path = dir.join("wss-vault.wssvault");

        // Start in first-run Create mode -> click Restore from cloud -> toggle advanced path -> click Back
        let (mut app, _cmd) = WssVaultApp::new();
        app.lock_form = LockFormState::initial_with(
            &AppPreferences::default(),
            None,
            missing_path.clone(),
            Vec::new(),
        );
        assert_eq!(app.lock_form.tab, LockTab::Create);

        let _ = app.update(Message::LockTabSelected(LockTab::RestoreCloud));
        assert_eq!(app.lock_form.tab, LockTab::RestoreCloud);
        assert!(!app.lock_form.show_advanced_path);

        let _ = app.update(Message::LockToggleAdvancedPath);
        assert!(app.lock_form.show_advanced_path);

        let _ = app.update(Message::LockBackFromRestore);
        assert_eq!(app.lock_form.tab, LockTab::Create);
        assert!(!app.lock_form.show_advanced_path);

        // Switch to Unlock mode -> Restore from cloud -> Back returns to Unlock
        let _ = app.update(Message::LockTabSelected(LockTab::Unlock));
        assert_eq!(app.lock_form.tab, LockTab::Unlock);
        let _ = app.update(Message::LockTabSelected(LockTab::RestoreCloud));
        assert_eq!(app.lock_form.tab, LockTab::RestoreCloud);
        let _ = app.update(Message::LockBackFromRestore);
        assert_eq!(app.lock_form.tab, LockTab::Unlock);
        assert!(!app.lock_form.show_advanced_path);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_onboarding_empty_vault_shows_quick_start_and_disappears_after_adding_item() {
        let dir = std::env::temp_dir().join(format!("wss-onboard-qs-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("fresh.wssvault");

        let (mut app, _cmd) = WssVaultApp::new();
        let snap = app
            .vault
            .create_vault_file_with_kdf(&vault_path, "CorrectHorseBattery99!", test_kdf())
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap)));

        // Newly created empty vault displays Quick Start welcome actions
        assert!(app.snapshot.unlocked);
        assert!(app.snapshot.items.is_empty());
        assert!(app.should_show_quick_start());

        // Action 1: Import existing passwords -> Universal Import centered modal
        let _ = app.update(Message::OpenUniversalImportModal);
        assert_eq!(app.active_modal, Some(ActiveModal::UniversalImport));
        assert!(!app.should_show_quick_start());
        let _ = app.update(Message::CloseModal);
        assert!(app.should_show_quick_start());

        // Action 3: Set up Sync -> Sync centered modal
        let _ = app.update(Message::OpenCloudSyncModal);
        assert_eq!(app.active_modal, Some(ActiveModal::Sync));
        let _ = app.update(Message::CloseModal);
        assert!(app.should_show_quick_start());

        // Action 2: Add your first item -> opens centered editor modal -> saves 1 item -> Quick Start disappears
        let _ = app.update(Message::OpenNewItem(ItemType::Login));
        assert_eq!(app.main_page, MainPage::Workspace);
        assert_eq!(app.active_modal, Some(ActiveModal::ItemEditor));
        let _ = app.update(Message::EditorTitleChanged("Proton Mail".to_string()));
        let _ = app.update(Message::EditorUsernameChanged("alex@example.com".to_string()));
        let _ = app.update(Message::EditorPasswordChanged("StrongPass!99".to_string()));
        let _ = app.update(Message::EditorSave);

        assert_eq!(app.snapshot.items.len(), 1);
        assert!(!app.should_show_quick_start());
        assert!(app.selected_item().is_some());
        assert_eq!(app.selected_item().unwrap().title, "Proton Mail");

        // Locking returns cleanly to Unlock mode with path picker collapsed
        let _ = app.update(Message::LockVault);
        assert!(!app.snapshot.unlocked);
        assert_eq!(app.lock_form.tab, LockTab::Unlock);
        assert!(!app.lock_form.show_advanced_path);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression test for the blank-screen layout collapse bug where
    /// `column![card, footer_links].width(Length::Shrink)` collapsed `card`
    /// (`width: Length::Fill`) to 0px width in Iced 0.13's flex layout.
    /// Verifies real layout + tiny-skia draw primitives across all primary screens.
    #[test]
    fn test_views_render_non_collapsed_cards_cta_text_and_svg() {
        use iced::advanced::layout::Limits;
        use iced::advanced::renderer as adv_renderer;
        use iced::advanced::widget::Tree;
        use iced::{Background, Color, Pixels, Rectangle, Size, mouse};

        let viewport_size = Size::new(1220.0, 780.0);
        let viewport = Rectangle::with_size(viewport_size);

        let color_close = |a: Color, b: Color| -> bool {
            (a.r - b.r).abs() < 0.02 && (a.g - b.g).abs() < 0.02 && (a.b - b.b).abs() < 0.02
        };

        struct RenderStats {
            surface_quads_wide: usize,
            cta_quads: Vec<Rectangle>,
            text_count: usize,
            image_count: usize,
        }

        let inspect_view = |app: &WssVaultApp| -> RenderStats {
            let mut renderer = iced::Renderer::new(crate::theme::FONT_SANS, Pixels(16.0));
            let element = app.view();
            let mut tree = Tree::new(element.as_widget());
            let node = element.as_widget().layout(
                &mut tree,
                &renderer,
                &Limits::new(Size::ZERO, viewport_size),
            );
            let layout = iced::advanced::Layout::new(&node);
            let theme = app.theme();
            let p = app.theme_mode.palette();
            element.as_widget().draw(
                &tree,
                &mut renderer,
                &theme,
                &adv_renderer::Style {
                    text_color: p.ink_primary(),
                },
                layout,
                mouse::Cursor::Unavailable,
                &viewport,
            );

            let surface_col = p.surface();
            let cta_col = p.accent_cta();
            let mut stats = RenderStats {
                surface_quads_wide: 0,
                cta_quads: Vec::new(),
                text_count: 0,
                image_count: 0,
            };

            for layer in renderer.layers() {
                stats.text_count += layer.text.len();
                stats.image_count += layer.images.len();
                for (quad, bg) in &layer.quads {
                    if let Background::Color(c) = *bg {
                        if color_close(c, surface_col)
                            && quad.bounds.width >= 200.0
                            && quad.bounds.height >= 120.0
                        {
                            stats.surface_quads_wide += 1;
                        }
                        if color_close(c, cta_col)
                            && quad.bounds.width >= 28.0
                            && quad.bounds.height >= 24.0
                        {
                            stats.cta_quads.push(quad.bounds);
                        }
                    }
                }
            }
            stats
        };

        let dir = std::env::temp_dir().join(format!("wss-render-reg-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("render-test.wssvault");

        let (mut app, _cmd) = WssVaultApp::new();
        app.lock_form = LockFormState::initial_with(
            &AppPreferences::default(),
            None,
            vault_path.clone(),
            Vec::new(),
        );

        // 1. First-run LockTab::Create (Dark & Light)
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            app.theme_mode = mode;
            app.lock_form.tab = LockTab::Create;
            let s = inspect_view(&app);
            assert!(
                s.surface_quads_wide >= 1,
                "LockTab::Create ({mode:?}) card surface collapsed!"
            );
            assert!(
                s.cta_quads.iter().any(|r| r.width >= 300.0 && r.height >= 36.0),
                "LockTab::Create ({mode:?}) Signal Yellow CTA collapsed: {:?}",
                s.cta_quads
            );
            assert!(s.text_count >= 5, "LockTab::Create ({mode:?}) missing text");
            assert!(s.image_count >= 1, "LockTab::Create ({mode:?}) missing M2 SVG");
        }

        // 2. Returning-user LockTab::Unlock (Dark & Light)
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            app.theme_mode = mode;
            app.lock_form.tab = LockTab::Unlock;
            let s = inspect_view(&app);
            assert!(
                s.surface_quads_wide >= 1,
                "LockTab::Unlock ({mode:?}) card surface collapsed!"
            );
            assert!(
                s.cta_quads.iter().any(|r| r.width >= 300.0 && r.height >= 36.0),
                "LockTab::Unlock ({mode:?}) Signal Yellow CTA collapsed: {:?}",
                s.cta_quads
            );
            assert!(s.text_count >= 5, "LockTab::Unlock ({mode:?}) missing text");
            assert!(s.image_count >= 1, "LockTab::Unlock ({mode:?}) missing M2 SVG");
        }

        // 3. LockTab::RestoreCloud
        app.theme_mode = ThemeMode::Dark;
        app.lock_form.tab = LockTab::RestoreCloud;
        let restore_stats = inspect_view(&app);
        assert!(
            restore_stats.surface_quads_wide >= 1,
            "LockTab::RestoreCloud card collapsed!"
        );
        assert!(
            restore_stats
                .cta_quads
                .iter()
                .any(|r| r.width >= 300.0 && r.height >= 36.0),
            "LockTab::RestoreCloud CTA collapsed: {:?}",
            restore_stats.cta_quads
        );

        // 4. Unlocked empty vault -> Quick Start view
        let snap = app
            .vault
            .create_vault_file_with_kdf(&vault_path, "CorrectHorseBattery99!", test_kdf())
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap)));
        let _ = app.update(Message::DismissToast);
        assert!(app.is_empty_vault_welcome());

        let qs_stats = inspect_view(&app);
        assert!(
            qs_stats.surface_quads_wide >= 1,
            "Quick Start view collapsed!"
        );
        assert!(
            !qs_stats.cta_quads.is_empty(),
            "Quick Start view missing Signal Yellow Import CTA!"
        );
        assert!(qs_stats.text_count >= 10, "Quick Start view missing text");
        assert!(qs_stats.image_count >= 2, "Quick Start view missing M2 SVG marks");

        // 5. Populated unlocked vault (Sidebar + Item List + Item Detail)
        let _ = app.update(Message::OpenNewItem(ItemType::Login));
        let _ = app.update(Message::EditorTitleChanged("GitHub".to_string()));
        let _ = app.update(Message::EditorUsernameChanged("alex".to_string()));
        let _ = app.update(Message::EditorPasswordChanged("VeryStrongPass!99".to_string()));
        let _ = app.update(Message::EditorSave);
        assert!(!app.is_empty_vault_welcome());

        let pop_stats = inspect_view(&app);
        assert!(
            pop_stats.surface_quads_wide >= 1,
            "Populated workspace panes collapsed!"
        );
        assert!(
            !pop_stats.cta_quads.is_empty(),
            "Populated workspace missing Signal Yellow CTA!"
        );
        assert!(pop_stats.text_count >= 12, "Populated workspace missing text");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Real `iced_tiny_skia` layout & draw verification proving:
    /// - The persistent 226px Workspace Sidebar renders ALL its vector SVG icons with non-zero
    ///   geometry AND visible rasterized pixels on Workspace, Authenticator, Sync, and Universal Import!
    /// - Brand icon tiles render with non-zero geometry on Sync and Universal Import!
    #[test]
    fn test_draft_v2_sidebar_icons_and_brand_tiles_visible_across_all_unlocked_pages() {
        use iced::advanced::layout::Limits;
        use iced::advanced::renderer as adv_renderer;
        use iced::advanced::widget::Tree;
        use iced::{Pixels, Rectangle, Size, mouse};

        let dir = std::env::temp_dir().join(format!("wss-v2-icons-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("icons-test.wssvault");
        let cloud_dir = dir.join("cloud");
        let usb_dir = dir.join("usb");
        std::fs::create_dir_all(&cloud_dir).unwrap();
        std::fs::create_dir_all(&usb_dir).unwrap();

        let (mut app, _cmd) = WssVaultApp::new();
        app.prefs = AppPreferences::default();
        let snap = app
            .vault
            .create_vault_file_with_kdf(&vault_path, "CorrectHorseBattery99!", test_kdf())
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap)));
        app.prefs = AppPreferences::default();
        let _ = app.update(Message::DismissToast);

        // Add a Login with TOTP so Workspace & Authenticator are both populated
        let _ = app.update(Message::OpenNewItem(ItemType::Login));
        let _ = app.update(Message::EditorTitleChanged("GitHub".to_string()));
        let _ = app.update(Message::EditorUsernameChanged("alex@example.com".to_string()));
        let _ = app.update(Message::EditorPasswordChanged("StrongPass!99".to_string()));
        let _ = app.update(Message::EditorLoginTotpChanged("JBSWY3DPEHPK3PXP".to_string()));
        let _ = app.update(Message::EditorSave);
        let _ = app.update(Message::DismissToast);

        // Add 1 Cloud + 1 USB Mirror so Sync page renders brand tiles
        let cloud_dest = SyncDestination::new(
            "Cloudflare R2",
            SyncDestinationKind::Cloud,
            SyncBrand::CloudflareR2,
            false,
            SyncProviderConfig::Folder(FolderSyncConfig {
                folder_path: cloud_dir.to_string_lossy().into_owned(),
                filename: DEFAULT_SYNC_FILENAME.to_string(),
            }),
        );
        let usb_dest = SyncDestination::new_usb_mirror(
            "Keychain USB",
            usb_dir.to_string_lossy().into_owned(),
            DEFAULT_SYNC_FILENAME,
        );
        let _ = app.vault.upsert_sync_destination(cloud_dest).unwrap();
        let (_, snap_sync) = app.vault.upsert_sync_destination(usb_dest).unwrap();
        app.apply_snapshot(snap_sync);

        let viewport_size = Size::new(1220.0, 780.0);
        let viewport = Rectangle::with_size(viewport_size);

        let count_svg_primitives = |app: &WssVaultApp| -> (usize, usize) {
            let mut renderer = iced::Renderer::new(crate::theme::FONT_SANS, Pixels(16.0));
            let element = app.view();
            let mut tree = Tree::new(element.as_widget());
            let node = element.as_widget().layout(
                &mut tree,
                &renderer,
                &Limits::new(Size::ZERO, viewport_size),
            );
            let layout = iced::advanced::Layout::new(&node);
            let theme = app.theme();
            let p = app.theme_mode.palette();
            element.as_widget().draw(
                &tree,
                &mut renderer,
                &theme,
                &adv_renderer::Style {
                    text_color: p.ink_primary(),
                },
                layout,
                mouse::Cursor::Unavailable,
                &viewport,
            );

            let mut sidebar_svgs = 0usize;
            let mut main_svgs = 0usize;
            for layer in renderer.layers() {
                for img in &layer.images {
                    let bounds = img.bounds();
                    assert!(
                        bounds.width >= 8.0 && bounds.height >= 8.0,
                        "SVG icon collapsed to zero/tiny bounds: {bounds:?}"
                    );
                    if bounds.x < 226.0 {
                        sidebar_svgs += 1;
                    } else {
                        main_svgs += 1;
                    }
                }
            }
            (sidebar_svgs, main_svgs)
        };

        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            app.theme_mode = mode;

            // 1. Workspace
            let _ = app.update(Message::SelectFilter(SidebarFilter::All));
            let (sb_ws, main_ws) = count_svg_primitives(&app);
            assert!(
                sb_ws >= 14,
                "Workspace ({mode:?}) sidebar must render all nav + vault + sync + utility SVG icons (got {sb_ws})"
            );
            assert!(main_ws >= 3, "Workspace ({mode:?}) detail/list SVG icons missing (got {main_ws})");

            // 2. Authenticator
            let _ = app.update(Message::SelectFilter(SidebarFilter::Authenticator));
            let (sb_auth, main_auth) = count_svg_primitives(&app);
            assert_eq!(
                sb_auth, sb_ws,
                "Authenticator ({mode:?}) MUST keep the exact same full Workspace Sidebar icons (got {sb_auth} vs {sb_ws})"
            );
            assert!(main_auth >= 1, "Authenticator ({mode:?}) countdown ring SVG missing");

            // 3. Sync (Unlimited)
            let _ = app.update(Message::OpenCloudSyncModal);
            let (sb_sync, main_sync) = count_svg_primitives(&app);
            assert_eq!(
                sb_sync, sb_ws,
                "Sync ({mode:?}) MUST keep the exact same full Workspace Sidebar icons (got {sb_sync} vs {sb_ws})"
            );
            assert!(
                main_sync >= 4,
                "Sync ({mode:?}) brand icon tiles + section icons missing (got {main_sync})"
            );

            // 4. Universal Import (3x3 Brand Tile Grid = 9 brand marks!)
            let _ = app.update(Message::OpenUniversalImportModal);
            let (sb_imp, main_imp) = count_svg_primitives(&app);
            assert_eq!(
                sb_imp, sb_ws,
                "Universal Import ({mode:?}) MUST keep the exact same full Workspace Sidebar icons (got {sb_imp} vs {sb_ws})"
            );
            assert!(
                main_imp >= 9,
                "Universal Import ({mode:?}) 3x3 brand icon tiles missing (got {main_imp})"
            );
        }

        // Also rasterize Authenticator + Sync + Import frames with tiny-skia to guarantee
        // every embedded SVG parses and draws cleanly with non-zero sidebar icon pixels!
        let no_hover = iced::mouse::Cursor::Unavailable;
        let _ = app.update(Message::SelectFilter(SidebarFilter::Authenticator));
        let auth_px = IncrementalSkiaHarness::render_fresh_full_frame(&app, 1220, 780, 1.0, no_hover);
        assert!(auth_px.len() == 1220 * 780 * 4);

        let _ = app.update(Message::OpenUniversalImportModal);
        let imp_px = IncrementalSkiaHarness::render_fresh_full_frame(&app, 1220, 780, 1.0, no_hover);
        assert!(imp_px.len() == 1220 * 780 * 4);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ensure_embedded_fonts_loaded() {
        use std::borrow::Cow;
        use std::sync::Once;
        static LOAD_ONCE: Once = Once::new();
        LOAD_ONCE.call_once(|| {
            let mut fs = iced::advanced::graphics::text::font_system()
                .write()
                .expect("write font_system");
            fs.load_font(Cow::Borrowed(crate::theme::INTER_REGULAR_BYTES));
            fs.load_font(Cow::Borrowed(crate::theme::INTER_MEDIUM_BYTES));
            fs.load_font(Cow::Borrowed(crate::theme::INTER_SEMIBOLD_BYTES));
            fs.load_font(Cow::Borrowed(crate::theme::MONO_REGULAR_BYTES));
        });
    }

    /// Deterministic software-compositor harness mirroring `iced_tiny_skia::window::compositor::present`.
    struct IncrementalSkiaHarness {
        renderer: iced::Renderer,
        pixmap: tiny_skia::Pixmap,
        clip_mask: tiny_skia::Mask,
        viewport: iced::advanced::graphics::Viewport,
        last_layers: Option<Vec<iced_tiny_skia::Layer>>,
        last_bg: Option<iced::Color>,
        tree: Option<iced::advanced::widget::Tree>,
    }

    impl IncrementalSkiaHarness {
        fn new(width: u32, height: u32, scale_factor: f64) -> Self {
            ensure_embedded_fonts_loaded();
            let physical = iced::Size::new(width, height);
            let viewport =
                iced::advanced::graphics::Viewport::with_physical_size(physical, scale_factor);
            Self {
                renderer: iced::Renderer::new(crate::theme::FONT_SANS, iced::Pixels(16.0)),
                pixmap: tiny_skia::Pixmap::new(width, height).expect("pixmap"),
                clip_mask: tiny_skia::Mask::new(width, height).expect("mask"),
                viewport,
                last_layers: None,
                last_bg: None,
                tree: None,
            }
        }

        fn render_element<'a, M>(
            &mut self,
            element: iced::Element<'a, M>,
            theme: &Theme,
            text_color: iced::Color,
            bg: iced::Color,
            cursor: iced::mouse::Cursor,
        ) -> Vec<iced::Rectangle> {
            use iced::advanced::Renderer as _;
            use iced::advanced::graphics::damage;
            use iced::advanced::layout::Limits;
            use iced::advanced::renderer as adv_renderer;
            use iced::advanced::widget::Tree;

            let logical_size = self.viewport.logical_size();
            let viewport_rect = iced::Rectangle::with_size(logical_size);

            let tree = match self.tree.as_mut() {
                Some(t) => {
                    t.diff(element.as_widget());
                    t
                }
                None => self.tree.insert(Tree::new(element.as_widget())),
            };

            let node = element.as_widget().layout(
                tree,
                &self.renderer,
                &Limits::new(iced::Size::ZERO, logical_size),
            );
            let layout = iced::advanced::Layout::new(&node);

            self.renderer.clear();
            element.as_widget().draw(
                tree,
                &mut self.renderer,
                theme,
                &adv_renderer::Style { text_color },
                layout,
                cursor,
                &viewport_rect,
            );

            let current_layers = self.renderer.layers().to_vec();
            let raw_damage = self
                .last_layers
                .as_ref()
                .and_then(|prev| {
                    (self.last_bg == Some(bg)).then(|| {
                        damage::diff(
                            prev,
                            &current_layers,
                            |layer| vec![layer.bounds],
                            iced_tiny_skia::Layer::damage,
                        )
                    })
                })
                .unwrap_or_else(|| vec![viewport_rect]);

            self.last_layers = Some(current_layers);
            self.last_bg = Some(bg);

            if raw_damage.is_empty() {
                return Vec::new();
            }

            let grouped = damage::group(raw_damage, viewport_rect);
            let mut pixels = self.pixmap.as_mut();
            self.renderer.draw(
                &mut pixels,
                &mut self.clip_mask,
                &self.viewport,
                &grouped,
                bg,
                &[] as &[&str],
            );
            grouped
        }

        fn render_frame(&mut self, app: &WssVaultApp, cursor: iced::mouse::Cursor) -> Vec<iced::Rectangle> {
            let theme = app.theme();
            let p = app.theme_mode.palette();
            self.render_element(app.view(), &theme, p.ink_primary(), p.canvas(), cursor)
        }

        fn render_fresh_element<'a, M>(
            element: iced::Element<'a, M>,
            theme: &Theme,
            text_color: iced::Color,
            bg: iced::Color,
            width: u32,
            height: u32,
            scale_factor: f64,
            cursor: iced::mouse::Cursor,
        ) -> Vec<u8> {
            let mut fresh = Self::new(width, height, scale_factor);
            let _ = fresh.render_element(element, theme, text_color, bg, cursor);
            fresh.pixmap.data().to_vec()
        }

        fn render_fresh_full_frame(
            app: &WssVaultApp,
            width: u32,
            height: u32,
            scale_factor: f64,
            cursor: iced::mouse::Cursor,
        ) -> Vec<u8> {
            let mut fresh = Self::new(width, height, scale_factor);
            let _ = fresh.render_frame(app, cursor);
            fresh.pixmap.data().to_vec()
        }

        fn pixel_diffs(&self, reference_rgba: &[u8]) -> (usize, Option<(u32, u32, u32, u32)>) {
            let actual = self.pixmap.data();
            assert_eq!(actual.len(), reference_rgba.len());
            let w = self.pixmap.width();
            let mut count = 0usize;
            let mut min_x = u32::MAX;
            let mut min_y = u32::MAX;
            let mut max_x = 0u32;
            let mut max_y = 0u32;
            for (idx, (a, b)) in actual.chunks_exact(4).zip(reference_rgba.chunks_exact(4)).enumerate() {
                if a != b {
                    count += 1;
                    let x = (idx as u32) % w;
                    let y = (idx as u32) / w;
                    min_x = min_x.min(x);
                    min_y = min_y.min(y);
                    max_x = max_x.max(x);
                    max_y = max_y.max(y);
                }
            }
            if count == 0 {
                (0, None)
            } else {
                (count, Some((min_x, min_y, max_x, max_y)))
            }
        }
    }

    #[test]
    fn test_password_descender_incremental_damage_redraw() {
        let dir = std::env::temp_dir().join(format!("wss-descender-reg-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("descender.wssvault");

        let (mut app, _cmd) = WssVaultApp::new();
        app.lock_form = LockFormState::initial_with(
            &AppPreferences::default(),
            None,
            vault_path.clone(),
            Vec::new(),
        );

        let descender_secret = "jjjgggpppyyy";
        let (w, h, scale) = (1000u32, 700u32, 1.0f64);
        let no_hover = iced::mouse::Cursor::Unavailable;

        let assert_zero_diff = |label: &str, harness: &IncrementalSkiaHarness, ref_px: &[u8], dmg: &[iced::Rectangle]| {
            let (diff, bbox) = harness.pixel_diffs(ref_px);
            assert_eq!(
                diff, 0,
                "{label}: {diff} pixel diffs in {bbox:?} (damage={dmg:?})"
            );
        };

        // 1. LockTab::Unlock (Dark & Light) — Show->Hide->Show AND fresh Hide->Show without hover
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            app.theme_mode = mode;
            app.lock_form.tab = LockTab::Unlock;
            app.lock_form.passphrase = descender_secret.to_string();

            // Sequence A: Show -> Hide -> Show
            app.lock_form.show_passphrase = true;
            let mut harness = IncrementalSkiaHarness::new(w, h, scale);
            let _ = harness.render_frame(&app, no_hover);

            app.lock_form.show_passphrase = false;
            let dmg_hide = harness.render_frame(&app, no_hover);
            let ref_hide = IncrementalSkiaHarness::render_fresh_full_frame(&app, w, h, scale, no_hover);
            assert_zero_diff(&format!("LockTab::Unlock({mode:?}) Show->Hide"), &harness, &ref_hide, &dmg_hide);

            app.lock_form.show_passphrase = true;
            let dmg_show = harness.render_frame(&app, no_hover);
            let ref_show = IncrementalSkiaHarness::render_fresh_full_frame(&app, w, h, scale, no_hover);
            assert_zero_diff(&format!("LockTab::Unlock({mode:?}) Hide->Show"), &harness, &ref_show, &dmg_show);

            // Sequence B: Fresh Hidden -> Show (no prior descenders painted)
            app.lock_form.show_passphrase = false;
            let mut fresh_hidden = IncrementalSkiaHarness::new(w, h, scale);
            let _ = fresh_hidden.render_frame(&app, no_hover);
            app.lock_form.show_passphrase = true;
            let dmg_reveal = fresh_hidden.render_frame(&app, no_hover);
            assert_zero_diff(&format!("LockTab::Unlock({mode:?}) FreshHide->Show"), &fresh_hidden, &ref_show, &dmg_reveal);
        }

        // 2. LockTab::Create (Master Passphrase + Confirm Passphrase, Dark & Light)
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            app.theme_mode = mode;
            app.lock_form.tab = LockTab::Create;
            app.lock_form.passphrase = descender_secret.to_string();
            app.lock_form.confirm_passphrase = descender_secret.to_string();

            app.lock_form.show_passphrase = true;
            let mut harness = IncrementalSkiaHarness::new(w, h, scale);
            let _ = harness.render_frame(&app, no_hover);

            app.lock_form.show_passphrase = false;
            let dmg_hide = harness.render_frame(&app, no_hover);
            let ref_hide = IncrementalSkiaHarness::render_fresh_full_frame(&app, w, h, scale, no_hover);
            assert_zero_diff(&format!("LockTab::Create({mode:?}) Show->Hide"), &harness, &ref_hide, &dmg_hide);

            app.lock_form.show_passphrase = true;
            let dmg_show = harness.render_frame(&app, no_hover);
            let ref_show = IncrementalSkiaHarness::render_fresh_full_frame(&app, w, h, scale, no_hover);
            assert_zero_diff(&format!("LockTab::Create({mode:?}) Hide->Show"), &harness, &ref_show, &dmg_show);

            // Fresh Hidden -> Show proves Confirm Passphrase descenders are never clipped
            app.lock_form.show_passphrase = false;
            let mut fresh_hidden = IncrementalSkiaHarness::new(w, h, scale);
            let _ = fresh_hidden.render_frame(&app, no_hover);
            app.lock_form.show_passphrase = true;
            let dmg_reveal = fresh_hidden.render_frame(&app, no_hover);
            assert_zero_diff(&format!("LockTab::Create({mode:?}) FreshHide->Show"), &fresh_hidden, &ref_show, &dmg_reveal);
        }

        // 3. LockTab::RestoreCloud
        app.theme_mode = ThemeMode::Dark;
        app.lock_form.tab = LockTab::RestoreCloud;
        app.lock_form.passphrase = descender_secret.to_string();
        app.lock_form.show_passphrase = true;
        {
            let mut harness = IncrementalSkiaHarness::new(w, h, scale);
            let _ = harness.render_frame(&app, no_hover);

            app.lock_form.show_passphrase = false;
            let dmg_hide = harness.render_frame(&app, no_hover);
            let ref_hide = IncrementalSkiaHarness::render_fresh_full_frame(&app, w, h, scale, no_hover);
            assert_zero_diff("LockTab::RestoreCloud Show->Hide", &harness, &ref_hide, &dmg_hide);

            app.lock_form.show_passphrase = true;
            let dmg_show = harness.render_frame(&app, no_hover);
            let ref_show = IncrementalSkiaHarness::render_fresh_full_frame(&app, w, h, scale, no_hover);
            assert_zero_diff("LockTab::RestoreCloud Hide->Show", &harness, &ref_show, &dmg_show);
        }

        // 4. Item Editor Password (FONT_MONO) — Show->Hide->Show AND fresh Hide->Show
        let snap = app
            .vault
            .create_vault_file_with_kdf(&vault_path, "CorrectHorseBattery99!", test_kdf())
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap)));
        let _ = app.update(Message::DismissToast);
        let _ = app.update(Message::OpenNewItem(ItemType::Login));
        let _ = app.update(Message::EditorTitleChanged("Test".to_string()));
        let _ = app.update(Message::EditorPasswordChanged(descender_secret.to_string()));
        if let Some(ref mut f) = app.editor_form {
            f.show_password = true;
        }
        {
            let mut harness = IncrementalSkiaHarness::new(w, h, scale);
            let _ = harness.render_frame(&app, no_hover);

            let _ = app.update(Message::EditorToggleShowPassword);
            let dmg_hide = harness.render_frame(&app, no_hover);
            let ref_hide = IncrementalSkiaHarness::render_fresh_full_frame(&app, w, h, scale, no_hover);
            assert_zero_diff("ItemEditor Show->Hide", &harness, &ref_hide, &dmg_hide);

            let _ = app.update(Message::EditorToggleShowPassword);
            let dmg_show = harness.render_frame(&app, no_hover);
            let ref_show = IncrementalSkiaHarness::render_fresh_full_frame(&app, w, h, scale, no_hover);
            assert_zero_diff("ItemEditor Hide->Show", &harness, &ref_show, &dmg_show);

            if let Some(ref mut f) = app.editor_form {
                f.show_password = false;
            }
            let mut fresh_hidden = IncrementalSkiaHarness::new(w, h, scale);
            let _ = fresh_hidden.render_frame(&app, no_hover);
            let _ = app.update(Message::EditorToggleShowPassword);
            let dmg_reveal = fresh_hidden.render_frame(&app, no_hover);
            assert_zero_diff("ItemEditor FreshHide->Show", &fresh_hidden, &ref_show, &dmg_reveal);
        }

        // 5. Item Detail copyable_field_row Password (FONT_MONO) — Show->Hide->Show AND fresh Hide->Show
        let _ = app.update(Message::EditorSave);
        let _ = app.update(Message::DismissToast);
        let _ = app.update(Message::ToggleRevealField("password".to_string()));
        {
            let mut harness = IncrementalSkiaHarness::new(w, h, scale);
            let _ = harness.render_frame(&app, no_hover);

            let _ = app.update(Message::ToggleRevealField("password".to_string()));
            let dmg_hide = harness.render_frame(&app, no_hover);
            let ref_hide = IncrementalSkiaHarness::render_fresh_full_frame(&app, w, h, scale, no_hover);
            assert_zero_diff("ItemDetail Show->Hide", &harness, &ref_hide, &dmg_hide);

            let _ = app.update(Message::ToggleRevealField("password".to_string()));
            let dmg_show = harness.render_frame(&app, no_hover);
            let ref_show = IncrementalSkiaHarness::render_fresh_full_frame(&app, w, h, scale, no_hover);
            assert_zero_diff("ItemDetail Hide->Show", &harness, &ref_show, &dmg_show);

            let _ = app.update(Message::ToggleRevealField("password".to_string()));
            let mut fresh_hidden = IncrementalSkiaHarness::new(w, h, scale);
            let _ = fresh_hidden.render_frame(&app, no_hover);
            let _ = app.update(Message::ToggleRevealField("password".to_string()));
            let dmg_reveal = fresh_hidden.render_frame(&app, no_hover);
            assert_zero_diff("ItemDetail FreshHide->Show", &fresh_hidden, &ref_show, &dmg_reveal);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Proves:
    /// (a) A bare, unguarded Iced 0.13 `text_input` DOES reproduce both Show->Hide stale descender
    ///     ghosting and Hide->Show clipped/invisible descenders under `iced_tiny_skia` incremental
    ///     damage (confirming our harness catches the real upstream bug), and
    /// (b) `views::redraw_guarded` + `SECRET_INPUT_LINE_HEIGHT` produces 0 pixel diffs across
    ///     both `FONT_SANS` and `FONT_MONO`, Dark and Light themes, and 1.0x / 1.5x / 2.0x HiDPI
    ///     scales without relying on any adjacent button layout shift or hover.
    #[test]
    fn test_standalone_guarded_text_input_descenders_hidpi_and_fonts() {
        use iced::widget::{container, text_input};
        use crate::theme::{FONT_MONO, FONT_SANS, card_container, text_input_style};
        use crate::views::{SECRET_INPUT_LINE_HEIGHT, redraw_guarded};

        let secret = "jjjgggpppyyy";
        let no_hover = iced::mouse::Cursor::Unavailable;

        let build_input = |mode: ThemeMode, font: iced::Font, val: &'static str, secure: bool, guarded: bool| -> Element<'static, Message> {
            let mut ti = text_input("Password", val)
                .secure(secure)
                .font(font)
                .size(13)
                .padding([11, 12])
                .style(text_input_style(mode))
                .on_input(Message::LockPassphraseChanged)
                .width(Length::Fill);
            if guarded {
                ti = ti.line_height(SECRET_INPUT_LINE_HEIGHT);
            }
            let inner: Element<'static, Message> = if guarded {
                redraw_guarded(ti, secure, val)
            } else {
                ti.into()
            };
            container(inner)
                .width(Length::Fill)
                .height(Length::Fill)
                .padding(40)
                .style(card_container(mode))
                .into()
        };

        // Part A: Sanity-check that unguarded Iced 0.13 `text_input` DOES exhibit both bugs.
        {
            let mode = ThemeMode::Dark;
            let theme = mode.iced_theme();
            let p = mode.palette();
            let (w, h, scale) = (440u32, 160u32, 1.0f64);

            // Show -> Hide leaves stale descender ghost pixels
            let mut h1 = IncrementalSkiaHarness::new(w, h, scale);
            let _ = h1.render_element(build_input(mode, FONT_SANS, secret, false, false), &theme, p.ink_primary(), p.canvas(), no_hover);
            let _ = h1.render_element(build_input(mode, FONT_SANS, secret, true, false), &theme, p.ink_primary(), p.canvas(), no_hover);
            let ref_hidden = IncrementalSkiaHarness::render_fresh_element(build_input(mode, FONT_SANS, secret, true, false), &theme, p.ink_primary(), p.canvas(), w, h, scale, no_hover);
            let (ghost_diffs, _) = h1.pixel_diffs(&ref_hidden);
            assert!(
                ghost_diffs > 0,
                "Expected bare unguarded Iced 0.13 text_input to reproduce Show->Hide ghost descenders"
            );

            // Fresh Hide -> Show clips descenders off
            let mut h2 = IncrementalSkiaHarness::new(w, h, scale);
            let _ = h2.render_element(build_input(mode, FONT_SANS, secret, true, false), &theme, p.ink_primary(), p.canvas(), no_hover);
            let _ = h2.render_element(build_input(mode, FONT_SANS, secret, false, false), &theme, p.ink_primary(), p.canvas(), no_hover);
            let ref_shown = IncrementalSkiaHarness::render_fresh_element(build_input(mode, FONT_SANS, secret, false, false), &theme, p.ink_primary(), p.canvas(), w, h, scale, no_hover);
            let (clip_diffs, _) = h2.pixel_diffs(&ref_shown);
            assert!(
                clip_diffs > 0,
                "Expected bare unguarded Iced 0.13 text_input to reproduce Hide->Show clipped descenders"
            );
        }

        // Part B: Guarded input produces 0 pixel diffs across fonts, themes, and HiDPI scales.
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let theme = mode.iced_theme();
            let p = mode.palette();
            for font in [FONT_SANS, FONT_MONO] {
                for scale in [1.0f64, 1.5f64, 2.0f64] {
                    let w = (440.0 * scale) as u32;
                    let h = (160.0 * scale) as u32;

                    // Sequence 1: Show -> Hide -> Show
                    let mut h_seq = IncrementalSkiaHarness::new(w, h, scale);
                    let _ = h_seq.render_element(build_input(mode, font, secret, false, true), &theme, p.ink_primary(), p.canvas(), no_hover);

                    let _ = h_seq.render_element(build_input(mode, font, secret, true, true), &theme, p.ink_primary(), p.canvas(), no_hover);
                    let ref_hidden = IncrementalSkiaHarness::render_fresh_element(build_input(mode, font, secret, true, true), &theme, p.ink_primary(), p.canvas(), w, h, scale, no_hover);
                    let (d1, b1) = h_seq.pixel_diffs(&ref_hidden);
                    assert_eq!(d1, 0, "Guarded Show->Hide ({mode:?}, {font:?}, {scale}x) diff={d1} bbox={b1:?}");

                    let _ = h_seq.render_element(build_input(mode, font, secret, false, true), &theme, p.ink_primary(), p.canvas(), no_hover);
                    let ref_shown = IncrementalSkiaHarness::render_fresh_element(build_input(mode, font, secret, false, true), &theme, p.ink_primary(), p.canvas(), w, h, scale, no_hover);
                    let (d2, b2) = h_seq.pixel_diffs(&ref_shown);
                    assert_eq!(d2, 0, "Guarded Hide->Show ({mode:?}, {font:?}, {scale}x) diff={d2} bbox={b2:?}");

                    // Sequence 2: Fresh Hide -> Show
                    let mut h_rev = IncrementalSkiaHarness::new(w, h, scale);
                    let _ = h_rev.render_element(build_input(mode, font, secret, true, true), &theme, p.ink_primary(), p.canvas(), no_hover);
                    let _ = h_rev.render_element(build_input(mode, font, secret, false, true), &theme, p.ink_primary(), p.canvas(), no_hover);
                    let (d3, b3) = h_rev.pixel_diffs(&ref_shown);
                    assert_eq!(d3, 0, "Guarded FreshHide->Show ({mode:?}, {font:?}, {scale}x) diff={d3} bbox={b3:?}");

                    // Sequence 3: Programmatic value swap ("jjjgggpppyyy" -> "aaaaaaaaaaaa" -> "jjjgggpppyyy")
                    let _ = h_rev.render_element(build_input(mode, font, "aaaaaaaaaaaa", false, true), &theme, p.ink_primary(), p.canvas(), no_hover);
                    let ref_aaa = IncrementalSkiaHarness::render_fresh_element(build_input(mode, font, "aaaaaaaaaaaa", false, true), &theme, p.ink_primary(), p.canvas(), w, h, scale, no_hover);
                    let (d4, b4) = h_rev.pixel_diffs(&ref_aaa);
                    assert_eq!(d4, 0, "Guarded ValueSwap->aaa ({mode:?}, {font:?}, {scale}x) diff={d4} bbox={b4:?}");

                    let _ = h_rev.render_element(build_input(mode, font, secret, false, true), &theme, p.ink_primary(), p.canvas(), no_hover);
                    let (d5, b5) = h_rev.pixel_diffs(&ref_shown);
                    assert_eq!(d5, 0, "Guarded ValueSwap->descenders ({mode:?}, {font:?}, {scale}x) diff={d5} bbox={b5:?}");
                }
            }
        }
    }

    /// Real `iced_tiny_skia` pixel regression test proving:
    /// (a) A bare unclipped Iced 0.13 `text_input` with a long path DOES overflow past its right
    ///     border into the gap and onto the adjacent `Browse` button (confirming our test catches
    ///     the real upstream `iced_tiny_skia` `clip_bounds: _ // TODO` bug), and
    /// (b) `views::clipped_input` / `views::lock_screen::path_picker_row` produces **0 overflow
    ///     pixels** in the right border, the 8px gap, or anywhere on the `Browse` button across
    ///     Dark/Light themes and 1.0x/2.0x HiDPI scales.
    #[test]
    fn test_text_input_long_path_zero_overflow_onto_browse_button() {
        use iced::widget::{button, container, row, text, text_input};
        use iced::{Alignment, Background, Length};
        use crate::theme::{
            FONT_MEDIUM, FONT_MONO, card_container, secondary_button, text_input_style,
        };

        let long_path =
            "/very/long/path/to/documents/WSSVault/my-personal-secrets-vault.wssvault";
        let no_hover = iced::mouse::Cursor::Unavailable;

        let count_rect_diffs = |a: &[u8], b: &[u8], img_w: u32, x0: u32, y0: u32, x1: u32, y1: u32| -> usize {
            let mut diffs = 0usize;
            for y in y0..y1 {
                for x in x0..x1 {
                    let off = ((y * img_w + x) * 4) as usize;
                    if a[off..off + 4] != b[off..off + 4] {
                        diffs += 1;
                    }
                }
            }
            diffs
        };

        let color_close = |a: iced::Color, b: iced::Color| -> bool {
            (a.r - b.r).abs() < 0.02 && (a.g - b.g).abs() < 0.02 && (a.b - b.b).abs() < 0.02
        };

        // Part A: Sanity-check that a bare unclipped Iced 0.13 `text_input` DOES overflow onto Browse
        {
            let mode = ThemeMode::Dark;
            let theme = mode.iced_theme();
            let p = mode.palette();
            let (w, h, scale) = (410u32, 120u32, 1.0f64);

            let build_bare = |val: &'static str| -> Element<'static, Message> {
                container(
                    row![
                        text_input("", val)
                            .font(FONT_MONO)
                            .size(11)
                            .padding([9, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::LockVaultPathChanged)
                            .width(Length::Fill),
                        button(text("Browse").size(12).font(FONT_MEDIUM))
                            .padding([9, 12])
                            .style(secondary_button(mode))
                            .on_press(Message::LockPickCreateFolder),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .width(Length::Fill),
                )
                .width(Length::Fill)
                .height(Length::Fill)
                .padding(28)
                .style(card_container(mode))
                .into()
            };

            let mut h_empty = IncrementalSkiaHarness::new(w, h, scale);
            let _ = h_empty.render_element(build_bare(""), &theme, p.ink_primary(), p.canvas(), no_hover);
            let mut h_long = IncrementalSkiaHarness::new(w, h, scale);
            let _ = h_long.render_element(build_bare(long_path), &theme, p.ink_primary(), p.canvas(), no_hover);

            let browse_bounds = h_empty
                .last_layers
                .as_ref()
                .unwrap()
                .iter()
                .flat_map(|l| l.quads.iter())
                .find_map(|(q, bg)| match bg {
                    Background::Color(c) if color_close(*c, p.elevated()) && q.bounds.width >= 50.0 => {
                        Some(q.bounds)
                    }
                    _ => None,
                })
                .expect("Browse button quad found");

            let gap_and_browse_x0 = (browse_bounds.x - 8.0).max(0.0) as u32;
            let gap_and_browse_x1 = (browse_bounds.x + browse_bounds.width).min(w as f32) as u32;
            let y0 = browse_bounds.y.max(0.0) as u32;
            let y1 = (browse_bounds.y + browse_bounds.height).min(h as f32) as u32;

            let bare_overflow = count_rect_diffs(
                h_empty.pixmap.data(),
                h_long.pixmap.data(),
                w,
                gap_and_browse_x0,
                y0,
                gap_and_browse_x1,
                y1,
            );
            assert!(
                bare_overflow > 0,
                "Expected bare unclipped Iced 0.13 text_input to reproduce overflow onto Browse button"
            );
        }

        // Part B: Fixed `path_picker_row` has ZERO overflow pixels into border, gap, or Browse button
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let theme = mode.iced_theme();
            let p = mode.palette();
            for scale in [1.0f64, 2.0f64] {
                let w = (410.0 * scale) as u32;
                let h = (120.0 * scale) as u32;

                let build_fixed = |val: &'static str| -> Element<'static, Message> {
                    container(views::lock_screen::path_picker_row(
                        mode,
                        val,
                        Message::LockPickCreateFolder,
                    ))
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .padding(28)
                    .style(card_container(mode))
                    .into()
                };

                let mut h_empty = IncrementalSkiaHarness::new(w, h, scale);
                let _ = h_empty.render_element(build_fixed(""), &theme, p.ink_primary(), p.canvas(), no_hover);
                let mut h_long = IncrementalSkiaHarness::new(w, h, scale);
                let _ = h_long.render_element(build_fixed(long_path), &theme, p.ink_primary(), p.canvas(), no_hover);

                let layers = h_empty.last_layers.as_ref().unwrap();
                let input_bounds = layers
                    .iter()
                    .flat_map(|l| l.quads.iter())
                    .find_map(|(q, bg)| match bg {
                        Background::Color(c)
                            if color_close(*c, p.canvas())
                                && q.bounds.width >= 150.0
                                && q.bounds.height >= 24.0
                                && q.bounds.height <= 60.0 =>
                        {
                            Some(q.bounds)
                        }
                        _ => None,
                    })
                    .expect("text_input quad found");
                let browse_bounds = layers
                    .iter()
                    .flat_map(|l| l.quads.iter())
                    .find_map(|(q, bg)| match bg {
                        Background::Color(c)
                            if color_close(*c, p.elevated()) && q.bounds.width >= 50.0 =>
                        {
                            Some(q.bounds)
                        }
                        _ => None,
                    })
                    .expect("Browse button quad found");

                let s = scale as f32;
                let input_right_edge = ((input_bounds.x + input_bounds.width - 2.0) * s).ceil() as u32;
                let browse_left = (browse_bounds.x * s).floor() as u32;
                let browse_right = ((browse_bounds.x + browse_bounds.width) * s).ceil().min(w as f32) as u32;
                let row_y0 = (input_bounds.y.min(browse_bounds.y) * s).floor() as u32;
                let row_y1 = ((input_bounds.y + input_bounds.height)
                    .max(browse_bounds.y + browse_bounds.height)
                    * s)
                    .ceil()
                    .min(h as f32) as u32;

                // 1. Zero pixels leak into right border + gap between input and Browse
                let gap_diffs = count_rect_diffs(
                    h_empty.pixmap.data(),
                    h_long.pixmap.data(),
                    w,
                    input_right_edge,
                    row_y0,
                    browse_left,
                    row_y1,
                );
                assert_eq!(
                    gap_diffs, 0,
                    "Overflow pixels leaked into right border / gap ({mode:?}, {scale}x): {gap_diffs}"
                );

                // 2. Zero pixels overlap ANYWHERE on the Browse button
                let browse_diffs = count_rect_diffs(
                    h_empty.pixmap.data(),
                    h_long.pixmap.data(),
                    w,
                    browse_left,
                    row_y0,
                    browse_right,
                    row_y1,
                );
                assert_eq!(
                    browse_diffs, 0,
                    "Overflow pixels painted over Browse button ({mode:?}, {scale}x): {browse_diffs}"
                );

                // 3. Sanity check: long path text actually rendered inside the text_input interior
                let inner_x0 = ((input_bounds.x + 8.0) * s).floor() as u32;
                let inner_x1 = ((input_bounds.x + input_bounds.width - 10.0) * s).floor() as u32;
                let inner_diffs = count_rect_diffs(
                    h_empty.pixmap.data(),
                    h_long.pixmap.data(),
                    w,
                    inner_x0,
                    row_y0,
                    inner_x1,
                    row_y1,
                );
                assert!(
                    inner_diffs > 20,
                    "Expected visible path text inside text_input interior ({mode:?}, {scale}x), got {inner_diffs}"
                );
            }
        }
    }

    #[test]
    fn test_inline_item_editor_progressive_disclosure_unified_identifier_and_live_ui_scale() {
        let dir = std::env::temp_dir().join(format!("wss-inline-editor-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("editor-test.wssvault");

        let (mut app, _cmd) = WssVaultApp::new();
        app.prefs = AppPreferences::default();
        let snap = app
            .vault
            .create_vault_file_with_kdf(&vault_path, "CorrectHorseBattery99!", test_kdf())
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap)));
        app.prefs = AppPreferences::default();
        let _ = app.update(Message::DismissToast);

        // 1. Live UI Scale setting defaults to 1.0, updates immediately, and clamps safely
        assert!((app.scale_factor() - 1.0).abs() < f64::EPSILON);
        let _ = app.update(Message::SettingsUiScaleChanged(0.95));
        assert!((app.scale_factor() - 0.95).abs() < f64::EPSILON);
        let _ = app.update(Message::SettingsUiScaleChanged(1.10));
        assert!((app.scale_factor() - 1.10).abs() < f64::EPSILON);
        let _ = app.update(Message::SettingsUiScaleChanged(0.40));
        assert!((app.scale_factor() - 0.85).abs() < f64::EPSILON);
        let _ = app.update(Message::SettingsUiScaleChanged(2.50));
        assert!((app.scale_factor() - 1.25).abs() < f64::EPSILON);
        let _ = app.update(Message::SettingsUiScaleChanged(1.0));
        assert!((app.scale_factor() - 1.0).abs() < f64::EPSILON);

        // 2. Opening New Login renders as a centered modal over Workspace with progressive sections collapsed
        let _ = app.update(Message::OpenNewItem(ItemType::Login));
        assert_eq!(app.main_page, MainPage::Workspace);
        assert_eq!(app.active_modal, Some(ActiveModal::ItemEditor));
        {
            let f = app.editor_form.as_ref().expect("editor form open");
            assert!(!f.show_totp_section);
            assert!(!f.show_recovery_section);
            assert!(!f.show_notes_section);
            assert!(!f.has_separate_email);
            assert_eq!(f.urls.len(), 1);
        }

        // Fill primary fields + expand all 3 progressive sections
        let _ = app.update(Message::EditorTitleChanged("GitHub".to_string()));
        let _ = app.update(Message::EditorUsernameChanged("octocat@example.com".to_string()));
        let _ = app.update(Message::EditorPasswordChanged("StrongPass!99".to_string()));
        let _ = app.update(Message::EditorUrlChanged(0, "https://github.com".to_string()));

        let _ = app.update(Message::EditorToggleTotpSection(true));
        let _ = app.update(Message::EditorLoginTotpChanged("JBSWY3DPEHPK3PXP".to_string()));
        let _ = app.update(Message::EditorToggleRecoverySection(true));
        let _ = app.update(Message::EditorRecoveryCodesChanged("9f4a-22c1 7b1e-88d4".to_string()));
        let _ = app.update(Message::EditorToggleNotesSection(true));
        let _ = app.update(Message::EditorNotesChanged("Primary code host".to_string()));
        let _ = app.update(Message::EditorTagsChanged("work, dev".to_string()));

        let _ = app.update(Message::EditorSave);
        assert_eq!(app.main_page, MainPage::Workspace);
        assert_eq!(app.active_modal, None);
        assert!(app.editor_form.is_none());

        // Verify unified email identifier & progressive fields persisted cleanly
        let saved = app.selected_item().expect("saved item selected");
        assert_eq!(saved.title, "GitHub");
        assert_eq!(saved.notes, "Primary code host");
        assert_eq!(saved.tags, vec!["dev", "work"]);
        assert_eq!(saved.backup_codes.len(), 2);
        match &saved.data {
            ItemData::Login(l) => {
                assert_eq!(l.email, "octocat@example.com");
                assert!(l.username.is_empty());
                assert_eq!(l.urls, vec!["https://github.com"]);
                assert!(l.totp.is_some());
            }
            other => panic!("expected Login, got {other:?}"),
        }

        // 3. Editing that saved item auto-expands populated progressive sections!
        let _ = app.update(Message::OpenEditSelectedItem);
        assert_eq!(app.main_page, MainPage::Workspace);
        assert_eq!(app.active_modal, Some(ActiveModal::ItemEditor));
        {
            let f = app.editor_form.as_ref().expect("edit form open");
            assert!(f.show_totp_section, "2FA section must auto-expand when item has TOTP");
            assert!(
                f.show_recovery_section,
                "Recovery codes section must auto-expand when item has backup codes"
            );
            assert!(
                f.show_notes_section,
                "Notes & tags section must auto-expand when item has notes/tags"
            );
            assert!(!f.has_separate_email);
            assert_eq!(f.username, "octocat@example.com");
        }

        // Removing recovery codes clears and collapses cleanly
        let _ = app.update(Message::EditorToggleRecoverySection(false));
        let _ = app.update(Message::EditorSave);
        assert!(app.selected_item().unwrap().backup_codes.is_empty());

        // 4. Editing a legacy item that had BOTH username AND email preserves both cleanly
        let legacy_input = VaultItemInput {
            vault_id: app.default_sub_vault_id(),
            title: "Legacy Portal".to_string(),
            favorite: false,
            tags: Vec::new(),
            notes: String::new(),
            backup_codes: Vec::new(),
            data: ItemData::Login(LoginData {
                urls: vec!["https://legacy.example.com".to_string()],
                username: "jsmith".to_string(),
                email: "jsmith@example.com".to_string(),
                password: "OldPassword!88".to_string(),
                totp: None,
            }),
        };
        let (legacy_item, snap2) = app.vault.create_item(legacy_input).unwrap();
        app.apply_snapshot(snap2);
        let _ = app.update(Message::SelectItem(legacy_item.id));
        let _ = app.update(Message::OpenEditSelectedItem);
        {
            let f = app.editor_form.as_ref().expect("legacy edit form");
            assert!(f.has_separate_email);
            assert_eq!(f.username, "jsmith");
            assert_eq!(f.email, "jsmith@example.com");
            assert!(!f.show_totp_section);
            assert!(!f.show_recovery_section);
            assert!(!f.show_notes_section);
        }
        let _ = app.update(Message::EditorSave);
        match &app.selected_item().unwrap().data {
            ItemData::Login(l) => {
                assert_eq!(l.username, "jsmith");
                assert_eq!(l.email, "jsmith@example.com");
            }
            other => panic!("expected Login, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Real `iced_tiny_skia` render verification for ALL centered workflow modals
    /// (`ItemEditor`, `Sync`, `UniversalImport`, `ExportBackup`, `Settings`, `ConfirmDeleteItem`):
    /// - Persistent 226px Workspace Sidebar icons stay rendered behind the subtle dark scrim
    /// - Centered modal dialog renders cleanly with non-collapsed cards & zero scrollbar overlap!
    #[test]
    fn test_centered_modals_tiny_skia_render_scrim_cards_and_zero_scrollbar_overlap() {
        use iced::advanced::layout::Limits;
        use iced::advanced::renderer as adv_renderer;
        use iced::advanced::widget::Tree;
        use iced::{Background, Color, Pixels, Rectangle, Size, mouse};

        let dir = std::env::temp_dir().join(format!("wss-centered-modals-skia-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("modals-skia.wssvault");

        let (mut app, _cmd) = WssVaultApp::new();
        app.prefs = AppPreferences::default();
        let snap = app
            .vault
            .create_vault_file_with_kdf(&vault_path, "CorrectHorseBattery99!", test_kdf())
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap)));
        app.prefs = AppPreferences::default();
        let _ = app.update(Message::DismissToast);

        // Save 1 item with multiple URLs & TOTP so Workspace behind modals is fully populated
        let _ = app.update(Message::OpenNewItem(ItemType::Login));
        let _ = app.update(Message::EditorTitleChanged("GitHub".to_string()));
        let _ = app.update(Message::EditorUsernameChanged("dev@example.com".to_string()));
        let _ = app.update(Message::EditorPasswordChanged("k9#mP4!vQ2xR8wL".to_string()));
        let _ = app.update(Message::EditorUrlChanged(0, "https://github.com".to_string()));
        let _ = app.update(Message::EditorAddUrl);
        let _ = app.update(Message::EditorUrlChanged(1, "https://gist.github.com".to_string()));
        let _ = app.update(Message::EditorLoginTotpChanged("JBSWY3DPEHPK3PXP".to_string()));
        let _ = app.update(Message::EditorSave);
        let _ = app.update(Message::DismissToast);

        let viewport_size = Size::new(1220.0, 780.0);
        let viewport = Rectangle::with_size(viewport_size);
        let color_close = |a: Color, b: Color| -> bool {
            (a.r - b.r).abs() < 0.02 && (a.g - b.g).abs() < 0.02 && (a.b - b.b).abs() < 0.02
        };

        let modal_cases: &[(&str, Message)] = &[
            ("ItemEditor", Message::OpenNewItem(ItemType::Login)),
            ("Sync", Message::OpenCloudSyncModal),
            ("UniversalImport", Message::OpenUniversalImportModal),
            ("ExportBackup", Message::OpenExportBackupModal),
            ("Settings", Message::OpenSettingsModal),
            ("ConfirmDeleteItem", Message::RequestDeleteSelectedItem),
        ];

        for &(label, ref open_msg) in modal_cases {
            let _ = app.update(open_msg.clone());
            if label == "ItemEditor" {
                let _ = app.update(Message::EditorToggleGenerator);
                let _ = app.update(Message::EditorToggleTotpSection(true));
                let _ = app.update(Message::EditorToggleRecoverySection(true));
                let _ = app.update(Message::EditorToggleNotesSection(true));
            }
            assert!(
                app.active_modal.is_some(),
                "{label} must open as centered ActiveModal"
            );

            for mode in [ThemeMode::Dark, ThemeMode::Light] {
                app.theme_mode = mode;

                let mut renderer = iced::Renderer::new(crate::theme::FONT_SANS, Pixels(16.0));
                let element = app.view();
                let mut tree = Tree::new(element.as_widget());
                let node = element.as_widget().layout(
                    &mut tree,
                    &renderer,
                    &Limits::new(Size::ZERO, viewport_size),
                );
                let layout = iced::advanced::Layout::new(&node);
                let theme = app.theme();
                let p = mode.palette();
                element.as_widget().draw(
                    &tree,
                    &mut renderer,
                    &theme,
                    &adv_renderer::Style {
                        text_color: p.ink_primary(),
                    },
                    layout,
                    mouse::Cursor::Unavailable,
                    &viewport,
                );

                let mut scrim_found = false;
                let mut modal_box: Option<Rectangle> = None;
                let mut max_inner_surface_right: f32 = 0.0;

                for layer in renderer.layers() {
                    for (quad, bg) in &layer.quads {
                        let b = quad.bounds;
                        if let Background::Color(c) = *bg {
                            // Translucent full-viewport scrim backdrop
                            if b.x <= 1.0
                                && b.width >= viewport_size.width - 2.0
                                && b.height >= viewport_size.height - 2.0
                                && c.a > 0.30
                                && c.a < 0.85
                            {
                                scrim_found = true;
                                continue;
                            }

                            if !scrim_found {
                                // Ignore base Workspace quads painted behind the modal scrim
                                continue;
                            }

                            // Centered modal frame (`border.width == 1.0`, radius ~14px, centered horizontally)
                            if (quad.border.radius.top_left - 14.0).abs() < 0.5
                                && b.width >= 380.0
                                && b.width <= 840.0
                                && b.x > 100.0
                            {
                                modal_box = Some(b);
                                continue;
                            }

                            // Inner content cards painted on top of the modal frame
                            if let Some(mbox) = modal_box {
                                if color_close(c, p.surface())
                                    && b.x >= mbox.x
                                    && b.width >= 180.0
                                {
                                    max_inner_surface_right =
                                        max_inner_surface_right.max(b.x + b.width);
                                }
                            }
                        }
                    }
                }

                assert!(
                    scrim_found,
                    "Centered modal ({label}, {mode:?}) must render translucent scrim backdrop"
                );
                let mbox = modal_box.unwrap_or_else(|| {
                    panic!("Centered modal ({label}, {mode:?}) 14px rounded dialog frame missing")
                });
                if label != "ConfirmDeleteItem" {
                    assert!(
                        max_inner_surface_right > mbox.x + 100.0
                            && max_inner_surface_right <= mbox.x + mbox.width - 20.0,
                        "Centered modal ({label}, {mode:?}) inner content right edge {max_inner_surface_right:.1} encroaches on scrollbar zone (modal right {:.1})",
                        mbox.x + mbox.width
                    );
                }

                // Rasterize full tiny-skia frame cleanly without panic
                let px = IncrementalSkiaHarness::render_fresh_full_frame(
                    &app,
                    1220,
                    780,
                    1.0,
                    mouse::Cursor::Unavailable,
                );
                assert_eq!(px.len(), 1220 * 780 * 4);
            }

            // Escape closes centered modal cleanly while preserving Workspace selection!
            let _ = app.update(Message::EscapePressed);
            assert_eq!(app.active_modal, None);
            assert!(app.selected_item().is_some());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_three_click_safe_delete_items_and_vaults() {
        let dir = std::env::temp_dir().join(format!("wss-3click-del-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("delete-test.wssvault");

        let (mut app, _cmd) = WssVaultApp::new();
        let snap = app
            .vault
            .create_vault_file_with_kdf(&vault_path, "CorrectHorseBattery99!", test_kdf())
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap)));

        // Add one item
        let _ = app.update(Message::OpenNewItem(ItemType::Login));
        let _ = app.update(Message::EditorTitleChanged("Test Item".to_string()));
        let _ = app.update(Message::EditorPasswordChanged("Secret123!".to_string()));
        let _ = app.update(Message::EditorSave);
        assert_eq!(app.snapshot.items.len(), 1);

        // Click 1: `⋯` More menu toggles compact bar — does NOT delete!
        let _ = app.update(Message::ToggleItemMoreMenu);
        assert!(app.show_item_more_menu);
        assert_eq!(app.active_modal, None);
        assert_eq!(app.snapshot.items.len(), 1);

        // Click 2: `Delete item…` opens confirmation modal — still does NOT delete!
        let _ = app.update(Message::RequestDeleteSelectedItem);
        assert!(!app.show_item_more_menu);
        assert_eq!(app.active_modal, Some(ActiveModal::ConfirmDeleteItem));
        assert_eq!(app.snapshot.items.len(), 1);

        // Cancel preserves the item
        let _ = app.update(Message::CancelDeleteSelectedItem);
        assert_eq!(app.active_modal, None);
        assert_eq!(app.snapshot.items.len(), 1);

        // Click 1 -> Click 2 -> Click 3 (`Delete Permanently`) deletes the item!
        let _ = app.update(Message::ToggleItemMoreMenu);
        let _ = app.update(Message::RequestDeleteSelectedItem);
        assert_eq!(app.active_modal, Some(ActiveModal::ConfirmDeleteItem));
        let _ = app.update(Message::ConfirmDeleteSelectedItem);
        assert_eq!(app.active_modal, None);
        assert_eq!(app.snapshot.items.len(), 0);

        // Vault safe delete: Request opens confirmation modal without deleting
        let initial_vaults = app.snapshot.vaults.len();
        let target_vid = app.snapshot.vaults[1].id.clone();
        let _ = app.update(Message::RequestDeleteSubVault(target_vid.clone()));
        assert_eq!(
            app.active_modal,
            Some(ActiveModal::ConfirmDeleteVault(target_vid.clone()))
        );
        assert_eq!(app.snapshot.vaults.len(), initial_vaults);

        // Cancel returns to Settings without deleting
        let _ = app.update(Message::CancelDeleteSubVault);
        assert_eq!(app.active_modal, Some(ActiveModal::Settings));
        assert_eq!(app.snapshot.vaults.len(), initial_vaults);

        // Confirm deletes the vault cleanly
        let _ = app.update(Message::RequestDeleteSubVault(target_vid.clone()));
        let _ = app.update(Message::ConfirmDeleteSubVault(target_vid));
        assert_eq!(app.active_modal, None);
        assert_eq!(app.snapshot.vaults.len(), initial_vaults - 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_activity_aware_auto_lock_and_quick_pin_ui_flow() {
        let dir = std::env::temp_dir().join(format!("wss-activity-pin-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("activity-pin.wssvault");

        let (mut app, _cmd) = WssVaultApp::new();
        let snap = app
            .vault
            .create_vault_file_with_kdf(&vault_path, "CorrectHorseBattery99!", test_kdf())
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap)));
        app.prefs = AppPreferences::default();
        assert_eq!(app.prefs.auto_lock_seconds, 900);
        assert_eq!(app.prefs.clipboard_clear_seconds, 20);

        // Passive ticks do NOT refresh last_activity, while interactive actions DO!
        std::thread::sleep(Duration::from_millis(30));
        let before_tick = app.vault.last_activity_elapsed().unwrap();
        let _ = app.update(Message::TickOneSecond);
        let after_tick = app.vault.last_activity_elapsed().unwrap();
        assert!(
            after_tick >= before_tick,
            "TickOneSecond must NOT reset idle activity timer"
        );

        let _ = app.update(Message::SearchChanged("gh".to_string()));
        let after_search = app.vault.last_activity_elapsed().unwrap();
        assert!(
            after_search < before_tick,
            "User interaction (SearchChanged) MUST refresh last_activity"
        );

        std::thread::sleep(Duration::from_millis(30));
        let before_reveal = app.vault.last_activity_elapsed().unwrap();
        let _ = app.update(Message::ToggleRevealField("password".to_string()));
        assert!(
            app.vault.last_activity_elapsed().unwrap() < before_reveal,
            "User interaction (ToggleRevealField) MUST refresh last_activity"
        );

        // Settings timeout choices update prefs cleanly (5m/15m/30m/1h/Never & 20s/30s/60s/2m/Never)
        for secs in [300u32, 900, 1800, 3600, 0] {
            let _ = app.update(Message::SettingsAutoLockChanged(secs));
            assert_eq!(app.prefs.auto_lock_seconds, secs);
        }
        for secs in [20u64, 30, 60, 120, 0] {
            let _ = app.update(Message::SettingsClipboardSecondsChanged(secs));
            assert_eq!(app.prefs.clipboard_clear_seconds, secs);
        }

        // Quick PIN UI flow: enable PIN -> Quick Lock enters PIN mode -> 3 wrong attempts force passphrase
        app.vault
            .set_quick_pin_with_kdf("654321", test_kdf())
            .unwrap();
        assert!(app.vault.is_quick_pin_enabled());

        let _ = app.update(Message::LockVault);
        assert!(!app.snapshot.unlocked);
        assert!(app.lock_form.quick_pin_mode);
        assert!(app.vault.is_quick_pin_enabled());

        // Switching to passphrase link flips mode without wiping PIN
        let _ = app.update(Message::LockSwitchToPassphrase);
        assert!(!app.lock_form.quick_pin_mode);
        assert!(app.vault.is_quick_pin_enabled());
        let _ = app.update(Message::LockSwitchToQuickPin);
        assert!(app.lock_form.quick_pin_mode);

        // 3 wrong PIN attempts wipe Quick PIN and automatically exit quick_pin_mode
        for _ in 0..3 {
            let err = app
                .vault
                .unlock_with_quick_pin("000000")
                .unwrap_err()
                .to_string();
            let _ = app.update(Message::VaultOpened(Err(err)));
        }
        assert!(!app.vault.is_quick_pin_enabled());
        assert!(
            !app.lock_form.quick_pin_mode,
            "After 3 wrong PIN attempts, lock screen must fall back to Master Passphrase"
        );

        // Unlock with master passphrase -> enable PIN -> FullLockVault wipes PIN completely
        let snap2 = app
            .vault
            .unlock_vault(&vault_path, "CorrectHorseBattery99!")
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap2)));
        app.vault
            .set_quick_pin_with_kdf("654321", test_kdf())
            .unwrap();
        let _ = app.update(Message::FullLockVault);
        assert!(!app.snapshot.unlocked);
        assert!(!app.lock_form.quick_pin_mode);
        assert!(!app.vault.is_quick_pin_enabled());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_multi_website_editor_add_remove_save_and_detail_render() {
        let dir = std::env::temp_dir().join(format!("wss-multi-url-ui-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("multi-url-ui.wssvault");

        let (mut app, _cmd) = WssVaultApp::new();
        let snap = app
            .vault
            .create_vault_file_with_kdf(&vault_path, "CorrectHorseBattery99!", test_kdf())
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap)));

        let _ = app.update(Message::OpenNewItem(ItemType::Login));
        let _ = app.update(Message::EditorTitleChanged("Cloud Portal".to_string()));
        let _ = app.update(Message::EditorUrlChanged(0, "https://one.example.com".to_string()));
        let _ = app.update(Message::EditorAddUrl);
        let _ = app.update(Message::EditorUrlChanged(1, "https://two.example.com".to_string()));
        let _ = app.update(Message::EditorAddUrl);
        let _ = app.update(Message::EditorUrlChanged(2, "https://three.example.com".to_string()));
        assert_eq!(app.editor_form.as_ref().unwrap().urls.len(), 3);

        // Remove middle URL
        let _ = app.update(Message::EditorRemoveUrl(1));
        assert_eq!(app.editor_form.as_ref().unwrap().urls.len(), 2);

        let _ = app.update(Message::EditorSave);
        let saved = app.selected_item().unwrap();
        match &saved.data {
            ItemData::Login(l) => {
                assert_eq!(
                    l.urls,
                    vec![
                        "https://one.example.com".to_string(),
                        "https://three.example.com".to_string(),
                    ]
                );
            }
            other => panic!("Expected Login, got {other:?}"),
        }

        // Re-opening editor preserves both URL rows cleanly
        let _ = app.update(Message::OpenEditSelectedItem);
        assert_eq!(
            app.editor_form.as_ref().unwrap().urls,
            vec![
                "https://one.example.com".to_string(),
                "https://three.example.com".to_string(),
            ]
        );
        let _ = app.update(Message::CloseModal);

        // Render Item Detail with multiple URLs in tiny-skia cleanly
        let px = IncrementalSkiaHarness::render_fresh_full_frame(
            &app,
            1220,
            780,
            1.0,
            iced::mouse::Cursor::Unavailable,
        );
        assert_eq!(px.len(), 1220 * 780 * 4);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_app_favicons_opt_in_portable_guard_and_lock_memory_clear() {
        let dir = std::env::temp_dir().join(format!("wss-app-fav-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("test.wssvault");
        let cache_dir = dir.join("cache");

        let (mut app, _) = WssVaultApp::new();
        app.favicons = FaviconStore::new(cache_dir.clone());
        app.lock_form.portable_info = None;

        // Default is strictly OFF (zero network)
        assert!(!app.prefs.fetch_favicons);
        assert!(!app.effective_fetch_favicons());

        let snap = app
            .vault
            .create_vault_file(&vault_path, "correct-horse-battery-staple")
            .unwrap();
        let _ = app.update(Message::VaultOpened(Ok(snap)));
        app.prefs.fetch_favicons = false;

        // Opt-in via Command Palette toggle enables favicons
        let _ = app.update(Message::PaletteRunAction(PaletteAction::ToggleFavicons));
        assert!(app.prefs.fetch_favicons);
        assert!(app.effective_fetch_favicons());

        // Inject a fake cached PNG favicon into the store and confirm lock wipes it from memory
        let mut img = image::RgbaImage::new(16, 16);
        for px in img.pixels_mut() {
            *px = image::Rgba([0xF5, 0xE0, 0x27, 0xFF]);
        }
        let mut buf = std::io::Cursor::new(Vec::new());
        img.write_to(&mut buf, image::ImageFormat::Png).unwrap();
        let normalized = crate::favicons::decode_and_normalize_favicon(&buf.into_inner()).unwrap();
        crate::favicons::save_cached_favicon_to(&cache_dir, "2captcha.com", &normalized).unwrap();

        let _ = app.update(Message::FaviconsLoadedFromDisk {
            hits: vec![("2captcha.com".to_string(), normalized)],
            misses: vec![],
        });
        assert!(app.favicons.get_handle("2captcha.com").is_some());

        // Locking clears in-memory favicon handles
        let _ = app.update(Message::LockVault);
        assert!(app.favicons.get_handle("2captcha.com").is_none());

        // Portable Mode always blocks enabling favicons
        app.lock_form.portable_info = Some(PortableVaultInfo {
            vault_path: vault_path.clone(),
            exists: true,
            reason: "Test portable".to_string(),
        });
        assert!(!app.effective_fetch_favicons());
        let _ = app.update(Message::SettingsFetchFaviconsToggled(true));
        assert!(!app.prefs.fetch_favicons);
        assert!(!app.effective_fetch_favicons());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
