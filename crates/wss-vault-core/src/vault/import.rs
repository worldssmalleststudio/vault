use std::collections::{BTreeSet, HashMap};
use std::io::{Cursor, Read};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use keepass::db::{Entry as KdbxEntry, Group as KdbxGroup, Value as KdbxValue};
use keepass::error::{DatabaseIntegrityError, DatabaseKeyError, DatabaseOpenError};
use keepass::{Database as KdbxDatabase, DatabaseKey};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use url::Url;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::VaultError;
use crate::otp::parse_any_otp_payload;
use crate::otp::rfc::{decode_base32_secret, OtpAlgorithm, OtpConfig, OtpType};
use crate::otp::uri::normalize_secret;
use crate::vault::models::{
    AuthenticatorData, BackupCode, BankCardData, CustomField, EncryptedAttachment, ItemData,
    ItemType, LoginData, SecureNoteData, SubVault, VaultDocument, VaultItem, MAX_ATTACHMENT_BYTES,
};

/// Curated Direction 1 non-purple palette colors for newly created source vaults.
const IMPORT_VAULT_COLORS: &[&str] = &[
    "#E8CE00", "#2E9E6B", "#3B82A6", "#D96B43", "#C49A45", "#6E7A85",
];

// ============================================================================
// PUBLIC TYPES
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImportFormat {
    GoogleChromeCsv,
    ProtonPassJson,
    ProtonPassZip,
    ProtonPassCsv,
    BitwardenJson,
    BitwardenCsv,
    OnePassword1Pux,
    OnePasswordCsv,
    KeePassKdbx,
    KeePassXcCsv,
    ApplePasswordsCsv,
    FirefoxCsv,
    LastPassCsv,
    DashlaneCsv,
    NordPassCsv,
    AegisJson,
    TwoFasJson,
    EnteOtpAuthTxt,
    GenericCsv,
}

impl ImportFormat {
    pub fn display_name(self) -> &'static str {
        match self {
            ImportFormat::GoogleChromeCsv => "Google / Chrome / Edge / Brave CSV",
            ImportFormat::ProtonPassJson => "Proton Pass JSON",
            ImportFormat::ProtonPassZip => "Proton Pass ZIP",
            ImportFormat::ProtonPassCsv => "Proton Pass CSV",
            ImportFormat::BitwardenJson => "Bitwarden / Vaultwarden JSON",
            ImportFormat::BitwardenCsv => "Bitwarden / Vaultwarden CSV",
            ImportFormat::OnePassword1Pux => "1Password (.1pux)",
            ImportFormat::OnePasswordCsv => "1Password CSV",
            ImportFormat::KeePassKdbx => "KeePass / KeePassXC (.kdbx)",
            ImportFormat::KeePassXcCsv => "KeePassXC CSV",
            ImportFormat::ApplePasswordsCsv => "Apple Passwords / iCloud CSV",
            ImportFormat::FirefoxCsv => "Firefox Lockwise CSV",
            ImportFormat::LastPassCsv => "LastPass CSV",
            ImportFormat::DashlaneCsv => "Dashlane CSV",
            ImportFormat::NordPassCsv => "NordPass CSV",
            ImportFormat::AegisJson => "Aegis Authenticator JSON",
            ImportFormat::TwoFasJson => "2FAS Auth (.2fas)",
            ImportFormat::EnteOtpAuthTxt => "Ente Auth / otpauth:// TXT",
            ImportFormat::GenericCsv => "Generic CSV",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            ImportFormat::GoogleChromeCsv => "Google / Chrome",
            ImportFormat::ProtonPassJson => "Proton JSON",
            ImportFormat::ProtonPassZip => "Proton ZIP",
            ImportFormat::ProtonPassCsv => "Proton CSV",
            ImportFormat::BitwardenJson => "Bitwarden JSON",
            ImportFormat::BitwardenCsv => "Bitwarden CSV",
            ImportFormat::OnePassword1Pux => "1Password .1pux",
            ImportFormat::OnePasswordCsv => "1Password CSV",
            ImportFormat::KeePassKdbx => "KeePass .kdbx",
            ImportFormat::KeePassXcCsv => "KeePassXC CSV",
            ImportFormat::ApplePasswordsCsv => "Apple CSV",
            ImportFormat::FirefoxCsv => "Firefox CSV",
            ImportFormat::LastPassCsv => "LastPass CSV",
            ImportFormat::DashlaneCsv => "Dashlane CSV",
            ImportFormat::NordPassCsv => "NordPass CSV",
            ImportFormat::AegisJson => "Aegis JSON",
            ImportFormat::TwoFasJson => "2FAS JSON",
            ImportFormat::EnteOtpAuthTxt => "Ente / otpauth",
            ImportFormat::GenericCsv => "Generic CSV",
        }
    }

    pub fn all_formats() -> &'static [ImportFormat] {
        &[
            ImportFormat::GoogleChromeCsv,
            ImportFormat::ProtonPassJson,
            ImportFormat::ProtonPassZip,
            ImportFormat::ProtonPassCsv,
            ImportFormat::BitwardenJson,
            ImportFormat::BitwardenCsv,
            ImportFormat::OnePassword1Pux,
            ImportFormat::OnePasswordCsv,
            ImportFormat::KeePassKdbx,
            ImportFormat::KeePassXcCsv,
            ImportFormat::ApplePasswordsCsv,
            ImportFormat::FirefoxCsv,
            ImportFormat::LastPassCsv,
            ImportFormat::DashlaneCsv,
            ImportFormat::NordPassCsv,
            ImportFormat::AegisJson,
            ImportFormat::TwoFasJson,
            ImportFormat::EnteOtpAuthTxt,
            ImportFormat::GenericCsv,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DuplicatePolicy {
    #[default]
    Skip,
    Update,
    KeepBoth,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum VaultMapping {
    #[default]
    PreserveSourceVaults,
    SingleTargetVault(String),
}

#[derive(Debug, Clone, Default)]
pub struct ImportOptions {
    pub format_override: Option<ImportFormat>,
    pub passphrase: Option<Zeroizing<String>>,
    pub vault_mapping: VaultMapping,
    pub duplicate_policy: DuplicatePolicy,
}

#[derive(Debug, Clone)]
pub struct StagedImportItem {
    pub source_vault: Option<String>,
    pub title: String,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub notes: String,
    pub backup_codes: Vec<BackupCode>,
    pub attachments: Vec<EncryptedAttachment>,
    pub data: ItemData,
    pub updated_at: Option<String>,
}

impl Zeroize for StagedImportItem {
    fn zeroize(&mut self) {
        self.notes.zeroize();
        self.backup_codes.zeroize();
        self.attachments.zeroize();
        self.data.zeroize();
    }
}

#[derive(Debug, Clone)]
pub struct ImportPreview {
    pub format: ImportFormat,
    pub needs_passphrase: bool,
    pub items: Vec<StagedImportItem>,
    pub source_vaults: Vec<String>,
    pub login_count: usize,
    pub authenticator_count: usize,
    pub bank_card_count: usize,
    pub secure_note_count: usize,
    pub duplicate_count: usize,
    pub warnings: Vec<String>,
}

impl ImportPreview {
    pub fn total_items(&self) -> usize {
        self.items.len()
    }

    pub fn has_source_vaults(&self) -> bool {
        !self.source_vaults.is_empty()
    }

    pub fn empty_needs_passphrase(format: ImportFormat) -> Self {
        Self {
            format,
            needs_passphrase: true,
            items: Vec::new(),
            source_vaults: Vec::new(),
            login_count: 0,
            authenticator_count: 0,
            bank_card_count: 0,
            secure_note_count: 0,
            duplicate_count: 0,
            warnings: Vec::new(),
        }
    }

    fn from_staged(format: ImportFormat, items: Vec<StagedImportItem>, warnings: Vec<String>) -> Self {
        let mut login_count = 0usize;
        let mut authenticator_count = 0usize;
        let mut bank_card_count = 0usize;
        let mut secure_note_count = 0usize;
        let mut vault_set: BTreeSet<String> = BTreeSet::new();

        for item in &items {
            match item.data.item_type() {
                ItemType::Login => login_count += 1,
                ItemType::Authenticator => authenticator_count += 1,
                ItemType::BankCard => bank_card_count += 1,
                ItemType::SecureNote => secure_note_count += 1,
            }
            if let Some(ref v) = item.source_vault {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    vault_set.insert(trimmed.to_string());
                }
            }
        }

        Self {
            format,
            needs_passphrase: false,
            items,
            source_vaults: vault_set.into_iter().collect(),
            login_count,
            authenticator_count,
            bank_card_count,
            secure_note_count,
            duplicate_count: 0,
            warnings,
        }
    }
}

impl Zeroize for ImportPreview {
    fn zeroize(&mut self) {
        for item in &mut self.items {
            item.zeroize();
        }
        self.items.clear();
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub format: Option<ImportFormat>,
    pub imported_count: usize,
    pub updated_count: usize,
    pub skipped_duplicates: usize,
    pub vaults_created: usize,
    pub total_vaults_touched: usize,
    pub warnings: Vec<String>,
}

// ============================================================================
// FORMAT DETECTION
// ============================================================================

const KDBX_SIG1: [u8; 4] = [0x03, 0xD9, 0xA2, 0x9A];
const KDBX_SIG2_MODERN: [u8; 4] = [0x67, 0xFB, 0x4B, 0xB5];
const KDBX_SIG2_PRE: [u8; 4] = [0x66, 0xFB, 0x4B, 0xB5];
const KDBX_SIG2_KDB1: [u8; 4] = [0x65, 0xFB, 0x4B, 0xB5];

pub fn detect_format(filename: &str, bytes: &[u8]) -> Result<ImportFormat, VaultError> {
    if bytes.is_empty() {
        return Err(VaultError::Import("Import file is empty.".to_string()));
    }

    let lower_name = filename.trim().to_ascii_lowercase();

    // 1. KeePass KDBX binary magic
    if bytes.len() >= 8
        && bytes[0..4] == KDBX_SIG1
        && (bytes[4..8] == KDBX_SIG2_MODERN
            || bytes[4..8] == KDBX_SIG2_PRE
            || bytes[4..8] == KDBX_SIG2_KDB1)
    {
        return Ok(ImportFormat::KeePassKdbx);
    }
    if lower_name.ends_with(".kdbx") {
        return Ok(ImportFormat::KeePassKdbx);
    }

    // 2. ZIP archives (.1pux or Proton Pass .zip)
    if bytes.len() >= 4 && (&bytes[0..4] == b"PK\x03\x04" || &bytes[0..4] == b"PK\x05\x06") {
        if let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes)) {
            let mut has_export_data = false;
            let mut has_proton_data_json = false;
            for idx in 0..archive.len() {
                if let Ok(file) = archive.by_index(idx) {
                    let name = file.name().to_ascii_lowercase();
                    if name == "export.data" || name.ends_with("/export.data") {
                        has_export_data = true;
                    }
                    if name == "data.json" || name.ends_with("/data.json") {
                        has_proton_data_json = true;
                    }
                }
            }
            if has_export_data || lower_name.ends_with(".1pux") {
                return Ok(ImportFormat::OnePassword1Pux);
            }
            if has_proton_data_json {
                return Ok(ImportFormat::ProtonPassZip);
            }
        }
        if lower_name.ends_with(".1pux") {
            return Ok(ImportFormat::OnePassword1Pux);
        }
        return Err(VaultError::Import(
            "ZIP archive does not match Proton Pass (data.json) or 1Password (.1pux / export.data)."
                .to_string(),
        ));
    }

    // 3. UTF-8 text formats (strip leading UTF-8 BOM)
    let raw_text = std::str::from_utf8(bytes)
        .map_err(|_| VaultError::Import("File is neither a supported binary (.kdbx/.zip/.1pux) nor valid UTF-8 text.".to_string()))?;
    let text = strip_utf8_bom(raw_text).trim();
    if text.is_empty() {
        return Err(VaultError::Import("Import file contains no data.".to_string()));
    }

    // 3a. JSON formats
    if text.starts_with('{') || text.starts_with('[') {
        if let Ok(val) = serde_json::from_str::<JsonValue>(text) {
            if let Some(obj) = val.as_object() {
                if obj.get("vaults").map(|v| v.is_object()).unwrap_or(false) {
                    return Ok(ImportFormat::ProtonPassJson);
                }
                if obj.get("db").is_some()
                    && (obj.get("header").is_some()
                        || obj
                            .get("db")
                            .and_then(|d| d.get("entries"))
                            .map(|e| e.is_array())
                            .unwrap_or(false))
                {
                    return Ok(ImportFormat::AegisJson);
                }
                if obj.get("entries").map(|e| e.is_array()).unwrap_or(false)
                    && obj
                        .get("entries")
                        .and_then(|e| e.as_array())
                        .and_then(|arr| arr.first())
                        .and_then(|first| first.get("info"))
                        .is_some()
                {
                    return Ok(ImportFormat::AegisJson);
                }
                if obj.get("services").map(|s| s.is_array()).unwrap_or(false)
                    || obj.get("servicesEncrypted").is_some()
                    || lower_name.ends_with(".2fas")
                {
                    return Ok(ImportFormat::TwoFasJson);
                }
                if obj.get("items").map(|v| v.is_array()).unwrap_or(false)
                    || (obj.get("encrypted").is_some() && obj.get("folders").is_some())
                {
                    return Ok(ImportFormat::BitwardenJson);
                }
            }
        }
    }

    // 3b. Ente Auth / otpauth:// plain text lines
    let has_otpauth_line = text.lines().any(|line| {
        let l = line.trim();
        !l.is_empty()
            && !l.starts_with('#')
            && (l.to_ascii_lowercase().starts_with("otpauth://")
                || l.to_ascii_lowercase().starts_with("otpauth-migration://"))
    });
    if has_otpauth_line {
        // Ensure first non-comment line is otpauth (not a CSV whose row contains an otpauth URI)
        if let Some(first_line) = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')) {
            let fl = first_line.to_ascii_lowercase();
            if fl.starts_with("otpauth://") || fl.starts_with("otpauth-migration://") {
                return Ok(ImportFormat::EnteOtpAuthTxt);
            }
        }
    }

    // 3c. CSV header inspection
    if let Ok(headers) = read_csv_headers(text) {
        if let Some(fmt) = detect_csv_format(&headers) {
            return Ok(fmt);
        }
    }

    Err(VaultError::Import(
        "Could not automatically detect import format. Choose a format override or export a supported CSV, JSON, ZIP, .1pux, .kdbx, .2fas, or otpauth:// file."
            .to_string(),
    ))
}

fn read_csv_headers(text: &str) -> Result<Vec<String>, VaultError> {
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(text.as_bytes());
    let headers = rdr
        .headers()
        .map_err(|e| VaultError::Import(format!("Invalid CSV header row: {e}")))?;
    Ok(headers
        .iter()
        .map(|h| strip_utf8_bom(h).trim().to_ascii_lowercase())
        .collect())
}

fn detect_csv_format(headers: &[String]) -> Option<ImportFormat> {
    if headers.len() < 2 {
        return None;
    }
    let has = |col: &str| headers.iter().any(|h| h == col);

    // Bitwarden CSV: folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
    if has("login_uri") || has("login_username") || has("login_password") || has("login_totp") {
        return Some(ImportFormat::BitwardenCsv);
    }

    // Proton Pass CSV: name,url,email,username,password,note,totp,vault
    if has("vault") && has("totp") && has("email") && has("username") {
        return Some(ImportFormat::ProtonPassCsv);
    }

    // Firefox Lockwise CSV: url,username,password,httpRealm,formActionOrigin,guid,timeCreated,...
    if has("httprealm") || has("formactionorigin") || (has("guid") && has("timecreated")) {
        return Some(ImportFormat::FirefoxCsv);
    }

    // LastPass CSV: url,username,password,totp,extra,name,grouping,fav
    if has("extra") && has("grouping") {
        return Some(ImportFormat::LastPassCsv);
    }

    // Dashlane CSV: username,username2,username3,title,password,note,url,category,otpSecret
    if has("username2") || has("otpsecret") {
        return Some(ImportFormat::DashlaneCsv);
    }

    // NordPass CSV: name,url,username,password,note,cardholdername,cardnumber,cvc,expirydate,zipcode,folder
    if has("cardholdername") || has("cardnumber") || (has("name") && has("folder") && has("password") && has("note")) {
        return Some(ImportFormat::NordPassCsv);
    }

    // KeePassXC CSV: Group,Title,Username,Password,URL,Notes,TOTP,Icon,Last Modified,Created
    if has("group") && has("title") && (has("totp") || has("icon") || has("last modified")) {
        return Some(ImportFormat::KeePassXcCsv);
    }

    // 1Password CSV (modern or legacy)
    if (has("otpauth") && (has("archived") || has("tags") || has("favorite")))
        || (has("website") && has("type") && has("title"))
    {
        return Some(ImportFormat::OnePasswordCsv);
    }

    // Apple Passwords / iCloud Keychain CSV: Title,URL,Username,Password,Notes,OTPAuth
    if has("title") && has("url") && has("username") && has("password") && has("otpauth") {
        return Some(ImportFormat::ApplePasswordsCsv);
    }

    // Google Password Manager / Chrome / Edge / Brave / Helium CSV: name,url,username,password[,note]
    if headers == ["name", "url", "username", "password", "note"]
        || headers == ["name", "url", "username", "password"]
    {
        return Some(ImportFormat::GoogleChromeCsv);
    }

    // Generic Fallback CSV: at least two recognized credential/note/totp columns
    let generic_hits = headers
        .iter()
        .filter(|h| {
            matches!(
                h.as_str(),
                "title"
                    | "name"
                    | "site"
                    | "service"
                    | "website"
                    | "url"
                    | "uri"
                    | "login_url"
                    | "username"
                    | "user"
                    | "email"
                    | "login"
                    | "account"
                    | "password"
                    | "pass"
                    | "secret"
                    | "totp"
                    | "otp"
                    | "otpauth"
                    | "2fa"
                    | "note"
                    | "notes"
                    | "extra"
                    | "comments"
                    | "vault"
                    | "folder"
                    | "group"
                    | "category"
            )
        })
        .count();

    if generic_hits >= 2 {
        return Some(ImportFormat::GenericCsv);
    }

    None
}

// ============================================================================
// PREVIEW & PARSING DISPATCH
// ============================================================================

pub fn preview_import(
    filename: &str,
    bytes: &[u8],
    options: &ImportOptions,
) -> Result<ImportPreview, VaultError> {
    let format = match options.format_override {
        Some(f) => f,
        None => detect_format(filename, bytes)?,
    };

    if format == ImportFormat::KeePassKdbx {
        let pass = options
            .passphrase
            .as_ref()
            .map(|p| p.as_str())
            .unwrap_or("");
        if pass.is_empty() {
            return Ok(ImportPreview::empty_needs_passphrase(format));
        }
        return parse_keepass_kdbx(bytes, pass);
    }

    match format {
        ImportFormat::ProtonPassZip => parse_proton_pass_zip(bytes),
        ImportFormat::OnePassword1Pux => parse_1password_1pux(bytes),
        ImportFormat::KeePassKdbx => unreachable!(),
        _ => {
            let text_buf = Zeroizing::new(
                std::str::from_utf8(bytes)
                    .map_err(|_| {
                        VaultError::Import("Expected UTF-8 text for selected import format.".to_string())
                    })?
                    .to_string(),
            );
            let text = strip_utf8_bom(text_buf.as_str());
            match format {
                ImportFormat::GoogleChromeCsv => parse_google_chrome_csv(text),
                ImportFormat::ProtonPassJson => parse_proton_pass_json(text, ImportFormat::ProtonPassJson),
                ImportFormat::ProtonPassCsv => parse_proton_pass_csv(text),
                ImportFormat::BitwardenJson => parse_bitwarden_json(text),
                ImportFormat::BitwardenCsv => parse_bitwarden_csv(text),
                ImportFormat::OnePasswordCsv => parse_1password_csv(text),
                ImportFormat::KeePassXcCsv => parse_keepassxc_csv(text),
                ImportFormat::ApplePasswordsCsv => parse_apple_csv(text),
                ImportFormat::FirefoxCsv => parse_firefox_csv(text),
                ImportFormat::LastPassCsv => parse_lastpass_csv(text),
                ImportFormat::DashlaneCsv => parse_dashlane_csv(text),
                ImportFormat::NordPassCsv => parse_nordpass_csv(text),
                ImportFormat::AegisJson => parse_aegis_json(text),
                ImportFormat::TwoFasJson => parse_2fas_json(text),
                ImportFormat::EnteOtpAuthTxt => parse_ente_otpauth_txt(text),
                ImportFormat::GenericCsv => parse_generic_csv(text),
                ImportFormat::ProtonPassZip
                | ImportFormat::OnePassword1Pux
                | ImportFormat::KeePassKdbx => unreachable!(),
            }
        }
    }
}

pub fn preview_import_against_doc(
    doc: &VaultDocument,
    filename: &str,
    bytes: &[u8],
    options: &ImportOptions,
) -> Result<ImportPreview, VaultError> {
    let mut preview = preview_import(filename, bytes, options)?;
    if !preview.needs_passphrase {
        preview.duplicate_count = count_preview_duplicates(doc, &preview);
    }
    Ok(preview)
}

pub fn count_preview_duplicates(doc: &VaultDocument, preview: &ImportPreview) -> usize {
    preview
        .items
        .iter()
        .filter(|staged| find_exact_duplicate_index(&doc.items, staged).is_some())
        .count()
}

// ============================================================================
// APPLY IMPORT (DEDUPLICATION + VAULT MAPPING)
// ============================================================================

pub fn apply_import(
    doc: &mut VaultDocument,
    preview: &ImportPreview,
    options: &ImportOptions,
) -> ImportReport {
    let mut report = ImportReport {
        format: Some(preview.format),
        warnings: preview.warnings.clone(),
        ..ImportReport::default()
    };

    if preview.needs_passphrase || preview.items.is_empty() {
        return report;
    }

    let now = Utc::now().to_rfc3339();
    let default_vault_id = resolve_default_vault_id(doc, &now);
    let mut touched_vault_ids: BTreeSet<String> = BTreeSet::new();

    for staged in &preview.items {
        let target_vault_id = match &options.vault_mapping {
            VaultMapping::SingleTargetVault(vid) => {
                if !vid.trim().is_empty() && doc.vaults.iter().any(|v| v.id == *vid) {
                    vid.clone()
                } else {
                    default_vault_id.clone()
                }
            }
            VaultMapping::PreserveSourceVaults => match staged.source_vault.as_deref() {
                Some(name) if !name.trim().is_empty() => {
                    let clean_name = name.trim();
                    if let Some(existing) = doc
                        .vaults
                        .iter()
                        .find(|v| v.name.eq_ignore_ascii_case(clean_name))
                    {
                        existing.id.clone()
                    } else {
                        let color = IMPORT_VAULT_COLORS
                            [doc.vaults.len() % IMPORT_VAULT_COLORS.len()]
                        .to_string();
                        let new_id = Uuid::new_v4().to_string();
                        doc.vaults.push(SubVault {
                            id: new_id.clone(),
                            name: clean_name.to_string(),
                            icon: "folder".to_string(),
                            color_tag: color,
                            created_at: now.clone(),
                            updated_at: now.clone(),
                        });
                        report.vaults_created += 1;
                        new_id
                    }
                }
                _ => default_vault_id.clone(),
            },
        };

        match options.duplicate_policy {
            DuplicatePolicy::Skip => {
                if find_exact_duplicate_index(&doc.items, staged).is_some() {
                    report.skipped_duplicates += 1;
                    continue;
                }
                touched_vault_ids.insert(target_vault_id.clone());
                doc.items.push(build_vault_item(staged, target_vault_id, &now));
                report.imported_count += 1;
            }
            DuplicatePolicy::Update => {
                let match_idx = find_exact_duplicate_index(&doc.items, staged)
                    .or_else(|| find_updatable_match_index(&doc.items, staged));
                if let Some(idx) = match_idx {
                    let existing = &mut doc.items[idx];
                    if merge_staged_into_existing(existing, staged, &now) {
                        touched_vault_ids.insert(existing.vault_id.clone());
                        report.updated_count += 1;
                    } else {
                        report.skipped_duplicates += 1;
                    }
                } else {
                    touched_vault_ids.insert(target_vault_id.clone());
                    doc.items.push(build_vault_item(staged, target_vault_id, &now));
                    report.imported_count += 1;
                }
            }
            DuplicatePolicy::KeepBoth => {
                touched_vault_ids.insert(target_vault_id.clone());
                doc.items.push(build_vault_item(staged, target_vault_id, &now));
                report.imported_count += 1;
            }
        }
    }

    report.total_vaults_touched = touched_vault_ids.len();
    report
}

fn resolve_default_vault_id(doc: &mut VaultDocument, now: &str) -> String {
    if let Some(ref vid) = doc.settings.default_vault_id {
        if doc.vaults.iter().any(|v| v.id == *vid) {
            return vid.clone();
        }
    }
    if let Some(first) = doc.vaults.first() {
        return first.id.clone();
    }
    let id = Uuid::new_v4().to_string();
    doc.vaults.push(SubVault {
        id: id.clone(),
        name: "Personal".to_string(),
        icon: "user".to_string(),
        color_tag: IMPORT_VAULT_COLORS[0].to_string(),
        created_at: now.to_string(),
        updated_at: now.to_string(),
    });
    doc.settings.default_vault_id = Some(id.clone());
    id
}

fn build_vault_item(staged: &StagedImportItem, vault_id: String, now: &str) -> VaultItem {
    let mut tags: Vec<String> = staged
        .tags
        .iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    tags.sort();
    tags.dedup();

    VaultItem {
        id: Uuid::new_v4().to_string(),
        vault_id,
        item_type: staged.data.item_type(),
        title: if staged.title.trim().is_empty() {
            "Imported Item".to_string()
        } else {
            staged.title.trim().to_string()
        },
        favorite: staged.favorite,
        tags,
        notes: staged.notes.clone(),
        backup_codes: staged.backup_codes.clone(),
        attachments: staged.attachments.clone(),
        data: staged.data.clone(),
        created_at: now.to_string(),
        updated_at: staged
            .updated_at
            .clone()
            .unwrap_or_else(|| now.to_string()),
    }
}

// ============================================================================
// DEDUPLICATION & MERGE HELPERS
// ============================================================================

fn norm_text(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

fn norm_digits(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

fn primary_url_host(urls: &[String]) -> Option<String> {
    for raw in urls {
        if let Some(host) = extract_url_host(raw) {
            return Some(host);
        }
    }
    None
}

fn extract_url_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = Url::parse(trimmed)
        .or_else(|_| Url::parse(&format!("https://{trimmed}")))
        .ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let stripped = host.strip_prefix("www.").unwrap_or(&host);
    if stripped.is_empty() {
        None
    } else {
        Some(stripped.to_string())
    }
}

fn login_identities_match(a: &LoginData, b: &LoginData) -> bool {
    let a_user = norm_text(&a.username);
    let a_email = norm_text(&a.email);
    let b_user = norm_text(&b.username);
    let b_email = norm_text(&b.email);

    if a_user.is_empty() && a_email.is_empty() && b_user.is_empty() && b_email.is_empty() {
        return true;
    }

    let a_vals: Vec<&str> = [a_user.as_str(), a_email.as_str()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    let b_vals: Vec<&str> = [b_user.as_str(), b_email.as_str()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();

    a_vals.iter().any(|av| b_vals.contains(av))
}

fn login_target_matches(
    a_title: &str,
    a_urls: &[String],
    b_title: &str,
    b_urls: &[String],
) -> bool {
    let host_a = primary_url_host(a_urls);
    let host_b = primary_url_host(b_urls);
    if let (Some(ha), Some(hb)) = (host_a, host_b) {
        if ha == hb {
            return true;
        }
    }
    let ta = norm_text(a_title);
    let tb = norm_text(b_title);
    !ta.is_empty() && ta == tb
}

fn otp_secrets_match(a: Option<&OtpConfig>, b: Option<&OtpConfig>) -> bool {
    match (a, b) {
        (Some(oa), Some(ob)) => {
            let sa = normalize_secret(&oa.secret);
            let sb = normalize_secret(&ob.secret);
            !sa.is_empty() && sa == sb
        }
        _ => false,
    }
}

fn find_exact_duplicate_index(existing: &[VaultItem], staged: &StagedImportItem) -> Option<usize> {
    let st_type = staged.data.item_type();
    existing.iter().position(|item| {
        if item.item_type != st_type {
            return false;
        }
        match (&item.data, &staged.data) {
            (ItemData::Login(el), ItemData::Login(sl)) => {
                if !login_target_matches(&item.title, &el.urls, &staged.title, &sl.urls) {
                    return false;
                }
                if !login_identities_match(el, sl) {
                    return false;
                }
                let pass_match = !sl.password.is_empty() && el.password == sl.password;
                let both_empty_pass = el.password.is_empty() && sl.password.is_empty();
                let totp_match = otp_secrets_match(el.totp.as_ref(), sl.totp.as_ref());
                pass_match || totp_match || both_empty_pass
            }
            (ItemData::Authenticator(ea), ItemData::Authenticator(sa)) => {
                let es = normalize_secret(&ea.otp.secret);
                let ss = normalize_secret(&sa.otp.secret);
                !es.is_empty() && es == ss
            }
            (ItemData::BankCard(eb), ItemData::BankCard(sb)) => {
                let ec = norm_digits(&eb.card_number);
                let sc = norm_digits(&sb.card_number);
                if !ec.is_empty() && !sc.is_empty() {
                    return ec == sc;
                }
                norm_text(&item.title) == norm_text(&staged.title)
                    && norm_text(&eb.account_number) == norm_text(&sb.account_number)
                    && norm_text(&eb.account_holder) == norm_text(&sb.account_holder)
            }
            (ItemData::SecureNote(en), ItemData::SecureNote(sn)) => {
                norm_text(&item.title) == norm_text(&staged.title)
                    && item.notes.trim() == staged.notes.trim()
                    && en.fields.len() == sn.fields.len()
                    && en
                        .fields
                        .iter()
                        .zip(sn.fields.iter())
                        .all(|(a, b)| norm_text(&a.label) == norm_text(&b.label) && a.value == b.value)
            }
            _ => false,
        }
    })
}

fn find_updatable_match_index(existing: &[VaultItem], staged: &StagedImportItem) -> Option<usize> {
    let st_type = staged.data.item_type();
    existing.iter().position(|item| {
        if item.item_type != st_type {
            return false;
        }
        match (&item.data, &staged.data) {
            (ItemData::Login(el), ItemData::Login(sl)) => {
                login_target_matches(&item.title, &el.urls, &staged.title, &sl.urls)
                    && login_identities_match(el, sl)
            }
            (ItemData::Authenticator(ea), ItemData::Authenticator(sa)) => {
                let es = normalize_secret(&ea.otp.secret);
                let ss = normalize_secret(&sa.otp.secret);
                (!es.is_empty() && es == ss)
                    || (norm_text(&ea.otp.issuer) == norm_text(&sa.otp.issuer)
                        && norm_text(&ea.otp.account_name) == norm_text(&sa.otp.account_name)
                        && (!ea.otp.issuer.is_empty() || !ea.otp.account_name.is_empty()))
            }
            (ItemData::BankCard(eb), ItemData::BankCard(sb)) => {
                let ec = norm_digits(&eb.card_number);
                let sc = norm_digits(&sb.card_number);
                (!ec.is_empty() && ec == sc)
                    || (!item.title.trim().is_empty()
                        && norm_text(&item.title) == norm_text(&staged.title))
            }
            (ItemData::SecureNote(_), ItemData::SecureNote(_)) => {
                !item.title.trim().is_empty()
                    && norm_text(&item.title) == norm_text(&staged.title)
            }
            _ => false,
        }
    })
}

fn merge_staged_into_existing(
    existing: &mut VaultItem,
    staged: &StagedImportItem,
    now: &str,
) -> bool {
    let mut changed = false;

    let incoming_is_newer = match staged.updated_at.as_deref() {
        Some(inc) if !inc.is_empty() => inc >= existing.updated_at.as_str(),
        _ => true,
    };

    if staged.favorite && !existing.favorite {
        existing.favorite = true;
        changed = true;
    }

    for tag in &staged.tags {
        let t = tag.trim();
        if !t.is_empty() && !existing.tags.iter().any(|et| et.eq_ignore_ascii_case(t)) {
            existing.tags.push(t.to_string());
            changed = true;
        }
    }

    if !staged.notes.trim().is_empty()
        && staged.notes.trim() != existing.notes.trim()
        && (existing.notes.trim().is_empty() || incoming_is_newer)
    {
        existing.notes = staged.notes.clone();
        changed = true;
    }

    for att in &staged.attachments {
        if !existing
            .attachments
            .iter()
            .any(|ea| ea.filename == att.filename && ea.size_bytes == att.size_bytes)
        {
            existing.attachments.push(att.clone());
            changed = true;
        }
    }

    match (&mut existing.data, &staged.data) {
        (ItemData::Login(el), ItemData::Login(sl)) => {
            for u in &sl.urls {
                if !u.trim().is_empty() && !el.urls.iter().any(|eu| eu.eq_ignore_ascii_case(u)) {
                    el.urls.push(u.clone());
                    changed = true;
                }
            }
            if !sl.username.is_empty()
                && el.username != sl.username
                && (el.username.is_empty() || incoming_is_newer)
            {
                el.username = sl.username.clone();
                changed = true;
            }
            if !sl.email.is_empty()
                && el.email != sl.email
                && (el.email.is_empty() || incoming_is_newer)
            {
                el.email = sl.email.clone();
                changed = true;
            }
            if !sl.password.is_empty()
                && el.password != sl.password
                && (el.password.is_empty() || incoming_is_newer)
            {
                el.password = sl.password.clone();
                changed = true;
            }
            if let Some(ref st) = sl.totp {
                if el.totp.as_ref() != Some(st) && (el.totp.is_none() || incoming_is_newer) {
                    el.totp = Some(st.clone());
                    changed = true;
                }
            }
        }
        (ItemData::Authenticator(ea), ItemData::Authenticator(sa)) => {
            if ea.otp != sa.otp && incoming_is_newer {
                ea.otp = sa.otp.clone();
                changed = true;
            }
        }
        (ItemData::BankCard(eb), ItemData::BankCard(sb)) => {
            let fields: &mut [(&mut String, &String)] = &mut [
                (&mut eb.institution_name, &sb.institution_name),
                (&mut eb.account_holder, &sb.account_holder),
                (&mut eb.customer_id, &sb.customer_id),
                (&mut eb.netbanking_password, &sb.netbanking_password),
                (&mut eb.account_number, &sb.account_number),
                (&mut eb.routing_code, &sb.routing_code),
                (&mut eb.card_number, &sb.card_number),
                (&mut eb.expiry, &sb.expiry),
                (&mut eb.cvv, &sb.cvv),
                (&mut eb.atm_pin, &sb.atm_pin),
                (&mut eb.helpline_phone, &sb.helpline_phone),
            ];
            for (dst, src) in fields {
                if !src.is_empty() && **dst != **src && (dst.is_empty() || incoming_is_newer) {
                    **dst = (*src).clone();
                    changed = true;
                }
            }
        }
        (ItemData::SecureNote(en), ItemData::SecureNote(sn)) => {
            if !sn.document_type.is_empty() && en.document_type.is_empty() {
                en.document_type = sn.document_type.clone();
                changed = true;
            }
            for sf in &sn.fields {
                if let Some(ef) = en
                    .fields
                    .iter_mut()
                    .find(|f| f.label.eq_ignore_ascii_case(&sf.label))
                {
                    if !sf.value.is_empty()
                        && ef.value != sf.value
                        && (ef.value.is_empty() || incoming_is_newer)
                    {
                        ef.value = sf.value.clone();
                        changed = true;
                    }
                } else if !sf.label.trim().is_empty() || !sf.value.trim().is_empty() {
                    en.fields.push(sf.clone());
                    changed = true;
                }
            }
        }
        _ => {}
    }

    if changed {
        existing.updated_at = now.to_string();
    }
    changed
}

// ============================================================================
// SMART SHARED HELPERS
// ============================================================================

fn strip_utf8_bom(s: &str) -> &str {
    s.strip_prefix('\u{FEFF}').unwrap_or(s)
}

fn fallback_title(title: &str, url: &str, username: &str, default_label: &str) -> String {
    let t = title.trim();
    if !t.is_empty() {
        return t.to_string();
    }
    if let Some(host) = extract_url_host(url) {
        return host;
    }
    let u = username.trim();
    if !u.is_empty() {
        return u.to_string();
    }
    default_label.to_string()
}

fn parse_boolish(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "y" | "starred" | "favorite"
    )
}

fn parse_url_list(raw: &str) -> Vec<String> {
    raw.split(|c| c == '\n' || c == '\r' || c == ',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_tag_list(raw: &str) -> Vec<String> {
    raw.split(|c| c == ',' || c == ';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn non_empty_opt(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn append_note_line(notes: &mut String, line: &str) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    if !notes.is_empty() {
        notes.push('\n');
    }
    notes.push_str(trimmed);
}

/// Parses BOTH full `otpauth://...` (and `otpauth-migration://...`) URIs AND raw Base32 secrets
/// into `OtpConfig`. Never panics or aborts an import row — on failure, records a warning and returns `None`.
pub fn parse_flexible_otp(
    raw: &str,
    fallback_issuer: &str,
    fallback_account: &str,
    context_label: &str,
    warnings: &mut Vec<String>,
) -> Option<OtpConfig> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("otpauth://") || lower.starts_with("otpauth-migration://") {
        match parse_any_otp_payload(trimmed) {
            Ok(mut configs) => {
                if let Some(mut cfg) = configs.drain(..).next() {
                    if cfg.issuer.trim().is_empty() {
                        cfg.issuer = fallback_issuer.trim().to_string();
                    }
                    if cfg.account_name.trim().is_empty() {
                        cfg.account_name = fallback_account.trim().to_string();
                    }
                    return Some(cfg);
                }
                warnings.push(format!("{context_label}: otpauth URI contained no accounts."));
                None
            }
            Err(e) => {
                warnings.push(format!(
                    "{context_label}: skipped malformed TOTP URI ({e})."
                ));
                None
            }
        }
    } else {
        // Raw Base32 secret (tolerate spaces, hyphens, lowercase, trailing '=')
        match decode_base32_secret(trimmed) {
            Ok(decoded) if !decoded.is_empty() => Some(OtpConfig {
                otp_type: OtpType::Totp,
                issuer: fallback_issuer.trim().to_string(),
                account_name: fallback_account.trim().to_string(),
                secret: normalize_secret(trimmed),
                algorithm: OtpAlgorithm::Sha1,
                digits: 6,
                period: 30,
                counter: 0,
            }),
            Ok(_) => {
                warnings.push(format!("{context_label}: skipped empty TOTP secret."));
                None
            }
            Err(e) => {
                warnings.push(format!(
                    "{context_label}: skipped malformed TOTP secret ({e})."
                ));
                None
            }
        }
    }
}

fn split_user_and_email(username: &str, email: &str) -> (String, String) {
    let u = username.trim().to_string();
    let e = email.trim().to_string();
    if !e.is_empty() {
        (u, e)
    } else if u.contains('@') {
        (u.clone(), u)
    } else {
        (u, String::new())
    }
}

fn otp_display_title(cfg: &OtpConfig, fallback: &str) -> String {
    if !fallback.trim().is_empty() {
        return fallback.trim().to_string();
    }
    if !cfg.issuer.is_empty() && !cfg.account_name.is_empty() {
        format!("{} ({})", cfg.issuer, cfg.account_name)
    } else if !cfg.issuer.is_empty() {
        cfg.issuer.clone()
    } else if !cfg.account_name.is_empty() {
        cfg.account_name.clone()
    } else {
        "2FA Account".to_string()
    }
}

struct CsvTable {
    col_map: HashMap<String, usize>,
    rows: Vec<csv::StringRecord>,
}

impl CsvTable {
    fn parse(text: &str) -> Result<Self, VaultError> {
        let mut rdr = csv::ReaderBuilder::new()
            .flexible(true)
            .from_reader(text.as_bytes());
        let headers = rdr
            .headers()
            .map_err(|e| VaultError::Import(format!("Failed to parse CSV headers: {e}")))?
            .clone();
        let mut col_map = HashMap::new();
        for (idx, h) in headers.iter().enumerate() {
            let key = strip_utf8_bom(h).trim().to_ascii_lowercase();
            col_map.entry(key).or_insert(idx);
        }
        let mut rows = Vec::new();
        for rec in rdr.records() {
            match rec {
                Ok(r) => {
                    if r.iter().all(|c| c.trim().is_empty()) {
                        continue;
                    }
                    rows.push(r);
                }
                Err(e) => {
                    return Err(VaultError::Import(format!("Malformed CSV record: {e}")));
                }
            }
        }
        Ok(Self { col_map, rows })
    }

    fn get<'a>(&self, row: &'a csv::StringRecord, keys: &[&str]) -> &'a str {
        for key in keys {
            if let Some(&idx) = self.col_map.get(*key) {
                if let Some(val) = row.get(idx) {
                    if !val.trim().is_empty() {
                        return val;
                    }
                }
            }
        }
        ""
    }
}

fn json_str<'a>(val: &'a JsonValue, key: &str) -> &'a str {
    val.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

fn guess_mime_from_name(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".txt") || lower.ends_with(".md") || lower.ends_with(".key") {
        "text/plain"
    } else if lower.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}

fn unix_to_rfc3339(ts: i64) -> Option<String> {
    if ts <= 0 {
        return None;
    }
    let secs = if ts > 10_000_000_000 { ts / 1000 } else { ts };
    chrono::DateTime::from_timestamp(secs, 0).map(|dt| dt.to_rfc3339())
}

// ============================================================================
// 1. GOOGLE PASSWORD MANAGER / CHROME / EDGE / BRAVE / HELIUM CSV
// ============================================================================

fn parse_google_chrome_csv(text: &str) -> Result<ImportPreview, VaultError> {
    let table = CsvTable::parse(text)?;
    let mut items = Vec::new();
    let warnings = Vec::new();

    for row in &table.rows {
        let name = table.get(row, &["name"]);
        let url = table.get(row, &["url"]);
        let raw_user = table.get(row, &["username"]);
        let password = table.get(row, &["password"]);
        let note = table.get(row, &["note"]);

        if name.trim().is_empty()
            && url.trim().is_empty()
            && raw_user.trim().is_empty()
            && password.is_empty()
        {
            continue;
        }

        let title = fallback_title(name, url, raw_user, "Chrome Login");
        let (username, email) = split_user_and_email(raw_user, "");

        items.push(StagedImportItem {
            source_vault: None,
            title,
            favorite: false,
            tags: Vec::new(),
            notes: note.trim().to_string(),
            backup_codes: Vec::new(),
            attachments: Vec::new(),
            data: ItemData::Login(LoginData {
                urls: parse_url_list(url),
                username,
                email,
                password: password.to_string(),
                totp: None,
            }),
            updated_at: None,
        });
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::GoogleChromeCsv,
        items,
        warnings,
    ))
}

// ============================================================================
// 2. PROTON PASS (JSON, ZIP, CSV)
// ============================================================================

fn parse_proton_pass_zip(bytes: &[u8]) -> Result<ImportPreview, VaultError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| VaultError::Import(format!("Invalid Proton Pass ZIP archive: {e}")))?;

    let mut target_idx: Option<usize> = None;
    for i in 0..archive.len() {
        if let Ok(f) = archive.by_index(i) {
            let name = f.name().to_ascii_lowercase();
            if name == "data.json" || name.ends_with("/data.json") {
                target_idx = Some(i);
                break;
            }
        }
    }

    let idx = target_idx.ok_or_else(|| {
        VaultError::Import("Proton Pass ZIP archive does not contain data.json.".to_string())
    })?;
    let mut entry = archive
        .by_index(idx)
        .map_err(|e| VaultError::Import(format!("Failed reading data.json from ZIP: {e}")))?;
    let mut raw = Zeroizing::new(Vec::new());
    entry
        .read_to_end(&mut raw)
        .map_err(|e| VaultError::Import(format!("Failed decompressing Proton Pass data.json: {e}")))?;
    let text = Zeroizing::new(
        String::from_utf8(raw.to_vec())
            .map_err(|_| VaultError::Import("Proton Pass data.json is not valid UTF-8.".to_string()))?,
    );
    parse_proton_pass_json(strip_utf8_bom(&text), ImportFormat::ProtonPassZip)
}

fn parse_proton_pass_json(text: &str, format: ImportFormat) -> Result<ImportPreview, VaultError> {
    let root: JsonValue = serde_json::from_str(text)
        .map_err(|e| VaultError::Import(format!("Invalid Proton Pass JSON: {e}")))?;

    if root.get("encrypted").and_then(|v| v.as_bool()) == Some(true) {
        return Err(VaultError::Import(
            "This Proton Pass export is PGP-encrypted. Export an unencrypted JSON, ZIP, or CSV from Proton Pass."
                .to_string(),
        ));
    }

    let vaults = root
        .get("vaults")
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            VaultError::Import("Proton Pass JSON is missing the 'vaults' object.".to_string())
        })?;

    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut trashed_skipped = 0usize;

    for (_share_id, vault_val) in vaults {
        let vault_name = non_empty_opt(json_str(vault_val, "name"));
        let Some(vault_items) = vault_val.get("items").and_then(|v| v.as_array()) else {
            continue;
        };

        for item_val in vault_items {
            if item_val.get("state").and_then(|v| v.as_i64()) == Some(2) {
                trashed_skipped += 1;
                continue;
            }

            let favorite = item_val
                .get("pinned")
                .or_else(|| item_val.get("favorite"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let updated_at = item_val
                .get("modifyTime")
                .and_then(|v| v.as_i64())
                .and_then(unix_to_rfc3339);

            let Some(data) = item_val.get("data") else {
                continue;
            };
            let item_type = json_str(data, "type").to_ascii_lowercase();
            let metadata = data.get("metadata").unwrap_or(&JsonValue::Null);
            let content = data.get("content").unwrap_or(&JsonValue::Null);

            let meta_name = json_str(metadata, "name");
            let mut notes = json_str(metadata, "note").trim().to_string();

            // Extra fields may live under `data.extraFields` OR `data.content.extraFields`
            let mut extra_fields: Vec<&JsonValue> = Vec::new();
            if let Some(arr) = data.get("extraFields").and_then(|v| v.as_array()) {
                extra_fields.extend(arr.iter());
            }
            if let Some(arr) = content.get("extraFields").and_then(|v| v.as_array()) {
                extra_fields.extend(arr.iter());
            }

            match item_type.as_str() {
                "login" => {
                    let item_email = json_str(content, "itemEmail");
                    let item_username = json_str(content, "itemUsername");
                    let legacy_username = json_str(content, "username");
                    let raw_user = if !item_username.is_empty() {
                        item_username
                    } else {
                        legacy_username
                    };
                    let (username, email) = split_user_and_email(raw_user, item_email);
                    let password = json_str(content, "password").to_string();

                    let urls: Vec<String> = content
                        .get("urls")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|u| u.as_str())
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect()
                        })
                        .unwrap_or_default();

                    let first_url = urls.first().map(String::as_str).unwrap_or("");
                    let title = fallback_title(
                        meta_name,
                        first_url,
                        if !email.is_empty() { &email } else { &username },
                        "Proton Login",
                    );

                    let mut totp_raw = json_str(content, "totpUri").trim().to_string();
                    for ef in &extra_fields {
                        let fname = json_str(ef, "fieldName");
                        let ftype = json_str(ef, "type").to_ascii_lowercase();
                        let ef_data = ef.get("data").unwrap_or(&JsonValue::Null);
                        if ftype == "totp" {
                            let uri = json_str(ef_data, "totpUri");
                            if totp_raw.is_empty() && !uri.trim().is_empty() {
                                totp_raw = uri.trim().to_string();
                            }
                        } else {
                            let val = json_str(ef_data, "content");
                            if !fname.trim().is_empty() && !val.trim().is_empty() {
                                append_note_line(&mut notes, &format!("{fname}: {val}"));
                            }
                        }
                    }

                    let totp = parse_flexible_otp(
                        &totp_raw,
                        &title,
                        if !email.is_empty() { &email } else { &username },
                        &format!("Proton Pass '{title}'"),
                        &mut warnings,
                    );

                    items.push(StagedImportItem {
                        source_vault: vault_name.clone(),
                        title,
                        favorite,
                        tags: Vec::new(),
                        notes,
                        backup_codes: Vec::new(),
                        attachments: Vec::new(),
                        data: ItemData::Login(LoginData {
                            urls,
                            username,
                            email,
                            password,
                            totp,
                        }),
                        updated_at,
                    });
                }
                "creditcard" | "credit_card" => {
                    let title = fallback_title(meta_name, "", "", "Proton Card");
                    let cardholder = json_str(content, "cardholderName").trim().to_string();
                    let number = json_str(content, "number").trim().to_string();
                    let expiry = normalize_card_expiry(json_str(content, "expirationDate"));
                    let cvv = json_str(content, "verificationNumber").trim().to_string();
                    let pin = json_str(content, "pin").trim().to_string();
                    let card_type = json_str(content, "cardType").trim().to_string();

                    items.push(StagedImportItem {
                        source_vault: vault_name.clone(),
                        title: title.clone(),
                        favorite,
                        tags: Vec::new(),
                        notes,
                        backup_codes: Vec::new(),
                        attachments: Vec::new(),
                        data: ItemData::BankCard(BankCardData {
                            institution_name: if card_type.is_empty() { title } else { card_type },
                            account_holder: cardholder,
                            customer_id: String::new(),
                            netbanking_password: String::new(),
                            account_number: String::new(),
                            routing_code: String::new(),
                            card_number: number,
                            expiry,
                            cvv,
                            atm_pin: pin,
                            helpline_phone: String::new(),
                        }),
                        updated_at,
                    });
                }
                "note" => {
                    let title = fallback_title(meta_name, "", "", "Proton Note");
                    let fields = proton_extra_fields_to_custom(&extra_fields);
                    items.push(StagedImportItem {
                        source_vault: vault_name.clone(),
                        title,
                        favorite,
                        tags: Vec::new(),
                        notes,
                        backup_codes: Vec::new(),
                        attachments: Vec::new(),
                        data: ItemData::SecureNote(SecureNoteData {
                            document_type: "Secure Note".to_string(),
                            fields,
                        }),
                        updated_at,
                    });
                }
                "alias" => {
                    let alias_email = non_empty_opt(json_str(item_val, "aliasEmail"))
                        .or_else(|| non_empty_opt(json_str(content, "aliasEmail")))
                        .unwrap_or_default();
                    let title = fallback_title(meta_name, "", &alias_email, "Email Alias");
                    let mut fields = proton_extra_fields_to_custom(&extra_fields);
                    if !alias_email.is_empty() {
                        fields.insert(
                            0,
                            CustomField {
                                id: Uuid::new_v4().to_string(),
                                label: "Alias Email".to_string(),
                                value: alias_email,
                                sensitive: false,
                            },
                        );
                    }
                    items.push(StagedImportItem {
                        source_vault: vault_name.clone(),
                        title,
                        favorite,
                        tags: vec!["alias".to_string()],
                        notes,
                        backup_codes: Vec::new(),
                        attachments: Vec::new(),
                        data: ItemData::SecureNote(SecureNoteData {
                            document_type: "Email Alias".to_string(),
                            fields,
                        }),
                        updated_at,
                    });
                }
                other => {
                    warnings.push(format!(
                        "Proton Pass '{}': skipped unsupported item type '{other}'.",
                        if meta_name.is_empty() { "unnamed" } else { meta_name }
                    ));
                }
            }
        }
    }

    if trashed_skipped > 0 {
        let noun = if trashed_skipped == 1 { "item" } else { "items" };
        warnings.push(format!(
            "Skipped {trashed_skipped} trashed Proton Pass {noun}."
        ));
    }

    Ok(ImportPreview::from_staged(format, items, warnings))
}

fn proton_extra_fields_to_custom(extra_fields: &[&JsonValue]) -> Vec<CustomField> {
    let mut fields = Vec::new();
    for ef in extra_fields {
        let label = json_str(ef, "fieldName").trim().to_string();
        let ftype = json_str(ef, "type").to_ascii_lowercase();
        let ef_data = ef.get("data").unwrap_or(&JsonValue::Null);
        let value = if ftype == "totp" {
            json_str(ef_data, "totpUri").trim().to_string()
        } else {
            json_str(ef_data, "content").trim().to_string()
        };
        if !label.is_empty() || !value.is_empty() {
            fields.push(CustomField {
                id: Uuid::new_v4().to_string(),
                label,
                value,
                sensitive: ftype == "hidden" || ftype == "totp",
            });
        }
    }
    fields
}

fn normalize_card_expiry(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() == 7 && trimmed.as_bytes()[4] == b'-' {
        // YYYY-MM -> MM/YY
        let yyyy = &trimmed[0..4];
        let mm = &trimmed[5..7];
        return format!("{mm}/{}", &yyyy[2..4]);
    }
    trimmed.to_string()
}

fn parse_proton_pass_csv(text: &str) -> Result<ImportPreview, VaultError> {
    let table = CsvTable::parse(text)?;
    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for (idx, row) in table.rows.iter().enumerate() {
        let name = table.get(row, &["name"]);
        let url = table.get(row, &["url"]);
        let raw_email = table.get(row, &["email"]);
        let raw_user = table.get(row, &["username"]);
        let password = table.get(row, &["password"]);
        let note = table.get(row, &["note"]);
        let totp_raw = table.get(row, &["totp"]);
        let vault = non_empty_opt(table.get(row, &["vault"]));

        let (username, email) = split_user_and_email(raw_user, raw_email);
        let title = fallback_title(
            name,
            url,
            if !email.is_empty() { &email } else { &username },
            "Proton Login",
        );

        let totp = parse_flexible_otp(
            totp_raw,
            &title,
            if !email.is_empty() { &email } else { &username },
            &format!("Proton CSV row {} ('{title}')", idx + 2),
            &mut warnings,
        );

        // If only title + note (no password, url, user, totp), import as SecureNote
        if password.is_empty()
            && url.trim().is_empty()
            && username.is_empty()
            && email.is_empty()
            && totp.is_none()
            && !note.trim().is_empty()
        {
            items.push(StagedImportItem {
                source_vault: vault,
                title,
                favorite: false,
                tags: Vec::new(),
                notes: note.trim().to_string(),
                backup_codes: Vec::new(),
                attachments: Vec::new(),
                data: ItemData::SecureNote(SecureNoteData {
                    document_type: "Secure Note".to_string(),
                    fields: Vec::new(),
                }),
                updated_at: None,
            });
        } else {
            items.push(StagedImportItem {
                source_vault: vault,
                title,
                favorite: false,
                tags: Vec::new(),
                notes: note.trim().to_string(),
                backup_codes: Vec::new(),
                attachments: Vec::new(),
                data: ItemData::Login(LoginData {
                    urls: parse_url_list(url),
                    username,
                    email,
                    password: password.to_string(),
                    totp,
                }),
                updated_at: None,
            });
        }
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::ProtonPassCsv,
        items,
        warnings,
    ))
}

// ============================================================================
// 3. BITWARDEN / VAULTWARDEN (JSON & CSV)
// ============================================================================

fn parse_bitwarden_json(text: &str) -> Result<ImportPreview, VaultError> {
    let root: JsonValue = serde_json::from_str(text)
        .map_err(|e| VaultError::Import(format!("Invalid Bitwarden JSON: {e}")))?;

    if root.get("encrypted").and_then(|v| v.as_bool()) == Some(true) {
        return Err(VaultError::Import(
            "This Bitwarden export is encrypted. Export an unencrypted JSON or CSV from Bitwarden."
                .to_string(),
        ));
    }

    let mut folder_map: HashMap<String, String> = HashMap::new();
    if let Some(folders) = root.get("folders").and_then(|v| v.as_array()) {
        for f in folders {
            let id = json_str(f, "id");
            let name = json_str(f, "name");
            if !id.is_empty() && !name.trim().is_empty() {
                folder_map.insert(id.to_string(), name.trim().to_string());
            }
        }
    }

    let arr = root
        .get("items")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            VaultError::Import("Bitwarden JSON is missing the 'items' array.".to_string())
        })?;

    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for entry in arr {
        let item_type = entry.get("type").and_then(|v| v.as_i64()).unwrap_or(1);
        let name = json_str(entry, "name");
        let mut notes = json_str(entry, "notes").trim().to_string();
        let favorite = entry
            .get("favorite")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let source_vault = entry
            .get("folderId")
            .and_then(|v| v.as_str())
            .and_then(|fid| folder_map.get(fid))
            .cloned();
        let updated_at = non_empty_opt(json_str(entry, "revisionDate"));

        let custom_fields: Vec<CustomField> = entry
            .get("fields")
            .and_then(|v| v.as_array())
            .map(|fields| {
                fields
                    .iter()
                    .filter_map(|f| {
                        let label = json_str(f, "name").trim().to_string();
                        let value = json_str(f, "value").trim().to_string();
                        if label.is_empty() && value.is_empty() {
                            return None;
                        }
                        let sensitive = f.get("type").and_then(|v| v.as_i64()) == Some(1);
                        Some(CustomField {
                            id: Uuid::new_v4().to_string(),
                            label,
                            value,
                            sensitive,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        match item_type {
            1 => {
                // Login
                let login = entry.get("login").unwrap_or(&JsonValue::Null);
                let urls: Vec<String> = login
                    .get("uris")
                    .and_then(|v| v.as_array())
                    .map(|uris| {
                        uris.iter()
                            .filter_map(|u| u.get("uri").and_then(|s| s.as_str()))
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let raw_user = json_str(login, "username");
                let password = json_str(login, "password").to_string();
                let totp_raw = json_str(login, "totp");

                let first_url = urls.first().map(String::as_str).unwrap_or("");
                let title = fallback_title(name, first_url, raw_user, "Bitwarden Login");
                let (username, email) = split_user_and_email(raw_user, "");

                let totp = parse_flexible_otp(
                    totp_raw,
                    &title,
                    if !email.is_empty() { &email } else { &username },
                    &format!("Bitwarden '{title}'"),
                    &mut warnings,
                );

                for cf in &custom_fields {
                    append_note_line(&mut notes, &format!("{}: {}", cf.label, cf.value));
                }

                items.push(StagedImportItem {
                    source_vault,
                    title,
                    favorite,
                    tags: Vec::new(),
                    notes,
                    backup_codes: Vec::new(),
                    attachments: Vec::new(),
                    data: ItemData::Login(LoginData {
                        urls,
                        username,
                        email,
                        password,
                        totp,
                    }),
                    updated_at,
                });
            }
            2 => {
                // Secure Note
                let title = fallback_title(name, "", "", "Bitwarden Note");
                items.push(StagedImportItem {
                    source_vault,
                    title,
                    favorite,
                    tags: Vec::new(),
                    notes,
                    backup_codes: Vec::new(),
                    attachments: Vec::new(),
                    data: ItemData::SecureNote(SecureNoteData {
                        document_type: "Secure Note".to_string(),
                        fields: custom_fields,
                    }),
                    updated_at,
                });
            }
            3 => {
                // Card -> BankCard
                let card = entry.get("card").unwrap_or(&JsonValue::Null);
                let title = fallback_title(name, "", "", "Bitwarden Card");
                let holder = json_str(card, "cardholderName").trim().to_string();
                let brand = json_str(card, "brand").trim().to_string();
                let number = json_str(card, "number").trim().to_string();
                let exp_m = json_str(card, "expMonth").trim();
                let exp_y = json_str(card, "expYear").trim();
                let expiry = match (exp_m.is_empty(), exp_y.is_empty()) {
                    (false, false) => {
                        let mm = if exp_m.len() == 1 {
                            format!("0{exp_m}")
                        } else {
                            exp_m.to_string()
                        };
                        let yy = if exp_y.len() == 4 { &exp_y[2..4] } else { exp_y };
                        format!("{mm}/{yy}")
                    }
                    _ => String::new(),
                };
                let cvv = json_str(card, "code").trim().to_string();

                for cf in &custom_fields {
                    append_note_line(&mut notes, &format!("{}: {}", cf.label, cf.value));
                }

                items.push(StagedImportItem {
                    source_vault,
                    title: title.clone(),
                    favorite,
                    tags: Vec::new(),
                    notes,
                    backup_codes: Vec::new(),
                    attachments: Vec::new(),
                    data: ItemData::BankCard(BankCardData {
                        institution_name: if brand.is_empty() { title } else { brand },
                        account_holder: holder,
                        customer_id: String::new(),
                        netbanking_password: String::new(),
                        account_number: String::new(),
                        routing_code: String::new(),
                        card_number: number,
                        expiry,
                        cvv,
                        atm_pin: String::new(),
                        helpline_phone: String::new(),
                    }),
                    updated_at,
                });
            }
            4 => {
                // Identity -> SecureNote with custom fields
                let ident = entry.get("identity").unwrap_or(&JsonValue::Null);
                let title = fallback_title(name, "", "", "Identity");
                let mut fields = Vec::new();
                let id_keys: &[(&str, &str, bool)] = &[
                    ("title", "Title", false),
                    ("firstName", "First Name", false),
                    ("middleName", "Middle Name", false),
                    ("lastName", "Last Name", false),
                    ("company", "Company", false),
                    ("email", "Email", false),
                    ("phone", "Phone", false),
                    ("username", "Username", false),
                    ("address1", "Address 1", false),
                    ("address2", "Address 2", false),
                    ("address3", "Address 3", false),
                    ("city", "City", false),
                    ("state", "State", false),
                    ("postalCode", "Postal Code", false),
                    ("country", "Country", false),
                    ("ssn", "SSN", true),
                    ("passportNumber", "Passport Number", true),
                    ("licenseNumber", "License Number", true),
                ];
                for &(key, label, sensitive) in id_keys {
                    let val = json_str(ident, key).trim();
                    if !val.is_empty() {
                        fields.push(CustomField {
                            id: Uuid::new_v4().to_string(),
                            label: label.to_string(),
                            value: val.to_string(),
                            sensitive,
                        });
                    }
                }
                fields.extend(custom_fields);

                items.push(StagedImportItem {
                    source_vault,
                    title,
                    favorite,
                    tags: Vec::new(),
                    notes,
                    backup_codes: Vec::new(),
                    attachments: Vec::new(),
                    data: ItemData::SecureNote(SecureNoteData {
                        document_type: "Identity".to_string(),
                        fields,
                    }),
                    updated_at,
                });
            }
            other => {
                warnings.push(format!(
                    "Bitwarden '{}': skipped unknown item type {other}.",
                    name
                ));
            }
        }
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::BitwardenJson,
        items,
        warnings,
    ))
}

fn parse_bitwarden_csv(text: &str) -> Result<ImportPreview, VaultError> {
    let table = CsvTable::parse(text)?;
    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for (idx, row) in table.rows.iter().enumerate() {
        let folder = non_empty_opt(table.get(row, &["folder"]));
        let favorite = parse_boolish(table.get(row, &["favorite"]));
        let item_type = table.get(row, &["type"]).trim().to_ascii_lowercase();
        let name = table.get(row, &["name"]);
        let mut notes = table.get(row, &["notes"]).trim().to_string();
        let raw_fields = table.get(row, &["fields"]);
        let uri = table.get(row, &["login_uri"]);
        let raw_user = table.get(row, &["login_username"]);
        let password = table.get(row, &["login_password"]);
        let totp_raw = table.get(row, &["login_totp"]);

        let custom_fields: Vec<CustomField> = raw_fields
            .lines()
            .filter_map(|line| {
                let l = line.trim();
                if l.is_empty() {
                    return None;
                }
                let (label, value) = match l.split_once(':') {
                    Some((k, v)) => (k.trim().to_string(), v.trim().to_string()),
                    None => ("Field".to_string(), l.to_string()),
                };
                Some(CustomField {
                    id: Uuid::new_v4().to_string(),
                    label,
                    value,
                    sensitive: false,
                })
            })
            .collect();

        if item_type == "note" {
            let title = fallback_title(name, "", "", "Bitwarden Note");
            items.push(StagedImportItem {
                source_vault: folder,
                title,
                favorite,
                tags: Vec::new(),
                notes,
                backup_codes: Vec::new(),
                attachments: Vec::new(),
                data: ItemData::SecureNote(SecureNoteData {
                    document_type: "Secure Note".to_string(),
                    fields: custom_fields,
                }),
                updated_at: None,
            });
        } else {
            let urls = parse_url_list(uri);
            let first_url = urls.first().map(String::as_str).unwrap_or("");
            let title = fallback_title(name, first_url, raw_user, "Bitwarden Login");
            let (username, email) = split_user_and_email(raw_user, "");
            let totp = parse_flexible_otp(
                totp_raw,
                &title,
                if !email.is_empty() { &email } else { &username },
                &format!("Bitwarden CSV row {} ('{title}')", idx + 2),
                &mut warnings,
            );
            for cf in &custom_fields {
                append_note_line(&mut notes, &format!("{}: {}", cf.label, cf.value));
            }
            items.push(StagedImportItem {
                source_vault: folder,
                title,
                favorite,
                tags: Vec::new(),
                notes,
                backup_codes: Vec::new(),
                attachments: Vec::new(),
                data: ItemData::Login(LoginData {
                    urls,
                    username,
                    email,
                    password: password.to_string(),
                    totp,
                }),
                updated_at: None,
            });
        }
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::BitwardenCsv,
        items,
        warnings,
    ))
}

// ============================================================================
// 4. 1PASSWORD (.1pux ZIP & CSV)
// ============================================================================

fn parse_1password_1pux(bytes: &[u8]) -> Result<ImportPreview, VaultError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| VaultError::Import(format!("Invalid 1Password .1pux archive: {e}")))?;

    let mut target_idx: Option<usize> = None;
    for i in 0..archive.len() {
        if let Ok(f) = archive.by_index(i) {
            let name = f.name().to_ascii_lowercase();
            if name == "export.data" || name.ends_with("/export.data") {
                target_idx = Some(i);
                break;
            }
        }
    }

    let idx = target_idx.ok_or_else(|| {
        VaultError::Import("1Password .1pux archive is missing export.data.".to_string())
    })?;
    let mut entry = archive
        .by_index(idx)
        .map_err(|e| VaultError::Import(format!("Failed reading export.data: {e}")))?;
    let mut raw = Zeroizing::new(Vec::new());
    entry
        .read_to_end(&mut raw)
        .map_err(|e| VaultError::Import(format!("Failed decompressing export.data: {e}")))?;
    let text = Zeroizing::new(
        String::from_utf8(raw.to_vec())
            .map_err(|_| VaultError::Import("1Password export.data is not valid UTF-8.".to_string()))?,
    );

    let root: JsonValue = serde_json::from_str(strip_utf8_bom(&text))
        .map_err(|e| VaultError::Import(format!("Invalid 1Password export.data JSON: {e}")))?;

    let accounts = root
        .get("accounts")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            VaultError::Import("1Password export.data is missing 'accounts'.".to_string())
        })?;

    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for acc in accounts {
        let Some(vaults) = acc.get("vaults").and_then(|v| v.as_array()) else {
            continue;
        };
        for vault in vaults {
            let vault_name = vault
                .get("attrs")
                .and_then(|a| a.get("name"))
                .and_then(|s| s.as_str())
                .and_then(non_empty_opt);

            let Some(v_items) = vault.get("items").and_then(|v| v.as_array()) else {
                continue;
            };

            for item in v_items {
                if json_str(item, "state").eq_ignore_ascii_case("trashed") {
                    continue;
                }
                let cat = json_str(item, "categoryUuid");
                let favorite = item.get("favIndex").and_then(|v| v.as_i64()).unwrap_or(0) > 0;
                let updated_at = item
                    .get("updatedAt")
                    .and_then(|v| v.as_i64())
                    .and_then(unix_to_rfc3339);

                let overview = item.get("overview").unwrap_or(&JsonValue::Null);
                let details = item.get("details").unwrap_or(&JsonValue::Null);

                let ov_title = json_str(overview, "title");
                let mut urls = Vec::new();
                let primary_url = json_str(overview, "url").trim();
                if !primary_url.is_empty() {
                    urls.push(primary_url.to_string());
                }
                if let Some(u_arr) = overview.get("urls").and_then(|v| v.as_array()) {
                    for u in u_arr {
                        let s = json_str(u, "url").trim();
                        if !s.is_empty() && !urls.iter().any(|e| e == s) {
                            urls.push(s.to_string());
                        }
                    }
                }
                let tags: Vec<String> = overview
                    .get("tags")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();

                let mut notes = json_str(details, "notesPlain").trim().to_string();

                let mut login_username = String::new();
                let mut login_password = String::new();
                if let Some(lfields) = details.get("loginFields").and_then(|v| v.as_array()) {
                    for lf in lfields {
                        let designation = json_str(lf, "designation").to_ascii_lowercase();
                        let fname = json_str(lf, "name").to_ascii_lowercase();
                        let val = json_str(lf, "value");
                        if val.is_empty() {
                            continue;
                        }
                        if designation == "username" || (login_username.is_empty() && fname.contains("user")) {
                            login_username = val.to_string();
                        } else if designation == "password" || (login_password.is_empty() && fname.contains("pass")) {
                            login_password = val.to_string();
                        }
                    }
                }

                // Collect section fields & TOTP
                let mut totp_raw = String::new();
                let mut section_fields: Vec<CustomField> = Vec::new();
                let mut card = BankCardData {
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
                };

                if let Some(sections) = details.get("sections").and_then(|v| v.as_array()) {
                    for sec in sections {
                        let Some(sfields) = sec.get("fields").and_then(|v| v.as_array()) else {
                            continue;
                        };
                        for sf in sfields {
                            let ftitle = json_str(sf, "title").trim();
                            let fid = json_str(sf, "id").to_ascii_lowercase();
                            let fval = sf.get("value").unwrap_or(&JsonValue::Null);

                            if let Some(t) = fval.get("totp").and_then(|v| v.as_str()) {
                                if totp_raw.is_empty() && !t.trim().is_empty() {
                                    totp_raw = t.trim().to_string();
                                }
                                continue;
                            }

                            let (val_str, sensitive) = extract_1pux_field_value(fval);
                            if val_str.is_empty() {
                                continue;
                            }

                            if cat == "002" {
                                let key = if !fid.is_empty() { fid.as_str() } else { ftitle };
                                match key.to_ascii_lowercase().as_str() {
                                    "cardholder" | "cardholder name" => card.account_holder = val_str,
                                    "ccnum" | "number" | "card number" => card.card_number = val_str,
                                    "cvv" | "verification number" => card.cvv = val_str,
                                    "expiry" | "expiry date" => card.expiry = val_str,
                                    "pin" => card.atm_pin = val_str,
                                    "bank" | "type" | "issuing bank" => {
                                        if card.institution_name.is_empty() {
                                            card.institution_name = val_str;
                                        }
                                    }
                                    "phone" | "phone local" | "phone toll free" => {
                                        if card.helpline_phone.is_empty() {
                                            card.helpline_phone = val_str;
                                        }
                                    }
                                    _ => {
                                        let label = if ftitle.is_empty() { &fid } else { ftitle };
                                        append_note_line(&mut notes, &format!("{label}: {val_str}"));
                                    }
                                }
                            } else {
                                let label = if ftitle.is_empty() {
                                    fid.clone()
                                } else {
                                    ftitle.to_string()
                                };
                                section_fields.push(CustomField {
                                    id: Uuid::new_v4().to_string(),
                                    label,
                                    value: val_str,
                                    sensitive,
                                });
                            }
                        }
                    }
                }

                if cat == "002" {
                    let title = fallback_title(ov_title, "", "", "1Password Card");
                    if card.institution_name.is_empty() {
                        card.institution_name = title.clone();
                    }
                    items.push(StagedImportItem {
                        source_vault: vault_name.clone(),
                        title,
                        favorite,
                        tags,
                        notes,
                        backup_codes: Vec::new(),
                        attachments: Vec::new(),
                        data: ItemData::BankCard(card),
                        updated_at,
                    });
                } else if cat == "003" || cat == "004" || (cat != "001" && login_password.is_empty() && login_username.is_empty()) {
                    let doc_type = if cat == "004" { "Identity" } else { "Secure Note" };
                    let title = fallback_title(ov_title, "", "", "1Password Note");
                    items.push(StagedImportItem {
                        source_vault: vault_name.clone(),
                        title,
                        favorite,
                        tags,
                        notes,
                        backup_codes: Vec::new(),
                        attachments: Vec::new(),
                        data: ItemData::SecureNote(SecureNoteData {
                            document_type: doc_type.to_string(),
                            fields: section_fields,
                        }),
                        updated_at,
                    });
                } else {
                    let first_url = urls.first().map(String::as_str).unwrap_or("");
                    let title = fallback_title(ov_title, first_url, &login_username, "1Password Login");
                    let (username, email) = split_user_and_email(&login_username, "");
                    let totp = parse_flexible_otp(
                        &totp_raw,
                        &title,
                        if !email.is_empty() { &email } else { &username },
                        &format!("1Password '{title}'"),
                        &mut warnings,
                    );
                    for sf in &section_fields {
                        append_note_line(&mut notes, &format!("{}: {}", sf.label, sf.value));
                    }
                    items.push(StagedImportItem {
                        source_vault: vault_name.clone(),
                        title,
                        favorite,
                        tags,
                        notes,
                        backup_codes: Vec::new(),
                        attachments: Vec::new(),
                        data: ItemData::Login(LoginData {
                            urls,
                            username,
                            email,
                            password: login_password,
                            totp,
                        }),
                        updated_at,
                    });
                }
            }
        }
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::OnePassword1Pux,
        items,
        warnings,
    ))
}

fn extract_1pux_field_value(fval: &JsonValue) -> (String, bool) {
    if let Some(s) = fval.get("string").and_then(|v| v.as_str()) {
        return (s.trim().to_string(), false);
    }
    if let Some(s) = fval.get("concealed").and_then(|v| v.as_str()) {
        return (s.trim().to_string(), true);
    }
    if let Some(s) = fval.get("creditCardNumber").and_then(|v| v.as_str()) {
        return (s.trim().to_string(), true);
    }
    if let Some(s) = fval.get("creditCardType").and_then(|v| v.as_str()) {
        return (s.trim().to_string(), false);
    }
    if let Some(s) = fval.get("url").and_then(|v| v.as_str()) {
        return (s.trim().to_string(), false);
    }
    if let Some(s) = fval.get("phone").and_then(|v| v.as_str()) {
        return (s.trim().to_string(), false);
    }
    if let Some(email) = fval
        .get("email")
        .and_then(|e| e.get("email_address"))
        .and_then(|v| v.as_str())
    {
        return (email.trim().to_string(), false);
    }
    if let Some(my) = fval.get("monthYear").and_then(|v| v.as_i64()) {
        let yyyy = my / 100;
        let mm = my % 100;
        if (1..=12).contains(&mm) && yyyy >= 1900 {
            return (format!("{mm:02}/{:02}", yyyy % 100), false);
        }
        return (my.to_string(), false);
    }
    (String::new(), false)
}

fn parse_1password_csv(text: &str) -> Result<ImportPreview, VaultError> {
    let table = CsvTable::parse(text)?;
    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for (idx, row) in table.rows.iter().enumerate() {
        let title_raw = table.get(row, &["title", "name"]);
        let url = table.get(row, &["url", "website"]);
        let raw_user = table.get(row, &["username"]);
        let password = table.get(row, &["password"]);
        let otpauth = table.get(row, &["otpauth", "totp", "one-time password"]);
        let favorite = parse_boolish(table.get(row, &["favorite"]));
        let tags = parse_tag_list(table.get(row, &["tags"]));
        let notes = table.get(row, &["notes", "note"]).trim().to_string();
        let vault = non_empty_opt(table.get(row, &["vault"]));
        let item_type = table.get(row, &["type"]).trim().to_ascii_lowercase();

        if item_type == "secure note" || item_type == "note" {
            let title = fallback_title(title_raw, "", "", "1Password Note");
            items.push(StagedImportItem {
                source_vault: vault,
                title,
                favorite,
                tags,
                notes,
                backup_codes: Vec::new(),
                attachments: Vec::new(),
                data: ItemData::SecureNote(SecureNoteData {
                    document_type: "Secure Note".to_string(),
                    fields: Vec::new(),
                }),
                updated_at: None,
            });
            continue;
        }

        let title = fallback_title(title_raw, url, raw_user, "1Password Login");
        let (username, email) = split_user_and_email(raw_user, "");
        let totp = parse_flexible_otp(
            otpauth,
            &title,
            if !email.is_empty() { &email } else { &username },
            &format!("1Password CSV row {} ('{title}')", idx + 2),
            &mut warnings,
        );

        items.push(StagedImportItem {
            source_vault: vault,
            title,
            favorite,
            tags,
            notes,
            backup_codes: Vec::new(),
            attachments: Vec::new(),
            data: ItemData::Login(LoginData {
                urls: parse_url_list(url),
                username,
                email,
                password: password.to_string(),
                totp,
            }),
            updated_at: None,
        });
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::OnePasswordCsv,
        items,
        warnings,
    ))
}

// ============================================================================
// 5. KEEPASS / KEEPASSXC (.kdbx 3.x/4.x & CSV)
// ============================================================================

fn parse_keepass_kdbx(bytes: &[u8], passphrase: &str) -> Result<ImportPreview, VaultError> {
    let key = DatabaseKey::new().with_password(passphrase);
    let db = KdbxDatabase::open(&mut Cursor::new(bytes), key).map_err(|err| match err {
        DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey)
        | DatabaseOpenError::DatabaseIntegrity(DatabaseIntegrityError::HeaderHashMismatch) => {
            VaultError::DecryptionFailed
        }
        other => VaultError::Import(format!("Failed to open KeePass .kdbx database: {other}")),
    })?;

    let recycle_uuid = db.meta.recyclebin_uuid;
    let mut items = Vec::new();
    let mut warnings = Vec::new();

    // Also resolve KDBX3/KDBX4 binary attachment pools if present in header or meta
    let has_binary_pool =
        !db.header_attachments.is_empty() || !db.meta.binaries.binaries.is_empty();
    let mut kdbx_binary_refs: HashMap<Uuid, Vec<(String, Vec<u8>)>> = HashMap::new();
    if has_binary_pool {
        if let Ok(xml_bytes) = KdbxDatabase::get_xml(
            &mut Cursor::new(bytes),
            DatabaseKey::new().with_password(passphrase),
        ) {
            let xml_str = Zeroizing::new(String::from_utf8_lossy(&xml_bytes).into_owned());
            collect_kdbx_xml_binary_refs(&xml_str, &db, &mut kdbx_binary_refs);
        }
    }

    walk_kdbx_group(
        &db.root,
        None,
        true,
        recycle_uuid,
        &kdbx_binary_refs,
        &mut items,
        &mut warnings,
    );

    Ok(ImportPreview::from_staged(
        ImportFormat::KeePassKdbx,
        items,
        warnings,
    ))
}

fn collect_kdbx_xml_binary_refs(
    xml: &str,
    db: &KdbxDatabase,
    out: &mut HashMap<Uuid, Vec<(String, Vec<u8>)>>,
) {
    // Lightweight scan of `<Entry>...</Entry>` blocks for `<UUID>` and `<Binary><Key>..</Key><Value Ref=".."/></Binary>`
    let mut rest = xml;
    while let Some(start) = rest.find("<Entry>") {
        rest = &rest[start + 7..];
        let Some(end) = rest.find("</Entry>") else {
            break;
        };
        let block = &rest[..end];
        rest = &rest[end + 8..];

        // Exclude nested `<History>...</History>` to avoid duplicate old binary refs
        let entry_body = match block.find("<History>") {
            Some(h) => &block[..h],
            None => block,
        };

        let Some(uuid_b64) = extract_xml_tag_text(entry_body, "UUID") else {
            continue;
        };
        let Ok(uuid_bytes) = B64.decode(uuid_b64.trim()) else {
            continue;
        };
        let Ok(entry_uuid) = Uuid::from_slice(&uuid_bytes) else {
            continue;
        };

        let mut scan = entry_body;
        while let Some(bstart) = scan.find("<Binary>") {
            scan = &scan[bstart + 8..];
            let Some(bend) = scan.find("</Binary>") else {
                break;
            };
            let bblock = &scan[..bend];
            scan = &scan[bend + 9..];

            let Some(key_name) = extract_xml_tag_text(bblock, "Key") else {
                continue;
            };
            let Some(ref_attr) = extract_xml_attr(bblock, "Ref") else {
                continue;
            };

            let resolved: Option<&[u8]> = ref_attr
                .parse::<usize>()
                .ok()
                .and_then(|idx| db.header_attachments.get(idx))
                .map(|ha| ha.content.as_slice())
                .or_else(|| {
                    db.meta
                        .binaries
                        .binaries
                        .iter()
                        .find(|b| b.identifier.as_deref() == Some(ref_attr))
                        .map(|b| b.content.as_slice())
                });

            if let Some(content) = resolved {
                out.entry(entry_uuid)
                    .or_default()
                    .push((key_name.to_string(), content.to_vec()));
            }
        }
    }
}

fn extract_xml_tag_text<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = block.find(&open)? + open.len();
    let e = block[s..].find(&close)?;
    Some(&block[s..s + e])
}

fn extract_xml_attr<'a>(block: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}=\"");
    let s = block.find(&needle)? + needle.len();
    let e = block[s..].find('"')?;
    Some(&block[s..s + e])
}

fn walk_kdbx_group(
    group: &KdbxGroup,
    parent_path: Option<&str>,
    is_root: bool,
    recycle_uuid: Option<Uuid>,
    kdbx_binary_refs: &HashMap<Uuid, Vec<(String, Vec<u8>)>>,
    items: &mut Vec<StagedImportItem>,
    warnings: &mut Vec<String>,
) {
    if !is_root {
        if recycle_uuid == Some(group.uuid) || group.name.eq_ignore_ascii_case("Recycle Bin") {
            return;
        }
    }

    let current_vault_name: Option<String> = if is_root {
        None
    } else {
        let name = group.name.trim();
        if name.is_empty() {
            parent_path.map(str::to_string)
        } else if let Some(parent) = parent_path {
            Some(format!("{parent}/{name}"))
        } else {
            Some(name.to_string())
        }
    };

    for entry in &group.entries {
        if let Some(staged) =
            convert_kdbx_entry(entry, current_vault_name.clone(), kdbx_binary_refs, warnings)
        {
            items.push(staged);
        }
    }

    for child in &group.groups {
        walk_kdbx_group(
            child,
            current_vault_name.as_deref(),
            false,
            recycle_uuid,
            kdbx_binary_refs,
            items,
            warnings,
        );
    }
}

fn convert_kdbx_entry(
    entry: &KdbxEntry,
    source_vault: Option<String>,
    kdbx_binary_refs: &HashMap<Uuid, Vec<(String, Vec<u8>)>>,
    warnings: &mut Vec<String>,
) -> Option<StagedImportItem> {
    let raw_title = entry.get_title().unwrap_or("");
    let raw_user = entry.get_username().unwrap_or("");
    let raw_pass = entry.get_password().unwrap_or("");
    let raw_url = entry.get_url().unwrap_or("");
    let raw_notes = entry.get("Notes").unwrap_or("");
    let raw_email = entry.get("Email").unwrap_or("");
    let extra_urls = entry.get("Additional URLs").unwrap_or("");

    let mut urls = parse_url_list(raw_url);
    for u in parse_url_list(extra_urls) {
        if !urls.iter().any(|e| e == &u) {
            urls.push(u);
        }
    }

    let title = fallback_title(raw_title, raw_url, raw_user, "KeePass Entry");

    // Extract OTP (KeePassXC `otp`, KeeTrayTOTP `TOTP Seed` + `TOTP Settings`, KeePass 2.47+ `TimeOtp-Secret-Base32`)
    let totp = extract_kdbx_otp(entry, &title, raw_user, warnings);

    // Extract binary attachments (respecting 10 MiB cap)
    let mut attachments = Vec::new();
    let now = Utc::now().to_rfc3339();
    for (key, val) in &entry.fields {
        if let KdbxValue::Bytes(raw_bytes) = val {
            if raw_bytes.is_empty() {
                continue;
            }
            if raw_bytes.len() > MAX_ATTACHMENT_BYTES {
                warnings.push(format!(
                    "KeePass '{title}': skipped attachment '{key}' (exceeds 10 MiB limit)."
                ));
                continue;
            }
            attachments.push(EncryptedAttachment {
                id: Uuid::new_v4().to_string(),
                filename: key.clone(),
                mime_type: guess_mime_from_name(key).to_string(),
                size_bytes: raw_bytes.len(),
                added_at: now.clone(),
                data_b64: B64.encode(raw_bytes),
            });
        }
    }
    if let Some(pool_atts) = kdbx_binary_refs.get(&entry.uuid) {
        for (name, raw_bytes) in pool_atts {
            if raw_bytes.is_empty() {
                continue;
            }
            if raw_bytes.len() > MAX_ATTACHMENT_BYTES {
                warnings.push(format!(
                    "KeePass '{title}': skipped attachment '{name}' (exceeds 10 MiB limit)."
                ));
                continue;
            }
            if !attachments.iter().any(|a| a.filename == *name) {
                attachments.push(EncryptedAttachment {
                    id: Uuid::new_v4().to_string(),
                    filename: name.clone(),
                    mime_type: guess_mime_from_name(name).to_string(),
                    size_bytes: raw_bytes.len(),
                    added_at: now.clone(),
                    data_b64: B64.encode(raw_bytes),
                });
            }
        }
    }

    let updated_at = entry
        .times
        .get_last_modification()
        .map(|dt| dt.and_utc().to_rfc3339());

    // Detect BankCard entries (including round-tripped WSS Vault KDBX exports)
    let has_bank_fields = entry.get("Card Number").is_some()
        || entry.get("Account Number").is_some()
        || entry.get("CVV").is_some()
        || entry.get("ATM PIN").is_some()
        || entry.get("IFSC / Routing / SWIFT").is_some();

    let mut notes = raw_notes.trim().to_string();

    if has_bank_fields {
        let data = ItemData::BankCard(BankCardData {
            institution_name: entry.get("Institution").unwrap_or("").trim().to_string(),
            account_holder: entry.get("Account Holder").unwrap_or("").trim().to_string(),
            customer_id: raw_user.trim().to_string(),
            netbanking_password: raw_pass.to_string(),
            account_number: entry.get("Account Number").unwrap_or("").trim().to_string(),
            routing_code: entry
                .get("IFSC / Routing / SWIFT")
                .unwrap_or("")
                .trim()
                .to_string(),
            card_number: entry.get("Card Number").unwrap_or("").trim().to_string(),
            expiry: entry.get("Card Expiry").unwrap_or("").trim().to_string(),
            cvv: entry.get("CVV").unwrap_or("").trim().to_string(),
            atm_pin: entry.get("ATM PIN").unwrap_or("").trim().to_string(),
            helpline_phone: entry.get("Helpline").unwrap_or("").trim().to_string(),
        });
        return Some(StagedImportItem {
            source_vault,
            title,
            favorite: false,
            tags: entry.tags.clone(),
            notes,
            backup_codes: Vec::new(),
            attachments,
            data,
            updated_at,
        });
    }

    // Standalone Authenticator entry (has OTP, no password, no URL)
    if let Some(otp_cfg) = totp.clone() {
        if raw_pass.is_empty() && urls.is_empty() {
            return Some(StagedImportItem {
                source_vault,
                title,
                favorite: false,
                tags: entry.tags.clone(),
                notes,
                backup_codes: Vec::new(),
                attachments,
                data: ItemData::Authenticator(AuthenticatorData { otp: otp_cfg }),
                updated_at,
            });
        }
    }

    // Collect custom string attributes (excluding standard fields)
    let mut custom_fields: Vec<CustomField> = Vec::new();
    for (key, val) in &entry.fields {
        if matches!(
            key.as_str(),
            "Title"
                | "UserName"
                | "Password"
                | "URL"
                | "Notes"
                | "Email"
                | "Additional URLs"
                | "otp"
                | "TOTP Seed"
                | "TOTP Settings"
                | "TimeOtp-Secret-Base32"
                | "TimeOtp-Period"
                | "TimeOtp-Length"
                | "TimeOtp-Algorithm"
                | "Document Type"
                | "Issuer"
        ) {
            continue;
        }
        match val {
            KdbxValue::Unprotected(s) if !s.trim().is_empty() => {
                custom_fields.push(CustomField {
                    id: Uuid::new_v4().to_string(),
                    label: key.clone(),
                    value: s.clone(),
                    sensitive: false,
                });
            }
            KdbxValue::Protected(p) => {
                if let Ok(s) = std::str::from_utf8(p.unsecure()) {
                    if !s.trim().is_empty() {
                        custom_fields.push(CustomField {
                            id: Uuid::new_v4().to_string(),
                            label: key.clone(),
                            value: s.to_string(),
                            sensitive: true,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    custom_fields.sort_by(|a, b| a.label.cmp(&b.label));

    // Secure Note when there is no password, no URL, no username, and no OTP
    if raw_pass.is_empty() && urls.is_empty() && raw_user.is_empty() && totp.is_none() {
        let doc_type = entry
            .get("Document Type")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Secure Note")
            .to_string();
        if raw_title.is_empty() && notes.is_empty() && custom_fields.is_empty() && attachments.is_empty() {
            return None;
        }
        return Some(StagedImportItem {
            source_vault,
            title,
            favorite: false,
            tags: entry.tags.clone(),
            notes,
            backup_codes: Vec::new(),
            attachments,
            data: ItemData::SecureNote(SecureNoteData {
                document_type: doc_type,
                fields: custom_fields,
            }),
            updated_at,
        });
    }

    // Standard Login
    for cf in &custom_fields {
        append_note_line(&mut notes, &format!("{}: {}", cf.label, cf.value));
    }
    let (username, email) = split_user_and_email(raw_user, raw_email);

    Some(StagedImportItem {
        source_vault,
        title,
        favorite: false,
        tags: entry.tags.clone(),
        notes,
        backup_codes: Vec::new(),
        attachments,
        data: ItemData::Login(LoginData {
            urls,
            username,
            email,
            password: raw_pass.to_string(),
            totp,
        }),
        updated_at,
    })
}

fn extract_kdbx_otp(
    entry: &KdbxEntry,
    title: &str,
    username: &str,
    warnings: &mut Vec<String>,
) -> Option<OtpConfig> {
    if let Some(otp_val) = entry.get_raw_otp_value() {
        return parse_flexible_otp(
            otp_val,
            entry.get("Issuer").unwrap_or(title),
            username,
            &format!("KeePass '{title}'"),
            warnings,
        );
    }

    if let Some(seed) = entry.get("TOTP Seed") {
        let mut cfg = parse_flexible_otp(
            seed,
            title,
            username,
            &format!("KeePass '{title}' (TOTP Seed)"),
            warnings,
        )?;
        if let Some(settings) = entry.get("TOTP Settings") {
            let parts: Vec<&str> = settings.split(';').collect();
            if let Some(p) = parts.first().and_then(|s| s.trim().parse::<u64>().ok()) {
                if p > 0 {
                    cfg.period = p;
                }
            }
            if let Some(d) = parts.get(1).and_then(|s| s.trim().parse::<u32>().ok()) {
                if d == 6 || d == 8 {
                    cfg.digits = d;
                }
            }
        }
        return Some(cfg);
    }

    if let Some(seed) = entry.get("TimeOtp-Secret-Base32") {
        let mut cfg = parse_flexible_otp(
            seed,
            title,
            username,
            &format!("KeePass '{title}' (TimeOtp)"),
            warnings,
        )?;
        if let Some(p) = entry
            .get("TimeOtp-Period")
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            if p > 0 {
                cfg.period = p;
            }
        }
        if let Some(d) = entry
            .get("TimeOtp-Length")
            .and_then(|s| s.trim().parse::<u32>().ok())
        {
            if d == 6 || d == 8 {
                cfg.digits = d;
            }
        }
        if let Some(algo) = entry.get("TimeOtp-Algorithm") {
            if let Ok(parsed) = OtpAlgorithm::from_uri_str(algo.trim_start_matches("HMAC-")) {
                cfg.algorithm = parsed;
            }
        }
        return Some(cfg);
    }

    None
}

fn parse_keepassxc_csv(text: &str) -> Result<ImportPreview, VaultError> {
    let table = CsvTable::parse(text)?;
    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for (idx, row) in table.rows.iter().enumerate() {
        let raw_group = table.get(row, &["group"]).trim();
        let cleaned_group = raw_group
            .strip_prefix("Root/")
            .or_else(|| raw_group.strip_prefix("root/"))
            .unwrap_or(raw_group);
        let source_vault = if cleaned_group.eq_ignore_ascii_case("Root") {
            None
        } else {
            non_empty_opt(cleaned_group)
        };

        let title_raw = table.get(row, &["title"]);
        let raw_user = table.get(row, &["username"]);
        let password = table.get(row, &["password"]);
        let url = table.get(row, &["url"]);
        let notes = table.get(row, &["notes"]).trim().to_string();
        let totp_raw = table.get(row, &["totp"]);
        let updated_at = non_empty_opt(table.get(row, &["last modified"]));

        let title = fallback_title(title_raw, url, raw_user, "KeePassXC Entry");
        let (username, email) = split_user_and_email(raw_user, "");
        let totp = parse_flexible_otp(
            totp_raw,
            &title,
            if !email.is_empty() { &email } else { &username },
            &format!("KeePassXC CSV row {} ('{title}')", idx + 2),
            &mut warnings,
        );

        items.push(StagedImportItem {
            source_vault,
            title,
            favorite: false,
            tags: Vec::new(),
            notes,
            backup_codes: Vec::new(),
            attachments: Vec::new(),
            data: ItemData::Login(LoginData {
                urls: parse_url_list(url),
                username,
                email,
                password: password.to_string(),
                totp,
            }),
            updated_at,
        });
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::KeePassXcCsv,
        items,
        warnings,
    ))
}

// ============================================================================
// 6. APPLE PASSWORDS / ICLOUD KEYCHAIN CSV
// ============================================================================

fn parse_apple_csv(text: &str) -> Result<ImportPreview, VaultError> {
    let table = CsvTable::parse(text)?;
    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for (idx, row) in table.rows.iter().enumerate() {
        let title_raw = table.get(row, &["title"]);
        let url = table.get(row, &["url"]);
        let raw_user = table.get(row, &["username"]);
        let password = table.get(row, &["password"]);
        let notes = table.get(row, &["notes"]).trim().to_string();
        let otpauth = table.get(row, &["otpauth"]);

        let title = fallback_title(title_raw, url, raw_user, "Apple Login");
        let (username, email) = split_user_and_email(raw_user, "");
        let totp = parse_flexible_otp(
            otpauth,
            &title,
            if !email.is_empty() { &email } else { &username },
            &format!("Apple Passwords row {} ('{title}')", idx + 2),
            &mut warnings,
        );

        items.push(StagedImportItem {
            source_vault: None,
            title,
            favorite: false,
            tags: Vec::new(),
            notes,
            backup_codes: Vec::new(),
            attachments: Vec::new(),
            data: ItemData::Login(LoginData {
                urls: parse_url_list(url),
                username,
                email,
                password: password.to_string(),
                totp,
            }),
            updated_at: None,
        });
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::ApplePasswordsCsv,
        items,
        warnings,
    ))
}

// ============================================================================
// 7. FIREFOX LOCKWISE CSV
// ============================================================================

fn parse_firefox_csv(text: &str) -> Result<ImportPreview, VaultError> {
    let table = CsvTable::parse(text)?;
    let mut items = Vec::new();
    let warnings = Vec::new();

    for row in &table.rows {
        let url = table.get(row, &["url"]);
        let raw_user = table.get(row, &["username"]);
        let password = table.get(row, &["password"]);
        let updated_at = table
            .get(row, &["timepasswordchanged", "timelastused"])
            .trim()
            .parse::<i64>()
            .ok()
            .and_then(unix_to_rfc3339);

        if url.trim().is_empty() && raw_user.trim().is_empty() && password.is_empty() {
            continue;
        }

        let title = fallback_title("", url, raw_user, "Firefox Login");
        let (username, email) = split_user_and_email(raw_user, "");

        items.push(StagedImportItem {
            source_vault: None,
            title,
            favorite: false,
            tags: Vec::new(),
            notes: String::new(),
            backup_codes: Vec::new(),
            attachments: Vec::new(),
            data: ItemData::Login(LoginData {
                urls: parse_url_list(url),
                username,
                email,
                password: password.to_string(),
                totp: None,
            }),
            updated_at,
        });
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::FirefoxCsv,
        items,
        warnings,
    ))
}

// ============================================================================
// 8. LASTPASS CSV
// ============================================================================

fn parse_lastpass_csv(text: &str) -> Result<ImportPreview, VaultError> {
    let table = CsvTable::parse(text)?;
    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for (idx, row) in table.rows.iter().enumerate() {
        let url = table.get(row, &["url"]);
        let raw_user = table.get(row, &["username"]);
        let password = table.get(row, &["password"]);
        let totp_raw = table.get(row, &["totp"]);
        let extra = table.get(row, &["extra"]).trim().to_string();
        let name = table.get(row, &["name"]);
        let grouping = non_empty_opt(&table.get(row, &["grouping"]).replace('\\', "/"));
        let favorite = parse_boolish(table.get(row, &["fav"]));

        if url.trim().eq_ignore_ascii_case("http://sn") {
            let title = fallback_title(name, "", "", "LastPass Note");
            let mut doc_type = "Secure Note".to_string();
            let mut fields = Vec::new();
            for line in extra.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let kk = k.trim();
                    let vv = v.trim();
                    if kk.eq_ignore_ascii_case("NoteType") && !vv.is_empty() {
                        doc_type = vv.to_string();
                    } else if !kk.is_empty() && !vv.is_empty() && !kk.eq_ignore_ascii_case("Language") {
                        fields.push(CustomField {
                            id: Uuid::new_v4().to_string(),
                            label: kk.to_string(),
                            value: vv.to_string(),
                            sensitive: kk.to_ascii_lowercase().contains("password")
                                || kk.to_ascii_lowercase().contains("pin")
                                || kk.to_ascii_lowercase().contains("key"),
                        });
                    }
                }
            }
            items.push(StagedImportItem {
                source_vault: grouping,
                title,
                favorite,
                tags: Vec::new(),
                notes: extra,
                backup_codes: Vec::new(),
                attachments: Vec::new(),
                data: ItemData::SecureNote(SecureNoteData {
                    document_type: doc_type,
                    fields,
                }),
                updated_at: None,
            });
        } else {
            let title = fallback_title(name, url, raw_user, "LastPass Login");
            let (username, email) = split_user_and_email(raw_user, "");
            let totp = parse_flexible_otp(
                totp_raw,
                &title,
                if !email.is_empty() { &email } else { &username },
                &format!("LastPass row {} ('{title}')", idx + 2),
                &mut warnings,
            );
            items.push(StagedImportItem {
                source_vault: grouping,
                title,
                favorite,
                tags: Vec::new(),
                notes: extra,
                backup_codes: Vec::new(),
                attachments: Vec::new(),
                data: ItemData::Login(LoginData {
                    urls: parse_url_list(url),
                    username,
                    email,
                    password: password.to_string(),
                    totp,
                }),
                updated_at: None,
            });
        }
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::LastPassCsv,
        items,
        warnings,
    ))
}

// ============================================================================
// 9. DASHLANE CSV & NORDPASS CSV
// ============================================================================

fn parse_dashlane_csv(text: &str) -> Result<ImportPreview, VaultError> {
    let table = CsvTable::parse(text)?;
    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for (idx, row) in table.rows.iter().enumerate() {
        let u1 = table.get(row, &["username"]).trim();
        let u2 = table.get(row, &["username2"]).trim();
        let u3 = table.get(row, &["username3"]).trim();
        let title_raw = table.get(row, &["title"]);
        let password = table.get(row, &["password"]);
        let mut notes = table.get(row, &["note"]).trim().to_string();
        let url = table.get(row, &["url"]);
        let category = non_empty_opt(table.get(row, &["category"]));
        let otp_secret = table.get(row, &["otpsecret"]);

        let primary_user = if !u1.is_empty() {
            u1
        } else if !u2.is_empty() {
            u2
        } else {
            u3
        };
        let extra_email = if !u1.contains('@') && u2.contains('@') {
            u2
        } else if !u1.contains('@') && u3.contains('@') {
            u3
        } else {
            ""
        };
        if !u2.is_empty() && u2 != primary_user && u2 != extra_email {
            append_note_line(&mut notes, &format!("Username 2: {u2}"));
        }
        if !u3.is_empty() && u3 != primary_user && u3 != extra_email {
            append_note_line(&mut notes, &format!("Username 3: {u3}"));
        }

        let (username, email) = split_user_and_email(primary_user, extra_email);
        let title = fallback_title(title_raw, url, primary_user, "Dashlane Login");
        let totp = parse_flexible_otp(
            otp_secret,
            &title,
            if !email.is_empty() { &email } else { &username },
            &format!("Dashlane row {} ('{title}')", idx + 2),
            &mut warnings,
        );

        items.push(StagedImportItem {
            source_vault: category,
            title,
            favorite: false,
            tags: Vec::new(),
            notes,
            backup_codes: Vec::new(),
            attachments: Vec::new(),
            data: ItemData::Login(LoginData {
                urls: parse_url_list(url),
                username,
                email,
                password: password.to_string(),
                totp,
            }),
            updated_at: None,
        });
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::DashlaneCsv,
        items,
        warnings,
    ))
}

fn parse_nordpass_csv(text: &str) -> Result<ImportPreview, VaultError> {
    let table = CsvTable::parse(text)?;
    let mut items = Vec::new();
    let warnings = Vec::new();

    for row in &table.rows {
        let name = table.get(row, &["name"]);
        let url = table.get(row, &["url"]);
        let raw_user = table.get(row, &["username"]);
        let password = table.get(row, &["password"]);
        let mut notes = table.get(row, &["note"]).trim().to_string();
        let cardholder = table.get(row, &["cardholdername"]).trim();
        let cardnumber = table.get(row, &["cardnumber"]).trim();
        let cvc = table.get(row, &["cvc"]).trim();
        let expiry = table.get(row, &["expirydate"]).trim();
        let zipcode = table.get(row, &["zipcode"]).trim();
        let folder = non_empty_opt(table.get(row, &["folder"]));
        let item_type = table.get(row, &["type"]).trim().to_ascii_lowercase();

        if !cardnumber.is_empty() || !cardholder.is_empty() || item_type == "credit_card" {
            let title = fallback_title(name, "", cardholder, "NordPass Card");
            if !zipcode.is_empty() {
                append_note_line(&mut notes, &format!("ZIP Code: {zipcode}"));
            }
            items.push(StagedImportItem {
                source_vault: folder,
                title: title.clone(),
                favorite: false,
                tags: Vec::new(),
                notes,
                backup_codes: Vec::new(),
                attachments: Vec::new(),
                data: ItemData::BankCard(BankCardData {
                    institution_name: title,
                    account_holder: cardholder.to_string(),
                    customer_id: String::new(),
                    netbanking_password: String::new(),
                    account_number: String::new(),
                    routing_code: String::new(),
                    card_number: cardnumber.to_string(),
                    expiry: normalize_card_expiry(expiry),
                    cvv: cvc.to_string(),
                    atm_pin: String::new(),
                    helpline_phone: String::new(),
                }),
                updated_at: None,
            });
        } else if (password.is_empty() && raw_user.trim().is_empty() && url.trim().is_empty())
            || item_type == "note"
        {
            let title = fallback_title(name, "", "", "NordPass Note");
            items.push(StagedImportItem {
                source_vault: folder,
                title,
                favorite: false,
                tags: Vec::new(),
                notes,
                backup_codes: Vec::new(),
                attachments: Vec::new(),
                data: ItemData::SecureNote(SecureNoteData {
                    document_type: "Secure Note".to_string(),
                    fields: Vec::new(),
                }),
                updated_at: None,
            });
        } else {
            let title = fallback_title(name, url, raw_user, "NordPass Login");
            let (username, email) = split_user_and_email(raw_user, "");
            items.push(StagedImportItem {
                source_vault: folder,
                title,
                favorite: false,
                tags: Vec::new(),
                notes,
                backup_codes: Vec::new(),
                attachments: Vec::new(),
                data: ItemData::Login(LoginData {
                    urls: parse_url_list(url),
                    username,
                    email,
                    password: password.to_string(),
                    totp: None,
                }),
                updated_at: None,
            });
        }
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::NordPassCsv,
        items,
        warnings,
    ))
}

// ============================================================================
// 10. 2FA AUTHENTICATOR EXPORTS (AEGIS, 2FAS, ENTE / OTPAUTH TXT)
// ============================================================================

fn parse_aegis_json(text: &str) -> Result<ImportPreview, VaultError> {
    let root: JsonValue = serde_json::from_str(text)
        .map_err(|e| VaultError::Import(format!("Invalid Aegis JSON: {e}")))?;

    if let Some(db_val) = root.get("db") {
        if db_val.is_string() {
            return Err(VaultError::Import(
                "This Aegis export is encrypted. Export an unencrypted plain-JSON vault from Aegis."
                    .to_string(),
            ));
        }
    }

    let entries = root
        .get("db")
        .and_then(|d| d.get("entries"))
        .or_else(|| root.get("entries"))
        .and_then(|e| e.as_array())
        .ok_or_else(|| {
            VaultError::Import("Aegis JSON is missing db.entries.".to_string())
        })?;

    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for entry in entries {
        let entry_type = json_str(entry, "type").to_ascii_lowercase();
        let otp_type = match entry_type.as_str() {
            "totp" | "" => OtpType::Totp,
            "hotp" => OtpType::Hotp,
            other => {
                warnings.push(format!(
                    "Aegis '{}': skipped unsupported OTP type '{other}'.",
                    json_str(entry, "name")
                ));
                continue;
            }
        };

        let name = json_str(entry, "name").trim().to_string();
        let issuer = json_str(entry, "issuer").trim().to_string();
        let note = json_str(entry, "note").trim().to_string();
        let favorite = entry
            .get("favorite")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let source_vault = entry
            .get("groups")
            .and_then(|g| g.as_array())
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_str())
            .and_then(non_empty_opt);

        let info = entry.get("info").unwrap_or(&JsonValue::Null);
        let secret_raw = json_str(info, "secret");
        if decode_base32_secret(secret_raw).is_err() {
            warnings.push(format!(
                "Aegis '{issuer}:{name}': skipped entry with invalid Base32 secret."
            ));
            continue;
        }

        let algo_str = json_str(info, "algo");
        let algorithm = OtpAlgorithm::from_uri_str(algo_str).unwrap_or(OtpAlgorithm::Sha1);
        let digits = info
            .get("digits")
            .and_then(|v| v.as_u64())
            .map(|d| d as u32)
            .filter(|&d| d == 6 || d == 8)
            .unwrap_or(6);
        let period = info
            .get("period")
            .and_then(|v| v.as_u64())
            .filter(|&p| p > 0)
            .unwrap_or(30);
        let counter = info.get("counter").and_then(|v| v.as_u64()).unwrap_or(0);

        let otp = OtpConfig {
            otp_type,
            issuer,
            account_name: name,
            secret: normalize_secret(secret_raw),
            algorithm,
            digits,
            period,
            counter,
        };
        let title = otp_display_title(&otp, "");

        items.push(StagedImportItem {
            source_vault,
            title,
            favorite,
            tags: vec!["2fa".to_string()],
            notes: note,
            backup_codes: Vec::new(),
            attachments: Vec::new(),
            data: ItemData::Authenticator(AuthenticatorData { otp }),
            updated_at: None,
        });
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::AegisJson,
        items,
        warnings,
    ))
}

fn parse_2fas_json(text: &str) -> Result<ImportPreview, VaultError> {
    let root: JsonValue = serde_json::from_str(text)
        .map_err(|e| VaultError::Import(format!("Invalid 2FAS JSON: {e}")))?;

    let services = root
        .get("services")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    if services.is_empty()
        && root
            .get("servicesEncrypted")
            .and_then(|v| v.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false)
    {
        return Err(VaultError::Import(
            "This 2FAS backup is encrypted. Export an unencrypted .2fas backup without password."
                .to_string(),
        ));
    }

    let mut group_map: HashMap<String, String> = HashMap::new();
    if let Some(groups) = root.get("groups").and_then(|v| v.as_array()) {
        for g in groups {
            let id = json_str(g, "id");
            let name = json_str(g, "name");
            if !id.is_empty() && !name.trim().is_empty() {
                group_map.insert(id.to_string(), name.trim().to_string());
            }
        }
    }

    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for svc in &services {
        let svc_name = json_str(svc, "name").trim();
        let secret_raw = json_str(svc, "secret");
        let otp_obj = svc.get("otp").unwrap_or(&JsonValue::Null);

        if decode_base32_secret(secret_raw).is_err() {
            warnings.push(format!(
                "2FAS '{svc_name}': skipped service with invalid Base32 secret."
            ));
            continue;
        }

        let token_type = json_str(otp_obj, "tokenType").to_ascii_uppercase();
        let otp_type = match token_type.as_str() {
            "HOTP" => OtpType::Hotp,
            "TOTP" | "" => OtpType::Totp,
            other => {
                warnings.push(format!(
                    "2FAS '{svc_name}': skipped unsupported tokenType '{other}'."
                ));
                continue;
            }
        };

        let issuer = {
            let iss = json_str(otp_obj, "issuer").trim();
            if iss.is_empty() {
                svc_name.to_string()
            } else {
                iss.to_string()
            }
        };
        let account_name = json_str(otp_obj, "account").trim().to_string();
        let algorithm =
            OtpAlgorithm::from_uri_str(json_str(otp_obj, "algorithm")).unwrap_or(OtpAlgorithm::Sha1);
        let digits = otp_obj
            .get("digits")
            .and_then(|v| v.as_u64())
            .map(|d| d as u32)
            .filter(|&d| d == 6 || d == 8)
            .unwrap_or(6);
        let period = otp_obj
            .get("period")
            .and_then(|v| v.as_u64())
            .filter(|&p| p > 0)
            .unwrap_or(30);
        let counter = otp_obj.get("counter").and_then(|v| v.as_u64()).unwrap_or(0);

        let source_vault = svc
            .get("groupId")
            .and_then(|v| v.as_str())
            .and_then(|gid| group_map.get(gid))
            .cloned();

        let otp = OtpConfig {
            otp_type,
            issuer,
            account_name,
            secret: normalize_secret(secret_raw),
            algorithm,
            digits,
            period,
            counter,
        };
        let title = otp_display_title(&otp, svc_name);

        items.push(StagedImportItem {
            source_vault,
            title,
            favorite: false,
            tags: vec!["2fa".to_string()],
            notes: String::new(),
            backup_codes: Vec::new(),
            attachments: Vec::new(),
            data: ItemData::Authenticator(AuthenticatorData { otp }),
            updated_at: svc
                .get("updatedAt")
                .and_then(|v| v.as_i64())
                .and_then(unix_to_rfc3339),
        });
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::TwoFasJson,
        items,
        warnings,
    ))
}

fn parse_ente_otpauth_txt(text: &str) -> Result<ImportPreview, VaultError> {
    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match parse_any_otp_payload(trimmed) {
            Ok(configs) => {
                for otp in configs {
                    let title = otp_display_title(&otp, "");
                    items.push(StagedImportItem {
                        source_vault: None,
                        title,
                        favorite: false,
                        tags: vec!["2fa".to_string()],
                        notes: String::new(),
                        backup_codes: Vec::new(),
                        attachments: Vec::new(),
                        data: ItemData::Authenticator(AuthenticatorData { otp }),
                        updated_at: None,
                    });
                }
            }
            Err(e) => {
                warnings.push(format!("Line {}: skipped invalid OTP URI ({e}).", idx + 1));
            }
        }
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::EnteOtpAuthTxt,
        items,
        warnings,
    ))
}

// ============================================================================
// 11. GENERIC FALLBACK CSV (FUZZY HEADER MATCHER)
// ============================================================================

fn parse_generic_csv(text: &str) -> Result<ImportPreview, VaultError> {
    let table = CsvTable::parse(text)?;
    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for (idx, row) in table.rows.iter().enumerate() {
        let title_raw = table.get(row, &["title", "name", "site", "service", "label"]);
        let url = table.get(row, &["url", "website", "uri", "login_url", "domain"]);
        let raw_user = table.get(row, &["username", "user", "login", "account"]);
        let raw_email = table.get(row, &["email", "e-mail", "mail"]);
        let password = table.get(row, &["password", "pass", "pwd"]);
        let totp_raw = table.get(row, &["totp", "otp", "otpauth", "2fa", "mfa", "totp_secret"]);
        let notes = table
            .get(row, &["note", "notes", "extra", "comments", "description"])
            .trim()
            .to_string();
        let vault = non_empty_opt(table.get(row, &["vault", "folder", "group", "category"]));
        let tags = parse_tag_list(table.get(row, &["tags", "tag"]));
        let favorite = parse_boolish(table.get(row, &["favorite", "fav", "starred"]));

        let (username, email) = split_user_and_email(raw_user, raw_email);
        let title = fallback_title(
            title_raw,
            url,
            if !email.is_empty() { &email } else { &username },
            "Imported Item",
        );

        let totp = parse_flexible_otp(
            totp_raw,
            &title,
            if !email.is_empty() { &email } else { &username },
            &format!("CSV row {} ('{title}')", idx + 2),
            &mut warnings,
        );

        if password.is_empty() && url.trim().is_empty() {
            if let Some(otp) = totp {
                items.push(StagedImportItem {
                    source_vault: vault,
                    title,
                    favorite,
                    tags,
                    notes,
                    backup_codes: Vec::new(),
                    attachments: Vec::new(),
                    data: ItemData::Authenticator(AuthenticatorData { otp }),
                    updated_at: None,
                });
                continue;
            }
            if username.is_empty() && email.is_empty() && !notes.is_empty() {
                items.push(StagedImportItem {
                    source_vault: vault,
                    title,
                    favorite,
                    tags,
                    notes,
                    backup_codes: Vec::new(),
                    attachments: Vec::new(),
                    data: ItemData::SecureNote(SecureNoteData {
                        document_type: "Secure Note".to_string(),
                        fields: Vec::new(),
                    }),
                    updated_at: None,
                });
                continue;
            }
        }

        items.push(StagedImportItem {
            source_vault: vault,
            title,
            favorite,
            tags,
            notes,
            backup_codes: Vec::new(),
            attachments: Vec::new(),
            data: ItemData::Login(LoginData {
                urls: parse_url_list(url),
                username,
                email,
                password: password.to_string(),
                totp,
            }),
            updated_at: None,
        });
    }

    Ok(ImportPreview::from_staged(
        ImportFormat::GenericCsv,
        items,
        warnings,
    ))
}

#[cfg(test)]
#[path = "import_tests.rs"]
mod tests;
