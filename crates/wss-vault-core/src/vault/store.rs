use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::aead::{decrypt_with_passphrase, encrypt_with_key, encrypt_with_passphrase};
use crate::crypto::atomic_io::write_atomic_secure;
use crate::crypto::kdf::{KdfParams, KEY_LEN, SALT_LEN};
use crate::error::VaultError;
use crate::otp::rfc::{generate_live_otp, OtpConfig};
use crate::sync::config::{SyncConfig, SyncDestination};
use crate::vault::import::{
    apply_import, preview_import_against_doc, ImportOptions, ImportPreview, ImportReport,
};
use crate::vault::models::{
    AttachmentMeta, BackupCode, EncryptedAttachment, ItemData, ItemType, LiveOtpEntry, SubVault,
    Tombstone, VaultDocument, VaultItem, VaultItemInput, VaultItemView, VaultSettings,
    VaultSnapshot, ZeroizingVaultDocument, MAX_ATTACHMENT_BYTES, SCHEMA_VERSION,
};

pub struct VaultSession {
    pub file_path: PathBuf,
    pub master_key: Zeroizing<[u8; KEY_LEN]>,
    pub passphrase: Zeroizing<String>,
    pub salt: [u8; SALT_LEN],
    pub kdf_params: KdfParams,
    pub document: VaultDocument,
    pub last_activity: Instant,
}

impl Drop for VaultSession {
    fn drop(&mut self) {
        self.document.zeroize();
        self.salt.zeroize();
    }
}

pub struct SyncSessionClone {
    pub document: ZeroizingVaultDocument,
    pub master_key: Zeroizing<[u8; KEY_LEN]>,
    pub passphrase: Zeroizing<String>,
    pub salt: [u8; SALT_LEN],
    pub kdf_params: KdfParams,
    pub sync_config: SyncConfig,
    pub base_revision: u64,
}

pub enum ApplyMergeOutcome {
    Applied(VaultSnapshot),
    NeedsRemerge,
}

impl VaultSession {
    fn save(&mut self) -> Result<(), VaultError> {
        self.save_internal(true)
    }

    fn save_internal(&mut self, touch_activity: bool) -> Result<(), VaultError> {
        let now = Utc::now().to_rfc3339();
        self.document.updated_at = now.clone();
        self.document.sync_revision = self.document.sync_revision.saturating_add(1);
        let plaintext = Zeroizing::new(serde_json::to_vec(&self.document)?);
        let (envelope, _header) = encrypt_with_key(
            &self.master_key,
            &self.salt,
            &self.kdf_params,
            &self.document.vault_file_id,
            &now,
            &plaintext,
        )?;
        write_atomic_secure(&self.file_path, &envelope)?;
        if touch_activity {
            self.last_activity = Instant::now();
        }
        Ok(())
    }

    pub fn snapshot(&self) -> VaultSnapshot {
        VaultSnapshot {
            unlocked: true,
            file_path: Some(self.file_path.to_string_lossy().into_owned()),
            vault_file_id: Some(self.document.vault_file_id.clone()),
            settings: self.document.settings.clone(),
            vaults: self.document.vaults.clone(),
            items: self.document.items.iter().map(VaultItemView::from).collect(),
            kdf_summary: Some(format!(
                "Argon2id ({} MiB, t={}, p={}) + XChaCha20-Poly1305",
                self.kdf_params.m_cost / 1024,
                self.kdf_params.t_cost,
                self.kdf_params.p_cost
            )),
            updated_at: Some(self.document.updated_at.clone()),
        }
    }
}

pub struct VaultManager {
    session: Mutex<Option<VaultSession>>,
}

impl Default for VaultManager {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultManager {
    pub fn new() -> Self {
        Self {
            session: Mutex::new(None),
        }
    }

    fn lock_session(&self) -> Result<std::sync::MutexGuard<'_, Option<VaultSession>>, VaultError> {
        self.session
            .lock()
            .map_err(|_| VaultError::Crypto("Vault state mutex poisoned".to_string()))
    }

    pub fn get_snapshot(&self) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        match guard.as_mut() {
            Some(s) => {
                s.last_activity = Instant::now();
                Ok(s.snapshot())
            }
            None => Ok(VaultSnapshot::locked()),
        }
    }

    pub fn touch_activity(&self) -> Result<(), VaultError> {
        let mut guard = self.lock_session()?;
        if let Some(s) = guard.as_mut() {
            s.last_activity = Instant::now();
        }
        Ok(())
    }

    /// Checks whether the idle timer has expired; if so, drops & zeroizes session and returns true.
    pub fn check_auto_lock(&self) -> bool {
        let Ok(mut guard) = self.session.lock() else {
            return false;
        };
        if let Some(session) = guard.as_ref() {
            let mins = session.document.settings.auto_lock_minutes;
            if mins > 0 && session.last_activity.elapsed() >= Duration::from_secs((mins as u64) * 60)
            {
                *guard = None;
                return true;
            }
        }
        false
    }

    pub fn lock(&self) -> Result<(), VaultError> {
        let mut guard = self.lock_session()?;
        *guard = None;
        Ok(())
    }

    pub fn create_vault_file_with_kdf(
        &self,
        path: &Path,
        passphrase: &str,
        kdf: KdfParams,
    ) -> Result<VaultSnapshot, VaultError> {
        if passphrase.len() < 8 {
            return Err(VaultError::Validation(
                "Master passphrase must be at least 8 characters long.".to_string(),
            ));
        }

        let doc = VaultDocument::new_default();
        let plaintext = Zeroizing::new(serde_json::to_vec(&doc)?);
        let (envelope, _header, master_key, salt) =
            encrypt_with_passphrase(passphrase, &kdf, &doc.vault_file_id, &doc.updated_at, &plaintext)?;

        write_atomic_secure(path, &envelope)?;

        let session = VaultSession {
            file_path: path.to_path_buf(),
            master_key,
            passphrase: Zeroizing::new(passphrase.to_string()),
            salt,
            kdf_params: kdf,
            document: doc,
            last_activity: Instant::now(),
        };
        let snap = session.snapshot();
        let mut guard = self.lock_session()?;
        *guard = Some(session);
        Ok(snap)
    }

    pub fn create_vault_file(
        &self,
        path: &Path,
        passphrase: &str,
    ) -> Result<VaultSnapshot, VaultError> {
        self.create_vault_file_with_kdf(path, passphrase, KdfParams::production())
    }

    pub fn unlock_vault(&self, path: &Path, passphrase: &str) -> Result<VaultSnapshot, VaultError> {
        if !path.exists() {
            return Err(VaultError::NotFound(format!(
                "Vault file does not exist: {}",
                path.display()
            )));
        }

        let raw = fs::read(path)?;
        let (header, master_key, salt, plaintext) = decrypt_with_passphrase(&raw, passphrase)?;
        let document: VaultDocument = serde_json::from_slice(&plaintext).map_err(|e| {
            VaultError::InvalidFormat(format!("Decrypted vault JSON is malformed: {e}"))
        })?;

        let session = VaultSession {
            file_path: path.to_path_buf(),
            master_key,
            passphrase: Zeroizing::new(passphrase.to_string()),
            salt,
            kdf_params: header.kdf,
            document,
            last_activity: Instant::now(),
        };
        let snap = session.snapshot();
        let mut guard = self.lock_session()?;
        *guard = Some(session);
        Ok(snap)
    }

    pub fn change_master_passphrase(
        &self,
        current_passphrase: &str,
        new_passphrase: &str,
    ) -> Result<VaultSnapshot, VaultError> {
        if new_passphrase.len() < 8 {
            return Err(VaultError::Validation(
                "New master passphrase must be at least 8 characters long.".to_string(),
            ));
        }

        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;

        // Verify current passphrase by deriving with current salt & comparing in constant time
        let candidate =
            crate::crypto::kdf::derive_key(current_passphrase, &session.salt, &session.kdf_params)?;
        use subtle::ConstantTimeEq;
        if candidate.as_ref().ct_eq(session.master_key.as_ref()).unwrap_u8() != 1 {
            return Err(VaultError::DecryptionFailed);
        }

        let now = Utc::now().to_rfc3339();
        session.document.updated_at = now.clone();
        session.document.sync_revision = session.document.sync_revision.saturating_add(1);
        let plaintext = Zeroizing::new(serde_json::to_vec(&session.document)?);
        let (envelope, _header, new_key, new_salt) = encrypt_with_passphrase(
            new_passphrase,
            &session.kdf_params,
            &session.document.vault_file_id,
            &now,
            &plaintext,
        )?;
        write_atomic_secure(&session.file_path, &envelope)?;
        session.master_key = new_key;
        session.passphrase = Zeroizing::new(new_passphrase.to_string());
        session.salt = new_salt;
        session.last_activity = Instant::now();
        Ok(session.snapshot())
    }

    pub fn update_settings(&self, settings: VaultSettings) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        session.document.settings = VaultSettings {
            auto_lock_minutes: settings.auto_lock_minutes,
            clipboard_clear_seconds: settings.clipboard_clear_seconds.clamp(5, 120),
            default_vault_id: settings.default_vault_id,
        };
        session.save()?;
        Ok(session.snapshot())
    }

    pub fn get_clipboard_clear_seconds(&self) -> u32 {
        let Ok(guard) = self.session.lock() else {
            return 20;
        };
        guard
            .as_ref()
            .map(|s| s.document.settings.clipboard_clear_seconds)
            .unwrap_or(20)
    }

    // --- Sub-Vaults ---

    pub fn create_sub_vault(
        &self,
        name: String,
        icon: String,
        color_tag: String,
    ) -> Result<VaultSnapshot, VaultError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(VaultError::Validation(
                "Vault name cannot be empty.".to_string(),
            ));
        }
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        let now = Utc::now().to_rfc3339();
        session.document.vaults.push(SubVault {
            id: Uuid::new_v4().to_string(),
            name: trimmed.to_string(),
            icon: crate::vault::models::canonical_vault_icon(&icon).to_string(),
            color_tag: if color_tag.trim().is_empty() {
                "#E8CE00".to_string()
            } else {
                color_tag.trim().to_string()
            },
            created_at: now.clone(),
            updated_at: now,
        });
        session.save()?;
        Ok(session.snapshot())
    }

    pub fn update_sub_vault(
        &self,
        vault_id: &str,
        name: String,
        icon: String,
        color_tag: String,
    ) -> Result<VaultSnapshot, VaultError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(VaultError::Validation(
                "Vault name cannot be empty.".to_string(),
            ));
        }
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        let v = session
            .document
            .vaults
            .iter_mut()
            .find(|v| v.id == vault_id)
            .ok_or_else(|| VaultError::NotFound(format!("Sub-vault {vault_id}")))?;
        v.name = trimmed.to_string();
        if !icon.trim().is_empty() {
            v.icon = icon.trim().to_string();
        }
        if !color_tag.trim().is_empty() {
            v.color_tag = color_tag.trim().to_string();
        }
        v.updated_at = Utc::now().to_rfc3339();
        session.save()?;
        Ok(session.snapshot())
    }

    pub fn delete_sub_vault(&self, vault_id: &str) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        if session.document.vaults.len() <= 1 {
            return Err(VaultError::Validation(
                "Cannot delete the last remaining vault.".to_string(),
            ));
        }
        let exists = session.document.vaults.iter().any(|v| v.id == vault_id);
        if !exists {
            return Err(VaultError::NotFound(format!("Sub-vault {vault_id}")));
        }
        let now = Utc::now().to_rfc3339();
        session.document.vaults.retain(|v| v.id != vault_id);
        record_tombstone(&mut session.document.deleted_vaults, vault_id, &now);
        for item in &mut session.document.items {
            if item.vault_id == vault_id {
                record_tombstone(&mut session.document.deleted_items, &item.id, &now);
                item.zeroize();
            }
        }
        session.document.items.retain(|i| i.vault_id != vault_id);
        session.save()?;
        Ok(session.snapshot())
    }

    // --- Items ---

    pub fn create_item(&self, input: VaultItemInput) -> Result<(VaultItemView, VaultSnapshot), VaultError> {
        if input.title.trim().is_empty() {
            return Err(VaultError::Validation(
                "Item title cannot be empty.".to_string(),
            ));
        }
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        if !session.document.vaults.iter().any(|v| v.id == input.vault_id) {
            return Err(VaultError::NotFound(format!(
                "Target vault {}",
                input.vault_id
            )));
        }

        let now = Utc::now().to_rfc3339();
        let item = VaultItem {
            id: Uuid::new_v4().to_string(),
            vault_id: input.vault_id,
            item_type: input.data.item_type(),
            title: input.title.trim().to_string(),
            favorite: input.favorite,
            tags: clean_tags(input.tags),
            notes: input.notes,
            backup_codes: normalize_backup_codes(input.backup_codes),
            attachments: Vec::new(),
            data: input.data,
            created_at: now.clone(),
            updated_at: now,
        };
        let view = VaultItemView::from(&item);
        session.document.items.push(item);
        session.save()?;
        Ok((view, session.snapshot()))
    }

    pub fn update_item(
        &self,
        item_id: &str,
        input: VaultItemInput,
    ) -> Result<(VaultItemView, VaultSnapshot), VaultError> {
        if input.title.trim().is_empty() {
            return Err(VaultError::Validation(
                "Item title cannot be empty.".to_string(),
            ));
        }
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        if !session.document.vaults.iter().any(|v| v.id == input.vault_id) {
            return Err(VaultError::NotFound(format!(
                "Target vault {}",
                input.vault_id
            )));
        }

        let item = session
            .document
            .items
            .iter_mut()
            .find(|i| i.id == item_id)
            .ok_or_else(|| VaultError::NotFound(format!("Item {item_id}")))?;

        item.vault_id = input.vault_id;
        item.item_type = input.data.item_type();
        item.title = input.title.trim().to_string();
        item.favorite = input.favorite;
        item.tags = clean_tags(input.tags);
        item.notes = input.notes;
        item.backup_codes = normalize_backup_codes(input.backup_codes);
        item.data = input.data;
        item.updated_at = Utc::now().to_rfc3339();

        let view = VaultItemView::from(&*item);
        session.save()?;
        Ok((view, session.snapshot()))
    }

    pub fn delete_item(&self, item_id: &str) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        let pos = session
            .document
            .items
            .iter()
            .position(|i| i.id == item_id)
            .ok_or_else(|| VaultError::NotFound(format!("Item {item_id}")))?;
        let mut removed = session.document.items.remove(pos);
        let now = Utc::now().to_rfc3339();
        record_tombstone(&mut session.document.deleted_items, &removed.id, &now);
        removed.zeroize();
        session.save()?;
        Ok(session.snapshot())
    }

    pub fn toggle_favorite(&self, item_id: &str) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        let item = session
            .document
            .items
            .iter_mut()
            .find(|i| i.id == item_id)
            .ok_or_else(|| VaultError::NotFound(format!("Item {item_id}")))?;
        item.favorite = !item.favorite;
        item.updated_at = Utc::now().to_rfc3339();
        session.save()?;
        Ok(session.snapshot())
    }

    pub fn move_item_to_vault(
        &self,
        item_id: &str,
        target_vault_id: &str,
    ) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        if !session.document.vaults.iter().any(|v| v.id == target_vault_id) {
            return Err(VaultError::NotFound(format!(
                "Target vault {target_vault_id}"
            )));
        }
        let item = session
            .document
            .items
            .iter_mut()
            .find(|i| i.id == item_id)
            .ok_or_else(|| VaultError::NotFound(format!("Item {item_id}")))?;
        if item.vault_id != target_vault_id {
            item.vault_id = target_vault_id.to_string();
            item.updated_at = Utc::now().to_rfc3339();
            session.save()?;
        }
        Ok(session.snapshot())
    }

    // --- Backup Codes ---

    pub fn import_backup_codes(
        &self,
        item_id: &str,
        raw_text: &str,
    ) -> Result<VaultSnapshot, VaultError> {
        let parsed: Vec<String> = raw_text
            .split(|c: char| c == '\n' || c == '\r' || c == ',' || c == ';' || c == '\t' || c == ' ')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        if parsed.is_empty() {
            return Err(VaultError::Validation(
                "No recovery codes found in input.".to_string(),
            ));
        }

        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        let item = session
            .document
            .items
            .iter_mut()
            .find(|i| i.id == item_id)
            .ok_or_else(|| VaultError::NotFound(format!("Item {item_id}")))?;

        for code in parsed {
            item.backup_codes.push(BackupCode {
                id: Uuid::new_v4().to_string(),
                code,
                used: false,
                used_at: None,
            });
        }
        item.updated_at = Utc::now().to_rfc3339();
        session.save()?;
        Ok(session.snapshot())
    }

    pub fn toggle_backup_code_used(
        &self,
        item_id: &str,
        code_id: &str,
    ) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        let item = session
            .document
            .items
            .iter_mut()
            .find(|i| i.id == item_id)
            .ok_or_else(|| VaultError::NotFound(format!("Item {item_id}")))?;
        let code = item
            .backup_codes
            .iter_mut()
            .find(|c| c.id == code_id)
            .ok_or_else(|| VaultError::NotFound(format!("Backup code {code_id}")))?;
        code.used = !code.used;
        code.used_at = if code.used {
            Some(Utc::now().to_rfc3339())
        } else {
            None
        };
        item.updated_at = Utc::now().to_rfc3339();
        session.save()?;
        Ok(session.snapshot())
    }

    pub fn delete_backup_code(
        &self,
        item_id: &str,
        code_id: &str,
    ) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        let item = session
            .document
            .items
            .iter_mut()
            .find(|i| i.id == item_id)
            .ok_or_else(|| VaultError::NotFound(format!("Item {item_id}")))?;
        let pos = item
            .backup_codes
            .iter()
            .position(|c| c.id == code_id)
            .ok_or_else(|| VaultError::NotFound(format!("Backup code {code_id}")))?;
        let mut removed = item.backup_codes.remove(pos);
        removed.zeroize();
        item.updated_at = Utc::now().to_rfc3339();
        session.save()?;
        Ok(session.snapshot())
    }

    // --- Attachments ---

    pub fn add_attachment_bytes(
        &self,
        item_id: &str,
        filename: String,
        mime_type: String,
        bytes: &[u8],
    ) -> Result<(AttachmentMeta, VaultSnapshot), VaultError> {
        if bytes.is_empty() {
            return Err(VaultError::Validation(
                "Attachment file is empty.".to_string(),
            ));
        }
        if bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err(VaultError::Validation(format!(
                "Attachment exceeds the 10 MiB limit ({} bytes).",
                bytes.len()
            )));
        }

        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        let item = session
            .document
            .items
            .iter_mut()
            .find(|i| i.id == item_id)
            .ok_or_else(|| VaultError::NotFound(format!("Item {item_id}")))?;

        let att = EncryptedAttachment {
            id: Uuid::new_v4().to_string(),
            filename: filename.trim().to_string(),
            mime_type: if mime_type.trim().is_empty() {
                "application/octet-stream".to_string()
            } else {
                mime_type
            },
            size_bytes: bytes.len(),
            added_at: Utc::now().to_rfc3339(),
            data_b64: B64.encode(bytes),
        };
        let meta = AttachmentMeta::from(&att);
        item.attachments.push(att);
        item.updated_at = Utc::now().to_rfc3339();
        session.save()?;
        Ok((meta, session.snapshot()))
    }

    pub fn add_attachment_from_path(
        &self,
        item_id: &str,
        source_path: &Path,
    ) -> Result<(AttachmentMeta, VaultSnapshot), VaultError> {
        let meta_fs = fs::metadata(source_path)?;
        if meta_fs.len() as usize > MAX_ATTACHMENT_BYTES {
            return Err(VaultError::Validation(
                "Attachment exceeds the 10 MiB size limit.".to_string(),
            ));
        }
        let bytes = Zeroizing::new(fs::read(source_path)?);
        let filename = source_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment.bin")
            .to_string();
        let mime = guess_mime_from_filename(&filename).to_string();
        self.add_attachment_bytes(item_id, filename, mime, &bytes)
    }

    pub fn read_attachment_bytes(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<(String, Zeroizing<Vec<u8>>), VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        session.last_activity = Instant::now();
        let item = session
            .document
            .items
            .iter()
            .find(|i| i.id == item_id)
            .ok_or_else(|| VaultError::NotFound(format!("Item {item_id}")))?;
        let att = item
            .attachments
            .iter()
            .find(|a| a.id == attachment_id)
            .ok_or_else(|| VaultError::NotFound(format!("Attachment {attachment_id}")))?;
        let decoded = B64
            .decode(&att.data_b64)
            .map_err(|e| VaultError::InvalidFormat(format!("Corrupt attachment base64: {e}")))?;
        Ok((att.filename.clone(), Zeroizing::new(decoded)))
    }

    pub fn export_attachment_to_path(
        &self,
        item_id: &str,
        attachment_id: &str,
        dest_path: &Path,
    ) -> Result<(), VaultError> {
        let (_filename, bytes) = self.read_attachment_bytes(item_id, attachment_id)?;
        write_atomic_secure(dest_path, &bytes)
    }

    pub fn delete_attachment(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        let item = session
            .document
            .items
            .iter_mut()
            .find(|i| i.id == item_id)
            .ok_or_else(|| VaultError::NotFound(format!("Item {item_id}")))?;
        let pos = item
            .attachments
            .iter()
            .position(|a| a.id == attachment_id)
            .ok_or_else(|| VaultError::NotFound(format!("Attachment {attachment_id}")))?;
        let mut removed = item.attachments.remove(pos);
        removed.zeroize();
        item.updated_at = Utc::now().to_rfc3339();
        session.save()?;
        Ok(session.snapshot())
    }

    // --- Live OTP & Bulk Import ---

    pub fn get_live_otps(&self, unix_time: Option<u64>) -> Result<Vec<LiveOtpEntry>, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        session.last_activity = Instant::now();

        let mut entries = Vec::new();
        for item in &session.document.items {
            if let Some(cfg) = item.data.otp_config() {
                if let Ok(live) = generate_live_otp(cfg, unix_time) {
                    entries.push(LiveOtpEntry {
                        item_id: item.id.clone(),
                        vault_id: item.vault_id.clone(),
                        item_type: item.item_type,
                        title: item.title.clone(),
                        issuer: cfg.issuer.clone(),
                        account_name: cfg.account_name.clone(),
                        live,
                    });
                }
            }
        }
        Ok(entries)
    }

    pub fn increment_hotp_counter(&self, item_id: &str) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        let item = session
            .document
            .items
            .iter_mut()
            .find(|i| i.id == item_id)
            .ok_or_else(|| VaultError::NotFound(format!("Item {item_id}")))?;
        match &mut item.data {
            ItemData::Authenticator(a) => {
                a.otp.counter = a.otp.counter.saturating_add(1);
            }
            ItemData::Login(l) => {
                if let Some(ref mut totp) = l.totp {
                    totp.counter = totp.counter.saturating_add(1);
                }
            }
            _ => {
                return Err(VaultError::Otp("Item does not contain an OTP config".to_string()));
            }
        }
        item.updated_at = Utc::now().to_rfc3339();
        session.save()?;
        Ok(session.snapshot())
    }

    pub fn import_otp_accounts(
        &self,
        vault_id: &str,
        configs: Vec<OtpConfig>,
    ) -> Result<(usize, VaultSnapshot), VaultError> {
        if configs.is_empty() {
            return Err(VaultError::Validation(
                "No OTP accounts provided to import.".to_string(),
            ));
        }
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        if !session.document.vaults.iter().any(|v| v.id == vault_id) {
            return Err(VaultError::NotFound(format!("Sub-vault {vault_id}")));
        }

        let now = Utc::now().to_rfc3339();
        let count = configs.len();
        for cfg in configs {
            let title = if !cfg.issuer.is_empty() && !cfg.account_name.is_empty() {
                format!("{} ({})", cfg.issuer, cfg.account_name)
            } else if !cfg.issuer.is_empty() {
                cfg.issuer.clone()
            } else if !cfg.account_name.is_empty() {
                cfg.account_name.clone()
            } else {
                "2FA Account".to_string()
            };

            session.document.items.push(VaultItem {
                id: Uuid::new_v4().to_string(),
                vault_id: vault_id.to_string(),
                item_type: ItemType::Authenticator,
                title,
                favorite: false,
                tags: vec!["2fa".to_string()],
                notes: String::new(),
                backup_codes: Vec::new(),
                attachments: Vec::new(),
                data: ItemData::Authenticator(crate::vault::models::AuthenticatorData { otp: cfg }),
                created_at: now.clone(),
                updated_at: now.clone(),
            });
        }
        session.save()?;
        Ok((count, session.snapshot()))
    }

    // --- Portable Export / Import ---

    pub fn export_wssvault_with_kdf(
        &self,
        dest_path: &Path,
        sub_vault_id: Option<&str>,
        export_passphrase: Option<&str>,
        kdf: Option<KdfParams>,
    ) -> Result<(), VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        session.last_activity = Instant::now();

        let now = Utc::now().to_rfc3339();
        let export_doc = match sub_vault_id {
            Some(vid) => {
                let target_vault = session
                    .document
                    .vaults
                    .iter()
                    .find(|v| v.id == vid)
                    .cloned()
                    .ok_or_else(|| VaultError::NotFound(format!("Sub-vault {vid}")))?;
                let items: Vec<VaultItem> = session
                    .document
                    .items
                    .iter()
                    .filter(|i| i.vault_id == vid)
                    .cloned()
                    .collect();
                VaultDocument {
                    schema_version: SCHEMA_VERSION,
                    vault_file_id: Uuid::new_v4().to_string(),
                    created_at: now.clone(),
                    updated_at: now.clone(),
                    settings: VaultSettings {
                        default_vault_id: Some(target_vault.id.clone()),
                        ..session.document.settings.clone()
                    },
                    vaults: vec![target_vault],
                    items,
                    deleted_vaults: Vec::new(),
                    deleted_items: Vec::new(),
                    sync_revision: 0,
                    last_synced_at: None,
                    sync_config: None,
                }
            }
            None => {
                let mut cloned = session.document.clone();
                // Never include cloud sync credentials in portable backup exports
                cloned.sync_config = None;
                cloned
            }
        };

        let plaintext = Zeroizing::new(serde_json::to_vec(&export_doc)?);
        let kdf_params = kdf.unwrap_or_else(|| session.kdf_params.clone());

        let envelope = match export_passphrase {
            Some(pass) if !pass.is_empty() => {
                if pass.len() < 8 {
                    return Err(VaultError::Validation(
                        "Export passphrase must be at least 8 characters long.".to_string(),
                    ));
                }
                let (env, _, _, _) = encrypt_with_passphrase(
                    pass,
                    &kdf_params,
                    &export_doc.vault_file_id,
                    &now,
                    &plaintext,
                )?;
                env
            }
            _ => {
                let (env, _) = encrypt_with_key(
                    &session.master_key,
                    &session.salt,
                    &session.kdf_params,
                    &export_doc.vault_file_id,
                    &now,
                    &plaintext,
                )?;
                env
            }
        };

        write_atomic_secure(dest_path, &envelope)
    }

    pub fn import_wssvault_merge(
        &self,
        source_path: &Path,
        passphrase: &str,
    ) -> Result<(usize, VaultSnapshot), VaultError> {
        let raw = fs::read(source_path)?;
        let (_header, _key, _salt, plaintext) = decrypt_with_passphrase(&raw, passphrase)?;
        let incoming: VaultDocument = serde_json::from_slice(&plaintext).map_err(|e| {
            VaultError::InvalidFormat(format!("Malformed imported vault JSON: {e}"))
        })?;

        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;

        let mut vault_id_map = std::collections::HashMap::new();
        for v in incoming.vaults {
            if let Some(existing) = session
                .document
                .vaults
                .iter()
                .find(|ev| ev.id == v.id || ev.name.eq_ignore_ascii_case(&v.name))
            {
                vault_id_map.insert(v.id, existing.id.clone());
            } else {
                let new_id = v.id.clone();
                vault_id_map.insert(v.id.clone(), new_id);
                session.document.vaults.push(v);
            }
        }

        let fallback_vault_id = session.document.vaults[0].id.clone();
        let mut imported_count = 0usize;
        for mut item in incoming.items {
            let mapped_vid = vault_id_map
                .get(&item.vault_id)
                .cloned()
                .unwrap_or_else(|| fallback_vault_id.clone());
            item.vault_id = mapped_vid;
            // Avoid ID collisions on merge
            if session.document.items.iter().any(|e| e.id == item.id) {
                item.id = Uuid::new_v4().to_string();
            }
            session.document.items.push(item);
            imported_count += 1;
        }

        session.save()?;
        Ok((imported_count, session.snapshot()))
    }

    pub fn preview_universal_import(
        &self,
        filename: &str,
        bytes: &[u8],
        options: &ImportOptions,
    ) -> Result<ImportPreview, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        session.last_activity = Instant::now();
        preview_import_against_doc(&session.document, filename, bytes, options)
    }

    pub fn apply_universal_import(
        &self,
        preview: &ImportPreview,
        options: &ImportOptions,
    ) -> Result<(ImportReport, VaultSnapshot), VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        let report = apply_import(&mut session.document, preview, options);
        session.save()?;
        Ok((report, session.snapshot()))
    }

    pub fn clone_document_for_export(&self, sub_vault_id: Option<&str>) -> Result<VaultDocument, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        session.last_activity = Instant::now();
        match sub_vault_id {
            Some(vid) => {
                let target_vault = session
                    .document
                    .vaults
                    .iter()
                    .find(|v| v.id == vid)
                    .cloned()
                    .ok_or_else(|| VaultError::NotFound(format!("Sub-vault {vid}")))?;
                let items = session
                    .document
                    .items
                    .iter()
                    .filter(|i| i.vault_id == vid)
                    .cloned()
                    .collect();
                Ok(VaultDocument {
                    schema_version: SCHEMA_VERSION,
                    vault_file_id: session.document.vault_file_id.clone(),
                    created_at: session.document.created_at.clone(),
                    updated_at: Utc::now().to_rfc3339(),
                    settings: session.document.settings.clone(),
                    vaults: vec![target_vault],
                    items,
                    deleted_vaults: Vec::new(),
                    deleted_items: Vec::new(),
                    sync_revision: 0,
                    last_synced_at: None,
                    sync_config: None,
                })
            }
            None => {
                let mut cloned = session.document.clone();
                cloned.sync_config = None;
                Ok(cloned)
            }
        }
    }

    // --- Cloud Sync Support ---

    pub fn is_unlocked(&self) -> bool {
        self.session
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    /// Reads non-secret sync metadata without refreshing idle auto-lock activity.
    pub fn get_sync_metadata(&self) -> Option<(Option<SyncConfig>, Option<String>)> {
        let guard = self.session.lock().ok()?;
        let session = guard.as_ref()?;
        Some((
            session.document.sync_config.clone(),
            session.document.last_synced_at.clone(),
        ))
    }

    pub fn configure_sync(&self, mut config: SyncConfig) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;

        config.merge_preserved_secrets(session.document.sync_config.as_ref());
        config.normalize();
        config.validate()?;

        session.document.sync_config = Some(config);
        session.save()?;
        Ok(session.snapshot())
    }

    pub fn upsert_sync_destination(
        &self,
        mut dest: SyncDestination,
    ) -> Result<(String, VaultSnapshot), VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;

        let mut cfg = session
            .document
            .sync_config
            .clone()
            .unwrap_or_default();

        if let Some(old) = cfg.find_destination(&dest.id) {
            dest.provider.merge_preserved_secret(Some(&old.provider));
        }
        dest.normalize();
        if dest.enabled {
            dest.validate()?;
        }

        let dest_id = dest.id.clone();
        if let Some(slot) = cfg.destinations.iter_mut().find(|d| d.id == dest_id) {
            *slot = dest;
        } else {
            cfg.destinations.push(dest);
        }

        session.document.sync_config = Some(cfg);
        session.save()?;
        Ok((dest_id, session.snapshot()))
    }

    pub fn remove_sync_destination(&self, dest_id: &str) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;

        if let Some(ref mut cfg) = session.document.sync_config {
            let before = cfg.destinations.len();
            for d in &mut cfg.destinations {
                if d.id == dest_id {
                    d.zeroize();
                }
            }
            cfg.destinations.retain(|d| d.id != dest_id);
            if cfg.destinations.len() != before {
                session.save()?;
            }
        }
        Ok(session.snapshot())
    }

    pub fn update_sync_cadence(
        &self,
        auto_sync_on_save: bool,
        auto_sync_interval_secs: u64,
    ) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;

        let mut cfg = session
            .document
            .sync_config
            .clone()
            .unwrap_or_default();
        cfg.auto_sync_on_save = auto_sync_on_save;
        cfg.auto_sync_interval_secs = auto_sync_interval_secs;
        session.document.sync_config = Some(cfg);
        session.save()?;
        Ok(session.snapshot())
    }

    pub fn disable_sync(&self) -> Result<VaultSnapshot, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        if let Some(ref mut existing) = session.document.sync_config {
            existing.zeroize();
        }
        session.document.sync_config = None;
        session.save()?;
        Ok(session.snapshot())
    }

    pub fn snapshot_for_sync(&self) -> Result<SyncSessionClone, VaultError> {
        let guard = self.lock_session()?;
        let session = guard.as_ref().ok_or(VaultError::Locked)?;
        let sync_config = session.document.sync_config.clone().ok_or_else(|| {
            VaultError::Validation("Cloud sync is not configured for this vault.".to_string())
        })?;

        Ok(SyncSessionClone {
            document: ZeroizingVaultDocument(session.document.clone()),
            master_key: session.master_key.clone(),
            passphrase: session.passphrase.clone(),
            salt: session.salt,
            kdf_params: session.kdf_params.clone(),
            sync_config,
            base_revision: session.document.sync_revision,
        })
    }

    pub fn apply_merged_document(
        &self,
        expected_revision: u64,
        merged_doc: VaultDocument,
        adopt_key: Option<(Zeroizing<[u8; KEY_LEN]>, [u8; SALT_LEN], KdfParams)>,
        touch_activity: bool,
    ) -> Result<ApplyMergeOutcome, VaultError> {
        let mut guard = self.lock_session()?;
        let session = guard.as_mut().ok_or(VaultError::Locked)?;
        if session.document.sync_revision != expected_revision {
            return Ok(ApplyMergeOutcome::NeedsRemerge);
        }

        if let Some((key, salt, kdf)) = adopt_key {
            session.master_key = key;
            session.salt = salt;
            session.kdf_params = kdf;
        }
        session.document = merged_doc;
        session.save_internal(touch_activity)?;
        Ok(ApplyMergeOutcome::Applied(session.snapshot()))
    }

    pub fn install_bootstrapped_session(
        &self,
        dest_path: &Path,
        passphrase: &str,
        master_key: Zeroizing<[u8; KEY_LEN]>,
        salt: [u8; SALT_LEN],
        kdf_params: KdfParams,
        mut document: VaultDocument,
    ) -> Result<VaultSnapshot, VaultError> {
        let now = Utc::now().to_rfc3339();
        document.updated_at = now.clone();
        let plaintext = Zeroizing::new(serde_json::to_vec(&document)?);
        let (envelope, _header) = encrypt_with_key(
            &master_key,
            &salt,
            &kdf_params,
            &document.vault_file_id,
            &now,
            &plaintext,
        )?;
        write_atomic_secure(dest_path, &envelope)?;

        let session = VaultSession {
            file_path: dest_path.to_path_buf(),
            master_key,
            passphrase: Zeroizing::new(passphrase.to_string()),
            salt,
            kdf_params,
            document,
            last_activity: Instant::now(),
        };
        let snap = session.snapshot();
        let mut guard = self.lock_session()?;
        *guard = Some(session);
        Ok(snap)
    }
}

fn record_tombstone(list: &mut Vec<Tombstone>, id: &str, deleted_at: &str) {
    if let Some(existing) = list.iter_mut().find(|t| t.id == id) {
        existing.deleted_at = deleted_at.to_string();
    } else {
        list.push(Tombstone {
            id: id.to_string(),
            deleted_at: deleted_at.to_string(),
        });
    }
}

fn clean_tags(tags: Vec<String>) -> Vec<String> {
    let mut cleaned: Vec<String> = tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    cleaned.sort();
    cleaned.dedup();
    cleaned
}

fn normalize_backup_codes(codes: Vec<BackupCode>) -> Vec<BackupCode> {
    codes
        .into_iter()
        .filter(|c| !c.code.trim().is_empty())
        .map(|mut c| {
            if c.id.trim().is_empty() {
                c.id = Uuid::new_v4().to_string();
            }
            c.code = c.code.trim().to_string();
            c
        })
        .collect()
}

fn guess_mime_from_filename(filename: &str) -> &'static str {
    let lower = filename.to_ascii_lowercase();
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
