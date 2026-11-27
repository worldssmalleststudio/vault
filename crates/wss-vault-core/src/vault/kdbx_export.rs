use std::path::Path;

use keepass::config::DatabaseConfig;
use keepass::db::{Entry, Group, Value};
use keepass::{Database, DatabaseKey};

use crate::crypto::atomic_io::write_atomic_secure;
use crate::error::VaultError;
use crate::otp::uri::build_otpauth_uri;
use crate::vault::models::{ItemData, VaultDocument, VaultItem};

/// Exports a decrypted `VaultDocument` into a standard KeePass 2 / KDBX 4.x database file
/// compatible with KeePassXC and KeePass2, preserving Sub-Vault groups, credentials,
/// `otp` (`otpauth://...`) attributes, bank/card fields, custom fields, and backup codes.
pub fn export_document_to_kdbx(
    doc: &VaultDocument,
    dest_path: &Path,
    passphrase: &str,
) -> Result<(), VaultError> {
    if passphrase.len() < 8 {
        return Err(VaultError::Validation(
            "KDBX export passphrase must be at least 8 characters long.".to_string(),
        ));
    }

    let mut db = Database::new(DatabaseConfig::default());
    db.meta.database_name = Some("WSS Vault Export".to_string());
    db.meta.database_description = Some(
        "Portable KeePass KDBX4 backup exported from WSS Vault (World's Smallest Studio)."
            .to_string(),
    );

    let mut root = Group::new("WSS Vault");

    for sub_vault in &doc.vaults {
        let mut group = Group::new(&sub_vault.name);
        for item in doc.items.iter().filter(|i| i.vault_id == sub_vault.id) {
            let entry = build_kdbx_entry(item);
            group.entries.push(entry);
        }
        root.groups.push(group);
    }

    db.root = root;

    let key = DatabaseKey::new().with_password(passphrase);
    let mut buffer: Vec<u8> = Vec::new();
    db.save(&mut buffer, key)
        .map_err(|e| VaultError::Export(format!("Failed to encode KDBX4 database: {e}")))?;

    write_atomic_secure(dest_path, &buffer)?;
    Ok(())
}

fn build_kdbx_entry(item: &VaultItem) -> Entry {
    let mut entry = Entry::new();
    set_field(&mut entry, "Title", &item.title, false);

    let mut notes_sections: Vec<String> = Vec::new();
    if !item.notes.trim().is_empty() {
        notes_sections.push(item.notes.trim().to_string());
    }

    match &item.data {
        ItemData::Login(login) => {
            let user = if !login.username.is_empty() {
                &login.username
            } else {
                &login.email
            };
            set_field(&mut entry, "UserName", user, false);
            if !login.email.is_empty() && login.email != login.username {
                set_field(&mut entry, "Email", &login.email, false);
            }
            set_field(&mut entry, "Password", &login.password, true);
            if let Some(first_url) = login.urls.first() {
                set_field(&mut entry, "URL", first_url, false);
            }
            if login.urls.len() > 1 {
                set_field(&mut entry, "Additional URLs", &login.urls[1..].join(", "), false);
            }
            if let Some(otp) = &login.totp {
                // Standard KeePassXC `otp` custom protected attribute
                set_field(&mut entry, "otp", &build_otpauth_uri(otp), true);
            }
        }
        ItemData::Authenticator(auth) => {
            set_field(&mut entry, "UserName", &auth.otp.account_name, false);
            set_field(&mut entry, "Issuer", &auth.otp.issuer, false);
            set_field(&mut entry, "otp", &build_otpauth_uri(&auth.otp), true);
        }
        ItemData::BankCard(bank) => {
            set_field(&mut entry, "Institution", &bank.institution_name, false);
            set_field(&mut entry, "Account Holder", &bank.account_holder, false);
            set_field(&mut entry, "UserName", &bank.customer_id, false);
            set_field(&mut entry, "Password", &bank.netbanking_password, true);
            set_field(&mut entry, "Account Number", &bank.account_number, true);
            set_field(&mut entry, "IFSC / Routing / SWIFT", &bank.routing_code, false);
            set_field(&mut entry, "Card Number", &bank.card_number, true);
            set_field(&mut entry, "Card Expiry", &bank.expiry, false);
            set_field(&mut entry, "CVV", &bank.cvv, true);
            set_field(&mut entry, "ATM PIN", &bank.atm_pin, true);
            set_field(&mut entry, "Helpline", &bank.helpline_phone, false);
        }
        ItemData::SecureNote(note) => {
            if !note.document_type.is_empty() {
                set_field(&mut entry, "Document Type", &note.document_type, false);
            }
            for f in &note.fields {
                if !f.label.trim().is_empty() {
                    set_field(&mut entry, f.label.trim(), &f.value, f.sensitive);
                }
            }
        }
    }

    if !item.backup_codes.is_empty() {
        let mut lines = vec!["--- Recovery / Backup Codes ---".to_string()];
        for c in &item.backup_codes {
            let status = if c.used { "[USED]" } else { "[UNUSED]" };
            lines.push(format!("{status} {}", c.code));
        }
        notes_sections.push(lines.join("\n"));
    }

    if !notes_sections.is_empty() {
        set_field(&mut entry, "Notes", &notes_sections.join("\n\n"), false);
    }

    if !item.tags.is_empty() {
        entry.tags = item.tags.clone();
    }

    entry
}

fn set_field(entry: &mut Entry, key: &str, value: &str, protected: bool) {
    if value.is_empty() {
        return;
    }
    let val = if protected {
        Value::Protected(value.as_bytes().to_vec().into())
    } else {
        Value::Unprotected(value.to_string())
    };
    entry.fields.insert(key.to_string(), val);
}
