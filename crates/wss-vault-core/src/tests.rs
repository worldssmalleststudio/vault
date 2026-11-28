use std::collections::HashSet;
use std::fs;
use std::io::Cursor;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use image::{ImageFormat, Luma};
use keepass::{Database, DatabaseKey};
use qrcode::QrCode;
use tempfile::tempdir;

use crate::crypto::aead::{
    decrypt_with_passphrase, encrypt_with_key, encrypt_with_passphrase, parse_envelope,
};
use crate::crypto::atomic_io::write_atomic_secure;
use crate::crypto::kdf::{KdfParams, PROD_M_COST_KIB, PROD_P_COST, PROD_T_COST};
use crate::crypto::password_gen::{
    evaluate_password_strength, generate_passphrase, generate_password, PassphraseOptions,
    PasswordOptions,
};
use crate::crypto::wordlist::WORDLIST;
use crate::error::VaultError;
use crate::otp::migration::parse_google_auth_migration_uri;
use crate::otp::qr::decode_qr_bytes;
use crate::otp::rfc::{
    decode_base32_secret, generate_hotp, generate_totp_at, OtpAlgorithm, OtpConfig, OtpType,
};
use crate::otp::uri::{build_otpauth_uri, parse_otpauth_uri};
use crate::vault::kdbx_export::export_document_to_kdbx;
use crate::vault::models::{
    AuthenticatorData, BankCardData, CustomField, ItemData, LoginData, SecureNoteData,
    VaultItemInput, MAX_ATTACHMENT_BYTES,
};
use crate::vault::store::VaultManager;

// ============================================================================
// 1. RFC 4226 (HOTP) & RFC 6238 (TOTP) OFFICIAL TEST VECTORS
// ============================================================================

#[test]
fn test_rfc4226_hotp_official_vectors() {
    let secret = b"12345678901234567890";
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    for (counter, exp) in expected.iter().enumerate() {
        let got = generate_hotp(secret, counter as u64, OtpAlgorithm::Sha1, 6).unwrap();
        assert_eq!(&got, exp, "RFC 4226 mismatch at counter {counter}");
    }
}

#[test]
fn test_rfc6238_totp_official_vectors_sha1_sha256_sha512() {
    // Official RFC 6238 Appendix B test secrets
    let secret_sha1 = b"12345678901234567890";
    let secret_sha256 = b"12345678901234567890123456789012";
    let secret_sha512 = b"1234567890123456789012345678901234567890123456789012345678901234";

    let cases: &[(u64, &str, &str, &str)] = &[
        (59, "94287082", "46119246", "90693936"),
        (1111111109, "07081804", "68084774", "25091201"),
        (1111111111, "14050471", "67062674", "99943326"),
        (1234567890, "89005924", "91819424", "93441116"),
        (2000000000, "69279037", "90698825", "38618901"),
        (20000000000, "65353130", "77737706", "47863826"),
    ];

    for &(ts, exp1, exp256, exp512) in cases {
        assert_eq!(
            generate_totp_at(secret_sha1, ts, 30, OtpAlgorithm::Sha1, 8).unwrap(),
            exp1
        );
        assert_eq!(
            generate_totp_at(secret_sha256, ts, 30, OtpAlgorithm::Sha256, 8).unwrap(),
            exp256
        );
        assert_eq!(
            generate_totp_at(secret_sha512, ts, 30, OtpAlgorithm::Sha512, 8).unwrap(),
            exp512
        );
    }
}

#[test]
fn test_base32_tolerant_decoder() {
    let a = decode_base32_secret("JBSWY3DPEHPK3PXP").unwrap();
    let b = decode_base32_secret("jbsw y3dp-ehpk 3pxp====").unwrap();
    assert_eq!(*a, *b);
    assert_eq!(&*a, b"Hello!\xDE\xAD\xBE\xEF");
}

// ============================================================================
// 2. OTPAUTH URI & GOOGLE AUTHENTICATOR PROTOBUF MIGRATION
// ============================================================================

#[test]
fn test_otpauth_uri_roundtrip_totp_and_hotp() {
    let totp_uri =
        "otpauth://totp/GitHub:alex%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=60";
    let parsed = parse_otpauth_uri(totp_uri).unwrap();
    assert_eq!(parsed.otp_type, OtpType::Totp);
    assert_eq!(parsed.issuer, "GitHub");
    assert_eq!(parsed.account_name, "alex@example.com");
    assert_eq!(parsed.secret, "JBSWY3DPEHPK3PXP");
    assert_eq!(parsed.algorithm, OtpAlgorithm::Sha256);
    assert_eq!(parsed.digits, 8);
    assert_eq!(parsed.period, 60);

    let rebuilt = build_otpauth_uri(&parsed);
    let reparsed = parse_otpauth_uri(&rebuilt).unwrap();
    assert_eq!(parsed, reparsed);

    let hotp_uri =
        "otpauth://hotp/HardwareKey:admin?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=7&digits=6";
    let hotp = parse_otpauth_uri(hotp_uri).unwrap();
    assert_eq!(hotp.otp_type, OtpType::Hotp);
    assert_eq!(hotp.counter, 7);
    let rebuilt_hotp = build_otpauth_uri(&hotp);
    assert_eq!(parse_otpauth_uri(&rebuilt_hotp).unwrap(), hotp);
}

fn push_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn push_len_delim(out: &mut Vec<u8>, field_num: u64, data: &[u8]) {
    push_varint(out, (field_num << 3) | 2);
    push_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn push_varint_field(out: &mut Vec<u8>, field_num: u64, val: u64) {
    push_varint(out, (field_num << 3) | 0);
    push_varint(out, val);
}

#[test]
fn test_google_auth_migration_protobuf_multi_account() {
    // Build a real MigrationPayload protobuf with 2 accounts (TOTP SHA1 6-digit + HOTP SHA256 8-digit)
    let mut acc1 = Vec::new();
    push_len_delim(&mut acc1, 1, b"12345678901234567890");
    push_len_delim(&mut acc1, 2, b"GitHub:dev@wss.studio");
    push_len_delim(&mut acc1, 3, b"GitHub");
    push_varint_field(&mut acc1, 4, 1); // SHA1
    push_varint_field(&mut acc1, 5, 1); // SIX
    push_varint_field(&mut acc1, 6, 2); // TOTP

    let mut acc2 = Vec::new();
    push_len_delim(&mut acc2, 1, b"ABCDEFGHIJ");
    push_len_delim(&mut acc2, 2, b"ops@bank.local");
    push_len_delim(&mut acc2, 3, b"MyBank");
    push_varint_field(&mut acc2, 4, 2); // SHA256
    push_varint_field(&mut acc2, 5, 2); // EIGHT
    push_varint_field(&mut acc2, 6, 1); // HOTP
    push_varint_field(&mut acc2, 7, 42); // counter

    let mut payload = Vec::new();
    push_len_delim(&mut payload, 1, &acc1);
    push_len_delim(&mut payload, 1, &acc2);
    push_varint_field(&mut payload, 2, 1); // version

    let b64 = B64.encode(&payload);
    let encoded_data = b64
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    let uri = format!("otpauth-migration://offline?data={encoded_data}");

    let accounts = parse_google_auth_migration_uri(&uri).unwrap();
    assert_eq!(accounts.len(), 2);

    assert_eq!(accounts[0].issuer, "GitHub");
    assert_eq!(accounts[0].account_name, "dev@wss.studio");
    assert_eq!(accounts[0].otp_type, OtpType::Totp);
    assert_eq!(accounts[0].algorithm, OtpAlgorithm::Sha1);
    assert_eq!(accounts[0].digits, 6);
    assert_eq!(
        &*decode_base32_secret(&accounts[0].secret).unwrap(),
        b"12345678901234567890"
    );

    assert_eq!(accounts[1].issuer, "MyBank");
    assert_eq!(accounts[1].account_name, "ops@bank.local");
    assert_eq!(accounts[1].otp_type, OtpType::Hotp);
    assert_eq!(accounts[1].algorithm, OtpAlgorithm::Sha256);
    assert_eq!(accounts[1].digits, 8);
    assert_eq!(accounts[1].counter, 42);
}

// ============================================================================
// 3. ARGON2ID + XCHACHA20-POLY1305 AEAD, TAMPER DETECTION, & PRODUCTION KDF
// ============================================================================

#[test]
fn test_aead_roundtrip_and_production_argon2id_params() {
    let prod = KdfParams::production();
    assert_eq!(prod.m_cost, PROD_M_COST_KIB);
    assert_eq!(prod.t_cost, PROD_T_COST);
    assert_eq!(prod.p_cost, PROD_P_COST);

    let plaintext = b"{\"secret\":\"wss-vault-production-kdf-check\"}";
    let (env, header, _key, _salt) = encrypt_with_passphrase(
        "correct-horse-battery-staple-99",
        &prod,
        "vault-prod-1",
        "2026-11-28T00:00:00Z",
        plaintext,
    )
    .unwrap();

    assert_eq!(header.kdf, prod);

    let (dec_header, _k, _s, dec_plain) =
        decrypt_with_passphrase(&env, "correct-horse-battery-staple-99").unwrap();
    assert_eq!(dec_header, header);
    assert_eq!(dec_plain.as_slice(), plaintext);
}

#[test]
fn test_aead_wrong_passphrase_ciphertext_flip_and_aad_header_tamper() {
    let kdf = KdfParams::fast_for_tests();
    let plaintext = b"sensitive-vault-payload";
    let (env, _hdr, key, salt) = encrypt_with_passphrase(
        "my-secret-passphrase",
        &kdf,
        "vault-tamper-test",
        "2026-11-28T00:00:00Z",
        plaintext,
    )
    .unwrap();

    // Fresh nonce on second encrypt with same key
    let (env2, hdr2) = encrypt_with_key(
        &key,
        &salt,
        &kdf,
        "vault-tamper-test",
        "2026-11-28T00:00:01Z",
        plaintext,
    )
    .unwrap();
    let (hdr1, _, _) = parse_envelope(&env).unwrap();
    assert_ne!(hdr1.nonce_b64, hdr2.nonce_b64);
    assert_ne!(env, env2);

    // 1. Wrong passphrase rejected
    let err = decrypt_with_passphrase(&env, "wrong-passphrase").unwrap_err();
    assert!(matches!(err, VaultError::DecryptionFailed));

    // 2. Ciphertext byte flip rejected
    let mut flipped = env.clone();
    let last_idx = flipped.len() - 1;
    flipped[last_idx] ^= 0x01;
    let err = decrypt_with_passphrase(&flipped, "my-secret-passphrase").unwrap_err();
    assert!(matches!(err, VaultError::DecryptionFailed));

    // 3. AAD header tamper rejected (mutate vault_id byte in JSON header while keeping valid JSON)
    let mut aad_tampered = env.clone();
    let needle = b"vault-tamper-test";
    let pos = aad_tampered
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("vault_id present in header");
    aad_tampered[pos] = b'X';
    let err = decrypt_with_passphrase(&aad_tampered, "my-secret-passphrase").unwrap_err();
    assert!(matches!(err, VaultError::DecryptionFailed));

    // 4. Invalid magic rejected
    let mut bad_magic = env.clone();
    bad_magic[0] = b'X';
    let err = decrypt_with_passphrase(&bad_magic, "my-secret-passphrase").unwrap_err();
    assert!(matches!(err, VaultError::InvalidFormat(_)));
}

// ============================================================================
// 4. ATOMIC SECURE I/O (0600 PERMISSIONS, NO LEFTOVER .TMP)
// ============================================================================

#[test]
fn test_atomic_write_0600_and_no_leftover_tmp() {
    let dir = tempdir().unwrap();
    let target = dir.path().join("vault.wssvault");
    write_atomic_secure(&target, b"encrypted-bytes-v1").unwrap();
    write_atomic_secure(&target, b"encrypted-bytes-v2").unwrap();

    assert_eq!(fs::read(&target).unwrap(), b"encrypted-bytes-v2");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "Expected 0600 permissions, got {:o}", mode);
    }

    let entries: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["vault.wssvault".to_string()]);
}

// ============================================================================
// 5. VAULT CRUD, BACKUP CODES, ATTACHMENTS, EXPORTS (.WSSVAULT + .KDBX4)
// ============================================================================

#[test]
fn test_vault_full_lifecycle_crud_backup_codes_attachments_and_exports() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("primary.wssvault");
    let mgr = VaultManager::new();

    let snap = mgr
        .create_vault_file_with_kdf(&vault_path, "master-passphrase-123", KdfParams::fast_for_tests())
        .unwrap();
    assert!(snap.unlocked);
    assert_eq!(snap.vaults.len(), 4);
    let personal_id = snap.vaults[0].id.clone();
    let banking_id = snap.vaults[1].id.clone();

    // Create custom vault
    let snap = mgr
        .create_sub_vault("Travel".to_string(), "folder".to_string(), "#3B82A6".to_string())
        .unwrap();
    assert_eq!(snap.vaults.len(), 5);
    let travel_id = snap.vaults[4].id.clone();

    // Create Login with inline TOTP
    let (login_item, _) = mgr
        .create_item(VaultItemInput {
            vault_id: personal_id.clone(),
            title: "GitHub".to_string(),
            favorite: true,
            tags: vec!["dev".to_string(), "git".to_string()],
            notes: "Main SSH & web account".to_string(),
            backup_codes: vec![],
            data: ItemData::Login(LoginData {
                urls: vec!["https://github.com".to_string()],
                username: "alex".to_string(),
                email: "alex@wss.studio".to_string(),
                password: "S3cure!Password#99".to_string(),
                totp: Some(OtpConfig {
                    otp_type: OtpType::Totp,
                    issuer: "GitHub".to_string(),
                    account_name: "alex".to_string(),
                    secret: "JBSWY3DPEHPK3PXP".to_string(),
                    algorithm: OtpAlgorithm::Sha1,
                    digits: 6,
                    period: 30,
                    counter: 0,
                }),
            }),
        })
        .unwrap();

    // Create Bank/Card item in Banking vault
    let (_bank_item, _) = mgr
        .create_item(VaultItemInput {
            vault_id: banking_id.clone(),
            title: "HDFC Primary".to_string(),
            favorite: false,
            tags: vec!["bank".to_string()],
            notes: "Branch helpline stored".to_string(),
            backup_codes: vec![],
            data: ItemData::BankCard(BankCardData {
                institution_name: "HDFC Bank".to_string(),
                account_holder: "Alex".to_string(),
                customer_id: "99887766".to_string(),
                netbanking_password: "BankSecret!88".to_string(),
                account_number: "50100012345678".to_string(),
                routing_code: "HDFC0000123".to_string(),
                card_number: "4532123456789012".to_string(),
                expiry: "09/29".to_string(),
                cvv: "456".to_string(),
                atm_pin: "7890".to_string(),
                helpline_phone: "1800-1600".to_string(),
            }),
        })
        .unwrap();

    // Create Standalone Authenticator & Secure Note
    let (_auth_item, _) = mgr
        .create_item(VaultItemInput {
            vault_id: travel_id.clone(),
            title: "Cloudflare".to_string(),
            favorite: false,
            tags: vec!["2fa".to_string()],
            notes: String::new(),
            backup_codes: vec![],
            data: ItemData::Authenticator(AuthenticatorData {
                otp: OtpConfig {
                    otp_type: OtpType::Totp,
                    issuer: "Cloudflare".to_string(),
                    account_name: "ops@wss.studio".to_string(),
                    secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string(),
                    algorithm: OtpAlgorithm::Sha1,
                    digits: 6,
                    period: 30,
                    counter: 0,
                },
            }),
        })
        .unwrap();

    let (note_item, _) = mgr
        .create_item(VaultItemInput {
            vault_id: travel_id.clone(),
            title: "Passport".to_string(),
            favorite: false,
            tags: vec!["id".to_string()],
            notes: "Keep offline copy".to_string(),
            backup_codes: vec![],
            data: ItemData::SecureNote(SecureNoteData {
                document_type: "Passport".to_string(),
                fields: vec![CustomField {
                    id: "f1".to_string(),
                    label: "Passport Number".to_string(),
                    value: "Z1234567".to_string(),
                    sensitive: true,
                }],
            }),
        })
        .unwrap();

    // Verify live OTPs include BOTH Login inline TOTP and Standalone Authenticator
    let otps = mgr.get_live_otps(Some(1_700_000_000)).unwrap();
    assert_eq!(otps.len(), 2);

    // Backup codes: bulk import, toggle used with timestamp, verify remaining count
    let snap = mgr
        .import_backup_codes(&login_item.id, "AAAA-1111\nBBBB-2222 CCCC-3333")
        .unwrap();
    let updated_login = snap.items.iter().find(|i| i.id == login_item.id).unwrap();
    assert_eq!(updated_login.backup_codes.len(), 3);
    let first_code_id = updated_login.backup_codes[0].id.clone();

    let snap = mgr
        .toggle_backup_code_used(&login_item.id, &first_code_id)
        .unwrap();
    let updated_login = snap.items.iter().find(|i| i.id == login_item.id).unwrap();
    assert!(updated_login.backup_codes[0].used);
    assert!(updated_login.backup_codes[0].used_at.is_some());
    assert_eq!(
        updated_login.backup_codes.iter().filter(|c| !c.used).count(),
        2
    );

    // Encrypted attachment roundtrip + 10 MiB limit check
    let payload_bytes = b"RECOVERY-KEY-FILE-BYTES-0123456789";
    let (att_meta, _) = mgr
        .add_attachment_bytes(
            &note_item.id,
            "recovery.key".to_string(),
            "text/plain".to_string(),
            payload_bytes,
        )
        .unwrap();
    let (fname, read_back) = mgr.read_attachment_bytes(&note_item.id, &att_meta.id).unwrap();
    assert_eq!(fname, "recovery.key");
    assert_eq!(read_back.as_slice(), payload_bytes);

    let oversized = vec![0u8; MAX_ATTACHMENT_BYTES + 1];
    assert!(mgr
        .add_attachment_bytes(
            &note_item.id,
            "too_big.bin".to_string(),
            "application/octet-stream".to_string(),
            &oversized,
        )
        .is_err());

    // Single-vault portable .wssvault export with separate passphrase
    let export_wss_path = dir.path().join("banking-only.wssvault");
    mgr.export_wssvault_with_kdf(
        &export_wss_path,
        Some(&banking_id),
        Some("usb-export-pass-99"),
        Some(KdfParams::fast_for_tests()),
    )
    .unwrap();

    let verifier = VaultManager::new();
    let exp_snap = verifier
        .unlock_vault(&export_wss_path, "usb-export-pass-99")
        .unwrap();
    assert_eq!(exp_snap.vaults.len(), 1);
    assert_eq!(exp_snap.vaults[0].name, "Banking");
    assert_eq!(exp_snap.items.len(), 1);
    assert_eq!(exp_snap.items[0].title, "HDFC Primary");

    // Standard KeePass KDBX 4.x export & roundtrip decryption with `keepass::Database::open`
    let kdbx_path = dir.path().join("portable.kdbx");
    let full_doc = mgr.clone_document_for_export(None).unwrap();
    export_document_to_kdbx(&full_doc, &kdbx_path, "kdbx-export-pass-42").unwrap();

    let mut kdbx_file = fs::File::open(&kdbx_path).unwrap();
    let db = Database::open(
        &mut kdbx_file,
        DatabaseKey::new().with_password("kdbx-export-pass-42"),
    )
    .expect("KDBX4 export should decrypt cleanly with keepass crate");

    assert_eq!(db.root.groups.len(), 5);
    let personal_group = db
        .root
        .groups
        .iter()
        .find(|g| g.name == "Personal")
        .expect("Personal group present in KDBX4");
    assert_eq!(personal_group.entries.len(), 1);
    let gh = &personal_group.entries[0];
    assert_eq!(gh.get_title(), Some("GitHub"));
    assert_eq!(gh.get_password(), Some("S3cure!Password#99"));
    let otp_uri = gh.get("otp").expect("KeePassXC otp attribute exported");
    assert!(otp_uri.starts_with("otpauth://totp/"));
    assert!(gh
        .get("Notes")
        .unwrap()
        .contains("Recovery / Backup Codes"));

    // Lock, zeroize, and unlock from disk cleanly
    mgr.lock().unwrap();
    assert!(!mgr.get_snapshot().unwrap().unlocked);
    let reopened = mgr
        .unlock_vault(&vault_path, "master-passphrase-123")
        .unwrap();
    assert_eq!(reopened.items.len(), 4);
}

// ============================================================================
// 6. PASSWORD & PASSPHRASE GENERATOR + WORDLIST INTEGRITY
// ============================================================================

#[test]
fn test_password_and_passphrase_generator() {
    let unique_words: HashSet<&str> = WORDLIST.iter().copied().collect();
    assert_eq!(
        unique_words.len(),
        WORDLIST.len(),
        "Diceware wordlist must not contain duplicates"
    );
    assert!(WORDLIST.len() >= 512);

    let pwd = generate_password(&PasswordOptions {
        length: 24,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        avoid_ambiguous: true,
    })
    .unwrap();
    assert_eq!(pwd.value.len(), 24);
    assert!(pwd.value.chars().any(|c| c.is_ascii_uppercase()));
    assert!(pwd.value.chars().any(|c| c.is_ascii_lowercase()));
    assert!(pwd.value.chars().any(|c| c.is_ascii_digit()));
    assert!(!pwd.value.chars().any(|c| "0O1lI".contains(c)));
    assert!(pwd.strength.entropy_bits > 100.0);

    let phrase = generate_passphrase(&PassphraseOptions {
        word_count: 6,
        separator: "-".to_string(),
        capitalize: true,
        include_number: true,
    })
    .unwrap();
    assert_eq!(phrase.value.split('-').count(), 6);
    assert!(phrase.value.chars().any(|c| c.is_ascii_digit()));
    assert!(phrase.strength.entropy_bits > 55.0);

    let weak = evaluate_password_strength("abc123");
    assert_eq!(weak.label, "weak");
}

// ============================================================================
// 7. PURE-RUST QR IMAGE DECODE ROUNDTRIP
// ============================================================================

#[test]
fn test_qr_png_decode_otpauth_roundtrip() {
    let expected_uri =
        "otpauth://totp/WSSVault:alex%40studio.dev?secret=JBSWY3DPEHPK3PXP&issuer=WSSVault&algorithm=SHA1&digits=6&period=30";

    let code = QrCode::new(expected_uri.as_bytes()).unwrap();
    let img = code.render::<Luma<u8>>().min_dimensions(240, 240).build();
    let mut png_bytes = Vec::new();
    image::DynamicImage::ImageLuma8(img)
        .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
        .unwrap();

    let decoded = decode_qr_bytes(&png_bytes).unwrap();
    assert_eq!(decoded, vec![expected_uri.to_string()]);

    let parsed = parse_otpauth_uri(&decoded[0]).unwrap();
    assert_eq!(parsed.issuer, "WSSVault");
    assert_eq!(parsed.account_name, "alex@studio.dev");
    assert_eq!(parsed.secret, "JBSWY3DPEHPK3PXP");
}

// ============================================================================
// 8. BYOC SYNC: MERGE ENGINE, BACKWARD COMPATIBILITY, SIGV4, E2E & INVARIANTS
// ============================================================================

fn make_login_item(
    id: &str,
    vault_id: &str,
    title: &str,
    password: &str,
    created_at: &str,
    updated_at: &str,
) -> crate::vault::models::VaultItem {
    crate::vault::models::VaultItem {
        id: id.to_string(),
        vault_id: vault_id.to_string(),
        item_type: crate::vault::models::ItemType::Login,
        title: title.to_string(),
        favorite: false,
        tags: vec![],
        notes: String::new(),
        backup_codes: vec![],
        attachments: vec![],
        data: ItemData::Login(LoginData {
            urls: vec!["https://example.com".to_string()],
            username: "alex".to_string(),
            email: "alex@wss.studio".to_string(),
            password: password.to_string(),
            totp: None,
        }),
        created_at: created_at.to_string(),
        updated_at: updated_at.to_string(),
    }
}

#[test]
fn test_sync_merge_disjoint_additions() {
    use crate::sync::merge::merge_vault_documents;
    use crate::vault::models::VaultDocument;

    let base = VaultDocument::new_default();
    let vid = base.vaults[0].id.clone();

    let mut local = base.clone();
    local.last_synced_at = Some("2026-11-28T10:00:00Z".to_string());
    local.items.push(make_login_item(
        "item-local",
        &vid,
        "GitHub",
        "local-pass-1",
        "2026-11-28T10:01:00Z",
        "2026-11-28T10:01:00Z",
    ));

    let mut remote = base;
    remote.last_synced_at = Some("2026-11-28T10:00:00Z".to_string());
    remote.items.push(make_login_item(
        "item-remote",
        &vid,
        "Cloudflare",
        "remote-pass-2",
        "2026-11-28T10:02:00Z",
        "2026-11-28T10:02:00Z",
    ));

    let merged = merge_vault_documents(&local, &remote);
    assert_eq!(merged.document.items.len(), 2);
    assert!(merged.document.items.iter().any(|i| i.id == "item-local"));
    assert!(merged.document.items.iter().any(|i| i.id == "item-remote"));
    assert_eq!(merged.summary.added_from_remote, 1);
    assert_eq!(merged.summary.pushed_to_remote, 1);
    assert_eq!(merged.summary.conflicts_preserved, 0);
}

#[test]
fn test_sync_merge_tombstone_vs_edit_ordering() {
    use crate::sync::merge::merge_vault_documents;
    use crate::vault::models::{Tombstone, VaultDocument};

    let base = VaultDocument::new_default();
    let vid = base.vaults[0].id.clone();

    // Case 1: Tombstone newer than edit -> delete wins
    let mut local = base.clone();
    local.items.push(make_login_item(
        "item-del",
        &vid,
        "Old Account",
        "pass-1",
        "2026-11-28T08:00:00Z",
        "2026-11-28T09:00:00Z",
    ));

    let mut remote = base.clone();
    remote.deleted_items.push(Tombstone {
        id: "item-del".to_string(),
        deleted_at: "2026-11-28T10:00:00Z".to_string(),
    });

    let res1 = merge_vault_documents(&local, &remote);
    assert!(
        !res1.document.items.iter().any(|i| i.id == "item-del"),
        "Newer tombstone must delete older item"
    );
    assert_eq!(res1.summary.deleted_from_remote, 1);
    assert!(res1
        .document
        .deleted_items
        .iter()
        .any(|t| t.id == "item-del"));

    // Case 2: Edit strictly newer than tombstone -> edit revives item & clears tombstone
    let mut local_revived = base.clone();
    local_revived.items.push(make_login_item(
        "item-del",
        &vid,
        "Revived Account",
        "pass-revived",
        "2026-11-28T08:00:00Z",
        "2026-11-28T11:00:00Z",
    ));

    let res2 = merge_vault_documents(&local_revived, &remote);
    assert!(
        res2.document.items.iter().any(|i| i.id == "item-del"),
        "Newer edit must revive item over older tombstone"
    );
    assert!(!res2
        .document
        .deleted_items
        .iter()
        .any(|t| t.id == "item-del"));
}

#[test]
fn test_sync_merge_backup_codes_monotonic() {
    use crate::sync::merge::merge_vault_documents;
    use crate::vault::models::{BackupCode, VaultDocument};

    let base = VaultDocument::new_default();
    let vid = base.vaults[0].id.clone();

    let mut local_item = make_login_item(
        "item-gh",
        &vid,
        "GitHub",
        "same-pass",
        "2026-11-28T09:00:00Z",
        "2026-11-28T10:05:00Z",
    );
    local_item.backup_codes = vec![
        BackupCode {
            id: "c1".to_string(),
            code: "AAAA-1111".to_string(),
            used: true,
            used_at: Some("2026-11-28T10:05:00Z".to_string()),
        },
        BackupCode {
            id: "c2".to_string(),
            code: "BBBB-2222".to_string(),
            used: false,
            used_at: None,
        },
        BackupCode {
            id: "c3".to_string(),
            code: "CCCC-3333".to_string(),
            used: true,
            used_at: Some("2026-11-28T10:04:00Z".to_string()),
        },
    ];

    let mut remote_item = make_login_item(
        "item-gh",
        &vid,
        "GitHub",
        "same-pass",
        "2026-11-28T09:00:00Z",
        "2026-11-28T10:06:00Z",
    );
    remote_item.backup_codes = vec![
        BackupCode {
            id: "c1".to_string(),
            code: "AAAA-1111".to_string(),
            used: false,
            used_at: None,
        },
        BackupCode {
            id: "c2".to_string(),
            code: "BBBB-2222".to_string(),
            used: true,
            used_at: Some("2026-11-28T10:06:00Z".to_string()),
        },
        BackupCode {
            id: "c3".to_string(),
            code: "CCCC-3333".to_string(),
            used: true,
            used_at: Some("2026-11-28T10:02:00Z".to_string()),
        },
    ];

    let mut local = base.clone();
    local.last_synced_at = Some("2026-11-28T10:00:00Z".to_string());
    local.items.push(local_item);

    let mut remote = base;
    remote.last_synced_at = Some("2026-11-28T10:00:00Z".to_string());
    remote.items.push(remote_item);

    let res = merge_vault_documents(&local, &remote);
    assert_eq!(
        res.document.items.len(),
        1,
        "Monotonic backup code updates must not create a conflict copy"
    );
    assert_eq!(res.summary.conflicts_preserved, 0);

    let merged_codes = &res.document.items[0].backup_codes;
    let c1 = merged_codes.iter().find(|c| c.code == "AAAA-1111").unwrap();
    let c2 = merged_codes.iter().find(|c| c.code == "BBBB-2222").unwrap();
    let c3 = merged_codes.iter().find(|c| c.code == "CCCC-3333").unwrap();
    assert!(c1.used);
    assert_eq!(c1.used_at.as_deref(), Some("2026-11-28T10:05:00Z"));
    assert!(c2.used);
    assert_eq!(c2.used_at.as_deref(), Some("2026-11-28T10:06:00Z"));
    assert!(c3.used);
    assert_eq!(
        c3.used_at.as_deref(),
        Some("2026-11-28T10:02:00Z"),
        "Must preserve earliest used_at timestamp"
    );
}

#[test]
fn test_sync_merge_concurrent_conflict_preserves_copy() {
    use crate::sync::merge::merge_vault_documents;
    use crate::vault::models::VaultDocument;

    let base = VaultDocument::new_default();
    let vid = base.vaults[0].id.clone();

    let mut local = base.clone();
    local.last_synced_at = Some("2026-11-28T10:00:00Z".to_string());
    local.items.push(make_login_item(
        "item-shared",
        &vid,
        "AWS Root",
        "local-rotated-pass",
        "2026-11-28T09:00:00Z",
        "2026-11-28T10:05:00Z",
    ));

    let mut remote = base;
    remote.last_synced_at = Some("2026-11-28T10:00:00Z".to_string());
    remote.items.push(make_login_item(
        "item-shared",
        &vid,
        "AWS Root",
        "remote-newer-pass",
        "2026-11-28T09:00:00Z",
        "2026-11-28T10:10:00Z",
    ));

    let res = merge_vault_documents(&local, &remote);
    assert_eq!(res.summary.conflicts_preserved, 1);
    assert_eq!(res.document.items.len(), 2);

    let primary = res
        .document
        .items
        .iter()
        .find(|i| i.id == "item-shared")
        .expect("Primary item preserved");
    assert_eq!(primary.title, "AWS Root");
    if let ItemData::Login(ref l) = primary.data {
        assert_eq!(l.password, "remote-newer-pass");
    } else {
        panic!("Expected login data");
    }

    let conflict = res
        .document
        .items
        .iter()
        .find(|i| i.id != "item-shared")
        .expect("Conflict copy created with fresh UUID");
    assert_eq!(conflict.title, "AWS Root (Sync Conflict)");
    if let ItemData::Login(ref l) = conflict.data {
        assert_eq!(l.password, "local-rotated-pass");
    } else {
        panic!("Expected login data");
    }
}

#[test]
fn test_sync_backward_compat_legacy_vault_document() {
    use crate::vault::models::VaultDocument;

    let legacy_json = r##"{
        "schema_version": 1,
        "vault_file_id": "legacy-vault-001",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-02T00:00:00Z",
        "settings": {
            "auto_lock_minutes": 5,
            "clipboard_clear_seconds": 20,
            "default_vault_id": "v1"
        },
        "vaults": [
            {
                "id": "v1",
                "name": "Personal",
                "icon": "user",
                "color_tag": "#E8CE00",
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z"
            }
        ],
        "items": []
    }"##;

    let doc: VaultDocument =
        serde_json::from_str(legacy_json).expect("Legacy VaultDocument JSON must parse cleanly");
    assert_eq!(doc.vault_file_id, "legacy-vault-001");
    assert!(doc.deleted_vaults.is_empty());
    assert!(doc.deleted_items.is_empty());
    assert_eq!(doc.sync_revision, 0);
    assert!(doc.last_synced_at.is_none());
    assert!(doc.sync_config.is_none());
}

#[test]
fn test_s3_sigv4_official_vector_and_payload_hash() {
    use chrono::TimeZone;
    use url::Url;

    use crate::sync::s3::{build_s3_object_url, sha256_hex, sign_s3_request_at};

    // Official AWS S3 SigV4 Example: GET Object
    // https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
    let url = Url::parse("https://examplebucket.s3.amazonaws.com/test.txt").unwrap();
    let ts = chrono::Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
    let signed = sign_s3_request_at(
        "GET",
        &url,
        "us-east-1",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        b"",
        &[("range", "bytes=0-9")],
        ts,
    )
    .unwrap();

    assert_eq!(signed.amz_date, "20130524T000000Z");
    assert_eq!(
        signed.content_sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        signed.authorization,
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );

    // Verify full SHA-256 payload hashing for PUT
    let body = b"WSSV-encrypted-envelope-bytes";
    let put_url = build_s3_object_url(
        "https://acct.r2.cloudflarestorage.com",
        "my-vault",
        "folder/wss-vault.wssvault",
        true,
    )
    .unwrap();
    assert_eq!(
        put_url.as_str(),
        "https://acct.r2.cloudflarestorage.com/my-vault/folder/wss-vault.wssvault"
    );
    let put_signed = sign_s3_request_at(
        "PUT",
        &put_url,
        "auto",
        "R2KEYID",
        "R2SECRETKEY",
        body,
        &[("content-type", "application/octet-stream")],
        ts,
    )
    .unwrap();
    assert_eq!(put_signed.content_sha256, sha256_hex(body));
    assert!(put_signed.authorization.starts_with(
        "AWS4-HMAC-SHA256 Credential=R2KEYID/20130524/auto/s3/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature="
    ));

    // Verify virtual-hosted-style URL construction
    let vhost_url = build_s3_object_url(
        "https://s3.us-east-1.amazonaws.com",
        "my-vault",
        "wss-vault.wssvault",
        false,
    )
    .unwrap();
    assert_eq!(
        vhost_url.as_str(),
        "https://my-vault.s3.us-east-1.amazonaws.com/wss-vault.wssvault"
    );
}

#[tokio::test]
async fn test_e2e_folder_byoc_sync_bidirectional_conflict_tombstone_wrong_pass_and_perms() {
    use crate::sync::config::{FolderSyncConfig, SyncConfig, SyncProviderConfig};
    use crate::sync::engine::SyncEngine;

    let dir = tempdir().unwrap();
    let shared_dir = dir.path().join("shared-cloud-folder");
    fs::create_dir_all(&shared_dir).unwrap();

    let vault_a_path = dir.path().join("device-a.wssvault");
    let vault_b_path = dir.path().join("device-b.wssvault");
    let vault_c_wrong_path = dir.path().join("device-c-wrong.wssvault");
    let bootstrapped_path = dir.path().join("device-d-bootstrapped.wssvault");

    let shared_pass = "shared-master-passphrase-2026";
    let sync_cfg = SyncConfig::cloud_only(SyncProviderConfig::Folder(FolderSyncConfig {
        folder_path: shared_dir.to_string_lossy().into_owned(),
        filename: "wss-vault.wssvault".to_string(),
    }));

    // 1. Device A creates vault, adds item A1, configures folder sync, and pushes
    let mgr_a = VaultManager::new();
    let snap_a = mgr_a
        .create_vault_file_with_kdf(&vault_a_path, shared_pass, KdfParams::fast_for_tests())
        .unwrap();
    let vid_a = snap_a.vaults[0].id.clone();
    let (item_a1, _) = mgr_a
        .create_item(VaultItemInput {
            vault_id: vid_a.clone(),
            title: "GitHub".to_string(),
            favorite: true,
            tags: vec!["dev".to_string()],
            notes: "Initial note".to_string(),
            backup_codes: vec![],
            data: ItemData::Login(LoginData {
                urls: vec!["https://github.com".to_string()],
                username: "alex".to_string(),
                email: "alex@wss.studio".to_string(),
                password: "pass-initial".to_string(),
                totp: None,
            }),
        })
        .unwrap();
    mgr_a.configure_sync(sync_cfg.clone()).unwrap();

    let engine_a = SyncEngine::new();
    let test_res = engine_a
        .test_destination(&mgr_a, &sync_cfg.destinations[0])
        .await
        .unwrap();
    assert!(test_res.reachable && !test_res.remote_exists);

    let res_a1 = engine_a.sync_now(&mgr_a, false).await.unwrap();
    assert_eq!(res_a1.summary.pushed_to_remote, 1);

    // Check 0600 permissions on remote synced file
    let remote_file = shared_dir.join("wss-vault.wssvault");
    assert!(remote_file.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&remote_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "Remote folder sync file must have 0600 perms");
    }

    // 2. Device B (created independently with same passphrase -> distinct salt!) adds item B1 & syncs
    let mgr_b = VaultManager::new();
    let snap_b = mgr_b
        .create_vault_file_with_kdf(&vault_b_path, shared_pass, KdfParams::fast_for_tests())
        .unwrap();
    let vid_b = snap_b.vaults[0].id.clone();
    let (item_b1, _) = mgr_b
        .create_item(VaultItemInput {
            vault_id: vid_b,
            title: "Cloudflare".to_string(),
            favorite: false,
            tags: vec!["infra".to_string()],
            notes: String::new(),
            backup_codes: vec![],
            data: ItemData::Login(LoginData {
                urls: vec!["https://dash.cloudflare.com".to_string()],
                username: "ops".to_string(),
                email: "ops@wss.studio".to_string(),
                password: "cf-secret-1".to_string(),
                totp: None,
            }),
        })
        .unwrap();
    mgr_b.configure_sync(sync_cfg.clone()).unwrap();

    let engine_b = SyncEngine::new();
    let res_b1 = engine_b.sync_now(&mgr_b, false).await.unwrap();
    assert_eq!(res_b1.summary.added_from_remote, 1);
    assert_eq!(res_b1.snapshot.items.len(), 2);

    // Device A pulls B's item cleanly
    let res_a2 = engine_a.sync_now(&mgr_a, false).await.unwrap();
    assert_eq!(res_a2.summary.added_from_remote, 1);
    assert_eq!(res_a2.snapshot.items.len(), 2);

    // 3. Concurrent conflict: both A and B edit GitHub before syncing
    std::thread::sleep(std::time::Duration::from_millis(20));
    mgr_a
        .update_item(
            &item_a1.id,
            VaultItemInput {
                vault_id: item_a1.vault_id.clone(),
                title: "GitHub".to_string(),
                favorite: true,
                tags: vec!["dev".to_string()],
                notes: "Edited on A".to_string(),
                backup_codes: vec![],
                data: ItemData::Login(LoginData {
                    urls: vec!["https://github.com".to_string()],
                    username: "alex".to_string(),
                    email: "alex@wss.studio".to_string(),
                    password: "pass-from-device-A".to_string(),
                    totp: None,
                }),
            },
        )
        .unwrap();

    std::thread::sleep(std::time::Duration::from_millis(20));
    mgr_b
        .update_item(
            &item_a1.id,
            VaultItemInput {
                vault_id: item_a1.vault_id.clone(),
                title: "GitHub".to_string(),
                favorite: true,
                tags: vec!["dev".to_string()],
                notes: "Edited on B".to_string(),
                backup_codes: vec![],
                data: ItemData::Login(LoginData {
                    urls: vec!["https://github.com".to_string()],
                    username: "alex".to_string(),
                    email: "alex@wss.studio".to_string(),
                    password: "pass-from-device-B-newer".to_string(),
                    totp: None,
                }),
            },
        )
        .unwrap();

    engine_a.sync_now(&mgr_a, false).await.unwrap();
    let res_b_conflict = engine_b.sync_now(&mgr_b, false).await.unwrap();
    assert_eq!(res_b_conflict.summary.conflicts_preserved, 1);
    assert!(res_b_conflict
        .snapshot
        .items
        .iter()
        .any(|i| i.title == "GitHub (Sync Conflict)"));

    // 4. Tombstone propagation: Device A deletes Cloudflare, syncs -> Device B removes it
    engine_a.sync_now(&mgr_a, false).await.unwrap();
    mgr_a.delete_item(&item_b1.id).unwrap();
    engine_a.sync_now(&mgr_a, false).await.unwrap();
    let res_b_del = engine_b.sync_now(&mgr_b, false).await.unwrap();
    assert_eq!(res_b_del.summary.deleted_from_remote, 1);
    assert!(!res_b_del.snapshot.items.iter().any(|i| i.id == item_b1.id));

    // 5. Wrong passphrase protection: Device C must abort without overwriting remote!
    let remote_before = fs::read(&remote_file).unwrap();
    let mgr_c = VaultManager::new();
    mgr_c
        .create_vault_file_with_kdf(
            &vault_c_wrong_path,
            "completely-different-passphrase",
            KdfParams::fast_for_tests(),
        )
        .unwrap();
    mgr_c.configure_sync(sync_cfg.clone()).unwrap();
    let engine_c = SyncEngine::new();
    let wrong_err = engine_c.sync_now(&mgr_c, false).await.unwrap_err();
    assert!(matches!(wrong_err, VaultError::SyncDecryptionFailed));
    assert_eq!(
        wrong_err.to_string(),
        "Remote vault could not be decrypted with this master passphrase — sync aborted to protect remote data"
    );
    assert_eq!(
        fs::read(&remote_file).unwrap(),
        remote_before,
        "Remote file must never be overwritten on decryption failure"
    );

    // 6. Bootstrap from cloud onto a brand-new machine (Device D)
    let mgr_d = VaultManager::new();
    let engine_d = SyncEngine::new();
    let boot_snap = engine_d
        .bootstrap_from_cloud(&mgr_d, &bootstrapped_path, shared_pass, sync_cfg)
        .await
        .unwrap();
    assert!(boot_snap.unlocked);
    assert!(boot_snap.items.iter().any(|i| i.title == "GitHub"));
    assert!(boot_snap
        .items
        .iter()
        .any(|i| i.title == "GitHub (Sync Conflict)"));
    assert!(!boot_snap.items.iter().any(|i| i.id == item_b1.id));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&bootstrapped_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "Bootstrapped local vault must have 0600 perms");
    }
}

/// Minimal async HTTP/1.1 mock server on `127.0.0.1:0` for WebDAV & S3 E2E tests.
struct MockObjectStore {
    bytes: Option<Vec<u8>>,
    etag: String,
    version: u64,
    seen_methods: Vec<String>,
    saw_valid_sigv4: bool,
    force_412_once: bool,
}

async fn spawn_mock_http_server(
    expected_basic_auth: Option<String>,
    verify_sigv4: bool,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<MockObjectStore>>,
    tokio::sync::oneshot::Sender<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = std::sync::Arc::new(std::sync::Mutex::new(MockObjectStore {
        bytes: None,
        etag: String::new(),
        version: 0,
        seen_methods: Vec::new(),
        saw_valid_sigv4: false,
        force_412_once: false,
    }));
    let server_state = std::sync::Arc::clone(&state);
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accept = listener.accept() => {
                    let Ok((mut stream, _)) = accept else { break };
                    let st = std::sync::Arc::clone(&server_state);
                    let auth_expect = expected_basic_auth.clone();
                    tokio::spawn(async move {
                        let mut buf = Vec::with_capacity(4096);
                        let mut tmp = [0u8; 2048];
                        let header_end;
                        loop {
                            let n = match stream.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => n,
                            };
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                header_end = pos + 4;
                                break;
                            }
                        }

                        let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                        let mut lines = header_str.lines();
                        let req_line = lines.next().unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("").to_string();
                        let _path = parts.next().unwrap_or("").to_string();

                        let mut headers = std::collections::HashMap::<String, String>::new();
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':') {
                                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                            }
                        }

                        let content_len: usize = headers
                            .get("content-length")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        while buf.len() < header_end + content_len {
                            let n = match stream.read(&mut tmp).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            };
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        let body = &buf[header_end..std::cmp::min(buf.len(), header_end + content_len)];

                        // Auth verification
                        if let Some(expected) = auth_expect {
                            if headers.get("authorization").map(|s| s.as_str()) != Some(expected.as_str()) {
                                let _ = stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                                return;
                            }
                        }
                        if verify_sigv4 {
                            let auth = headers.get("authorization").cloned().unwrap_or_default();
                            let amz_date = headers.get("x-amz-date").cloned().unwrap_or_default();
                            let payload_hash = headers.get("x-amz-content-sha256").cloned().unwrap_or_default();
                            let expected_hash = crate::sync::s3::sha256_hex(body);
                            let valid = auth.starts_with("AWS4-HMAC-SHA256 Credential=")
                                && auth.contains("SignedHeaders=")
                                && auth.contains("Signature=")
                                && amz_date.len() == 16
                                && payload_hash == expected_hash;
                            if !valid {
                                let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                                return;
                            }
                            if let Ok(mut g) = st.lock() {
                                g.saw_valid_sigv4 = true;
                            }
                        }

                        let resp_bytes: Vec<u8> = {
                            let mut g = st.lock().unwrap();
                            g.seen_methods.push(method.clone());

                            match method.as_str() {
                                "OPTIONS" => {
                                    b"HTTP/1.1 200 OK\r\nDAV: 1, 2\r\nAllow: OPTIONS, GET, HEAD, PUT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                                }
                                "HEAD" => match &g.bytes {
                                    Some(data) => format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {}\r\nConnection: close\r\n\r\n",
                                        data.len(),
                                        g.etag
                                    ).into_bytes(),
                                    None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                                },
                                "GET" => match &g.bytes {
                                    Some(data) => {
                                        let mut out = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nETag: {}\r\nConnection: close\r\n\r\n",
                                            data.len(),
                                            g.etag
                                        ).into_bytes();
                                        out.extend_from_slice(data);
                                        out
                                    }
                                    None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                                },
                                "PUT" => {
                                    if g.force_412_once {
                                        g.force_412_once = false;
                                        b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                                    } else if let Some(if_match) = headers.get("if-match") {
                                        if g.bytes.is_some() && if_match != &g.etag {
                                            b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                                        } else {
                                            g.version += 1;
                                            g.etag = format!("\"v{}\"", g.version);
                                            g.bytes = Some(body.to_vec());
                                            format!(
                                                "HTTP/1.1 200 OK\r\nETag: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                                g.etag
                                            ).into_bytes()
                                        }
                                    } else {
                                        g.version += 1;
                                        g.etag = format!("\"v{}\"", g.version);
                                        g.bytes = Some(body.to_vec());
                                        format!(
                                            "HTTP/1.1 201 Created\r\nETag: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                            g.etag
                                        ).into_bytes()
                                    }
                                }
                                _ => b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                            }
                        };

                        let _ = stream.write_all(&resp_bytes).await;
                    });
                }
            }
        }
    });

    (addr, state, shutdown_tx)
}

#[tokio::test]
async fn test_e2e_webdav_mock_server_sync_and_etag_retry() {
    use crate::sync::config::{SyncConfig, SyncProviderConfig, WebDavAuthMode, WebDavSyncConfig};
    use crate::sync::engine::SyncEngine;

    let expected_auth = format!("Basic {}", B64.encode(b"alex:webdav-app-pass"));
    let (addr, state, shutdown) = spawn_mock_http_server(Some(expected_auth), false).await;

    let dir = tempdir().unwrap();
    let v1_path = dir.path().join("dav-dev1.wssvault");
    let v2_path = dir.path().join("dav-dev2.wssvault");
    let pass = "webdav-master-pass-99";

    let dav_cfg = SyncConfig::cloud_only(SyncProviderConfig::WebDav(WebDavSyncConfig {
        url: format!("http://{addr}/remote.php/dav/files/alex/WSSVault/wss-vault.wssvault"),
        username: "alex".to_string(),
        password: "webdav-app-pass".to_string(),
        auth_mode: WebDavAuthMode::Basic,
    }));

    let mgr1 = VaultManager::new();
    let snap1 = mgr1
        .create_vault_file_with_kdf(&v1_path, pass, KdfParams::fast_for_tests())
        .unwrap();
    mgr1.create_item(VaultItemInput {
        vault_id: snap1.vaults[0].id.clone(),
        title: "Nextcloud Test Login".to_string(),
        favorite: false,
        tags: vec![],
        notes: String::new(),
        backup_codes: vec![],
        data: ItemData::Login(LoginData {
            urls: vec!["https://cloud.example.com".to_string()],
            username: "alex".to_string(),
            email: String::new(),
            password: "dav-login-secret".to_string(),
            totp: None,
        }),
    })
    .unwrap();
    mgr1.configure_sync(dav_cfg.clone()).unwrap();

    let engine = SyncEngine::new();
    // 1. Test connection against empty remote (404 HEAD -> 200 OPTIONS)
    let conn1 = engine
        .test_destination(&mgr1, &dav_cfg.destinations[0])
        .await
        .unwrap();
    assert!(conn1.reachable);
    assert!(!conn1.remote_exists);

    // 2. Initial push (GET 404 -> PUT 201)
    let sync1 = engine.sync_now(&mgr1, false).await.unwrap();
    assert_eq!(sync1.summary.pushed_to_remote, 1);

    // 3. Test connection now sees existing remote file + ETag
    let conn2 = engine
        .test_destination(&mgr1, &dav_cfg.destinations[0])
        .await
        .unwrap();
    assert!(conn2.reachable);
    assert!(conn2.remote_exists);
    assert!(conn2.remote_size_bytes.unwrap_or(0) > 100);
    assert!(conn2.etag.is_some());

    // 4. Simulate 412 Precondition Failed once -> engine retries cleanly!
    mgr1.create_item(VaultItemInput {
        vault_id: snap1.vaults[0].id.clone(),
        title: "Second WebDAV Item".to_string(),
        favorite: false,
        tags: vec![],
        notes: String::new(),
        backup_codes: vec![],
        data: ItemData::SecureNote(SecureNoteData {
            document_type: "Note".to_string(),
            fields: vec![],
        }),
    })
    .unwrap();
    state.lock().unwrap().force_412_once = true;
    let sync_retry = engine.sync_now(&mgr1, false).await.unwrap();
    assert_eq!(sync_retry.snapshot.items.len(), 2);

    // 5. Bootstrap Device 2 from WebDAV
    let mgr2 = VaultManager::new();
    let boot = engine
        .bootstrap_from_cloud(&mgr2, &v2_path, pass, dav_cfg)
        .await
        .unwrap();
    assert_eq!(boot.items.len(), 2);

    let methods = state.lock().unwrap().seen_methods.clone();
    assert!(methods.contains(&"HEAD".to_string()));
    assert!(methods.contains(&"OPTIONS".to_string()));
    assert!(methods.contains(&"GET".to_string()));
    assert!(methods.contains(&"PUT".to_string()));

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_e2e_s3_mock_server_sigv4_verification_and_sync() {
    use crate::sync::config::{S3SyncConfig, SyncConfig, SyncProviderConfig};
    use crate::sync::engine::SyncEngine;

    let (addr, state, shutdown) = spawn_mock_http_server(None, true).await;

    let dir = tempdir().unwrap();
    let v1_path = dir.path().join("s3-dev1.wssvault");
    let v2_path = dir.path().join("s3-dev2.wssvault");
    let pass = "s3-master-pass-2026";

    let s3_cfg = SyncConfig::cloud_only(SyncProviderConfig::S3(S3SyncConfig {
        endpoint_url: format!("http://{addr}"),
        region: "auto".to_string(),
        bucket: "wss-vault-bucket".to_string(),
        object_key: "wss-vault.wssvault".to_string(),
        access_key_id: "R2ACCESSKEY123".to_string(),
        secret_access_key: "R2SECRETKEY987654321".to_string(),
        force_path_style: true,
    }));

    let mgr1 = VaultManager::new();
    let snap1 = mgr1
        .create_vault_file_with_kdf(&v1_path, pass, KdfParams::fast_for_tests())
        .unwrap();
    mgr1.create_item(VaultItemInput {
        vault_id: snap1.vaults[0].id.clone(),
        title: "Cloudflare R2 Secret".to_string(),
        favorite: true,
        tags: vec!["cloud".to_string()],
        notes: "Synced over SigV4".to_string(),
        backup_codes: vec![],
        data: ItemData::Login(LoginData {
            urls: vec!["https://cloudflare.com".to_string()],
            username: "admin".to_string(),
            email: "admin@wss.studio".to_string(),
            password: "r2-vault-item-pass".to_string(),
            totp: None,
        }),
    })
    .unwrap();
    mgr1.configure_sync(s3_cfg.clone()).unwrap();

    let engine = SyncEngine::new();
    let conn = engine
        .test_destination(&mgr1, &s3_cfg.destinations[0])
        .await
        .unwrap();
    assert!(conn.reachable && !conn.remote_exists);

    let res = engine.sync_now(&mgr1, false).await.unwrap();
    assert_eq!(res.summary.pushed_to_remote, 1);

    // Bootstrap Device 2 over S3 SigV4
    let mgr2 = VaultManager::new();
    let boot = engine
        .bootstrap_from_cloud(&mgr2, &v2_path, pass, s3_cfg)
        .await
        .unwrap();
    assert_eq!(boot.items.len(), 1);
    assert_eq!(boot.items[0].title, "Cloudflare R2 Secret");

    assert!(
        state.lock().unwrap().saw_valid_sigv4,
        "Mock S3 server must have verified valid AWS4-HMAC-SHA256 signature & SHA-256 payload hash"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_sync_credentials_encryption_invariant_no_plaintext_leak() {
    use crate::sync::config::{
        FolderSyncConfig, S3SyncConfig, SyncConfig, SyncProviderConfig, WebDavAuthMode,
        WebDavSyncConfig,
    };
    use crate::sync::engine::SyncEngine;
    use crate::vault::prefs::AppPreferences;

    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("creds-check.wssvault");
    let sync_dir = dir.path().join("sync-out");
    fs::create_dir_all(&sync_dir).unwrap();

    let s3_secret_sentinel = "SUPER_SECRET_R2_KEY_DO_NOT_LEAK_999";
    let dav_pass_sentinel = "SUPER_SECRET_WEBDAV_PASS_888";

    let mgr = VaultManager::new();
    mgr.create_vault_file_with_kdf(
        &vault_path,
        "vault-passphrase-invariant",
        KdfParams::fast_for_tests(),
    )
    .unwrap();

    // 1. Configure S3 credentials and verify they are NEVER plaintext on disk or in SyncStatus
    mgr.configure_sync(SyncConfig::cloud_only(SyncProviderConfig::S3(S3SyncConfig {
        endpoint_url: "https://acct.r2.cloudflarestorage.com".to_string(),
        region: "auto".to_string(),
        bucket: "vault-bucket".to_string(),
        object_key: "wss-vault.wssvault".to_string(),
        access_key_id: "AKIA_PUBLIC_ID".to_string(),
        secret_access_key: s3_secret_sentinel.to_string(),
        force_path_style: true,
    })))
    .unwrap();

    let raw_disk_bytes = fs::read(&vault_path).unwrap();
    assert!(
        !raw_disk_bytes
            .windows(s3_secret_sentinel.len())
            .any(|w| w == s3_secret_sentinel.as_bytes()),
        "S3 secret_access_key MUST NOT appear in plaintext on disk"
    );

    let engine = SyncEngine::new();
    let status_json = serde_json::to_string(&engine.get_status(&mgr)).unwrap();
    assert!(
        !status_json.contains(s3_secret_sentinel),
        "S3 secret_access_key MUST NOT appear in SyncStatus returned to UI"
    );

    // 2. Configure WebDAV credentials and verify same invariant
    mgr.configure_sync(SyncConfig::cloud_only(SyncProviderConfig::WebDav(
        WebDavSyncConfig {
            url: "https://cloud.example.com/dav/wss-vault.wssvault".to_string(),
            username: "alex".to_string(),
            password: dav_pass_sentinel.to_string(),
            auth_mode: WebDavAuthMode::Basic,
        },
    )))
    .unwrap();

    let raw_disk_bytes_dav = fs::read(&vault_path).unwrap();
    assert!(
        !raw_disk_bytes_dav
            .windows(dav_pass_sentinel.len())
            .any(|w| w == dav_pass_sentinel.as_bytes()),
        "WebDAV password MUST NOT appear in plaintext on disk"
    );
    let dav_status_json = serde_json::to_string(&engine.get_status(&mgr)).unwrap();
    assert!(
        !dav_status_json.contains(dav_pass_sentinel),
        "WebDAV password MUST NOT appear in SyncStatus returned to UI"
    );

    // 3. Confirm AppPreferences schema holds zero sync credentials
    let prefs_json = serde_json::to_string(&AppPreferences::default()).unwrap();
    assert!(!prefs_json.contains("secret_access_key"));
    assert!(!prefs_json.contains("password"));

    // 4. Confirm remote synced .wssvault blob is encrypted AEAD ciphertext (starts with WSSV)
    mgr.configure_sync(SyncConfig::cloud_only(SyncProviderConfig::Folder(
        FolderSyncConfig {
            folder_path: sync_dir.to_string_lossy().into_owned(),
            filename: "wss-vault.wssvault".to_string(),
        },
    )))
    .unwrap();
    engine.sync_now(&mgr, false).await.unwrap();
    let remote_bytes = fs::read(sync_dir.join("wss-vault.wssvault")).unwrap();
    assert_eq!(&remote_bytes[0..4], b"WSSV");
}

#[test]
fn test_detect_sync_folders_priority_ordering() {
    use crate::sync::detect::{detect_sync_folders_in, DetectedFolderKind};

    let root = tempdir().unwrap();
    let home = root.path().join("home");
    let docs = home.join("Documents");
    let media = root.path().join("run_media_user");

    // 1. Empty layout (only fallback <Documents>/WSSVault)
    fs::create_dir_all(&docs).unwrap();
    fs::create_dir_all(&media).unwrap();
    let fallback_only = detect_sync_folders_in(Some(&home), Some(&docs), &[media.clone()], None);
    assert_eq!(fallback_only.len(), 1);
    assert_eq!(fallback_only[0].kind, DetectedFolderKind::Fallback);
    assert!(fallback_only[0].is_recommended);
    assert!(!fallback_only[0].existing_vault_found);
    assert!(fallback_only[0].folder_path.ends_with("Documents/WSSVault"));

    // 2. Cloud folder + USB VAULT/Vault + Generic USB + Fallback -> Cloud > USB Vault > Generic USB > Fallback
    let nextcloud = home.join("Nextcloud");
    let usb_vault_dir = media.join("VAULT").join("Vault");
    let usb_generic = media.join("THUMBDRIVE");
    fs::create_dir_all(&nextcloud).unwrap();
    fs::create_dir_all(&usb_vault_dir).unwrap();
    fs::create_dir_all(&usb_generic).unwrap();

    let detected = detect_sync_folders_in(Some(&home), Some(&docs), &[media.clone()], None);
    assert_eq!(detected.len(), 4);
    assert_eq!(detected[0].kind, DetectedFolderKind::Cloud);
    assert_eq!(detected[0].label, "Nextcloud");
    assert!(detected[0].is_recommended);
    assert_eq!(detected[1].kind, DetectedFolderKind::Usb);
    assert!(detected[1].folder_path.ends_with("VAULT/Vault"));
    assert!(!detected[1].is_recommended);
    assert_eq!(detected[2].kind, DetectedFolderKind::Usb);
    assert!(detected[2].folder_path.ends_with("THUMBDRIVE"));
    assert_eq!(detected[3].kind, DetectedFolderKind::Fallback);

    // 3. Existing `.wssvault` file on USB Vault outranks empty Cloud folder!
    fs::write(usb_vault_dir.join("wss-vault.wssvault"), b"WSSV-dummy").unwrap();
    let with_existing = detect_sync_folders_in(Some(&home), Some(&docs), &[media], None);
    assert_eq!(with_existing[0].kind, DetectedFolderKind::Usb);
    assert!(with_existing[0].existing_vault_found);
    assert!(with_existing[0].is_recommended);
    assert!(with_existing[0].folder_path.ends_with("VAULT/Vault"));
    assert_eq!(with_existing[1].kind, DetectedFolderKind::Cloud);
    assert!(!with_existing[1].is_recommended);
}

// ============================================================================
// PORTABLE PENDRIVE MODE & SMART VISIBLE DEFAULT PATHS
// ============================================================================

#[test]
fn test_portable_mode_detects_sibling_vault_and_parent_vault_dir() {
    use crate::vault::prefs::detect_portable_vault_for_exe;

    let root = tempdir().unwrap();

    // Case 1: Normal host binary without sibling vault or Vault/ folder -> None
    let host_bin_dir = root.path().join("usr_local_bin");
    fs::create_dir_all(&host_bin_dir).unwrap();
    let host_exe = host_bin_dir.join("wss-vault");
    assert!(detect_portable_vault_for_exe(&host_exe).is_none());

    // Case 2: Pendrive layout `<USB>/Apps/wss-vault` with sibling `<USB>/Vault/`
    let usb = root.path().join("VAULT_USB");
    let apps_dir = usb.join("Apps");
    let vault_dir = usb.join("Vault");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&vault_dir).unwrap();
    let usb_exe = apps_dir.join("wss-vault");

    let detected = detect_portable_vault_for_exe(&usb_exe).expect("should detect ../Vault");
    assert_eq!(detected.vault_path, vault_dir.join("wss-vault.wssvault"));
    assert!(!detected.exists);

    // Once a vault exists in ../Vault, exists becomes true
    fs::write(&detected.vault_path, b"WSSV-dummy").unwrap();
    let detected_existing = detect_portable_vault_for_exe(&usb_exe).unwrap();
    assert!(detected_existing.exists);
    assert_eq!(detected_existing.vault_path, vault_dir.join("wss-vault.wssvault"));

    // Case 3: Direct sibling `wss-vault.wssvault` next to executable takes top priority
    let sibling_vault = apps_dir.join("wss-vault.wssvault");
    fs::write(&sibling_vault, b"WSSV-sibling").unwrap();
    let detected_sibling = detect_portable_vault_for_exe(&usb_exe).unwrap();
    assert!(detected_sibling.exists);
    assert_eq!(detected_sibling.vault_path, sibling_vault);
}

#[test]
fn test_smart_default_vault_path_never_hides_in_local_share() {
    use crate::vault::prefs::smart_default_vault_path_for_roots;

    let root = tempdir().unwrap();
    let home = root.path().join("home");
    let docs = home.join("Documents");
    let media = root.path().join("media");
    let host_bin = root.path().join("local_bin").join("wss-vault");
    fs::create_dir_all(&docs).unwrap();
    fs::create_dir_all(&media).unwrap();
    fs::create_dir_all(host_bin.parent().unwrap()).unwrap();

    // 1. Clean machine with no cloud/USB -> defaults to ~/Documents/WSSVault/wss-vault.wssvault
    let default_clean = smart_default_vault_path_for_roots(
        Some(&host_bin),
        Some(&home),
        Some(&docs),
        &[media.clone()],
        None,
    );
    assert_eq!(default_clean, docs.join("WSSVault").join("wss-vault.wssvault"));
    assert!(
        !default_clean.to_string_lossy().contains(".local/share"),
        "default vault path must never hide in ~/.local/share"
    );

    // 2. Machine with plugged-in USB pendrive (`VAULT/Vault`) AND Cloud folder (`Dropbox`) ->
    //    MUST STILL default to safe local `~/Documents/WSSVault/wss-vault.wssvault` when running
    //    from a normal desktop binary (NEVER onto a removable USB pendrive!).
    let dropbox = home.join("Dropbox");
    let usb_vault_mounted = media.join("VAULT").join("Vault");
    fs::create_dir_all(&dropbox).unwrap();
    fs::create_dir_all(&usb_vault_mounted).unwrap();
    fs::write(usb_vault_mounted.join("wss-vault.wssvault"), b"WSSV-usb").unwrap();

    let default_with_usb_and_cloud = smart_default_vault_path_for_roots(
        Some(&host_bin),
        Some(&home),
        Some(&docs),
        &[media.clone()],
        None,
    );
    assert_eq!(
        default_with_usb_and_cloud,
        docs.join("WSSVault").join("wss-vault.wssvault"),
        "Desktop install must ALWAYS default Create Vault to local ~/Documents/WSSVault even when USB VAULT and cloud folders are mounted"
    );

    // 3. Portable USB Mode (binary itself running from `<USB>/Apps/wss-vault` next to `<USB>/Vault/`)
    //    DOES use the portable USB vault path!
    let usb = root.path().join("PENDRIVE");
    let apps = usb.join("Apps");
    let usb_vault = usb.join("Vault");
    fs::create_dir_all(&apps).unwrap();
    fs::create_dir_all(&usb_vault).unwrap();
    let portable_exe = apps.join("wss-vault");
    let default_portable = smart_default_vault_path_for_roots(
        Some(&portable_exe),
        Some(&home),
        Some(&docs),
        &[media],
        None,
    );
    assert_eq!(default_portable, usb_vault.join("wss-vault.wssvault"));
}

// ============================================================================
// 9. UNLIMITED MULTI-TARGET SYNC: LEGACY MIGRATION, 4-WAY CONVERGENCE & UNPLUG
// ============================================================================

#[test]
fn test_sync_config_backward_compat_legacy_provider_and_usb_mirror_migration() {
    use crate::sync::config::{
        SyncBrand, SyncConfig, SyncDestinationKind, SyncProviderConfig,
    };

    // Case 1: Legacy SyncConfig JSON saved with single `provider` only
    let legacy_sync_json = r##"{
        "provider": {
            "provider": "s3",
            "endpoint_url": "https://acct.r2.cloudflarestorage.com",
            "region": "auto",
            "bucket": "my-vault-bucket",
            "object_key": "wss-vault.wssvault",
            "access_key_id": "R2KEY",
            "secret_access_key": "R2SECRET",
            "force_path_style": true
        },
        "auto_sync_on_save": true,
        "auto_sync_interval_secs": 300
    }"##;

    let parsed: SyncConfig = serde_json::from_str(legacy_sync_json)
        .expect("Legacy SyncConfig without destinations must deserialize & migrate cleanly");
    assert_eq!(parsed.destinations.len(), 1);
    assert!(parsed.has_any_active_target());
    assert_eq!(parsed.destinations[0].kind, SyncDestinationKind::Cloud);
    assert_eq!(parsed.destinations[0].brand, SyncBrand::CloudflareR2);
    assert!(parsed.destinations[0].enabled);
    assert!(!parsed.destinations[0].is_removable_usb);
    assert!(matches!(
        parsed.destinations[0].provider,
        SyncProviderConfig::S3(ref s3) if s3.bucket == "my-vault-bucket"
    ));
    assert_eq!(parsed.auto_sync_interval_secs, 300);

    // Case 2: Legacy SyncConfig JSON with BOTH `provider` + `usb_mirror` migrates into 2 destinations
    let legacy_dual_json = r##"{
        "provider": {
            "provider": "webdav",
            "url": "https://cloud.example.com/remote.php/dav/files/alex/WSSVault/wss-vault.wssvault",
            "username": "alex",
            "password": "secret-app-password",
            "auth_mode": "basic"
        },
        "cloud_enabled": true,
        "usb_mirror": {
            "enabled": true,
            "folder_path": "/run/media/user/VAULT/Vault",
            "file_name": "wss-vault.wssvault",
            "label": "Keychain VAULT"
        },
        "auto_sync_on_save": true,
        "auto_sync_interval_secs": 600
    }"##;

    let migrated: SyncConfig = serde_json::from_str(legacy_dual_json)
        .expect("Legacy provider + usb_mirror SyncConfig must migrate cleanly");
    assert_eq!(migrated.destinations.len(), 2);
    assert_eq!(migrated.destinations[0].kind, SyncDestinationKind::Cloud);
    assert_eq!(migrated.destinations[0].brand, SyncBrand::NextcloudWebDav);
    assert_eq!(migrated.destinations[1].kind, SyncDestinationKind::OfflineMirror);
    assert_eq!(migrated.destinations[1].brand, SyncBrand::UsbDrive);
    assert_eq!(migrated.destinations[1].name, "Keychain VAULT");
    assert!(migrated.destinations[1].is_removable_usb);
    assert_eq!(migrated.auto_sync_interval_secs, 600);
}

#[tokio::test]
async fn test_e2e_unlimited_multi_target_sync_4_way_convergence_and_unplugged_usb() {
    use crate::sync::config::{
        FolderSyncConfig, SyncBrand, SyncConfig, SyncDestination, SyncDestinationKind,
        SyncProviderConfig,
    };
    use crate::sync::detect::is_usb_mirror_mounted;
    use crate::sync::engine::{DestinationSyncState, SyncEngine};

    let root = tempdir().unwrap();
    let local_vault_path = root.path().join("local-primary.wssvault");
    let cloud1_dir = root.path().join("cloud-1-r2-sim");
    let cloud2_dir = root.path().join("cloud-2-nextcloud-sim");
    let usb1_dir = root.path().join("sim-usb-1-VAULT");
    let usb2_dir = root.path().join("sim-usb-2-BACKUP");
    let device_b_path = root.path().join("device-b.wssvault");
    let offline_usb_editor_path = root.path().join("offline-usb-editor.wssvault");

    fs::create_dir_all(&cloud1_dir).unwrap();
    fs::create_dir_all(&cloud2_dir).unwrap();
    fs::create_dir_all(&usb1_dir).unwrap();
    fs::create_dir_all(&usb2_dir).unwrap();

    let passphrase = "unlimited-sync-master-passphrase-2026";

    // 1. Create Local Primary vault & configure 4 destinations: 2 Clouds + 2 Removable USB Mirrors
    let mgr_a = VaultManager::new();
    let snap_a = mgr_a
        .create_vault_file_with_kdf(&local_vault_path, passphrase, KdfParams::fast_for_tests())
        .unwrap();
    let vid_a = snap_a.vaults[0].id.clone();

    mgr_a
        .create_item(VaultItemInput {
            vault_id: vid_a.clone(),
            title: "Local Item 1".to_string(),
            favorite: true,
            tags: vec!["primary".to_string()],
            notes: "Created on local disk".to_string(),
            backup_codes: vec![],
            data: ItemData::Login(LoginData {
                urls: vec!["https://local.example.com".to_string()],
                username: "alex".to_string(),
                email: "alex@wss.studio".to_string(),
                password: "local-secret-1".to_string(),
                totp: None,
            }),
        })
        .unwrap();

    let dest_cloud1 = SyncDestination::new(
        "Cloudflare R2",
        SyncDestinationKind::Cloud,
        SyncBrand::CloudflareR2,
        false,
        SyncProviderConfig::Folder(FolderSyncConfig {
            folder_path: cloud1_dir.to_string_lossy().into_owned(),
            filename: "wss-vault.wssvault".to_string(),
        }),
    );
    let dest_cloud2 = SyncDestination::new(
        "Nextcloud Folder",
        SyncDestinationKind::Cloud,
        SyncBrand::NextcloudWebDav,
        false,
        SyncProviderConfig::Folder(FolderSyncConfig {
            folder_path: cloud2_dir.to_string_lossy().into_owned(),
            filename: "wss-vault.wssvault".to_string(),
        }),
    );
    let dest_usb1 = SyncDestination::new_usb_mirror(
        "Keychain USB 1",
        usb1_dir.to_string_lossy().into_owned(),
        "wss-vault.wssvault",
    );
    let dest_usb2 = SyncDestination::new_usb_mirror(
        "Desk Safe USB 2",
        usb2_dir.to_string_lossy().into_owned(),
        "wss-vault.wssvault",
    );

    let cfg_4way = SyncConfig {
        destinations: vec![
            dest_cloud1.clone(),
            dest_cloud2.clone(),
            dest_usb1.clone(),
            dest_usb2.clone(),
        ],
        auto_sync_on_save: true,
        auto_sync_interval_secs: 300,
    };
    mgr_a.configure_sync(cfg_4way).unwrap();

    // Sync #1: All 4 targets mounted -> Local + Cloud1 + Cloud2 + USB1 + USB2 all converge!
    let engine_a = SyncEngine::new();
    let res1 = engine_a.sync_all(&mgr_a, false).await.unwrap();
    assert!(res1.status.local_ok);
    assert_eq!(res1.status.cloud_count(), 2);
    assert_eq!(res1.status.synced_cloud_count(), 2);
    assert_eq!(res1.status.mirror_count(), 2);
    assert_eq!(res1.status.synced_mirror_count(), 2);

    let cloud1_file = cloud1_dir.join("wss-vault.wssvault");
    let cloud2_file = cloud2_dir.join("wss-vault.wssvault");
    let usb1_file = usb1_dir.join("wss-vault.wssvault");
    let usb2_file = usb2_dir.join("wss-vault.wssvault");
    for f in [&cloud1_file, &cloud2_file, &usb1_file, &usb2_file] {
        assert!(f.exists(), "Target copy {} must exist after sync_all", f.display());
        assert_eq!(&fs::read(f).unwrap()[0..4], b"WSSV");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(f).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "Target copy must have 0600 perms");
        }
    }

    // 2. Edit on Cloud #2 (via Device B) -> sync_all converges to Local, Cloud #1, USB #1, USB #2!
    let mgr_b = VaultManager::new();
    let engine_b = SyncEngine::new();
    let boot_b = engine_b
        .bootstrap_from_cloud(
            &mgr_b,
            &device_b_path,
            passphrase,
            SyncConfig::cloud_only(SyncProviderConfig::Folder(FolderSyncConfig {
                folder_path: cloud2_dir.to_string_lossy().into_owned(),
                filename: "wss-vault.wssvault".to_string(),
            })),
        )
        .await
        .unwrap();
    mgr_b
        .create_item(VaultItemInput {
            vault_id: boot_b.vaults[0].id.clone(),
            title: "Cloud2 Item".to_string(),
            favorite: false,
            tags: vec!["cloud2".to_string()],
            notes: "Added on Device B via Cloud 2".to_string(),
            backup_codes: vec![],
            data: ItemData::SecureNote(SecureNoteData {
                document_type: "Note".to_string(),
                fields: vec![],
            }),
        })
        .unwrap();
    engine_b.sync_all(&mgr_b, false).await.unwrap();

    // 3. Also edit directly on USB #2 (destination #4!) -> full convergence pass must re-push
    //    USB #2's item back to Cloud #1, Cloud #2, AND USB #1 in the exact same sync_all run!
    fs::copy(&usb2_file, &offline_usb_editor_path).unwrap();
    let mgr_usb = VaultManager::new();
    let usb_edit_snap = mgr_usb
        .unlock_vault(&offline_usb_editor_path, passphrase)
        .unwrap();
    mgr_usb
        .create_item(VaultItemInput {
            vault_id: usb_edit_snap.vaults[0].id.clone(),
            title: "USB2 Offline Item".to_string(),
            favorite: false,
            tags: vec!["usb2".to_string()],
            notes: "Added offline on USB 2".to_string(),
            backup_codes: vec![],
            data: ItemData::SecureNote(SecureNoteData {
                document_type: "Note".to_string(),
                fields: vec![],
            }),
        })
        .unwrap();
    fs::copy(&offline_usb_editor_path, &usb2_file).unwrap();

    let res2 = engine_a.sync_all(&mgr_a, false).await.unwrap();
    assert_eq!(res2.snapshot.items.len(), 3);
    assert!(res2.snapshot.items.iter().any(|i| i.title == "Cloud2 Item"));
    assert!(res2.snapshot.items.iter().any(|i| i.title == "USB2 Offline Item"));

    // Verify ALL 4 remote targets converged to 3 items in a single sync_all!
    let verifier = VaultManager::new();
    for (label, f) in [
        ("Cloud1", &cloud1_file),
        ("Cloud2", &cloud2_file),
        ("USB1", &usb1_file),
        ("USB2", &usb2_file),
    ] {
        let snap = verifier.unlock_vault(f, passphrase).unwrap();
        assert_eq!(
            snap.items.len(),
            3,
            "{label} must converge to all 3 items in a single sync_all run"
        );
        assert!(snap.items.iter().any(|i| i.title == "Cloud2 Item"));
        assert!(snap.items.iter().any(|i| i.title == "USB2 Offline Item"));
    }

    // 4. UNPLUG USB #1 ONLY: USB #1 skips quietly without ghost dir while Cloud #1, Cloud #2, AND USB #2 all sync!
    fs::remove_dir_all(&usb1_dir).unwrap();
    assert!(!usb1_dir.exists());
    assert!(!is_usb_mirror_mounted(&usb1_dir));
    assert!(
        !is_usb_mirror_mounted(std::path::Path::new(
            "/run/media/__wss_nonexistent_user__/VAULT/Vault"
        )),
        "Unmounted /run/media path must report as not mounted"
    );

    mgr_a
        .create_item(VaultItemInput {
            vault_id: vid_a.clone(),
            title: "Created While USB1 Unplugged".to_string(),
            favorite: false,
            tags: vec![],
            notes: String::new(),
            backup_codes: vec![],
            data: ItemData::SecureNote(SecureNoteData {
                document_type: "Note".to_string(),
                fields: vec![],
            }),
        })
        .unwrap();

    let res_unplugged = engine_a
        .sync_all(&mgr_a, false)
        .await
        .expect("Sync must succeed cleanly when one USB mirror is unplugged");
    assert_eq!(res_unplugged.status.synced_cloud_count(), 2);
    assert_eq!(res_unplugged.status.synced_mirror_count(), 1);
    assert_eq!(res_unplugged.status.unplugged_mirror_count(), 1);
    assert!(res_unplugged.status.last_error.is_none());
    assert!(
        !usb1_dir.exists(),
        "Sync MUST NOT create a ghost directory at the unmounted USB #1 path"
    );
    let usb1_st = res_unplugged
        .status
        .destinations
        .iter()
        .find(|d| d.id == dest_usb1.id)
        .unwrap();
    assert_eq!(usb1_st.state, DestinationSyncState::Unplugged);

    for f in [&cloud1_file, &cloud2_file, &usb2_file] {
        let snap = verifier.unlock_vault(f, passphrase).unwrap();
        assert_eq!(snap.items.len(), 4);
    }

    // 5. Re-plug USB #1 and run `sync_single(&dest_usb1.id)` -> USB #1 catches up to 4 items!
    fs::create_dir_all(&usb1_dir).unwrap();
    let res_single = engine_a
        .sync_single(&mgr_a, &dest_usb1.id, false)
        .await
        .unwrap();
    assert_eq!(res_single.status.synced_mirror_count(), 2);
    let usb1_snap = verifier.unlock_vault(&usb1_file, passphrase).unwrap();
    assert_eq!(usb1_snap.items.len(), 4);
    assert!(usb1_snap
        .items
        .iter()
        .any(|i| i.title == "Created While USB1 Unplugged"));
}

#[test]
fn test_move_item_to_vault_and_custom_vault_icon_persistence() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("move-icon.wssvault");
    let mgr = VaultManager::new();

    let snap = mgr
        .create_vault_file_with_kdf(
            &vault_path,
            "move-item-test-pass-99",
            KdfParams::fast_for_tests(),
        )
        .unwrap();

    // Verify canonical starter vault icons
    let icon_for = |name: &str| {
        snap.vaults
            .iter()
            .find(|v| v.name == name)
            .unwrap()
            .icon
            .clone()
    };
    assert_eq!(icon_for("Personal"), "home");
    assert_eq!(icon_for("Banking"), "bank");
    assert_eq!(icon_for("Work"), "briefcase");
    assert_eq!(icon_for("Emergency"), "shield");

    // Create custom vault with explicit icon key ("globe")
    let snap = mgr
        .create_sub_vault("Travel".to_string(), "globe".to_string(), "#3B82A6".to_string())
        .unwrap();
    let personal_id = snap.vaults.iter().find(|v| v.name == "Personal").unwrap().id.clone();
    let travel_vault = snap.vaults.iter().find(|v| v.name == "Travel").unwrap();
    assert_eq!(travel_vault.icon, "globe");
    let travel_id = travel_vault.id.clone();

    // Create item in Personal, then move it to Travel
    let (item, _) = mgr
        .create_item(VaultItemInput {
            vault_id: personal_id.clone(),
            title: "Airline Miles".to_string(),
            favorite: false,
            tags: vec![],
            notes: String::new(),
            backup_codes: vec![],
            data: ItemData::SecureNote(SecureNoteData {
                document_type: "Note".to_string(),
                fields: vec![],
            }),
        })
        .unwrap();
    assert_eq!(item.vault_id, personal_id);

    let moved_snap = mgr.move_item_to_vault(&item.id, &travel_id).unwrap();
    let moved_item = moved_snap.items.iter().find(|i| i.id == item.id).unwrap();
    assert_eq!(moved_item.vault_id, travel_id);

    // Lock and reopen from disk to verify both move and custom icon persisted atomically
    mgr.lock().unwrap();
    let reopened = mgr
        .unlock_vault(&vault_path, "move-item-test-pass-99")
        .unwrap();
    let reopened_travel = reopened.vaults.iter().find(|v| v.id == travel_id).unwrap();
    assert_eq!(reopened_travel.icon, "globe");
    let reopened_item = reopened.items.iter().find(|i| i.id == item.id).unwrap();
    assert_eq!(reopened_item.vault_id, travel_id);
}

#[test]
fn test_quick_pin_ram_only_lock_unlock_3_attempts_wipe_and_full_lock() {
    use crate::vault::prefs::{load_preferences_from, save_preferences_to, AppPreferences};

    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("pin-vault.wssvault");
    let prefs_file = dir.path().join("prefs.json");
    let master_pass = "CorrectHorseBattery99!";

    let mgr = VaultManager::new();
    let snap = mgr
        .create_vault_file_with_kdf(&vault_path, master_pass, KdfParams::fast_for_tests())
        .unwrap();
    let vid = snap.vaults[0].id.clone();

    mgr.create_item(VaultItemInput {
        vault_id: vid,
        title: "GitHub".to_string(),
        favorite: true,
        tags: vec!["dev".to_string()],
        notes: String::new(),
        backup_codes: vec![],
        data: ItemData::Login(LoginData {
            urls: vec![
                "https://github.com".to_string(),
                "https://gist.github.com".to_string(),
            ],
            username: "octocat".to_string(),
            email: "octocat@example.com".to_string(),
            password: "SuperSecretPassword!".to_string(),
            totp: None,
        }),
    })
    .unwrap();

    // 1. Validation rejects short or non-digit PINs
    assert!(mgr.set_quick_pin_with_kdf("12345", KdfParams::fast_for_tests()).is_err());
    assert!(mgr.set_quick_pin_with_kdf("12345a", KdfParams::fast_for_tests()).is_err());
    assert!(!mgr.is_quick_pin_enabled());

    // 2. Enable 6-digit Quick PIN in RAM only
    let pin = "482916";
    mgr.set_quick_pin_with_kdf(pin, KdfParams::fast_for_tests())
        .unwrap();
    assert!(mgr.is_quick_pin_enabled());
    let status = mgr.quick_pin_status();
    assert!(status.enabled);
    assert_eq!(status.failed_attempts, 0);
    assert_eq!(status.max_attempts, 3);
    assert_eq!(status.remaining_attempts, 3);

    // 3. Verify PIN is NEVER written to .wssvault or prefs.json
    let disk_vault = fs::read(&vault_path).unwrap();
    assert!(
        !disk_vault.windows(pin.len()).any(|w| w == pin.as_bytes()),
        "Quick PIN must NEVER appear in .wssvault"
    );
    save_preferences_to(&prefs_file, &AppPreferences::default()).unwrap();
    let prefs_raw = fs::read_to_string(&prefs_file).unwrap();
    assert!(!prefs_raw.contains(pin), "Quick PIN must NEVER appear in prefs.json");
    assert_eq!(load_preferences_from(&prefs_file).auto_lock_seconds, 900);

    // 4. Quick Lock drops decrypted VaultDocument & master key from RAM, keeping QuickPinLockState
    let in_pin_mode = mgr.quick_lock().unwrap();
    assert!(in_pin_mode);
    assert!(!mgr.is_unlocked(), "Quick Lock MUST drop decrypted session from RAM");
    assert!(!mgr.get_snapshot().unwrap().unlocked);
    assert!(mgr.is_quick_pin_enabled(), "Quick Lock keeps QuickPinLockState in RAM");

    // 5. Wrong PIN attempt #1 & #2 decrement remaining attempts without wiping yet
    assert!(mgr.unlock_with_quick_pin("000000").is_err());
    assert!(!mgr.is_unlocked());
    assert_eq!(mgr.quick_pin_status().failed_attempts, 1);
    assert_eq!(mgr.quick_pin_status().remaining_attempts, 2);

    assert!(mgr.unlock_with_quick_pin("111111").is_err());
    assert!(!mgr.is_unlocked());
    assert_eq!(mgr.quick_pin_status().failed_attempts, 2);
    assert_eq!(mgr.quick_pin_status().remaining_attempts, 1);

    // 6. Correct PIN unlocks from disk cleanly & resets failed attempt counter to 0
    let unlocked = mgr.unlock_with_quick_pin(pin).unwrap();
    assert!(unlocked.unlocked);
    assert_eq!(unlocked.items.len(), 1);
    assert_eq!(unlocked.items[0].title, "GitHub");
    assert_eq!(mgr.quick_pin_status().failed_attempts, 0);

    // 7. Quick Lock again -> 3 consecutive wrong PIN attempts MUST wipe QuickPinLockState
    assert!(mgr.quick_lock().unwrap());
    assert!(mgr.unlock_with_quick_pin("999999").is_err());
    assert!(mgr.is_quick_pin_enabled());
    assert!(mgr.unlock_with_quick_pin("888888").is_err());
    assert!(mgr.is_quick_pin_enabled());
    assert!(mgr.unlock_with_quick_pin("777777").is_err());
    assert!(
        !mgr.is_quick_pin_enabled(),
        "3 wrong PIN attempts MUST wipe QuickPinLockState from RAM"
    );
    // Even the formerly correct PIN can no longer unlock
    assert!(mgr.unlock_with_quick_pin(pin).is_err());
    assert!(!mgr.is_unlocked());

    // 8. Master passphrase still unlocks cleanly, and Full Lock wipes Quick PIN too
    let unlocked_master = mgr.unlock_vault(&vault_path, master_pass).unwrap();
    assert!(unlocked_master.unlocked);
    mgr.set_quick_pin_with_kdf(pin, KdfParams::fast_for_tests())
        .unwrap();
    assert!(mgr.is_quick_pin_enabled());

    mgr.full_lock().unwrap();
    assert!(!mgr.is_unlocked());
    assert!(
        !mgr.is_quick_pin_enabled(),
        "Full Lock MUST zeroize and drop QuickPinLockState"
    );
}

#[test]
fn test_proton_pass_multi_url_import_preserves_all_websites() {
    use crate::vault::import::{DuplicatePolicy, ImportOptions, VaultMapping};

    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("multi-url.wssvault");
    let mgr = VaultManager::new();
    mgr.create_vault_file_with_kdf(
        &vault_path,
        "multi-url-pass-99!",
        KdfParams::fast_for_tests(),
    )
    .unwrap();

    let proton_json = r#"{
        "encrypted": false,
        "vaults": {
            "v1": {
                "name": "Personal",
                "items": [
                    {
                        "itemId": "i1",
                        "state": 1,
                        "data": {
                            "type": "login",
                            "metadata": { "name": "Google Workspace", "note": "" },
                            "content": {
                                "itemEmail": "dev@example.com",
                                "itemUsername": "",
                                "password": "StrongPassword!123",
                                "urls": [
                                    "https://accounts.google.com",
                                    "https://mail.google.com",
                                    "https://console.cloud.google.com"
                                ]
                            }
                        }
                    }
                ]
            }
        }
    }"#;

    let opts = ImportOptions {
        format_override: None,
        passphrase: None,
        vault_mapping: VaultMapping::PreserveSourceVaults,
        duplicate_policy: DuplicatePolicy::Skip,
    };
    let preview = mgr
        .preview_universal_import("data.json", proton_json.as_bytes(), &opts)
        .unwrap();
    assert_eq!(preview.login_count, 1);

    let (_report, snap) = mgr.apply_universal_import(&preview, &opts).unwrap();
    assert_eq!(snap.items.len(), 1);
    match &snap.items[0].data {
        ItemData::Login(l) => {
            assert_eq!(
                l.urls,
                vec![
                    "https://accounts.google.com".to_string(),
                    "https://mail.google.com".to_string(),
                    "https://console.cloud.google.com".to_string(),
                ]
            );
        }
        other => panic!("Expected Login item, got {other:?}"),
    }
}
