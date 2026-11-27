use std::io::{Cursor, Write};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use keepass::config::DatabaseConfig;
use keepass::db::{Entry as KdbxEntry, Group as KdbxGroup, Value as KdbxValue};
use keepass::{Database as KdbxDatabase, DatabaseKey};
use tempfile::tempdir;
use zeroize::Zeroizing;
use zip::write::SimpleFileOptions;

use super::*;
use crate::crypto::kdf::KdfParams;
use crate::otp::rfc::{OtpAlgorithm, OtpConfig, OtpType};
use crate::vault::kdbx_export::export_document_to_kdbx;
use crate::vault::models::{
    AuthenticatorData, BankCardData, CustomField, ItemData, ItemType, LoginData, SecureNoteData,
    VaultDocument, VaultItemInput, MAX_ATTACHMENT_BYTES,
};
use crate::vault::store::VaultManager;

fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for &(name, data) in entries {
            writer.start_file(name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

fn test_kdf() -> KdfParams {
    KdfParams {
        m_cost: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
        ..KdfParams::production()
    }
}

// ============================================================================
// 1. GOOGLE PASSWORD MANAGER / CHROME CSV (BOM, BLANK NAME, MULTILINE NOTES)
// ============================================================================

#[test]
fn test_import_google_chrome_csv_bom_blank_name_and_multiline_notes() {
    let csv_data = "\u{FEFF}name,url,username,password,note\n\
GitHub,https://github.com/login,alex@example.com,S3cr3t!Pass,\"Line 1 recovery\nLine 2 backup\"\n\
,https://www.accounts.google.com/signin,user1,Pass2!,\n";

    let fmt = detect_format("Chrome Passwords.csv", csv_data.as_bytes()).unwrap();
    assert_eq!(fmt, ImportFormat::GoogleChromeCsv);

    let preview = preview_import("Chrome Passwords.csv", csv_data.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(preview.format, ImportFormat::GoogleChromeCsv);
    assert_eq!(preview.login_count, 2);
    assert_eq!(preview.items[0].title, "GitHub");
    assert_eq!(preview.items[0].notes, "Line 1 recovery\nLine 2 backup");
    // Blank name falls back cleanly to URL hostname without www.
    assert_eq!(preview.items[1].title, "accounts.google.com");

    // Also test 4-column variant without note column
    let csv4 = "name,url,username,password\nStripe,https://dashboard.stripe.com,dev@wss.io,StripePass1!\n";
    let p4 = preview_import("brave.csv", csv4.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(p4.format, ImportFormat::GoogleChromeCsv);
    assert_eq!(p4.login_count, 1);
    assert_eq!(p4.items[0].title, "Stripe");
}

// ============================================================================
// 2. PROTON PASS (JSON, ZIP, CSV)
// ============================================================================

#[test]
fn test_import_proton_pass_json_and_zip_multi_vault() {
    let proton_json = r#"{
      "encrypted": false,
      "userId": "u-1",
      "vaults": {
        "share-personal": {
          "name": "Personal",
          "items": [
            {
              "itemId": "i1",
              "state": 1,
              "pinned": true,
              "modifyTime": 1730000000,
              "data": {
                "type": "login",
                "metadata": { "name": "Fastmail", "note": "Primary mailbox" },
                "content": {
                  "itemEmail": "alex@fastmail.com",
                  "itemUsername": "alex",
                  "password": "FmPassword!99",
                  "urls": ["https://app.fastmail.com"],
                  "totpUri": "otpauth://totp/Fastmail:alex?secret=JBSWY3DPEHPK3PXP&issuer=Fastmail",
                  "extraFields": [
                    { "fieldName": "Support PIN", "type": "text", "data": { "content": "4421" } }
                  ]
                }
              }
            },
            {
              "itemId": "i-trashed",
              "state": 2,
              "data": {
                "type": "note",
                "metadata": { "name": "Old Deleted Note", "note": "ignore me" },
                "content": {}
              }
            }
          ]
        },
        "share-finance": {
          "name": "Finance",
          "items": [
            {
              "itemId": "i2",
              "state": 1,
              "data": {
                "type": "creditCard",
                "metadata": { "name": "HDFC Infinia", "note": "Lounge card" },
                "content": {
                  "cardholderName": "Alex",
                  "number": "4532111122223333",
                  "expirationDate": "2029-08",
                  "verificationNumber": "842",
                  "pin": "9012"
                }
              }
            },
            {
              "itemId": "i3",
              "state": 1,
              "data": {
                "type": "note",
                "metadata": { "name": "Tax ID", "note": "PAN details" },
                "content": {}
              }
            },
            {
              "itemId": "i4",
              "state": 1,
              "aliasEmail": "shop.xyz@passmail.net",
              "data": {
                "type": "alias",
                "metadata": { "name": "Shopping Alias", "note": "E-commerce" },
                "content": {}
              }
            }
          ]
        }
      }
    }"#;

    // Test raw JSON
    let preview = preview_import("proton-pass.json", proton_json.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(preview.format, ImportFormat::ProtonPassJson);
    assert_eq!(preview.login_count, 1);
    assert_eq!(preview.bank_card_count, 1);
    assert_eq!(preview.secure_note_count, 2); // note + alias
    assert_eq!(preview.source_vaults, vec!["Finance".to_string(), "Personal".to_string()]);
    assert!(preview.warnings.iter().any(|w| w.contains("trashed")));

    let login = preview.items.iter().find(|i| i.title == "Fastmail").unwrap();
    assert!(login.favorite);
    assert!(login.notes.contains("Support PIN: 4421"));
    match &login.data {
        ItemData::Login(l) => {
            assert_eq!(l.email, "alex@fastmail.com");
            assert_eq!(l.username, "alex");
            assert_eq!(l.totp.as_ref().unwrap().secret, "JBSWY3DPEHPK3PXP");
        }
        _ => panic!("expected login"),
    }

    let card = preview.items.iter().find(|i| i.title == "HDFC Infinia").unwrap();
    match &card.data {
        ItemData::BankCard(c) => {
            assert_eq!(c.card_number, "4532111122223333");
            assert_eq!(c.expiry, "08/29");
            assert_eq!(c.cvv, "842");
            assert_eq!(c.atm_pin, "9012");
        }
        _ => panic!("expected bank card"),
    }

    // Test Proton Pass .zip archive containing Proton Pass/data.json
    let zip_bytes = make_zip(&[("Proton Pass/data.json", proton_json.as_bytes())]);
    let zip_preview = preview_import("ProtonPass_export.zip", &zip_bytes, &ImportOptions::default()).unwrap();
    assert_eq!(zip_preview.format, ImportFormat::ProtonPassZip);
    assert_eq!(zip_preview.total_items(), 4);
    assert_eq!(zip_preview.source_vaults.len(), 2);
}

#[test]
fn test_import_proton_pass_csv_raw_base32_and_otpauth() {
    let csv_data = "name,url,email,username,password,note,totp,vault\n\
Cloudflare,https://dash.cloudflare.com,ops@wss.io,opsadmin,CfPass!1,DNS account,JBSW Y3DP EHPK 3PXP,Infra\n\
Linear,https://linear.app,alex@wss.io,,LinPass!2,,otpauth://totp/Linear:alex?secret=GEZDGNBVGY3TQOJQ&issuer=Linear,Work\n";

    let preview = preview_import("proton.csv", csv_data.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(preview.format, ImportFormat::ProtonPassCsv);
    assert_eq!(preview.login_count, 2);
    assert_eq!(preview.source_vaults, vec!["Infra".to_string(), "Work".to_string()]);
    assert!(preview.warnings.is_empty());

    match &preview.items[0].data {
        ItemData::Login(l) => {
            assert_eq!(l.email, "ops@wss.io");
            assert_eq!(l.username, "opsadmin");
            assert_eq!(l.totp.as_ref().unwrap().secret, "JBSWY3DPEHPK3PXP");
        }
        _ => panic!("expected login"),
    }
    match &preview.items[1].data {
        ItemData::Login(l) => {
            assert_eq!(l.email, "alex@wss.io");
            assert_eq!(l.totp.as_ref().unwrap().secret, "GEZDGNBVGY3TQOJQ");
        }
        _ => panic!("expected login"),
    }
}

// ============================================================================
// 3. BITWARDEN / VAULTWARDEN (JSON & CSV)
// ============================================================================

#[test]
fn test_import_bitwarden_json_and_csv() {
    let bw_json = r#"{
      "encrypted": false,
      "folders": [
        { "id": "f1", "name": "DevOps" },
        { "id": "f2", "name": "Banking" }
      ],
      "items": [
        {
          "type": 1,
          "folderId": "f1",
          "name": "AWS Root",
          "favorite": true,
          "notes": "Prod AWS",
          "fields": [
            { "name": "Account ID", "value": "123456789012", "type": 0 }
          ],
          "login": {
            "uris": [{ "uri": "https://console.aws.amazon.com" }],
            "username": "root@wss.io",
            "password": "AwsRootPassword!",
            "totp": "otpauth://totp/AWS:root?secret=JBSWY3DPEHPK3PXP&issuer=AWS"
          }
        },
        {
          "type": 2,
          "folderId": "f1",
          "name": "SSH Key Passphrase",
          "notes": "Ed25519 master",
          "fields": [
            { "name": "Fingerprint", "value": "SHA256:abcd", "type": 1 }
          ]
        },
        {
          "type": 3,
          "folderId": "f2",
          "name": "Amex Platinum",
          "card": {
            "cardholderName": "Alex",
            "brand": "Amex",
            "number": "378282246310005",
            "expMonth": "5",
            "expYear": "2028",
            "code": "1234"
          }
        },
        {
          "type": 4,
          "name": "Passport Profile",
          "identity": {
            "firstName": "Alex",
            "email": "alex@wss.io",
            "passportNumber": "Z9988776"
          }
        }
      ]
    }"#;

    let preview = preview_import("bitwarden_export.json", bw_json.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(preview.format, ImportFormat::BitwardenJson);
    assert_eq!(preview.login_count, 1);
    assert_eq!(preview.bank_card_count, 1);
    assert_eq!(preview.secure_note_count, 2);
    assert_eq!(preview.source_vaults, vec!["Banking".to_string(), "DevOps".to_string()]);

    let ident = preview.items.iter().find(|i| i.title == "Passport Profile").unwrap();
    match &ident.data {
        ItemData::SecureNote(n) => {
            assert_eq!(n.document_type, "Identity");
            assert!(n.fields.iter().any(|f| f.label == "Passport Number" && f.sensitive));
        }
        _ => panic!("expected secure note for identity"),
    }

    let bw_csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
Work,1,login,GitLab,Team repo,Role: Admin,0,https://gitlab.com,alex,GlPass!99,JBSWY3DPEHPK3PXP\n\
Personal,0,note,Recovery Note,Keep safe,Hint: Blue,0,,,,\n";
    let csv_p = preview_import("bitwarden.csv", bw_csv.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(csv_p.format, ImportFormat::BitwardenCsv);
    assert_eq!(csv_p.login_count, 1);
    assert_eq!(csv_p.secure_note_count, 1);
    assert!(csv_p.items[0].favorite);
}

// ============================================================================
// 4. 1PASSWORD (.1pux ZIP & CSV)
// ============================================================================

#[test]
fn test_import_1password_1pux_and_csv() {
    let export_data = r#"{
      "accounts": [
        {
          "vaults": [
            {
              "attrs": { "name": "Engineering" },
              "items": [
                {
                  "categoryUuid": "001",
                  "favIndex": 1,
                  "state": "active",
                  "overview": {
                    "title": "Vercel",
                    "url": "https://vercel.com",
                    "tags": ["cloud", "deploy"]
                  },
                  "details": {
                    "loginFields": [
                      { "designation": "username", "value": "dev@wss.io" },
                      { "designation": "password", "value": "VercelSecret!1" }
                    ],
                    "notesPlain": "Production deploys",
                    "sections": [
                      {
                        "title": "2FA",
                        "fields": [
                          { "title": "one-time password", "id": "totp", "value": { "totp": "otpauth://totp/Vercel:dev?secret=JBSWY3DPEHPK3PXP&issuer=Vercel" } }
                        ]
                      }
                    ]
                  }
                },
                {
                  "categoryUuid": "002",
                  "state": "active",
                  "overview": { "title": "Corporate Visa" },
                  "details": {
                    "sections": [
                      {
                        "title": "",
                        "fields": [
                          { "id": "cardholder", "value": { "string": "Alex" } },
                          { "id": "ccnum", "value": { "creditCardNumber": "4111222233334444" } },
                          { "id": "expiry", "value": { "monthYear": 202911 } },
                          { "id": "cvv", "value": { "concealed": "777" } }
                        ]
                      }
                    ]
                  }
                },
                {
                  "categoryUuid": "003",
                  "state": "active",
                  "overview": { "title": "Deploy Checklist" },
                  "details": { "notesPlain": "Run tests first" }
                }
              ]
            }
          ]
        }
      ]
    }"#;

    let zip_bytes = make_zip(&[("export.data", export_data.as_bytes())]);
    let preview = preview_import("backup.1pux", &zip_bytes, &ImportOptions::default()).unwrap();
    assert_eq!(preview.format, ImportFormat::OnePassword1Pux);
    assert_eq!(preview.login_count, 1);
    assert_eq!(preview.bank_card_count, 1);
    assert_eq!(preview.secure_note_count, 1);
    assert_eq!(preview.source_vaults, vec!["Engineering".to_string()]);
    assert!(preview.items[0].favorite);
    assert_eq!(preview.items[0].tags, vec!["cloud", "deploy"]);

    // 1Password modern CSV
    let csv_modern = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
Figma,https://figma.com,design@wss.io,FigPass!42,JBSWY3DPEHPK3PXP,true,false,\"design,ui\",Team license\n";
    let p_csv = preview_import("1password.csv", csv_modern.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(p_csv.format, ImportFormat::OnePasswordCsv);
    assert_eq!(p_csv.login_count, 1);
    assert!(p_csv.items[0].favorite);

    // 1Password legacy CSV
    let csv_legacy = "title,website,username,password,notes,type\n\
OldNote,, , ,\"Legacy secret note\",Secure Note\n";
    let p_leg = preview_import("1p-legacy.csv", csv_legacy.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(p_leg.format, ImportFormat::OnePasswordCsv);
    assert_eq!(p_leg.secure_note_count, 1);
}

// ============================================================================
// 5. KEEPASS .KDBX REAL ROUND-TRIP + WRONG PASSPHRASE + ATTACHMENTS + CSV
// ============================================================================

#[test]
fn test_import_keepass_kdbx_roundtrip_wrong_passphrase_attachments_and_csv() {
    let dir = tempdir().unwrap();
    let kdbx_path = dir.path().join("roundtrip.kdbx");

    // Create a WSS Vault document with logins, TOTP, standalone OTP, bank card, and secure note
    let mut src_doc = VaultDocument::new_default();
    let personal_id = src_doc.vaults[0].id.clone();
    let banking_id = src_doc.vaults[1].id.clone();
    let now = Utc::now().to_rfc3339();

    src_doc.items.push(VaultItem {
        id: Uuid::new_v4().to_string(),
        vault_id: personal_id.clone(),
        item_type: ItemType::Login,
        title: "GitHub KDBX".to_string(),
        favorite: false,
        tags: vec!["code".to_string()],
        notes: "SSH + 2FA".to_string(),
        backup_codes: Vec::new(),
        attachments: Vec::new(),
        data: ItemData::Login(LoginData {
            urls: vec!["https://github.com".to_string()],
            username: "alex".to_string(),
            email: "alex@wss.io".to_string(),
            password: "KdbxPassword!88".to_string(),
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
        created_at: now.clone(),
        updated_at: now.clone(),
    });

    src_doc.items.push(VaultItem {
        id: Uuid::new_v4().to_string(),
        vault_id: personal_id.clone(),
        item_type: ItemType::Authenticator,
        title: "Cloudflare 2FA".to_string(),
        favorite: false,
        tags: vec!["2fa".to_string()],
        notes: String::new(),
        backup_codes: Vec::new(),
        attachments: Vec::new(),
        data: ItemData::Authenticator(AuthenticatorData {
            otp: OtpConfig {
                otp_type: OtpType::Totp,
                issuer: "Cloudflare".to_string(),
                account_name: "ops@wss.io".to_string(),
                secret: "GEZDGNBVGY3TQOJQ".to_string(),
                algorithm: OtpAlgorithm::Sha256,
                digits: 6,
                period: 30,
                counter: 0,
            },
        }),
        created_at: now.clone(),
        updated_at: now.clone(),
    });

    src_doc.items.push(VaultItem {
        id: Uuid::new_v4().to_string(),
        vault_id: banking_id,
        item_type: ItemType::BankCard,
        title: "ICICI Wealth".to_string(),
        favorite: false,
        tags: Vec::new(),
        notes: "Primary bank".to_string(),
        backup_codes: Vec::new(),
        attachments: Vec::new(),
        data: ItemData::BankCard(BankCardData {
            institution_name: "ICICI".to_string(),
            account_holder: "Alex".to_string(),
            customer_id: "CUST001".to_string(),
            netbanking_password: "BankPass!99".to_string(),
            account_number: "0011223344".to_string(),
            routing_code: "ICIC0000123".to_string(),
            card_number: "4532999988887777".to_string(),
            expiry: "12/28".to_string(),
            cvv: "555".to_string(),
            atm_pin: "4321".to_string(),
            helpline_phone: "1800-1080".to_string(),
        }),
        created_at: now.clone(),
        updated_at: now.clone(),
    });

    src_doc.items.push(VaultItem {
        id: Uuid::new_v4().to_string(),
        vault_id: personal_id,
        item_type: ItemType::SecureNote,
        title: "Server Keys".to_string(),
        favorite: false,
        tags: Vec::new(),
        notes: "Bootstrap notes".to_string(),
        backup_codes: Vec::new(),
        attachments: Vec::new(),
        data: ItemData::SecureNote(SecureNoteData {
            document_type: "Infra Note".to_string(),
            fields: vec![CustomField {
                id: Uuid::new_v4().to_string(),
                label: "Region".to_string(),
                value: "ap-south-1".to_string(),
                sensitive: false,
            }],
        }),
        created_at: now.clone(),
        updated_at: now,
    });

    export_document_to_kdbx(&src_doc, &kdbx_path, "KdbxMasterPass99!").unwrap();
    let kdbx_bytes = std::fs::read(&kdbx_path).unwrap();

    // 1. Without passphrase -> NeedsPassphrase state
    let need_pw = preview_import("roundtrip.kdbx", &kdbx_bytes, &ImportOptions::default()).unwrap();
    assert_eq!(need_pw.format, ImportFormat::KeePassKdbx);
    assert!(need_pw.needs_passphrase);

    // 2. Wrong passphrase -> cleanly rejected
    let wrong_opts = ImportOptions {
        passphrase: Some(Zeroizing::new("WrongPassphrase!".to_string())),
        ..ImportOptions::default()
    };
    let wrong_res = preview_import("roundtrip.kdbx", &kdbx_bytes, &wrong_opts);
    assert!(matches!(wrong_res, Err(VaultError::DecryptionFailed)));

    // 3. Correct passphrase -> full fidelity round-trip
    let good_opts = ImportOptions {
        passphrase: Some(Zeroizing::new("KdbxMasterPass99!".to_string())),
        ..ImportOptions::default()
    };
    let preview = preview_import("roundtrip.kdbx", &kdbx_bytes, &good_opts).unwrap();
    assert!(!preview.needs_passphrase);
    assert_eq!(preview.login_count, 1);
    assert_eq!(preview.authenticator_count, 1);
    assert_eq!(preview.bank_card_count, 1);
    assert_eq!(preview.secure_note_count, 1);
    assert!(preview.source_vaults.contains(&"Personal".to_string()));
    assert!(preview.source_vaults.contains(&"Banking".to_string()));

    let mut dest_doc = VaultDocument::new_default();
    let report = apply_import(&mut dest_doc, &preview, &good_opts);
    assert_eq!(report.imported_count, 4);
    assert_eq!(report.vaults_created, 0); // Reused Personal & Banking case-insensitively!

    // 4. Test KeePass TOTP Seed attribute round-trip via KDBX4 save/open + binary attachments (KDB1 Value::Bytes & KDBX4 header_attachments) with 10 MiB cap
    let mut att_db = KdbxDatabase::new(DatabaseConfig::default());
    let mut g = KdbxGroup::new("Servers");
    let mut e = KdbxEntry::new();
    e.fields.insert("Title".into(), KdbxValue::Unprotected("Bastion".into()));
    e.fields.insert("UserName".into(), KdbxValue::Unprotected("root".into()));
    e.fields.insert("Password".into(), KdbxValue::Protected(b"RootPass!".to_vec().into()));
    e.fields.insert("TOTP Seed".into(), KdbxValue::Protected(b"JBSWY3DPEHPK3PXP".to_vec().into()));
    e.fields.insert("TOTP Settings".into(), KdbxValue::Unprotected("30;8".into()));
    g.entries.push(e.clone());
    att_db.root.groups.push(g);
    let mut raw_att_kdbx = Vec::new();
    att_db
        .save(&mut raw_att_kdbx, DatabaseKey::new().with_password("AttachPass99!"))
        .unwrap();

    let att_preview = preview_import(
        "servers.kdbx",
        &raw_att_kdbx,
        &ImportOptions {
            passphrase: Some(Zeroizing::new("AttachPass99!".to_string())),
            ..ImportOptions::default()
        },
    )
    .unwrap();
    assert_eq!(att_preview.login_count, 1);
    match &att_preview.items[0].data {
        ItemData::Login(l) => {
            let otp = l.totp.as_ref().unwrap();
            assert_eq!(otp.secret, "JBSWY3DPEHPK3PXP");
            assert_eq!(otp.digits, 8);
        }
        _ => panic!("expected login"),
    }

    // Verify binary attachment extraction + 10 MiB cap (both Value::Bytes and KDBX4 header_attachments pool)
    let mut kdb1_entry = e.clone();
    kdb1_entry
        .fields
        .insert("recovery.bin".into(), KdbxValue::Bytes(vec![0xDE, 0xAD, 0xBE, 0xEF]));
    kdb1_entry
        .fields
        .insert("too_big.bin".into(), KdbxValue::Bytes(vec![0xAB; MAX_ATTACHMENT_BYTES + 1]));

    let mut pool_db = KdbxDatabase::new(DatabaseConfig::default());
    pool_db.header_attachments.push(keepass::db::HeaderAttachment {
        flags: 0,
        content: b"header-pool-secret".to_vec(),
    });
    let uuid_b64 = B64.encode(kdb1_entry.uuid.as_bytes());
    let sample_xml = format!(
        "<KeePassFile><Root><Entry><UUID>{uuid_b64}</UUID><Binary><Key>pool.txt</Key><Value Ref=\"0\"/></Binary></Entry></Root></KeePassFile>"
    );
    let mut pool_refs = HashMap::new();
    collect_kdbx_xml_binary_refs(&sample_xml, &pool_db, &mut pool_refs);

    let mut att_warnings = Vec::new();
    let staged_att =
        convert_kdbx_entry(&kdb1_entry, Some("Servers".to_string()), &pool_refs, &mut att_warnings)
            .unwrap();
    assert_eq!(staged_att.attachments.len(), 2);
    assert!(staged_att
        .attachments
        .iter()
        .any(|a| a.filename == "recovery.bin" && B64.decode(&a.data_b64).unwrap() == vec![0xDE, 0xAD, 0xBE, 0xEF]));
    assert!(staged_att
        .attachments
        .iter()
        .any(|a| a.filename == "pool.txt" && B64.decode(&a.data_b64).unwrap() == b"header-pool-secret"));
    assert!(att_warnings.iter().any(|w| w.contains("10 MiB")));

    // 5. KeePassXC CSV
    let kpxc_csv = "Group,Title,Username,Password,URL,Notes,TOTP,Icon,Last Modified,Created\n\
Root/Work,Jira,alex,JiraPass!1,https://jira.example.com,Sprint board,JBSWY3DPEHPK3PXP,0,2026-01-01T00:00:00Z,2025-01-01T00:00:00Z\n";
    let kpxc_p = preview_import("keepassxc.csv", kpxc_csv.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(kpxc_p.format, ImportFormat::KeePassXcCsv);
    assert_eq!(kpxc_p.login_count, 1);
    assert_eq!(kpxc_p.items[0].source_vault.as_deref(), Some("Work"));
}

// ============================================================================
// 6. APPLE PASSWORDS CSV & FIREFOX LOCKWISE CSV
// ============================================================================

#[test]
fn test_import_apple_passwords_and_firefox_csv() {
    let apple_csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
iCloud,https://icloud.com,alex@icloud.com,ApplePass!9,MacBook key,otpauth://totp/Apple:alex?secret=JBSWY3DPEHPK3PXP&issuer=Apple\n";
    let ap = preview_import("Passwords.csv", apple_csv.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(ap.format, ImportFormat::ApplePasswordsCsv);
    assert_eq!(ap.login_count, 1);
    match &ap.items[0].data {
        ItemData::Login(l) => assert_eq!(l.totp.as_ref().unwrap().secret, "JBSWY3DPEHPK3PXP"),
        _ => panic!("expected login"),
    }

    let ff_csv = "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n\
https://news.ycombinator.com,pgfan,HnPass!23,,https://news.ycombinator.com,{abc-123},1700000000000,1710000000000,1720000000000\n";
    let fp = preview_import("logins.csv", ff_csv.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(fp.format, ImportFormat::FirefoxCsv);
    assert_eq!(fp.login_count, 1);
    assert_eq!(fp.items[0].title, "news.ycombinator.com");
}

// ============================================================================
// 7. LASTPASS, DASHLANE, AND NORDPASS CSV
// ============================================================================

#[test]
fn test_import_lastpass_dashlane_and_nordpass_csv() {
    let lp_csv = "url,username,password,totp,extra,name,grouping,fav\n\
https://npmjs.com,wssdev,NpmPass!1,JBSWY3DPEHPK3PXP,Publish token,npm,Work\\Packages,1\n\
http://sn,,, ,\"NoteType:Wi-Fi Password\nSSID: Studio5G\nPassword: WifiSecret!\",Office Wi-Fi,Work,0\n";
    let lp = preview_import("lastpass.csv", lp_csv.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(lp.format, ImportFormat::LastPassCsv);
    assert_eq!(lp.login_count, 1);
    assert_eq!(lp.secure_note_count, 1);
    assert!(lp.items[0].favorite);
    assert_eq!(lp.items[0].source_vault.as_deref(), Some("Work/Packages"));
    match &lp.items[1].data {
        ItemData::SecureNote(n) => {
            assert_eq!(n.document_type, "Wi-Fi Password");
            assert!(n.fields.iter().any(|f| f.label == "SSID" && f.value == "Studio5G"));
        }
        _ => panic!("expected secure note"),
    }

    let dl_csv = "username,username2,username3,title,password,note,url,category,otpSecret\n\
alex,alex@wss.io,,DigitalOcean,DoPass!7,Droplets,https://cloud.digitalocean.com,Cloud,JBSWY3DPEHPK3PXP\n";
    let dl = preview_import("dashlane.csv", dl_csv.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(dl.format, ImportFormat::DashlaneCsv);
    assert_eq!(dl.login_count, 1);
    assert_eq!(dl.items[0].source_vault.as_deref(), Some("Cloud"));
    match &dl.items[0].data {
        ItemData::Login(l) => {
            assert_eq!(l.username, "alex");
            assert_eq!(l.email, "alex@wss.io");
            assert_eq!(l.totp.as_ref().unwrap().secret, "JBSWY3DPEHPK3PXP");
        }
        _ => panic!("expected login"),
    }

    let np_csv = "name,url,username,password,note,cardholdername,cardnumber,cvc,expirydate,zipcode,folder\n\
Notion,https://notion.so,alex@wss.io,NotionPass!1,Workspace,,,,,,Work\n\
Travel Card,,,,No FX fees,Alex,5412751234567890,991,09/28,560001,Banking\n";
    let np = preview_import("nordpass.csv", np_csv.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(np.format, ImportFormat::NordPassCsv);
    assert_eq!(np.login_count, 1);
    assert_eq!(np.bank_card_count, 1);
    assert_eq!(np.items[1].source_vault.as_deref(), Some("Banking"));
}

// ============================================================================
// 8. 2FA AUTHENTICATORS (AEGIS JSON, 2FAS JSON, ENTE / OTPAUTH TXT)
// ============================================================================

#[test]
fn test_import_aegis_2fas_and_ente_otpauth_txt() {
    let aegis_json = r#"{
      "version": 1,
      "header": { "slots": null, "params": null },
      "db": {
        "version": 2,
        "entries": [
          {
            "type": "totp",
            "name": "alex@wss.io",
            "issuer": "GitHub",
            "note": "Primary",
            "favorite": true,
            "groups": ["Work"],
            "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 6, "period": 30 }
          },
          {
            "type": "hotp",
            "name": "admin",
            "issuer": "YubiBackup",
            "info": { "secret": "GEZDGNBVGY3TQOJQ", "algo": "SHA256", "digits": 8, "counter": 5 }
          }
        ]
      }
    }"#;
    let ap = preview_import("aegis-export.json", aegis_json.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(ap.format, ImportFormat::AegisJson);
    assert_eq!(ap.authenticator_count, 2);
    assert_eq!(ap.items[0].source_vault.as_deref(), Some("Work"));
    match &ap.items[1].data {
        ItemData::Authenticator(a) => {
            assert_eq!(a.otp.otp_type, OtpType::Hotp);
            assert_eq!(a.otp.counter, 5);
            assert_eq!(a.otp.digits, 8);
            assert_eq!(a.otp.algorithm, OtpAlgorithm::Sha256);
        }
        _ => panic!("expected authenticator"),
    }

    let twofas_json = r#"{
      "schemaVersion": 4,
      "groups": [{ "id": "g1", "name": "Cloud" }],
      "services": [
        {
          "name": "Cloudflare",
          "secret": "JBSWY3DPEHPK3PXP",
          "groupId": "g1",
          "otp": {
            "account": "ops@wss.io",
            "issuer": "Cloudflare",
            "digits": 6,
            "period": 30,
            "algorithm": "SHA1",
            "tokenType": "TOTP"
          }
        },
        {
          "name": "HardwareToken",
          "secret": "GEZDGNBVGY3TQOJQ",
          "otp": {
            "account": "root",
            "issuer": "HW",
            "digits": 6,
            "counter": 12,
            "algorithm": "SHA1",
            "tokenType": "HOTP"
          }
        }
      ]
    }"#;
    let tp = preview_import("backup.2fas", twofas_json.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(tp.format, ImportFormat::TwoFasJson);
    assert_eq!(tp.authenticator_count, 2);
    assert_eq!(tp.items[0].source_vault.as_deref(), Some("Cloud"));
    match &tp.items[1].data {
        ItemData::Authenticator(a) => {
            assert_eq!(a.otp.otp_type, OtpType::Hotp);
            assert_eq!(a.otp.counter, 12);
        }
        _ => panic!("expected authenticator"),
    }

    // Ente Auth / otpauth:// .txt (including valid otpauth:// + invalid line warning)
    let ente_txt = "# Ente Auth export\n\
otpauth://totp/Stripe:dev%40wss.io?secret=JBSWY3DPEHPK3PXP&issuer=Stripe\n\
otpauth://hotp/Corp:admin?secret=GEZDGNBVGY3TQOJQ&counter=3\n\
not-a-valid-uri\n";
    let ep = preview_import("ente_auth.txt", ente_txt.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(ep.format, ImportFormat::EnteOtpAuthTxt);
    assert_eq!(ep.authenticator_count, 2);
    assert_eq!(ep.warnings.len(), 1);
}

// ============================================================================
// 9. GENERIC UNKNOWN CSV FUZZY HEADER FALLBACK
// ============================================================================

#[test]
fn test_import_generic_csv_fuzzy_headers() {
    let csv_data = "Site,Website,User,Pass,2FA,Comments,Category\n\
Hetzner,https://console.hetzner.cloud,infra@wss.io,HetzPass!55,JBSWY3DPEHPK3PXP,EU servers,Infra\n";
    let gp = preview_import("custom_export.csv", csv_data.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(gp.format, ImportFormat::GenericCsv);
    assert_eq!(gp.login_count, 1);
    assert_eq!(gp.items[0].title, "Hetzner");
    assert_eq!(gp.items[0].source_vault.as_deref(), Some("Infra"));
    match &gp.items[0].data {
        ItemData::Login(l) => {
            assert_eq!(l.password, "HetzPass!55");
            assert_eq!(l.totp.as_ref().unwrap().secret, "JBSWY3DPEHPK3PXP");
        }
        _ => panic!("expected login"),
    }
}

// ============================================================================
// 10. DEDUPLICATION (SKIP, UPDATE, KEEPBOTH), VAULT MAPPING, MALFORMED TOTP & STORE
// ============================================================================

#[test]
fn test_dedup_policies_vault_mapping_malformed_totp_and_vault_manager() {
    // Malformed TOTP must warn cleanly AND still import the login!
    let bad_totp_csv = "name,url,email,username,password,note,totp,vault\n\
GitHub,https://github.com,alex@wss.io,alex,OldPass!1,Initial note,NOT_VALID_BASE32!!!,DevTeam\n";

    let mut doc = VaultDocument::new_default();
    let preview1 = preview_import_against_doc(&doc, "proton.csv", bad_totp_csv.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(preview1.login_count, 1);
    assert_eq!(preview1.warnings.len(), 1);
    assert_eq!(preview1.duplicate_count, 0);

    // PreserveSourceVaults creates missing "DevTeam" vault
    let rep1 = apply_import(&mut doc, &preview1, &ImportOptions::default());
    assert_eq!(rep1.imported_count, 1);
    assert_eq!(rep1.vaults_created, 1);
    assert!(doc.vaults.iter().any(|v| v.name == "DevTeam"));

    // DuplicatePolicy::Skip detects existing item
    let preview_dup = preview_import_against_doc(&doc, "proton.csv", bad_totp_csv.as_bytes(), &ImportOptions::default()).unwrap();
    assert_eq!(preview_dup.duplicate_count, 1);
    let rep_skip = apply_import(
        &mut doc,
        &preview_dup,
        &ImportOptions {
            duplicate_policy: DuplicatePolicy::Skip,
            ..ImportOptions::default()
        },
    );
    assert_eq!(rep_skip.imported_count, 0);
    assert_eq!(rep_skip.skipped_duplicates, 1);
    assert_eq!(doc.items.len(), 1);

    // DuplicatePolicy::Update updates existing item with new password + valid TOTP!
    let updated_csv = "name,url,email,username,password,note,totp,vault\n\
GitHub,https://github.com,alex@wss.io,alex,RotatedPass!2,Updated note,JBSWY3DPEHPK3PXP,DevTeam\n";
    let preview_upd = preview_import_against_doc(&doc, "proton.csv", updated_csv.as_bytes(), &ImportOptions::default()).unwrap();
    let rep_upd = apply_import(
        &mut doc,
        &preview_upd,
        &ImportOptions {
            duplicate_policy: DuplicatePolicy::Update,
            ..ImportOptions::default()
        },
    );
    assert_eq!(rep_upd.updated_count, 1);
    assert_eq!(rep_upd.imported_count, 0);
    assert_eq!(doc.items.len(), 1);
    match &doc.items[0].data {
        ItemData::Login(l) => {
            assert_eq!(l.password, "RotatedPass!2");
            assert_eq!(l.totp.as_ref().unwrap().secret, "JBSWY3DPEHPK3PXP");
        }
        _ => panic!("expected login"),
    }

    // DuplicatePolicy::KeepBoth + SingleTargetVault puts duplicate into chosen Banking vault
    let banking_id = doc.vaults.iter().find(|v| v.name == "Banking").unwrap().id.clone();
    let rep_both = apply_import(
        &mut doc,
        &preview_upd,
        &ImportOptions {
            duplicate_policy: DuplicatePolicy::KeepBoth,
            vault_mapping: VaultMapping::SingleTargetVault(banking_id.clone()),
            ..ImportOptions::default()
        },
    );
    assert_eq!(rep_both.imported_count, 1);
    assert_eq!(doc.items.len(), 2);
    assert_eq!(doc.items[1].vault_id, banking_id);

    // End-to-end VaultManager atomic persistence round-trip
    let dir = tempdir().unwrap();
    let vpath = dir.path().join("import-mgr.wssvault");
    let mgr = VaultManager::new();
    let snap = mgr.create_vault_file_with_kdf(&vpath, "CorrectPass99!", test_kdf()).unwrap();
    let personal_id = snap.vaults[0].id.clone();
    let _ = mgr
        .create_item(VaultItemInput {
            vault_id: personal_id,
            title: "Existing".to_string(),
            favorite: false,
            tags: Vec::new(),
            notes: String::new(),
            backup_codes: Vec::new(),
            data: ItemData::SecureNote(SecureNoteData {
                document_type: "Note".to_string(),
                fields: Vec::new(),
            }),
        })
        .unwrap();

    let p = mgr
        .preview_universal_import("proton.csv", updated_csv.as_bytes(), &ImportOptions::default())
        .unwrap();
    let (rep, snap_after) = mgr
        .apply_universal_import(&p, &ImportOptions::default())
        .unwrap();
    assert_eq!(rep.imported_count, 1);
    assert_eq!(snap_after.items.len(), 2);

    // Re-open from disk to prove atomic save persisted imported items & newly created vault!
    let mgr2 = VaultManager::new();
    let reopened = mgr2.unlock_vault(&vpath, "CorrectPass99!").unwrap();
    assert_eq!(reopened.items.len(), 2);
    assert!(reopened.vaults.iter().any(|v| v.name == "DevTeam"));
}
