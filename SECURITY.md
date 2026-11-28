# Security

This document describes the cryptographic design, binary file format, memory and disk hygiene, BYOC sync security properties, threat model, and vulnerability disclosure process for WSS Vault. Every detail maps directly to the implementation in `crates/wss-vault-core` and `crates/wss-vault-app`.

## 1. Cryptographic Primitives & Parameters

All cryptography is implemented in pure Rust inside `crates/wss-vault-core/src/crypto/` using audited RustCrypto crates (`argon2` 0.5, `chacha20poly1305` 0.10, `rand` 0.8 `OsRng`, `zeroize` 1.8).

### Key Derivation (`crates/wss-vault-core/src/crypto/kdf.rs`)

- **Algorithm:** `Argon2id`, Version `0x13` (`Algorithm::Argon2id`, `Version::V0x13`)
- **Memory cost (`PROD_M_COST_KIB`):** `65_536` KiB (64 MiB)
- **Iterations (`PROD_T_COST`):** `3`
- **Parallelism (`PROD_P_COST`):** `4` lanes
- **Derived key length (`KEY_LEN`):** `32` bytes (256-bit), returned in `Zeroizing<[u8; 32]>`
- **Salt length (`SALT_LEN`):** `32` bytes generated from `OsRng` per vault creation or passphrase change
- **Validation floor (`KdfParams::validate`):** Rejects non-`argon2id` algorithms, versions other than `0x13`, key lengths other than 32 bytes, salts shorter than 16 bytes, or parameters below `m_cost >= 1024`, `t_cost >= 1`, `p_cost >= 1`.
- **Passphrase minimum (`crates/wss-vault-core/src/vault/store.rs`):** Creating a vault, changing the master passphrase, or exporting a KDBX4 file enforces at least 8 characters. Strong multi-word passphrases (16+ characters) are recommended.

### Authenticated Encryption (`crates/wss-vault-core/src/crypto/aead.rs`)

- **Cipher:** `XChaCha20-Poly1305` (256-bit key, 192-bit / 24-byte extended nonce, 128-bit / 16-byte Poly1305 authentication tag)
- **Nonce generation (`NONCE_LEN = 24`):** Fresh 24-byte random nonce from `OsRng` on every single save, export, or sync upload (`encrypt_with_key`). The 192-bit nonce space eliminates random-nonce collision risk across arbitrary numbers of writes under the same key.

### Password & Passphrase Generation (`crates/wss-vault-core/src/crypto/password_gen.rs`)

- Uses `rand::rngs::OsRng` exclusively (no non-cryptographic PRNGs) with unbiased range sampling and `SliceRandom::shuffle`.

## 2. Binary Envelope Format (`WSSV`)

Vault files (`.wssvault`) use a self-describing binary envelope defined in `crates/wss-vault-core/src/crypto/aead.rs`:

```text
+---------------+--------------------+-----------------------------+-----------------------------------+
| Magic (4 B)   | Header Len (4 B)   | Header JSON (N bytes)       | Ciphertext || Poly1305 Tag (16 B) |
| b"WSSV"       | u32 Big-Endian     | UTF-8 VaultEnvelopeHeader   | XChaCha20-Poly1305 output         |
+---------------+--------------------+-----------------------------+-----------------------------------+
|<------------------- Authenticated as AEAD AAD ------------------>|
```

- **Magic (`MAGIC`):** 4 ASCII bytes `WSSV`.
- **Header Length:** 4-byte big-endian `u32`, validated to be `1..=65_536` (`MAX_HEADER_LEN = 64 * 1024`), and the total file must contain at least `8 + header_len + 16` bytes.
- **Header JSON (`VaultEnvelopeHeader`):**
  ```json
  {
    "version": 1,
    "kdf": {
      "algorithm": "argon2id",
      "version": 19,
      "m_cost": 65536,
      "t_cost": 3,
      "p_cost": 4,
      "output_len": 32
    },
    "salt_b64": "<base64 of 32-byte salt>",
    "nonce_b64": "<base64 of 24-byte XNonce>",
    "vault_id": "<UUID v4>",
    "updated_at": "<RFC 3339 UTC timestamp>"
  }
  ```
- **AAD Binding:** During both encryption (`encrypt_with_key`) and decryption (`decrypt_with_key`, `decrypt_with_passphrase`), the exact byte slice `bytes[0..8 + header_len]` (magic, length prefix, and serialized header JSON) is supplied as Additional Authenticated Data (`Payload { msg, aad: prefix_aad }`). Any modification to the format version, KDF parameters (such as an attempted downgrade), salt, nonce, `vault_id`, or `updated_at` invalidates the Poly1305 tag and causes decryption to fail with `VaultError::DecryptionFailed`.
- **Plaintext Payload:** UTF-8 JSON serialization of `VaultDocument` (`crates/wss-vault-core/src/vault/models.rs`), wrapped in `Zeroizing<Vec<u8>>` during both serialization and decryption.

## 3. Memory & Disk Hygiene

### Memory Zeroization

WSS Vault uses `zeroize` and `Zeroizing<T>` to overwrite sensitive buffers when dropped or locked:

- **Session secrets (`crates/wss-vault-core/src/vault/store.rs`):** `VaultSession` holds `master_key: Zeroizing<[u8; 32]>` and `passphrase: Zeroizing<String>`. Its `Drop` implementation zeroizes `document` and `salt`. Temporary copies for sync (`SyncSessionClone`) wrap `VaultDocument` in `ZeroizingVaultDocument`, which zeroizes on drop.
- **Vault items (`crates/wss-vault-core/src/vault/models.rs`):** `VaultDocument::zeroize` iterates every `VaultItem` and wipes `notes`, `backup_codes`, `attachments` (`data_b64`), `LoginData` (passwords, usernames, emails, URLs, TOTP), `AuthenticatorData`, `BankCardData` (card numbers, CVV, PIN, account numbers, netbanking password), `SecureNoteData` fields, and `sync_config`.
- **OTP secrets (`crates/wss-vault-core/src/otp/rfc.rs`):** `OtpConfig` derives `Zeroize` on `issuer`, `account_name`, and `secret`; `decode_base32_secret` returns `Zeroizing<Vec<u8>>`.
- **Sync credentials (`crates/wss-vault-core/src/sync/config.rs`, `s3.rs`, `webdav.rs`):** `S3SyncConfig`, `WebDavSyncConfig`, `SyncConfig`, `S3SyncProvider`, and `WebDavSyncProvider` zeroize secret keys, passwords, and tokens on drop. AWS SigV4 intermediate keys (`derive_sigv4_signing_key`) and WebDAV `Authorization` header strings are wrapped in `Zeroizing`.
- **Universal Importer (`crates/wss-vault-core/src/vault/import.rs`, `crates/wss-vault-app/src/app.rs`):** Raw import file bytes, pasted text, KDBX passphrases (`ImportOptions.passphrase`), `StagedImportItem`, and `ImportPreview` are explicitly zeroized on apply, cancel, or modal close.
- **Locking & UI state clearing (`crates/wss-vault-app/src/app.rs`):** Locking via `Ctrl+L`, the Lock button, or idle auto-lock drops `VaultSession`, resets `SyncEngine` runtime state, and clears UI snapshots, live OTPs, revealed field flags, open editor/sync/import forms, and lock-screen passphrase inputs.

### Atomic Disk Persistence (`crates/wss-vault-core/src/crypto/atomic_io.rs`)

Every vault save, backup export, KDBX export, preference update, and folder-sync push goes through `write_atomic_secure`:

1. Generates 8 random bytes from `OsRng` for a sibling temporary filename `.{file_name}.tmp.{rand_hex}`.
2. Opens the temp file with `create_new(true)` and Unix mode `0o600` (plus explicit `set_permissions(0o600)` to guard against umask differences).
3. Writes the full ciphertext buffer and calls `file.sync_all()`.
4. Atomically replaces the target with `fs::rename(&tmp_path, target)`.
5. Calls `sync_all()` on the parent directory on Unix to flush directory metadata.
6. Removes the temp file if any step fails.

Plaintext vault JSON is never written to disk. Screen QR capture (`crates/wss-vault-core/src/otp/qr.rs`) pipes `grim -g <geom> -` stdout directly into memory with zero temporary image files.

### Idle Auto-Lock & Smart Clipboard Clear

- **Idle Auto-Lock:** Default 5 minutes (`VaultSettings.auto_lock_minutes`, configurable; `0` disables). Checked on a 15-second maintenance timer (`VaultManager::check_auto_lock`).
- **Instant Lock:** `Ctrl+L` (`Cmd+L` on macOS) locks immediately from anywhere in the app.
- **20-Second Smart-Clearing Clipboard (`crates/wss-vault-core/src/vault/clipboard.rs`):** Default 20 seconds (`VaultSettings.clipboard_clear_seconds`). Copies track an atomic generation counter (`CLIPBOARD_GENERATION`) and hold a `Zeroizing<String>` copy of the secret. When the timer fires, the clipboard is cleared **only if** no newer copy came from WSS Vault and the current clipboard text still equals the copied secret. On Linux Wayland, uses `wl-copy` / `wl-paste --no-newline` / `wl-copy --clear` with `arboard` fallback.

## 4. Zero-Knowledge Unlimited Multi-Target BYOC Sync Security

WSS Vault supports unlimited multi-target sync: a **Local Primary** `.wssvault` converged with **any number of BYOC Cloud providers** (Cloudflare R2, AWS S3, Backblaze B2, MinIO via SigV4; Nextcloud/Generic WebDAV; or synced Cloud Folders) and **any number of independent Offline / USB Pendrive Mirrors** (`Vec<SyncDestination>`).

- **End-to-end encryption before transport:** `SyncEngine` (`crates/wss-vault-core/src/sync/engine.rs`) never transmits plaintext items, titles, or metadata. Only the encrypted `WSSV` binary envelope is written to any Cloud or Offline/USB Mirror destination.
- **Sync credentials stay encrypted locally:** `SyncConfig` (including every destination's S3 `secret_access_key`, WebDAV `password`/token, and device-local USB/folder mirror paths) is stored inside the encrypted local `VaultDocument`, never in `~/.local/share/wss-vault/prefs.json`. Before writing to any remote Cloud or Mirror destination, `remote_payload_doc.sync_config` is stripped (`None`) so device-local paths and credentials never leave local disk or overwrite another device's config. UI status structs (`DestinationStatus` / `SyncProviderPublicConfig`) expose only `has_secret: bool`.
- **Mount-verified USB mirroring (no ghost folders):** Before syncing to any removable USB mirror (`is_removable_usb = true`), `is_usb_mirror_mounted` (`crates/wss-vault-core/src/sync/detect.rs`) verifies the removable mount root (`/run/media/<user>/<vol>`, `/media/<user>/<vol>`, `/Volumes/<vol>`, `/mnt/<vol>`) and on Linux `/run/media` checks `MetadataExt::dev()` (`st_dev`) against its parent directory so an unplugged pendrive is skipped quietly (`DestinationSyncState::Unplugged`) without creating stale ghost directories on local disk/tmpfs or blocking other destinations.
- **Passphrase-mismatch abort guard:** When a remote `.wssvault` already exists on any Cloud or Mirror destination, `sync_single_provider` parses and decrypts it locally before merging or writing. If decryption fails (wrong passphrase or unrelated vault), sync aborts with `VaultError::SyncDecryptionFailed` and never overwrites the target file.
- **Optimistic concurrency (ETag / `If-Match`):** S3, WebDAV, and Folder/USB providers send conditional updates (`If-Match` or mtime+size precondition) and retry up to 3 times (`MAX_SYNC_ATTEMPTS`) on `412 Precondition Failed` so concurrent devices re-pull and merge instead of clobbering each other.
- **Pure-Rust TLS:** Network requests use `reqwest` compiled with `default-features = false, features = ["rustls-tls", "http2"]` (`crates/wss-vault-core/Cargo.toml`), avoiding system OpenSSL linkage.
- **Website logos & optional favicon cache:** The built-in Simple Icons brand pack (`crates/wss-vault-app/src/icons.rs`) is 100% embedded offline with zero network traffic. Optional website favicon loading (`crates/wss-vault-app/src/favicons.rs`) is strictly opt-in (off by default), sends only registrable root domains over `rustls` HTTPS (never paths, usernames, or credentials), caches normalized PNGs locally with `0o600` permissions, and is automatically disabled in Portable USB Mode.

## 5. Threat Model & Non-Goals

| Scenario | Defended? | Mechanism / Reason |
| --- | --- | --- |
| Stolen laptop, USB pendrive, or cloud bucket containing `.wssvault` | **Yes** | Offline brute-force resistance via Argon2id (64 MiB, `t=3`, `p=4`) + XChaCha20-Poly1305 confidentiality. |
| Malicious cloud provider or MITM modifying remote `.wssvault` ciphertext or header | **Yes** | Poly1305 AEAD tag over ciphertext + full `WSSV` header AAD; decryption fails before any data is loaded or merged. |
| Accidental overwrite of another vault at the sync target | **Yes** | Passphrase-mismatch abort guard (`SyncDecryptionFailed`) + ETag/`If-Match` conditional writes. |
| Secret lingering in system clipboard after pasting | **Yes** | 20-second smart auto-clear verifies clipboard still matches copied secret before wiping. |
| Vendor shutdown, SaaS outage, or proprietary lock-in | **Yes** | Offline-first local file, BYOC storage, and standard KeePass KDBX4 (`.kdbx`) export. |
| WebView / Chromium / Electron / npm supply-chain CVEs | **Yes** | Zero browser engine, zero JavaScript runtime, pure Rust workspace. |
| Root/admin malware, kernel keylogger, or memory dumper while vault is unlocked | **No** | An attacker with privileged code execution on an unlocked OS can intercept keystrokes or read process memory. |
| Screen-recording malware while secrets are revealed on screen | **No** | Any software able to capture the compositor framebuffer can see displayed plaintext. |
| Weak or reused master passphrase | **No** | Argon2id slows offline guessing but cannot protect low-entropy passphrases (e.g. short dictionary words). |
| Compromised OS clipboard manager that persistently logs history | **Partial** | Auto-clear wipes the active clipboard selection, not third-party persistent clipboard history databases. |

## 6. Vulnerability Disclosure

If you discover a security vulnerability in WSS Vault, **please do not open a public GitHub issue**.

Report it privately using [GitHub Security Advisories](https://github.com/worldssmalleststudio/vault/security/advisories/new) on `worldssmalleststudio/vault`. Include:

- A clear description of the vulnerability and affected file paths or components.
- Steps to reproduce or a minimal proof of concept.
- Any suggested mitigation, if you have one.

We will acknowledge receipt, investigate, and coordinate a fix before public disclosure.
