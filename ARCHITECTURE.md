# Architecture

WSS Vault is engineered as a small, auditable, offline-first desktop password manager and 2FA authenticator with zero web runtime and zero external GUI framework dependencies.

## 1. Why Pure Rust + Iced (`tiny-skia`)

Most desktop password managers ship either a full Chromium/WebView runtime (Electron, Tauri) or dynamically link large C/C++ GUI toolkits (Qt, GTK). WSS Vault uses pure Rust with [Iced 0.13](https://iced.rs) configured with the `tiny-skia` CPU software renderer (`default-features = false, features = ["tiny-skia", "svg", "tokio", "advanced"]`):

- **Small single binary:** ~9.8 MB stripped release binary (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true` in root `Cargo.toml`).
- **Low memory footprint:** ~11.5 MB live RSS while running (no browser multi-process overhead or GPU shader cache bloat).
- **Minimal dynamic linkage:** On Linux, `ldd target/release/wss-vault` links only standard system runtime libraries (`libc`, `libm`, `libgcc_s`). There is no WebKitGTK, Chromium, OpenSSL, Qt, or GTK dependency.
- **USB pendrive portability:** Because fonts (`Inter` 400/500/600, `Mono`), SVG/PNG icons, TLS (`rustls`), and rendering (`tiny-skia`) are compiled directly into the executable, a single binary runs cleanly off a removable drive without installing desktop runtime packages.
- **Reduced attack surface & license clarity:** Zero JavaScript/HTML/CSS parser surface in a secrets manager, and clean MIT licensing across the workspace.

## 2. Two-Crate Workspace Separation

```text
├── Cargo.toml                  # Workspace manifest + size-optimized release profile
├── assets/
│   ├── fonts/                  # Inter (Regular/Medium/SemiBold) + Mono TTFs
│   └── icons/                  # M2 Micro Corner Cut SVG + 32/128/256 PNGs
└── crates/
    ├── wss-vault-core/         # Pure Rust library (zero GUI dependencies)
    │   └── src/
    │       ├── crypto/         # Argon2id KDF, XChaCha20-Poly1305 WSSV AEAD, atomic 0600 IO, password gen
    │       ├── otp/            # RFC 6238/4226, otpauth:// URI, Google Auth protobuf migration, QR decode
    │       ├── sync/           # SyncProvider trait, Folder/USB, S3 SigV4, WebDAV, merge engine, folder detection
    │       ├── vault/          # Models, VaultManager, clipboard auto-clear, prefs/portable mode, KDBX4 export, 19-format importer
    │       ├── error.rs        # Typed VaultError enum
    │       └── tests.rs        # Core crypto, OTP, sync, detection, and portable mode tests
    └── wss-vault-app/          # Native Iced GUI binary (`wss-vault`)
        └── src/
            ├── main.rs         # Window setup & embedded font registration
            ├── app.rs          # Elm architecture (WssVaultApp state, Message, update, subscription)
            ├── theme.rs        # Direction 1 Matte Carbon Dark / Porcelain Light tokens + embedded assets
            └── views/          # Pure view functions (lock screen, sidebar, list, detail, editor, authenticator, sync, import, export, settings, command palette)
```

### `wss-vault-core`

Has zero GUI or windowing dependencies. Every cryptographic invariant, OTP RFC vector, sync merge rule, mock HTTP provider test, and import parser is unit- and integration-tested headlessly via `cargo test -p wss-vault-core`.

### `wss-vault-app`

Follows Iced's Elm architecture (`WssVaultApp::update`, `view`, `subscription`) with strict idle CPU discipline (`crates/wss-vault-app/src/app.rs`):

- **Locked:** keyboard listener only (`0` timers, `0%` idle CPU).
- **Unlocked:** a single 15-second maintenance tick (`TickMaintenance`) for idle auto-lock checks and periodic BYOC sync checks.
- **1-second tick (`TickOneSecond`):** active **only** when the Authenticator grid is open, the currently selected item contains a TOTP/HOTP secret, or a toast notification countdown is visible (`needs_one_second_tick()`).
- **Embedded assets (`crates/wss-vault-app/src/theme.rs`):** `Inter-Regular.ttf`, `Inter-Medium.ttf`, `Inter-SemiBold.ttf`, `Mono-Regular.ttf`, `wss-m2.svg`, and PNG window icons are compiled in via `include_bytes!`.

## 3. Safe Local Default & Portable Pendrive Mode

Vault path resolution (`crates/wss-vault-core/src/vault/prefs.rs`) keeps user vaults visible on local disk and strictly separates desktop installs from USB pendrive execution:

1. **Portable USB/Pendrive Detection (`detect_portable_vault_for_exe`):** Activates **strictly** when `std::env::current_exe()` itself runs alongside one of:
   - `<exe_dir>/wss-vault.wssvault`
   - Any `<exe_dir>/*.wssvault`
   - `<exe_dir>/Vault/` (case-insensitive)
   - `<exe_dir>/../Vault/` (supports layouts like `<USB>/Apps/wss-vault` + `<USB>/Vault/`)
   When Portable Mode is active, `save_preferences` and `record_recent_vault` become no-ops so the host OS filesystem (`~/.local/share/wss-vault/prefs.json`) is not touched.
2. **Safe Local Default (`smart_default_vault_path_in`):** On normal desktop installs (when not running in Portable Mode), Create Vault always defaults to the local, visible path `~/Documents/WSSVault/wss-vault.wssvault`. It never hides user vaults inside `~/.local/share` and never defaults a desktop install's primary vault onto a plugged-in removable USB drive.
3. **Smart Cloud & USB Folder Detection (`crates/wss-vault-core/src/sync/detect.rs`):** Scans standard cloud directories (iCloud Drive, macOS `CloudStorage/*`, Nextcloud, Syncthing, Dropbox, Google Drive, OneDrive, Proton Drive, pCloud, Insync, ownCloud) and Linux removable mounts (`/run/media/$USER/*`, `/media/$USER/*`) to populate 1-click suggestions in the 3-2-1 Sync and Restore-from-Cloud UI, ranked by existing `.wssvault` files -> Cloud folders -> USB `Vault` volumes -> generic USB drives -> `<Documents>/WSSVault`.

## 4. OTP & Zero-Phone QR Pipeline

Implemented in `crates/wss-vault-core/src/otp/`:

- **RFC 6238 TOTP & RFC 4226 HOTP (`rfc.rs`):** Supports `SHA1`, `SHA256`, and `SHA512`, 6- or 8-digit codes, custom periods, current + next code preview, and tolerant Base32 decoding (strips whitespace, hyphens, and trailing `=`).
- **`otpauth://` URI Codec (`uri.rs`):** Full parser and builder for standard `otpauth://totp/...` and `otpauth://hotp/...` URIs, also used for KeePassXC-compatible `otp` attributes in KDBX4 exports.
- **Google Authenticator Migration (`migration.rs`):** Hand-written pure-Rust protobuf wire decoder (varints, length-delimited fields, unknown-field skipping) for `otpauth-migration://offline?data=...` payloads. Requires zero protobuf codegen or external compiler dependencies.
- **Zero-Phone QR Capture (`qr.rs`):**
  - **Image file / memory decode:** `image` (PNG/JPEG/WebP) -> luma8 -> `rqrr::PreparedImage` pure-Rust QR grid detection, with optional `zbarimg --raw -q -` stdin fallback if installed.
  - **Linux Wayland screen capture:** Launches `slurp` for region selection, pipes `grim -g <geom> -` PNG bytes straight into memory, and decodes via `decode_qr_bytes` without writing any temporary screenshot file to disk.

## 5. Conflict-Safe 3-2-1 BYOC Sync Engine

Implemented in `crates/wss-vault-core/src/sync/`:

### 3-2-1 Multi-Target Model (`config.rs`, `engine.rs`, `detect.rs`)

`SyncConfig` supports simultaneous **Local Primary + BYOC Cloud + Optional USB Pendrive Mirror** (as well as Cloud-only or USB-only, backward-compatible with legacy `SyncConfig` JSON):

- **Step A (BYOC Cloud Target):** If `cloud_enabled` and `provider` are configured, runs conflict-safe pull -> merge -> push against S3/R2/B2, WebDAV, or a Cloud Folder.
- **Step B (Independent USB Pendrive Mirror):** If `usb_mirror` (`UsbMirrorConfig`) is enabled, checks `is_usb_mirror_mounted` first. On Linux `/run/media/<user>/<vol>`, this verifies the mount root exists and has a distinct filesystem device ID (`st_dev`) from its parent directory so an unplugged pendrive skips quietly (`UsbMirrorState::Unplugged`) without ever creating a ghost directory. When mounted, runs the same conflict-safe pull -> merge -> atomic `0o600` push.
- **Step C (3-Way Convergence):** If the USB Mirror merge pulled in newer items (for example, edits made offline on another machine) and the Cloud target is enabled and healthy, `sync_now` immediately re-pushes the merged envelope to Cloud so Local, Cloud, and USB stay converged.

### Providers (`provider.rs`, `folder.rs`, `s3.rs`, `webdav.rs`)

All backends implement the async `SyncProvider` trait (`test_connection`, `pull_remote_bytes`, `push_remote_bytes`):

- **Folder / USB (`FolderSyncProvider`):** Reads and atomically writes (`write_atomic_secure`) a `.wssvault` file in any local, cloud-synced, or removable directory, using `{mtime_nanos}:{size}` as a local ETag precondition.
- **S3 / R2 / B2 / MinIO (`S3SyncProvider`):** Pure-Rust AWS Signature Version 4 (`sign_s3_request_at`) with full `SHA-256` payload hashing (`x-amz-content-sha256`), path-style and virtual-hosted-style URLs, and `If-Match` ETag conditional `PUT`.
- **WebDAV (`WebDavSyncProvider`):** Supports Basic Auth and Bearer Token auth, `HEAD`/`OPTIONS` reachability probing, and `If-Match` ETag conditional `PUT`.

### Deterministic Item-Level Merge (`merge.rs`)

Instead of last-write-wins whole-file replacement, `merge_vault_documents` merges two decrypted `VaultDocument` instances by item and sub-vault UUID:

- **Disjoint additions:** Items or sub-vaults created on different devices are unioned cleanly.
- **Tombstones (`deleted_items`, `deleted_vaults`):** Deletions record `{ id, deleted_at }`. A tombstone deletes an item if `deleted_at >= item.updated_at`; a strictly newer edit revives the item and drops the stale tombstone. At least one sub-vault is always guaranteed to survive.
- **Monotonic backup codes (`merge_backup_codes`):** Matched by code string. If a recovery code is marked `used` on either device, it stays `used` with the earliest `used_at` timestamp. Concurrently added codes are unioned.
- **Attachments (`merge_attachments`):** Concurrent attachment additions are unioned by `attachment.id`.
- **Non-destructive conflict preservation:** If both devices modified an item's core secret/payload fields concurrently (both `updated_at > common_sync_ts` and `item_core_diverged`), the newer version becomes primary (with a deterministic JSON tie-breaker on equal timestamps) and the losing version is preserved as a new item titled `<Title> (Sync Conflict)` so no password or secret is silently lost.
- **Device-local sync config:** `local.sync_config` is kept local and stripped before remote upload (`engine.rs`).

## 6. 19-Format Universal Importer

Implemented in `crates/wss-vault-core/src/vault/import.rs` with modal workflow in `crates/wss-vault-app/src/views/import_modal.rs`:

| Category | Supported `ImportFormat` Variants (19 total) |
| --- | --- |
| **Browsers** | `GoogleChromeCsv` (Chrome/Edge/Brave), `ApplePasswordsCsv`, `FirefoxCsv` |
| **Password Managers (Rich)** | `ProtonPassJson`, `ProtonPassZip`, `BitwardenJson`, `OnePassword1Pux`, `KeePassKdbx` |
| **Password Managers (CSV)** | `ProtonPassCsv`, `BitwardenCsv`, `OnePasswordCsv`, `KeePassXcCsv`, `LastPassCsv`, `DashlaneCsv`, `NordPassCsv` |
| **2FA Authenticators** | `AegisJson`, `TwoFasJson`, `EnteOtpAuthTxt` (Ente Auth / `otpauth://` TXT) |
| **Fallback** | `GenericCsv` (fuzzy column header matching) |

Pipeline stages:

1. **Auto-Detection (`detect_format`):** Inspects binary magic headers (KDBX, ZIP containing `Proton Pass/data.json` vs `export.data` `.1pux`), JSON schema signatures, `otpauth://` lines, and CSV column headers (stripping UTF-8 BOMs).
2. **Dry-Run Preview (`preview_import_against_doc`):** Parses completely offline in memory, counts items by type (`Login`, `Authenticator`, `BankCard`, `SecureNote`), lists detected source vaults, estimates duplicates against the open vault, and collects non-fatal warnings (e.g., malformed TOTP entries still import the parent login with a warning). Encrypted `.kdbx` files prompt for their passphrase before parsing.
3. **Vault Mapping & Deduplication (`apply_import`):** Supports `VaultMapping::PreserveSourceVaults` (case-insensitive match or auto-create sub-vaults) or `SingleTargetVault`, plus `DuplicatePolicy::Skip`, `Update` (merges newer fields into existing item), or `KeepBoth`.
4. **Zeroization:** Staged items, raw file buffers, pasted text, and KDBX passphrases are zeroized immediately after apply or cancel.

## 7. Test Coverage Summary (47 Automated Tests)

Run all 47 tests with `cargo test --workspace`:

| Crate / File | Count | What Is Verified |
| --- | --- | --- |
| `crates/wss-vault-core/src/tests.rs` | 6 | **OTP & QR:** RFC 4226 HOTP vectors, RFC 6238 TOTP vectors (SHA-1/256/512), tolerant Base32 decoding, `otpauth://` roundtrip, Google Auth protobuf multi-account migration, QR PNG encode/decode roundtrip. |
| `crates/wss-vault-core/src/tests.rs` | 5 | **Crypto & Vault Lifecycle:** Production Argon2id params + AEAD roundtrip, wrong passphrase / ciphertext bit-flip / AAD header tamper rejection, atomic `0o600` writes with zero leftover `.tmp` files, full CRUD + backup codes + attachments + `.wssvault`/KDBX4 export, password/passphrase generator & entropy scorer. |
| `crates/wss-vault-core/src/tests.rs` | 12 | **3-2-1 BYOC Sync & SigV4:** Disjoint merge, tombstone vs edit ordering & revival, monotonic backup-code merge, concurrent conflict copy preservation, legacy document & legacy `SyncConfig` backward compatibility, AWS SigV4 official vector & payload SHA-256, E2E Folder sync (bidirectional, conflicts, wrong-passphrase guard, `0o600` perms), E2E mock WebDAV server + ETag retry, E2E mock S3 server + SigV4 verification, sync credentials encryption invariant (zero plaintext leak on disk or remote), and E2E 3-2-1 convergence + graceful USB unplug/replug. |
| `crates/wss-vault-core/src/tests.rs` | 3 | **Detection, Safe Default & Portable Mode:** Cloud/USB folder ranking priority, portable sibling `.wssvault` / `./Vault/` / `../Vault/` detection, safe local default (`~/Documents/WSSVault/wss-vault.wssvault`) never hiding in `~/.local/share` or hijacking a desktop install onto USB. |
| `crates/wss-vault-core/src/vault/import_tests.rs` | 11 | **19-Format Universal Importer:** Chrome CSV (BOM, multiline notes), Proton Pass JSON/ZIP/CSV, Bitwarden JSON/CSV, 1Password `.1pux`/CSV, KeePass `.kdbx` roundtrip/wrong-passphrase/attachments + KeePassXC CSV, Apple Passwords & Firefox CSV, LastPass/Dashlane/NordPass CSV, Aegis/2FAS/Ente `otpauth://` TXT, Generic CSV fuzzy headers, and dedup policies + vault mapping + malformed TOTP handling + `VaultManager` integration. |
| `crates/wss-vault-app/src/app.rs` | 7 | **Native Iced Elm Lifecycle & Onboarding:** Full unlock -> create login with TOTP -> backup codes -> search -> `Ctrl+K` palette -> lock clears all secrets and timers; Universal Import modal; 3-2-1 Cloud Sync modal; first-run Create mode with collapsed path picker; returning Unlock mode; Restore from Cloud navigation; empty-vault Quick Start dismissal on first item. |
| `crates/wss-vault-app/src/theme.rs` | 3 | **UI Tokens & Embedded Assets:** Direction 1 palette invariants, Signal Yellow CTA contrast (>12:1 AAA), embedded Inter/Mono TTF and M2 SVG integrity. |
| **Total** | **47** | All 47 tests (`37` core + `10` app) pass with zero compiler warnings. |
