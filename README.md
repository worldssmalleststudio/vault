# WSS Vault

Offline-first desktop Password Manager & 2FA Authenticator built in 100% pure Rust with Iced (`tiny-skia`).

WSS Vault compiles to a single stripped native binary (~9.8 MB) with ~11.5 MB live RAM usage and zero WebView, Electron, Tauri, Qt, GTK, or JavaScript runtime dependencies. On Linux, `ldd` links only `libc`, `libm`, and `libgcc_s`.

## Features

- **Authenticated Encryption:** `Argon2id` v0x13 (64 MiB, `t=3`, `p=4`, 32-byte `OsRng` salt) + `XChaCha20-Poly1305` AEAD with a fresh 24-byte `OsRng` nonce per write and full header authentication as AAD (`WSSV` binary envelope).
- **Multi-Vault Storage:** Built-in `Personal`, `Banking`, `Work`, and `Emergency` vaults (plus custom sub-vaults) inside a single portable `.wssvault` file.
- **Logins & Password Generator:** Logins with inline TOTP, URLs, tags, notes, and an `OsRng`-backed password and Diceware-style passphrase generator with entropy scoring.
- **2FA Authenticator:** RFC 6238 TOTP & RFC 4226 HOTP (SHA-1/256/512, 6/8 digits), live countdown grid, offline image QR decoding (`rqrr`), in-memory Wayland screen QR region capture (`slurp` + `grim`), and Google Authenticator `otpauth-migration://` protobuf import.
- **Cards, Notes, Backup Codes & Attachments:** Dedicated Bank & Card fields, Secure Notes with custom sensitive fields, one-click Backup/Recovery Code checklists, and AEAD-encrypted file attachments (up to 10 MiB per file).
- **Safe Local Default & Portable Pendrive Mode:** Desktop installs default new vaults to local `~/Documents/WSSVault/wss-vault.wssvault` (never hidden in `~/.local/share` and never auto-picking a removable drive). When the binary itself runs from a USB pendrive beside a `.wssvault` file or a `./Vault/` / `../Vault/` folder, Portable Mode activates automatically and avoids writing host preferences.
- **3-2-1 Zero-Knowledge Multi-Target Sync:** Simultaneously sync your encrypted `.wssvault` across **Local Primary + BYOC Cloud** (S3/R2/B2/MinIO via pure-Rust AWS SigV4, WebDAV for Nextcloud/Hetzner/Koofr, or a synced Cloud Folder) **+ Optional USB Pendrive Mirror**. Linux `st_dev` mount verification skips unplugged pendrives quietly without creating ghost directories and converges all 3 copies automatically when replugged. Includes Lock Screen Restore-from-Cloud.
- **19-Format Offline Universal Importer:** Auto-detecting dry-run import from Chrome/Edge/Brave, Proton Pass (JSON/ZIP/CSV), Bitwarden/Vaultwarden (JSON/CSV), 1Password (`.1pux`/CSV), KeePass/KeePassXC (`.kdbx`/CSV), Apple Passwords, Firefox, LastPass, Dashlane, NordPass, Aegis, 2FAS, Ente Auth / `otpauth://` TXT, and Generic CSV.
- **No Lock-In Export:** Export encrypted `.wssvault` backups or standard KeePass KDBX4 (`.kdbx`) databases compatible with KeePassXC and KeePass2.

## Build & Test

Requires a recent stable Rust toolchain (`rustc` / `cargo`).

```sh
# Run the full test suite (47 tests)
cargo test --workspace

# Build the stripped release binary at target/release/wss-vault
cargo build --release -p wss-vault-app
```

### Optional Linux Wayland Helpers

WSS Vault runs without external runtime dependencies. On Linux Wayland sessions, two optional CLI utilities enable extra desktop integrations:

- `slurp` + `grim`: 1-click screen region QR capture piped directly into memory (without them, use **Upload QR Image**).
- `wl-copy` + `wl-paste` (`wl-clipboard`): native Wayland clipboard write and 20-second smart auto-clear (falls back to `arboard`).

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): Crate boundaries, pure-Rust/Iced design, portable mode, OTP/QR pipeline, BYOC sync merge engine, 19-format importer, and test coverage.
- [SECURITY.md](SECURITY.md): Cryptographic parameters, `WSSV` binary envelope layout, memory/disk hygiene, BYOC sync security guarantees, threat model, and vulnerability disclosure.
- [CONTRIBUTING.md](CONTRIBUTING.md): Issue-first workflow and pull request policy.

## Contributing

We keep this codebase small, tight, and easy to audit:

1. **Open an issue first** for any bug, edge case, or feature idea.
2. **Wait 3 days:** if the issue has not been resolved or picked up within 3 days, feel free to open a pull request referencing that issue. Please do not open unsolicited PRs.
3. **Security issues:** report privately via [GitHub Security Advisories](https://github.com/worldssmalleststudio/vault/security/advisories/new) instead of opening a public issue.

See [CONTRIBUTING.md](CONTRIBUTING.md) for full details.

## License

[MIT](LICENSE) © 2026 World's Smallest Studio.
