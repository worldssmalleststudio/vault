# Contributing to WSS Vault

Thanks for taking the time to look at WSS Vault. We intentionally keep this codebase small, tight, and easy to audit.

## Issue-First & 3-Day PR Policy

1. **Open an issue first:** If you find a bug, edge case, or have an idea for an improvement, please [open an issue](https://github.com/worldssmalleststudio/vault/issues) describing the problem and reproduction steps.
2. **3-day PR rule:** If an issue has **not been resolved or picked up within 3 days**, feel free to open a pull request referencing that issue (`Fixes #<number>`). **Otherwise, please do not open unsolicited pull requests.**

This policy prevents duplicate effort and keeps changes aligned with the project's minimal-dependency architecture.

## Security Vulnerabilities

Do **not** report security vulnerabilities through public GitHub issues. Use [GitHub Security Advisories](https://github.com/worldssmalleststudio/vault/security/advisories/new) for private disclosure. See [SECURITY.md](SECURITY.md) for details.

## Pull Request Expectations

When opening an eligible PR (after the 3-day window on an open issue):

- **Keep changes small and focused:** One issue per PR, minimal diff, no unrelated refactors.
- **Preserve core invariants:**
  - 100% pure Rust (no WebView, Electron, Tauri, Qt, GTK, OpenSSL, or JavaScript dependencies).
  - Keep `crates/wss-vault-core` completely free of GUI dependencies.
  - Maintain `zeroize` hygiene on any sensitive types or temporary buffers, and atomic `0o600` writes for disk persistence.
- **Zero warnings and green tests:**
  ```sh
  cargo test --workspace
  ```
  All existing tests must pass with zero compiler warnings, and bug fixes or new behavior should include focused unit or integration tests.
