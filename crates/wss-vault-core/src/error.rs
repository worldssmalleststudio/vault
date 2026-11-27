use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("Vault is locked. Unlock the vault to continue.")]
    Locked,

    #[error("Invalid master passphrase or corrupted vault file.")]
    DecryptionFailed,

    #[error("Invalid vault format: {0}")]
    InvalidFormat(String),

    #[error("Cryptographic error: {0}")]
    Crypto(String),

    #[error("Item not found: {0}")]
    NotFound(String),

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("OTP error: {0}")]
    Otp(String),

    #[error("QR capture error: {0}")]
    Qr(String),

    #[error("Clipboard error: {0}")]
    Clipboard(String),

    #[error("Export error: {0}")]
    Export(String),

    #[error("Import error: {0}")]
    Import(String),

    #[error("Sync error: {0}")]
    Sync(String),

    #[error("Remote vault could not be decrypted with this master passphrase — sync aborted to protect remote data")]
    SyncDecryptionFailed,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

impl Serialize for VaultError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}
