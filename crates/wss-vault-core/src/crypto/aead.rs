use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::kdf::{derive_key, generate_salt, KdfParams, KEY_LEN, SALT_LEN};
use crate::error::VaultError;

pub const MAGIC: &[u8; 4] = b"WSSV";
pub const FORMAT_VERSION: u32 = 1;
pub const NONCE_LEN: usize = 24;
const MAX_HEADER_LEN: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultEnvelopeHeader {
    pub version: u32,
    pub kdf: KdfParams,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub vault_id: String,
    pub updated_at: String,
}

impl VaultEnvelopeHeader {
    pub fn decode_salt(&self) -> Result<[u8; SALT_LEN], VaultError> {
        let raw = B64
            .decode(&self.salt_b64)
            .map_err(|e| VaultError::InvalidFormat(format!("Invalid base64 salt: {e}")))?;
        raw.try_into()
            .map_err(|_| VaultError::InvalidFormat("Salt must be 32 bytes".to_string()))
    }

    pub fn decode_nonce(&self) -> Result<[u8; NONCE_LEN], VaultError> {
        let raw = B64
            .decode(&self.nonce_b64)
            .map_err(|e| VaultError::InvalidFormat(format!("Invalid base64 nonce: {e}")))?;
        raw.try_into()
            .map_err(|_| VaultError::InvalidFormat("Nonce must be 24 bytes".to_string()))
    }
}

pub fn generate_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

fn build_authenticated_prefix(header: &VaultEnvelopeHeader) -> Result<Vec<u8>, VaultError> {
    let header_bytes = serde_json::to_vec(header)?;
    if header_bytes.len() > MAX_HEADER_LEN {
        return Err(VaultError::InvalidFormat("Header too large".to_string()));
    }
    let header_len = header_bytes.len() as u32;
    let mut prefix = Vec::with_capacity(8 + header_bytes.len());
    prefix.extend_from_slice(MAGIC);
    prefix.extend_from_slice(&header_len.to_be_bytes());
    prefix.extend_from_slice(&header_bytes);
    Ok(prefix)
}

pub fn encrypt_with_key(
    key: &[u8; KEY_LEN],
    salt: &[u8; SALT_LEN],
    kdf: &KdfParams,
    vault_id: &str,
    updated_at: &str,
    plaintext: &[u8],
) -> Result<(Vec<u8>, VaultEnvelopeHeader), VaultError> {
    kdf.validate()?;
    let nonce_bytes = generate_nonce();
    let header = VaultEnvelopeHeader {
        version: FORMAT_VERSION,
        kdf: kdf.clone(),
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        vault_id: vault_id.to_string(),
        updated_at: updated_at.to_string(),
    };

    let prefix_aad = build_authenticated_prefix(&header)?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &prefix_aad,
            },
        )
        .map_err(|_| VaultError::Crypto("XChaCha20-Poly1305 encryption failed".to_string()))?;

    let mut envelope = Vec::with_capacity(prefix_aad.len() + ciphertext.len());
    envelope.extend_from_slice(&prefix_aad);
    envelope.extend_from_slice(&ciphertext);

    Ok((envelope, header))
}

pub fn encrypt_with_passphrase(
    passphrase: &str,
    kdf: &KdfParams,
    vault_id: &str,
    updated_at: &str,
    plaintext: &[u8],
) -> Result<(Vec<u8>, VaultEnvelopeHeader, Zeroizing<[u8; KEY_LEN]>, [u8; SALT_LEN]), VaultError> {
    let salt = generate_salt();
    let key = derive_key(passphrase, &salt, kdf)?;
    let (envelope, header) = encrypt_with_key(&key, &salt, kdf, vault_id, updated_at, plaintext)?;
    Ok((envelope, header, key, salt))
}

pub fn parse_envelope(bytes: &[u8]) -> Result<(VaultEnvelopeHeader, &[u8], &[u8]), VaultError> {
    if bytes.len() < 8 {
        return Err(VaultError::InvalidFormat("Vault file is truncated".to_string()));
    }
    if &bytes[0..4] != MAGIC {
        return Err(VaultError::InvalidFormat(
            "Not a valid WSS Vault file (missing WSSV magic header)".to_string(),
        ));
    }
    let header_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if header_len == 0 || header_len > MAX_HEADER_LEN || bytes.len() < 8 + header_len + 16 {
        return Err(VaultError::InvalidFormat(
            "Invalid or truncated vault header".to_string(),
        ));
    }

    let prefix_aad = &bytes[0..8 + header_len];
    let header_json = &bytes[8..8 + header_len];
    let ciphertext = &bytes[8 + header_len..];

    let header: VaultEnvelopeHeader = serde_json::from_slice(header_json)
        .map_err(|e| VaultError::InvalidFormat(format!("Corrupted vault header JSON: {e}")))?;

    if header.version != FORMAT_VERSION {
        return Err(VaultError::InvalidFormat(format!(
            "Unsupported vault format version: {}",
            header.version
        )));
    }
    header.kdf.validate()?;

    Ok((header, prefix_aad, ciphertext))
}

pub fn decrypt_with_key(
    envelope_bytes: &[u8],
    key: &[u8; KEY_LEN],
) -> Result<(VaultEnvelopeHeader, Zeroizing<Vec<u8>>), VaultError> {
    let (header, prefix_aad, ciphertext) = parse_envelope(envelope_bytes)?;
    let nonce_bytes = header.decode_nonce()?;

    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(&nonce_bytes);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: prefix_aad,
            },
        )
        .map_err(|_| VaultError::DecryptionFailed)?;

    Ok((header, Zeroizing::new(plaintext)))
}

pub fn decrypt_with_passphrase(
    envelope_bytes: &[u8],
    passphrase: &str,
) -> Result<
    (
        VaultEnvelopeHeader,
        Zeroizing<[u8; KEY_LEN]>,
        [u8; SALT_LEN],
        Zeroizing<Vec<u8>>,
    ),
    VaultError,
> {
    let (header, prefix_aad, ciphertext) = parse_envelope(envelope_bytes)?;
    let salt = header.decode_salt()?;
    let nonce_bytes = header.decode_nonce()?;
    let key = derive_key(passphrase, &salt, &header.kdf)?;

    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let nonce = XNonce::from_slice(&nonce_bytes);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: prefix_aad,
            },
        )
        .map_err(|_| VaultError::DecryptionFailed)?;

    Ok((header, key, salt, Zeroizing::new(plaintext)))
}
