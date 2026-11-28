use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::VaultError;

pub const SALT_LEN: usize = 32;
pub const KEY_LEN: usize = 32;

/// Production Argon2id parameters: 64 MiB memory, 3 iterations, 4 lanes, 32-byte key.
pub const PROD_M_COST_KIB: u32 = 65_536;
pub const PROD_T_COST: u32 = 3;
pub const PROD_P_COST: u32 = 4;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub algorithm: String,
    pub version: u32,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub output_len: usize,
}

impl KdfParams {
    pub fn production() -> Self {
        Self {
            algorithm: "argon2id".to_string(),
            version: 0x13,
            m_cost: PROD_M_COST_KIB,
            t_cost: PROD_T_COST,
            p_cost: PROD_P_COST,
            output_len: KEY_LEN,
        }
    }

    /// Fast interactive Argon2id parameters for in-memory Quick PIN wrapping only
    /// (32 MiB memory, 2 iterations, 2 lanes — ~150ms, strictly RAM-only, 3-attempt cap).
    pub fn quick_pin() -> Self {
        Self {
            algorithm: "argon2id".to_string(),
            version: 0x13,
            m_cost: 32_768,
            t_cost: 2,
            p_cost: 2,
            output_len: KEY_LEN,
        }
    }

    #[cfg(test)]
    pub fn fast_for_tests() -> Self {
        Self {
            algorithm: "argon2id".to_string(),
            version: 0x13,
            m_cost: 4096,
            t_cost: 1,
            p_cost: 1,
            output_len: KEY_LEN,
        }
    }

    pub fn validate(&self) -> Result<(), VaultError> {
        if self.algorithm != "argon2id" {
            return Err(VaultError::InvalidFormat(format!(
                "Unsupported KDF algorithm: {}",
                self.algorithm
            )));
        }
        if self.version != 0x13 {
            return Err(VaultError::InvalidFormat(format!(
                "Unsupported Argon2 version: {}",
                self.version
            )));
        }
        if self.output_len != KEY_LEN {
            return Err(VaultError::InvalidFormat(format!(
                "Unsupported key length: {}",
                self.output_len
            )));
        }
        if self.m_cost < 1024 || self.t_cost < 1 || self.p_cost < 1 {
            return Err(VaultError::InvalidFormat(
                "KDF parameters below minimum safety floor".to_string(),
            ));
        }
        Ok(())
    }
}

pub fn generate_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn derive_key(
    passphrase: &str,
    salt: &[u8],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    params.validate()?;
    if salt.len() < 16 {
        return Err(VaultError::InvalidFormat(
            "KDF salt must be at least 16 bytes".to_string(),
        ));
    }

    let argon_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|e| VaultError::Crypto(format!("Invalid Argon2id params: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| VaultError::Crypto(format!("Argon2id derivation failed: {e}")))?;

    Ok(key)
}
