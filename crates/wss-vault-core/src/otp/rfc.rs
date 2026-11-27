use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::VaultError;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OtpType {
    Totp,
    Hotp,
}

impl Default for OtpType {
    fn default() -> Self {
        Self::Totp
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Default for OtpAlgorithm {
    fn default() -> Self {
        Self::Sha1
    }
}

impl OtpAlgorithm {
    pub fn as_uri_str(&self) -> &'static str {
        match self {
            OtpAlgorithm::Sha1 => "SHA1",
            OtpAlgorithm::Sha256 => "SHA256",
            OtpAlgorithm::Sha512 => "SHA512",
        }
    }

    pub fn from_uri_str(s: &str) -> Result<Self, VaultError> {
        match s.trim().to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" | "" => Ok(OtpAlgorithm::Sha1),
            "SHA256" | "SHA-256" => Ok(OtpAlgorithm::Sha256),
            "SHA512" | "SHA-512" => Ok(OtpAlgorithm::Sha512),
            other => Err(VaultError::Otp(format!("Unsupported OTP algorithm: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct OtpConfig {
    #[zeroize(skip)]
    #[serde(default)]
    pub otp_type: OtpType,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub account_name: String,
    pub secret: String,
    #[zeroize(skip)]
    #[serde(default)]
    pub algorithm: OtpAlgorithm,
    #[zeroize(skip)]
    #[serde(default = "default_digits")]
    pub digits: u32,
    #[zeroize(skip)]
    #[serde(default = "default_period")]
    pub period: u64,
    #[zeroize(skip)]
    #[serde(default)]
    pub counter: u64,
}

fn default_digits() -> u32 {
    6
}

fn default_period() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveOtpCode {
    pub code: String,
    pub next_code: String,
    pub remaining_seconds: u64,
    pub period: u64,
    pub otp_type: OtpType,
    pub counter: u64,
}

/// Decodes Base32 secrets tolerantly: strips whitespace, hyphens, trailing `=`,
/// and accepts lowercase or uppercase input.
pub fn decode_base32_secret(input: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if cleaned.is_empty() {
        return Err(VaultError::Otp("OTP secret cannot be empty".to_string()));
    }

    let decoded = BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|e| VaultError::Otp(format!("Invalid Base32 OTP secret: {e}")))?;

    Ok(Zeroizing::new(decoded))
}

pub fn encode_base32_secret(raw: &[u8]) -> String {
    BASE32_NOPAD.encode(raw)
}

fn validate_digits(digits: u32) -> Result<u32, VaultError> {
    if digits != 6 && digits != 8 {
        return Err(VaultError::Otp(format!(
            "OTP digits must be 6 or 8 (got {digits})"
        )));
    }
    Ok(digits)
}

fn dynamic_truncate(hmac_bytes: &[u8], digits: u32) -> String {
    let offset = (hmac_bytes[hmac_bytes.len() - 1] & 0x0f) as usize;
    let binary = (((hmac_bytes[offset] & 0x7f) as u32) << 24)
        | ((hmac_bytes[offset + 1] as u32) << 16)
        | ((hmac_bytes[offset + 2] as u32) << 8)
        | (hmac_bytes[offset + 3] as u32);
    let modulo = 10_u32.pow(digits);
    let code = binary % modulo;
    format!("{:0width$}", code, width = digits as usize)
}

/// RFC 4226 HOTP generation.
pub fn generate_hotp(
    secret: &[u8],
    counter: u64,
    algorithm: OtpAlgorithm,
    digits: u32,
) -> Result<String, VaultError> {
    let digits = validate_digits(digits)?;
    let counter_bytes = counter.to_be_bytes();

    let digest: Vec<u8> = match algorithm {
        OtpAlgorithm::Sha1 => {
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret)
                .map_err(|e| VaultError::Otp(format!("HMAC-SHA1 init error: {e}")))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        OtpAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret)
                .map_err(|e| VaultError::Otp(format!("HMAC-SHA256 init error: {e}")))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        OtpAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(secret)
                .map_err(|e| VaultError::Otp(format!("HMAC-SHA512 init error: {e}")))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
    };

    Ok(dynamic_truncate(&digest, digits))
}

/// RFC 6238 TOTP generation at an explicit Unix timestamp (seconds).
pub fn generate_totp_at(
    secret: &[u8],
    unix_time: u64,
    period: u64,
    algorithm: OtpAlgorithm,
    digits: u32,
) -> Result<String, VaultError> {
    if period == 0 {
        return Err(VaultError::Otp("TOTP period must be greater than 0".to_string()));
    }
    let step = unix_time / period;
    generate_hotp(secret, step, algorithm, digits)
}

pub fn generate_live_otp(config: &OtpConfig, unix_time: Option<u64>) -> Result<LiveOtpCode, VaultError> {
    let secret = decode_base32_secret(&config.secret)?;
    let now = match unix_time {
        Some(t) => t,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| VaultError::Otp(format!("System clock error: {e}")))?
            .as_secs(),
    };

    match config.otp_type {
        OtpType::Totp => {
            let period = if config.period == 0 { 30 } else { config.period };
            let code = generate_totp_at(&secret, now, period, config.algorithm, config.digits)?;
            let next_code = generate_totp_at(
                &secret,
                now.saturating_add(period),
                period,
                config.algorithm,
                config.digits,
            )?;
            let remaining_seconds = period - (now % period);
            Ok(LiveOtpCode {
                code,
                next_code,
                remaining_seconds,
                period,
                otp_type: OtpType::Totp,
                counter: now / period,
            })
        }
        OtpType::Hotp => {
            let code = generate_hotp(&secret, config.counter, config.algorithm, config.digits)?;
            let next_code = generate_hotp(
                &secret,
                config.counter.saturating_add(1),
                config.algorithm,
                config.digits,
            )?;
            Ok(LiveOtpCode {
                code,
                next_code,
                remaining_seconds: 0,
                period: 0,
                otp_type: OtpType::Hotp,
                counter: config.counter,
            })
        }
    }
}
