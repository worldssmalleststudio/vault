use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use url::Url;

use crate::error::VaultError;
use crate::otp::rfc::{encode_base32_secret, OtpAlgorithm, OtpConfig, OtpType};

/// Pure-Rust decoder for Google Authenticator `otpauth-migration://offline?data=...` URIs.
/// Parses the `MigrationPayload` protobuf wire format without external protobuf codegen.
pub fn parse_google_auth_migration_uri(raw: &str) -> Result<Vec<OtpConfig>, VaultError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|e| VaultError::Otp(format!("Invalid migration URI: {e}")))?;

    if parsed.scheme() != "otpauth-migration" {
        return Err(VaultError::Otp(format!(
            "Expected otpauth-migration:// scheme, got {}://",
            parsed.scheme()
        )));
    }

    let data_param = parsed
        .query_pairs()
        .find(|(k, _)| k == "data")
        .map(|(_, v)| v.into_owned())
        .ok_or_else(|| {
            VaultError::Otp("Migration URI is missing the 'data' query parameter".to_string())
        })?;

    // Some scanners turn '+' into spaces in query strings
    let normalized = data_param.replace(' ', "+");
    let payload_bytes = decode_flexible_base64(&normalized)?;
    decode_migration_payload(&payload_bytes)
}

fn decode_flexible_base64(input: &str) -> Result<Vec<u8>, VaultError> {
    let cleaned = input.trim();
    STANDARD
        .decode(cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(cleaned.trim_end_matches('=')))
        .or_else(|_| URL_SAFE.decode(cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(cleaned.trim_end_matches('=')))
        .map_err(|e| VaultError::Otp(format!("Invalid Base64 migration payload: {e}")))
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, VaultError> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let byte = buf[*pos];
        *pos += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 64 {
            return Err(VaultError::Otp("Protobuf varint overflow".to_string()));
        }
    }
    Err(VaultError::Otp(
        "Unexpected EOF while reading protobuf varint".to_string(),
    ))
}

fn read_length_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], VaultError> {
    let len = read_varint(buf, pos)? as usize;
    if *pos + len > buf.len() {
        return Err(VaultError::Otp(
            "Protobuf length-delimited field exceeds buffer".to_string(),
        ));
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Result<(), VaultError> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, pos)?;
            Ok(())
        }
        1 => {
            if *pos + 8 > buf.len() {
                return Err(VaultError::Otp("Unexpected EOF skipping 64-bit field".to_string()));
            }
            *pos += 8;
            Ok(())
        }
        2 => {
            let _ = read_length_delimited(buf, pos)?;
            Ok(())
        }
        5 => {
            if *pos + 4 > buf.len() {
                return Err(VaultError::Otp("Unexpected EOF skipping 32-bit field".to_string()));
            }
            *pos += 4;
            Ok(())
        }
        other => Err(VaultError::Otp(format!(
            "Unsupported protobuf wire type: {other}"
        ))),
    }
}

pub fn decode_migration_payload(buf: &[u8]) -> Result<Vec<OtpConfig>, VaultError> {
    let mut pos = 0;
    let mut results = Vec::new();

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;

        if field_number == 1 && wire_type == 2 {
            let entry_bytes = read_length_delimited(buf, &mut pos)?;
            let otp = decode_otp_parameters(entry_bytes)?;
            results.push(otp);
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    if results.is_empty() {
        return Err(VaultError::Otp(
            "No OTP accounts found in Google Authenticator migration payload".to_string(),
        ));
    }

    Ok(results)
}

fn decode_otp_parameters(buf: &[u8]) -> Result<OtpConfig, VaultError> {
    let mut pos = 0;
    let mut secret_bytes: Vec<u8> = Vec::new();
    let mut name = String::new();
    let mut issuer = String::new();
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits: u32 = 6;
    let mut otp_type = OtpType::Totp;
    let mut counter: u64 = 0;

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;

        match (field_number, wire_type) {
            (1, 2) => {
                secret_bytes = read_length_delimited(buf, &mut pos)?.to_vec();
            }
            (2, 2) => {
                let raw = read_length_delimited(buf, &mut pos)?;
                name = String::from_utf8_lossy(raw).into_owned();
            }
            (3, 2) => {
                let raw = read_length_delimited(buf, &mut pos)?;
                issuer = String::from_utf8_lossy(raw).into_owned();
            }
            (4, 0) => {
                let v = read_varint(buf, &mut pos)?;
                algorithm = match v {
                    0 | 1 => OtpAlgorithm::Sha1,
                    2 => OtpAlgorithm::Sha256,
                    3 => OtpAlgorithm::Sha512,
                    other => {
                        return Err(VaultError::Otp(format!(
                            "Unsupported migration algorithm enum: {other}"
                        )))
                    }
                };
            }
            (5, 0) => {
                let v = read_varint(buf, &mut pos)?;
                digits = match v {
                    0 | 1 => 6,
                    2 => 8,
                    other => {
                        return Err(VaultError::Otp(format!(
                            "Unsupported migration digits enum: {other}"
                        )))
                    }
                };
            }
            (6, 0) => {
                let v = read_varint(buf, &mut pos)?;
                otp_type = match v {
                    0 | 2 => OtpType::Totp,
                    1 => OtpType::Hotp,
                    other => {
                        return Err(VaultError::Otp(format!(
                            "Unsupported migration OTP type enum: {other}"
                        )))
                    }
                };
            }
            (7, 0) => {
                counter = read_varint(buf, &mut pos)?;
            }
            _ => {
                skip_field(buf, &mut pos, wire_type)?;
            }
        }
    }

    if secret_bytes.is_empty() {
        return Err(VaultError::Otp(
            "Migration entry missing secret bytes".to_string(),
        ));
    }

    // Google Authenticator sometimes encodes "Issuer:account" in `name` with empty `issuer`
    let (final_issuer, final_account) = if issuer.is_empty() {
        match name.split_once(':') {
            Some((iss, acc)) => (iss.trim().to_string(), acc.trim().to_string()),
            None => (String::new(), name.trim().to_string()),
        }
    } else {
        let cleaned_account = name
            .strip_prefix(&format!("{issuer}:"))
            .unwrap_or(&name)
            .trim()
            .to_string();
        (issuer.trim().to_string(), cleaned_account)
    };

    Ok(OtpConfig {
        otp_type,
        issuer: final_issuer,
        account_name: final_account,
        secret: encode_base32_secret(&secret_bytes),
        algorithm,
        digits,
        period: 30,
        counter,
    })
}
