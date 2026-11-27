pub mod migration;
pub mod qr;
pub mod rfc;
pub mod uri;

use crate::error::VaultError;
use crate::otp::migration::parse_google_auth_migration_uri;
use crate::otp::rfc::OtpConfig;
use crate::otp::uri::parse_otpauth_uri;

#[derive(Debug, Clone)]
pub struct ParsedQrOtpResult {
    pub raw_payloads: Vec<String>,
    pub accounts: Vec<OtpConfig>,
}

/// Parses either a single `otpauth://` URI or a Google Authenticator `otpauth-migration://` URI.
pub fn parse_any_otp_payload(raw: &str) -> Result<Vec<OtpConfig>, VaultError> {
    let trimmed = raw.trim();
    if trimmed.starts_with("otpauth-migration://") {
        parse_google_auth_migration_uri(trimmed)
    } else if trimmed.starts_with("otpauth://") {
        Ok(vec![parse_otpauth_uri(trimmed)?])
    } else {
        Err(VaultError::Otp(
            "Input must be an `otpauth://` or Google Authenticator `otpauth-migration://` URI."
                .to_string(),
        ))
    }
}

/// Filters decoded QR strings into parsed OTP accounts.
pub fn extract_otps_from_qr_payloads(
    raw_payloads: Vec<String>,
) -> Result<ParsedQrOtpResult, VaultError> {
    let mut accounts = Vec::new();
    for payload in &raw_payloads {
        if let Ok(mut parsed) = parse_any_otp_payload(payload) {
            accounts.append(&mut parsed);
        }
    }
    if accounts.is_empty() {
        return Err(VaultError::Qr(
            "QR code decoded, but it did not contain an `otpauth://` or Google Authenticator migration URI."
                .to_string(),
        ));
    }
    Ok(ParsedQrOtpResult {
        raw_payloads,
        accounts,
    })
}
