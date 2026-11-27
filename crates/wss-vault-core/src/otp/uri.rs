use url::Url;

use crate::error::VaultError;
use crate::otp::rfc::{decode_base32_secret, OtpAlgorithm, OtpConfig, OtpType};

pub fn parse_otpauth_uri(raw: &str) -> Result<OtpConfig, VaultError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|e| VaultError::Otp(format!("Invalid otpauth URI: {e}")))?;

    if parsed.scheme() != "otpauth" {
        return Err(VaultError::Otp(format!(
            "Expected otpauth:// scheme, found {}://",
            parsed.scheme()
        )));
    }

    let otp_type = match parsed.host_str().unwrap_or("").to_ascii_lowercase().as_str() {
        "totp" => OtpType::Totp,
        "hotp" => OtpType::Hotp,
        other => {
            return Err(VaultError::Otp(format!(
                "Unsupported otpauth type: {other}"
            )))
        }
    };

    let raw_label = parsed.path().trim_start_matches('/');
    let decoded_label = percent_decode(raw_label);

    let (label_issuer, account_name) = match decoded_label.split_once(':') {
        Some((iss, acc)) => (iss.trim().to_string(), acc.trim().to_string()),
        None => (String::new(), decoded_label.trim().to_string()),
    };

    let mut secret = String::new();
    let mut query_issuer = String::new();
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut counter: u64 = 0;

    for (k, v) in parsed.query_pairs() {
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = v.trim().to_ascii_uppercase(),
            "issuer" => query_issuer = v.trim().to_string(),
            "algorithm" => algorithm = OtpAlgorithm::from_uri_str(&v)?,
            "digits" => {
                digits = v
                    .parse::<u32>()
                    .map_err(|_| VaultError::Otp(format!("Invalid digits parameter: {v}")))?;
                if digits != 6 && digits != 8 {
                    return Err(VaultError::Otp(format!(
                        "Digits must be 6 or 8 (got {digits})"
                    )));
                }
            }
            "period" => {
                period = v
                    .parse::<u64>()
                    .map_err(|_| VaultError::Otp(format!("Invalid period parameter: {v}")))?;
                if period == 0 {
                    return Err(VaultError::Otp("Period must be greater than 0".to_string()));
                }
            }
            "counter" => {
                counter = v
                    .parse::<u64>()
                    .map_err(|_| VaultError::Otp(format!("Invalid counter parameter: {v}")))?;
            }
            _ => {}
        }
    }

    if secret.is_empty() {
        return Err(VaultError::Otp("otpauth URI missing secret parameter".to_string()));
    }
    // Validate base32 secret decodes cleanly
    let _ = decode_base32_secret(&secret)?;

    let issuer = if !query_issuer.is_empty() {
        query_issuer
    } else {
        label_issuer
    };

    Ok(OtpConfig {
        otp_type,
        issuer,
        account_name,
        secret: normalize_secret(&secret),
        algorithm,
        digits,
        period,
        counter,
    })
}

pub fn build_otpauth_uri(config: &OtpConfig) -> String {
    let kind = match config.otp_type {
        OtpType::Totp => "totp",
        OtpType::Hotp => "hotp",
    };

    let label = if !config.issuer.is_empty() && !config.account_name.is_empty() {
        format!(
            "{}:{}",
            percent_encode(&config.issuer),
            percent_encode(&config.account_name)
        )
    } else if !config.account_name.is_empty() {
        percent_encode(&config.account_name)
    } else if !config.issuer.is_empty() {
        percent_encode(&config.issuer)
    } else {
        "Account".to_string()
    };

    let mut params = Vec::new();
    params.push(format!("secret={}", normalize_secret(&config.secret)));
    if !config.issuer.is_empty() {
        params.push(format!("issuer={}", percent_encode(&config.issuer)));
    }
    params.push(format!("algorithm={}", config.algorithm.as_uri_str()));
    params.push(format!("digits={}", config.digits));
    match config.otp_type {
        OtpType::Totp => {
            let period = if config.period == 0 { 30 } else { config.period };
            params.push(format!("period={period}"));
        }
        OtpType::Hotp => {
            params.push(format!("counter={}", config.counter));
        }
    }

    format!("otpauth://{kind}/{label}?{}", params.join("&"))
}

pub fn normalize_secret(secret: &str) -> String {
    secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
