use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, ETAG, IF_MATCH};
use reqwest::{Client, Method, StatusCode};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::error::VaultError;
use crate::sync::config::S3SyncConfig;
use crate::sync::folder::human_size;
use crate::sync::provider::{ConnectionTestResult, PushOutcome, RemoteVaultData, SyncProvider};

type HmacSha256 = Hmac<Sha256>;

const S3_SERVICE: &str = "s3";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSigV4Headers {
    pub authorization: String,
    pub amz_date: String,
    pub content_sha256: String,
    pub host: String,
    pub canonical_request: String,
    pub string_to_sign: String,
}

pub struct S3SyncProvider {
    client: Client,
    config: S3SyncConfig,
}

impl Drop for S3SyncProvider {
    fn drop(&mut self) {
        self.config.zeroize();
    }
}

impl S3SyncProvider {
    pub fn new(config: &S3SyncConfig) -> Result<Self, VaultError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(12))
            .user_agent("WSS-Vault/0.1 (BYOC-S3-SigV4)")
            .build()
            .map_err(|e| VaultError::Sync(format!("Failed to initialize HTTP client: {e}")))?;

        Ok(Self {
            client,
            config: config.clone(),
        })
    }

    pub fn build_object_url(&self) -> Result<Url, VaultError> {
        build_s3_object_url(
            &self.config.endpoint_url,
            &self.config.bucket,
            &self.config.object_key,
            self.config.force_path_style,
        )
    }

    async fn send_signed(
        &self,
        method: Method,
        url: &Url,
        body: &[u8],
        extra_headers: &[(&str, &str)],
    ) -> Result<reqwest::Response, VaultError> {
        let now = Utc::now();
        let signed = sign_s3_request_at(
            method.as_str(),
            url,
            &self.config.region,
            &self.config.access_key_id,
            &self.config.secret_access_key,
            body,
            extra_headers,
            now,
        )?;

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_str(&signed.amz_date)
                .map_err(|e| VaultError::Sync(format!("Invalid x-amz-date header: {e}")))?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_str(&signed.content_sha256)
                .map_err(|e| VaultError::Sync(format!("Invalid payload hash header: {e}")))?,
        );
        headers.insert(
            reqwest::header::AUTHORIZATION,
            HeaderValue::from_str(&signed.authorization)
                .map_err(|e| VaultError::Sync(format!("Invalid Authorization header: {e}")))?,
        );
        for &(k, v) in extra_headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| VaultError::Sync(format!("Invalid header name {k}: {e}")))?;
            let val = HeaderValue::from_str(v)
                .map_err(|e| VaultError::Sync(format!("Invalid header value for {k}: {e}")))?;
            headers.insert(name, val);
        }

        let mut req = self.client.request(method, url.clone()).headers(headers);
        if !body.is_empty() {
            req = req.body(body.to_vec());
        }

        req.send()
            .await
            .map_err(|e| VaultError::Sync(format!("S3 network error: {e}")))
    }
}

#[async_trait]
impl SyncProvider for S3SyncProvider {
    async fn test_connection(&self) -> Result<ConnectionTestResult, VaultError> {
        let url = self.build_object_url()?;
        let resp = self.send_signed(Method::HEAD, &url, &[], &[]).await?;
        let status = resp.status();

        if status.is_success() {
            let size = resp
                .headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            let etag = extract_etag(resp.headers());
            let msg = match size {
                Some(sz) => format!("Connected · Remote vault found ({})", human_size(sz)),
                None => "Connected · Remote vault found".to_string(),
            };
            Ok(ConnectionTestResult {
                reachable: true,
                remote_exists: true,
                remote_size_bytes: size,
                etag,
                message: msg,
            })
        } else if status == StatusCode::NOT_FOUND {
            Ok(ConnectionTestResult {
                reachable: true,
                remote_exists: false,
                remote_size_bytes: None,
                etag: None,
                message: "Connected · Ready to initialize remote vault".to_string(),
            })
        } else if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            Err(VaultError::Sync(format!(
                "S3 authentication failed (HTTP {}). Verify Access Key, Secret Key, Region, and Bucket permissions.",
                status.as_u16()
            )))
        } else {
            Err(VaultError::Sync(format!(
                "S3 endpoint returned HTTP {}",
                status.as_u16()
            )))
        }
    }

    async fn pull_remote_bytes(&self) -> Result<Option<RemoteVaultData>, VaultError> {
        let url = self.build_object_url()?;
        let resp = self.send_signed(Method::GET, &url, &[], &[]).await?;
        let status = resp.status();

        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(VaultError::Sync(format!(
                "S3 authentication failed while pulling remote vault (HTTP {}).",
                status.as_u16()
            )));
        }
        if !status.is_success() {
            return Err(VaultError::Sync(format!(
                "S3 GET failed with HTTP {}",
                status.as_u16()
            )));
        }

        let etag = extract_etag(resp.headers());
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| VaultError::Sync(format!("Failed to read S3 response body: {e}")))?
            .to_vec();

        Ok(Some(RemoteVaultData { bytes, etag }))
    }

    async fn push_remote_bytes(
        &self,
        bytes: &[u8],
        expected_etag: Option<&str>,
    ) -> Result<PushOutcome, VaultError> {
        let url = self.build_object_url()?;
        let mut extra: Vec<(&str, &str)> = vec![(CONTENT_TYPE.as_str(), "application/octet-stream")];
        if let Some(etag) = expected_etag {
            if !etag.is_empty() {
                extra.push((IF_MATCH.as_str(), etag));
            }
        }

        let resp = self.send_signed(Method::PUT, &url, bytes, &extra).await?;
        let status = resp.status();

        if status == StatusCode::PRECONDITION_FAILED {
            return Ok(PushOutcome::PreconditionFailed);
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(VaultError::Sync(format!(
                "S3 authentication failed while pushing remote vault (HTTP {}).",
                status.as_u16()
            )));
        }
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            let snippet: String = err_body.chars().take(180).collect();
            return Err(VaultError::Sync(format!(
                "S3 PUT failed with HTTP {}{}",
                status.as_u16(),
                if snippet.is_empty() {
                    String::new()
                } else {
                    format!(": {snippet}")
                }
            )));
        }

        let etag = extract_etag(resp.headers());
        Ok(PushOutcome::Pushed { etag })
    }
}

pub fn build_s3_object_url(
    endpoint_url: &str,
    bucket: &str,
    object_key: &str,
    force_path_style: bool,
) -> Result<Url, VaultError> {
    let mut url = Url::parse(endpoint_url.trim())
        .map_err(|e| VaultError::Validation(format!("Invalid S3 endpoint URL: {e}")))?;
    let clean_bucket = bucket.trim().trim_matches('/');
    let clean_key = object_key.trim().trim_start_matches('/');

    if clean_bucket.is_empty() {
        return Err(VaultError::Validation(
            "S3 bucket cannot be empty.".to_string(),
        ));
    }
    if clean_key.is_empty() {
        return Err(VaultError::Validation(
            "S3 object key cannot be empty.".to_string(),
        ));
    }

    if force_path_style {
        let base_path = url.path().trim_end_matches('/');
        let encoded_bucket = aws_uri_encode(clean_bucket, true);
        let encoded_key = aws_uri_encode(clean_key, false);
        let full_path = if base_path.is_empty() || base_path == "/" {
            format!("/{encoded_bucket}/{encoded_key}")
        } else {
            format!("{base_path}/{encoded_bucket}/{encoded_key}")
        };
        url.set_path(&full_path);
    } else {
        let host = url
            .host_str()
            .ok_or_else(|| VaultError::Validation("S3 endpoint URL has no host.".to_string()))?
            .to_string();
        let new_host = format!("{clean_bucket}.{host}");
        url.set_host(Some(&new_host))
            .map_err(|e| VaultError::Validation(format!("Invalid virtual-hosted S3 host: {e}")))?;
        let encoded_key = aws_uri_encode(clean_key, false);
        url.set_path(&format!("/{encoded_key}"));
    }

    Ok(url)
}

/// Pure-Rust AWS Signature Version 4 (SigV4) request signer with full SHA-256 payload hashing.
#[allow(clippy::too_many_arguments)]
pub fn sign_s3_request_at(
    method: &str,
    url: &Url,
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    payload: &[u8],
    extra_headers: &[(&str, &str)],
    timestamp: DateTime<Utc>,
) -> Result<SignedSigV4Headers, VaultError> {
    let host_only = url
        .host_str()
        .ok_or_else(|| VaultError::Validation("URL missing host".to_string()))?;
    let host = match url.port() {
        Some(port) => format!("{host_only}:{port}"),
        None => host_only.to_string(),
    };

    let amz_date = timestamp.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = timestamp.format("%Y%m%d").to_string();
    let content_sha256 = sha256_hex(payload);

    // Canonical URI: preserve existing percent-encoding by decoding path segments first, then AWS-encoding.
    let canonical_uri = build_canonical_uri(url.path());
    let canonical_query = build_canonical_query(url);

    let mut header_map: BTreeMap<String, String> = BTreeMap::new();
    header_map.insert("host".to_string(), host.clone());
    header_map.insert("x-amz-content-sha256".to_string(), content_sha256.clone());
    header_map.insert("x-amz-date".to_string(), amz_date.clone());

    for &(k, v) in extra_headers {
        let key = k.trim().to_ascii_lowercase();
        let val = normalize_header_value(v);
        header_map.insert(key, val);
    }

    let mut canonical_headers = String::new();
    let mut signed_header_names: Vec<&str> = Vec::with_capacity(header_map.len());
    for (k, v) in &header_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_header_names.push(k.as_str());
    }
    let signed_headers = signed_header_names.join(";");

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        content_sha256
    );

    let credential_scope = format!("{date_stamp}/{region}/{S3_SERVICE}/aws4_request");
    let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}"
    );

    let signing_key = derive_sigv4_signing_key(secret_access_key, &date_stamp, region, S3_SERVICE)?;
    let signature_bytes = hmac_sha256(signing_key.as_ref(), string_to_sign.as_bytes())?;
    let signature = hex_lower(&signature_bytes);

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    Ok(SignedSigV4Headers {
        authorization,
        amz_date,
        content_sha256,
        host,
        canonical_request,
        string_to_sign,
    })
}

fn derive_sigv4_signing_key(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut k_secret = Zeroizing::new(Vec::with_capacity(4 + secret_access_key.len()));
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret_access_key.as_bytes());

    let k_date = Zeroizing::new(hmac_sha256(&k_secret, date_stamp.as_bytes())?);
    let k_region = Zeroizing::new(hmac_sha256(k_date.as_ref(), region.as_bytes())?);
    let k_service = Zeroizing::new(hmac_sha256(k_region.as_ref(), service.as_bytes())?);
    let k_signing = Zeroizing::new(hmac_sha256(k_service.as_ref(), b"aws4_request")?);
    Ok(k_signing)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], VaultError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| VaultError::Crypto(format!("HMAC-SHA256 init error: {e}")))?;
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    Ok(arr)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_lower(&digest)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let is_unreserved = b.is_ascii_alphanumeric()
            || b == b'-'
            || b == b'_'
            || b == b'.'
            || b == b'~'
            || (!encode_slash && b == b'/');
        if is_unreserved {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn build_canonical_uri(raw_path: &str) -> String {
    if raw_path.is_empty() {
        return "/".to_string();
    }
    let decoded = percent_decode(raw_path);
    let encoded = aws_uri_encode(&decoded, false);
    if encoded.starts_with('/') {
        encoded
    } else {
        format!("/{encoded}")
    }
}

fn build_canonical_query(url: &Url) -> String {
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (aws_uri_encode(&k, true), aws_uri_encode(&v, true)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_header_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    let mut prev_space = false;
    for ch in val.trim().chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn extract_etag(headers: &HeaderMap) -> Option<String> {
    headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}
