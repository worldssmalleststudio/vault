use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE, ETAG, IF_MATCH};
use reqwest::{Client, Method, StatusCode};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::error::VaultError;
use crate::sync::config::{WebDavAuthMode, WebDavSyncConfig};
use crate::sync::folder::human_size;
use crate::sync::provider::{ConnectionTestResult, PushOutcome, RemoteVaultData, SyncProvider};

pub struct WebDavSyncProvider {
    client: Client,
    config: WebDavSyncConfig,
}

impl Drop for WebDavSyncProvider {
    fn drop(&mut self) {
        self.config.zeroize();
    }
}

impl WebDavSyncProvider {
    pub fn new(config: &WebDavSyncConfig) -> Result<Self, VaultError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(12))
            .user_agent("WSS-Vault/0.1 (BYOC-WebDAV)")
            .build()
            .map_err(|e| VaultError::Sync(format!("Failed to initialize HTTP client: {e}")))?;
        Ok(Self {
            client,
            config: config.clone(),
        })
    }

    fn auth_header_value(&self) -> Result<HeaderValue, VaultError> {
        let raw = Zeroizing::new(match self.config.auth_mode {
            WebDavAuthMode::Basic => {
                let creds = Zeroizing::new(format!(
                    "{}:{}",
                    self.config.username, self.config.password
                ));
                format!("Basic {}", B64.encode(creds.as_bytes()))
            }
            WebDavAuthMode::Bearer => format!("Bearer {}", self.config.password.trim()),
        });
        HeaderValue::from_str(&raw)
            .map_err(|e| VaultError::Validation(format!("Invalid WebDAV credentials format: {e}")))
    }

    fn parent_collection_url(&self) -> Option<String> {
        let mut parsed = Url::parse(self.config.url.trim()).ok()?;
        let path = parsed.path().to_string();
        if let Some(pos) = path.rfind('/') {
            let parent = if pos == 0 { "/" } else { &path[..=pos] };
            parsed.set_path(parent);
            Some(parsed.to_string())
        } else {
            None
        }
    }
}

#[async_trait]
impl SyncProvider for WebDavSyncProvider {
    async fn test_connection(&self) -> Result<ConnectionTestResult, VaultError> {
        let auth = self.auth_header_value()?;
        let resp = self
            .client
            .request(Method::HEAD, self.config.url.trim())
            .header(AUTHORIZATION, auth.clone())
            .send()
            .await
            .map_err(|e| VaultError::Sync(format!("WebDAV network error: {e}")))?;

        let status = resp.status();
        if status.is_success() {
            let size = resp
                .headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            let etag = extract_etag(resp.headers());
            let message = match size {
                Some(sz) => format!("Connected · Remote vault found ({})", human_size(sz)),
                None => "Connected · Remote vault found".to_string(),
            };
            return Ok(ConnectionTestResult {
                reachable: true,
                remote_exists: true,
                remote_size_bytes: size,
                etag,
                message,
            });
        }

        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(VaultError::Sync(format!(
                "WebDAV authentication failed (HTTP {}). Check username and password/token.",
                status.as_u16()
            )));
        }

        if status == StatusCode::NOT_FOUND {
            // Confirm server reachability & credentials against the parent directory using OPTIONS
            if let Some(parent_url) = self.parent_collection_url() {
                let opt_resp = self
                    .client
                    .request(Method::OPTIONS, &parent_url)
                    .header(AUTHORIZATION, auth)
                    .send()
                    .await
                    .map_err(|e| VaultError::Sync(format!("WebDAV OPTIONS error: {e}")))?;
                let opt_status = opt_resp.status();
                if opt_status == StatusCode::UNAUTHORIZED || opt_status == StatusCode::FORBIDDEN {
                    return Err(VaultError::Sync(format!(
                        "WebDAV authentication failed (HTTP {}).",
                        opt_status.as_u16()
                    )));
                }
                if opt_status == StatusCode::NOT_FOUND {
                    return Err(VaultError::Sync(
                        "Parent WebDAV folder does not exist (HTTP 404). Create the folder on your server first."
                            .to_string(),
                    ));
                }
            }
            return Ok(ConnectionTestResult {
                reachable: true,
                remote_exists: false,
                remote_size_bytes: None,
                etag: None,
                message: "Connected · Ready to initialize remote vault".to_string(),
            });
        }

        Err(VaultError::Sync(format!(
            "WebDAV server returned HTTP {}",
            status.as_u16()
        )))
    }

    async fn pull_remote_bytes(&self) -> Result<Option<RemoteVaultData>, VaultError> {
        let auth = self.auth_header_value()?;
        let resp = self
            .client
            .request(Method::GET, self.config.url.trim())
            .header(AUTHORIZATION, auth)
            .send()
            .await
            .map_err(|e| VaultError::Sync(format!("WebDAV network error: {e}")))?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(VaultError::Sync(format!(
                "WebDAV authentication failed while pulling remote vault (HTTP {}).",
                status.as_u16()
            )));
        }
        if !status.is_success() {
            return Err(VaultError::Sync(format!(
                "WebDAV GET failed with HTTP {}",
                status.as_u16()
            )));
        }

        let etag = extract_etag(resp.headers());
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| VaultError::Sync(format!("Failed to read WebDAV response body: {e}")))?
            .to_vec();

        Ok(Some(RemoteVaultData { bytes, etag }))
    }

    async fn push_remote_bytes(
        &self,
        bytes: &[u8],
        expected_etag: Option<&str>,
    ) -> Result<PushOutcome, VaultError> {
        let auth = self.auth_header_value()?;
        let mut req = self
            .client
            .request(Method::PUT, self.config.url.trim())
            .header(AUTHORIZATION, auth)
            .header(CONTENT_TYPE, "application/octet-stream");

        if let Some(etag) = expected_etag {
            if !etag.is_empty() {
                req = req.header(IF_MATCH, etag);
            }
        }

        let resp = req
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|e| VaultError::Sync(format!("WebDAV network error: {e}")))?;

        let status = resp.status();
        if status == StatusCode::PRECONDITION_FAILED {
            return Ok(PushOutcome::PreconditionFailed);
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(VaultError::Sync(format!(
                "WebDAV authentication failed while pushing remote vault (HTTP {}).",
                status.as_u16()
            )));
        }
        if !status.is_success() {
            return Err(VaultError::Sync(format!(
                "WebDAV PUT failed with HTTP {}",
                status.as_u16()
            )));
        }

        let etag = extract_etag(resp.headers());
        Ok(PushOutcome::Pushed { etag })
    }
}

fn extract_etag(headers: &HeaderMap) -> Option<String> {
    headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}
