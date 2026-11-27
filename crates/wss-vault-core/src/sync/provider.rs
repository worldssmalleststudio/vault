use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::VaultError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionTestResult {
    pub reachable: bool,
    pub remote_exists: bool,
    pub remote_size_bytes: Option<u64>,
    pub etag: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct RemoteVaultData {
    pub bytes: Vec<u8>,
    pub etag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushOutcome {
    Pushed { etag: Option<String> },
    PreconditionFailed,
}

#[async_trait]
pub trait SyncProvider: Send + Sync {
    async fn test_connection(&self) -> Result<ConnectionTestResult, VaultError>;
    async fn pull_remote_bytes(&self) -> Result<Option<RemoteVaultData>, VaultError>;
    async fn push_remote_bytes(
        &self,
        bytes: &[u8],
        expected_etag: Option<&str>,
    ) -> Result<PushOutcome, VaultError>;
}
