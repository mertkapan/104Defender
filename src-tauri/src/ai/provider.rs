use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderConnectionState {
    CliNotInstalled,
    AuthRequired,
    Connected,
    AuthExpired,
    RateLimited,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityQuotaBucket {
    pub id: String,
    pub name: String,
    pub window: String,
    pub remaining_pct: u8,
    pub reset_time: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityQuotaGroup {
    pub name: String,
    pub description: Option<String>,
    pub buckets: Vec<AntigravityQuotaBucket>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityModelOption {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderStatusReport {
    pub provider: String,
    pub state: ProviderConnectionState,
    pub message: String,
    pub cli_path: Option<String>,
    pub cli_version: Option<String>,
    pub available_models: Vec<AntigravityModelOption>,
    pub quota_groups: Vec<AntigravityQuotaGroup>,
}

#[derive(Debug, Error)]
pub enum AiProviderError {
    #[error("Antigravity CLI is not installed on this system")]
    NotInstalled,
    #[error("Authentication required: {0}")]
    AuthRequired(String),
    #[error("Authentication session expired: {0}")]
    AuthExpired(String),
    #[error("AI provider rate limit or quota exceeded: {0}")]
    RateLimited(String),
    #[error("AI provider timed out after {0}s")]
    Timeout(u64),
    #[error("AI investigation cancelled by user")]
    Cancelled,
    #[error("AI provider returned invalid structured output: {0}")]
    InvalidOutput(String),
    #[error("AI provider unavailable: {0}")]
    Unavailable(String),
}
