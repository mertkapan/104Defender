use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::analysis::{AnalysisJobStatus, AnalysisStageId, StageState};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogLevel {
    Info,
    Ok,
    Warn,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisProgressEvent {
    pub analysis_id: String,
    pub target_name: String,
    pub target_size: u64,
    pub sha256: Option<String>,
    pub progress_pct: u8,
    pub current_stage: AnalysisStageId,
    pub current_stage_label: String,
    pub stages: Vec<StageState>,
    pub status: AnalysisJobStatus,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisLogEvent {
    pub analysis_id: String,
    pub timestamp: DateTime<Utc>,
    pub level: LogLevel,
    pub message: String,
}
