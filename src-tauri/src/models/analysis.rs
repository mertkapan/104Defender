use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisTargetKind {
    File,
    Folder,
    Url,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartFileAnalysisRequest {
    pub file_path: String,
    pub archive_password: Option<String>,
    pub deep_analysis: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartFolderAnalysisRequest {
    pub folder_path: String,
    pub deep_analysis: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartUrlAnalysisRequest {
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilePreviewInfo {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub extension: String,
    pub detected_type: String,
    pub is_directory: bool,
    pub item_count: Option<usize>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisStageId {
    FileIdentification,
    StaticAnalysis,
    ThreatIntelligence,
    BehaviorAnalysis,
    EvidenceCorrelation,
    AiInvestigation,
    ReportGeneration,
}

impl AnalysisStageId {
    pub fn ordered() -> &'static [AnalysisStageId] {
        &[
            AnalysisStageId::FileIdentification,
            AnalysisStageId::StaticAnalysis,
            AnalysisStageId::ThreatIntelligence,
            AnalysisStageId::BehaviorAnalysis,
            AnalysisStageId::EvidenceCorrelation,
            AnalysisStageId::AiInvestigation,
            AnalysisStageId::ReportGeneration,
        ]
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StageStatus {
    Pending,
    Running,
    Completed,
    Skipped,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StageState {
    pub id: AnalysisStageId,
    pub status: StageStatus,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisJobStatus {
    Running,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryRecord {
    pub analysis_id: String,
    pub target_kind: AnalysisTargetKind,
    pub display_name: String,
    pub file_type: String,
    pub sha256: Option<String>,
    pub target_url: Option<String>,
    pub created_at: DateTime<Utc>,
    pub verdict: String,
    pub risk_level: String,
    pub threat_type: String,
    pub vt_detections: Option<u32>,
    pub vt_total: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalToolInfo {
    pub id: String,
    pub name: String,
    pub available: bool,
    pub path: Option<String>,
    pub version: Option<String>,
    pub license: String,
    pub required_for_mvp: bool,
}
