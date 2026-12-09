use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::analysis::AnalysisTargetKind;
use super::artifact::{
    ArchiveInspection, CapaFinding, CodeInspectionSummary, DieFinding, FileIdentity, FlossFinding,
    FolderAnalysisDetails, PeMetadata, SignatureInfo, UrlAnalysisDetails, YaraMatchInfo,
};
use super::evidence::EvidenceItem;
use super::verdict::{FalsePositiveAssessment, VerdictResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirusTotalVendorHit {
    pub engine_name: String,
    pub category: String,
    pub result: Option<String>,
    pub method: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirusTotalBehaviorSummary {
    pub available: bool,
    pub note: Option<String>,
    pub files_written: Vec<String>,
    pub files_deleted: Vec<String>,
    pub registry_keys_set: Vec<String>,
    pub processes_created: Vec<String>,
    pub dns_lookups: Vec<String>,
    pub ip_traffic: Vec<String>,
    pub http_conversations: Vec<String>,
    pub mitre_attack_techniques: Vec<String>,
    pub verdicts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirusTotalReport {
    pub queried: bool,
    pub found: bool,
    pub malicious_count: u32,
    pub suspicious_count: u32,
    pub harmless_count: u32,
    pub undetected_count: u32,
    pub total_engines: u32,
    pub popular_threat_label: Option<String>,
    pub threat_categories: Vec<String>,
    pub first_submission_date: Option<String>,
    pub last_analysis_date: Option<String>,
    pub meaningful_name: Option<String>,
    pub type_description: Option<String>,
    pub vendor_hits: Vec<VirusTotalVendorHit>,
    pub behavior_summary: Option<VirusTotalBehaviorSummary>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TechnicalOrigin {
    pub programming_language: Option<String>,
    pub compiler: Option<String>,
    pub packer_or_protector: Option<String>,
    pub build_artifacts: Vec<String>,
    pub pdb_traces_redacted: Option<String>,
    pub signature_summary: String,
    pub infrastructure_indicators: Vec<String>,
    pub attribution_disclaimer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BehaviorHighlight {
    pub source_tag: String, // "Verified" | "Static Suspicion" | "Inferred"
    pub title: String,
    pub detail: String,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkIndicator {
    pub indicator_type: String,
    pub value: String,
    pub source_tag: String,
    pub context: String,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiInvestigationOutput {
    pub provider_used: String,
    pub model_used: Option<String>,
    pub executive_summary: String,
    pub what_is_this_file: String,
    pub behavior_narrative: String,
    pub targeted_data_narrative: String,
    pub network_narrative: String,
    pub developer_traces_narrative: String,
    pub false_positive_narrative: String,
    pub limitations_narrative: String,
    pub recommendations: Vec<String>,
    pub referenced_evidence_ids: Vec<String>,
    pub invalid_evidence_ids_filtered: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisReport {
    pub report_id: String,
    pub analysis_id: String,
    pub target_kind: AnalysisTargetKind,
    pub created_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub file_identity: Option<FileIdentity>,
    pub pe_metadata: Option<PeMetadata>,
    pub signature_info: Option<SignatureInfo>,
    pub die_finding: Option<DieFinding>,
    pub floss_finding: Option<FlossFinding>,
    pub capa_finding: Option<CapaFinding>,
    pub yara_matches: Vec<YaraMatchInfo>,
    pub archive_inspection: Option<ArchiveInspection>,
    pub code_inspection: Option<CodeInspectionSummary>,
    pub folder_details: Option<FolderAnalysisDetails>,
    pub url_details: Option<UrlAnalysisDetails>,
    pub virustotal: Option<VirusTotalReport>,
    pub verdict: VerdictResult,
    pub false_positive_assessment: FalsePositiveAssessment,
    pub technical_origin: TechnicalOrigin,
    pub plain_what_is_it: String,
    pub plain_why_verdict: String,
    pub plain_user_action: String,
    pub executive_summary: String,
    pub ai_summary: Option<String>,
    pub ai_investigation: Option<AiInvestigationOutput>,
    pub behavior_highlights: Vec<BehaviorHighlight>,
    pub targeted_data_highlights: Vec<BehaviorHighlight>,
    pub network_indicators: Vec<NetworkIndicator>,
    pub evidence: Vec<EvidenceItem>,
    pub analysis_limitations: Vec<String>,
    pub recommendations: Vec<String>,
}
