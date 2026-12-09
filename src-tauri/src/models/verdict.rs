use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerdictCategory {
    Malicious,
    Suspicious,
    PossibleFalsePositive,
    NoThreatDetected,
    Inconclusive,
}

impl VerdictCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Malicious => "MALICIOUS",
            Self::Suspicious => "SUSPICIOUS",
            Self::PossibleFalsePositive => "POSSIBLE_FALSE_POSITIVE",
            Self::NoThreatDetected => "NO_THREAT_DETECTED",
            Self::Inconclusive => "INCONCLUSIVE",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    None,
    Low,
    Medium,
    High,
    Critical,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FalsePositiveAssessment {
    pub likelihood: String,
    pub likely_trigger_reason: String,
    pub supporting_fp_evidence: Vec<String>,
    pub contradicting_evidence: Vec<String>,
    pub limitations: Vec<String>,
    pub conclusion: String,
    pub user_guidance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrojanRiskAssessment {
    pub trojan_detected: bool,
    pub memory_or_mod_tooling_detected: bool,
    pub classification_summary: String,
    #[serde(default)]
    pub trojan_indicators: Vec<String>,
    #[serde(default)]
    pub tooling_or_mod_indicators: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerdictResult {
    pub category: VerdictCategory,
    pub risk_level: RiskLevel,
    pub risk_score: u8,
    pub verdict_confidence_pct: u8,
    pub analysis_coverage_pct: u8,
    pub threat_type: String,
    pub rationale: Vec<String>,
    pub supporting_evidence_ids: Vec<String>,
    #[serde(default)]
    pub trojan_assessment: Option<TrojanRiskAssessment>,
}
