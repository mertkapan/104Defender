use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileIdentity {
    pub file_name: String,
    pub file_size: u64,
    pub extension: String,
    pub magic_bytes_hex: String,
    pub detected_type: String,
    pub extension_matches_magic: bool,
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub entropy: f64,
    pub architecture: Option<String>,
    pub modified_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeSectionInfo {
    pub name: String,
    pub virtual_address: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub characteristics: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeImportInfo {
    pub dll: String,
    pub functions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeMetadata {
    pub machine: String,
    pub is_64bit: bool,
    pub is_dll: bool,
    pub subsystem: String,
    pub compile_timestamp: Option<String>,
    pub entry_point: String,
    pub image_base: String,
    pub has_clr_dotnet: bool,
    pub has_tls_callbacks: bool,
    pub has_overlay: bool,
    pub overlay_size: u64,
    pub pdb_path_redacted: Option<String>,
    pub imphash_note: Option<String>,
    pub sections: Vec<PeSectionInfo>,
    pub imports: Vec<PeImportInfo>,
    pub exports: Vec<String>,
    pub suspicious_apis: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureInfo {
    pub is_signed: bool,
    pub signature_valid: bool,
    pub verification_status: String,
    pub signer_subject: Option<String>,
    pub issuer: Option<String>,
    pub timestamp_present: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DieFinding {
    pub tool_available: bool,
    pub file_type: Option<String>,
    pub compiler: Vec<String>,
    pub language: Vec<String>,
    pub packer: Vec<String>,
    pub linker: Vec<String>,
    pub raw_detections: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlossFinding {
    pub tool_available: bool,
    pub total_strings_extracted: usize,
    pub decoded_strings_count: usize,
    pub stack_strings_count: usize,
    pub notable_strings: Vec<String>,
    pub network_strings: Vec<String>,
    pub sensitive_path_or_data_strings: Vec<String>,
    pub redacted_secrets_count: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapaCapability {
    pub name: String,
    pub namespace: Option<String>,
    pub attack_tactics: Vec<String>,
    pub attack_techniques: Vec<String>,
    pub mbc: Vec<String>,
    pub match_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapaFinding {
    pub tool_available: bool,
    pub capabilities: Vec<CapaCapability>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct YaraMatchInfo {
    pub rule_name: String,
    pub namespace: String,
    pub description: Option<String>,
    pub severity: Option<String>,
    pub category: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveEntrySummary {
    pub name: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub is_dir: bool,
    pub is_encrypted: bool,
    pub is_executable_like: bool,
    pub skipped_unsafe_path: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveInnerFinding {
    pub entry_name: String,
    pub sha256: String,
    pub detected_type: String,
    pub file_size: u64,
    #[serde(default)]
    pub yara_hits: Vec<YaraMatchInfo>,
    #[serde(default)]
    pub code_findings: Vec<CodeLineFinding>,
    #[serde(default)]
    pub decoded_layers: Vec<DecodedPayloadLayer>,
    #[serde(default)]
    pub pe_suspicious_apis: Vec<String>,
    pub vt_detections: Option<u32>,
    pub vt_total: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveInspection {
    pub format: String,
    pub entry_count: usize,
    pub total_uncompressed_bytes: u64,
    pub max_depth_reached: usize,
    pub encrypted_entries: usize,
    #[serde(default)]
    pub decrypted_entries_count: usize,
    #[serde(default = "default_decryption_status")]
    pub decryption_status: String,
    pub suspicious_entries: Vec<String>,
    pub entries: Vec<ArchiveEntrySummary>,
    pub warnings: Vec<String>,
    #[serde(default)]
    pub inner_findings: Vec<ArchiveInnerFinding>,
}

fn default_decryption_status() -> String {
    "not_encrypted".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UrlAnalysisDetails {
    pub sanitized_url: String,
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub had_sensitive_query_or_auth: bool,
    pub looks_like_direct_binary_download: bool,
    pub phishing_heuristics: Vec<String>,
    pub virustotal_detections: Option<u32>,
    pub virustotal_total: Option<u32>,
    pub virustotal_categories: Vec<String>,
    pub urlhaus_status: Option<String>,
    pub urlhaus_threat: Option<String>,
    pub urlhaus_tags: Vec<String>,
    pub urlscan_existing_count: Option<usize>,
    pub urlscan_verdict: Option<String>,
    pub urlscan_ips: Vec<String>,
    #[serde(default)]
    pub urlscan_observations: Vec<UrlScanObservation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UrlScanObservation {
    pub title: Option<String>,
    pub final_url: Option<String>,
    pub server: Option<String>,
    pub status: Option<u16>,
    pub scanned_at: Option<String>,
    pub request_count: Option<usize>,
    pub redirected: bool,
    pub malicious: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeLineFinding {
    pub file_path: String,
    pub line_number: usize,
    pub line_snippet: String,
    pub rule_id: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub plain_explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedPayloadLayer {
    pub source_location: String,
    pub encoding_type: String,
    pub decoded_preview: String,
    #[serde(default)]
    pub detected_indicators: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeInspectionSummary {
    pub files_scanned: usize,
    pub total_lines_scanned: usize,
    pub language_summary: Vec<String>,
    pub findings: Vec<CodeLineFinding>,
    #[serde(default)]
    pub decoded_layers: Vec<DecodedPayloadLayer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderFileSummary {
    pub relative_path: String,
    pub file_size: u64,
    pub detected_type: String,
    pub sha256: Option<String>,
    pub is_signed: Option<bool>,
    pub signature_valid: Option<bool>,
    pub yara_hits_count: usize,
    #[serde(default)]
    pub high_confidence_yara_hits_count: usize,
    pub code_findings_count: usize,
    pub vt_detections: Option<u32>,
    #[serde(default)]
    pub vt_malicious_count: Option<u32>,
    pub vt_total: Option<u32>,
    pub risk_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderAnalysisDetails {
    pub folder_name: String,
    pub total_files_found: usize,
    pub files_scanned: usize,
    pub executables_analyzed: usize,
    pub code_files_analyzed: usize,
    pub archives_inspected: usize,
    pub total_lines_scanned: usize,
    pub total_bytes_scanned: u64,
    pub skipped_files_count: usize,
    pub file_entries: Vec<FolderFileSummary>,
    pub code_findings: Vec<CodeLineFinding>,
}
