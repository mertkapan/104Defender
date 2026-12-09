use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    tool, tool_router, ErrorData,
};
use schemars::JsonSchema;
use serde::Deserialize;
use std::sync::Arc;

use crate::storage::Database;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AnalysisIdArgs {
    #[schemars(description = "Backend-assigned analysis_id (UUID) for the inspected artifact")]
    pub analysis_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RequestAnalysisArgs {
    #[schemars(description = "Backend-assigned analysis_id (UUID)")]
    pub analysis_id: String,
    #[schemars(
        description = "Allowed safe analysis operation: yara_rescan | entropy_summary | string_stats"
    )]
    pub operation: String,
}

#[derive(Clone)]
pub struct DefenderMcpServer {
    db: Arc<Database>,
}

impl DefenderMcpServer {
    pub fn new(db: Arc<Database>) -> Self {
        Self { db }
    }

    fn load_scoped_report(
        &self,
        analysis_id: &str,
    ) -> Result<crate::models::AnalysisReport, ErrorData> {
        let clean_id = analysis_id.trim();
        if clean_id.is_empty()
            || clean_id.len() > 80
            || !clean_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(ErrorData::invalid_params(
                "Invalid analysis_id format; arbitrary paths or expressions are rejected.",
                None,
            ));
        }

        eprintln!("[104defender-mcp][audit] scoped read for analysis_id={clean_id}");

        match self.db.get_report(clean_id) {
            Ok(Some(rep)) => Ok(rep),
            Ok(None) => Err(ErrorData::invalid_params(
                format!("No stored analysis found for analysis_id '{clean_id}'"),
                None,
            )),
            Err(e) => Err(ErrorData::internal_error(
                format!("Database read error: {e}"),
                None,
            )),
        }
    }

    fn ok_json<T: serde::Serialize>(val: &T) -> Result<CallToolResult, ErrorData> {
        let txt = serde_json::to_string_pretty(val)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(txt)]))
    }
}

#[tool_router(server_handler)]
impl DefenderMcpServer {
    #[tool(
        description = "Get overall status, verdict, risk level, and coverage for an existing analysis_id."
    )]
    async fn get_analysis_status(
        &self,
        Parameters(args): Parameters<AnalysisIdArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let rep = self.load_scoped_report(&args.analysis_id)?;
        Self::ok_json(&serde_json::json!({
            "analysis_id": rep.analysis_id,
            "target_kind": rep.target_kind,
            "created_at": rep.created_at,
            "duration_ms": rep.duration_ms,
            "verdict": rep.verdict,
        }))
    }

    #[tool(
        description = "Get validated file identity (hashes, size, magic type, entropy) for an analysis_id."
    )]
    async fn get_file_metadata(
        &self,
        Parameters(args): Parameters<AnalysisIdArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let rep = self.load_scoped_report(&args.analysis_id)?;
        Self::ok_json(&rep.file_identity)
    }

    #[tool(
        description = "Get static PE structure, DIE compiler/packer detections, and YARA matches for an analysis_id."
    )]
    async fn get_static_analysis(
        &self,
        Parameters(args): Parameters<AnalysisIdArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let rep = self.load_scoped_report(&args.analysis_id)?;
        Self::ok_json(&serde_json::json!({
            "pe_metadata": rep.pe_metadata,
            "die_finding": rep.die_finding,
            "yara_matches": rep.yara_matches,
            "archive_inspection": rep.archive_inspection,
        }))
    }

    #[tool(
        description = "Get VirusTotal API v3 file or URL reputation results for an analysis_id."
    )]
    async fn get_virustotal_report(
        &self,
        Parameters(args): Parameters<AnalysisIdArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let rep = self.load_scoped_report(&args.analysis_id)?;
        Self::ok_json(&rep.virustotal)
    }

    #[tool(
        description = "Get historical VirusTotal cloud sandbox behavior summary (not executed locally) for an analysis_id."
    )]
    async fn get_behavior_summary(
        &self,
        Parameters(args): Parameters<AnalysisIdArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let rep = self.load_scoped_report(&args.analysis_id)?;
        let beh = rep.virustotal.and_then(|v| v.behavior_summary);
        Self::ok_json(&beh)
    }

    #[tool(
        description = "Get Mandiant CAPA capability and MITRE ATT&CK findings for an analysis_id."
    )]
    async fn get_capa_findings(
        &self,
        Parameters(args): Parameters<AnalysisIdArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let rep = self.load_scoped_report(&args.analysis_id)?;
        Self::ok_json(&rep.capa_finding)
    }

    #[tool(description = "Get redacted FLOSS / static string findings for an analysis_id.")]
    async fn get_floss_findings(
        &self,
        Parameters(args): Parameters<AnalysisIdArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let rep = self.load_scoped_report(&args.analysis_id)?;
        Self::ok_json(&rep.floss_finding)
    }

    #[tool(
        description = "Get extracted static and cloud-observed network indicators for an analysis_id."
    )]
    async fn get_network_indicators(
        &self,
        Parameters(args): Parameters<AnalysisIdArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let rep = self.load_scoped_report(&args.analysis_id)?;
        Self::ok_json(&rep.network_indicators)
    }

    #[tool(
        description = "Get Windows Authenticode digital signature verification results for an analysis_id."
    )]
    async fn get_signature_information(
        &self,
        Parameters(args): Parameters<AnalysisIdArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let rep = self.load_scoped_report(&args.analysis_id)?;
        Self::ok_json(&rep.signature_info)
    }

    #[tool(
        description = "Get normalized Evidence Engine items with immutable Evidence IDs for an analysis_id."
    )]
    async fn get_evidence(
        &self,
        Parameters(args): Parameters<AnalysisIdArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let rep = self.load_scoped_report(&args.analysis_id)?;
        Self::ok_json(&rep.evidence)
    }

    #[tool(
        description = "Request an allowlisted read-only derived view from already collected evidence (no execution, no arbitrary files)."
    )]
    async fn request_supported_analysis(
        &self,
        Parameters(args): Parameters<RequestAnalysisArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let rep = self.load_scoped_report(&args.analysis_id)?;
        match args.operation.as_str() {
            "yara_rescan" => Self::ok_json(&rep.yara_matches),
            "entropy_summary" => Self::ok_json(&serde_json::json!({
                "file_entropy": rep.file_identity.as_ref().map(|f| f.entropy),
                "sections": rep.pe_metadata.as_ref().map(|p| &p.sections),
            })),
            "string_stats" => Self::ok_json(&serde_json::json!({
                "total": rep.floss_finding.as_ref().map(|f| f.total_strings_extracted),
                "redacted_secrets": rep.floss_finding.as_ref().map(|f| f.redacted_secrets_count),
            })),
            other => Err(ErrorData::invalid_params(
                format!("Operation '{other}' is not in the allowlisted safe operations (yara_rescan, entropy_summary, string_stats)."),
                None,
            )),
        }
    }

    #[tool(
        description = "Get documented analysis limitations and missing tool coverage for an analysis_id."
    )]
    async fn get_analysis_limitations(
        &self,
        Parameters(args): Parameters<AnalysisIdArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let rep = self.load_scoped_report(&args.analysis_id)?;
        Self::ok_json(&rep.analysis_limitations)
    }
}
