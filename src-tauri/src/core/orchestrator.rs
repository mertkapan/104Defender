use chrono::{TimeZone, Utc};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use tauri::{AppHandle, Emitter};
use tokio_util::sync::CancellationToken;

use crate::ai::antigravity::run_antigravity_investigation;
use crate::ai::cloud_providers::run_cloud_investigation;
use crate::ai::prompt::build_investigation_prompt;
use crate::analyzers::{
    archive::{inspect_with_seven_zip, inspect_zip_deep},
    capa::run_capa_analysis,
    code::{build_single_code_summary, decode_obfuscated_text_layers, should_scan_yara},
    die::run_die_analysis,
    floss::run_floss_analysis,
    folder::scan_folder_statically,
    hash::compute_streaming_hashes_and_entropy,
    pe::analyze_pe_file,
    signature::inspect_authenticode_signature,
    yara::scan_file_with_builtin_yara,
};
use crate::core::evidence::EvidenceEngine;
use crate::core::job_manager::JobManager;
use crate::core::report::build_analysis_report;
use crate::core::verdict::{evaluate_verdict, VerdictContext};
use crate::models::{
    AnalysisJobStatus, AnalysisLogEvent, AnalysisProgressEvent, AnalysisReport, AnalysisStageId,
    AnalysisTargetKind, CodeInspectionSummary, FileIdentity, FolderAnalysisDetails, LogLevel,
    StageState, StageStatus, UrlAnalysisDetails, VirusTotalReport,
};
use crate::providers::{
    urlhaus::query_urlhaus_passive, urlscan::query_urlscan_passive, virustotal::VirusTotalClient,
};
use crate::security::limits::SecurityLimits;
use crate::security::redaction::SecretRedactor;
use crate::security::validation::{validate_and_sanitize_url, validate_file_input};
use crate::security::workspace::IsolatedWorkspace;
use crate::storage::{AiProviderKind, AppSettings, Database, SecretKeyKind, SecretStore};

pub struct OrchestratorContext {
    pub app: AppHandle,
    pub db: Arc<Database>,
    pub jobs: Arc<JobManager>,
    pub vt_client: Arc<VirusTotalClient>,
    pub resources_dir: Option<std::path::PathBuf>,
}

struct ProgressTracker {
    app: AppHandle,
    analysis_id: String,
    target_name: String,
    target_size: u64,
    sha256: Option<String>,
    started: Instant,
    stages: Vec<StageState>,
}

impl ProgressTracker {
    fn new(app: AppHandle, analysis_id: String, target_name: String, target_size: u64) -> Self {
        let stages = AnalysisStageId::ordered()
            .iter()
            .map(|&id| StageState {
                id,
                status: StageStatus::Pending,
                message: None,
            })
            .collect();
        Self {
            app,
            analysis_id,
            target_name,
            target_size,
            sha256: None,
            started: Instant::now(),
            stages,
        }
    }

    fn set_stage(
        &mut self,
        stage: AnalysisStageId,
        status: StageStatus,
        pct: u8,
        label: &str,
        msg: Option<String>,
    ) {
        if let Some(s) = self.stages.iter_mut().find(|s| s.id == stage) {
            s.status = status;
            s.message = msg;
        }
        let job_status = if status == StageStatus::Failed && pct == 100 {
            AnalysisJobStatus::Failed
        } else {
            AnalysisJobStatus::Running
        };
        let _ = self.app.emit(
            "analysis://progress",
            AnalysisProgressEvent {
                analysis_id: self.analysis_id.clone(),
                target_name: self.target_name.clone(),
                target_size: self.target_size,
                sha256: self.sha256.clone(),
                progress_pct: pct,
                current_stage: stage,
                current_stage_label: label.to_string(),
                stages: self.stages.clone(),
                status: job_status,
                elapsed_ms: self.started.elapsed().as_millis() as u64,
                error: None,
            },
        );
    }

    fn finish(
        &self,
        status: AnalysisJobStatus,
        pct: u8,
        stage: AnalysisStageId,
        label: &str,
        error: Option<String>,
    ) {
        let _ = self.app.emit(
            "analysis://progress",
            AnalysisProgressEvent {
                analysis_id: self.analysis_id.clone(),
                target_name: self.target_name.clone(),
                target_size: self.target_size,
                sha256: self.sha256.clone(),
                progress_pct: pct,
                current_stage: stage,
                current_stage_label: label.to_string(),
                stages: self.stages.clone(),
                status,
                elapsed_ms: self.started.elapsed().as_millis() as u64,
                error,
            },
        );
    }

    fn log(&self, level: LogLevel, message: impl Into<String>) {
        let safe_msg = SecretRedactor::redact_str(&message.into());
        let _ = self.app.emit(
            "analysis://log",
            AnalysisLogEvent {
                analysis_id: self.analysis_id.clone(),
                timestamp: Utc::now(),
                level,
                message: safe_msg,
            },
        );
    }

    fn persist_report(&self, db: &Database, settings: &AppSettings, report: &AnalysisReport) {
        if !settings.keep_history_locally {
            self.log(
                LogLevel::Info,
                "Local report history is disabled in settings; report was not persisted",
            );
            return;
        }

        if let Err(e) = db.save_report(report) {
            self.log(
                LogLevel::Warn,
                format!("Failed to persist report to SQLite: {e}"),
            );
            return;
        }

        self.log(LogLevel::Info, "Report saved to local analysis history");
        if let Err(e) = db.prune_older_than_days(settings.history_retention_days) {
            self.log(
                LogLevel::Warn,
                format!("Failed to prune expired analysis history: {e}"),
            );
        }
        if let Err(e) = db.record_tool_run(
            &report.analysis_id,
            "pipeline",
            "completed",
            report.duration_ms,
            None,
        ) {
            self.log(
                LogLevel::Warn,
                format!("Failed to record analysis pipeline completion: {e}"),
            );
        }
    }
}

pub async fn run_file_analysis_pipeline(
    ctx: Arc<OrchestratorContext>,
    analysis_id: String,
    file_path: String,
    archive_password: Option<String>,
    deep_analysis_override: Option<bool>,
    cancel: CancellationToken,
) -> Result<AnalysisReport, String> {
    let limits = SecurityLimits::default();
    let settings = ctx.db.load_settings().unwrap_or_default();
    let deep = deep_analysis_override.unwrap_or(settings.deep_analysis_default);

    let initial_name = Path::new(&file_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();
    let initial_size = std::fs::metadata(&file_path).map(|m| m.len()).unwrap_or(0);

    let mut tracker = ProgressTracker::new(
        ctx.app.clone(),
        analysis_id.clone(),
        initial_name,
        initial_size,
    );
    tracker.log(
        LogLevel::Info,
        "Analysis started (zero-execution static mode)",
    );

    let workspace = IsolatedWorkspace::create(&analysis_id)
        .map_err(|e| format!("Failed to create isolated workspace: {e}"))?;

    // Stage 1: File Identification
    tracker.set_stage(
        AnalysisStageId::FileIdentification,
        StageStatus::Running,
        5,
        "File Identification",
        None,
    );

    let validated = match validate_file_input(&file_path, &limits) {
        Ok(v) => v,
        Err(e) => {
            tracker.set_stage(
                AnalysisStageId::FileIdentification,
                StageStatus::Failed,
                100,
                "Validation Failed",
                Some(e.to_string()),
            );
            tracker.finish(
                AnalysisJobStatus::Failed,
                100,
                AnalysisStageId::FileIdentification,
                "Validation Failed",
                Some(e.to_string()),
            );
            return Err(e.to_string());
        }
    };

    if cancel.is_cancelled() {
        return handle_cancel(&mut tracker, AnalysisStageId::FileIdentification);
    }

    let hash_res = tokio::task::spawn_blocking({
        let p = validated.canonical_path.clone();
        move || compute_streaming_hashes_and_entropy(&p)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| format!("Hash calculation failed: {e}"))?;

    // Re-check file stability (size / mtime unchanged during read)
    if hash_res.bytes_read != validated.size_bytes {
        let msg = "Target file size changed during read; aborting for consistency.";
        tracker.log(LogLevel::Error, msg);
        return Err(msg.to_string());
    }

    let modified_at = validated
        .modified_epoch_secs
        .and_then(|s| Utc.timestamp_opt(s, 0).single())
        .map(|dt| dt.to_rfc3339());

    let file_identity = FileIdentity {
        file_name: validated.file_name.clone(),
        file_size: validated.size_bytes,
        extension: validated.extension.clone(),
        magic_bytes_hex: hex::encode(&validated.magic_bytes[..validated.magic_bytes.len().min(16)]),
        detected_type: validated.detected_type.clone(),
        extension_matches_magic: validated.extension_matches_magic,
        sha256: hash_res.sha256.clone(),
        sha1: hash_res.sha1.clone(),
        md5: hash_res.md5.clone(),
        entropy: hash_res.entropy,
        architecture: None,
        modified_at,
    };

    tracker.sha256 = Some(file_identity.sha256.clone());
    tracker.log(
        LogLevel::Ok,
        format!(
            "File identity calculated (SHA-256: {}, type: {})",
            &file_identity.sha256[..12],
            file_identity.detected_type
        ),
    );
    tracker.set_stage(
        AnalysisStageId::FileIdentification,
        StageStatus::Completed,
        18,
        "File Identification",
        None,
    );

    let mut evidence = EvidenceEngine::new(analysis_id.clone(), Some(file_identity.sha256.clone()));
    evidence.ingest_file_identity(&file_identity);

    if cancel.is_cancelled() {
        return handle_cancel(&mut tracker, AnalysisStageId::StaticAnalysis);
    }

    // Stage 2: Static Analysis (PE, Authenticode, DIE, YARA-X, Archive)
    tracker.set_stage(
        AnalysisStageId::StaticAnalysis,
        StageStatus::Running,
        22,
        "Static Analysis",
        None,
    );

    let mut pe_metadata = None;
    let mut signature_info = None;
    let mut file_identity = file_identity;

    if validated.magic_bytes.len() >= 2 && &validated.magic_bytes[0..2] == b"MZ" {
        match tokio::task::spawn_blocking({
            let p = validated.canonical_path.clone();
            move || analyze_pe_file(&p)
        })
        .await
        .map_err(|e| e.to_string())?
        {
            Ok(Some(pe)) => {
                file_identity.architecture = Some(pe.machine.clone());
                evidence.ingest_pe_metadata(&pe);
                tracker.log(LogLevel::Ok, "PE structure and import table analyzed");
                pe_metadata = Some(pe);
            }
            Ok(None) => {}
            Err(e) => {
                evidence.add_limitation(e.clone());
                tracker.log(LogLevel::Warn, format!("PE parser warning: {e}"));
            }
        }

        let sig = tokio::task::spawn_blocking({
            let p = validated.canonical_path.clone();
            move || inspect_authenticode_signature(&p)
        })
        .await
        .map_err(|e| e.to_string())?;
        evidence.ingest_signature(&sig);
        tracker.log(
            LogLevel::Ok,
            format!("Digital signature inspected: {}", sig.verification_status),
        );
        signature_info = Some(sig);
    }

    let resources_tools = ctx.resources_dir.as_ref().map(|d| d.join("tools"));
    let resources_rules = ctx.resources_dir.as_ref().map(|d| d.join("rules"));

    // Avoid matching this product's detector strings against documentation and source code.
    let scan_yara = should_scan_yara(&validated.canonical_path, &validated.extension);
    let yara_matches = if scan_yara {
        match tokio::task::spawn_blocking({
            let p = validated.canonical_path.clone();
            let rules_dir = resources_rules.clone();
            move || scan_file_with_builtin_yara(&p, rules_dir.as_deref())
        })
        .await
        .map_err(|e| e.to_string())?
        {
            Ok(hits) => {
                evidence.ingest_yara(&hits);
                if !hits.is_empty() {
                    tracker.log(
                        LogLevel::Info,
                        format!("YARA-X matched {} rule(s)", hits.len()),
                    );
                }
                hits
            }
            Err(e) => {
                evidence.add_limitation(e);
                vec![]
            }
        }
    } else {
        evidence.add_limitation(
            "YARA signatures skipped for plain text and compiled source; line-based code inspection was used where supported.".to_string(),
        );
        tracker.log(
            LogLevel::Info,
            "YARA-X skipped for plain text or compiled source to avoid matching detector rules and documentation",
        );
        vec![]
    };

    // Archive inspection if ZIP or 7z/RAR/ISO/MSI
    let mut archive_inspection = None;
    let is_zip_magic =
        validated.magic_bytes.len() >= 4 && &validated.magic_bytes[0..4] == b"PK\x03\x04";
    let is_other_archive = matches!(
        validated.extension.as_str(),
        "7z" | "rar" | "iso" | "msi" | "cab" | "tar" | "gz"
    );
    if is_zip_magic {
        match inspect_zip_deep(
            &validated.canonical_path,
            archive_password.as_deref(),
            &limits,
            &settings.language,
            resources_rules.as_deref(),
        ) {
            Ok(arch) => {
                tracker.log(
                    if arch.decryption_status == "wrong_password" {
                        LogLevel::Warn
                    } else {
                        LogLevel::Ok
                    },
                    format!(
                        "ZIP arşivi statik olarak incelendi ({} öğe, şifre durumu: {}, çözülen: {})",
                        arch.entry_count, arch.decryption_status, arch.decrypted_entries_count
                    ),
                );
                archive_inspection = Some(arch);
            }
            Err(e) => {
                evidence.add_limitation(e.clone());
                tracker.log(LogLevel::Warn, format!("ZIP inspection note: {e}"));
            }
        }
    } else if is_other_archive {
        match inspect_with_seven_zip(
            &validated.canonical_path,
            archive_password.as_deref(),
            &workspace.work_dir,
            settings.tool_paths.seven_zip_path.as_deref(),
            resources_tools.as_deref(),
            resources_rules.as_deref(),
            &settings.language,
            &limits,
            cancel.clone(),
        )
        .await
        {
            Ok(Some(arch)) => {
                tracker.log(
                    if arch.decryption_status == "wrong_password" {
                        LogLevel::Warn
                    } else {
                        LogLevel::Ok
                    },
                    format!(
                        "7-Zip ile arşiv incelendi ({} öğe, şifre durumu: {}, çözülen: {})",
                        arch.entry_count, arch.decryption_status, arch.decrypted_entries_count
                    ),
                );
                archive_inspection = Some(arch);
            }
            Ok(None) => {
                evidence.add_limitation(
                    "7-Zip CLI not configured; deep inspection of non-ZIP archive was skipped.",
                );
            }
            Err(e) => evidence.add_limitation(e),
        }
    }

    // Line-by-line static code inspection (for scripts & source code files)
    let mut code_inspection = tokio::task::spawn_blocking({
        let p = validated.canonical_path.clone();
        let name = file_identity.file_name.clone();
        let ext = file_identity.extension.clone();
        let lang = settings.language.clone();
        move || build_single_code_summary(&p, &name, &ext, &lang)
    })
    .await
    .map_err(|e| e.to_string())?;
    if let Some(ref code) = code_inspection {
        tracker.log(
            LogLevel::Ok,
            format!(
                "Satır bazlı kod taraması: {} satır, {} bulgu, {} çözülen gizli katman",
                code.total_lines_scanned,
                code.findings.len(),
                code.decoded_layers.len()
            ),
        );
    }

    // Detect It Easy CLI
    let die_finding = if deep {
        let die = run_die_analysis(
            &validated.canonical_path,
            &workspace.work_dir,
            settings.tool_paths.diec_path.as_deref(),
            resources_tools.as_deref(),
            &limits,
            cancel.clone(),
        )
        .await;
        evidence.ingest_die(&die);
        if die.tool_available {
            tracker.log(
                LogLevel::Ok,
                "Detect It Easy (diec) signature scan finished",
            );
        } else {
            tracker.log(LogLevel::Info, "Detect It Easy CLI not installed — skipped");
        }
        Some(die)
    } else {
        None
    };

    tracker.set_stage(
        AnalysisStageId::StaticAnalysis,
        StageStatus::Completed,
        38,
        "Static Analysis",
        None,
    );

    if cancel.is_cancelled() {
        return handle_cancel(&mut tracker, AnalysisStageId::ThreatIntelligence);
    }

    // Stage 3: Threat Intelligence (VirusTotal v3 hash lookup + behavior summary)
    tracker.set_stage(
        AnalysisStageId::ThreatIntelligence,
        StageStatus::Running,
        44,
        "Threat Intelligence",
        None,
    );

    let vt_key = SecretStore::get_secret(SecretKeyKind::VirusTotal)
        .ok()
        .flatten();
    let virustotal = if let Some(ref key) = vt_key {
        tracker.log(
            LogLevel::Info,
            "VirusTotal hash intelligence requested (no upload)",
        );
        let vt = ctx
            .vt_client
            .lookup_file_report(
                &file_identity.sha256,
                key,
                &ctx.db,
                settings.virustotal_cache_hours,
                cancel.clone(),
            )
            .await;
        evidence.ingest_virustotal(&vt);
        if vt.found {
            tracker.log(
                LogLevel::Ok,
                format!(
                    "VirusTotal report received ({}/{} detections)",
                    vt.malicious_count + vt.suspicious_count,
                    vt.total_engines
                ),
            );
        } else {
            tracker.log(
                LogLevel::Warn,
                vt.error
                    .clone()
                    .unwrap_or_else(|| "Hash not found on VirusTotal".to_string()),
            );
        }

        // Also look up hashes of up to 3 decrypted / inner executables inside an archive!
        if let Some(ref mut arch) = archive_inspection {
            for inner in arch.inner_findings.iter_mut().take(3) {
                if inner.detected_type.contains("PE/") && !cancel.is_cancelled() {
                    let inner_vt = ctx
                        .vt_client
                        .lookup_file_report(
                            &inner.sha256,
                            key,
                            &ctx.db,
                            settings.virustotal_cache_hours,
                            cancel.clone(),
                        )
                        .await;
                    if inner_vt.found {
                        inner.vt_detections =
                            Some(inner_vt.malicious_count + inner_vt.suspicious_count);
                        inner.vt_total = Some(inner_vt.total_engines);
                    }
                }
            }
        }

        tracker.set_stage(
            AnalysisStageId::ThreatIntelligence,
            StageStatus::Completed,
            58,
            "Threat Intelligence",
            vt.error.clone(),
        );
        Some(vt)
    } else {
        tracker.log(
            LogLevel::Info,
            "VirusTotal API key not configured — skipped",
        );
        let skipped = VirusTotalReport {
            queried: false,
            found: false,
            malicious_count: 0,
            suspicious_count: 0,
            harmless_count: 0,
            undetected_count: 0,
            total_engines: 0,
            popular_threat_label: None,
            threat_categories: vec![],
            first_submission_date: None,
            last_analysis_date: None,
            meaningful_name: None,
            type_description: None,
            vendor_hits: vec![],
            behavior_summary: None,
            error: Some("VirusTotal API key not configured.".to_string()),
        };
        evidence.ingest_virustotal(&skipped);
        tracker.set_stage(
            AnalysisStageId::ThreatIntelligence,
            StageStatus::Skipped,
            58,
            "Threat Intelligence",
            Some("API key not configured".to_string()),
        );
        Some(skipped)
    };

    if cancel.is_cancelled() {
        return handle_cancel(&mut tracker, AnalysisStageId::BehaviorAnalysis);
    }

    // Stage 4: Behavior Analysis (FLOSS strings + CAPA capabilities + VT behavior correlation)
    tracker.set_stage(
        AnalysisStageId::BehaviorAnalysis,
        StageStatus::Running,
        62,
        "Behavior Analysis",
        None,
    );

    let floss_finding = {
        let f = run_floss_analysis(
            &validated.canonical_path,
            &workspace.work_dir,
            settings.tool_paths.floss_path.as_deref(),
            resources_tools.as_deref(),
            &limits,
            cancel.clone(),
        )
        .await;
        evidence.ingest_floss(&f);
        tracker.log(
            LogLevel::Ok,
            format!(
                "String inspection complete ({} extracted, {} secret(s) redacted)",
                f.total_strings_extracted, f.redacted_secrets_count
            ),
        );

        // Decode any obfuscated Base64/UTF-16LE commands hidden inside extracted binary strings
        let mut extra_layers = Vec::new();
        for s in &f.notable_strings {
            if s.len() >= 24 && extra_layers.len() < 10 {
                for (_decoded, layer) in decode_obfuscated_text_layers(s, &file_identity.file_name)
                {
                    extra_layers.push(layer);
                }
            }
        }
        if !extra_layers.is_empty() {
            tracker.log(
                LogLevel::Warn,
                format!(
                    "İkili dosya metinleri içinde gizlenmiş {} Base64/kodlanmış katman açıldı",
                    extra_layers.len()
                ),
            );
            let ci = code_inspection.get_or_insert_with(|| CodeInspectionSummary {
                files_scanned: 1,
                total_lines_scanned: 0,
                language_summary: vec![file_identity.detected_type.clone()],
                findings: vec![],
                decoded_layers: vec![],
            });
            ci.decoded_layers.extend(extra_layers);
        }

        Some(f)
    };

    if let Some(ref arch) = archive_inspection {
        evidence.ingest_archive(arch);
        // Surface decrypted/inner code findings & decoded layers into code_inspection if applicable
        let mut inner_code_hits = Vec::new();
        let mut inner_layers = Vec::new();
        for inner in &arch.inner_findings {
            inner_code_hits.extend(inner.code_findings.iter().cloned());
            inner_layers.extend(inner.decoded_layers.iter().cloned());
        }
        if !inner_code_hits.is_empty() || !inner_layers.is_empty() {
            let ci = code_inspection.get_or_insert_with(|| CodeInspectionSummary {
                files_scanned: arch.inner_findings.len(),
                total_lines_scanned: 0,
                language_summary: vec!["Archive Contents".to_string()],
                findings: vec![],
                decoded_layers: vec![],
            });
            ci.findings.extend(inner_code_hits);
            ci.decoded_layers.extend(inner_layers);
        }
    }
    if let Some(ref code) = code_inspection {
        evidence.ingest_code_summary(code);
    }

    let capa_finding = if deep {
        let c = run_capa_analysis(
            &validated.canonical_path,
            &workspace.work_dir,
            settings.tool_paths.capa_path.as_deref(),
            resources_tools.as_deref(),
            &limits,
            cancel.clone(),
        )
        .await;
        evidence.ingest_capa(&c);
        if c.tool_available {
            tracker.log(
                LogLevel::Ok,
                format!("CAPA extracted {} capability rule(s)", c.capabilities.len()),
            );
        } else {
            tracker.log(LogLevel::Info, "Mandiant CAPA CLI not installed — skipped");
        }
        Some(c)
    } else {
        None
    };

    if virustotal
        .as_ref()
        .and_then(|v| v.behavior_summary.as_ref())
        .is_some_and(|b| b.available)
    {
        tracker.log(LogLevel::Ok, "Available cloud behavior report correlated");
    }

    tracker.set_stage(
        AnalysisStageId::BehaviorAnalysis,
        StageStatus::Completed,
        75,
        "Behavior Analysis",
        None,
    );

    if cancel.is_cancelled() {
        return handle_cancel(&mut tracker, AnalysisStageId::EvidenceCorrelation);
    }

    // Stage 5: Evidence Correlation & Deterministic Verdict
    tracker.set_stage(
        AnalysisStageId::EvidenceCorrelation,
        StageStatus::Running,
        80,
        "Evidence Correlation",
        None,
    );

    let (verdict, fp_assessment) = evaluate_verdict(&VerdictContext {
        language: &settings.language,
        target_kind: AnalysisTargetKind::File,
        file_identity: Some(&file_identity),
        pe: pe_metadata.as_ref(),
        signature: signature_info.as_ref(),
        die: die_finding.as_ref(),
        floss: floss_finding.as_ref(),
        capa: capa_finding.as_ref(),
        yara_matches: &yara_matches,
        archive: archive_inspection.as_ref(),
        url: None,
        virustotal: virustotal.as_ref(),
        code_summary: code_inspection.as_ref(),
        folder_details: None,
        evidence: evidence.items(),
        limitations: evidence.limitations(),
    });

    tracker.log(
        LogLevel::Ok,
        format!(
            "Deterministic verdict: {} (score {}/100, coverage {}%)",
            verdict.category.as_str(),
            verdict.risk_score,
            verdict.analysis_coverage_pct
        ),
    );
    tracker.set_stage(
        AnalysisStageId::EvidenceCorrelation,
        StageStatus::Completed,
        85,
        "Evidence Correlation",
        None,
    );

    if cancel.is_cancelled() {
        return handle_cancel(&mut tracker, AnalysisStageId::AiInvestigation);
    }

    // Stage 6: AI Investigation (Antigravity CLI or selected cloud provider, safe offline fallback)
    let ai_investigation = run_ai_stage(
        &mut tracker,
        &settings,
        &workspace,
        &limits,
        &evidence,
        &verdict,
        &fp_assessment,
        Some(&file_identity),
        pe_metadata.as_ref(),
        signature_info.as_ref(),
        die_finding.as_ref(),
        floss_finding.as_ref(),
        capa_finding.as_ref(),
        &yara_matches,
        archive_inspection.as_ref(),
        None,
        virustotal.as_ref(),
        code_inspection.as_ref(),
        None,
        cancel.clone(),
    )
    .await;

    if cancel.is_cancelled() {
        return handle_cancel(&mut tracker, AnalysisStageId::ReportGeneration);
    }

    // Stage 7: Report Generation & SQLite Persistence
    tracker.set_stage(
        AnalysisStageId::ReportGeneration,
        StageStatus::Running,
        95,
        "Report Generation",
        None,
    );

    let elapsed_ms = tracker.started.elapsed().as_millis() as u64;
    let report = build_analysis_report(
        &settings.language,
        analysis_id.clone(),
        AnalysisTargetKind::File,
        elapsed_ms,
        Some(file_identity),
        pe_metadata,
        signature_info,
        die_finding,
        floss_finding,
        capa_finding,
        yara_matches,
        archive_inspection,
        None,
        virustotal,
        code_inspection,
        None,
        verdict,
        fp_assessment,
        evidence.items().to_vec(),
        evidence.limitations().to_vec(),
        ai_investigation,
    );

    tracker.persist_report(ctx.db.as_ref(), &settings, &report);

    tracker.log(LogLevel::Ok, "Report generated");
    tracker.set_stage(
        AnalysisStageId::ReportGeneration,
        StageStatus::Completed,
        100,
        "Report Generation",
        None,
    );
    tracker.finish(
        AnalysisJobStatus::Completed,
        100,
        AnalysisStageId::ReportGeneration,
        "Analysis Completed",
        None,
    );

    Ok(report)
}

pub async fn run_url_analysis_pipeline(
    ctx: Arc<OrchestratorContext>,
    analysis_id: String,
    raw_url: String,
    cancel: CancellationToken,
) -> Result<AnalysisReport, String> {
    let limits = SecurityLimits::default();
    let settings = ctx.db.load_settings().unwrap_or_default();
    let validated = validate_and_sanitize_url(&raw_url).map_err(|e| e.to_string())?;

    let mut tracker = ProgressTracker::new(
        ctx.app.clone(),
        analysis_id.clone(),
        validated.sanitized_url.clone(),
        0,
    );
    tracker.log(
        LogLevel::Info,
        "Passive URL analysis started (local browser fetch disabled)",
    );

    let workspace = IsolatedWorkspace::create(&analysis_id)
        .map_err(|e| format!("Failed to create isolated workspace: {e}"))?;

    // Stage 1: URL Structure Validation
    tracker.set_stage(
        AnalysisStageId::FileIdentification,
        StageStatus::Running,
        10,
        "URL Validation",
        None,
    );

    let mut heuristics = Vec::new();
    if validated.host.split('.').count() > 4 {
        heuristics.push("Deep subdomain nesting".to_string());
    }
    if validated.host.contains("xn--") {
        heuristics.push("Punycode/IDN domain detected".to_string());
    }
    if validated.host.parse::<std::net::IpAddr>().is_ok() {
        heuristics.push("Direct IP address host instead of domain name".to_string());
    }
    let mut url_details = UrlAnalysisDetails {
        sanitized_url: validated.sanitized_url.clone(),
        scheme: validated.scheme.clone(),
        host: validated.host.clone(),
        path: validated.path.clone(),
        had_sensitive_query_or_auth: validated.had_sensitive_params,
        looks_like_direct_binary_download: validated.looks_like_direct_binary_download,
        phishing_heuristics: heuristics,
        virustotal_detections: None,
        virustotal_total: None,
        virustotal_categories: vec![],
        urlhaus_status: None,
        urlhaus_threat: None,
        urlhaus_tags: vec![],
        urlscan_existing_count: None,
        urlscan_verdict: None,
        urlscan_ips: vec![],
        urlscan_observations: vec![],
    };

    tracker.set_stage(
        AnalysisStageId::FileIdentification,
        StageStatus::Completed,
        25,
        "URL Validation",
        None,
    );
    tracker.set_stage(
        AnalysisStageId::StaticAnalysis,
        StageStatus::Completed,
        35,
        "URL Structure",
        None,
    );

    // Stage 3: Passive Threat Intelligence (VT URL + URLhaus + URLScan.io)
    tracker.set_stage(
        AnalysisStageId::ThreatIntelligence,
        StageStatus::Running,
        45,
        "Threat Intelligence",
        None,
    );

    let mut evidence = EvidenceEngine::new(analysis_id.clone(), None);

    if let Some(vt_key) = SecretStore::get_secret(SecretKeyKind::VirusTotal)
        .ok()
        .flatten()
    {
        match ctx
            .vt_client
            .lookup_url_report(&validated.passive_lookup_url, &vt_key, cancel.clone())
            .await
        {
            Ok((det, tot, cats)) => {
                url_details.virustotal_detections = Some(det);
                url_details.virustotal_total = Some(tot);
                url_details.virustotal_categories = cats;
                tracker.log(
                    LogLevel::Ok,
                    format!("VirusTotal URL intelligence: {det}/{tot}"),
                );
            }
            Err(e) => {
                evidence.add_limitation(format!("VirusTotal URL lookup: {e}"));
                tracker.log(LogLevel::Warn, format!("VirusTotal URL note: {e}"));
            }
        }
    } else {
        evidence.add_limitation("VirusTotal API key not configured; URL reputation skipped.");
    }

    match query_urlhaus_passive(&validated.passive_lookup_url, cancel.clone()).await {
        Ok(uh) => {
            url_details.urlhaus_status = uh.query_status;
            url_details.urlhaus_threat = uh.threat;
            url_details.urlhaus_tags = uh.tags;
            tracker.log(LogLevel::Ok, "URLhaus passive lookup completed");
        }
        Err(e) => {
            evidence.add_limitation(format!("URLhaus lookup note: {e}"));
        }
    }

    match query_urlscan_passive(&validated.host, cancel.clone()).await {
        Ok(us) => {
            url_details.urlscan_existing_count = Some(us.existing_results_count);
            url_details.urlscan_verdict = us.verdict_summary;
            url_details.urlscan_ips = us.observed_ips;
            url_details.urlscan_observations = us
                .observations
                .into_iter()
                .map(|o| crate::models::UrlScanObservation {
                    title: o.title,
                    final_url: o.final_url,
                    server: o.server,
                    status: o.status,
                    scanned_at: o.scanned_at,
                    request_count: o.request_count,
                    redirected: o.redirected,
                    malicious: o.malicious,
                })
                .collect();
            tracker.log(
                LogLevel::Ok,
                format!(
                    "URLScan.io historical search: {} record(s)",
                    us.existing_results_count
                ),
            );
        }
        Err(e) => {
            evidence.add_limitation(format!("URLScan.io passive search note: {e}"));
        }
    }

    evidence.ingest_url_details(&url_details);

    tracker.set_stage(
        AnalysisStageId::ThreatIntelligence,
        StageStatus::Completed,
        70,
        "Threat Intelligence",
        None,
    );
    tracker.set_stage(
        AnalysisStageId::BehaviorAnalysis,
        StageStatus::Skipped,
        75,
        "Behavior Analysis",
        Some("Passive URL mode does not fetch active page scripts".to_string()),
    );

    tracker.set_stage(
        AnalysisStageId::EvidenceCorrelation,
        StageStatus::Running,
        82,
        "Evidence Correlation",
        None,
    );

    let (verdict, fp_assessment) = evaluate_verdict(&VerdictContext {
        language: &settings.language,
        target_kind: AnalysisTargetKind::Url,
        file_identity: None,
        pe: None,
        signature: None,
        die: None,
        floss: None,
        capa: None,
        yara_matches: &[],
        archive: None,
        url: Some(&url_details),
        virustotal: None,
        code_summary: None,
        folder_details: None,
        evidence: evidence.items(),
        limitations: evidence.limitations(),
    });

    tracker.set_stage(
        AnalysisStageId::EvidenceCorrelation,
        StageStatus::Completed,
        86,
        "Evidence Correlation",
        None,
    );

    let ai_investigation = run_ai_stage(
        &mut tracker,
        &settings,
        &workspace,
        &limits,
        &evidence,
        &verdict,
        &fp_assessment,
        None,
        None,
        None,
        None,
        None,
        None,
        &[],
        None,
        Some(&url_details),
        None,
        None,
        None,
        cancel.clone(),
    )
    .await;

    tracker.set_stage(
        AnalysisStageId::ReportGeneration,
        StageStatus::Running,
        96,
        "Report Generation",
        None,
    );

    let elapsed_ms = tracker.started.elapsed().as_millis() as u64;
    let report = build_analysis_report(
        &settings.language,
        analysis_id.clone(),
        AnalysisTargetKind::Url,
        elapsed_ms,
        None,
        None,
        None,
        None,
        None,
        None,
        vec![],
        None,
        Some(url_details),
        None,
        None,
        None,
        verdict,
        fp_assessment,
        evidence.items().to_vec(),
        evidence.limitations().to_vec(),
        ai_investigation,
    );

    tracker.persist_report(ctx.db.as_ref(), &settings, &report);

    tracker.log(LogLevel::Ok, "URL report generated");
    tracker.set_stage(
        AnalysisStageId::ReportGeneration,
        StageStatus::Completed,
        100,
        "Report Generation",
        None,
    );
    tracker.finish(
        AnalysisJobStatus::Completed,
        100,
        AnalysisStageId::ReportGeneration,
        "Analysis Completed",
        None,
    );

    Ok(report)
}

pub async fn run_folder_analysis_pipeline(
    ctx: Arc<OrchestratorContext>,
    analysis_id: String,
    folder_path: String,
    _deep_analysis_override: Option<bool>,
    cancel: CancellationToken,
) -> Result<AnalysisReport, String> {
    let limits = SecurityLimits::default();
    let settings = ctx.db.load_settings().unwrap_or_default();
    let path_ref = Path::new(&folder_path);
    if !path_ref.exists() || !path_ref.is_dir() {
        return Err(format!(
            "Selected folder does not exist or is not a directory: {folder_path}"
        ));
    }
    let canonical_dir = path_ref
        .canonicalize()
        .map_err(|e| format!("Failed to resolve folder path: {e}"))?;
    let folder_name = canonical_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Folder")
        .to_string();

    let mut tracker =
        ProgressTracker::new(ctx.app.clone(), analysis_id.clone(), folder_name.clone(), 0);
    tracker.log(
        LogLevel::Info,
        format!("Klasör statik analizi başlatıldı (sıfır çalıştırma): {folder_name}"),
    );

    let workspace = IsolatedWorkspace::create(&analysis_id)
        .map_err(|e| format!("Failed to create isolated workspace: {e}"))?;
    let mut evidence = EvidenceEngine::new(analysis_id.clone(), None);

    // Stage 1: Folder Enumeration & Identification
    tracker.set_stage(
        AnalysisStageId::FileIdentification,
        StageStatus::Running,
        10,
        "Folder Identification",
        None,
    );

    let resources_rules = ctx.resources_dir.as_ref().map(|d| d.join("rules"));
    let lang = settings.language.clone();
    let mut scan_out = tokio::task::spawn_blocking({
        let dir = canonical_dir.clone();
        let rules = resources_rules.clone();
        let lim = limits;
        move || scan_folder_statically(&dir, &lang, rules.as_deref(), &lim)
    })
    .await
    .map_err(|e| e.to_string())??;

    tracker.target_size = scan_out.details.total_bytes_scanned;
    tracker.log(
        LogLevel::Ok,
        format!(
            "Klasör tarandı: {} dosya, {} çalıştırılabilir, {} kod dosyası, {} kod satırı",
            scan_out.details.files_scanned,
            scan_out.details.executables_analyzed,
            scan_out.details.code_files_analyzed,
            scan_out.details.total_lines_scanned
        ),
    );
    tracker.set_stage(
        AnalysisStageId::FileIdentification,
        StageStatus::Completed,
        24,
        "Folder Identification",
        None,
    );

    if cancel.is_cancelled() {
        return handle_cancel(&mut tracker, AnalysisStageId::StaticAnalysis);
    }

    // Stage 2: Static Analysis & Line-by-Line Code Summary
    tracker.set_stage(
        AnalysisStageId::StaticAnalysis,
        StageStatus::Running,
        35,
        "Static & Code Analysis",
        None,
    );

    let code_summary = if scan_out.details.code_files_analyzed > 0
        || !scan_out.details.code_findings.is_empty()
        || !scan_out.decoded_layers.is_empty()
    {
        let cs = CodeInspectionSummary {
            files_scanned: scan_out.details.code_files_analyzed,
            total_lines_scanned: scan_out.details.total_lines_scanned,
            language_summary: scan_out.languages_detected.iter().cloned().collect(),
            findings: scan_out.details.code_findings.clone(),
            decoded_layers: scan_out.decoded_layers.clone(),
        };
        evidence.ingest_code_summary(&cs);
        Some(cs)
    } else {
        None
    };

    tracker.set_stage(
        AnalysisStageId::StaticAnalysis,
        StageStatus::Completed,
        46,
        "Static & Code Analysis",
        None,
    );

    if cancel.is_cancelled() {
        return handle_cancel(&mut tracker, AnalysisStageId::ThreatIntelligence);
    }

    // Stage 3: Threat Intelligence (hash lookups for up to 4 candidate executables inside folder)
    tracker.set_stage(
        AnalysisStageId::ThreatIntelligence,
        StageStatus::Running,
        52,
        "Threat Intelligence",
        None,
    );

    let vt_key = SecretStore::get_secret(SecretKeyKind::VirusTotal)
        .ok()
        .flatten();
    if let Some(ref key) = vt_key {
        let mut checked = 0usize;
        for (rel_path, _abs_path, sha256) in scan_out.candidate_pe_paths.iter().take(4) {
            if cancel.is_cancelled() {
                break;
            }
            let vt = ctx
                .vt_client
                .lookup_file_report(
                    sha256,
                    key,
                    &ctx.db,
                    settings.virustotal_cache_hours,
                    cancel.clone(),
                )
                .await;
            if vt.found {
                if let Some(entry) = scan_out
                    .details
                    .file_entries
                    .iter_mut()
                    .find(|e| &e.relative_path == rel_path)
                {
                    entry.vt_detections = Some(vt.malicious_count + vt.suspicious_count);
                    entry.vt_malicious_count = Some(vt.malicious_count);
                    entry.vt_total = Some(vt.total_engines);
                }
                checked += 1;
            }
        }
        tracker.log(
            LogLevel::Info,
            format!(
                "Klasördeki çalıştırılabilir dosyalar için {} VirusTotal hash sorgusu tamamlandı",
                checked
            ),
        );
        tracker.set_stage(
            AnalysisStageId::ThreatIntelligence,
            StageStatus::Completed,
            64,
            "Threat Intelligence",
            None,
        );
    } else {
        tracker.log(
            LogLevel::Info,
            "VirusTotal API anahtarı yapılandırılmadığı için hash sorgusu atlandı",
        );
        tracker.set_stage(
            AnalysisStageId::ThreatIntelligence,
            StageStatus::Skipped,
            64,
            "Threat Intelligence",
            Some("API key not configured".to_string()),
        );
    }

    evidence.ingest_folder_details(&scan_out.details);

    // Stage 4: Behavior Analysis (aggregated from code + folder heuristics)
    tracker.set_stage(
        AnalysisStageId::BehaviorAnalysis,
        StageStatus::Completed,
        74,
        "Behavior Analysis",
        None,
    );

    if cancel.is_cancelled() {
        return handle_cancel(&mut tracker, AnalysisStageId::EvidenceCorrelation);
    }

    // Stage 5: Evidence Correlation & Verdict
    tracker.set_stage(
        AnalysisStageId::EvidenceCorrelation,
        StageStatus::Running,
        80,
        "Evidence Correlation",
        None,
    );

    let (verdict, fp_assessment) = evaluate_verdict(&VerdictContext {
        language: &settings.language,
        target_kind: AnalysisTargetKind::Folder,
        file_identity: None,
        pe: None,
        signature: None,
        die: None,
        floss: None,
        capa: None,
        yara_matches: &[],
        archive: None,
        url: None,
        virustotal: None,
        code_summary: code_summary.as_ref(),
        folder_details: Some(&scan_out.details),
        evidence: evidence.items(),
        limitations: evidence.limitations(),
    });

    tracker.set_stage(
        AnalysisStageId::EvidenceCorrelation,
        StageStatus::Completed,
        85,
        "Evidence Correlation",
        None,
    );

    // Stage 6: AI Investigation
    let ai_investigation = run_ai_stage(
        &mut tracker,
        &settings,
        &workspace,
        &limits,
        &evidence,
        &verdict,
        &fp_assessment,
        None,
        None,
        None,
        None,
        None,
        None,
        &[],
        None,
        None,
        None,
        code_summary.as_ref(),
        Some(&scan_out.details),
        cancel.clone(),
    )
    .await;

    // Stage 7: Report Generation
    tracker.set_stage(
        AnalysisStageId::ReportGeneration,
        StageStatus::Running,
        96,
        "Report Generation",
        None,
    );

    let elapsed_ms = tracker.started.elapsed().as_millis() as u64;
    let report = build_analysis_report(
        &settings.language,
        analysis_id.clone(),
        AnalysisTargetKind::Folder,
        elapsed_ms,
        None,
        None,
        None,
        None,
        None,
        None,
        vec![],
        None,
        None,
        None,
        code_summary,
        Some(scan_out.details),
        verdict,
        fp_assessment,
        evidence.items().to_vec(),
        evidence.limitations().to_vec(),
        ai_investigation,
    );

    tracker.persist_report(ctx.db.as_ref(), &settings, &report);

    tracker.log(LogLevel::Ok, "Klasör analiz raporu oluşturuldu");
    tracker.set_stage(
        AnalysisStageId::ReportGeneration,
        StageStatus::Completed,
        100,
        "Report Generation",
        None,
    );
    tracker.finish(
        AnalysisJobStatus::Completed,
        100,
        AnalysisStageId::ReportGeneration,
        "Analysis Completed",
        None,
    );

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
async fn run_ai_stage(
    tracker: &mut ProgressTracker,
    settings: &AppSettings,
    workspace: &IsolatedWorkspace,
    limits: &SecurityLimits,
    evidence: &EvidenceEngine,
    verdict: &crate::models::VerdictResult,
    fp_assessment: &crate::models::FalsePositiveAssessment,
    file_identity: Option<&FileIdentity>,
    pe: Option<&crate::models::PeMetadata>,
    signature: Option<&crate::models::SignatureInfo>,
    die: Option<&crate::models::DieFinding>,
    floss: Option<&crate::models::FlossFinding>,
    capa: Option<&crate::models::CapaFinding>,
    yara_matches: &[crate::models::YaraMatchInfo],
    archive: Option<&crate::models::ArchiveInspection>,
    url: Option<&UrlAnalysisDetails>,
    vt: Option<&VirusTotalReport>,
    code_summary: Option<&CodeInspectionSummary>,
    folder_details: Option<&FolderAnalysisDetails>,
    cancel: CancellationToken,
) -> Option<crate::models::AiInvestigationOutput> {
    if settings.active_ai_provider == AiProviderKind::Disabled {
        tracker.log(
            LogLevel::Info,
            "AI provider disabled — generating deterministic static report",
        );
        tracker.set_stage(
            AnalysisStageId::AiInvestigation,
            StageStatus::Skipped,
            92,
            "AI Investigation",
            Some("AI disabled".to_string()),
        );
        return None;
    }

    tracker.set_stage(
        AnalysisStageId::AiInvestigation,
        StageStatus::Running,
        88,
        "AI Investigation",
        None,
    );

    let prompt = build_investigation_prompt(
        &settings.language,
        &settings.data_sharing,
        file_identity,
        pe,
        signature,
        die,
        floss,
        capa,
        yara_matches,
        archive,
        code_summary,
        folder_details,
        url,
        vt,
        verdict,
        fp_assessment,
        evidence.items(),
        evidence.limitations(),
    );
    let valid_ids = evidence.valid_id_set();

    let result = match settings.active_ai_provider {
        AiProviderKind::AntigravityCli => {
            let model_opt = if settings.antigravity_model.trim().is_empty() {
                None
            } else {
                Some(settings.antigravity_model.as_str())
            };
            run_antigravity_investigation(
                settings.tool_paths.agy_path.as_deref(),
                model_opt,
                &prompt,
                &workspace.ai_sandbox_dir,
                &valid_ids,
                limits,
                cancel,
                |lvl, msg| tracker.log(lvl, msg),
            )
            .await
        }
        kind => {
            let secret_kind = match kind {
                AiProviderKind::OpenAi => SecretKeyKind::OpenAi,
                AiProviderKind::Anthropic => SecretKeyKind::Anthropic,
                AiProviderKind::Gemini => SecretKeyKind::Gemini,
                AiProviderKind::OpenRouter => SecretKeyKind::OpenRouter,
                AiProviderKind::DeepSeek => SecretKeyKind::DeepSeek,
                AiProviderKind::Custom => SecretKeyKind::CustomAi,
                _ => unreachable!(),
            };
            let model = match kind {
                AiProviderKind::OpenAi => settings.openai_model.as_str(),
                AiProviderKind::Anthropic => settings.anthropic_model.as_str(),
                AiProviderKind::Gemini => settings.gemini_model.as_str(),
                AiProviderKind::OpenRouter => settings.openrouter_model.as_str(),
                AiProviderKind::DeepSeek => settings.deepseek_model.as_str(),
                AiProviderKind::Custom => settings.custom_api_model.as_str(),
                _ => "",
            };
            match SecretStore::get_secret(secret_kind).ok().flatten() {
                Some(key) => {
                    tracker.log(
                        LogLevel::Info,
                        format!(
                            "AI correlating redacted evidence via {}",
                            kind.display_name()
                        ),
                    );
                    run_cloud_investigation(
                        kind,
                        &key,
                        model,
                        Some(settings.custom_api_base_url.as_str()),
                        &prompt,
                        &valid_ids,
                        limits.ai_timeout.as_secs(),
                        cancel,
                    )
                    .await
                }
                None => Err(crate::ai::provider::AiProviderError::AuthRequired(format!(
                    "{} API key not configured",
                    kind.display_name()
                ))),
            }
        }
    };

    match result {
        Ok(ai_out) => {
            tracker.log(LogLevel::Ok, "AI investigation completed and validated");
            tracker.set_stage(
                AnalysisStageId::AiInvestigation,
                StageStatus::Completed,
                93,
                "AI Investigation",
                None,
            );
            Some(ai_out)
        }
        Err(e) => {
            tracker.log(
                LogLevel::Warn,
                format!("AI investigation skipped ({e}); continuing with deterministic report"),
            );
            tracker.set_stage(
                AnalysisStageId::AiInvestigation,
                StageStatus::Skipped,
                93,
                "AI Investigation",
                Some(e.to_string()),
            );
            None
        }
    }
}

fn handle_cancel(
    tracker: &mut ProgressTracker,
    stage: AnalysisStageId,
) -> Result<AnalysisReport, String> {
    tracker.log(
        LogLevel::Warn,
        "Analysis cancelled by user; workspace cleaned up",
    );
    tracker.finish(
        AnalysisJobStatus::Cancelled,
        0,
        stage,
        "Cancelled",
        Some("Cancelled by user".to_string()),
    );
    Err("Analysis cancelled by user".to_string())
}
