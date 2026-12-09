use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, State};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::ai::antigravity::{
    check_antigravity_connection, launch_official_agy_install, launch_official_agy_login,
    logout_agy_cli,
};
use crate::ai::cloud_providers::test_cloud_provider;
use crate::ai::provider::ProviderStatusReport;
use crate::analyzers::folder::count_folder_preview;
use crate::core::orchestrator::{
    run_file_analysis_pipeline, run_folder_analysis_pipeline, run_url_analysis_pipeline,
    OrchestratorContext,
};
use crate::core::report::export_report_pdf;
use crate::models::{
    AnalysisReport, ExternalToolInfo, FilePreviewInfo, HistoryRecord, StartFileAnalysisRequest,
    StartFolderAnalysisRequest, StartUrlAnalysisRequest,
};
use crate::security::limits::SecurityLimits;
use crate::security::permissions::{resolve_allowlisted_tool, AllowedTool};
use crate::security::validation::validate_file_input;
use crate::storage::{AiProviderKind, AppSettings, SecretKeyKind, SecretStore};

use crate::state::AppState;

const EMBEDDED_LOGO_PNG: &[u8] = include_bytes!("../../assets/logo.png");

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyPresence {
    pub virustotal: bool,
    pub openai: bool,
    pub anthropic: bool,
    pub gemini: bool,
    pub openrouter: bool,
    pub deepseek: bool,
    pub custom_ai: bool,
}

#[tauri::command]
pub fn preview_file(file_path: String) -> Result<FilePreviewInfo, String> {
    let p = std::path::Path::new(&file_path);
    if p.is_dir() {
        let (count, total_bytes) = count_folder_preview(p)?;
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("Klasör")
            .to_string();
        return Ok(FilePreviewInfo {
            name,
            path: file_path,
            size: total_bytes,
            extension: "folder".to_string(),
            detected_type: "Klasör / Proje Dizini".to_string(),
            is_directory: true,
            item_count: Some(count),
        });
    }

    let limits = SecurityLimits::default();
    let v = validate_file_input(&file_path, &limits).map_err(|e| e.to_string())?;
    Ok(FilePreviewInfo {
        name: v.file_name,
        path: file_path,
        size: v.size_bytes,
        extension: v.extension,
        detected_type: v.detected_type,
        is_directory: false,
        item_count: None,
    })
}

#[tauri::command]
pub async fn start_file_analysis(
    app: AppHandle,
    state: State<'_, AppState>,
    request: StartFileAnalysisRequest,
) -> Result<String, String> {
    let analysis_id = Uuid::new_v4().to_string();
    let cancel = state.jobs.register(&analysis_id);

    let ctx = Arc::new(OrchestratorContext {
        app: app.clone(),
        db: state.db.clone(),
        jobs: state.jobs.clone(),
        vt_client: state.vt_client.clone(),
        resources_dir: state.resources_dir.clone(),
    });

    let id_clone = analysis_id.clone();
    let jobs_clone = state.jobs.clone();
    tokio::spawn(async move {
        let res = run_file_analysis_pipeline(
            ctx,
            id_clone.clone(),
            request.file_path,
            request.archive_password,
            request.deep_analysis,
            cancel,
        )
        .await;
        jobs_clone.unregister(&id_clone);
        match res {
            Ok(report) => {
                let _ = app.emit("analysis://completed", report);
            }
            Err(err) => {
                let _ = app.emit(
                    "analysis://failed",
                    serde_json::json!({ "analysisId": id_clone, "error": err }),
                );
            }
        }
    });

    Ok(analysis_id)
}

#[tauri::command]
pub async fn start_folder_analysis(
    app: AppHandle,
    state: State<'_, AppState>,
    request: StartFolderAnalysisRequest,
) -> Result<String, String> {
    let analysis_id = Uuid::new_v4().to_string();
    let cancel = state.jobs.register(&analysis_id);

    let ctx = Arc::new(OrchestratorContext {
        app: app.clone(),
        db: state.db.clone(),
        jobs: state.jobs.clone(),
        vt_client: state.vt_client.clone(),
        resources_dir: state.resources_dir.clone(),
    });

    let id_clone = analysis_id.clone();
    let jobs_clone = state.jobs.clone();
    tokio::spawn(async move {
        let res = run_folder_analysis_pipeline(
            ctx,
            id_clone.clone(),
            request.folder_path,
            request.deep_analysis,
            cancel,
        )
        .await;
        jobs_clone.unregister(&id_clone);
        match res {
            Ok(report) => {
                let _ = app.emit("analysis://completed", report);
            }
            Err(err) => {
                let _ = app.emit(
                    "analysis://failed",
                    serde_json::json!({ "analysisId": id_clone, "error": err }),
                );
            }
        }
    });

    Ok(analysis_id)
}

#[tauri::command]
pub async fn start_url_analysis(
    app: AppHandle,
    state: State<'_, AppState>,
    request: StartUrlAnalysisRequest,
) -> Result<String, String> {
    let analysis_id = Uuid::new_v4().to_string();
    let cancel = state.jobs.register(&analysis_id);

    let ctx = Arc::new(OrchestratorContext {
        app: app.clone(),
        db: state.db.clone(),
        jobs: state.jobs.clone(),
        vt_client: state.vt_client.clone(),
        resources_dir: state.resources_dir.clone(),
    });

    let id_clone = analysis_id.clone();
    let jobs_clone = state.jobs.clone();
    tokio::spawn(async move {
        let res = run_url_analysis_pipeline(ctx, id_clone.clone(), request.url, cancel).await;
        jobs_clone.unregister(&id_clone);
        match res {
            Ok(report) => {
                let _ = app.emit("analysis://completed", report);
            }
            Err(err) => {
                let _ = app.emit(
                    "analysis://failed",
                    serde_json::json!({ "analysisId": id_clone, "error": err }),
                );
            }
        }
    });

    Ok(analysis_id)
}

#[tauri::command]
pub fn cancel_analysis(state: State<'_, AppState>, analysis_id: String) -> bool {
    state.jobs.cancel(&analysis_id)
}

#[tauri::command]
pub fn get_report(
    state: State<'_, AppState>,
    analysis_id: String,
) -> Result<Option<AnalysisReport>, String> {
    state.db.get_report(&analysis_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_history(
    state: State<'_, AppState>,
    query: Option<String>,
) -> Result<Vec<HistoryRecord>, String> {
    state
        .db
        .list_history(query.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_history_item(
    state: State<'_, AppState>,
    analysis_id: String,
) -> Result<bool, String> {
    state
        .db
        .delete_analysis(&analysis_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn clear_history(state: State<'_, AppState>) -> Result<usize, String> {
    state.db.clear_history().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    state.db.load_settings().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn save_settings(state: State<'_, AppState>, settings: AppSettings) -> Result<(), String> {
    state.db.save_settings(&settings).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn reset_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    let def = AppSettings::default();
    state.db.save_settings(&def).map_err(|e| e.to_string())?;
    Ok(def)
}

#[tauri::command]
pub fn set_api_key(kind: SecretKeyKind, value: String) -> Result<(), String> {
    SecretStore::set_secret(kind, &value).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_api_key_presence() -> ApiKeyPresence {
    ApiKeyPresence {
        virustotal: SecretStore::has_secret(SecretKeyKind::VirusTotal),
        openai: SecretStore::has_secret(SecretKeyKind::OpenAi),
        anthropic: SecretStore::has_secret(SecretKeyKind::Anthropic),
        gemini: SecretStore::has_secret(SecretKeyKind::Gemini),
        openrouter: SecretStore::has_secret(SecretKeyKind::OpenRouter),
        deepseek: SecretStore::has_secret(SecretKeyKind::DeepSeek),
        custom_ai: SecretStore::has_secret(SecretKeyKind::CustomAi),
    }
}

#[tauri::command]
pub async fn test_virustotal_connection(
    state: State<'_, AppState>,
    api_key_override: Option<String>,
) -> Result<String, String> {
    let key = match api_key_override.filter(|s| !s.trim().is_empty()) {
        Some(k) => k,
        None => SecretStore::get_secret(SecretKeyKind::VirusTotal)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "VirusTotal API key is not configured.".to_string())?,
    };
    state
        .vt_client
        .test_connection(&key)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn check_antigravity_status(
    state: State<'_, AppState>,
    verify_live: bool,
) -> Result<ProviderStatusReport, String> {
    let settings = state.db.load_settings().unwrap_or_default();
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let model = if settings.antigravity_model.trim().is_empty() {
        None
    } else {
        Some(settings.antigravity_model.as_str())
    };
    Ok(check_antigravity_connection(
        settings.tool_paths.agy_path.as_deref(),
        verify_live,
        model,
        tmp.path(),
        CancellationToken::new(),
    )
    .await)
}

#[tauri::command]
pub fn launch_antigravity_login(state: State<'_, AppState>) -> Result<String, String> {
    let settings = state.db.load_settings().unwrap_or_default();
    launch_official_agy_login(settings.tool_paths.agy_path.as_deref()).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn install_antigravity_cli() -> Result<String, String> {
    launch_official_agy_install().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn logout_antigravity(state: State<'_, AppState>) -> Result<String, String> {
    let settings = state.db.load_settings().unwrap_or_default();
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    logout_agy_cli(
        settings.tool_paths.agy_path.as_deref(),
        tmp.path(),
        CancellationToken::new(),
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn test_ai_provider(
    state: State<'_, AppState>,
    provider: AiProviderKind,
    model: Option<String>,
    api_key_override: Option<String>,
    custom_base_url: Option<String>,
) -> Result<ProviderStatusReport, String> {
    let settings = state.db.load_settings().unwrap_or_default();
    if provider == AiProviderKind::AntigravityCli {
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        return Ok(check_antigravity_connection(
            settings.tool_paths.agy_path.as_deref(),
            true,
            model.as_deref(),
            tmp.path(),
            CancellationToken::new(),
        )
        .await);
    }

    let (secret_kind, default_model) = match provider {
        AiProviderKind::OpenAi => (SecretKeyKind::OpenAi, settings.openai_model),
        AiProviderKind::Anthropic => (SecretKeyKind::Anthropic, settings.anthropic_model),
        AiProviderKind::Gemini => (SecretKeyKind::Gemini, settings.gemini_model),
        AiProviderKind::OpenRouter => (SecretKeyKind::OpenRouter, settings.openrouter_model),
        AiProviderKind::DeepSeek => (SecretKeyKind::DeepSeek, settings.deepseek_model),
        AiProviderKind::Custom => (SecretKeyKind::CustomAi, settings.custom_api_model),
        _ => return Err("Provider does not support connection test".to_string()),
    };

    let key = match api_key_override.filter(|s| !s.trim().is_empty()) {
        Some(k) => k,
        None => SecretStore::get_secret(secret_kind)
            .map_err(|e| e.to_string())?
            .unwrap_or_default(),
    };
    let chosen_model = model
        .filter(|m| !m.trim().is_empty())
        .unwrap_or(default_model);
    let base_url = custom_base_url.or(Some(settings.custom_api_base_url));

    Ok(test_cloud_provider(
        provider,
        &key,
        &chosen_model,
        base_url.as_deref(),
        CancellationToken::new(),
    )
    .await)
}

#[tauri::command]
pub fn list_analysis_tools(state: State<'_, AppState>) -> Vec<ExternalToolInfo> {
    let settings = state.db.load_settings().unwrap_or_default();
    let tools_dir = state.resources_dir.as_ref().map(|d| d.join("tools"));

    let specs = [
        (
            AllowedTool::AntigravityCli,
            "Google Antigravity CLI (agy)",
            settings.tool_paths.agy_path.as_deref(),
            "Google Terms of Service",
            false,
        ),
        (
            AllowedTool::DieCli,
            "Detect It Easy CLI (diec)",
            settings.tool_paths.diec_path.as_deref(),
            "MIT",
            false,
        ),
        (
            AllowedTool::Floss,
            "Mandiant FLOSS",
            settings.tool_paths.floss_path.as_deref(),
            "Apache-2.0",
            false,
        ),
        (
            AllowedTool::Capa,
            "Mandiant CAPA",
            settings.tool_paths.capa_path.as_deref(),
            "Apache-2.0",
            false,
        ),
        (
            AllowedTool::SevenZip,
            "7-Zip CLI (7z/7za)",
            settings.tool_paths.seven_zip_path.as_deref(),
            "LGPL-2.1 / BSD-3-Clause",
            false,
        ),
    ];

    let mut list: Vec<ExternalToolInfo> = specs
        .into_iter()
        .map(|(tool, name, custom, license, req)| {
            let resolved = resolve_allowlisted_tool(tool, custom, tools_dir.as_deref());
            ExternalToolInfo {
                id: tool.id().to_string(),
                name: name.to_string(),
                available: resolved.is_some(),
                path: resolved.map(|p| p.to_string_lossy().to_string()),
                version: None,
                license: license.to_string(),
                required_for_mvp: req,
            }
        })
        .collect();

    list.push(ExternalToolInfo {
        id: "yara_x".to_string(),
        name: "YARA-X Engine (Built-in)".to_string(),
        available: true,
        path: Some("Compiled Rust Engine v1.25".to_string()),
        version: Some("1.25.0".to_string()),
        license: "BSD-3-Clause".to_string(),
        required_for_mvp: true,
    });

    list
}

#[tauri::command]
pub fn export_report_json(
    state: State<'_, AppState>,
    analysis_id: String,
    output_path: String,
) -> Result<String, String> {
    let report = state
        .db
        .get_report(&analysis_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Report not found in database".to_string())?;
    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    std::fs::write(&output_path, json).map_err(|e| format!("Failed to write JSON: {e}"))?;
    Ok(output_path)
}

#[tauri::command]
pub fn export_report_pdf_file(
    state: State<'_, AppState>,
    analysis_id: String,
    output_path: String,
) -> Result<String, String> {
    let report = state
        .db
        .get_report(&analysis_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Report not found in database".to_string())?;
    export_report_pdf(
        &report,
        std::path::Path::new(&output_path),
        Some(EMBEDDED_LOGO_PNG),
    )?;
    Ok(output_path)
}

#[allow(dead_code)]
fn _unused_map_guard(_m: HashMap<String, String>) {}
