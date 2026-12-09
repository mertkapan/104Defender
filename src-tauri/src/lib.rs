pub mod ai;
pub mod analyzers;
pub mod commands;
pub mod core;
pub mod mcp;
pub mod models;
pub mod providers;
pub mod security;
pub mod state;
pub mod storage;

use std::sync::Arc;
use tauri::Manager;
use tracing_subscriber::EnvFilter;

use crate::core::job_manager::JobManager;
use crate::providers::virustotal::VirusTotalClient;
use crate::state::AppState;
use crate::storage::Database;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_target(false)
        .try_init();

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let app_data_dir = app
                .path()
                .app_local_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("104defender"));
            let db_path = app_data_dir.join("104defender.db");
            let db = Arc::new(Database::open(&db_path)?);
            let resources_dir = [
                app.path().resource_dir().ok().map(|p| p.join("resources")),
                app.path().resource_dir().ok(),
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join("resources"))),
                Some(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources")),
            ]
            .into_iter()
            .flatten()
            .find(|p| p.join("tools").is_dir() || p.join("rules").is_dir());

            app.manage(AppState {
                db,
                jobs: Arc::new(JobManager::new()),
                vt_client: Arc::new(VirusTotalClient::new()),
                resources_dir,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::preview_file,
            commands::start_file_analysis,
            commands::start_folder_analysis,
            commands::start_url_analysis,
            commands::cancel_analysis,
            commands::get_report,
            commands::list_history,
            commands::delete_history_item,
            commands::clear_history,
            commands::get_settings,
            commands::save_settings,
            commands::reset_settings,
            commands::set_api_key,
            commands::get_api_key_presence,
            commands::test_virustotal_connection,
            commands::check_antigravity_status,
            commands::launch_antigravity_login,
            commands::install_antigravity_cli,
            commands::logout_antigravity,
            commands::test_ai_provider,
            commands::list_analysis_tools,
            commands::export_report_json,
            commands::export_report_pdf_file,
        ])
        .run(tauri::generate_context!())
        .expect("error while running 104Defender application");
}
