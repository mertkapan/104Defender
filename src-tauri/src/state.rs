use std::path::PathBuf;
use std::sync::Arc;

use crate::core::job_manager::JobManager;
use crate::providers::virustotal::VirusTotalClient;
use crate::storage::Database;

pub struct AppState {
    pub db: Arc<Database>,
    pub jobs: Arc<JobManager>,
    pub vt_client: Arc<VirusTotalClient>,
    pub resources_dir: Option<PathBuf>,
}
