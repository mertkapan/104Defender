use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// Isolated temporary workspace per analysis job.
/// Automatically cleaned up when dropped.
pub struct IsolatedWorkspace {
    _root: TempDir,
    pub work_dir: PathBuf,
    pub output_dir: PathBuf,
    pub ai_sandbox_dir: PathBuf,
}

impl IsolatedWorkspace {
    pub fn create(analysis_id: &str) -> std::io::Result<Self> {
        let safe_id: String = analysis_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(48)
            .collect();
        let root = tempfile::Builder::new()
            .prefix(&format!("104def_{}_", safe_id))
            .tempdir()?;
        let work_dir = root.path().join("work");
        let output_dir = root.path().join("out");
        let ai_sandbox_dir = root.path().join("ai_empty");
        std::fs::create_dir_all(&work_dir)?;
        std::fs::create_dir_all(&output_dir)?;
        std::fs::create_dir_all(&ai_sandbox_dir)?;
        Ok(Self {
            _root: root,
            work_dir,
            output_dir,
            ai_sandbox_dir,
        })
    }

    pub fn path(&self) -> &Path {
        self._root.path()
    }
}
