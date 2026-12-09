use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllowedTool {
    DieCli,
    Floss,
    Capa,
    SevenZip,
    AntigravityCli,
}

impl AllowedTool {
    pub fn id(&self) -> &'static str {
        match self {
            Self::DieCli => "diec",
            Self::Floss => "floss",
            Self::Capa => "capa",
            Self::SevenZip => "7z",
            Self::AntigravityCli => "agy",
        }
    }

    pub fn candidate_names(&self) -> &'static [&'static str] {
        match self {
            Self::DieCli => &["diec.exe", "diec"],
            Self::Floss => &["floss.exe", "floss"],
            Self::Capa => &["capa.exe", "capa"],
            Self::SevenZip => &["7za.exe", "7z.exe", "7zr.exe", "7z"],
            Self::AntigravityCli => &["agy.exe", "agy.cmd", "agy"],
        }
    }
}

#[derive(Debug, Error)]
pub enum PermissionError {
    #[error("Tool executable not found or not allowlisted: {0}")]
    ToolNotFound(String),
    #[error("Unsafe or disallowed argument rejected: {0}")]
    UnsafeArgument(String),
    #[error("Tool integrity mismatch (expected {expected}, got {actual})")]
    IntegrityMismatch { expected: String, actual: String },
}

pub fn validate_arg_no_shell_injection(arg: &str) -> Result<(), PermissionError> {
    if arg.contains('\0') {
        return Err(PermissionError::UnsafeArgument(
            "Null byte in argument".to_string(),
        ));
    }
    Ok(())
}

/// Resolves an allowlisted tool path from configured explicit path, bundled resources/tools,
/// well-known install locations (for `agy`), or PATH.
pub fn resolve_allowlisted_tool(
    tool: AllowedTool,
    configured_path: Option<&str>,
    resources_tools_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(custom) = configured_path {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    if let Some(tools_dir) = resources_tools_dir {
        for name in tool.candidate_names() {
            let candidate = tools_dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
            let sub = tools_dir.join(tool.id()).join(name);
            if sub.is_file() {
                return Some(sub);
            }
        }
        // Search up to 2 nested subdirectories inside tools_dir/<tool_id>/ (e.g. portable zip extraction)
        let tool_root = tools_dir.join(tool.id());
        if tool_root.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&tool_root) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        for name in tool.candidate_names() {
                            let nested = p.join(name);
                            if nested.is_file() {
                                return Some(nested);
                            }
                        }
                    }
                }
            }
        }
    }

    if tool == AllowedTool::AntigravityCli {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let official_win = PathBuf::from(&local_app)
                .join("agy")
                .join("bin")
                .join("agy.exe");
            if official_win.is_file() {
                return Some(official_win);
            }
        }
    }

    if tool == AllowedTool::SevenZip {
        for pf in [
            r"C:\Program Files\7-Zip\7z.exe",
            r"C:\Program Files (x86)\7-Zip\7z.exe",
        ] {
            let p = PathBuf::from(pf);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in tool.candidate_names() {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    None
}
