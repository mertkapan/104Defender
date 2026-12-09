use serde_json::Value;
use std::path::Path;
use tokio_util::sync::CancellationToken;

use crate::models::DieFinding;
use crate::security::limits::SecurityLimits;
use crate::security::permissions::{resolve_allowlisted_tool, AllowedTool};
use crate::security::process_runner::{SecureProcessRequest, SecureProcessRunner};

pub async fn run_die_analysis(
    target_path: &Path,
    working_dir: &Path,
    configured_path: Option<&str>,
    resources_tools_dir: Option<&Path>,
    limits: &SecurityLimits,
    cancel: CancellationToken,
) -> DieFinding {
    let exe =
        match resolve_allowlisted_tool(AllowedTool::DieCli, configured_path, resources_tools_dir) {
            Some(p) => p,
            None => {
                return DieFinding {
                    tool_available: false,
                    file_type: None,
                    compiler: vec![],
                    language: vec![],
                    packer: vec![],
                    linker: vec![],
                    raw_detections: vec![],
                    error: Some("Detect It Easy CLI (diec) is not installed.".to_string()),
                };
            }
        };

    let runner = SecureProcessRunner::new(*limits);
    let args = vec!["-j".to_string(), target_path.to_string_lossy().to_string()];

    let output = match runner
        .run(SecureProcessRequest {
            tool: AllowedTool::DieCli,
            executable: &exe,
            args: &args,
            working_dir,
            timeout: limits.tool_timeout,
            max_output_bytes: limits.tool_max_output_bytes,
            max_memory_bytes: limits.tool_max_memory_bytes,
            clear_sensitive_env: true,
            cancel,
        })
        .await
    {
        Ok(out) => out,
        Err(e) => {
            return DieFinding {
                tool_available: true,
                file_type: None,
                compiler: vec![],
                language: vec![],
                packer: vec![],
                linker: vec![],
                raw_detections: vec![],
                error: Some(e.to_string()),
            };
        }
    };

    parse_die_json(&output.stdout, output.stderr)
}

pub fn parse_die_json(stdout: &str, stderr: String) -> DieFinding {
    let mut file_type = None;
    let mut compiler = Vec::new();
    let mut language = Vec::new();
    let mut packer = Vec::new();
    let mut linker = Vec::new();
    let mut raw_detections = Vec::new();

    if let Ok(val) = serde_json::from_str::<Value>(stdout.trim()) {
        if let Some(detects) = val.get("detects").and_then(|d| d.as_array()) {
            for item in detects {
                if let Some(ft) = item.get("filetype").and_then(|v| v.as_str()) {
                    file_type = Some(ft.to_string());
                }
                if let Some(vals) = item.get("values").and_then(|v| v.as_array()) {
                    for v in vals {
                        let kind = v.get("type").and_then(|s| s.as_str()).unwrap_or("");
                        let name = v.get("name").and_then(|s| s.as_str()).unwrap_or("");
                        let ver = v.get("version").and_then(|s| s.as_str()).unwrap_or("");
                        let label = if ver.is_empty() {
                            name.to_string()
                        } else {
                            format!("{} {}", name, ver)
                        };
                        if !label.is_empty() {
                            raw_detections.push(format!("{}: {}", kind, label));
                            match kind.to_ascii_lowercase().as_str() {
                                "compiler" => compiler.push(label),
                                "language" => language.push(label),
                                "packer" | "protector" | "cryptor" => packer.push(label),
                                "linker" => linker.push(label),
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    } else if !stdout.trim().is_empty() {
        for line in stdout.lines().take(30) {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                raw_detections.push(trimmed.to_string());
            }
        }
    }

    let err = if raw_detections.is_empty() && !stderr.trim().is_empty() {
        Some(stderr.trim().to_string())
    } else {
        None
    };

    DieFinding {
        tool_available: true,
        file_type,
        compiler,
        language,
        packer,
        linker,
        raw_detections,
        error: err,
    }
}
