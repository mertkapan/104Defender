use serde_json::Value;
use std::path::Path;
use tokio_util::sync::CancellationToken;

use crate::models::{CapaCapability, CapaFinding};
use crate::security::limits::SecurityLimits;
use crate::security::permissions::{resolve_allowlisted_tool, AllowedTool};
use crate::security::process_runner::{SecureProcessRequest, SecureProcessRunner};

pub async fn run_capa_analysis(
    target_path: &Path,
    working_dir: &Path,
    configured_path: Option<&str>,
    resources_tools_dir: Option<&Path>,
    limits: &SecurityLimits,
    cancel: CancellationToken,
) -> CapaFinding {
    let exe =
        match resolve_allowlisted_tool(AllowedTool::Capa, configured_path, resources_tools_dir) {
            Some(p) => p,
            None => {
                return CapaFinding {
                    tool_available: false,
                    capabilities: vec![],
                    error: Some("Mandiant CAPA CLI (capa) is not installed.".to_string()),
                };
            }
        };

    let runner = SecureProcessRunner::new(*limits);
    let args = vec!["-j".to_string(), target_path.to_string_lossy().to_string()];

    let output = match runner
        .run(SecureProcessRequest {
            tool: AllowedTool::Capa,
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
            return CapaFinding {
                tool_available: true,
                capabilities: vec![],
                error: Some(e.to_string()),
            };
        }
    };

    parse_capa_json(&output.stdout, output.stderr)
}

pub fn parse_capa_json(stdout: &str, stderr: String) -> CapaFinding {
    let mut capabilities = Vec::new();
    let val: Value = match serde_json::from_str(stdout.trim()) {
        Ok(v) => v,
        Err(_) => {
            return CapaFinding {
                tool_available: true,
                capabilities,
                error: if stderr.trim().is_empty() {
                    Some("CAPA did not emit valid JSON output.".to_string())
                } else {
                    Some(stderr.trim().to_string())
                },
            };
        }
    };

    if let Some(rules) = val.get("rules").and_then(|r| r.as_object()) {
        for (rule_name, rule_val) in rules {
            let meta = rule_val.get("meta");
            let namespace = meta
                .and_then(|m| m.get("namespace"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            let mut attack_tactics = Vec::new();
            let mut attack_techniques = Vec::new();
            if let Some(attacks) = meta
                .and_then(|m| m.get("attack"))
                .and_then(|v| v.as_array())
            {
                for a in attacks {
                    if let Some(t) = a.get("tactic").and_then(|s| s.as_str()) {
                        if !attack_tactics.contains(&t.to_string()) {
                            attack_tactics.push(t.to_string());
                        }
                    }
                    let tech = a.get("technique").and_then(|s| s.as_str()).unwrap_or("");
                    let id = a.get("id").and_then(|s| s.as_str()).unwrap_or("");
                    let entry = if !id.is_empty() && !tech.is_empty() {
                        format!("{id}: {tech}")
                    } else if !tech.is_empty() {
                        tech.to_string()
                    } else {
                        id.to_string()
                    };
                    if !entry.is_empty() && !attack_techniques.contains(&entry) {
                        attack_techniques.push(entry);
                    }
                }
            }

            let mut mbc = Vec::new();
            if let Some(mbcs) = meta.and_then(|m| m.get("mbc")).and_then(|v| v.as_array()) {
                for m in mbcs {
                    if let Some(bh) = m.get("behavior").and_then(|s| s.as_str()) {
                        mbc.push(bh.to_string());
                    }
                }
            }

            let match_count = rule_val
                .get("matches")
                .and_then(|m| m.as_array())
                .map(|a| a.len())
                .unwrap_or(1);

            capabilities.push(CapaCapability {
                name: rule_name.clone(),
                namespace,
                attack_tactics,
                attack_techniques,
                mbc,
                match_count,
            });
        }
    }

    CapaFinding {
        tool_available: true,
        capabilities,
        error: None,
    }
}
