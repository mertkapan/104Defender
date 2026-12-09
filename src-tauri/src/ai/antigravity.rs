use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use crate::ai::provider::{
    AiProviderError, AntigravityModelOption, AntigravityQuotaBucket, AntigravityQuotaGroup,
    ProviderConnectionState, ProviderStatusReport,
};
use crate::ai::response_schema::{ai_output_json_schema_str, parse_and_validate_ai_response};
use crate::models::{AiInvestigationOutput, LogLevel};
use crate::security::limits::SecurityLimits;
use crate::security::permissions::{resolve_allowlisted_tool, AllowedTool};
use crate::security::process_runner::{
    ProcessRunnerError, SecureProcessRequest, SecureProcessRunner,
};

pub fn detect_antigravity_cli(configured_path: Option<&str>) -> Option<std::path::PathBuf> {
    resolve_allowlisted_tool(AllowedTool::AntigravityCli, configured_path, None)
}

pub async fn fetch_antigravity_models(
    exe: &Path,
    working_dir: &Path,
    cancel: CancellationToken,
) -> Vec<AntigravityModelOption> {
    let runner = SecureProcessRunner::new(SecurityLimits::default());
    let args = vec!["models".to_string()];
    let out = runner
        .run(SecureProcessRequest {
            tool: AllowedTool::AntigravityCli,
            executable: exe,
            args: &args,
            working_dir,
            timeout: Duration::from_secs(12),
            max_output_bytes: 128 * 1024,
            max_memory_bytes: 256 * 1024 * 1024,
            clear_sensitive_env: true,
            cancel,
        })
        .await;

    let mut list = Vec::new();
    if let Ok(o) = out {
        for line in o.stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("Fetching") {
                continue;
            }
            if let Some((id, label)) = trimmed.split_once('\t') {
                list.push(AntigravityModelOption {
                    id: id.trim().to_string(),
                    label: label.trim().to_string(),
                });
            }
        }
    }
    list
}

fn parse_usage_json(stdout: &str) -> Option<(bool, Vec<AntigravityQuotaGroup>, Option<String>)> {
    let val: Value = serde_json::from_str(stdout.trim()).ok()?;
    let status = val.get("status").and_then(|s| s.as_str()).unwrap_or("");
    if status != "SUCCESS" {
        let err = val
            .get("error")
            .and_then(|s| s.as_str())
            .map(|s| s.to_string());
        return Some((false, vec![], err));
    }
    let mut groups = Vec::new();
    if let Some(arr) = val
        .pointer("/command/data/groups")
        .and_then(|g| g.as_array())
    {
        for g in arr {
            let name = g
                .get("name")
                .and_then(|s| s.as_str())
                .unwrap_or("Models")
                .to_string();
            let description = g
                .get("description")
                .and_then(|s| s.as_str())
                .map(|s| s.to_string());
            let mut buckets = Vec::new();
            if let Some(b_arr) = g.get("buckets").and_then(|b| b.as_array()) {
                for b in b_arr {
                    let frac = b
                        .get("remaining_fraction")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0);
                    buckets.push(AntigravityQuotaBucket {
                        id: b
                            .get("id")
                            .and_then(|s| s.as_str())
                            .unwrap_or("")
                            .to_string(),
                        name: b
                            .get("name")
                            .and_then(|s| s.as_str())
                            .unwrap_or("")
                            .to_string(),
                        window: b
                            .get("window")
                            .and_then(|s| s.as_str())
                            .unwrap_or("")
                            .to_string(),
                        remaining_pct: (frac.clamp(0.0, 1.0) * 100.0).round() as u8,
                        reset_time: b
                            .get("reset_time")
                            .and_then(|s| s.as_str())
                            .map(|s| s.to_string()),
                        description: b
                            .get("description")
                            .and_then(|s| s.as_str())
                            .map(|s| s.to_string()),
                    });
                }
            }
            groups.push(AntigravityQuotaGroup {
                name,
                description,
                buckets,
            });
        }
    }
    Some((true, groups, None))
}

pub async fn check_antigravity_connection(
    configured_path: Option<&str>,
    verify_live_model: bool,
    model: Option<&str>,
    working_dir: &Path,
    cancel: CancellationToken,
) -> ProviderStatusReport {
    let exe = match detect_antigravity_cli(configured_path) {
        Some(p) => p,
        None => {
            return ProviderStatusReport {
                provider: "antigravity_cli".to_string(),
                state: ProviderConnectionState::CliNotInstalled,
                message: "Google Antigravity CLI (agy) bulunamadı. Aşağıdan tek tıkla resmi kurulum başlatabilirsiniz.".to_string(),
                cli_path: None,
                cli_version: None,
                available_models: vec![],
                quota_groups: vec![],
            };
        }
    };

    let runner = SecureProcessRunner::new(SecurityLimits::default());

    let ver_out = runner
        .run(SecureProcessRequest {
            tool: AllowedTool::AntigravityCli,
            executable: &exe,
            args: &["--version".to_string()],
            working_dir,
            timeout: Duration::from_secs(8),
            max_output_bytes: 64 * 1024,
            max_memory_bytes: 256 * 1024 * 1024,
            clear_sensitive_env: true,
            cancel: cancel.clone(),
        })
        .await;

    let cli_version = ver_out
        .ok()
        .and_then(|o| o.stdout.lines().next().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty());

    // Fetch real quota & auth state with zero model token usage via `/usage`
    let usage_out = runner
        .run(SecureProcessRequest {
            tool: AllowedTool::AntigravityCli,
            executable: &exe,
            args: &[
                "-p".to_string(),
                "/usage".to_string(),
                "--output-format".to_string(),
                "json".to_string(),
                "--print-timeout".to_string(),
                "12s".to_string(),
            ],
            working_dir,
            timeout: Duration::from_secs(15),
            max_output_bytes: 256 * 1024,
            max_memory_bytes: 512 * 1024 * 1024,
            clear_sensitive_env: true,
            cancel: cancel.clone(),
        })
        .await;

    let models = fetch_antigravity_models(&exe, working_dir, cancel.clone()).await;

    let mut quota_groups = Vec::new();
    if let Ok(ref uo) = usage_out {
        if let Some((ok, groups, err)) = parse_usage_json(&uo.stdout) {
            if ok {
                quota_groups = groups;
                if !verify_live_model {
                    return ProviderStatusReport {
                        provider: "antigravity_cli".to_string(),
                        state: ProviderConnectionState::Connected,
                        message: format!(
                            "Bağlı ve oturum aktif (agy {}). Kota bilgileri canlı alındı.",
                            cli_version.as_deref().unwrap_or("")
                        ),
                        cli_path: Some(exe.to_string_lossy().to_string()),
                        cli_version,
                        available_models: models,
                        quota_groups,
                    };
                }
            } else if let Some(e) = err {
                let mut report = classify_agy_probe_output(&exe, &uo.stdout, &e, uo.exit_code);
                report.cli_version = cli_version;
                report.available_models = models;
                return report;
            }
        } else {
            let combined = format!("{}\n{}", uo.stdout, uo.stderr).to_ascii_lowercase();
            if combined.contains("authentication required")
                || combined.contains("not logged in")
                || combined.contains("sign in")
            {
                return ProviderStatusReport {
                    provider: "antigravity_cli".to_string(),
                    state: ProviderConnectionState::AuthRequired,
                    message: "Google oturumu açılması gerekiyor. 'Google Hesabı ile Giriş Yap' butonuna tıklayın.".to_string(),
                    cli_path: Some(exe.to_string_lossy().to_string()),
                    cli_version,
                    available_models: models,
                    quota_groups: vec![],
                };
            }
        }
    }

    if !verify_live_model {
        return ProviderStatusReport {
            provider: "antigravity_cli".to_string(),
            state: ProviderConnectionState::Connected,
            message: format!(
                "Antigravity CLI algılandı ({}). Canlı model testi için Bağlantıyı Test Et'e basın.",
                cli_version.as_deref().unwrap_or("agy")
            ),
            cli_path: Some(exe.to_string_lossy().to_string()),
            cli_version,
            available_models: models,
            quota_groups,
        };
    }

    // Live model probe
    let mut args = vec![
        "-p".to_string(),
        "Reply with exactly: OK".to_string(),
        "--output-format".to_string(),
        "json".to_string(),
        "--print-timeout".to_string(),
        "25s".to_string(),
        "--disable-slash-commands".to_string(),
    ];
    if let Some(m) = model.filter(|s| !s.trim().is_empty()) {
        args.push("--model".to_string());
        args.push(m.trim().to_string());
    }

    let out = runner
        .run(SecureProcessRequest {
            tool: AllowedTool::AntigravityCli,
            executable: &exe,
            args: &args,
            working_dir,
            timeout: Duration::from_secs(30),
            max_output_bytes: 512 * 1024,
            max_memory_bytes: 512 * 1024 * 1024,
            clear_sensitive_env: true,
            cancel,
        })
        .await;

    match out {
        Ok(o) => {
            let mut rep = classify_agy_probe_output(&exe, &o.stdout, &o.stderr, o.exit_code);
            rep.cli_version = cli_version;
            rep.available_models = models;
            rep.quota_groups = quota_groups;
            rep
        }
        Err(ProcessRunnerError::TimedOut { .. }) => ProviderStatusReport {
            provider: "antigravity_cli".to_string(),
            state: ProviderConnectionState::Unavailable,
            message: "Antigravity CLI bağlantı testi zaman aşımına uğradı.".to_string(),
            cli_path: Some(exe.to_string_lossy().to_string()),
            cli_version,
            available_models: models,
            quota_groups,
        },
        Err(e) => ProviderStatusReport {
            provider: "antigravity_cli".to_string(),
            state: ProviderConnectionState::Unavailable,
            message: e.to_string(),
            cli_path: Some(exe.to_string_lossy().to_string()),
            cli_version,
            available_models: models,
            quota_groups,
        },
    }
}

fn classify_agy_probe_output(
    exe: &Path,
    stdout: &str,
    stderr: &str,
    exit_code: Option<i32>,
) -> ProviderStatusReport {
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    let path_str = Some(exe.to_string_lossy().to_string());

    if combined.contains("authentication required")
        || combined.contains("not logged in")
        || combined.contains("sign in")
    {
        return ProviderStatusReport {
            provider: "antigravity_cli".to_string(),
            state: ProviderConnectionState::AuthRequired,
            message: "Google oturumu gerekli. Resmi giriş akışını başlatmak için 'Google Hesabı ile Giriş Yap' butonuna tıklayın.".to_string(),
            cli_path: path_str,
            cli_version: None,
            available_models: vec![],
            quota_groups: vec![],
        };
    }
    if combined.contains("expired") || combined.contains("invalid_grant") {
        return ProviderStatusReport {
            provider: "antigravity_cli".to_string(),
            state: ProviderConnectionState::AuthExpired,
            message:
                "Antigravity CLI oturum süresi doldu. Resmi CLI girişi ile yeniden oturum açın."
                    .to_string(),
            cli_path: path_str,
            cli_version: None,
            available_models: vec![],
            quota_groups: vec![],
        };
    }
    if combined.contains("rate limit")
        || combined.contains("quota")
        || combined.contains("429")
        || combined.contains("resource_exhausted")
    {
        return ProviderStatusReport {
            provider: "antigravity_cli".to_string(),
            state: ProviderConnectionState::RateLimited,
            message: "Antigravity CLI kota veya hız sınırına ulaşıldı.".to_string(),
            cli_path: path_str,
            cli_version: None,
            available_models: vec![],
            quota_groups: vec![],
        };
    }

    if let Ok(val) = serde_json::from_str::<Value>(stdout.trim()) {
        let status = val.get("status").and_then(|s| s.as_str()).unwrap_or("");
        if status == "SUCCESS" {
            return ProviderStatusReport {
                provider: "antigravity_cli".to_string(),
                state: ProviderConnectionState::Connected,
                message: "Google Antigravity CLI canlı bağlantısı ve model yanıtı doğrulandı."
                    .to_string(),
                cli_path: path_str,
                cli_version: None,
                available_models: vec![],
                quota_groups: vec![],
            };
        }
        if let Some(err) = val.get("error").and_then(|s| s.as_str()) {
            return ProviderStatusReport {
                provider: "antigravity_cli".to_string(),
                state: ProviderConnectionState::Unavailable,
                message: format!("Antigravity CLI hatası: {err}"),
                cli_path: path_str,
                cli_version: None,
                available_models: vec![],
                quota_groups: vec![],
            };
        }
    }

    if exit_code == Some(0) {
        ProviderStatusReport {
            provider: "antigravity_cli".to_string(),
            state: ProviderConnectionState::Connected,
            message: "Google Antigravity CLI bağlantısı hazır.".to_string(),
            cli_path: path_str,
            cli_version: None,
            available_models: vec![],
            quota_groups: vec![],
        }
    } else {
        ProviderStatusReport {
            provider: "antigravity_cli".to_string(),
            state: ProviderConnectionState::Unavailable,
            message: if stderr.trim().is_empty() {
                "Antigravity CLI kontrolü başarısız oldu.".to_string()
            } else {
                stderr.trim().to_string()
            },
            cli_path: path_str,
            cli_version: None,
            available_models: vec![],
            quota_groups: vec![],
        }
    }
}

/// Launches official interactive `agy` authentication in a new Windows console window.
pub fn launch_official_agy_login(configured_path: Option<&str>) -> Result<String, AiProviderError> {
    let exe = detect_antigravity_cli(configured_path).ok_or(AiProviderError::NotInstalled)?;
    #[cfg(windows)]
    {
        use std::process::Command;
        Command::new("cmd.exe")
            .args([
                "/C",
                "start",
                "104Defender - Google Antigravity CLI Giriş",
                &exe.to_string_lossy(),
            ])
            .spawn()
            .map_err(|e| AiProviderError::Unavailable(e.to_string()))?;
        Ok("Resmi Google Antigravity CLI giriş penceresi açıldı. Tarayıcıdan oturum açtıktan sonra 'Yenile / Test Et' butonuna tıklayın.".to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = exe;
        Err(AiProviderError::Unavailable(
            "Interactive CLI launcher is configured for Windows.".to_string(),
        ))
    }
}

/// Launches official PowerShell installer for `agy` only after explicit user click.
pub fn launch_official_agy_install() -> Result<String, AiProviderError> {
    #[cfg(windows)]
    {
        use std::process::Command;
        Command::new("cmd.exe")
            .args([
                "/C",
                "start",
                "104Defender - Antigravity CLI Kurulumu",
                "powershell.exe",
                "-NoExit",
                "-Command",
                "irm https://antigravity.google/cli/install.ps1 | iex",
            ])
            .spawn()
            .map_err(|e| AiProviderError::Unavailable(e.to_string()))?;
        Ok("Resmi Antigravity CLI kurulum penceresi açıldı. Kurulum bitince Yenile butonuna basın.".to_string())
    }
    #[cfg(not(windows))]
    {
        Err(AiProviderError::Unavailable("Windows only".to_string()))
    }
}

pub async fn logout_agy_cli(
    configured_path: Option<&str>,
    working_dir: &Path,
    cancel: CancellationToken,
) -> Result<String, AiProviderError> {
    let exe = detect_antigravity_cli(configured_path).ok_or(AiProviderError::NotInstalled)?;
    let runner = SecureProcessRunner::new(SecurityLimits::default());
    let out = runner
        .run(SecureProcessRequest {
            tool: AllowedTool::AntigravityCli,
            executable: &exe,
            args: &[
                "-p".to_string(),
                "/logout".to_string(),
                "--output-format".to_string(),
                "json".to_string(),
            ],
            working_dir,
            timeout: Duration::from_secs(12),
            max_output_bytes: 64 * 1024,
            max_memory_bytes: 256 * 1024 * 1024,
            clear_sensitive_env: true,
            cancel,
        })
        .await
        .map_err(|e| AiProviderError::Unavailable(e.to_string()))?;

    if out.exit_code == Some(0) {
        Ok("Antigravity CLI oturumu kapatıldı.".to_string())
    } else {
        Ok(format!("Çıkış yanıtı: {}", out.stdout.trim()))
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_antigravity_investigation<F>(
    configured_path: Option<&str>,
    model: Option<&str>,
    prompt: &str,
    isolated_empty_dir: &Path,
    valid_evidence_ids: &HashSet<String>,
    limits: &SecurityLimits,
    cancel: CancellationToken,
    mut on_log: F,
) -> Result<AiInvestigationOutput, AiProviderError>
where
    F: FnMut(LogLevel, String) + Send,
{
    let exe = detect_antigravity_cli(configured_path).ok_or(AiProviderError::NotInstalled)?;
    on_log(
        LogLevel::Info,
        "Yapay zekâ incelemesi Google Antigravity CLI ile başlatıldı".to_string(),
    );

    let schema_path = isolated_empty_dir.join("report_schema.json");
    std::fs::write(&schema_path, ai_output_json_schema_str())
        .map_err(|e| AiProviderError::Unavailable(e.to_string()))?;

    let runner = SecureProcessRunner::new(*limits);
    for use_schema in [true, false] {
        let mut args = vec![
            "-p".to_string(),
            prompt.to_string(),
            "--output-format".to_string(),
            "stream-json".to_string(),
            "--print-timeout".to_string(),
            format!("{}s", limits.ai_timeout.as_secs()),
            "--disable-slash-commands".to_string(),
            "--sandbox".to_string(),
        ];
        if use_schema {
            args.push("--json-schema".to_string());
            args.push(schema_path.to_string_lossy().to_string());
        }
        if let Some(m) = model.filter(|s| !s.trim().is_empty()) {
            args.push("--model".to_string());
            args.push(m.trim().to_string());
        }

        let mut final_result_json: Option<Value> = None;
        let mut accumulated_text = String::new();
        let mut detected_model = model.map(|s| s.to_string());
        let mut logged_reasoning = false;

        let output = runner
            .run_streaming_lines(
                SecureProcessRequest {
                    tool: AllowedTool::AntigravityCli,
                    executable: &exe,
                    args: &args,
                    working_dir: isolated_empty_dir,
                    timeout: limits.ai_timeout,
                    max_output_bytes: 4 * 1024 * 1024,
                    max_memory_bytes: limits.tool_max_memory_bytes,
                    clear_sensitive_env: true,
                    cancel: cancel.clone(),
                },
                |line| {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        return;
                    }
                    if let Ok(ev) = serde_json::from_str::<Value>(trimmed) {
                        let ev_type = ev.get("event").and_then(|s| s.as_str()).unwrap_or("");
                        match ev_type {
                            "init" => {
                                if let Some(m) = ev.pointer("/init/model").and_then(|v| v.as_str()) {
                                    detected_model = Some(m.to_string());
                                }
                                on_log(
                                    LogLevel::Info,
                                    format!(
                                        "Antigravity CLI izole oturumda başlatıldı (model: {})",
                                        detected_model.as_deref().unwrap_or("varsayılan")
                                    ),
                                );
                            }
                            "step_update" => {
                                let step_type = ev
                                    .pointer("/step_update/step_type")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                let state = ev
                                    .pointer("/step_update/state")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                if step_type == "thought" && !logged_reasoning {
                                    logged_reasoning = true;
                                    on_log(
                                        LogLevel::Info,
                                        "Yapay zekâ tüm statik kanıtları ve gizli katmanları adım adım yorumluyor...".to_string(),
                                    );
                                } else if step_type == "tool" {
                                    let tool_name = ev
                                        .pointer("/step_update/tool_name")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("tool");
                                    if state == "ACTIVE" {
                                        on_log(LogLevel::Info, format!("AI araç adımı: {tool_name}"));
                                    } else if state == "DONE" {
                                        on_log(
                                            LogLevel::Ok,
                                            format!("AI araç adımı tamamlandı: {tool_name}"),
                                        );
                                    }
                                } else if step_type == "agent_response" {
                                    if let Some(delta) = ev
                                        .pointer("/step_update/text_delta")
                                        .and_then(|v| v.as_str())
                                    {
                                        accumulated_text.push_str(delta);
                                    }
                                }
                            }
                            "result" => {
                                if let Some(res) = ev.get("result") {
                                    final_result_json = Some(res.clone());
                                }
                            }
                            _ => {}
                        }
                    }
                },
            )
            .await
            .map_err(|e| match e {
                ProcessRunnerError::Cancelled { .. } => AiProviderError::Cancelled,
                ProcessRunnerError::TimedOut { secs, .. } => AiProviderError::Timeout(secs),
                other => AiProviderError::Unavailable(other.to_string()),
            })?;

        if let Some(ref res_obj) = final_result_json {
            let status = res_obj.get("status").and_then(|s| s.as_str()).unwrap_or("");
            if status != "SUCCESS" {
                let err_msg = res_obj
                    .get("error")
                    .and_then(|s| s.as_str())
                    .unwrap_or("Antigravity CLI çalıştırması başarısız oldu");
                let lower = err_msg.to_ascii_lowercase();
                if lower.contains("authentication required") {
                    return Err(AiProviderError::AuthRequired(err_msg.to_string()));
                }
                if lower.contains("expired") {
                    return Err(AiProviderError::AuthExpired(err_msg.to_string()));
                }
                if lower.contains("rate limit") || lower.contains("quota") || lower.contains("429")
                {
                    return Err(AiProviderError::RateLimited(err_msg.to_string()));
                }
                if use_schema && (lower.contains("schema") || lower.contains("invalid_argument")) {
                    on_log(
                        LogLevel::Info,
                        "Model JSON şema kısıtını desteklemedi; standart JSON modu ile yeniden deneniyor...".to_string(),
                    );
                    continue;
                }
                return Err(AiProviderError::Unavailable(err_msg.to_string()));
            }

            let structured = res_obj.get("structured_output");
            let resp_text = res_obj
                .get("response")
                .and_then(|s| s.as_str())
                .unwrap_or(&accumulated_text);

            on_log(
                LogLevel::Ok,
                "Yapay zekâ kanıt korelasyonu ve yapılandırılmış JSON doğrulandı".to_string(),
            );
            return parse_and_validate_ai_response(
                resp_text,
                structured,
                valid_evidence_ids,
                "Google Antigravity CLI",
                detected_model,
            )
            .map_err(AiProviderError::InvalidOutput);
        }

        let combined_err = output.stderr.trim();
        if combined_err
            .to_ascii_lowercase()
            .contains("authentication required")
        {
            return Err(AiProviderError::AuthRequired(combined_err.to_string()));
        }
        if !accumulated_text.trim().is_empty() {
            if let Ok(parsed) = parse_and_validate_ai_response(
                &accumulated_text,
                None,
                valid_evidence_ids,
                "Google Antigravity CLI",
                detected_model,
            ) {
                return Ok(parsed);
            }
        }

        if !use_schema {
            return Err(AiProviderError::Unavailable(if combined_err.is_empty() {
                "Antigravity CLI yanıt üretmedi".to_string()
            } else {
                combined_err.to_string()
            }));
        }
        on_log(
            LogLevel::Info,
            "Antigravity CLI uyumluluk modu ile tekrar deneniyor...".to_string(),
        );
    }

    Err(AiProviderError::Unavailable(
        "Antigravity CLI yanıt üretmedi".to_string(),
    ))
}
