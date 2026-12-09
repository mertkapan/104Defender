use regex::Regex;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;
use tokio_util::sync::CancellationToken;

use crate::models::FlossFinding;
use crate::security::limits::SecurityLimits;
use crate::security::permissions::{resolve_allowlisted_tool, AllowedTool};
use crate::security::process_runner::{SecureProcessRequest, SecureProcessRunner};
use crate::security::redaction::SecretRedactor;

fn net_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(https?://[^\s'\x22<>]{4,}|(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|me|cc|tk|pw)\b|\b\d{1,3}(?:\.\d{1,3}){3}\b)")
            .expect("valid regex")
    })
}

fn sensitive_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(Login Data|Cookies|Local State|wallet\.dat|Software\\Microsoft\\Windows\\CurrentVersion\\Run|schtasks|powershell|cmd\.exe|AppData|Roaming|lsass|mimikatz|discord|telegram)")
            .expect("valid regex")
    })
}

pub async fn run_floss_analysis(
    target_path: &Path,
    working_dir: &Path,
    configured_path: Option<&str>,
    resources_tools_dir: Option<&Path>,
    limits: &SecurityLimits,
    cancel: CancellationToken,
) -> FlossFinding {
    if let Some(exe) =
        resolve_allowlisted_tool(AllowedTool::Floss, configured_path, resources_tools_dir)
    {
        let runner = SecureProcessRunner::new(*limits);
        let args = vec![
            "-j".to_string(),
            "--no".to_string(),
            "tight".to_string(),
            target_path.to_string_lossy().to_string(),
        ];

        match runner
            .run(SecureProcessRequest {
                tool: AllowedTool::Floss,
                executable: &exe,
                args: &args,
                working_dir,
                timeout: limits.tool_timeout,
                max_output_bytes: limits.tool_max_output_bytes,
                max_memory_bytes: limits.tool_max_memory_bytes,
                clear_sensitive_env: true,
                cancel: cancel.clone(),
            })
            .await
        {
            Ok(out) => {
                if let Some(parsed) = parse_floss_json(&out.stdout) {
                    return parsed;
                }
            }
            Err(e) => {
                let mut fallback = extract_builtin_strings_fallback(target_path);
                fallback.error = Some(format!(
                    "FLOSS failed ({e}); built-in static string extractor used."
                ));
                return fallback;
            }
        }
    }

    extract_builtin_strings_fallback(target_path)
}

pub fn parse_floss_json(stdout: &str) -> Option<FlossFinding> {
    let val: Value = serde_json::from_str(stdout.trim()).ok()?;
    let strings_obj = val.get("strings")?;

    let mut all_strings = Vec::new();
    let mut total = 0usize;
    let mut decoded_count = 0usize;
    let mut stack_count = 0usize;

    if let Some(arr) = strings_obj.get("static_strings").and_then(|v| v.as_array()) {
        total += arr.len();
        for item in arr.iter().take(1500) {
            if let Some(s) = item.get("string").and_then(|v| v.as_str()) {
                all_strings.push(s.to_string());
            }
        }
    }
    if let Some(arr) = strings_obj
        .get("decoded_strings")
        .and_then(|v| v.as_array())
    {
        decoded_count = arr.len();
        total += arr.len();
        for item in arr.iter().take(500) {
            if let Some(s) = item.get("string").and_then(|v| v.as_str()) {
                all_strings.push(s.to_string());
            }
        }
    }
    if let Some(arr) = strings_obj.get("stack_strings").and_then(|v| v.as_array()) {
        stack_count = arr.len();
        total += arr.len();
        for item in arr.iter().take(500) {
            if let Some(s) = item.get("string").and_then(|v| v.as_str()) {
                all_strings.push(s.to_string());
            }
        }
    }

    Some(categorize_strings(
        true,
        total,
        decoded_count,
        stack_count,
        all_strings,
        None,
    ))
}

/// Built-in static ASCII string scanner fallback (reads bounded chunks, never executes).
pub fn extract_builtin_strings_fallback(path: &Path) -> FlossFinding {
    let mut raw = Vec::new();
    if let Ok(mut f) = File::open(path) {
        // Read up to 16 MB for fast bounded string extraction
        let mut buf = vec![0u8; 16 * 1024 * 1024];
        if let Ok(n) = f.read(&mut buf) {
            let mut cur = Vec::new();
            for &b in &buf[..n] {
                if (0x20..=0x7E).contains(&b) {
                    cur.push(b);
                } else {
                    if cur.len() >= 5 {
                        if let Ok(s) = String::from_utf8(cur.clone()) {
                            raw.push(s);
                        }
                    }
                    cur.clear();
                }
                if raw.len() >= 3000 {
                    break;
                }
            }
            if cur.len() >= 5 && raw.len() < 3000 {
                if let Ok(s) = String::from_utf8(cur) {
                    raw.push(s);
                }
            }
        }
    }

    let total = raw.len();
    categorize_strings(
        false,
        total,
        0,
        0,
        raw,
        Some(
            "Mandiant FLOSS not installed; built-in static ASCII string extractor used."
                .to_string(),
        ),
    )
}

fn categorize_strings(
    tool_available: bool,
    total: usize,
    decoded_count: usize,
    stack_count: usize,
    strings: Vec<String>,
    error: Option<String>,
) -> FlossFinding {
    let mut net_set = BTreeSet::new();
    let mut sens_set = BTreeSet::new();
    let mut notable = Vec::new();
    let mut redacted_secrets_count = 0usize;

    for s in strings {
        let (redacted, count) = SecretRedactor::redact(&s);
        redacted_secrets_count += count;
        let clean = SecretRedactor::sanitize_untrusted_text(&redacted, 220);

        if net_regex().is_match(&clean) && net_set.len() < 40 {
            net_set.insert(clean.clone());
        }
        if sensitive_regex().is_match(&clean) && sens_set.len() < 40 {
            sens_set.insert(clean.clone());
        }
        if notable.len() < 30 && clean.len() >= 8 {
            notable.push(clean);
        }
    }

    FlossFinding {
        tool_available,
        total_strings_extracted: total,
        decoded_strings_count: decoded_count,
        stack_strings_count: stack_count,
        notable_strings: notable,
        network_strings: net_set.into_iter().collect(),
        sensitive_path_or_data_strings: sens_set.into_iter().collect(),
        redacted_secrets_count,
        error,
    }
}
