use std::path::Path;
use yara_x::{Compiler, Rules, Scanner};

use crate::analyzers::code::{is_runtime_script_extension, strip_leading_comment_lines};
use crate::models::YaraMatchInfo;

const BUILTIN_RULES: &str = include_str!("../../resources/rules/builtin_rules.yar");
const MAX_COMMENT_FILTER_BYTES: u64 = 16 * 1024 * 1024;

fn compile_rules(extra_rules_dir: Option<&Path>) -> Result<Rules, String> {
    let mut compiler = Compiler::new();
    compiler
        .add_source(BUILTIN_RULES)
        .map_err(|e| format!("Failed to compile built-in YARA rules: {e}"))?;

    if let Some(dir) = extra_rules_dir {
        if dir.is_dir() {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file()
                        && p.file_name().and_then(|n| n.to_str()) != Some("builtin_rules.yar")
                        && matches!(
                            p.extension().and_then(|e| e.to_str()),
                            Some("yar") | Some("yara")
                        )
                    {
                        if let Ok(src) = std::fs::read_to_string(&p) {
                            let _ = compiler.add_source(src.as_str());
                        }
                    }
                }
            }
        }
    }

    Ok(compiler.build())
}

fn collect_matches(results: yara_x::ScanResults<'_, '_>) -> Vec<YaraMatchInfo> {
    let mut matches = Vec::new();
    for m in results.matching_rules() {
        let mut description = None;
        let mut severity = None;
        let mut category = None;
        for (k, v) in m.metadata() {
            match k {
                "description" => {
                    if let yara_x::MetaValue::String(s) = v {
                        description = Some(s.to_string());
                    }
                }
                "severity" => {
                    if let yara_x::MetaValue::String(s) = v {
                        severity = Some(s.to_string());
                    }
                }
                "category" => {
                    if let yara_x::MetaValue::String(s) = v {
                        category = Some(s.to_string());
                    }
                }
                _ => {}
            }
        }
        matches.push(YaraMatchInfo {
            rule_name: m.identifier().to_string(),
            namespace: m.namespace().to_string(),
            description,
            severity,
            category,
        });
    }
    matches
}

pub fn scan_file_with_builtin_yara(
    file_path: &Path,
    extra_rules_dir: Option<&Path>,
) -> Result<Vec<YaraMatchInfo>, String> {
    let rules = compile_rules(extra_rules_dir)?;
    let mut scanner = Scanner::new(&rules);
    let extension = file_path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    let filter_comments = is_runtime_script_extension(extension)
        && std::fs::metadata(file_path)
            .is_ok_and(|metadata| metadata.len() <= MAX_COMMENT_FILTER_BYTES);

    if filter_comments {
        let bytes = std::fs::read(file_path).map_err(|e| format!("YARA scan error: {e}"))?;
        let text = String::from_utf8_lossy(&bytes);
        let filtered = strip_leading_comment_lines(&text, extension);
        let results = scanner
            .scan(filtered.as_bytes())
            .map_err(|e| format!("YARA scan error: {e}"))?;
        Ok(collect_matches(results))
    } else {
        let results = scanner
            .scan_file(file_path)
            .map_err(|e| format!("YARA scan error: {e}"))?;
        Ok(collect_matches(results))
    }
}

pub fn scan_bytes_with_builtin_yara(
    data: &[u8],
    extra_rules_dir: Option<&Path>,
) -> Result<Vec<YaraMatchInfo>, String> {
    let rules = compile_rules(extra_rules_dir)?;
    let mut scanner = Scanner::new(&rules);
    let results = scanner
        .scan(data)
        .map_err(|e| format!("YARA byte scan error: {e}"))?;
    Ok(collect_matches(results))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn detects_builtin_yara_rules() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(b"UPX! synthetic_upx_stub powershell -EncodedCommand SQBFAFgA")
            .unwrap();
        let hits = scan_file_with_builtin_yara(tmp.path(), None).expect("yara scan");
        assert!(hits
            .iter()
            .any(|h| h.rule_name == "Defender104_UPX_Packed_Header"));
        assert!(hits
            .iter()
            .any(|h| h.rule_name == "Defender104_Suspicious_PowerShell_Encoded"));
    }

    #[test]
    fn script_comment_examples_do_not_trigger_yara_but_active_text_still_does() {
        let mut commented = tempfile::NamedTempFile::with_suffix(".ps1").unwrap();
        commented
            .write_all(b"# Example URL: discord.com/api/webhooks/example-token\n")
            .unwrap();
        let comment_hits = scan_file_with_builtin_yara(commented.path(), None).unwrap();
        assert!(!comment_hits
            .iter()
            .any(|hit| hit.rule_name == "Defender104_Discord_Webhook_Exfiltration"));

        let mut active = tempfile::NamedTempFile::with_suffix(".ps1").unwrap();
        active
            .write_all(b"$endpoint = 'https://discord.com/api/webhooks/example-token'\n")
            .unwrap();
        let active_hits = scan_file_with_builtin_yara(active.path(), None).unwrap();
        assert!(active_hits
            .iter()
            .any(|hit| hit.rule_name == "Defender104_Discord_Webhook_Exfiltration"));
        assert_eq!(
            active_hits
                .iter()
                .find(|hit| hit.rule_name == "Defender104_Discord_Webhook_Exfiltration")
                .and_then(|hit| hit.severity.as_deref()),
            Some("medium")
        );
    }

    #[test]
    fn appdata_autorun_location_alone_is_not_persistence_evidence() {
        let mut benign_installer = tempfile::NamedTempFile::new().unwrap();
        benign_installer
            .write_all(
                b"Software\\Microsoft\\Windows\\CurrentVersion\\Run C:\\Users\\Alice\\AppData\\Local\\Product\\app.exe",
            )
            .unwrap();
        let benign_hits = scan_file_with_builtin_yara(benign_installer.path(), None).unwrap();
        assert!(!benign_hits
            .iter()
            .any(|hit| { hit.rule_name == "Defender104_Persistence_Registry_Or_Task" }));

        let mut autorun_command = tempfile::NamedTempFile::new().unwrap();
        autorun_command
            .write_all(
                b"reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Product",
            )
            .unwrap();
        let persistence_hits = scan_file_with_builtin_yara(autorun_command.path(), None).unwrap();
        assert!(persistence_hits.iter().any(|hit| {
            hit.rule_name == "Defender104_Persistence_Registry_Or_Task"
                && hit.severity.as_deref() == Some("high")
        }));
    }

    #[test]
    fn telegram_api_reference_alone_is_not_classified_as_exfiltration() {
        let mut api_reference = tempfile::NamedTempFile::new().unwrap();
        api_reference
            .write_all(b"https://api.telegram.org/bot123:example-token\n")
            .unwrap();
        let reference_hits = scan_file_with_builtin_yara(api_reference.path(), None).unwrap();
        assert!(!reference_hits
            .iter()
            .any(|hit| hit.rule_name == "Defender104_Telegram_Bot_Exfiltration"));

        let mut message_sender = tempfile::NamedTempFile::new().unwrap();
        message_sender
            .write_all(b"https://api.telegram.org/bot123:example-token/sendDocument\n")
            .unwrap();
        let sender_hits = scan_file_with_builtin_yara(message_sender.path(), None).unwrap();
        assert!(sender_hits
            .iter()
            .any(|hit| hit.rule_name == "Defender104_Telegram_Bot_Exfiltration"));
        assert_eq!(
            sender_hits
                .iter()
                .find(|hit| hit.rule_name == "Defender104_Telegram_Bot_Exfiltration")
                .and_then(|hit| hit.severity.as_deref()),
            Some("medium")
        );
    }
}
