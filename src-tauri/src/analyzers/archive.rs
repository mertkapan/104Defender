use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use tokio_util::sync::CancellationToken;

use crate::analyzers::code::{
    analyze_code_bytes_with_layers, contextualize_compiled_source_findings,
    is_analyzable_code_extension, is_runtime_script_extension, should_scan_yara_bytes,
    strip_leading_comment_lines,
};
use crate::analyzers::pe::analyze_pe_bytes;
use crate::analyzers::yara::scan_bytes_with_builtin_yara;
use crate::models::{ArchiveEntrySummary, ArchiveInnerFinding, ArchiveInspection};
use crate::security::limits::SecurityLimits;
use crate::security::permissions::{resolve_allowlisted_tool, AllowedTool};
use crate::security::process_runner::{SecureProcessRequest, SecureProcessRunner};
use crate::security::validation::detect_magic_type;

const EXECUTABLE_LIKE_EXTS: &[&str] = &[
    "exe", "dll", "sys", "scr", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "hta", "msi",
    "com", "pif", "lnk",
];

const MAX_IN_MEMORY_ENTRY_BYTES: usize = 24 * 1024 * 1024;
const MAX_DEEP_INNER_ENTRIES: usize = 24;

fn is_executable_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    EXECUTABLE_LIKE_EXTS
        .iter()
        .any(|ext| lower.ends_with(&format!(".{ext}")))
}

fn inspect_entry_bytes_in_memory(
    raw_name: &str,
    buf: &[u8],
    reported_size: u64,
    lang: &str,
    extra_rules_dir: Option<&Path>,
    suspicious_entries: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> ArchiveInnerFinding {
    let mut hasher = Sha256::new();
    hasher.update(buf);
    let sha256 = hex::encode(hasher.finalize());

    let ext = Path::new(raw_name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let magic_len = buf.len().min(64);
    let (detected_type, matches_magic) = detect_magic_type(&buf[..magic_len], &ext);

    let is_mz = buf.len() >= 2 && &buf[0..2] == b"MZ";
    let exec_like = is_executable_name(raw_name);
    if is_mz && !exec_like {
        warnings.push(if lang == "tr" {
            format!(
                "Arşiv içindeki '{}' dosyası uzantısı gizlenmiş gerçek Windows çalıştırılabilir dosyası (MZ başlığı)!",
                raw_name
            )
        } else {
            format!(
                "Entry '{}' has PE/MZ magic header despite non-executable filename",
                raw_name
            )
        });
        suspicious_entries.push(format!("[DISGUISED_PE] {}", raw_name));
    } else if !matches_magic && !ext.is_empty() && is_mz {
        suspicious_entries.push(format!("[MAGIC_MISMATCH] {}", raw_name));
    }

    let yara_hits = if should_scan_yara_bytes(buf, &ext) {
        if is_runtime_script_extension(&ext) && buf.len() <= 16 * 1024 * 1024 {
            let text = String::from_utf8_lossy(buf);
            let filtered = strip_leading_comment_lines(&text, &ext);
            scan_bytes_with_builtin_yara(filtered.as_bytes(), extra_rules_dir).unwrap_or_default()
        } else {
            scan_bytes_with_builtin_yara(buf, extra_rules_dir).unwrap_or_default()
        }
    } else {
        Vec::new()
    };

    let mut pe_suspicious_apis = Vec::new();
    if is_mz {
        if let Ok(Some(pe)) = analyze_pe_bytes(buf, reported_size.max(buf.len() as u64)) {
            pe_suspicious_apis = pe.suspicious_apis;
        }
    }

    let looks_textual = buf
        .iter()
        .take(512)
        .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace() || b >= 0x80);
    let (code_findings, decoded_layers) =
        if !is_mz && (is_analyzable_code_extension(&ext) || looks_textual) {
            let (_lines, mut findings, layers) =
                analyze_code_bytes_with_layers(buf, raw_name, lang, 40);
            let ext = Path::new(raw_name)
                .extension()
                .and_then(|ext| ext.to_str())
                .unwrap_or("");
            contextualize_compiled_source_findings(&mut findings, ext, lang);
            (findings, layers)
        } else {
            (vec![], vec![])
        };

    ArchiveInnerFinding {
        entry_name: raw_name.to_string(),
        sha256,
        detected_type,
        file_size: reported_size.max(buf.len() as u64),
        yara_hits,
        code_findings,
        decoded_layers,
        pe_suspicious_apis,
        vt_detections: None,
        vt_total: None,
    }
}

pub fn inspect_zip_safely(
    path: &Path,
    password: Option<&str>,
    limits: &SecurityLimits,
) -> Result<ArchiveInspection, String> {
    inspect_zip_deep(path, password, limits, "tr", None)
}

pub fn inspect_zip_deep(
    path: &Path,
    password: Option<&str>,
    limits: &SecurityLimits,
    lang: &str,
    extra_rules_dir: Option<&Path>,
) -> Result<ArchiveInspection, String> {
    let is_tr = lang.eq_ignore_ascii_case("tr");
    let file = File::open(path).map_err(|e| format!("Failed to open archive: {e}"))?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|e| format!("Invalid ZIP archive: {e}"))?;

    let mut total_uncompressed: u64 = 0;
    let mut encrypted_entries: usize = 0;
    let mut decrypted_entries_count: usize = 0;
    let mut wrong_password_count: usize = 0;
    let mut needs_password_count: usize = 0;
    let mut max_depth: usize = 1;
    let mut suspicious_entries = Vec::new();
    let mut warnings = Vec::new();
    let mut summaries = Vec::new();
    let mut inner_findings = Vec::new();

    let count = archive.len();
    if count > limits.max_archive_entries {
        warnings.push(format!(
            "Archive contains {} entries, exceeding safety cap of {}; truncated.",
            count, limits.max_archive_entries
        ));
    }

    let pw_trimmed = password.map(str::trim).filter(|p| !p.is_empty());

    for i in 0..count.min(limits.max_archive_entries) {
        let mut entry = match pw_trimmed {
            Some(pw) => match archive.by_index_decrypt(i, pw.as_bytes()) {
                Ok(f) => f,
                Err(zip::result::ZipError::InvalidPassword) => {
                    encrypted_entries += 1;
                    wrong_password_count += 1;
                    continue;
                }
                Err(e) => {
                    let msg = e.to_string().to_ascii_lowercase();
                    if msg.contains("password") || msg.contains("invalid") {
                        encrypted_entries += 1;
                        wrong_password_count += 1;
                    } else {
                        warnings.push(format!("Skipped entry #{i}: {e}"));
                    }
                    continue;
                }
            },
            None => match archive.by_index(i) {
                Ok(f) => f,
                Err(zip::result::ZipError::UnsupportedArchive(msg))
                    if msg.to_ascii_lowercase().contains("password")
                        || msg.to_ascii_lowercase().contains("encrypted") =>
                {
                    encrypted_entries += 1;
                    needs_password_count += 1;
                    continue;
                }
                Err(e) => {
                    warnings.push(format!("Skipped unreadable entry #{i}: {e}"));
                    continue;
                }
            },
        };

        let raw_name = entry
            .name()
            .map(|s| s.to_string())
            .unwrap_or_else(|_| format!("entry_{i}"));
        let safe_rel = entry.enclosed_name().map(|p| p.to_path_buf());
        let skipped_unsafe_path = safe_rel.is_none();
        if skipped_unsafe_path {
            warnings.push(format!(
                "Zip Slip / unsafe traversal path blocked in entry: {}",
                raw_name
            ));
            suspicious_entries.push(format!("[UNSAFE_PATH] {}", raw_name));
        }

        if entry.is_symlink() {
            warnings.push(format!(
                "Symlink entry blocked from inspection: {}",
                raw_name
            ));
            suspicious_entries.push(format!("[SYMLINK] {}", raw_name));
        }

        let depth = raw_name
            .split(['/', '\\'])
            .filter(|s| !s.is_empty())
            .count();
        if depth > max_depth {
            max_depth = depth;
        }

        let uncomp = entry.size();
        let comp = entry.compressed_size();
        let was_encrypted = entry.encrypted();
        if was_encrypted {
            encrypted_entries += 1;
        }

        if comp > 0 && (uncomp / comp) > limits.max_archive_compression_ratio {
            warnings.push(format!(
                "High compression ratio ({}x) on {} — potential zip bomb indicator",
                uncomp / comp,
                raw_name
            ));
        }

        total_uncompressed = total_uncompressed.saturating_add(uncomp);
        if total_uncompressed > limits.max_archive_uncompressed_bytes {
            warnings.push(format!(
                "Total uncompressed archive size exceeded {} MB safety cap; stopped further accounting.",
                limits.max_archive_uncompressed_bytes / (1024 * 1024)
            ));
            break;
        }

        let exec_like = !entry.is_dir() && is_executable_name(&raw_name);
        if exec_like {
            suspicious_entries.push(raw_name.clone());
        }

        // Read bounded decrypted/uncompressed bytes strictly in RAM for YARA, PE, Code & Deobfuscation!
        if !entry.is_dir()
            && !entry.is_symlink()
            && !skipped_unsafe_path
            && uncomp > 0
            && inner_findings.len() < MAX_DEEP_INNER_ENTRIES
        {
            let read_cap = (uncomp as usize).min(MAX_IN_MEMORY_ENTRY_BYTES);
            let mut buf = Vec::with_capacity(read_cap.min(1024 * 1024));
            let mut limited_reader = (&mut entry).take(MAX_IN_MEMORY_ENTRY_BYTES as u64);
            match limited_reader.read_to_end(&mut buf) {
                Ok(n) if n > 0 => {
                    if was_encrypted {
                        decrypted_entries_count += 1;
                    }
                    let inner = inspect_entry_bytes_in_memory(
                        &raw_name,
                        &buf,
                        uncomp,
                        lang,
                        extra_rules_dir,
                        &mut suspicious_entries,
                        &mut warnings,
                    );
                    inner_findings.push(inner);
                }
                Err(e) => {
                    if was_encrypted {
                        wrong_password_count += 1;
                    } else {
                        warnings.push(format!("Failed reading archive entry '{}': {e}", raw_name));
                    }
                }
                _ => {}
            }
        }

        summaries.push(ArchiveEntrySummary {
            name: raw_name,
            compressed_size: comp,
            uncompressed_size: uncomp,
            is_dir: entry.is_dir(),
            is_encrypted: was_encrypted,
            is_executable_like: exec_like,
            skipped_unsafe_path,
        });
    }

    if wrong_password_count > 0 {
        warnings.push(if is_tr {
            format!(
                "Girilen arşiv parolası hatalı veya uyumsuz; {wrong_password_count} şifreli öğenin kilidi açılamadı."
            )
        } else {
            format!("Wrong archive password: {wrong_password_count} encrypted entry(s) could not be decrypted.")
        });
    } else if needs_password_count > 0 {
        warnings.push(if is_tr {
            format!(
                "Arşivde {needs_password_count} şifreli dosya var. İçeriği açıp taramak için doğru parolayı girerek yeniden analiz edin."
            )
        } else {
            format!("Archive has {needs_password_count} encrypted entry(s); provide the password to decrypt and inspect contents.")
        });
    } else if decrypted_entries_count > 0 {
        warnings.push(if is_tr {
            format!("Parola doğrulandı: {decrypted_entries_count} şifreli dosya yalnızca bellek içinde açılıp YARA, PE ve kod analizinden geçirildi.")
        } else {
            format!("Password verified: decrypted and statically scanned {decrypted_entries_count} entry(s) purely in memory.")
        });
    }

    let decryption_status = if wrong_password_count > 0 {
        if decrypted_entries_count > 0 {
            "partial".to_string()
        } else {
            "wrong_password".to_string()
        }
    } else if needs_password_count > 0 {
        "password_required".to_string()
    } else if decrypted_entries_count > 0 {
        "decrypted".to_string()
    } else {
        "not_encrypted".to_string()
    };

    Ok(ArchiveInspection {
        format: "ZIP".to_string(),
        entry_count: count,
        total_uncompressed_bytes: total_uncompressed,
        max_depth_reached: max_depth,
        encrypted_entries,
        decrypted_entries_count,
        decryption_status,
        suspicious_entries,
        entries: summaries,
        warnings,
        inner_findings,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn inspect_with_seven_zip(
    path: &Path,
    password: Option<&str>,
    working_dir: &Path,
    configured_7z: Option<&str>,
    resources_tools_dir: Option<&Path>,
    extra_rules_dir: Option<&Path>,
    lang: &str,
    limits: &SecurityLimits,
    cancel: CancellationToken,
) -> Result<Option<ArchiveInspection>, String> {
    let is_tr = lang.eq_ignore_ascii_case("tr");
    let exe =
        match resolve_allowlisted_tool(AllowedTool::SevenZip, configured_7z, resources_tools_dir) {
            Some(p) => p,
            None => return Ok(None),
        };

    let pw_arg = match password.map(str::trim).filter(|p| !p.is_empty()) {
        Some(pw) => format!("-p{pw}"),
        None => "-p-".to_string(),
    };

    let runner = SecureProcessRunner::new(*limits);
    let args = vec![
        "l".to_string(),
        "-slt".to_string(),
        pw_arg.clone(),
        path.to_string_lossy().to_string(),
    ];
    let output = runner
        .run(SecureProcessRequest {
            tool: AllowedTool::SevenZip,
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
        .map_err(|e| e.to_string())?;

    let err_lower = output.stderr.to_ascii_lowercase();
    let header_wrong_pw = err_lower.contains("wrong password")
        || err_lower.contains("can not open encrypted archive");

    let mut entries = Vec::new();
    let mut suspicious_entries = Vec::new();
    let mut warnings = Vec::new();
    let mut total_uncompressed: u64 = 0;
    let mut encrypted_entries: usize = 0;
    let mut decrypted_entries_count: usize = 0;
    let mut wrong_password = header_wrong_pw;

    let mut cur_name: Option<String> = None;
    let mut cur_size: u64 = 0;
    let mut cur_packed: u64 = 0;
    let mut cur_is_dir = false;
    let mut cur_encrypted = false;

    for line in output.stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            if let Some(name) = cur_name.take() {
                if entries.len() < limits.max_archive_entries {
                    let exec_like = !cur_is_dir && is_executable_name(&name);
                    if exec_like {
                        suspicious_entries.push(name.clone());
                    }
                    if name.contains("..") {
                        warnings.push(format!("Path traversal component in archive entry: {name}"));
                    }
                    total_uncompressed = total_uncompressed.saturating_add(cur_size);
                    if cur_encrypted {
                        encrypted_entries += 1;
                    }
                    entries.push(ArchiveEntrySummary {
                        name,
                        compressed_size: cur_packed,
                        uncompressed_size: cur_size,
                        is_dir: cur_is_dir,
                        is_encrypted: cur_encrypted,
                        is_executable_like: exec_like,
                        skipped_unsafe_path: false,
                    });
                }
            }
            cur_size = 0;
            cur_packed = 0;
            cur_is_dir = false;
            cur_encrypted = false;
            continue;
        }
        if let Some(v) = line.strip_prefix("Path = ") {
            cur_name = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("Size = ") {
            cur_size = v.parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("Packed Size = ") {
            cur_packed = v.parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("Folder = ") {
            cur_is_dir = v == "+";
        } else if let Some(v) = line.strip_prefix("Encrypted = ") {
            cur_encrypted = v == "+";
        }
    }

    // Safely stream up to 12 small files from the archive into memory (`7zr e -so`) for YARA/PE/Code inspection
    let mut inner_findings = Vec::new();
    if !header_wrong_pw {
        let mut sorted_candidates: Vec<_> = entries
            .iter()
            .filter(|e| {
                !e.is_dir
                    && e.uncompressed_size > 0
                    && e.uncompressed_size <= MAX_IN_MEMORY_ENTRY_BYTES as u64
                    && !e.name.contains("..")
            })
            .collect();
        sorted_candidates.sort_by_key(|e| !e.is_executable_like);

        for entry in sorted_candidates.into_iter().take(12) {
            if cancel.is_cancelled() {
                break;
            }
            if entry.is_encrypted && password.map(str::trim).unwrap_or("").is_empty() {
                continue;
            }
            let extract_args = vec![
                "e".to_string(),
                "-so".to_string(),
                "-y".to_string(),
                pw_arg.clone(),
                path.to_string_lossy().to_string(),
                entry.name.clone(),
            ];
            if let Ok(byte_out) = runner
                .run_bytes(SecureProcessRequest {
                    tool: AllowedTool::SevenZip,
                    executable: &exe,
                    args: &extract_args,
                    working_dir,
                    timeout: limits.tool_timeout,
                    max_output_bytes: MAX_IN_MEMORY_ENTRY_BYTES,
                    max_memory_bytes: limits.tool_max_memory_bytes,
                    clear_sensitive_env: true,
                    cancel: cancel.clone(),
                })
                .await
            {
                let low_err = byte_out.stderr.to_ascii_lowercase();
                if low_err.contains("wrong password")
                    || low_err.contains("data error in encrypted file")
                {
                    wrong_password = true;
                    continue;
                }
                if !byte_out.stdout_bytes.is_empty() && byte_out.exit_code == Some(0) {
                    if entry.is_encrypted {
                        decrypted_entries_count += 1;
                    }
                    let inner = inspect_entry_bytes_in_memory(
                        &entry.name,
                        &byte_out.stdout_bytes,
                        entry.uncompressed_size,
                        lang,
                        extra_rules_dir,
                        &mut suspicious_entries,
                        &mut warnings,
                    );
                    inner_findings.push(inner);
                }
            }
        }
    }

    let decryption_status = if wrong_password {
        warnings.push(if is_tr {
            "Arşiv parolası hatalı veya eksik; 7-Zip içeriğin şifresini açamadı.".to_string()
        } else {
            "Wrong archive password; 7-Zip could not decrypt entries.".to_string()
        });
        "wrong_password".to_string()
    } else if encrypted_entries > 0 && password.map(str::trim).unwrap_or("").is_empty() {
        warnings.push(if is_tr {
            "Arşiv şifreli görünüyor; içeriği açmak için parola girin.".to_string()
        } else {
            "Archive is encrypted; provide password to decrypt and inspect contents.".to_string()
        });
        "password_required".to_string()
    } else if decrypted_entries_count > 0 {
        warnings.push(if is_tr {
            format!("Parola doğrulandı: {decrypted_entries_count} şifreli dosya 7-Zip ile bellek içine açılıp tarandı.")
        } else {
            format!("Password verified: {decrypted_entries_count} encrypted file(s) decrypted in memory.")
        });
        "decrypted".to_string()
    } else {
        "not_encrypted".to_string()
    };

    Ok(Some(ArchiveInspection {
        format: "Archive (7-Zip)".to_string(),
        entry_count: entries.len(),
        total_uncompressed_bytes: total_uncompressed,
        max_depth_reached: 1,
        encrypted_entries,
        decrypted_entries_count,
        decryption_status,
        suspicious_entries,
        entries,
        warnings,
        inner_findings,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn zip_inspector_flags_executable_entries() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let mut zw = zip::ZipWriter::new(tmp.reopen().unwrap());
            zw.start_file("readme.txt", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"hello").unwrap();
            zw.start_file("payload.exe", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"MZstub").unwrap();
            zw.finish().unwrap();
        }
        let res = inspect_zip_safely(tmp.path(), None, &SecurityLimits::default()).unwrap();
        assert_eq!(res.entry_count, 2);
        assert!(res
            .suspicious_entries
            .iter()
            .any(|s| s.contains("payload.exe")));
        assert_eq!(res.inner_findings.len(), 2);
    }

    #[test]
    fn archived_script_comments_do_not_trigger_yara() {
        let mut suspicious_entries = Vec::new();
        let mut warnings = Vec::new();
        let commented_bytes = b"# Example: discord.com/api/webhooks/example-token\n";
        let commented = inspect_entry_bytes_in_memory(
            "docs/example.ps1",
            commented_bytes,
            commented_bytes.len() as u64,
            "en",
            None,
            &mut suspicious_entries,
            &mut warnings,
        );
        assert!(!commented
            .yara_hits
            .iter()
            .any(|hit| { hit.rule_name == "Defender104_Discord_Webhook_Exfiltration" }));

        let active_bytes = b"$endpoint = 'https://discord.com/api/webhooks/example-token'\n";
        let active = inspect_entry_bytes_in_memory(
            "payload.ps1",
            active_bytes,
            active_bytes.len() as u64,
            "en",
            None,
            &mut suspicious_entries,
            &mut warnings,
        );
        assert!(active
            .yara_hits
            .iter()
            .any(|hit| { hit.rule_name == "Defender104_Discord_Webhook_Exfiltration" }));
    }
}
