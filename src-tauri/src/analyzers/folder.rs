use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::analyzers::archive::inspect_zip_safely;
use crate::analyzers::code::{
    analyze_code_file_with_layers, contextualize_compiled_source_findings,
    is_analyzable_code_extension, should_scan_yara,
};
use crate::analyzers::hash::compute_streaming_hashes_and_entropy;
use crate::analyzers::pe::analyze_pe_file;
use crate::analyzers::signature::inspect_authenticode_signature;
use crate::analyzers::yara::scan_file_with_builtin_yara;
use crate::models::{
    CodeLineFinding, DecodedPayloadLayer, FolderAnalysisDetails, FolderFileSummary,
};
use crate::security::limits::SecurityLimits;
use crate::security::validation::detect_magic_type;

const EXECUTABLE_EXTS: &[&str] = &[
    "exe", "dll", "sys", "scr", "ocx", "cpl", "efi", "drv", "msi",
];
const SKIP_DIR_NAMES: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "__pycache__",
    ".venv",
    "dist",
];

#[derive(Debug, Clone)]
pub struct FolderWalkItem {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub file_size: u64,
    pub ext: String,
    pub detected_type: String,
    pub is_executable: bool,
    pub is_code: bool,
    pub is_zip: bool,
}

fn should_scan_folder_yara(item: &FolderWalkItem) -> bool {
    item.is_executable || item.is_zip || should_scan_yara(&item.abs_path, &item.ext)
}

pub fn count_folder_preview(folder: &Path) -> Result<(usize, u64), String> {
    if !folder.is_dir() {
        return Err("Selected path is not a directory".to_string());
    }
    let mut stack = vec![folder.to_path_buf()];
    let mut count = 0usize;
    let mut total_bytes = 0u64;

    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let meta = match std::fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if !SKIP_DIR_NAMES.contains(&name.as_str()) {
                    stack.push(p);
                }
            } else if meta.is_file() {
                count += 1;
                total_bytes = total_bytes.saturating_add(meta.len());
                if count >= 2000 {
                    return Ok((count, total_bytes));
                }
            }
        }
    }
    Ok((count, total_bytes))
}

pub fn collect_folder_items(folder: &Path) -> Result<(usize, usize, Vec<FolderWalkItem>), String> {
    if !folder.is_dir() {
        return Err("Selected target is not a directory".to_string());
    }
    let canonical_root = folder
        .canonicalize()
        .unwrap_or_else(|_| folder.to_path_buf());
    let mut stack = vec![canonical_root.clone()];
    let mut items = Vec::new();
    let mut total_found = 0usize;
    let mut skipped = 0usize;
    let mut total_bytes = 0u64;

    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let meta = match std::fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };
            if meta.file_type().is_symlink() {
                skipped += 1;
                continue;
            }
            if meta.is_dir() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if SKIP_DIR_NAMES.contains(&name.as_str()) {
                    skipped += 1;
                } else {
                    stack.push(p);
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }

            total_found += 1;
            let size = meta.len();
            if items.len() >= 2000
                || size > 512 * 1024 * 1024
                || total_bytes.saturating_add(size) > 2 * 1024 * 1024 * 1024
            {
                skipped += 1;
                continue;
            }

            let rel = p
                .strip_prefix(&canonical_root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            let mut magic = [0u8; 32];
            let magic_len = std::fs::File::open(&p)
                .ok()
                .and_then(|mut f| std::io::Read::read(&mut f, &mut magic).ok())
                .unwrap_or(0);
            let (detected_type, _) = detect_magic_type(&magic[..magic_len], &ext);

            let is_mz = magic_len >= 2 && &magic[0..2] == b"MZ";
            let is_zip = magic_len >= 4 && &magic[0..4] == b"PK\x03\x04";
            let is_executable = is_mz || EXECUTABLE_EXTS.contains(&ext.as_str());
            let is_code = !is_executable && is_analyzable_code_extension(&ext);

            total_bytes = total_bytes.saturating_add(size);
            items.push(FolderWalkItem {
                abs_path: p,
                rel_path: rel,
                file_size: size,
                ext,
                detected_type,
                is_executable,
                is_code,
                is_zip,
            });
        }
    }

    // Prioritize executables and scripts first
    items.sort_by_key(|it| {
        (
            !it.is_executable,
            !it.is_code,
            !it.is_zip,
            it.rel_path.clone(),
        )
    });
    Ok((total_found, skipped, items))
}

pub struct StaticFolderScanOutput {
    pub details: FolderAnalysisDetails,
    pub candidate_pe_paths: Vec<(String, PathBuf, String)>, // (rel_path, abs_path, sha256)
    pub yara_total_hits: usize,
    pub yara_rule_names: Vec<String>,
    pub languages_detected: BTreeSet<String>,
    pub decoded_layers: Vec<DecodedPayloadLayer>,
}

pub fn scan_folder_statically(
    folder: &Path,
    lang: &str,
    rules_dir: Option<&Path>,
    limits: &SecurityLimits,
) -> Result<StaticFolderScanOutput, String> {
    let folder_name = folder
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("Folder")
        .to_string();

    let (total_found, mut skipped, items) = collect_folder_items(folder)?;

    let mut executables_analyzed = 0usize;
    let mut code_files_analyzed = 0usize;
    let mut archives_inspected = 0usize;
    let mut total_lines_scanned = 0usize;
    let mut total_bytes_scanned = 0u64;

    let mut file_entries = Vec::new();
    let mut code_findings: Vec<CodeLineFinding> = Vec::new();
    let mut decoded_layers: Vec<DecodedPayloadLayer> = Vec::new();
    let mut candidate_pe_paths = Vec::new();
    let mut yara_total_hits = 0usize;
    let mut yara_rule_names = Vec::new();
    let mut languages_detected = BTreeSet::new();
    let mut ext_counts: BTreeMap<String, usize> = BTreeMap::new();

    for item in &items {
        total_bytes_scanned = total_bytes_scanned.saturating_add(item.file_size);
        if !item.ext.is_empty() {
            *ext_counts.entry(item.ext.clone()).or_insert(0) += 1;
        }

        let mut sha256_opt = None;
        let mut is_signed = None;
        let mut signature_valid = None;
        let mut item_yara = 0usize;
        let mut item_high_confidence_yara = 0usize;
        let mut item_code_hits = 0usize;
        let mut risk_notes = Vec::new();

        // YARA scan on small-to-medium files (< 64 MB)
        if should_scan_folder_yara(item) && item.file_size > 0 && item.file_size <= 64 * 1024 * 1024
        {
            if let Ok(hits) = scan_file_with_builtin_yara(&item.abs_path, rules_dir) {
                item_yara = hits.len();
                item_high_confidence_yara = hits
                    .iter()
                    .filter(|hit| {
                        matches!(hit.severity.as_deref(), Some("critical") | Some("high"))
                            && hit.category.as_deref() != Some("test_artifact")
                    })
                    .count();
                yara_total_hits += hits.len();
                for h in hits {
                    if !yara_rule_names.contains(&h.rule_name) {
                        yara_rule_names.push(h.rule_name);
                    }
                }
            }
        }

        if item.is_executable {
            executables_analyzed += 1;
            if let Ok(h) = compute_streaming_hashes_and_entropy(&item.abs_path) {
                sha256_opt = Some(h.sha256.clone());
                if executables_analyzed <= 12 {
                    candidate_pe_paths.push((
                        item.rel_path.clone(),
                        item.abs_path.clone(),
                        h.sha256,
                    ));
                }
            }
            if let Ok(Some(pe)) = analyze_pe_file(&item.abs_path) {
                if pe.has_clr_dotnet {
                    languages_detected.insert(".NET".to_string());
                }
                if !pe.suspicious_apis.is_empty() {
                    risk_notes.push(format!("{} sensitive API(s)", pe.suspicious_apis.len()));
                }
            }
            let sig = inspect_authenticode_signature(&item.abs_path);
            is_signed = Some(sig.is_signed);
            signature_valid = Some(sig.signature_valid);
            if !sig.is_signed {
                risk_notes.push(if lang == "tr" {
                    "İmzasız".to_string()
                } else {
                    "Unsigned".to_string()
                });
            }
        } else if item.is_code {
            code_files_analyzed += 1;
            languages_detected.insert(item.ext.to_ascii_uppercase());
            if let Ok((lines, mut findings, layers)) =
                analyze_code_file_with_layers(&item.abs_path, &item.rel_path, lang, 30)
            {
                contextualize_compiled_source_findings(&mut findings, &item.ext, lang);
                total_lines_scanned += lines;
                item_code_hits = findings.len();
                if !findings.is_empty() {
                    risk_notes.push(if lang == "tr" {
                        format!("{} kod bulgusu", findings.len())
                    } else {
                        format!("{} code finding(s)", findings.len())
                    });
                }
                if code_findings.len() < 150 {
                    code_findings.extend(findings);
                }
                if decoded_layers.len() < 24 {
                    decoded_layers.extend(layers);
                }
            } else {
                skipped += 1;
            }
        } else if item.is_zip {
            archives_inspected += 1;
            if let Ok(arch) = inspect_zip_safely(&item.abs_path, None, limits) {
                if !arch.suspicious_entries.is_empty() {
                    risk_notes.push(if lang == "tr" {
                        format!(
                            "Arşivde {} çalıştırılabilir dosya",
                            arch.suspicious_entries.len()
                        )
                    } else {
                        format!("{} executable(s) in ZIP", arch.suspicious_entries.len())
                    });
                }
            }
        }

        if item_yara > 0 {
            risk_notes.push(format!("{} YARA", item_yara));
        }

        let risk_note = if risk_notes.is_empty() {
            if lang == "tr" {
                "Belirgin statik risk yok".to_string()
            } else {
                "No notable static flags".to_string()
            }
        } else {
            risk_notes.join(" • ")
        };

        file_entries.push(FolderFileSummary {
            relative_path: item.rel_path.clone(),
            file_size: item.file_size,
            detected_type: item.detected_type.clone(),
            sha256: sha256_opt,
            is_signed,
            signature_valid,
            yara_hits_count: item_yara,
            high_confidence_yara_hits_count: item_high_confidence_yara,
            code_findings_count: item_code_hits,
            vt_detections: None,
            vt_malicious_count: None,
            vt_total: None,
            risk_note,
        });
    }

    Ok(StaticFolderScanOutput {
        details: FolderAnalysisDetails {
            folder_name,
            total_files_found: total_found,
            files_scanned: items.len(),
            executables_analyzed,
            code_files_analyzed,
            archives_inspected,
            total_lines_scanned,
            total_bytes_scanned,
            skipped_files_count: skipped,
            file_entries,
            code_findings,
        },
        candidate_pe_paths,
        yara_total_hits,
        yara_rule_names,
        languages_detected,
        decoded_layers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::verdict::{evaluate_verdict, VerdictContext};
    use crate::models::{AnalysisTargetKind, CodeInspectionSummary};
    use std::io::Write;

    #[test]
    fn yara_does_not_scan_detector_rules_or_plain_source_text() {
        let mut rules = tempfile::NamedTempFile::with_suffix(".yar").unwrap();
        writeln!(
            rules,
            "rule synthetic {{ strings: $a = \"discord.com/api/webhooks/\" condition: $a }}"
        )
        .unwrap();
        let rules_item = FolderWalkItem {
            abs_path: rules.path().to_path_buf(),
            rel_path: "builtin_rules.yar".to_string(),
            file_size: rules.as_file().metadata().unwrap().len(),
            ext: "yar".to_string(),
            detected_type: "Text".to_string(),
            is_executable: false,
            is_code: false,
            is_zip: false,
        };
        assert!(!should_scan_folder_yara(&rules_item));

        let mut binary = tempfile::NamedTempFile::with_suffix(".bin").unwrap();
        binary
            .write_all(b"\x00MZ\x90\x00malware-like bytes")
            .unwrap();
        let binary_item = FolderWalkItem {
            abs_path: binary.path().to_path_buf(),
            rel_path: "payload.bin".to_string(),
            file_size: binary.as_file().metadata().unwrap().len(),
            ext: "bin".to_string(),
            detected_type: "Binary".to_string(),
            is_executable: false,
            is_code: false,
            is_zip: false,
        };
        assert!(should_scan_folder_yara(&binary_item));
    }

    #[test]
    fn source_tree_keyword_matches_are_contextualized_not_high_severity() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("analyzer.rs");
        std::fs::write(
            &source,
            "const BACKUP_METADATA: &str = \"Login Data CryptUnprotectData URLDownloadToFileW\";\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("restore.py"),
            "# Backup integration documentation mentions browser Login Data.\ndef restore_backup():\n    return \"CryptUnprotectData\"\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("backup.ps1"),
            "# Historical API names in documentation; this script only prints a status.\nWrite-Output 'Backup complete'\n",
        )
        .unwrap();

        let output =
            scan_folder_statically(root.path(), "en", None, &SecurityLimits::default()).unwrap();
        assert_eq!(output.details.file_entries.len(), 3);
        assert!(output
            .details
            .file_entries
            .iter()
            .all(|entry| entry.yara_hits_count == 0));
        assert!(!output.details.code_findings.is_empty());
        assert!(
            output
                .details
                .code_findings
                .iter()
                .all(|finding| finding.severity == "informational"),
            "unexpected source findings: {:?}",
            output
                .details
                .code_findings
                .iter()
                .map(|finding| (
                    &finding.file_path,
                    finding.line_number,
                    &finding.rule_id,
                    &finding.severity,
                    &finding.title
                ))
                .collect::<Vec<_>>()
        );

        let code = CodeInspectionSummary {
            files_scanned: output.details.code_files_analyzed,
            total_lines_scanned: output.details.total_lines_scanned,
            language_summary: output.languages_detected.iter().cloned().collect(),
            findings: output.details.code_findings.clone(),
            decoded_layers: output.decoded_layers.clone(),
        };
        let ctx = VerdictContext {
            language: "en",
            target_kind: AnalysisTargetKind::Folder,
            file_identity: None,
            pe: None,
            signature: None,
            die: None,
            floss: None,
            capa: None,
            yara_matches: &[],
            archive: None,
            url: None,
            virustotal: None,
            code_summary: Some(&code),
            folder_details: Some(&output.details),
            evidence: &[],
            limitations: &[],
        };
        let (verdict, _) = evaluate_verdict(&ctx);
        assert!(
            !matches!(
                verdict.category,
                crate::models::VerdictCategory::Malicious
                    | crate::models::VerdictCategory::Suspicious
            ),
            "a benign multi-file source folder with isolated API references must not be called malicious or suspicious; category={:?}, score={}, reasons={:?}",
            verdict.category,
            verdict.risk_score,
            verdict.rationale
        );
    }

    #[test]
    fn repository_project_tree_is_not_classified_as_malicious() {
        // Locate the project root in both the full Tauri crate and the portable
        // regression harness, then scan the same tree a user selects in the UI.
        let crate_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let project_root = crate_root
            .ancestors()
            .find(|path| {
                path.join("package.json").is_file() && path.join("src-tauri/Cargo.toml").is_file()
            })
            .expect("test must run from the 104Defender project");
        let scan = scan_folder_statically(project_root, "en", None, &SecurityLimits::default())
            .expect("the repository project tree should be scannable");

        let code = CodeInspectionSummary {
            files_scanned: scan.details.code_files_analyzed,
            total_lines_scanned: scan.details.total_lines_scanned,
            language_summary: scan.languages_detected.iter().cloned().collect(),
            findings: scan.details.code_findings.clone(),
            decoded_layers: scan.decoded_layers.clone(),
        };
        let ctx = VerdictContext {
            language: "en",
            target_kind: AnalysisTargetKind::Folder,
            file_identity: None,
            pe: None,
            signature: None,
            die: None,
            floss: None,
            capa: None,
            yara_matches: &[],
            archive: None,
            url: None,
            virustotal: None,
            code_summary: Some(&code),
            folder_details: Some(&scan.details),
            evidence: &[],
            limitations: &[],
        };

        let (verdict, _) = evaluate_verdict(&ctx);
        assert!(
            !matches!(
                verdict.category,
                crate::models::VerdictCategory::Malicious
                    | crate::models::VerdictCategory::Suspicious
            ),
            "the clean project tree must not be called malicious or suspicious; category={:?}, score={}, reasons={:?}",
            verdict.category,
            verdict.risk_score,
            verdict.rationale
        );
    }
}
