use chrono::Utc;
use std::collections::HashSet;

use crate::models::{
    ArchiveInspection, CapaFinding, CodeInspectionSummary, Confidence, DieFinding, EvidenceItem,
    FileIdentity, FlossFinding, FolderAnalysisDetails, ObservationType, PeMetadata, Severity,
    SignatureInfo, UrlAnalysisDetails, VirusTotalReport, YaraMatchInfo,
};

pub struct EvidenceEngine {
    analysis_id: String,
    artifact_sha256: Option<String>,
    items: Vec<EvidenceItem>,
    limitations: Vec<String>,
    counter: usize,
}

impl EvidenceEngine {
    pub fn new(analysis_id: String, artifact_sha256: Option<String>) -> Self {
        Self {
            analysis_id,
            artifact_sha256,
            items: Vec::new(),
            limitations: Vec::new(),
            counter: 0,
        }
    }

    pub fn set_sha256(&mut self, sha: String) {
        self.artifact_sha256 = Some(sha);
    }

    pub fn add_limitation(&mut self, note: impl Into<String>) {
        let s = note.into();
        if !self.limitations.contains(&s) {
            self.limitations.push(s);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_evidence(
        &mut self,
        source: &str,
        source_version: &str,
        category: &str,
        title: impl Into<String>,
        description: impl Into<String>,
        severity: Severity,
        confidence: Confidence,
        observation_type: ObservationType,
        references: Vec<String>,
        limitations: Option<String>,
    ) -> String {
        self.counter += 1;
        let id = format!("EV-{:03}", self.counter);
        self.items.push(EvidenceItem {
            id: id.clone(),
            analysis_id: self.analysis_id.clone(),
            source: source.to_string(),
            source_version: source_version.to_string(),
            category: category.to_string(),
            title: title.into(),
            description: description.into(),
            severity,
            confidence,
            observation_type,
            artifact_sha256: self.artifact_sha256.clone(),
            timestamp: Utc::now(),
            references,
            limitations,
        });
        id
    }

    pub fn ingest_file_identity(&mut self, fi: &FileIdentity) {
        self.add_evidence(
            "file_identity",
            "0.1.0",
            "identity",
            "Cryptographic identity and magic type verified",
            format!(
                "Detected type '{}' via magic header ({}). SHA-256: {}. Shannon entropy: {:.3} bits/byte.",
                fi.detected_type, fi.magic_bytes_hex, fi.sha256, fi.entropy
            ),
            Severity::Informational,
            Confidence::High,
            ObservationType::Static,
            vec![],
            None,
        );

        if !fi.extension_matches_magic {
            self.add_evidence(
                "file_identity",
                "0.1.0",
                "masquerading",
                "File extension mismatches magic header",
                format!(
                    "File extension '.{}' does not match detected magic type '{}'. This can indicate masquerading or renamed payloads.",
                    fi.extension, fi.detected_type
                ),
                Severity::Medium,
                Confidence::High,
                ObservationType::Static,
                vec!["T1036: Masquerading".to_string()],
                None,
            );
        }

        if fi.entropy >= 7.2 {
            self.add_evidence(
                "entropy_analyzer",
                "0.1.0",
                "packing_or_encryption",
                "High overall file entropy detected",
                format!(
                    "File entropy is {:.3}/8.0, consistent with packed, compressed, or encrypted payloads.",
                    fi.entropy
                ),
                Severity::Low,
                Confidence::Medium,
                ObservationType::Static,
                vec!["T1027: Obfuscated Files or Information".to_string()],
                Some("High entropy alone also occurs in legitimate installers, media, and compressed bundles.".to_string()),
            );
        }
    }

    pub fn ingest_pe_metadata(&mut self, pe: &PeMetadata) {
        self.add_evidence(
            "pe_parser",
            "goblin-0.10",
            "structure",
            "PE header structure parsed",
            format!(
                "Target {} ({}), subsystem '{}', {} section(s), {} imported DLL(s).",
                pe.machine,
                if pe.is_dll { "DLL" } else { "Executable" },
                pe.subsystem,
                pe.sections.len(),
                pe.imports.len()
            ),
            Severity::Informational,
            Confidence::High,
            ObservationType::Static,
            vec![],
            None,
        );

        if pe.has_tls_callbacks {
            self.add_evidence(
                "pe_parser",
                "goblin-0.10",
                "execution",
                "TLS callbacks present in PE image",
                "Binary registers Thread Local Storage (TLS) callbacks that execute before the main entry point when loaded.",
                Severity::Low,
                Confidence::High,
                ObservationType::Static,
                vec![],
                None,
            );
        }

        for sec in &pe.sections {
            let writable = sec.characteristics.iter().any(|c| c == "MEM_WRITE");
            let executable = sec.characteristics.iter().any(|c| c == "MEM_EXECUTE");
            if writable && executable {
                self.add_evidence(
                    "pe_parser",
                    "goblin-0.10",
                    "packing_or_injection",
                    format!("Section '{}' is both writable and executable (WX)", sec.name),
                    "Writable + executable PE sections are frequently associated with self-modifying code, packers, or shellcode stubs.",
                    Severity::Medium,
                    Confidence::Medium,
                    ObservationType::Static,
                    vec![],
                    None,
                );
            }
            if sec.entropy >= 7.3 && sec.raw_size > 1024 {
                self.add_evidence(
                    "pe_parser",
                    "goblin-0.10",
                    "packing_or_encryption",
                    format!("High entropy PE section '{}'", sec.name),
                    format!("Section '{}' has entropy {:.3}, indicating compressed or encrypted content.", sec.name, sec.entropy),
                    Severity::Low,
                    Confidence::Medium,
                    ObservationType::Static,
                    vec![],
                    None,
                );
            }
        }

        if !pe.suspicious_apis.is_empty() {
            let injection_apis: Vec<&String> = pe
                .suspicious_apis
                .iter()
                .filter(|a| {
                    matches!(
                        a.as_str(),
                        "VirtualAllocEx"
                            | "WriteProcessMemory"
                            | "CreateRemoteThread"
                            | "NtCreateThreadEx"
                            | "QueueUserAPC"
                            | "SetThreadContext"
                    )
                })
                .collect();

            let sev = if injection_apis.len() >= 2 {
                Severity::High
            } else {
                Severity::Low
            };

            self.add_evidence(
                "pe_parser",
                "goblin-0.10",
                "capabilities",
                "Potentially sensitive Windows API imports observed",
                format!(
                    "Static import table references: {}.",
                    pe.suspicious_apis.join(", ")
                ),
                sev,
                Confidence::Medium,
                ObservationType::Static,
                vec![],
                Some("Imported APIs show capability potential only; execution paths were not triggered.".to_string()),
            );
        }

        if let Some(ref pdb) = pe.pdb_path_redacted {
            self.add_evidence(
                "pe_parser",
                "goblin-0.10",
                "origin",
                "PDB debug path recorded in binary",
                format!("Redacted PDB debug path: {pdb}"),
                Severity::Informational,
                Confidence::High,
                ObservationType::Static,
                vec![],
                Some("Build paths can be forged or reflect third-party libraries; not proof of author identity.".to_string()),
            );
        }
    }

    pub fn ingest_signature(&mut self, sig: &SignatureInfo) {
        if sig.is_signed && sig.signature_valid {
            self.add_evidence(
                "win_verify_trust",
                "windows-0.62",
                "trust",
                "Valid Authenticode digital signature verified",
                format!(
                    "Signed by '{}' (issuer '{}'). Timestamp present: {}.",
                    sig.signer_subject.as_deref().unwrap_or("Unknown"),
                    sig.issuer.as_deref().unwrap_or("Unknown"),
                    sig.timestamp_present
                ),
                Severity::Informational,
                Confidence::High,
                ObservationType::Static,
                vec![],
                Some(
                    "A valid signature establishes publisher integrity, not unconditional safety."
                        .to_string(),
                ),
            );
        } else if sig.is_signed && !sig.signature_valid {
            self.add_evidence(
                "win_verify_trust",
                "windows-0.62",
                "trust",
                "Invalid or untrusted Authenticode signature",
                sig.verification_status.clone(),
                Severity::Medium,
                Confidence::High,
                ObservationType::Static,
                vec![],
                None,
            );
        } else {
            self.add_evidence(
                "win_verify_trust",
                "windows-0.62",
                "trust",
                "Binary is not digitally signed",
                "No embedded Authenticode signature found. Unsigned binaries commonly trigger heuristic warnings in AV engines.",
                Severity::Low,
                Confidence::High,
                ObservationType::Static,
                vec![],
                None,
            );
        }
    }

    pub fn ingest_die(&mut self, die: &DieFinding) {
        if !die.tool_available {
            self.add_limitation("Detect It Easy CLI (diec) is not installed; compiler/packer fingerprinting is limited.");
            return;
        }
        if !die.raw_detections.is_empty() {
            let sev = if die.packer.is_empty() {
                Severity::Informational
            } else {
                Severity::Low
            };
            self.add_evidence(
                "detect_it_easy",
                "diec",
                "origin",
                "Compiler, language, and packer fingerprint collected",
                format!("DIE detections: {}", die.raw_detections.join("; ")),
                sev,
                Confidence::High,
                ObservationType::Static,
                vec![],
                None,
            );
        } else if let Some(ref err) = die.error {
            self.add_limitation(format!("Detect It Easy returned no detections: {err}"));
        }
    }

    pub fn ingest_floss(&mut self, floss: &FlossFinding) {
        if !floss.tool_available {
            self.add_limitation("Mandiant FLOSS CLI is not installed; obfuscated stack/decoded strings were not emulated (built-in ASCII scanner used).");
        }
        if !floss.network_strings.is_empty() {
            self.add_evidence(
                if floss.tool_available { "floss" } else { "builtin_strings" },
                if floss.tool_available { "floss" } else { "0.1.0" },
                "network",
                "Network-like strings extracted from binary",
                format!(
                    "Found {} network-like string(s) (sample: {}).",
                    floss.network_strings.len(),
                    floss.network_strings.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
                ),
                Severity::Low,
                Confidence::Medium,
                ObservationType::Static,
                vec![],
                Some("Static strings may include benign documentation URLs, XML namespaces, or unused code.".to_string()),
            );
        }
        if !floss.sensitive_path_or_data_strings.is_empty() {
            self.add_evidence(
                if floss.tool_available {
                    "floss"
                } else {
                    "builtin_strings"
                },
                if floss.tool_available {
                    "floss"
                } else {
                    "0.1.0"
                },
                "targeted_data",
                "Sensitive path or system-utility strings found",
                format!(
                    "Extracted sensitive indicators: {}.",
                    floss
                        .sensitive_path_or_data_strings
                        .iter()
                        .take(8)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                Severity::Medium,
                Confidence::Medium,
                ObservationType::Static,
                vec![],
                None,
            );
        }
    }

    pub fn ingest_capa(&mut self, capa: &CapaFinding) {
        if !capa.tool_available {
            self.add_limitation("Mandiant CAPA CLI is not installed; automated rule-based capability recovery was skipped.");
            return;
        }
        if let Some(ref err) = capa.error {
            self.add_limitation(format!("CAPA analysis incomplete: {err}"));
        }
        for cap in capa.capabilities.iter().take(25) {
            let is_high = cap.attack_tactics.iter().any(|t| {
                matches!(
                    t.as_str(),
                    "Credential Access" | "Defense Evasion" | "Persistence" | "Command and Control"
                )
            });
            self.add_evidence(
                "capa",
                "capa",
                "capabilities",
                format!("CAPA capability: {}", cap.name),
                format!(
                    "Namespace: {}. Tactics: {}. Techniques: {}.",
                    cap.namespace.as_deref().unwrap_or("general"),
                    if cap.attack_tactics.is_empty() {
                        "none".to_string()
                    } else {
                        cap.attack_tactics.join(", ")
                    },
                    if cap.attack_techniques.is_empty() {
                        "none".to_string()
                    } else {
                        cap.attack_techniques.join(", ")
                    }
                ),
                if is_high { Severity::Medium } else { Severity::Low },
                Confidence::Medium,
                ObservationType::Static,
                cap.attack_techniques.clone(),
                Some("CAPA capabilities represent static code features and do not prove malicious intent alone.".to_string()),
            );
        }
    }

    pub fn ingest_yara(&mut self, matches: &[YaraMatchInfo]) {
        for m in matches {
            let sev = match m.severity.as_deref() {
                Some("high") | Some("critical") => Severity::High,
                Some("medium") => Severity::Medium,
                _ => Severity::Informational,
            };
            self.add_evidence(
                "yara_x",
                "1.25",
                m.category.as_deref().unwrap_or("yara"),
                format!("YARA rule matched: {}", m.rule_name),
                m.description
                    .clone()
                    .unwrap_or_else(|| format!("Matched curated rule {}", m.rule_name)),
                sev,
                Confidence::High,
                ObservationType::Static,
                vec![],
                None,
            );
        }
    }

    pub fn ingest_archive(&mut self, arch: &ArchiveInspection) {
        self.add_evidence(
            "archive_inspector",
            "0.1.0",
            "archive",
            format!("{} archive inspected statically", arch.format),
            format!(
                "{} entries, {} bytes total uncompressed, {} encrypted, {} executable-like/suspicious entries.",
                arch.entry_count,
                arch.total_uncompressed_bytes,
                arch.encrypted_entries,
                arch.suspicious_entries.len()
            ),
            if arch.warnings.is_empty() && arch.suspicious_entries.is_empty() {
                Severity::Informational
            } else {
                Severity::Medium
            },
            Confidence::High,
            ObservationType::Static,
            vec![],
            None,
        );
        for w in &arch.warnings {
            let is_positive_decrypt =
                w.contains("doğrulandı") || w.starts_with("Password verified");
            self.add_evidence(
                "archive_inspector",
                "0.2.0",
                if is_positive_decrypt {
                    "archive_decryption"
                } else {
                    "archive_warning"
                },
                if is_positive_decrypt {
                    "Archive decrypted safely in memory"
                } else {
                    "Archive safety warning"
                },
                w.clone(),
                if is_positive_decrypt {
                    Severity::Informational
                } else {
                    Severity::High
                },
                Confidence::High,
                ObservationType::Static,
                vec![],
                None,
            );
        }

        if arch.decryption_status == "password_required"
            || arch.decryption_status == "wrong_password"
        {
            self.add_limitation(format!(
                "Archive decryption status: {} ({} encrypted entries were not decrypted).",
                arch.decryption_status, arch.encrypted_entries
            ));
        }

        for inner in &arch.inner_findings {
            for ym in &inner.yara_hits {
                let sev = match ym.severity.as_deref() {
                    Some("critical") => Severity::Critical,
                    Some("high") => Severity::High,
                    Some("medium") => Severity::Medium,
                    _ => Severity::Low,
                };
                self.add_evidence(
                    "archive_yara",
                    "0.2.0",
                    ym.category.as_deref().unwrap_or("malware_rule"),
                    format!(
                        "YARA hit inside archive '{}': {}",
                        inner.entry_name, ym.rule_name
                    ),
                    ym.description.clone().unwrap_or_default(),
                    sev,
                    Confidence::High,
                    ObservationType::Static,
                    vec![inner.entry_name.clone(), inner.sha256.clone()],
                    None,
                );
            }
            for cf in inner.code_findings.iter().take(15) {
                let sev = match cf.severity.to_ascii_lowercase().as_str() {
                    "critical" => Severity::Critical,
                    "high" => Severity::High,
                    "medium" => Severity::Medium,
                    _ => Severity::Low,
                };
                self.add_evidence(
                    "archive_code",
                    "0.2.0",
                    &cf.category,
                    format!(
                        "Archive script finding {}:{} [{}]",
                        cf.file_path, cf.line_number, cf.rule_id
                    ),
                    format!("{} Snippet: {}", cf.plain_explanation, cf.line_snippet),
                    sev,
                    Confidence::Medium,
                    ObservationType::Static,
                    vec![inner.entry_name.clone()],
                    None,
                );
            }
            if let (Some(det), Some(tot)) = (inner.vt_detections, inner.vt_total) {
                if det > 0 {
                    self.add_evidence(
                        "virustotal",
                        "v3",
                        "threat_intel",
                        format!(
                            "VirusTotal match for archived file '{}': {det}/{tot}",
                            inner.entry_name
                        ),
                        format!("SHA-256: {}", inner.sha256),
                        if det >= 5 {
                            Severity::Critical
                        } else {
                            Severity::High
                        },
                        Confidence::High,
                        ObservationType::CloudObserved,
                        vec![inner.sha256.clone()],
                        None,
                    );
                }
            }
        }
    }

    pub fn ingest_virustotal(&mut self, vt: &VirusTotalReport) {
        if !vt.queried {
            self.add_limitation(
                "VirusTotal API key not configured; cloud threat intelligence was skipped.",
            );
            return;
        }
        if !vt.found {
            if let Some(ref err) = vt.error {
                self.add_limitation(format!("VirusTotal lookup: {err}"));
            }
            return;
        }

        let det = vt.malicious_count + vt.suspicious_count;
        let sev = if vt.malicious_count >= 10 {
            Severity::Critical
        } else if vt.malicious_count >= 3 {
            Severity::High
        } else if det >= 1 {
            Severity::Medium
        } else {
            Severity::Informational
        };

        self.add_evidence(
            "virustotal",
            "v3",
            "threat_intel",
            format!("VirusTotal hash intelligence: {}/{} detections", det, vt.total_engines),
            format!(
                "Malicious: {}, Suspicious: {}, Undetected: {}. Suggested threat label: {}.",
                vt.malicious_count,
                vt.suspicious_count,
                vt.undetected_count,
                vt.popular_threat_label.as_deref().unwrap_or("none")
            ),
            sev,
            Confidence::High,
            ObservationType::CloudObserved,
            vt.threat_categories.clone(),
            Some("AV engine detections reflect vendor signatures/heuristics and must be weighed against false positive context.".to_string()),
        );

        if let Some(ref beh) = vt.behavior_summary {
            if beh.available {
                if !beh.processes_created.is_empty()
                    || !beh.registry_keys_set.is_empty()
                    || !beh.files_written.is_empty()
                {
                    self.add_evidence(
                        "virustotal_behavior",
                        "v3",
                        "behavior",
                        "Cloud sandbox host behavior recorded on VirusTotal",
                        format!(
                            "Observed in external sandbox: {} file write(s), {} registry change(s), {} spawned process(es).",
                            beh.files_written.len(),
                            beh.registry_keys_set.len(),
                            beh.processes_created.len()
                        ),
                        Severity::High,
                        Confidence::High,
                        ObservationType::CloudObserved,
                        beh.mitre_attack_techniques.clone(),
                        Some("Observed in historical VirusTotal cloud sandboxes, NOT executed on this computer.".to_string()),
                    );
                }
                if !beh.dns_lookups.is_empty()
                    || !beh.ip_traffic.is_empty()
                    || !beh.http_conversations.is_empty()
                {
                    self.add_evidence(
                        "virustotal_behavior",
                        "v3",
                        "network",
                        "Cloud sandbox network activity recorded on VirusTotal",
                        format!(
                            "Observed {} DNS lookup(s), {} IP endpoint(s), {} HTTP conversation(s).",
                            beh.dns_lookups.len(),
                            beh.ip_traffic.len(),
                            beh.http_conversations.len()
                        ),
                        Severity::High,
                        Confidence::High,
                        ObservationType::CloudObserved,
                        vec![],
                        Some("Observed in historical VirusTotal cloud sandboxes, NOT executed on this computer.".to_string()),
                    );
                }
            } else if let Some(ref note) = beh.note {
                self.add_limitation(note.clone());
            }
        }
    }

    pub fn ingest_url_details(&mut self, url: &UrlAnalysisDetails) {
        self.add_evidence(
            "url_analyzer",
            "0.1.0",
            "url_structure",
            format!("Passive URL inspection for host '{}'", url.host),
            format!(
                "Scheme: {}, Path: '{}', Direct executable extension: {}.",
                url.scheme, url.path, url.looks_like_direct_binary_download
            ),
            if url.looks_like_direct_binary_download || !url.phishing_heuristics.is_empty() {
                Severity::Medium
            } else {
                Severity::Informational
            },
            Confidence::High,
            ObservationType::Static,
            url.phishing_heuristics.clone(),
            Some(
                "Passive analysis only; URL was not opened or fetched from this device."
                    .to_string(),
            ),
        );

        if let (Some(det), Some(tot)) = (url.virustotal_detections, url.virustotal_total) {
            self.add_evidence(
                "virustotal_url",
                "v3",
                "threat_intel",
                format!("VirusTotal URL reputation: {det}/{tot} detections"),
                format!(
                    "Categories: {}",
                    if url.virustotal_categories.is_empty() {
                        "none".to_string()
                    } else {
                        url.virustotal_categories.join(", ")
                    }
                ),
                if det >= 3 {
                    Severity::High
                } else if det >= 1 {
                    Severity::Medium
                } else {
                    Severity::Informational
                },
                Confidence::High,
                ObservationType::CloudObserved,
                vec![],
                None,
            );
        }

        if let Some(ref status) = url.urlhaus_status {
            if status == "ok" {
                self.add_evidence(
                    "urlhaus",
                    "v1",
                    "threat_intel",
                    "URL matched in abuse.ch URLhaus database",
                    format!(
                        "Threat: {}. Tags: {}.",
                        url.urlhaus_threat.as_deref().unwrap_or("malware_download"),
                        url.urlhaus_tags.join(", ")
                    ),
                    Severity::Critical,
                    Confidence::High,
                    ObservationType::CloudObserved,
                    vec![],
                    None,
                );
            }
        }
    }

    pub fn ingest_code_summary(&mut self, code: &CodeInspectionSummary) {
        if code.files_scanned == 0 {
            return;
        }
        self.add_evidence(
            "code_static_scanner",
            "0.1.0",
            "origin",
            format!(
                "Line-by-line code scan completed ({} file(s), {} lines)",
                code.files_scanned, code.total_lines_scanned
            ),
            format!(
                "Languages: {}. Detected {} static code pattern match(es).",
                if code.language_summary.is_empty() {
                    "script/text".to_string()
                } else {
                    code.language_summary.join(", ")
                },
                code.findings.len()
            ),
            Severity::Informational,
            Confidence::High,
            ObservationType::Static,
            vec![],
            None,
        );

        for finding in code.findings.iter().take(25) {
            let sev = match finding.severity.to_ascii_lowercase().as_str() {
                "critical" => Severity::Critical,
                "high" => Severity::High,
                "medium" => Severity::Medium,
                "low" => Severity::Low,
                _ => Severity::Informational,
            };
            self.add_evidence(
                "code_static_scanner",
                "0.1.0",
                &finding.category,
                format!(
                    "[{}] {}:{} — {}",
                    finding.rule_id, finding.file_path, finding.line_number, finding.title
                ),
                format!(
                    "{} Snippet: {}",
                    finding.plain_explanation, finding.line_snippet
                ),
                sev,
                Confidence::Medium,
                ObservationType::Static,
                vec![format!("{}:{}", finding.file_path, finding.line_number)],
                Some(
                    "Static pattern match on source text; verify context before concluding intent."
                        .to_string(),
                ),
            );
        }

        for layer in code.decoded_layers.iter().take(10) {
            self.add_evidence(
                "static_deobfuscator",
                "0.2.0",
                "obfuscation",
                format!(
                    "Hidden {} layer decoded statically at {}",
                    layer.encoding_type, layer.source_location
                ),
                format!(
                    "Preview: {} | Indicators: {}",
                    layer.decoded_preview,
                    if layer.detected_indicators.is_empty() {
                        "none".to_string()
                    } else {
                        layer.detected_indicators.join(", ")
                    }
                ),
                if layer.detected_indicators.is_empty() {
                    Severity::Medium
                } else {
                    Severity::High
                },
                Confidence::High,
                ObservationType::Static,
                vec![layer.source_location.clone()],
                None,
            );
        }
    }

    pub fn ingest_folder_details(&mut self, folder: &FolderAnalysisDetails) {
        self.add_evidence(
            "folder_static_scanner",
            "0.1.0",
            "identity",
            format!(
                "Folder inventory: {} scanned of {} file(s)",
                folder.files_scanned, folder.total_files_found
            ),
            format!(
                "Executables: {}, Scripts/Code: {}, Archives: {}, Total lines scanned: {}, Skipped: {}.",
                folder.executables_analyzed,
                folder.code_files_analyzed,
                folder.archives_inspected,
                folder.total_lines_scanned,
                folder.skipped_files_count
            ),
            Severity::Informational,
            Confidence::High,
            ObservationType::Static,
            vec![],
            if folder.skipped_files_count > 0 {
                Some(format!(
                    "{} file(s) exceeded per-file caps or scan depth/count bounds.",
                    folder.skipped_files_count
                ))
            } else {
                None
            },
        );

        for entry in &folder.file_entries {
            if let (Some(det), Some(tot)) = (entry.vt_detections, entry.vt_total) {
                if det > 0 {
                    self.add_evidence(
                        "virustotal",
                        "v3",
                        "threat_intel",
                        format!(
                            "VirusTotal hit inside folder: {} ({det}/{tot})",
                            entry.relative_path
                        ),
                        format!(
                            "Binary SHA-256 {} flagged by {det} of {tot} engines.",
                            entry.sha256.as_deref().unwrap_or("unknown")
                        ),
                        if det >= 5 {
                            Severity::Critical
                        } else {
                            Severity::High
                        },
                        Confidence::High,
                        ObservationType::CloudObserved,
                        vec![entry.relative_path.clone()],
                        None,
                    );
                }
            }
            if entry.yara_hits_count > 0 {
                self.add_evidence(
                    "yara-x",
                    "1.x",
                    "malware_rule",
                    format!(
                        "YARA matched {} rule(s) on {}",
                        entry.yara_hits_count, entry.relative_path
                    ),
                    entry.risk_note.clone(),
                    Severity::High,
                    Confidence::High,
                    ObservationType::Static,
                    vec![entry.relative_path.clone()],
                    None,
                );
            }
        }
    }

    pub fn items(&self) -> &[EvidenceItem] {
        &self.items
    }

    pub fn limitations(&self) -> &[String] {
        &self.limitations
    }

    pub fn valid_id_set(&self) -> HashSet<String> {
        self.items.iter().map(|e| e.id.clone()).collect()
    }
}
