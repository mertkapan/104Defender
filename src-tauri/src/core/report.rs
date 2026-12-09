use chrono::Utc;
use printpdf::image_crate::codecs::png::PngDecoder;
use printpdf::*;
use std::fs::File;
use std::io::{BufWriter, Cursor};
use std::path::Path;
use uuid::Uuid;

use crate::models::{
    AiInvestigationOutput, AnalysisReport, AnalysisTargetKind, ArchiveInspection,
    BehaviorHighlight, CapaFinding, CodeInspectionSummary, DieFinding, EvidenceItem,
    FalsePositiveAssessment, FileIdentity, FlossFinding, FolderAnalysisDetails, NetworkIndicator,
    PeMetadata, SignatureInfo, TechnicalOrigin, UrlAnalysisDetails, VerdictCategory, VerdictResult,
    VirusTotalReport, YaraMatchInfo,
};

#[allow(clippy::too_many_arguments)]
pub fn build_analysis_report(
    language: &str,
    analysis_id: String,
    target_kind: AnalysisTargetKind,
    duration_ms: u64,
    file_identity: Option<FileIdentity>,
    pe_metadata: Option<PeMetadata>,
    signature_info: Option<SignatureInfo>,
    die_finding: Option<DieFinding>,
    floss_finding: Option<FlossFinding>,
    capa_finding: Option<CapaFinding>,
    yara_matches: Vec<YaraMatchInfo>,
    archive_inspection: Option<ArchiveInspection>,
    url_details: Option<UrlAnalysisDetails>,
    virustotal: Option<VirusTotalReport>,
    code_inspection: Option<CodeInspectionSummary>,
    folder_details: Option<FolderAnalysisDetails>,
    verdict: VerdictResult,
    false_positive_assessment: FalsePositiveAssessment,
    evidence: Vec<EvidenceItem>,
    analysis_limitations: Vec<String>,
    ai_investigation: Option<AiInvestigationOutput>,
) -> AnalysisReport {
    let is_tr = !language.eq_ignore_ascii_case("en");
    let mut behavior_highlights = Vec::new();
    let mut targeted_data_highlights = Vec::new();
    let mut network_indicators = Vec::new();

    if let Some(ref vt) = virustotal {
        if let Some(ref beh) = vt.behavior_summary {
            if beh.available {
                if !beh.processes_created.is_empty() || !beh.registry_keys_set.is_empty() {
                    behavior_highlights.push(BehaviorHighlight {
                        source_tag: "Verified".to_string(),
                        title: "Cloud sandbox host execution traces".to_string(),
                        detail: format!(
                            "VirusTotal sandbox recorded {} process creation(s) and {} registry modification(s).",
                            beh.processes_created.len(),
                            beh.registry_keys_set.len()
                        ),
                        evidence_ids: evidence
                            .iter()
                            .filter(|e| e.source == "virustotal_behavior" && e.category == "behavior")
                            .map(|e| e.id.clone())
                            .collect(),
                    });
                }
                for dns in beh.dns_lookups.iter().take(15) {
                    network_indicators.push(NetworkIndicator {
                        indicator_type: "DNS".to_string(),
                        value: dns.clone(),
                        source_tag: "Verified".to_string(),
                        context: "Observed in historical VirusTotal cloud sandbox".to_string(),
                        evidence_ids: vec![],
                    });
                }
                for ip in beh.ip_traffic.iter().take(15) {
                    network_indicators.push(NetworkIndicator {
                        indicator_type: "IP:Port".to_string(),
                        value: ip.clone(),
                        source_tag: "Verified".to_string(),
                        context: "Observed in historical VirusTotal cloud sandbox".to_string(),
                        evidence_ids: vec![],
                    });
                }
            }
        }
    }

    if let Some(ref capa) = capa_finding {
        if !capa.capabilities.is_empty() {
            behavior_highlights.push(BehaviorHighlight {
                source_tag: "Static Suspicion".to_string(),
                title: format!(
                    "{} static capabilities matched by CAPA",
                    capa.capabilities.len()
                ),
                detail: capa
                    .capabilities
                    .iter()
                    .take(5)
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>()
                    .join("; "),
                evidence_ids: evidence
                    .iter()
                    .filter(|e| e.source == "capa")
                    .map(|e| e.id.clone())
                    .collect(),
            });
        }
    }

    if let Some(ref pe) = pe_metadata {
        if !pe.suspicious_apis.is_empty() {
            behavior_highlights.push(BehaviorHighlight {
                source_tag: "Static Suspicion".to_string(),
                title: "Sensitive Windows API imports".to_string(),
                detail: format!("Imports: {}", pe.suspicious_apis.join(", ")),
                evidence_ids: evidence
                    .iter()
                    .filter(|e| e.source == "pe_parser" && e.category == "capabilities")
                    .map(|e| e.id.clone())
                    .collect(),
            });
        }
    }

    if let Some(ref floss) = floss_finding {
        if !floss.sensitive_path_or_data_strings.is_empty() {
            targeted_data_highlights.push(BehaviorHighlight {
                source_tag: "Static Suspicion".to_string(),
                title: "Sensitive path and credential-related strings".to_string(),
                detail: floss
                    .sensitive_path_or_data_strings
                    .iter()
                    .take(6)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
                evidence_ids: evidence
                    .iter()
                    .filter(|e| e.category == "targeted_data")
                    .map(|e| e.id.clone())
                    .collect(),
            });
        }
        for net in floss.network_strings.iter().take(15) {
            network_indicators.push(NetworkIndicator {
                indicator_type: "Static String".to_string(),
                value: net.clone(),
                source_tag: "Static Suspicion".to_string(),
                context: "Extracted statically from binary strings (not contacted)".to_string(),
                evidence_ids: vec![],
            });
        }
    }

    if let Some(ref u) = url_details {
        network_indicators.push(NetworkIndicator {
            indicator_type: "Target Host".to_string(),
            value: u.host.clone(),
            source_tag: "Static Suspicion".to_string(),
            context: format!("Sanitized URL: {}", u.sanitized_url),
            evidence_ids: vec![],
        });
        for ip in &u.urlscan_ips {
            network_indicators.push(NetworkIndicator {
                indicator_type: "Historical IP".to_string(),
                value: ip.clone(),
                source_tag: "Verified".to_string(),
                context: "Historical URLScan.io passive search".to_string(),
                evidence_ids: vec![],
            });
        }
    }

    let technical_origin = TechnicalOrigin {
        programming_language: die_finding
            .as_ref()
            .and_then(|d| d.language.first().cloned())
            .or_else(|| {
                if pe_metadata.as_ref().is_some_and(|p| p.has_clr_dotnet) {
                    Some(".NET (CLR)".to_string())
                } else {
                    code_inspection
                        .as_ref()
                        .and_then(|c| c.language_summary.first().cloned())
                }
            }),
        compiler: die_finding
            .as_ref()
            .and_then(|d| d.compiler.first().cloned()),
        packer_or_protector: die_finding.as_ref().and_then(|d| d.packer.first().cloned()),
        build_artifacts: pe_metadata
            .as_ref()
            .and_then(|p| p.compile_timestamp.clone())
            .map(|t| vec![format!("PE COFF timestamp: {t}")])
            .unwrap_or_default(),
        pdb_traces_redacted: pe_metadata
            .as_ref()
            .and_then(|p| p.pdb_path_redacted.clone()),
        signature_summary: signature_info
            .as_ref()
            .map(|s| s.verification_status.clone())
            .unwrap_or_else(|| {
                if is_tr {
                    "Uygulanabilir değil".to_string()
                } else {
                    "Not applicable".to_string()
                }
            }),
        infrastructure_indicators: network_indicators
            .iter()
            .take(6)
            .map(|n| format!("{}: {}", n.indicator_type, n.value))
            .collect(),
        attribution_disclaimer: if is_tr {
            "Teknik izler yalnızca derleyici/araç zinciri kalıntılarını yansıtır; gerçek kişi veya kurum kimliğinin kesin kanıtı değildir."
                .to_string()
        } else {
            "Technical traces reflect build/toolchain artifacts only and are not proof of author identity."
                .to_string()
        },
    };

    let offline_summary = build_offline_executive_summary(
        is_tr,
        &verdict,
        file_identity.as_ref(),
        url_details.as_ref(),
        folder_details.as_ref(),
        code_inspection.as_ref(),
    );
    let executive_summary = ai_investigation
        .as_ref()
        .map(|ai| ai.executive_summary.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| offline_summary.clone());

    let ai_summary = ai_investigation
        .as_ref()
        .map(|ai| ai.what_is_this_file.clone())
        .filter(|s| !s.trim().is_empty());

    let (plain_what_is_it, plain_why_verdict, plain_user_action) = build_plain_language_brief(
        is_tr,
        &target_kind,
        file_identity.as_ref(),
        pe_metadata.as_ref(),
        signature_info.as_ref(),
        url_details.as_ref(),
        virustotal.as_ref(),
        code_inspection.as_ref(),
        folder_details.as_ref(),
        &verdict,
        &false_positive_assessment,
        ai_investigation.as_ref(),
    );

    let mut recommendations = ai_investigation
        .as_ref()
        .map(|ai| ai.recommendations.clone())
        .filter(|r| !r.is_empty())
        .unwrap_or_default();
    if recommendations.is_empty() {
        recommendations.push(false_positive_assessment.user_guidance.clone());
        if verdict.category == VerdictCategory::Malicious {
            recommendations.push(if is_tr {
                "Dosya daha önce başka bir bilgisayarda açıldıysa Windows Defender Çevrimdışı Taraması çalıştırın ve başlangıç/kalıcılık konumlarını kontrol edin.".to_string()
            } else {
                "Check persistence locations and run a full Microsoft Defender offline scan if the file was previously opened elsewhere.".to_string()
            });
        } else if verdict.category == VerdictCategory::Inconclusive {
            recommendations.push(if is_tr {
                "Daha kapsamlı sonuç için Ayarlar bölümünden VirusTotal API v3 anahtarınızı ve Google Antigravity CLI oturumunuzu bağlayın.".to_string()
            } else {
                "Configure VirusTotal API v3 and external static tools (DIE, FLOSS, CAPA) in Settings for deeper coverage.".to_string()
            });
        }
    }

    AnalysisReport {
        report_id: format!("rep_{}", Uuid::new_v4()),
        analysis_id,
        target_kind,
        created_at: Utc::now(),
        duration_ms,
        file_identity,
        pe_metadata,
        signature_info,
        die_finding,
        floss_finding,
        capa_finding,
        yara_matches,
        archive_inspection,
        url_details,
        virustotal,
        code_inspection,
        folder_details,
        verdict,
        false_positive_assessment,
        technical_origin,
        executive_summary,
        plain_what_is_it,
        plain_why_verdict,
        plain_user_action,
        ai_summary,
        ai_investigation,
        behavior_highlights,
        targeted_data_highlights,
        network_indicators,
        evidence,
        analysis_limitations,
        recommendations,
    }
}

fn build_offline_executive_summary(
    is_tr: bool,
    verdict: &VerdictResult,
    fi: Option<&FileIdentity>,
    url: Option<&UrlAnalysisDetails>,
    folder: Option<&FolderAnalysisDetails>,
    code: Option<&CodeInspectionSummary>,
) -> String {
    let target_label = if let Some(f) = fi {
        format!("'{}' ({})", f.file_name, f.detected_type)
    } else if let Some(fol) = folder {
        if is_tr {
            format!(
                "'{}' klasörü ({} dosya, {} kod satırı incelendi)",
                fol.folder_name, fol.files_scanned, fol.total_lines_scanned
            )
        } else {
            format!(
                "Folder '{}' ({} files, {} lines scanned)",
                fol.folder_name, fol.files_scanned, fol.total_lines_scanned
            )
        }
    } else if let Some(u) = url {
        format!("URL '{}'", u.sanitized_url)
    } else if is_tr {
        "Hedef".to_string()
    } else {
        "Target".to_string()
    };

    let reason = if verdict.rationale.is_empty() {
        if let Some(c) = code {
            if c.files_scanned > 0 {
                if is_tr {
                    format!(
                        "{} satır kod statik olarak denetlendi; {} riskli kalıp görüldü.",
                        c.total_lines_scanned,
                        c.findings.len()
                    )
                } else {
                    format!(
                        "Inspected {} line(s) statically with {} flagged pattern(s).",
                        c.total_lines_scanned,
                        c.findings.len()
                    )
                }
            } else if is_tr {
                "Statik inceleme örnek çalıştırılmadan tamamlandı.".to_string()
            } else {
                "Static inspection completed without executing the sample.".to_string()
            }
        } else if is_tr {
            "Statik inceleme örnek çalıştırılmadan tamamlandı.".to_string()
        } else {
            "Static inspection completed without executing the sample.".to_string()
        }
    } else {
        verdict.rationale.join(" ")
    };

    if is_tr {
        format!(
            "{target_label} analiz edildi: {} (risk puanı {}/100, analiz kapsamı %{}). {reason}",
            verdict.category.as_str(),
            verdict.risk_score,
            verdict.analysis_coverage_pct
        )
    } else {
        format!(
            "{target_label} was classified as {} (risk score {}/100, coverage {}%). {reason}",
            verdict.category.as_str(),
            verdict.risk_score,
            verdict.analysis_coverage_pct
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn build_plain_language_brief(
    is_tr: bool,
    target_kind: &AnalysisTargetKind,
    fi: Option<&FileIdentity>,
    pe: Option<&PeMetadata>,
    sig: Option<&SignatureInfo>,
    url: Option<&UrlAnalysisDetails>,
    vt: Option<&VirusTotalReport>,
    code: Option<&CodeInspectionSummary>,
    folder: Option<&FolderAnalysisDetails>,
    verdict: &VerdictResult,
    fp: &FalsePositiveAssessment,
    ai: Option<&AiInvestigationOutput>,
) -> (String, String, String) {
    if let Some(ai_out) = ai {
        if !ai_out.what_is_this_file.trim().is_empty()
            && !ai_out.executive_summary.trim().is_empty()
        {
            let action = ai_out
                .recommendations
                .first()
                .cloned()
                .unwrap_or_else(|| fp.user_guidance.clone());
            return (
                ai_out.what_is_this_file.clone(),
                ai_out.executive_summary.clone(),
                action,
            );
        }
    }

    let what = match target_kind {
        AnalysisTargetKind::Folder => {
            if let Some(fol) = folder {
                if is_tr {
                    format!(
                        "'{}' klasörü içinde {} dosya bulundu ve {} tanesi çalıştırılmadan incelendi ({} program/DLL, {} kod dosyası, {} arşiv; toplam {} kod satırı).",
                        fol.folder_name,
                        fol.total_files_found,
                        fol.files_scanned,
                        fol.executables_analyzed,
                        fol.code_files_analyzed,
                        fol.archives_inspected,
                        fol.total_lines_scanned
                    )
                } else {
                    format!(
                        "Folder '{}' contains {} file(s); {} were statically inspected without running anything ({} binaries, {} code/script files, {} archives; {} lines scanned).",
                        fol.folder_name,
                        fol.total_files_found,
                        fol.files_scanned,
                        fol.executables_analyzed,
                        fol.code_files_analyzed,
                        fol.archives_inspected,
                        fol.total_lines_scanned
                    )
                }
            } else {
                String::new()
            }
        }
        AnalysisTargetKind::Url => {
            if let Some(u) = url {
                if is_tr {
                    format!(
                        "Bu hedef '{}' alan adına giden bir web bağlantısıdır. Uygulama bu adresi bilgisayarınızdan hiç açmadan yalnızca itibar kayıtlarını sorguladı.",
                        u.host
                    )
                } else {
                    format!(
                        "This target is a web URL pointing to '{}'. 104Defender checked passive threat records without opening it.",
                        u.host
                    )
                }
            } else {
                String::new()
            }
        }
        AnalysisTargetKind::File => {
            if let Some(f) = fi {
                let kind_tr = if pe.is_some() {
                    if let Some(s) = sig {
                        if s.is_signed && s.signature_valid {
                            format!(
                                "geçerli dijital imzaya sahip bir Windows programı/bileşeni ({})",
                                s.signer_subject.as_deref().unwrap_or("Doğrulanmış Yayıncı")
                            )
                        } else {
                            "dijital imzası olmayan veya doğrulanamayan bir Windows çalıştırılabilir dosyası".to_string()
                        }
                    } else {
                        "bir Windows çalıştırılabilir dosyası".to_string()
                    }
                } else if let Some(c) = code {
                    if c.files_scanned > 0 {
                        format!(
                            "satır satır okunabilen bir kaynak kod / betik dosyası ({} satır)",
                            c.total_lines_scanned
                        )
                    } else {
                        f.detected_type.clone()
                    }
                } else {
                    f.detected_type.clone()
                };

                if is_tr {
                    format!("'{}' dosyası, {}.", f.file_name, kind_tr)
                } else {
                    format!(
                        "'{}' is identified as {} ({} bytes).",
                        f.file_name, f.detected_type, f.file_size
                    )
                }
            } else {
                String::new()
            }
        }
    };

    let why_base = if !verdict.rationale.is_empty() {
        verdict.rationale.join(" ")
    } else if let Some(v) = vt {
        if v.found {
            if is_tr {
                format!(
                    "VirusTotal üzerinde {} güvenlik motorundan {} tanesi uyarı verdi; geri kalan statik kontroller temiz görünüyor.",
                    v.total_engines, v.malicious_count
                )
            } else {
                format!(
                    "VirusTotal reported {}/{} detections; remaining static checks are clean.",
                    v.malicious_count, v.total_engines
                )
            }
        } else {
            fp.conclusion.clone()
        }
    } else {
        fp.conclusion.clone()
    };

    let why = if let Some(ref ta) = verdict.trojan_assessment {
        if why_base.is_empty() {
            ta.classification_summary.clone()
        } else {
            format!("{} — {}", ta.classification_summary, why_base)
        }
    } else {
        why_base
    };

    (what, why, fp.user_guidance.clone())
}

pub fn export_report_pdf(
    report: &AnalysisReport,
    out_path: &Path,
    logo_bytes: Option<&[u8]>,
) -> Result<(), String> {
    let (doc, page1, layer1) = PdfDocument::new(
        format!("104Defender Report - {}", report.analysis_id),
        Mm(210.0),
        Mm(297.0),
        "Layer 1",
    );

    let font_regular = doc
        .add_builtin_font(BuiltinFont::Helvetica)
        .map_err(|e| format!("PDF font error: {e}"))?;
    let font_bold = doc
        .add_builtin_font(BuiltinFont::HelveticaBold)
        .map_err(|e| format!("PDF font error: {e}"))?;

    let mut current_layer = doc.get_page(page1).get_layer(layer1);

    // Dark accent header banner on page 1
    let banner = Polygon {
        rings: vec![vec![
            (Point::new(Mm(0.0), Mm(265.0)), false),
            (Point::new(Mm(210.0), Mm(265.0)), false),
            (Point::new(Mm(210.0), Mm(297.0)), false),
            (Point::new(Mm(0.0), Mm(297.0)), false),
        ]],
        mode: printpdf::path::PaintMode::Fill,
        winding_order: printpdf::path::WindingOrder::NonZero,
    };
    current_layer.set_fill_color(Color::Rgb(Rgb::new(0.05, 0.05, 0.08, None)));
    current_layer.add_polygon(banner);

    // Embed original logo if PNG decodes cleanly
    if let Some(bytes) = logo_bytes {
        if let Ok(decoder) = PngDecoder::new(Cursor::new(bytes)) {
            if let Ok(img) = Image::try_from(decoder) {
                img.add_to_layer(
                    current_layer.clone(),
                    ImageTransform {
                        translate_x: Some(Mm(12.0)),
                        translate_y: Some(Mm(269.0)),
                        scale_x: Some(0.065),
                        scale_y: Some(0.065),
                        ..Default::default()
                    },
                );
            }
        }
    }

    current_layer.set_fill_color(Color::Rgb(Rgb::new(1.0, 1.0, 1.0, None)));
    current_layer.use_text(
        "104Defender Security Analysis Report",
        16.0,
        Mm(38.0),
        Mm(282.0),
        &font_bold,
    );
    current_layer.set_fill_color(Color::Rgb(Rgb::new(0.65, 0.55, 0.98, None)));
    current_layer.use_text(
        "Don't just detect. Understand.  |  Static & Threat Intelligence Report",
        9.5,
        Mm(38.0),
        Mm(274.0),
        &font_regular,
    );

    let target_name = report
        .file_identity
        .as_ref()
        .map(|f| f.file_name.as_str())
        .or_else(|| {
            report
                .folder_details
                .as_ref()
                .map(|fol| fol.folder_name.as_str())
        })
        .or_else(|| {
            report
                .url_details
                .as_ref()
                .map(|u| u.sanitized_url.as_str())
        })
        .unwrap_or("Unknown");
    let sha = report
        .file_identity
        .as_ref()
        .map(|f| f.sha256.as_str())
        .unwrap_or("N/A");

    let mut lines: Vec<(String, bool)> = vec![
        (format!("Target: {target_name}"), true),
        (
            format!(
                "Verdict: {}  |  Risk: {:?} ({}/100)  |  Confidence: {}%  |  Coverage: {}%",
                report.verdict.category.as_str(),
                report.verdict.risk_level,
                report.verdict.risk_score,
                report.verdict.verdict_confidence_pct,
                report.verdict.analysis_coverage_pct
            ),
            true,
        ),
        (format!("SHA-256: {sha}"), false),
        (
            format!(
                "Analyzed: {}  |  Report ID: {}",
                report.created_at.to_rfc3339(),
                report.report_id
            ),
            false,
        ),
        (String::new(), false),
        ("1. Executive Summary".to_string(), true),
    ];
    for wrapped in wrap_text(&report.executive_summary, 92) {
        lines.push((wrapped, false));
    }
    lines.push((String::new(), false));

    lines.push(("2. File Information".to_string(), true));
    if let Some(ref fi) = report.file_identity {
        lines.push((
            format!(
                "Type: {}  |  Size: {} bytes  |  Entropy: {:.3}",
                fi.detected_type, fi.file_size, fi.entropy
            ),
            false,
        ));
        lines.push((format!("MD5: {}  |  SHA-1: {}", fi.md5, fi.sha1), false));
    }
    if let Some(ref sig) = report.signature_info {
        lines.push((
            format!("Digital Signature: {}", sig.verification_status),
            false,
        ));
    }
    lines.push((String::new(), false));

    lines.push(("3. Behavior & Capability Findings".to_string(), true));
    if report.behavior_highlights.is_empty() {
        lines.push((
            "No verified or static high-risk behavior clusters recorded.".to_string(),
            false,
        ));
    } else {
        for b in &report.behavior_highlights {
            for wrapped in wrap_text(&format!("[{}] {}: {}", b.source_tag, b.title, b.detail), 92) {
                lines.push((wrapped, false));
            }
        }
    }
    if let Some(ref code) = report.code_inspection {
        lines.push((
            format!(
                "Code Scan: {} files, {} lines, {} line-level hits",
                code.files_scanned,
                code.total_lines_scanned,
                code.findings.len()
            ),
            false,
        ));
        for hit in code.findings.iter().take(12) {
            for wrapped in wrap_text(
                &format!(
                    "  [{}] {}:{} - {}",
                    hit.severity, hit.file_path, hit.line_number, hit.title
                ),
                92,
            ) {
                lines.push((wrapped, false));
            }
        }
    }
    if let Some(ref folder) = report.folder_details {
        lines.push((
            format!(
                "Folder Summary: {} scanned of {}, {} binaries, {} scripts, {} archives",
                folder.files_scanned,
                folder.total_files_found,
                folder.executables_analyzed,
                folder.code_files_analyzed,
                folder.archives_inspected
            ),
            false,
        ));
    }
    lines.push((String::new(), false));

    lines.push(("4. VirusTotal Intelligence".to_string(), true));
    if let Some(ref vt) = report.virustotal {
        if vt.found {
            lines.push((
                format!(
                    "Detections: {}/{} (Malicious: {}, Suspicious: {})  |  Label: {}",
                    vt.malicious_count + vt.suspicious_count,
                    vt.total_engines,
                    vt.malicious_count,
                    vt.suspicious_count,
                    vt.popular_threat_label.as_deref().unwrap_or("None")
                ),
                false,
            ));
        } else {
            lines.push((
                vt.error
                    .clone()
                    .unwrap_or_else(|| "Not found on VirusTotal.".to_string()),
                false,
            ));
        }
    } else {
        lines.push(("VirusTotal not queried.".to_string(), false));
    }
    lines.push((String::new(), false));

    lines.push(("5. False Positive Investigation".to_string(), true));
    for wrapped in wrap_text(
        &format!(
            "Likelihood: {} — {}",
            report.false_positive_assessment.likelihood,
            report.false_positive_assessment.conclusion
        ),
        92,
    ) {
        lines.push((wrapped, false));
    }
    lines.push((String::new(), false));

    lines.push(("6. Technical Origin and Developer Traces".to_string(), true));
    lines.push((
        format!(
            "Language: {}  |  Compiler: {}  |  Packer: {}",
            report
                .technical_origin
                .programming_language
                .as_deref()
                .unwrap_or("Unknown"),
            report
                .technical_origin
                .compiler
                .as_deref()
                .unwrap_or("Unknown"),
            report
                .technical_origin
                .packer_or_protector
                .as_deref()
                .unwrap_or("None detected")
        ),
        false,
    ));
    lines.push((
        report.technical_origin.attribution_disclaimer.clone(),
        false,
    ));
    lines.push((String::new(), false));

    lines.push(("7. Evidence References".to_string(), true));
    for ev in report.evidence.iter().take(25) {
        for wrapped in wrap_text(
            &format!(
                "{} [{}] ({:?}): {}",
                ev.id, ev.source, ev.observation_type, ev.title
            ),
            92,
        ) {
            lines.push((wrapped, false));
        }
    }
    lines.push((String::new(), false));

    lines.push(("8. Analysis Limitations".to_string(), true));
    if report.analysis_limitations.is_empty() {
        lines.push((
            "Static analysis completed without reported tool limitations.".to_string(),
            false,
        ));
    } else {
        for lim in &report.analysis_limitations {
            for wrapped in wrap_text(&format!("- {lim}"), 92) {
                lines.push((wrapped, false));
            }
        }
    }
    lines.push((String::new(), false));

    lines.push(("9. Recommendations".to_string(), true));
    for rec in &report.recommendations {
        for wrapped in wrap_text(&format!("- {rec}"), 92) {
            lines.push((wrapped, false));
        }
    }

    let mut y_mm: f32 = 252.0;
    for (line, is_heading) in lines {
        if y_mm < 18.0 {
            let (next_page, next_layer) = doc.add_page(Mm(210.0), Mm(297.0), "Layer 1");
            current_layer = doc.get_page(next_page).get_layer(next_layer);
            y_mm = 278.0;
        }
        if line.is_empty() {
            y_mm -= 3.5;
            continue;
        }
        let clean = sanitize_pdf_ascii(&line);
        if is_heading {
            current_layer.set_fill_color(Color::Rgb(Rgb::new(0.22, 0.12, 0.45, None)));
            current_layer.use_text(&clean, 10.5, Mm(14.0), Mm(y_mm), &font_bold);
            y_mm -= 5.2;
        } else {
            current_layer.set_fill_color(Color::Rgb(Rgb::new(0.12, 0.12, 0.15, None)));
            current_layer.use_text(&clean, 9.0, Mm(14.0), Mm(y_mm), &font_regular);
            y_mm -= 4.4;
        }
    }

    let file = File::create(out_path).map_err(|e| format!("Failed to create PDF file: {e}"))?;
    doc.save(&mut BufWriter::new(file))
        .map_err(|e| format!("Failed to save PDF: {e}"))?;
    Ok(())
}

fn sanitize_pdf_ascii(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'ş' => 's',
            'Ş' => 'S',
            'ğ' => 'g',
            'Ğ' => 'G',
            'ü' => 'u',
            'Ü' => 'U',
            'ö' => 'o',
            'Ö' => 'O',
            'ç' => 'c',
            'Ç' => 'C',
            'ı' => 'i',
            'İ' => 'I',
            '—' | '–' => '-',
            '’' | '‘' => '\'',
            '“' | '”' => '"',
            c if c.is_ascii() && !c.is_control() => c,
            _ => ' ',
        })
        .collect()
}

fn wrap_text(text: &str, max_chars: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for para in text.lines() {
        let mut current = String::new();
        for word in para.split_whitespace() {
            if current.is_empty() {
                current.push_str(word);
            } else if current.len() + 1 + word.len() <= max_chars {
                current.push(' ');
                current.push_str(word);
            } else {
                lines.push(current);
                current = word.to_string();
            }
        }
        if !current.is_empty() {
            lines.push(current);
        }
    }
    lines
}
