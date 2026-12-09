use std::collections::BTreeSet;

use crate::analyzers::code::is_runtime_script_extension;
use crate::models::{
    AnalysisTargetKind, ArchiveInspection, CapaFinding, CodeInspectionSummary, DieFinding,
    EvidenceItem, FalsePositiveAssessment, FileIdentity, FlossFinding, FolderAnalysisDetails,
    PeMetadata, RiskLevel, SignatureInfo, TrojanRiskAssessment, UrlAnalysisDetails,
    VerdictCategory, VerdictResult, VirusTotalReport, YaraMatchInfo,
};

pub struct VerdictContext<'a> {
    pub language: &'a str,
    pub target_kind: AnalysisTargetKind,
    pub file_identity: Option<&'a FileIdentity>,
    pub pe: Option<&'a PeMetadata>,
    pub signature: Option<&'a SignatureInfo>,
    pub die: Option<&'a DieFinding>,
    pub floss: Option<&'a FlossFinding>,
    pub capa: Option<&'a CapaFinding>,
    pub yara_matches: &'a [YaraMatchInfo],
    pub archive: Option<&'a ArchiveInspection>,
    pub url: Option<&'a UrlAnalysisDetails>,
    pub virustotal: Option<&'a VirusTotalReport>,
    pub code_summary: Option<&'a CodeInspectionSummary>,
    pub folder_details: Option<&'a FolderAnalysisDetails>,
    pub evidence: &'a [EvidenceItem],
    pub limitations: &'a [String],
}

fn is_generic_or_gamehack_label(label: &str) -> bool {
    label
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .any(|token| {
            matches!(
                token,
                "gen"
                    | "generic"
                    | "heur"
                    | "heuristic"
                    | "pua"
                    | "pup"
                    | "unwanted"
                    | "suspicious"
                    | "riskware"
                    | "hacktool"
                    | "gamehack"
                    | "cheat"
                    | "trainer"
                    | "injector"
                    | "downloader"
                    | "dropper"
                    | "loader"
                    | "ml"
                    | "ai"
            ) || token.starts_with("generic")
                || token.starts_with("heur")
                || token.starts_with("genvariant")
        })
}

fn is_confirmed_trojan_family_label(label: &str) -> bool {
    label
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .any(|token| {
            matches!(
                token,
                "trojan"
                    | "stealer"
                    | "infostealer"
                    | "redline"
                    | "lumma"
                    | "asyncrat"
                    | "remcos"
                    | "njrat"
                    | "agenttesla"
                    | "backdoor"
                    | "keylogger"
                    | "spyware"
                    | "ransomware"
                    | "cobaltstrike"
                    | "cobalt"
                    | "quasar"
                    | "darkcomet"
                    | "formbook"
                    | "lokibot"
                    | "emotet"
                    | "qakbot"
            ) || token.starts_with("ransom")
                || token.starts_with("keylog")
        })
}

fn is_runtime_script_path(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(is_runtime_script_extension)
}

pub fn evaluate_verdict(ctx: &VerdictContext<'_>) -> (VerdictResult, FalsePositiveAssessment) {
    let is_tr = !ctx.language.eq_ignore_ascii_case("en");
    let mut score: i32 = 0;
    let mut rationale = Vec::new();
    let mut trojan_indicators = Vec::new();
    let mut tooling_indicators = Vec::new();
    let mut strong_static_sources = BTreeSet::new();

    // Compute realistic analysis coverage (percentage of applicable engines that ran cleanly)
    let mut possible_checks = 3.0_f32;
    let mut completed_checks = 1.0_f32; // input validation + identity always ran

    if ctx.target_kind == AnalysisTargetKind::File {
        if ctx.pe.is_some() {
            possible_checks += 1.0;
            completed_checks += 1.0;
        }
        if ctx.signature.is_some() {
            possible_checks += 1.0;
            completed_checks += 1.0;
        }
        if ctx.code_summary.is_some_and(|c| c.files_scanned > 0) {
            possible_checks += 1.0;
            completed_checks += 1.0;
        }
        if let Some(arch) = ctx.archive {
            possible_checks += 1.0;
            if arch.decryption_status == "not_encrypted" || arch.decryption_status == "decrypted" {
                completed_checks += 1.0;
            } else {
                completed_checks += 0.25;
            }
        }
        possible_checks += 3.0; // DIE, FLOSS, CAPA
        if ctx.die.is_some_and(|d| d.tool_available) {
            completed_checks += 1.0;
        }
        if ctx.floss.is_some_and(|f| f.tool_available) {
            completed_checks += 1.0;
        } else if ctx.floss.is_some() {
            completed_checks += 0.5;
        }
        if ctx.capa.is_some_and(|c| c.tool_available) {
            completed_checks += 1.0;
        }
        possible_checks += 1.0; // VT
        if ctx.virustotal.is_some_and(|v| v.queried && v.found) {
            completed_checks += 1.0;
        } else if ctx
            .virustotal
            .is_some_and(|v| v.queried && v.error.is_none())
        {
            completed_checks += 0.5;
        }
    } else if ctx.target_kind == AnalysisTargetKind::Folder {
        possible_checks = 4.0;
        completed_checks = 1.0;
        if let Some(folder) = ctx.folder_details {
            if folder.files_scanned > 0 {
                completed_checks += 1.5;
            }
            if folder.code_files_analyzed > 0 || folder.executables_analyzed > 0 {
                completed_checks += 1.0;
            }
            if folder.file_entries.iter().any(|e| e.vt_total.is_some()) {
                completed_checks += 0.5;
            }
        }
    } else if let Some(u) = ctx.url {
        possible_checks = 3.0;
        completed_checks = 1.0;
        if u.virustotal_total.is_some() {
            completed_checks += 1.0;
        }
        if u.urlhaus_status.is_some() {
            completed_checks += 0.5;
        }
        if u.urlscan_existing_count.is_some() {
            completed_checks += 0.5;
        }
    }

    let coverage_pct = ((completed_checks / possible_checks) * 100.0).clamp(15.0, 100.0) as u8;

    // 1. VirusTotal signal (separates HackTool/GameHack/Generic from genuine Trojan/Stealer/RAT consensus)
    let mut vt_mal = 0u32;
    let mut vt_susp = 0u32;
    let mut vt_tot = 0u32;
    let mut vt_generic_only = false;
    let mut vt_trojan_named_hits = 0usize;
    let mut threat_type = if is_tr {
        "Belirlenemedi".to_string()
    } else {
        "Undetermined".to_string()
    };

    if let Some(vt) = ctx.virustotal {
        if vt.found {
            vt_mal = vt.malicious_count;
            vt_susp = vt.suspicious_count;
            vt_tot = vt.total_engines;

            if let Some(ref lbl) = vt.popular_threat_label {
                threat_type = lbl.clone();
            } else if !vt.threat_categories.is_empty() {
                threat_type = vt.threat_categories[0].clone();
            }

            if !vt.vendor_hits.is_empty() {
                let generic_hits = vt
                    .vendor_hits
                    .iter()
                    .filter(|h| is_generic_or_gamehack_label(h.result.as_deref().unwrap_or("")))
                    .count();
                vt_trojan_named_hits = vt
                    .vendor_hits
                    .iter()
                    .filter(|h| {
                        let res = h.result.as_deref().unwrap_or("");
                        !is_generic_or_gamehack_label(res) && is_confirmed_trojan_family_label(res)
                    })
                    .count();
                vt_generic_only = generic_hits * 100 / vt.vendor_hits.len() >= 70;
            }

            if vt_mal >= 15 && !vt_generic_only {
                score += 65;
                let msg = if is_tr {
                    format!("Güçlü VirusTotal uzlaşısı: {vt_tot} güvenlik motorundan {vt_mal} tanesi dosyayı zararlı olarak işaretledi.")
                } else {
                    format!(
                        "Strong VirusTotal consensus: {vt_mal}/{vt_tot} engines flagged malicious."
                    )
                };
                rationale.push(msg.clone());
                trojan_indicators.push(msg);
            } else if vt_mal >= 5 && (!vt_generic_only || vt_trojan_named_hits >= 3) {
                score += 45;
                let msg = if is_tr {
                    if vt_generic_only {
                        format!("VirusTotal üzerinde {vt_mal} motor genel uyarı verdi; ayrıca {vt_trojan_named_hits} motor bilinen bir zararlı ailesi adı bildirdi.")
                    } else {
                        format!("Birden fazla VirusTotal motoru ({vt_mal}/{vt_tot}) aynı dosyada zararlı etiketi bildirdi.")
                    }
                } else {
                    if vt_generic_only {
                        format!("VirusTotal had {vt_mal} generic detections, including named malware-family labels from {vt_trojan_named_hits} engines.")
                    } else {
                        format!("Multiple VirusTotal engines ({vt_mal}/{vt_tot}) returned non-generic threat labels.")
                    }
                };
                rationale.push(msg.clone());
                if vt_trojan_named_hits >= 2 {
                    trojan_indicators.push(msg);
                }
            } else if vt_mal >= 5 {
                score += 30;
                rationale.push(if is_tr {
                    format!("VirusTotal üzerinde birden fazla motor ({vt_mal}/{vt_tot}) genel, sezgisel veya araç sınıfı etiketi bildirdi; bu uzlaşı tek başına Truva atı kanıtı değildir.")
                } else {
                    format!("Multiple VirusTotal engines ({vt_mal}/{vt_tot}) returned generic, heuristic, or tooling labels; this consensus alone does not prove a Trojan.")
                });
            } else if vt_mal >= 1 || vt_susp >= 2 {
                // Low-count or HackTool/GameHack/Generic detections get moderate/low score without calling it a Trojan!
                score += if vt_generic_only { 16 } else { 24 };
                let msg = if is_tr {
                    if vt_generic_only {
                        format!("VirusTotal üzerinde düşük sayılı veya HackTool/Genel/Sezgisel uyarı ({vt_mal}/{vt_tot}).")
                    } else {
                        format!("Düşük sayılı VirusTotal uyarısı ({vt_mal} zararlı, {vt_susp} şüpheli / {vt_tot} motor).")
                    }
                } else {
                    format!("Low-count VirusTotal detections ({vt_mal} malicious, {vt_susp} suspicious / {vt_tot}).")
                };
                rationale.push(msg.clone());
            } else if vt_tot > 0 {
                rationale.push(if is_tr {
                    format!(
                        "VirusTotal üzerinde kayıtlı {vt_tot} motordan 0 tanesi tehdit bildirdi."
                    )
                } else {
                    format!("0/{vt_tot} VirusTotal engines detected threats on this hash.")
                });
            }

            if let Some(ref beh) = vt.behavior_summary {
                if beh.available
                    && (!beh.processes_created.is_empty()
                        || !beh.ip_traffic.is_empty()
                        || !beh.registry_keys_set.is_empty())
                {
                    score += 20;
                    let msg = if is_tr {
                        "Geçmiş bulut sandbox davranış raporlarında işlem başlatma, kayıt defteri değişikliği veya ağ trafiği gözlendi.".to_string()
                    } else {
                        "Cloud sandbox behavior summary recorded process, registry, or network activity.".to_string()
                    };
                    rationale.push(msg.clone());
                    if !beh.registry_keys_set.is_empty()
                        || (!beh.ip_traffic.is_empty() && !vt_generic_only)
                    {
                        trojan_indicators.push(msg);
                    }
                }
            }
        }
    }

    // 2. Static file identity indicators
    if let Some(fi) = ctx.file_identity {
        if !fi.extension_matches_magic {
            score += 32;
            let msg = if is_tr {
                format!(
                    "Dosya uzantısı (.{}) gerçek dosya başlığı (magic bytes: '{}') ile uyuşmuyor — gizlenmiş çalıştırılabilir dosya.",
                    fi.extension, fi.detected_type
                )
            } else {
                format!(
                    "File extension '.{}' does not match magic header '{}' (masquerading executable).",
                    fi.extension, fi.detected_type
                )
            };
            rationale.push(msg.clone());
            trojan_indicators.push(msg);
        }
        if fi.entropy >= 7.35 {
            score += 6;
            tooling_indicators.push(if is_tr {
                format!(
                    "Yüksek dosya entropisi ({:.2}/8.0 — paketlenmiş veya sıkıştırılmış içerik).",
                    fi.entropy
                )
            } else {
                format!("High entropy ({:.2}/8.0 — packed/compressed).", fi.entropy)
            });
        }
    }

    // 3. PE metadata — cleanly separate Memory/Mod Tooling APIs vs Spyware/Stealer APIs!
    if let Some(pe) = ctx.pe {
        let memory_apis: Vec<_> = pe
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
                        | "OpenProcess"
                        | "ReadProcessMemory"
                )
            })
            .cloned()
            .collect();

        let credential_or_dump_apis: Vec<_> = pe
            .suspicious_apis
            .iter()
            .filter(|a| a.starts_with("CryptUnprotectData") || a.starts_with("MiniDumpWriteDump"))
            .cloned()
            .collect();

        let input_capture_apis = pe
            .suspicious_apis
            .iter()
            .any(|a| a.starts_with("SetWindowsHookEx") || a.starts_with("GetAsyncKeyState"));
        let has_credential_or_dump_api = !credential_or_dump_apis.is_empty();
        let has_generic_download_api = pe
            .suspicious_apis
            .iter()
            .any(|a| a.starts_with("URLDownloadToFile"));

        // Imports show capabilities, not runtime behavior. Even a capability pair
        // is contextual evidence only: debuggers, password managers, hotkey tools,
        // and updaters legitimately import these functions.
        if has_credential_or_dump_api && input_capture_apis {
            score += 12;
            let msg = if is_tr {
                format!("PE hem kimlik bilgisi/bellek dökümü hem de klavye yakalama API'lerini içe aktarıyor ({}); bu, işlevlerin çağrıldığını kanıtlamaz.", credential_or_dump_apis.join(", "))
            } else {
                format!(
                    "PE imports both credential/dump and input-capture APIs ({}); this does not prove the functions are called.",
                    credential_or_dump_apis.join(", ")
                )
            };
            rationale.push(msg.clone());
        } else if has_credential_or_dump_api || input_capture_apis || has_generic_download_api {
            score +=
                if has_generic_download_api && !has_credential_or_dump_api && !input_capture_apis {
                    3
                } else {
                    5
                };
            rationale.push(if is_tr {
                "PE dosyasında tekil bir kimlik bilgisi, klavye, döküm veya indirme API'si bulundu; içe aktarımlar tek başına bu API'nin çağrıldığını veya kötüye kullanıldığını kanıtlamaz.".to_string()
            } else {
                "PE contains an isolated credential, input, dump, or download API import; imports alone do not prove the API is called or abused.".to_string()
            });
        }

        if memory_apis.len() >= 2 {
            // Game mods/trainers legitimately use memory injection APIs; weight modestly and put in tooling_indicators!
            score += 14;
            let msg = if is_tr {
                format!(
                    "Bellek okuma/yazma veya işlem müdahale API'leri bulundu ({}); bu özellik oyun hilesi/mod/trainer araçlarında da görülür.",
                    memory_apis.join(", ")
                )
            } else {
                format!(
                    "PE imports cross-process memory APIs ({}) — common in game trainers/mods as well as loaders.",
                    memory_apis.join(", ")
                )
            };
            rationale.push(msg.clone());
            tooling_indicators.push(msg);
        } else if memory_apis.len() == 1 {
            score += 4;
        } else if !pe.suspicious_apis.is_empty()
            && !has_credential_or_dump_api
            && !input_capture_apis
            && !has_generic_download_api
        {
            // Keep other isolated imports weak too (registry/service/debug APIs
            // are common in legitimate administration and development tools).
            score += 3;
        }

        if pe.sections.iter().any(|s| {
            s.characteristics.iter().any(|c| c == "MEM_WRITE")
                && s.characteristics.iter().any(|c| c == "MEM_EXECUTE")
        }) {
            score += 8;
            tooling_indicators.push(if is_tr {
                "Yazılabilir ve çalıştırılabilir (RWX) bellek bölümü (paketleyici/koruyucularda sık görülür).".to_string()
            } else {
                "PE contains RWX section (common in packers/protectors).".to_string()
            });
        }
    }

    if let Some(sig) = ctx.signature {
        if sig.is_signed && sig.signature_valid {
            score -= 15;
            rationale.push(if is_tr {
                format!(
                    "'{}' için geçerli dijital imza (Authenticode) doğrulandı.",
                    sig.signer_subject.as_deref().unwrap_or("Yayıncı")
                )
            } else {
                format!(
                    "Valid Authenticode signature verified for '{}'.",
                    sig.signer_subject.as_deref().unwrap_or("Publisher")
                )
            });
        } else if sig.is_signed && !sig.signature_valid {
            score += 20;
            let msg = if is_tr {
                "Dosya geçersiz veya bozulmuş dijital imza taşıyor.".to_string()
            } else {
                "Binary carries an invalid or untrusted Authenticode signature.".to_string()
            };
            rationale.push(msg.clone());
            trojan_indicators.push(msg);
        } else {
            tooling_indicators.push(if is_tr {
                "Dosya dijital imzasız (bağımsız/mod geliştirici derlemelerinde olağandır)."
                    .to_string()
            } else {
                "Binary is unsigned.".to_string()
            });
        }
    }

    // 4. YARA rules
    for ym in ctx.yara_matches {
        if ym.category.as_deref() == Some("memory_tooling")
            || ym.category.as_deref() == Some("packer")
            || ym.category.as_deref() == Some("bundler")
        {
            tooling_indicators.push(format!(
                "YARA [{}]: {}",
                ym.rule_name,
                ym.description.as_deref().unwrap_or("")
            ));
            continue;
        }
        match ym.severity.as_deref() {
            Some("critical") => {
                strong_static_sources.insert("static_content_patterns");
                score += 45;
                let msg = if is_tr {
                    format!(
                        "Kritik Truva Atı / Veri Sızdırma YARA kuralı '{}' eşleşti.",
                        ym.rule_name
                    )
                } else {
                    format!("Critical YARA threat rule '{}' matched.", ym.rule_name)
                };
                rationale.push(msg.clone());
                trojan_indicators.push(msg);
            }
            Some("high") => {
                strong_static_sources.insert("static_content_patterns");
                score += 32;
                let msg = if is_tr {
                    format!("Yüksek öncelikli YARA kuralı '{}' eşleşti.", ym.rule_name)
                } else {
                    format!("Curated YARA rule '{}' matched.", ym.rule_name)
                };
                rationale.push(msg.clone());
                trojan_indicators.push(msg);
            }
            Some("medium") => {
                score += 18;
                rationale.push(if is_tr {
                    format!("YARA kuralı '{}' eşleşti.", ym.rule_name)
                } else {
                    format!("YARA rule '{}' matched.", ym.rule_name)
                });
            }
            _ => {}
        }
    }

    // 5. FLOSS / extracted binary strings (check actual stealer/webhook/persistence strings!)
    if let Some(floss) = ctx.floss {
        let relevant_strings: Vec<_> = floss
            .sensitive_path_or_data_strings
            .iter()
            .chain(floss.network_strings.iter())
            .filter(|s| {
                let l = s.to_ascii_lowercase();
                l.contains("discord.com/api/webhooks")
                    || l.contains("discordapp.com/api/webhooks")
                    || l.contains("api.telegram.org/bot")
                    || l.contains("login data")
                    || l.contains("local state")
                    || l.contains("cryptunprotectdata")
                    || l.contains("wallet.dat")
                    || l.contains("currentversion\\run")
                    || l.contains("lsass")
                    || l.contains("mimikatz")
            })
            .cloned()
            .collect();

        let has_credential_target = relevant_strings.iter().any(|s| {
            let l = s.to_ascii_lowercase();
            l.contains("login data")
                || l.contains("local state")
                || l.contains("wallet.dat")
                || l.contains("exodus.wallet")
                || l.contains(".aws\\credentials")
                || l.contains(".aws/credentials")
                || l.contains("lsass")
                || l.contains("mimikatz")
                || l.contains("cryptunprotectdata")
        });
        let has_exfil_destination = relevant_strings.iter().any(|s| {
            let l = s.to_ascii_lowercase();
            l.contains("discord.com/api/webhooks")
                || l.contains("discordapp.com/api/webhooks")
                || l.contains("api.telegram.org/bot")
        });

        if has_credential_target && has_exfil_destination {
            score += 10;
            let correlated_strings: Vec<_> = relevant_strings
                .iter()
                .filter(|s| {
                    let l = s.to_ascii_lowercase();
                    l.contains("login data")
                        || l.contains("local state")
                        || l.contains("wallet.dat")
                        || l.contains("exodus.wallet")
                        || l.contains(".aws\\credentials")
                        || l.contains(".aws/credentials")
                        || l.contains("lsass")
                        || l.contains("mimikatz")
                        || l.contains("cryptunprotectdata")
                        || l.contains("discord.com/api/webhooks")
                        || l.contains("discordapp.com/api/webhooks")
                        || l.contains("api.telegram.org/bot")
                })
                .take(4)
                .cloned()
                .collect();
            let msg = if is_tr {
                format!(
                    "İkili dosyada hem kimlik bilgisi hedeflerine hem de bir dışa aktarım hedefine ilişkin metinler bulundu: {}",
                    correlated_strings.join(", ")
                )
            } else {
                format!(
                    "Binary strings reference both credential targets and an outbound destination: {}",
                    correlated_strings.join(", ")
                )
            };
            rationale.push(msg.clone());
        } else if !relevant_strings.is_empty() {
            score += 4;
            rationale.push(if is_tr {
                "İkili dosyada kimlik bilgisi deposu veya ağ servisine ait metinler bulundu; tekil sabit metinler gerçek veri erişimini ya da ağ iletişimini kanıtlamaz.".to_string()
            } else {
                "Binary contains credential-store or network-service strings; isolated strings do not prove data access or network communication.".to_string()
            });
        }
    }

    // 6. Archive decryption & deep inner-entry inspection!
    if let Some(arch) = ctx.archive {
        if arch.decryption_status == "wrong_password" {
            rationale.push(if is_tr {
                "UYARI: Girilen arşiv parolası hatalı; şifreli dosyaların içi açılamadı ve taranamadı.".to_string()
            } else {
                "WARNING: Wrong archive password provided; encrypted inner files could not be inspected.".to_string()
            });
        } else if arch.decryption_status == "password_required" {
            rationale.push(if is_tr {
                "Arşiv parola korumalı; içeriği açıp zararlı taraması yapmak için parolayı girin."
                    .to_string()
            } else {
                "Archive is password-protected; provide password to decrypt and scan inside."
                    .to_string()
            });
        } else if arch.decryption_status == "decrypted" {
            rationale.push(if is_tr {
                format!(
                    "Arşiv parolası doğrulandı: {} şifreli dosya bellek içinde çözülüp statik olarak tarandı.",
                    arch.decrypted_entries_count
                )
            } else {
                format!(
                    "Archive decrypted safely in memory ({} encrypted file(s) scanned).",
                    arch.decrypted_entries_count
                )
            });
        }

        let structural_warnings: Vec<_> = arch
            .warnings
            .iter()
            .filter(|w| {
                !w.contains("doğrulandı")
                    && !w.starts_with("Password verified")
                    && !w.contains("parolası")
                    && !w.contains("password")
            })
            .collect();
        if !structural_warnings.is_empty() {
            score += 28;
            let msg = if is_tr {
                "Arşivde tehlikeli yapısal uyarı (dizin atlama / gizli EXE / zip bomb) bulundu."
                    .to_string()
            } else {
                "Archive triggered structural safety warnings (traversal/ratio/disguised PE)."
                    .to_string()
            };
            rationale.push(msg.clone());
            trojan_indicators.push(msg);
        }

        // Inspect decrypted / inner files found inside the archive!
        for inner in &arch.inner_findings {
            for ym in &inner.yara_hits {
                if matches!(ym.severity.as_deref(), Some("critical") | Some("high")) {
                    strong_static_sources.insert("static_content_patterns");
                    score += 42;
                    let msg = if is_tr {
                        format!(
                            "Arşiv içindeki '{}' dosyasında '{}' YARA tehdidi tespit edildi.",
                            inner.entry_name, ym.rule_name
                        )
                    } else {
                        format!(
                            "Inner archive entry '{}' matched YARA rule '{}'.",
                            inner.entry_name, ym.rule_name
                        )
                    };
                    rationale.push(msg.clone());
                    trojan_indicators.push(msg);
                }
            }
            for cf in &inner.code_findings {
                let sev = cf.severity.to_ascii_lowercase();
                if sev == "critical" || sev == "high" {
                    strong_static_sources.insert("static_content_patterns");
                    if cf.category == "memory_tooling" {
                        tooling_indicators.push(format!("{}: {}", inner.entry_name, cf.title));
                    } else {
                        score += if sev == "critical" { 35 } else { 22 };
                        let msg = if is_tr {
                            format!(
                                "Arşiv içindeki '{}' ({}. satır): {}",
                                cf.file_path, cf.line_number, cf.title
                            )
                        } else {
                            format!(
                                "Inner script '{}:{}': {}",
                                cf.file_path, cf.line_number, cf.title
                            )
                        };
                        rationale.push(msg.clone());
                        trojan_indicators.push(msg);
                    }
                }
            }
            if !inner.decoded_layers.is_empty() {
                score += 22;
                let msg = if is_tr {
                    format!(
                        "Arşiv içindeki '{}' dosyasında gizlenmiş Base64/şifreli kod katmanı çözüldü.",
                        inner.entry_name
                    )
                } else {
                    format!("Decoded hidden Base64 layer inside '{}'.", inner.entry_name)
                };
                rationale.push(msg.clone());
                if inner
                    .decoded_layers
                    .iter()
                    .any(|l| !l.detected_indicators.is_empty())
                {
                    trojan_indicators.push(msg);
                }
            }
        }
    }

    // 7. Code & Decoded Layers analysis (top-level code files or folders)
    if let Some(code) = ctx.code_summary {
        let mut crit = 0usize;
        let mut high = 0usize;
        let mut med = 0usize;
        let mut source_code_findings = 0usize;
        for f in &code.findings {
            // Line-based keyword rules cannot tell executable behavior apart from analyzer
            // implementation, tests, documentation, or sample strings in compiled source.
            // Keep those findings visible, but do not use them as malware evidence.
            if !is_runtime_script_path(&f.file_path) {
                source_code_findings += 1;
                continue;
            }
            if f.category == "memory_tooling" {
                tooling_indicators.push(format!("{}:{} — {}", f.file_path, f.line_number, f.title));
                score += 10;
                continue;
            }
            match f.severity.to_ascii_lowercase().as_str() {
                "critical" => {
                    strong_static_sources.insert("static_content_patterns");
                    crit += 1;
                    trojan_indicators
                        .push(format!("{}:{} — {}", f.file_path, f.line_number, f.title));
                }
                "high" => {
                    high += 1;
                    if f.category == "persistence"
                        || f.category == "defense_evasion"
                        || f.category == "credential_access"
                        || f.rule_id.starts_with("DECODED_")
                    {
                        strong_static_sources.insert("static_content_patterns");
                        trojan_indicators
                            .push(format!("{}:{} — {}", f.file_path, f.line_number, f.title));
                    }
                }
                "medium" => med += 1,
                _ => {}
            }
        }
        let code_points = ((crit * 35) + (high * 22) + (med * 8)).min(90) as i32;
        if code_points > 0 {
            score += code_points;
            rationale.push(if is_tr {
                format!(
                    "Satır bazlı kaynak/betik incelemesinde {crit} kritik, {high} yüksek ve {med} orta riskli kod satırı bulundu."
                )
            } else {
                format!(
                    "Line-by-line code scan found {crit} critical, {high} high, and {med} medium risk line pattern(s)."
                )
            });
        } else if code.files_scanned > 0 && tooling_indicators.is_empty() {
            rationale.push(if is_tr {
                format!(
                    "{} kod/betik dosyasında ({} satır) belirgin tehlikeli komut satırı kalıbı tespit edilmedi.",
                    code.files_scanned, code.total_lines_scanned
                )
            } else {
                format!(
                    "Line-by-line inspection across {} file(s) ({} lines) found no high-risk script patterns.",
                    code.files_scanned, code.total_lines_scanned
                )
            });
        }
        if source_code_findings > 0 {
            rationale.push(if is_tr {
                format!("Derlenebilir kaynak kodunda {source_code_findings} kural metni eşleşmesi görüldü; satır tabanlı eşleşmeler çalıştırılabilir davranışı kanıtlamaz.")
            } else {
                format!("{source_code_findings} keyword-rule match(es) occurred in compiled source; line matches alone do not prove executable behavior.")
            });
        }
        let runtime_decoded_layers = code
            .decoded_layers
            .iter()
            .filter(|layer| is_runtime_script_path(&layer.source_location))
            .count();
        if runtime_decoded_layers > 0 {
            score += 18 * runtime_decoded_layers as i32;
            rationale.push(if is_tr {
                format!(
                    "Kod içinde gizlenmiş {} adet kodlanmış/Base64 katmanı statik olarak açılıp incelendi.",
                    runtime_decoded_layers
                )
            } else {
                format!(
                    "Statically decoded {} hidden Base64/obfuscated layer(s) for inspection.",
                    runtime_decoded_layers
                )
            });
        }
    }

    // 8. Folder details
    if let Some(folder) = ctx.folder_details {
        let vt_flagged_files: Vec<_> = folder
            .file_entries
            .iter()
            .filter(|e| e.vt_detections.unwrap_or(0) > 0)
            .collect();
        if let Some(worst) = vt_flagged_files.iter().max_by_key(|e| {
            (
                e.vt_malicious_count.unwrap_or(0),
                e.vt_detections.unwrap_or(0),
            )
        }) {
            let det = worst.vt_detections.unwrap_or(0);
            let mal = worst.vt_malicious_count.unwrap_or(0).min(det);
            let susp = det.saturating_sub(mal);
            let tot = worst.vt_total.unwrap_or(0);
            vt_mal = vt_mal.max(mal);
            vt_susp = vt_susp.max(susp);
            vt_tot = vt_tot.max(tot);
            score += if mal >= 10 {
                65
            } else if mal >= 4 {
                40
            } else if mal > 0 {
                24
            } else if susp >= 10 {
                20
            } else if susp >= 4 {
                12
            } else if susp > 0 {
                8
            } else {
                0
            };
            let msg = if is_tr {
                format!(
                    "Klasör içindeki '{}' dosyası VirusTotal'de {mal} zararlı ve {susp} şüpheli motorda işaretlendi ({tot} motor).",
                    worst.relative_path,
                )
            } else {
                format!(
                    "VirusTotal flagged '{}' as malicious in {mal} engine(s) and suspicious in {susp} ({tot} total engines).",
                    worst.relative_path,
                )
            };
            rationale.push(msg.clone());
            if mal >= 5 {
                strong_static_sources.insert("folder_virustotal");
                trojan_indicators.push(msg);
            }
        }
        let yara_files = folder
            .file_entries
            .iter()
            .filter(|e| e.high_confidence_yara_hits_count > 0)
            .count();
        if yara_files > 0 {
            score += (yara_files as i32 * 25).min(55);
            rationale.push(if is_tr {
                format!("Klasör içinde {yara_files} dosyada YARA kural eşleşmesi bulundu.")
            } else {
                format!("YARA rules matched {yara_files} file(s) inside the folder.")
            });

            // Folder-level engines are independent corroboration only when they
            // flag the same artifact, not merely different files in one folder.
            if folder.file_entries.iter().any(|entry| {
                entry.high_confidence_yara_hits_count > 0
                    && entry.vt_malicious_count.unwrap_or(0) >= 5
            }) {
                strong_static_sources.insert("folder_yara");
            }
        }
    }

    // 9. URL reputation
    if let Some(u) = ctx.url {
        if u.urlhaus_status.as_deref() == Some("ok") {
            score += 65;
            threat_type = u.urlhaus_threat.clone().unwrap_or_else(|| {
                if is_tr {
                    "Zararlı Dağıtım Bağlantısı".to_string()
                } else {
                    "Malware Distribution URL".to_string()
                }
            });
            let msg = if is_tr {
                "URL, abuse.ch URLhaus aktif zararlı yazılım veritabanında listeleniyor."
                    .to_string()
            } else {
                "URL is listed in abuse.ch URLhaus active malware database.".to_string()
            };
            rationale.push(msg.clone());
            trojan_indicators.push(msg);
        }
        if let Some(det) = u.virustotal_detections {
            if det >= 5 {
                score += 45;
                let msg = if is_tr {
                    format!("VirusTotal URL itibarı {det} motorda zararlı uyarısı verdi.")
                } else {
                    format!("VirusTotal URL reputation flagged {det} detections.")
                };
                rationale.push(msg.clone());
                trojan_indicators.push(msg);
            } else if det >= 1 {
                score += 20;
                rationale.push(if is_tr {
                    format!("VirusTotal URL taramasında {det} düşük sayılı uyarı görüldü.")
                } else {
                    format!("VirusTotal URL reputation had {det} low-count detection(s).")
                });
            }
        }
        if u.looks_like_direct_binary_download {
            score += 12;
            rationale.push(if is_tr {
                "Bağlantı doğrudan çalıştırılabilir bir program veya arşiv indirmesine yönleniyor."
                    .to_string()
            } else {
                "URL points directly to an executable or archive download.".to_string()
            });
        }
    }

    let trojan_detected = !trojan_indicators.is_empty();
    let memory_or_mod_tooling_detected = !tooling_indicators.is_empty();

    // Key calibration: If NO Trojan/stealer/exfil/persistence/tamper indicator exists and only
    // memory tooling / packer / HackTool / generic heuristics exist, prevent false Malicious Trojan verdicts!
    if !trojan_detected && memory_or_mod_tooling_detected && vt_mal < 10 {
        score = score.min(36);
    }

    let clamped_score = score.clamp(0, 100) as u8;

    // False positive analysis
    let is_unsigned = ctx.signature.is_some_and(|s| !s.is_signed);
    let has_packer = ctx.die.is_some_and(|d| !d.packer.is_empty())
        || ctx
            .yara_matches
            .iter()
            .any(|y| y.rule_name.contains("UPX") || y.rule_name.contains("PyInstaller"));
    let is_pyinstaller = ctx
        .yara_matches
        .iter()
        .any(|y| y.rule_name.contains("PyInstaller"))
        || ctx.die.is_some_and(|d| {
            d.raw_detections
                .iter()
                .any(|r| r.to_ascii_lowercase().contains("pyinstaller"))
        });

    let mut fp_support = Vec::new();
    let mut fp_contradict = Vec::new();

    if !trojan_detected && memory_or_mod_tooling_detected {
        fp_support.push(if is_tr {
            "Truva atı (Trojan), tarayıcı şifresi çalma, Discord/Telegram sızdırma veya kalıcılık izi bulunmadı; yalnızca hile/mod/bellek araçlarında da görülen bellek/paketleyici API'leri mevcut.".to_string()
        } else {
            "No Trojan, stealer, exfiltration, or persistence indicators detected; flags match memory/modding tooling or packers only.".to_string()
        });
    }
    if is_unsigned {
        fp_support.push(if is_tr {
            "Dosya dijital imzasız; bağımsız veya oyun modu/araç projeleri ücretli sertifika olmadan sıkça sezgisel uyarı alabilir.".to_string()
        } else {
            "Binary is unsigned; independent builds often receive heuristic warnings without a paid EV certificate.".to_string()
        });
    }
    if is_pyinstaller {
        fp_support.push(if is_tr {
            "PyInstaller paketleyicisi tespit edildi; Python ile paketlenen programlar sıkça genel antivirüs uyarısı tetikler.".to_string()
        } else {
            "PyInstaller bootloader detected; Python-frozen executables frequently trigger generic AV heuristics.".to_string()
        });
    } else if has_packer {
        fp_support.push(if is_tr {
            "Paketleyici/sıkıştırıcı tespit edildi (örn. UPX); içerik gizlendiği için güvenlik motorları şüpheci davranabilir.".to_string()
        } else {
            "Packer/compressor detected (e.g. UPX); packers reduce static visibility and raise generic AV suspicion.".to_string()
        });
    }
    if vt_generic_only && vt_mal > 0 && vt_mal <= 8 {
        fp_support.push(if is_tr {
            "VirusTotal uyarıları Truva atı yerine çoğunlukla HackTool/GameHack veya genel sezgisel etiketlerden oluşuyor.".to_string()
        } else {
            "VirusTotal hits are predominantly HackTool/GameHack or generic heuristic labels rather than a named Trojan family.".to_string()
        });
    }
    if ctx
        .signature
        .is_some_and(|s| s.is_signed && s.signature_valid)
    {
        fp_support.push(if is_tr {
            "Windows WinVerifyTrust üzerinden geçerli Authenticode dijital imzası doğrulandı."
                .to_string()
        } else {
            "Valid Authenticode signature verified via Windows WinVerifyTrust.".to_string()
        });
    }

    if trojan_detected {
        for ti in trojan_indicators.iter().take(4) {
            fp_contradict.push(ti.clone());
        }
    }
    if (vt_mal >= 15 && !vt_generic_only) || (vt_mal >= 5 && vt_trojan_named_hits >= 3) {
        fp_contradict.push(if is_tr {
            format!("{vt_tot} bağımsız güvenlik motorundan {vt_mal} tanesi zararlı uyarısı verdi.")
        } else {
            format!("{vt_mal}/{vt_tot} independent AV engines flagged the file.")
        });
    }

    // Verdict decision enforcing policy rule: never declare clean without sufficient coverage
    let folder_has_source_only_matches = ctx.target_kind == AnalysisTargetKind::Folder
        && ctx.code_summary.is_some_and(|code| {
            code.findings
                .iter()
                .any(|finding| !is_runtime_script_path(&finding.file_path))
                && !code
                    .findings
                    .iter()
                    .any(|finding| is_runtime_script_path(&finding.file_path))
        });

    let folder_checked_clean = ctx.target_kind == AnalysisTargetKind::Folder
        && ctx.folder_details.is_some_and(|f| f.files_scanned > 0)
        && coverage_pct >= 55
        && clamped_score < 12
        && !folder_has_source_only_matches;

    let code_only_clean = ctx.target_kind == AnalysisTargetKind::File
        && ctx.pe.is_none()
        && ctx.code_summary.is_some_and(|c| {
            c.files_scanned > 0 && c.findings.is_empty() && c.decoded_layers.is_empty()
        })
        && coverage_pct >= 50
        && clamped_score < 15;

    let unencrypted_or_decrypted_archive_clean = ctx.archive.is_some_and(|a| {
        (a.decryption_status == "not_encrypted" || a.decryption_status == "decrypted")
            && !a.inner_findings.is_empty()
            && !trojan_detected
            && clamped_score < 15
    });

    let locked_archive = ctx.archive.is_some_and(|a| {
        a.decryption_status == "wrong_password" || a.decryption_status == "password_required"
    });

    let confirmed_urlhaus_hit = ctx
        .url
        .is_some_and(|u| u.urlhaus_status.as_deref() == Some("ok"));
    let corroborated_static_threat =
        clamped_score >= 60 && trojan_detected && strong_static_sources.len() >= 2;
    // Engine-count consensus alone is useful evidence, but a generic or opaque
    // vendor label is not enough to make a definitive malware verdict. Require
    // either a larger independent VT consensus or several named-family hits.
    let vt_malicious_consensus =
        (vt_mal >= 15 && !vt_generic_only) || (vt_mal >= 5 && vt_trojan_named_hits >= 3);
    let category = if vt_malicious_consensus || confirmed_urlhaus_hit || corroborated_static_threat
    {
        VerdictCategory::Malicious
    } else if !trojan_detected
        && ((vt_mal > 0 && vt_mal <= 8 && vt_generic_only)
            || (memory_or_mod_tooling_detected && has_packer))
        && fp_contradict.is_empty()
    {
        VerdictCategory::PossibleFalsePositive
    } else if clamped_score >= 25 {
        VerdictCategory::Suspicious
    } else if locked_archive
        || coverage_pct < 45
        || (folder_has_source_only_matches && clamped_score < 25)
    {
        VerdictCategory::Inconclusive
    } else if (ctx
        .virustotal
        .is_some_and(|v| v.found && vt_mal == 0 && vt_susp == 0)
        || (ctx
            .signature
            .is_some_and(|s| s.is_signed && s.signature_valid)
            && coverage_pct >= 55)
        || folder_checked_clean
        || code_only_clean
        || unencrypted_or_decrypted_archive_clean)
        && clamped_score < 15
    {
        VerdictCategory::NoThreatDetected
    } else {
        VerdictCategory::Inconclusive
    };

    if threat_type == "Undetermined" || threat_type == "Belirlenemedi" {
        threat_type = if is_tr {
            if trojan_detected {
                "Truva Atı / Bilgi Çalıcı / Şüpheli Yük".to_string()
            } else if memory_or_mod_tooling_detected {
                "Hile / Mod / Bellek Müdahale Aracı".to_string()
            } else {
                match category {
                    VerdictCategory::NoThreatDetected => "Tehdit Yok".to_string(),
                    VerdictCategory::PossibleFalsePositive => "Sezgisel / Paketleyici".to_string(),
                    VerdictCategory::Inconclusive => "Doğrulanmadı".to_string(),
                    _ => "Şüpheli Gösterge".to_string(),
                }
            }
        } else if trojan_detected {
            "Trojan / InfoStealer / Suspicious Payload".to_string()
        } else if memory_or_mod_tooling_detected {
            "Game Mod / Memory Tooling".to_string()
        } else {
            match category {
                VerdictCategory::NoThreatDetected => "None".to_string(),
                VerdictCategory::PossibleFalsePositive => "Heuristic / Packer".to_string(),
                VerdictCategory::Inconclusive => "Unverified".to_string(),
                _ => "Suspicious Indicator".to_string(),
            }
        };
    }

    let risk_level = match category {
        VerdictCategory::Malicious => {
            if clamped_score >= 80 {
                RiskLevel::Critical
            } else {
                RiskLevel::High
            }
        }
        VerdictCategory::Suspicious => RiskLevel::Medium,
        VerdictCategory::PossibleFalsePositive => RiskLevel::Low,
        VerdictCategory::NoThreatDetected => RiskLevel::None,
        VerdictCategory::Inconclusive => {
            if clamped_score >= 15 {
                RiskLevel::Low
            } else {
                RiskLevel::Unknown
            }
        }
    };

    let verdict_confidence_pct = match category {
        VerdictCategory::Malicious => (72 + (coverage_pct / 4)).min(98),
        VerdictCategory::NoThreatDetected => (60 + (coverage_pct / 3)).min(92),
        VerdictCategory::Inconclusive => (30 + (coverage_pct / 3)).min(65),
        _ => (55 + (coverage_pct / 3)).min(90),
    };

    let fp_likelihood = if is_tr {
        if category == VerdictCategory::PossibleFalsePositive {
            "Yüksek İhtimal".to_string()
        } else if category == VerdictCategory::Malicious {
            "Düşük".to_string()
        } else if !fp_support.is_empty() && fp_contradict.is_empty() {
            "Orta".to_string()
        } else {
            "Düşük".to_string()
        }
    } else if category == VerdictCategory::PossibleFalsePositive {
        "Elevated".to_string()
    } else if category == VerdictCategory::Malicious {
        "Low".to_string()
    } else if !fp_support.is_empty() && fp_contradict.is_empty() {
        "Moderate".to_string()
    } else {
        "Low".to_string()
    };

    let likely_trigger_reason = if !fp_support.is_empty() {
        fp_support[0].clone()
    } else if vt_mal > 0 {
        if is_tr {
            format!("Güvenlik motoru imzaları eşleşti ({vt_mal}/{vt_tot} motor).")
        } else {
            format!("Vendor signatures matched ({vt_mal}/{vt_tot} engines).")
        }
    } else if is_tr {
        "Belirgin bir yanlış alarm tetikleyici kalıp görülmedi.".to_string()
    } else {
        "No significant false-positive trigger patterns detected.".to_string()
    };

    let fp_conclusion = if is_tr {
        match category {
            VerdictCategory::PossibleFalsePositive => {
                "Truva atı (Trojan) veya gizli veri hırsızlığı göstergesi bulunmadı; uyarılar bellek erişim API'leri, paketleyici veya HackTool/hile aracı sınıflandırmasından kaynaklanıyor olabilir."
            }
            VerdictCategory::Malicious => {
                "Yanlış alarm olasılığı düşük. Gerçek Truva atı, veri sızdırma, kalıcılık veya tehdit istihbaratı göstergeleri tespit edildi."
            }
            VerdictCategory::NoThreatDetected => {
                "Uygulanan statik, satır bazlı kod, arşiv içi ve bulut kontrollerinde zararlı gösterge bulunmadı."
            }
            _ => {
                "Kanıtlar kısmi veya karma; arşiv şifreli kaldıysa doğru parolayla tekrar tarayın veya kaynağı doğrulayın."
            }
        }
    } else {
        match category {
            VerdictCategory::PossibleFalsePositive => {
                "No Trojan or data-theft indicators were found; detections likely stem from memory APIs, packers, or HackTool/mod heuristics."
            }
            VerdictCategory::Malicious => {
                "Low likelihood of false positive. Concrete Trojan, stealer, persistence, or verified threat indicators were detected."
            }
            VerdictCategory::NoThreatDetected => {
                "No malicious indicators were observed across available static and cloud checks."
            }
            _ => {
                "Evidence is mixed or incomplete; verify provenance or decrypt locked archives before deciding."
            }
        }
    };

    let fp_guidance = if is_tr {
        match category {
            VerdictCategory::Malicious => "Bu dosyayı veya içindeki programı KESİNLİKLE çalıştırmayın. Karantinaya alın veya silin.",
            VerdictCategory::Suspicious => "Yayıncısını ve resmi SHA-256 doğrulama özetini teyit etmeden çalıştırmayın.",
            VerdictCategory::PossibleFalsePositive => "Truva atı veya veri hırsızlığı izi görülmedi; ancak oyun hilesi/mod/imzasız araçları yalnızca resmi/güvendiğiniz kaynaktan indirdiyseniz kullanın.",
            VerdictCategory::NoThreatDetected => "Yapılan kontrollerde tehdit görülmedi; yine de kaynağı belirsiz yazılımlarda dikkatli olun.",
            VerdictCategory::Inconclusive => "Analiz kapsamı sınırlı kaldı (ör. şifreli arşiv açılamadı veya VirusTotal kaydı yok). Doğrulamadan güvenli varsaymayın.",
        }
    } else {
        match category {
            VerdictCategory::Malicious => "Do not run this artifact. Quarantine or delete it and verify no related files exist on the system.",
            VerdictCategory::Suspicious => "Avoid executing this artifact until you confirm its publisher and verify its hash with the official vendor.",
            VerdictCategory::PossibleFalsePositive => "No Trojan or stealer behavior was found; if this is a game mod/tool from a trusted release, verify checksums before deciding.",
            VerdictCategory::NoThreatDetected => "No threat was detected in available checks, though static inspection cannot guarantee runtime safety for unverified software.",
            VerdictCategory::Inconclusive => "Analysis coverage was limited (for example, locked archive or missing VirusTotal intelligence). Do not assume the file is safe.",
        }
    };

    let trojan_summary = if is_tr {
        if trojan_detected {
            format!(
                "DİKKAT — Truva Atı / Bilgi Çalıcı Riski Tespit Edildi: {}",
                trojan_indicators
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        } else if memory_or_mod_tooling_detected {
            "Truva Atı (Trojan) / Veri Hırsızlığı İzi Bulunmadı: Dosyada bellek müdahale API'leri, paketleyici veya HackTool benzeri özellikler görülüyor; ancak tarayıcı şifresi çalma, Discord/Telegram veri sızdırma, kalıcılık veya sistem güvenliğini kapatma izi tespit edilmedi."
                .to_string()
        } else if locked_archive {
            "Arşiv şifresi çözülmediği için içindeki dosyalarda Truva atı taraması tamamlanamadı. Doğru parolayı girip tekrar tarayın."
                .to_string()
        } else {
            "Truva Atı (Trojan), arka kapı veya bilgi çalıcı göstergesi tespit edilmedi."
                .to_string()
        }
    } else if trojan_detected {
        format!(
            "WARNING — Trojan / Stealer Indicators Detected: {}",
            trojan_indicators
                .iter()
                .take(2)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ")
        )
    } else if memory_or_mod_tooling_detected {
        "No Trojan / Infostealer Detected: Memory/packer/HackTool traits are present (typical in game mods/trainers), with zero credential theft, exfiltration webhooks, or persistence found."
            .to_string()
    } else {
        "No Trojan, backdoor, or credential-stealer indicators detected.".to_string()
    };

    let supporting_evidence_ids = ctx.evidence.iter().map(|e| e.id.clone()).collect();

    let verdict = VerdictResult {
        category,
        risk_level,
        risk_score: clamped_score,
        verdict_confidence_pct,
        analysis_coverage_pct: coverage_pct,
        threat_type,
        rationale,
        supporting_evidence_ids,
        trojan_assessment: Some(TrojanRiskAssessment {
            trojan_detected,
            memory_or_mod_tooling_detected,
            classification_summary: trojan_summary,
            trojan_indicators,
            tooling_or_mod_indicators: tooling_indicators,
        }),
    };

    let fp = FalsePositiveAssessment {
        likelihood: fp_likelihood,
        likely_trigger_reason,
        supporting_fp_evidence: fp_support,
        contradicting_evidence: fp_contradict,
        limitations: ctx.limitations.to_vec(),
        conclusion: fp_conclusion.to_string(),
        user_guidance: fp_guidance.to_string(),
    };

    (verdict, fp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        CodeInspectionSummary, CodeLineFinding, FlossFinding, FolderAnalysisDetails,
        FolderFileSummary, PeMetadata,
    };

    fn finding(path: &str) -> CodeLineFinding {
        CodeLineFinding {
            file_path: path.to_string(),
            line_number: 12,
            line_snippet: "synthetic detection-rule text".to_string(),
            rule_id: "CODE_CREDENTIAL_STEALER".to_string(),
            category: "credential_access".to_string(),
            severity: "critical".to_string(),
            title: "synthetic keyword match".to_string(),
            plain_explanation: "Test-only fixture".to_string(),
        }
    }

    fn vt_report(malicious_count: u32, labels: &[&str]) -> VirusTotalReport {
        VirusTotalReport {
            queried: true,
            found: true,
            malicious_count,
            suspicious_count: 0,
            harmless_count: 0,
            undetected_count: 70u32.saturating_sub(malicious_count),
            total_engines: 70,
            popular_threat_label: None,
            threat_categories: Vec::new(),
            first_submission_date: None,
            last_analysis_date: None,
            meaningful_name: None,
            type_description: None,
            vendor_hits: labels
                .iter()
                .enumerate()
                .map(|(index, label)| crate::models::VirusTotalVendorHit {
                    engine_name: format!("engine-{index}"),
                    category: "malicious".to_string(),
                    result: Some((*label).to_string()),
                    method: None,
                })
                .collect(),
            behavior_summary: None,
            error: None,
        }
    }

    fn verdict_for_vt(vt: &VirusTotalReport) -> VerdictResult {
        let ctx = VerdictContext {
            language: "en",
            target_kind: AnalysisTargetKind::File,
            file_identity: None,
            pe: None,
            signature: None,
            die: None,
            floss: None,
            capa: None,
            yara_matches: &[],
            archive: None,
            url: None,
            virustotal: Some(vt),
            code_summary: None,
            folder_details: None,
            evidence: &[],
            limitations: &[],
        };
        evaluate_verdict(&ctx).0
    }

    fn verdict_for_static_indicators(
        floss: Option<&FlossFinding>,
        suspicious_apis: &[&str],
    ) -> VerdictResult {
        let pe = (!suspicious_apis.is_empty()).then(|| PeMetadata {
            machine: "x86_64".to_string(),
            is_64bit: true,
            is_dll: false,
            subsystem: "Windows CUI".to_string(),
            compile_timestamp: None,
            entry_point: "0x0".to_string(),
            image_base: "0x0".to_string(),
            has_clr_dotnet: false,
            has_tls_callbacks: false,
            has_overlay: false,
            overlay_size: 0,
            pdb_path_redacted: None,
            imphash_note: None,
            sections: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            suspicious_apis: suspicious_apis
                .iter()
                .map(|api| (*api).to_string())
                .collect(),
        });
        let ctx = VerdictContext {
            language: "en",
            target_kind: AnalysisTargetKind::File,
            file_identity: None,
            pe: pe.as_ref(),
            signature: None,
            die: None,
            floss,
            capa: None,
            yara_matches: &[],
            archive: None,
            url: None,
            virustotal: None,
            code_summary: None,
            folder_details: None,
            evidence: &[],
            limitations: &[],
        };
        evaluate_verdict(&ctx).0
    }

    #[test]
    fn url_redaction_metadata_does_not_create_a_threat_verdict() {
        let url = UrlAnalysisDetails {
            sanitized_url: "https://example.com/download".to_string(),
            scheme: "https".to_string(),
            host: "example.com".to_string(),
            path: "/download".to_string(),
            had_sensitive_query_or_auth: true,
            looks_like_direct_binary_download: false,
            phishing_heuristics: Vec::new(),
            virustotal_detections: None,
            virustotal_total: None,
            virustotal_categories: Vec::new(),
            urlhaus_status: None,
            urlhaus_threat: None,
            urlhaus_tags: Vec::new(),
            urlscan_existing_count: None,
            urlscan_verdict: None,
            urlscan_ips: Vec::new(),
            urlscan_observations: Vec::new(),
        };
        let ctx = VerdictContext {
            language: "en",
            target_kind: AnalysisTargetKind::Url,
            file_identity: None,
            pe: None,
            signature: None,
            die: None,
            floss: None,
            capa: None,
            yara_matches: &[],
            archive: None,
            url: Some(&url),
            virustotal: None,
            code_summary: None,
            folder_details: None,
            evidence: &[],
            limitations: &[],
        };

        let (verdict, _) = evaluate_verdict(&ctx);
        assert!(verdict.risk_score < 25);
        assert!(!matches!(
            verdict.category,
            VerdictCategory::Malicious | VerdictCategory::Suspicious
        ));
    }

    #[test]
    fn vendor_label_tokens_keep_agenttesla_distinct_from_generic() {
        assert!(!is_generic_or_gamehack_label("Trojan.AgentTesla"));
        assert!(is_confirmed_trojan_family_label("Trojan.AgentTesla"));
        assert!(is_generic_or_gamehack_label("Gen:Variant.AgentTesla"));
        assert!(is_generic_or_gamehack_label("PUA:Win32/GameHack"));
        assert!(is_generic_or_gamehack_label("Win32.Loader"));
        assert!(!is_confirmed_trojan_family_label("Generic.Loader"));
    }

    #[test]
    fn named_agenttesla_consensus_is_not_suppressed_as_generic() {
        let vt = vt_report(10, &["Trojan.AgentTesla"; 10]);
        let verdict = verdict_for_vt(&vt);

        assert_eq!(verdict.category, VerdictCategory::Malicious);
        assert!(verdict.trojan_assessment.unwrap().trojan_detected);
    }

    #[test]
    fn opaque_medium_count_vendor_labels_do_not_create_malicious_verdict() {
        let vt = vt_report(10, &["W32/abcdef"; 10]);
        let verdict = verdict_for_vt(&vt);

        assert_eq!(verdict.category, VerdictCategory::Suspicious);
        assert!(!verdict.trojan_assessment.unwrap().trojan_detected);
    }

    #[test]
    fn generic_loader_consensus_is_suspicious_but_not_malicious() {
        let vt = vt_report(15, &["Win32.Loader"; 15]);
        let verdict = verdict_for_vt(&vt);

        assert_eq!(verdict.category, VerdictCategory::Suspicious);
        assert!(!verdict.trojan_assessment.unwrap().trojan_detected);
    }

    #[test]
    fn isolated_webhook_and_download_import_are_not_called_malware() {
        let floss = FlossFinding {
            tool_available: true,
            total_strings_extracted: 1,
            decoded_strings_count: 0,
            stack_strings_count: 0,
            notable_strings: Vec::new(),
            network_strings: vec!["https://discord.com/api/webhooks/example".to_string()],
            sensitive_path_or_data_strings: Vec::new(),
            redacted_secrets_count: 0,
            error: None,
        };
        let verdict = verdict_for_static_indicators(Some(&floss), &["URLDownloadToFileW"]);

        assert!(verdict.risk_score < 25);
        assert_ne!(verdict.category, VerdictCategory::Malicious);
        assert!(!verdict.trojan_assessment.unwrap().trojan_detected);
    }

    #[test]
    fn benign_backup_and_integration_strings_are_not_proof_of_stealing() {
        let floss = FlossFinding {
            tool_available: true,
            total_strings_extracted: 2,
            decoded_strings_count: 0,
            stack_strings_count: 0,
            notable_strings: Vec::new(),
            network_strings: vec!["https://discord.com/api/webhooks/example".to_string()],
            sensitive_path_or_data_strings: vec!["Login Data".to_string()],
            redacted_secrets_count: 0,
            error: None,
        };
        let verdict = verdict_for_static_indicators(
            Some(&floss),
            &["CryptUnprotectData", "GetAsyncKeyState"],
        );

        assert!(verdict.risk_score < 25);
        assert_ne!(verdict.category, VerdictCategory::Malicious);
        assert!(!verdict.trojan_assessment.unwrap().trojan_detected);
    }

    #[test]
    fn inert_benign_pe_fixture_is_not_called_suspicious_from_embedded_strings() {
        let fixture = include_bytes!("../../../tests/fixtures/benign_reference_tool.exe");
        let embedded = String::from_utf8_lossy(fixture).to_ascii_lowercase();
        assert!(embedded.contains("login data"));
        assert!(embedded.contains("discord.com/api/webhooks"));

        let floss = FlossFinding {
            tool_available: true,
            total_strings_extracted: 2,
            decoded_strings_count: 0,
            stack_strings_count: 0,
            notable_strings: Vec::new(),
            network_strings: vec!["https://discord.com/api/webhooks/example".to_string()],
            sensitive_path_or_data_strings: vec!["Login Data".to_string()],
            redacted_secrets_count: 0,
            error: None,
        };
        let verdict = verdict_for_static_indicators(Some(&floss), &[]);

        assert!(verdict.risk_score < 25);
        assert!(!matches!(
            verdict.category,
            VerdictCategory::Malicious | VerdictCategory::Suspicious
        ));
        assert!(!verdict.trojan_assessment.unwrap().trojan_detected);
    }

    #[test]
    fn compiled_source_keyword_matches_never_create_malicious_verdict() {
        let folder = FolderAnalysisDetails {
            folder_name: "104Defender".to_string(),
            total_files_found: 10,
            files_scanned: 10,
            executables_analyzed: 0,
            code_files_analyzed: 4,
            archives_inspected: 0,
            total_lines_scanned: 1000,
            total_bytes_scanned: 1024,
            skipped_files_count: 0,
            file_entries: Vec::new(),
            code_findings: Vec::new(),
        };
        let code = CodeInspectionSummary {
            files_scanned: 4,
            total_lines_scanned: 1000,
            language_summary: vec!["RUST".to_string(), "TSX".to_string()],
            findings: vec![
                finding("src-tauri/src/analyzers/code.rs"),
                finding("src-tauri/src/core/verdict.rs"),
            ],
            decoded_layers: Vec::new(),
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
            folder_details: Some(&folder),
            evidence: &[],
            limitations: &[],
        };

        let (verdict, _) = evaluate_verdict(&ctx);
        assert_eq!(verdict.category, VerdictCategory::Inconclusive);
        assert!(!verdict.trojan_assessment.unwrap().trojan_detected);
    }

    #[test]
    fn multiple_uncorroborated_folder_flags_are_not_malicious() {
        let files = (0..2)
            .map(|i| FolderFileSummary {
                relative_path: format!("sample-{i}.exe"),
                file_size: 4096,
                detected_type: "PE".to_string(),
                sha256: None,
                is_signed: None,
                signature_valid: None,
                yara_hits_count: 1,
                high_confidence_yara_hits_count: 1,
                code_findings_count: 0,
                vt_detections: (i == 0).then_some(10),
                vt_malicious_count: (i == 0).then_some(0),
                vt_total: (i == 0).then_some(70),
                risk_note: "Synthetic test fixture".to_string(),
            })
            .collect();
        let folder = FolderAnalysisDetails {
            folder_name: "synthetic".to_string(),
            total_files_found: 2,
            files_scanned: 2,
            executables_analyzed: 2,
            code_files_analyzed: 0,
            archives_inspected: 0,
            total_lines_scanned: 0,
            total_bytes_scanned: 8192,
            skipped_files_count: 0,
            file_entries: files,
            code_findings: Vec::new(),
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
            code_summary: None,
            folder_details: Some(&folder),
            evidence: &[],
            limitations: &[],
        };

        let (verdict, _) = evaluate_verdict(&ctx);
        assert_eq!(verdict.risk_score, 70);
        assert_eq!(verdict.category, VerdictCategory::Suspicious);
        assert!(!verdict.trojan_assessment.unwrap().trojan_detected);
    }

    #[test]
    fn yara_and_code_matches_on_the_same_content_are_not_independent_sources() {
        let code = CodeInspectionSummary {
            files_scanned: 1,
            total_lines_scanned: 20,
            language_summary: vec!["PS1".to_string()],
            findings: vec![finding("payload.ps1")],
            decoded_layers: Vec::new(),
        };
        let yara = vec![crate::models::YaraMatchInfo {
            rule_name: "Defender104_Browser_Credential_Stealer".to_string(),
            namespace: "builtin".to_string(),
            description: Some("Synthetic fixture".to_string()),
            severity: Some("critical".to_string()),
            category: Some("stealer_exfil".to_string()),
        }];
        let ctx = VerdictContext {
            language: "en",
            target_kind: AnalysisTargetKind::File,
            file_identity: None,
            pe: None,
            signature: None,
            die: None,
            floss: None,
            capa: None,
            yara_matches: &yara,
            archive: None,
            url: None,
            virustotal: None,
            code_summary: Some(&code),
            folder_details: None,
            evidence: &[],
            limitations: &[],
        };

        let (verdict, _) = evaluate_verdict(&ctx);
        assert_eq!(verdict.category, VerdictCategory::Suspicious);
        assert!(verdict.risk_score >= 60);
    }

    #[test]
    fn folder_yara_and_virustotal_hits_must_belong_to_the_same_file() {
        let folder = FolderAnalysisDetails {
            folder_name: "synthetic".to_string(),
            total_files_found: 2,
            files_scanned: 2,
            executables_analyzed: 2,
            code_files_analyzed: 0,
            archives_inspected: 0,
            total_lines_scanned: 0,
            total_bytes_scanned: 8192,
            skipped_files_count: 0,
            file_entries: vec![
                FolderFileSummary {
                    relative_path: "one.exe".to_string(),
                    file_size: 4096,
                    detected_type: "PE".to_string(),
                    sha256: Some("a".repeat(64)),
                    is_signed: Some(false),
                    signature_valid: Some(false),
                    yara_hits_count: 1,
                    high_confidence_yara_hits_count: 1,
                    code_findings_count: 0,
                    vt_detections: None,
                    vt_malicious_count: None,
                    vt_total: None,
                    risk_note: "Synthetic YARA fixture".to_string(),
                },
                FolderFileSummary {
                    relative_path: "two.exe".to_string(),
                    file_size: 4096,
                    detected_type: "PE".to_string(),
                    sha256: Some("b".repeat(64)),
                    is_signed: Some(false),
                    signature_valid: Some(false),
                    yara_hits_count: 0,
                    high_confidence_yara_hits_count: 0,
                    code_findings_count: 0,
                    vt_detections: Some(5),
                    vt_malicious_count: Some(5),
                    vt_total: Some(70),
                    risk_note: "Synthetic VirusTotal fixture".to_string(),
                },
            ],
            code_findings: Vec::new(),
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
            code_summary: None,
            folder_details: Some(&folder),
            evidence: &[],
            limitations: &[],
        };

        let (verdict, _) = evaluate_verdict(&ctx);
        assert_eq!(verdict.category, VerdictCategory::Suspicious);
    }
}
