use regex::Regex;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use crate::models::{CodeInspectionSummary, CodeLineFinding, DecodedPayloadLayer};
use crate::security::redaction::SecretRedactor;

const CODE_EXTENSIONS: &[&str] = &[
    "ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "mjs", "cjs", "ts", "tsx", "jsx",
    "py", "pyw", "rs", "cs", "c", "cpp", "cc", "h", "hpp", "sh", "bash", "hta", "reg", "php", "rb",
    "go", "java", "lua", "pl", "wsf",
];
const RUNTIME_SCRIPT_EXTENSIONS: &[&str] = &[
    "ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "mjs", "cjs", "py", "pyw", "sh",
    "bash", "hta", "php", "rb", "pl", "wsf",
];
const TEXT_EXTENSIONS: &[&str] = &[
    "md",
    "mdx",
    "txt",
    "rst",
    "yar",
    "yara",
    "json",
    "jsonc",
    "json5",
    "toml",
    "yaml",
    "yml",
    "xml",
    "html",
    "htm",
    "css",
    "scss",
    "less",
    "ini",
    "cfg",
    "conf",
    "log",
    "csv",
    "tsv",
    "lock",
    "gitignore",
    "gitattributes",
    "editorconfig",
    "sql",
    "svg",
];

pub fn is_analyzable_code_extension(ext: &str) -> bool {
    let lower = ext.to_ascii_lowercase();
    CODE_EXTENSIONS.contains(&lower.as_str())
}

pub fn is_runtime_script_extension(ext: &str) -> bool {
    RUNTIME_SCRIPT_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
}

fn line_comment_marker(ext: &str) -> Option<&'static str> {
    match ext {
        "ps1" | "psm1" | "psd1" | "py" | "pyw" | "sh" | "bash" | "rb" | "pl" | "php" => Some("#"),
        "bat" | "cmd" => Some("rem"),
        "vbs" | "vbe" | "wsf" => Some("'"),
        "lua" | "sql" => Some("--"),
        "reg" => Some(";"),
        "rs" | "cs" | "c" | "cpp" | "cc" | "h" | "hpp" | "go" | "java" | "js" | "mjs" | "cjs"
        | "ts" | "tsx" | "jsx" => Some("//"),
        _ => None,
    }
}

fn block_comment_delimiters(ext: &str) -> Option<(&'static str, &'static str)> {
    match ext {
        "ps1" | "psm1" | "psd1" => Some(("<#", "#>")),
        "hta" | "wsf" => Some(("<!--", "-->")),
        "lua" => Some(("--[[", "]]")),
        "rs" | "cs" | "c" | "cpp" | "cc" | "h" | "hpp" | "go" | "java" | "js" | "mjs" | "cjs"
        | "ts" | "tsx" | "jsx" | "php" => Some(("/*", "*/")),
        _ => None,
    }
}

fn remove_leading_comment<'a>(
    line: &'a str,
    ext: &str,
    inside_block_comment: &mut bool,
) -> &'a str {
    let mut remaining = line;
    loop {
        let trimmed = remaining.trim_start();

        if *inside_block_comment {
            let Some((_, close)) = block_comment_delimiters(ext) else {
                return "";
            };
            let Some(end) = trimmed.find(close) else {
                return "";
            };
            *inside_block_comment = false;
            remaining = &trimmed[end + close.len()..];
            continue;
        }

        if let Some((open, close)) = block_comment_delimiters(ext) {
            if let Some(after_open) = trimmed.strip_prefix(open) {
                if let Some(end) = after_open.find(close) {
                    remaining = &after_open[end + close.len()..];
                    continue;
                }
                *inside_block_comment = true;
                return "";
            }
        }

        if let Some(marker) = line_comment_marker(ext) {
            let is_comment = if marker == "rem" {
                trimmed
                    .get(..3)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("rem"))
                    && trimmed
                        .get(3..4)
                        .is_none_or(|next| next.chars().all(char::is_whitespace))
            } else {
                trimmed.starts_with(marker)
            };
            if is_comment {
                return "";
            }
        }

        if ext == "php" && trimmed.starts_with("//") {
            return "";
        }

        // Batch's :: comment form is separate from REM and should only be
        // treated as a comment when it begins the line.
        if matches!(ext, "bat" | "cmd") && trimmed.starts_with("::") {
            return "";
        }

        return trimmed;
    }
}

pub fn strip_leading_comment_lines(text: &str, ext: &str) -> String {
    let mut inside_block_comment = false;
    let mut output = String::with_capacity(text.len());
    for (index, line) in text.lines().enumerate() {
        if index > 0 {
            output.push('\n');
        }
        output.push_str(remove_leading_comment(line, ext, &mut inside_block_comment));
    }
    output
}

pub fn is_probably_text_file(path: &Path, ext: &str) -> bool {
    if TEXT_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
        || is_analyzable_code_extension(ext)
    {
        return true;
    }
    let mut sample = [0u8; 8192];
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let Ok(count) = file.read(&mut sample) else {
        return false;
    };
    if count == 0 {
        return true;
    }
    is_text_bytes(&sample[..count])
}

fn is_text_bytes(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok()
        && !bytes
            .iter()
            .any(|b| *b == 0 || (*b < 0x20 && !matches!(*b, b'\n' | b'\r' | b'\t' | 0x0c)))
}

pub fn should_scan_yara(path: &Path, ext: &str) -> bool {
    is_runtime_script_extension(ext) || !is_probably_text_file(path, ext)
}

pub fn should_scan_yara_bytes(bytes: &[u8], ext: &str) -> bool {
    is_runtime_script_extension(ext)
        || (!TEXT_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
            && !is_analyzable_code_extension(ext)
            && !is_text_bytes(&bytes[..bytes.len().min(8192)]))
}

pub fn contextualize_compiled_source_findings(
    findings: &mut [CodeLineFinding],
    ext: &str,
    lang: &str,
) {
    if is_runtime_script_extension(ext) {
        return;
    }
    for finding in findings {
        if matches!(finding.severity.as_str(), "critical" | "high" | "medium") {
            finding.severity = "informational".to_string();
            finding.plain_explanation = if lang == "tr" {
                "Derlenebilir kaynak kodunda sezgisel metin eşleşmesi. Tek başına çalıştırılabilir zararlı davranışı kanıtlamaz.".to_string()
            } else {
                "Heuristic text match in compiled source. This alone does not prove executable malicious behavior.".to_string()
            };
        }
    }
}

struct CodeRule {
    id: &'static str,
    category: &'static str,
    severity: &'static str,
    title_tr: &'static str,
    title_en: &'static str,
    explain_tr: &'static str,
    explain_en: &'static str,
    regex: Regex,
}

fn compiled_code_rules() -> &'static [CodeRule] {
    static RULES: OnceLock<Vec<CodeRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            CodeRule {
                id: "CODE_PS_ENCODED",
                category: "obfuscation",
                severity: "high",
                title_tr: "Gizlenmiş / Base64 PowerShell komutu",
                title_en: "Encoded or obfuscated PowerShell execution",
                explain_tr: "Bu satır gizlenmiş (Base64 ile kodlanmış) bir PowerShell komutu çalıştırmaya hazırlanıyor; kötü amaçlı yazılımlar gerçek komutu gizlemek için sıkça kullanır.",
                explain_en: "This line prepares an encoded PowerShell command, commonly used to hide real execution intent.",
                regex: Regex::new(r"(?i)(powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand|frombase64string)|iex\s*\(|invoke-expression)").expect("regex"),
            },
            CodeRule {
                id: "CODE_EVAL_DECODE",
                category: "obfuscation",
                severity: "high",
                title_tr: "Dinamik kod çözme ve yürütme (eval/exec + decode)",
                title_en: "Dynamic decode-and-execute pattern",
                explain_tr: "Şifrelenmiş veya metin içinde gizlenmiş kodu çalışma anında çözüp çalıştırmaya çalışıyor. Güvenilir yazılımlarda nadiren görülür.",
                explain_en: "Decodes hidden payload text at runtime and executes it dynamically via eval/exec.",
                regex: Regex::new(r"(?i)(eval\s*\(\s*(?:atob|unescape|decodeURIComponent|Buffer\.from)|exec\s*\(\s*(?:base64\.b64decode|codecs\.decode|zlib\.decompress)|marshal\.loads)").expect("regex"),
            },
            CodeRule {
                id: "CODE_DEFENDER_TAMPER",
                category: "defense_evasion",
                severity: "critical",
                title_tr: "Windows Defender / Güvenlik Duvarı devre dışı bırakma girişimi",
                title_en: "Security control or Windows Defender tampering",
                explain_tr: "Bu satır Windows Defender korumasını kapatmayı, istisna eklemeyi veya yedekleri (Shadow Copy) silmeyi hedefliyor. Çok yüksek risk göstergesidir.",
                explain_en: "Attempts to disable Windows Defender, add AV exclusions, or delete volume shadow backups.",
                regex: Regex::new(r"(?i)(Set-MpPreference|Add-MpPreference\s+-Exclusion|DisableRealtimeMonitoring|vssadmin(?:\.exe)?\s+delete\s+shadows|netsh\s+advfirewall\s+set.*off|bcdedit\s+/set\s+.*recoveryenabled\s+no)").expect("regex"),
            },
            CodeRule {
                id: "CODE_CREDENTIAL_STEALER",
                category: "credential_access",
                severity: "medium",
                title_tr: "Kimlik bilgisi deposu veya cüzdan başvurusu",
                title_en: "Credential-store or wallet reference",
                explain_tr: "Satır tarayıcı profili, DPAPI veya cüzdan verisine başvuruyor. Yedekleme, güvenlik ve cüzdan uygulamaları da bu verilere erişebilir; bu eşleşme tek başına hırsızlık kanıtı değildir.",
                explain_en: "References browser profile, DPAPI, or wallet data. Backup, security, and wallet software may access these legitimately; this match alone does not prove theft.",
                regex: Regex::new(r"(?i)(Login Data|Local State|CryptUnprotectData|sekurlsa|lsass\.exe|wallet\.dat|exodus\.wallet|nkbihfbeogaeaoehlefnkodbefgpgknn|\.aws[/\\]credentials|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot)").expect("regex"),
            },
            CodeRule {
                id: "CODE_PERSISTENCE",
                category: "persistence",
                severity: "high",
                title_tr: "Bilgisayar açılışında otomatik çalışma (Kalıcılık)",
                title_en: "System startup persistence mechanism",
                explain_tr: "Bilgisayar her açıldığında programın otomatik olarak yeniden başlatılması için Windows Kayıt Defteri (Run) veya Zamanlanmış Görev ekliyor.",
                explain_en: "Configures Windows Registry Run keys, Scheduled Tasks, or services to run automatically at startup.",
                regex: Regex::new(r"(?i)(CurrentVersion\\Run(?:Once)?|schtasks(?:\.exe)?\s+/create|New-ScheduledTask|sc(?:\.exe)?\s+create\s+|HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run)").expect("regex"),
            },
            CodeRule {
                id: "CODE_REMOTE_DOWNLOAD",
                category: "network",
                severity: "medium",
                title_tr: "İnternetten harici dosya/komut indirme",
                title_en: "Remote payload download indicator",
                explain_tr: "Uzak bir sunucudan dosya veya ek komut indirmek için ağ işlevi çağırıyor. Kaynağın güvenilirliği kontrol edilmelidir.",
                explain_en: "Downloads remote content or executables using WebClient, Invoke-WebRequest, URLDownloadToFile, curl, or certutil.",
                regex: Regex::new(r"(?i)(Invoke-WebRequest|iwr\s+http|Net\.WebClient|DownloadString\(|DownloadFile\(|URLDownloadToFile|certutil(?:\.exe)?\s+.*-urlcache|bitsadmin(?:\.exe)?\s+/transfer|curl\s+.*\|\s*(?:sh|bash))").expect("regex"),
            },
            CodeRule {
                id: "CODE_PROCESS_INJECTION",
                category: "memory_tooling",
                severity: "medium",
                title_tr: "Bellek okuma/yazma veya işlem müdahale API'si",
                title_en: "Cross-process memory manipulation API call",
                explain_tr: "Başka bir programın belleğine okuma/yazma veya enjeksiyon yapabilen API içeriyor. Oyun modları/hile araçlarında da, bazı zararlı yükleyicilerde de görülür — Truva atı için tek başına kanıt değildir.",
                explain_en: "Invokes Windows cross-process memory APIs; seen in game trainers/mods as well as loaders (not standalone Trojan proof).",
                regex: Regex::new(r"\b(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtCreateThreadEx|SetThreadContext|QueueUserAPC|OpenProcess|ReadProcessMemory)\b").expect("regex"),
            },
            CodeRule {
                id: "CODE_SHELL_SPAWN",
                category: "execution",
                severity: "low",
                title_tr: "Sistem kabuğu / alt süreç çalıştırma",
                title_en: "System shell or subprocess invocation",
                explain_tr: "Kod içerisinden komut satırı (cmd/powershell/shell) veya harici bir program başlatma çağrısı yapıyor. Normal araçlarda da bulunabilir.",
                explain_en: "Spawns an external OS command or shell process; verify whether arguments are static or user/network-controlled.",
                regex: Regex::new(r"(?i)(WScript\.Shell|ShellExecute[AW]?|subprocess\.(?:Popen|run|call)\s*\(.*shell\s*=\s*True|os\.system\s*\(|child_process\.(?:exec|execSync|spawn)|cmd(?:\.exe)?\s+/c\s+)").expect("regex"),
            },
        ]
    })
}

fn credential_api_name_only(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if !lower.contains("cryptunprotectdata") || lower.contains("cryptunprotectdata(") {
        return false;
    }
    ![
        "login data",
        "local state",
        "wallet.dat",
        "exodus.wallet",
        ".aws\\credentials",
        "discord.com/api/webhooks",
        "discordapp.com/api/webhooks",
        "api.telegram.org/bot",
        "lsass",
        "sekurlsa",
    ]
    .iter()
    .any(|indicator| lower.contains(indicator))
}

fn contextual_rule_severity(rule: &CodeRule, line: &str) -> &'static str {
    if rule.id == "CODE_CREDENTIAL_STEALER" && credential_api_name_only(line) {
        "informational"
    } else {
        rule.severity
    }
}

fn decode_base64_std(input: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.len() < 16 || !cleaned.len().is_multiple_of(4) {
        return None;
    }

    let val_of = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    let (chunks, _) = cleaned.as_chunks::<4>();
    for chunk in chunks {
        let a = val_of(chunk[0])?;
        let b = val_of(chunk[1])?;
        let c = if chunk[2] == b'=' {
            0
        } else {
            val_of(chunk[2])?
        };
        let d = if chunk[3] == b'=' {
            0
        } else {
            val_of(chunk[3])?
        };

        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            out.push((b << 4) | (c >> 2));
        }
        if chunk[3] != b'=' {
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

fn bytes_to_readable_decoded_text(raw: &[u8]) -> Option<(&'static str, String)> {
    if raw.len() < 8 {
        return None;
    }
    // Check UTF-16LE (standard PowerShell -EncodedCommand format: ASCII interleaved with 0x00)
    if raw.len() >= 12 && raw.len().is_multiple_of(2) {
        let zeros = raw.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        let pairs = raw.len() / 2;
        if pairs > 0 && zeros * 100 / pairs >= 75 {
            let (pairs2, _) = raw.as_chunks::<2>();
            let units: Vec<u16> = pairs2
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let text = String::from_utf16_lossy(&units);
            let printable = text
                .chars()
                .filter(|c| !c.is_control() || c.is_whitespace())
                .count();
            if !text.is_empty() && printable * 100 / text.chars().count().max(1) >= 85 {
                return Some(("Base64 (UTF-16LE)", text));
            }
        }
    }

    // Check UTF-8 / ASCII
    let text = String::from_utf8_lossy(raw).to_string();
    let total_chars = text.chars().count().max(1);
    let printable = text
        .chars()
        .filter(|c| (c.is_ascii_graphic() || c.is_ascii_whitespace()) && *c != '\u{FFFD}')
        .count();
    if printable * 100 / total_chars >= 85 && text.trim().len() >= 8 {
        Some(("Base64 (UTF-8)", text))
    } else {
        None
    }
}

fn b64_token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_-]{24,}={0,2}").expect("regex"))
}

fn ioc_indicator_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(https?://[^\s'\x22<>]{4,}|discord(?:app)?\.com/api/webhooks/[^\s'\x22]+|api\.telegram\.org/bot[^\s'\x22]+|CurrentVersion\\Run|Login Data|Local State|CryptUnprotectData|Add-MpPreference|Invoke-WebRequest|iex\s*\()")
            .expect("regex")
    })
}

pub fn decode_obfuscated_text_layers(
    text: &str,
    source_label: &str,
) -> Vec<(String, DecodedPayloadLayer)> {
    let mut results = Vec::new();
    let re = b64_token_regex();
    let ioc_re = ioc_indicator_regex();

    for m in re.find_iter(text).take(12) {
        let token = m.as_str();
        if let Some(raw_bytes) = decode_base64_std(token) {
            if let Some((enc_label, decoded)) = bytes_to_readable_decoded_text(&raw_bytes) {
                let mut indicators = Vec::new();
                for im in ioc_re.find_iter(&decoded).take(8) {
                    let ind = SecretRedactor::sanitize_untrusted_text(im.as_str(), 120);
                    if !indicators.contains(&ind) {
                        indicators.push(ind);
                    }
                }
                let layer = DecodedPayloadLayer {
                    source_location: source_label.to_string(),
                    encoding_type: enc_label.to_string(),
                    decoded_preview: SecretRedactor::sanitize_untrusted_text(decoded.trim(), 280),
                    detected_indicators: indicators,
                };
                results.push((decoded, layer));
            }
        }
    }
    results
}

pub fn analyze_code_bytes_with_layers(
    bytes: &[u8],
    display_path: &str,
    lang: &str,
    max_findings: usize,
) -> (usize, Vec<CodeLineFinding>, Vec<DecodedPayloadLayer>) {
    let text = String::from_utf8_lossy(bytes);
    let ext = Path::new(display_path)
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let scan_text = strip_leading_comment_lines(&text, &ext);
    let mut findings = Vec::new();
    let mut decoded_layers = Vec::new();
    let mut line_num = 0usize;

    let rules = compiled_code_rules();
    let is_tr = lang == "tr";

    for raw_line in scan_text.lines().take(20_000) {
        line_num += 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        for rule in rules {
            if rule.regex.is_match(trimmed) && findings.len() < max_findings {
                findings.push(CodeLineFinding {
                    file_path: display_path.to_string(),
                    line_number: line_num,
                    line_snippet: SecretRedactor::sanitize_untrusted_text(trimmed, 180),
                    rule_id: rule.id.to_string(),
                    category: rule.category.to_string(),
                    severity: contextual_rule_severity(rule, trimmed).to_string(),
                    title: if is_tr {
                        rule.title_tr.to_string()
                    } else {
                        rule.title_en.to_string()
                    },
                    plain_explanation: if is_tr {
                        rule.explain_tr.to_string()
                    } else {
                        rule.explain_en.to_string()
                    },
                });
            }
        }

        // Statically decode hidden Base64 / UTF-16LE payloads embedded on this line and re-scan them!
        if trimmed.len() >= 24 && decoded_layers.len() < 12 {
            let loc = format!("{display_path}:{line_num}");
            for (decoded_text, layer) in decode_obfuscated_text_layers(trimmed, &loc) {
                let decoded_scan_text = strip_leading_comment_lines(&decoded_text, &ext);
                for dec_line in decoded_scan_text.lines().take(200) {
                    let dec_trim = dec_line.trim();
                    if dec_trim.is_empty() {
                        continue;
                    }
                    for rule in rules {
                        if rule.regex.is_match(dec_trim) && findings.len() < max_findings {
                            findings.push(CodeLineFinding {
                                file_path: format!("{display_path} [{}]", layer.encoding_type),
                                line_number: line_num,
                                line_snippet: SecretRedactor::sanitize_untrusted_text(dec_trim, 180),
                                rule_id: format!("DECODED_{}", rule.id),
                                category: rule.category.to_string(),
                                severity: if matches!(
                                    contextual_rule_severity(rule, dec_trim),
                                    "low" | "medium"
                                ) {
                                    "high".to_string()
                                } else {
                                    contextual_rule_severity(rule, dec_trim).to_string()
                                },
                                title: if is_tr {
                                    format!("Gizlenmiş Katmanda Çözüldü: {}", rule.title_tr)
                                } else {
                                    format!("Decoded Hidden Layer: {}", rule.title_en)
                                },
                                plain_explanation: if is_tr {
                                    format!("Şifrelenmiş/kodlanmış metin statik olarak açıldıktan sonra ortaya çıktı: {}", rule.explain_tr)
                                } else {
                                    format!("Revealed after static Base64 decoding: {}", rule.explain_en)
                                },
                            });
                        }
                    }
                }
                decoded_layers.push(layer);
            }
        }

        // Detect massive single-line obfuscated blob
        if trimmed.len() >= 800
            && findings.len() < max_findings
            && trimmed
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=')
                .count()
                * 100
                / trimmed.len()
                >= 92
        {
            findings.push(CodeLineFinding {
                file_path: display_path.to_string(),
                line_number: line_num,
                line_snippet: format!("{}... ({} chars)", &trimmed[..trimmed.len().min(100)], trimmed.len()),
                rule_id: "CODE_LONG_ENCODED_LINE".to_string(),
                category: "obfuscation".to_string(),
                severity: "medium".to_string(),
                title: if is_tr {
                    "Çok uzun kodlanmış / tek satırlık gizli veri bloğu".to_string()
                } else {
                    "Very long encoded single-line payload blob".to_string()
                },
                plain_explanation: if is_tr {
                    "Tek bir satırda olağandışı uzunlukta kodlanmış metin bulunuyor; gizli veri veya gömülü yük taşıyor olabilir.".to_string()
                } else {
                    "A single line contains an unusually long encoded string, which may hide embedded payloads.".to_string()
                },
            });
        }
    }

    (line_num, findings, decoded_layers)
}

pub fn analyze_code_file_with_layers(
    path: &Path,
    display_path: &str,
    lang: &str,
    max_findings: usize,
) -> Result<(usize, Vec<CodeLineFinding>, Vec<DecodedPayloadLayer>), String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("Failed to stat code file: {e}"))?;
    if meta.len() > 16 * 1024 * 1024 {
        return Err("Code file exceeds 16 MB line-scanner cap".to_string());
    }

    let file = File::open(path).map_err(|e| format!("Failed to open code file: {e}"))?;
    let mut bytes = Vec::with_capacity(meta.len().min(4 * 1024 * 1024) as usize);
    file.take(16 * 1024 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed to read code file: {e}"))?;

    Ok(analyze_code_bytes_with_layers(
        &bytes,
        display_path,
        lang,
        max_findings,
    ))
}

pub fn analyze_code_file_lines(
    path: &Path,
    display_path: &str,
    lang: &str,
    max_findings: usize,
) -> Result<(usize, Vec<CodeLineFinding>), String> {
    let (lines, findings, _layers) =
        analyze_code_file_with_layers(path, display_path, lang, max_findings)?;
    Ok((lines, findings))
}

pub fn build_single_code_summary(
    path: &Path,
    display_name: &str,
    ext: &str,
    lang: &str,
) -> Option<CodeInspectionSummary> {
    if !is_analyzable_code_extension(ext) {
        return None;
    }
    match analyze_code_file_with_layers(path, display_name, lang, 120) {
        Ok((lines, mut findings, decoded_layers)) => {
            contextualize_compiled_source_findings(&mut findings, ext, lang);
            Some(CodeInspectionSummary {
                files_scanned: 1,
                total_lines_scanned: lines,
                language_summary: vec![ext.to_ascii_uppercase()],
                findings,
                decoded_layers,
            })
        }
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn yara_scans_runtime_scripts_and_binary_payloads_but_not_source_text() {
        let mut source = tempfile::NamedTempFile::with_suffix(".rs").unwrap();
        source
            .write_all(b"const RULES: &str = \"Login Data CryptUnprotectData\";")
            .unwrap();
        assert!(!should_scan_yara(source.path(), "rs"));
        assert!(!should_scan_yara(source.path(), "yar"));
        assert!(should_scan_yara(source.path(), "ps1"));
        assert!(!should_scan_yara_bytes(
            b"rule synthetic { strings: $x = \"Login Data\" condition: $x }",
            "yar"
        ));
        assert!(should_scan_yara_bytes(
            b"powershell -EncodedCommand SQBFAFgA",
            "ps1"
        ));

        let mut binary = tempfile::NamedTempFile::with_suffix(".bin").unwrap();
        binary.write_all(b"\x00MZ\x90\x00compiled bytes").unwrap();
        assert!(should_scan_yara(binary.path(), "bin"));
    }

    #[test]
    fn comment_only_lines_do_not_create_script_findings_or_decoded_layers() {
        let script = br#"
# Example only: Set-MpPreference -DisableRealtimeMonitoring $true
# Login Data CryptUnprotectData discord.com/api/webhooks/
# Encoded example: cG93ZXJzaGVsbCAtRW5jb2RlZENvbW1hbmQ=
Invoke-WebRequest https://example.invalid/payload
"#;
        let (_, findings, layers) = analyze_code_bytes_with_layers(script, "sample.ps1", "en", 30);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "CODE_REMOTE_DOWNLOAD");
        assert!(layers.is_empty());
    }

    #[test]
    fn credential_store_reference_alone_is_not_a_critical_stealer_finding() {
        let script = br#"Copy-Item "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Login Data" "$backup\Login Data""#;
        let (_, findings, _) = analyze_code_bytes_with_layers(script, "backup.ps1", "en", 30);

        let finding = findings
            .iter()
            .find(|finding| finding.rule_id == "CODE_CREDENTIAL_STEALER")
            .expect("the sensitive path reference should remain visible");
        assert_eq!(finding.severity, "medium");
    }

    #[test]
    fn credential_api_name_string_is_informational_but_api_invocation_is_visible() {
        let (_, literal_findings, _) = analyze_code_bytes_with_layers(
            br#"def describe_backup(): return "CryptUnprotectData""#,
            "restore.py",
            "en",
            30,
        );
        let literal = literal_findings
            .iter()
            .find(|finding| finding.rule_id == "CODE_CREDENTIAL_STEALER")
            .expect("the API name reference should remain visible");
        assert_eq!(literal.severity, "informational");

        let (_, call_findings, _) = analyze_code_bytes_with_layers(
            br#"CryptUnprotectData("Login Data")"#,
            "restore.py",
            "en",
            30,
        );
        let call = call_findings
            .iter()
            .find(|finding| finding.rule_id == "CODE_CREDENTIAL_STEALER")
            .expect("the API invocation should remain visible");
        assert_eq!(call.severity, "medium");
    }

    #[test]
    fn inert_benign_reference_pe_has_no_high_confidence_yara_hit() {
        let project_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|path| {
                path.join("tests/fixtures/benign_reference_tool.exe")
                    .is_file()
            })
            .expect("synthetic fixture must be present in the repository");
        let fixture = project_root.join("tests/fixtures/benign_reference_tool.exe");
        let hits = crate::analyzers::yara::scan_file_with_builtin_yara(&fixture, None)
            .expect("synthetic fixture should be scannable");

        assert!(hits.iter().any(|hit| {
            hit.rule_name == "Defender104_Discord_Webhook_Exfiltration"
                && hit.severity.as_deref() == Some("medium")
        }));
        assert!(hits
            .iter()
            .all(|hit| { !matches!(hit.severity.as_deref(), Some("critical") | Some("high")) }));
    }

    #[test]
    fn multiline_block_comments_are_ignored_but_code_after_the_close_is_scanned() {
        let script = br#"
/*
CryptUnprotectData("Login Data")
Set-MpPreference -DisableRealtimeMonitoring $true
*/ const status = "ready";
Invoke-WebRequest("https://example.invalid/payload");
"#;
        let (_, findings, _) = analyze_code_bytes_with_layers(script, "sample.js", "en", 30);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "CODE_REMOTE_DOWNLOAD");
        assert_eq!(findings[0].line_number, 6);
    }

    #[test]
    fn php_and_hta_comments_are_ignored() {
        let php = b"<?php\n// Example only: Login Data CryptUnprotectData\n$ready = true;\n";
        let (_, php_findings, _) = analyze_code_bytes_with_layers(php, "sample.php", "en", 30);
        assert!(php_findings.is_empty());

        let hta = b"<!-- Example only: powershell -EncodedCommand ABCD -->\n<html><body>Ready</body></html>\n";
        let (_, hta_findings, _) = analyze_code_bytes_with_layers(hta, "sample.hta", "en", 30);
        assert!(hta_findings.is_empty());
    }
}
