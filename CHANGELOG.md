# Changelog

## [Unreleased]
### Fixed
- Determine signature presence from embedded PKCS#7 data instead of treating every unrecognized WinVerifyTrust failure as proof of a signature.
- Correct the progress screen copy so it describes the Rust-managed background analysis accurately instead of implying that AI controls the analysis pipeline.
- Treat an isolated `CryptUnprotectData` API name in a script string as informational; keep actual invocations and credential-target references visible for review.
- Bound URLScan.io search response bodies to 2 MiB; show its page metadata only as historical observations, strip URL credentials/query/fragment, validate reported IPs, and limit display to five records and ten IPs.
- Strip every URL query parameter (including unknown names) and fragment from history and passive reputation lookups; show the redaction as a privacy note, never as phishing evidence.
- Prevent benign source files and detector rules from being treated as executable malware evidence.
- Avoid counting the same content matched by YARA and code heuristics as independent malicious signals.
- Require folder YARA and VirusTotal corroboration to refer to the same file before the pair can support a malicious verdict.
- Separate VirusTotal suspicious engine counts from malicious counts in folder verdicts and reports.
- Treat isolated PE imports and credential/webhook strings as weak static indicators; importing an API or containing a string does not prove execution, collection, or exfiltration.
- Require either stronger VirusTotal consensus or multiple named-family labels before a VirusTotal-only result can be `MALICIOUS`; opaque medium-count labels remain `SUSPICIOUS`.
- Parse VirusTotal labels by tokens so named families such as AgentTesla are not mistaken for generic labels and generic Loader labels are not treated as confirmed families.
- Ignore standalone script comments in line based and YARA scans, including scripts inspected inside archives.
- Require a Telegram send method alongside the Bot API endpoint before the exfiltration YARA rule matches.
- Reduce confidence for generic bot endpoints, wallet references, credential-store strings, and autorun install paths; retain high confidence for explicit autorun commands.
- Add a tiny inert Windows PE fixture with benign reference strings; analyzer tests inspect it without executing it.
### Improved
- Add animated file-drop feedback and guarded browser preview behavior to the analysis screen.
- Ignore stale analysis completion/failure events when another screen or analysis is active, while retaining fast terminal events that arrive before the start response.
- Add a full repository-tree regression test and Windows GitHub Actions checks.
- Add the project MIT license and link it from the README.

## [0.1.0] - 2026-11-30
### Added
- Native Tauri v2 desktop application with custom dark frameless window controls matching the 104Defender brand palette.
- Zero-execution file analysis pipeline: input validation, streaming SHA-256/SHA-1/MD5 + Shannon entropy, PE structure inspection (`goblin`), Windows Authenticode verification (`WinVerifyTrust`), built-in `yara-x` rules, safe ZIP/7z archive inspection (Zip Slip & Zip Bomb guards).
- External static analyzer adapters via `SecureProcessRunner` with Windows Job Objects: Detect It Easy (`diec`), Mandiant FLOSS (`floss` + built-in ASCII fallback), Mandiant CAPA (`capa`).
- VirusTotal API v3 hash lookup + `behaviour_summary` correlation, rate limiting, and SQLite provider cache.
- Passive URL analysis (structure sanitization, VirusTotal URL API, URLhaus, URLScan.io).
- Deterministic Rust `EvidenceEngine`, `VerdictEngine`, and `FalsePositiveAssessment`.
- Google Antigravity CLI (`agy`) integration (`stream-json`, `--json-schema`, isolated empty sandbox dir) + optional OpenAI, Anthropic, Gemini, OpenRouter, DeepSeek, and Custom OpenAI-compatible adapters.
- Local STDIO MCP server (`104defender-mcp` via `rmcp`) scoped strictly by backend-issued `analysis_id`.
- Offline-resilient reports with SQLite persistence (`rusqlite`), JSON export, and vector PDF export (`printpdf`) featuring the original 104Defender logo.
- Bilingual UI (English / Turkish).
