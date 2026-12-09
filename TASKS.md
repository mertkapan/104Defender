# 104Defender — Development Tasks

## PHASE 0 — Project Initialization
- [x] Inspect workspace, UI references, and `logo.png`
- [x] Verify Rust, Node.js, Tauri CLI v2, and crate versions
- [x] Verify official Antigravity CLI (`agy`) headless/stream-json/MCP/permissions documentation
- [x] Initialize Git repository & `.gitignore`
- [x] Create `AGENTS.md`, `TASKS.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md`
- [x] Preserve original `logo.png` into `assets/` and generate Tauri window/app icons

## PHASE 1 — Desktop Application
- [x] Initialize Vite + React + TypeScript + Tailwind CSS v4 + Lucide frontend
- [x] Initialize Tauri v2 (`src-tauri/`) with custom frameless titlebar controls matching UI mockups
- [x] Implement brand design system (`#0C0D12`, `#101116`, `#14151C`, `#1C1D26`, `#252630`, `#8046F3`, `#A78BFA`)
- [x] Build New Analysis screen (drag-and-drop file, Browse Files, URL input, Start Analysis, non-execution notice)
- [x] Build Analysis Progress screen (live step tracker, real progress %, elapsed timer, expandable Live Analysis Log, Cancel)
- [x] Build Navigation (New Analysis, History, Settings) and EN/TR i18n
- [x] Build History and Settings screens connected to Tauri IPC commands

## PHASE 2 — Secure Core
- [x] Input validation (file existence, readability, max size 100 MB, magic bytes vs extension mismatch, size stability check)
- [x] Isolated temporary workspace manager with RAII cleanup
- [x] Secure Process Runner (allowlisted tools, argument validation, Windows Job Objects limits, timeout, output cap, cancellation)
- [x] Job Manager & `CancellationToken` orchestration + real-time Tauri event streaming
- [x] Streaming SHA-256, SHA-1, MD5, file size, magic bytes, file type, Shannon entropy
- [x] PE static inspection via `goblin` (headers, sections, entropy per section, imports, exports, compiler/PDB traces, resources)
- [x] Windows Authenticode digital signature verification via Windows `WinVerifyTrust` / `CryptQueryObject` APIs
- [x] Evidence Engine (normalized `EvidenceItem` model, correlation, limitations tracking)

## PHASE 3 — VirusTotal
- [x] Secure API key storage in Windows Credential Manager (`keyring`)
- [x] Connection test endpoint & status reporting
- [x] `GET /api/v3/files/{sha256}` (stats, vendor detections, categories, threat names, metadata, timestamps)
- [x] `GET /api/v3/files/{sha256}/behaviour_summary` (filesystem, registry, processes, DNS, IP, HTTP, MITRE ATT&CK)
- [x] Rate limiter, SQLite provider cache, timeout, bounded retry, HTTP 401/403/404/429 error handling

## PHASE 4 — Static Analysis Tools
- [x] Detect It Easy (`diec`) CLI adapter + structured evidence mapping
- [x] Mandiant FLOSS (`floss`) CLI adapter + built-in ASCII fallback + secret redaction + structured evidence mapping
- [x] Mandiant CAPA (`capa`) CLI adapter + MITRE ATT&CK capability mapping
- [x] Tool detection, license inventory, graceful degradation when optional CLI tools are absent
- [x] Evidence correlation across PE, signature, DIE, FLOSS, CAPA, and VirusTotal

## PHASE 5 — Verdict and Reporting
- [x] Deterministic Rust Verdict Engine (`MALICIOUS`, `SUSPICIOUS`, `POSSIBLE_FALSE_POSITIVE`, `NO_THREAT_DETECTED`, `INCONCLUSIVE`)
- [x] False Positive Investigation engine (unsigned, packed/UPX, PyInstaller, generic AV heuristics)
- [x] Technical Origin and Developer Traces builder (redacted PII/paths)
- [x] Report Generator working completely offline without AI
- [x] Analysis Report UI matching reference design (all 11 sections, collapsible technical details, raw JSON modal)
- [x] SQLite persistence (`analyses`, `artifacts`, `evidence`, `verdicts`, `reports`, `tool_runs`, `provider_cache`, `settings`, `schema_migrations`)
- [x] Export JSON and vector PDF export (`printpdf`) with original logo

## PHASE 6 — Antigravity CLI
- [x] `agy` CLI detection & status check (`CliNotInstalled`, `AuthRequired`, `Connected`, `AuthExpired`, `RateLimited`, `Unavailable`)
- [x] Official login launcher & live connection verification
- [x] Headless execution (`agy -p ... --output-format stream-json --json-schema ... --sandbox`)
- [x] Isolated empty working directory (`ai_empty/`) + stripped sensitive env vars
- [x] Real-time NDJSON stream parser emitting structured progress events
- [x] Strict JSON schema validation + Evidence ID verification + safe offline fallback

## PHASE 7 — MCP Integration
- [x] Local STDIO MCP server (`rmcp` / `104defender-mcp`) with backend-issued `analysis_id` scoping
- [x] 12 read-only analysis tools (`get_analysis_status`, `get_file_metadata`, `get_static_analysis`, `get_virustotal_report`, `get_behavior_summary`, `get_capa_findings`, `get_floss_findings`, `get_network_indicators`, `get_signature_information`, `get_evidence`, `request_supported_analysis`, `get_analysis_limitations`)
- [x] Audit logging to `stderr` for scoped MCP tool invocations

## PHASE 8 — Alternative AI Providers
- [x] OpenAI API adapter
- [x] Anthropic Claude API adapter
- [x] Google Gemini API adapter
- [x] OpenRouter API adapter
- [x] DeepSeek API adapter
- [x] Custom OpenAI-compatible API adapter
- [x] Settings UI integration with explicit user choice (no automatic switching)

## PHASE 9 — Extended Analysis
- [x] Passive URL analysis (VirusTotal URL API, URLhaus, URLScan.io passive lookup, URL metadata & sanitization)
- [x] Built-in YARA scanning via `yara-x` with versioned local rules (`builtin_rules.yar`)
- [x] Safe static archive inspection (ZIP via `zip` crate + optional `7z` CLI with Zip Bomb, Zip Slip, depth/count limits, password support)

## PHASE 10 — Quality Assurance & Build
- [ ] Rust unit & integration tests (68 test cases are declared across the application; 37 pass in the portable, versioned regression suite. Coverage includes false-positive calibration, an inert benign PE fixture, full repository-tree and multi-file benign-folder verdict checks, URL query/credential redaction, sanitization-not-a-threat regression, and passive URLScan response parsing with bounded metadata/response size and IP validation. The full Tauri-linked test runner exited before test execution with Windows loader error `0xc0000139`; rerun on GitHub Actions.)
- [x] Benign synthetic test artifacts only (no live malware)
- [x] `cargo fmt --check`
- [x] `cargo clippy --all-targets -- -D warnings`
- [x] `tsc --noEmit` and `npm run build`
- [x] Add Windows GitHub Actions workflow for formatting, clippy, Rust tests, the portable core regression suite, and frontend build (`.github/workflows/windows-ci.yml`)
- [ ] Full `cargo test` and Windows release/NSIS bundle (test execution still needs a successful Windows CI run; local test runner exits with `0xc0000139`)
- [x] `README.md`, `CHANGELOG.md`, `docs/`, and `scripts/`

## PHASE 11 — Open-Source Release
- [x] Select MIT license and document project security and contribution policies
- [x] Add Windows CI workflow and document URL privacy boundaries
- [x] Add issue forms and pull request checklist that discourage sharing samples, secrets, private URLs, and personal paths
- [ ] Create the initial Git commit and publish the source to a public GitHub repository
- [ ] Confirm Windows GitHub Actions completes the full Tauri test suite successfully
