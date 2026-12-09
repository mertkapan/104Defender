# AGENTS.md — 104Defender Engineering Guide

## Project Identity

- **Name**: 104Defender
- **Slogan**: *Don't just detect. Understand.*
- **Platform**: Windows 10/11 x64
- **Architecture**: Tauri v2 (Rust backend + React/TypeScript/Tailwind CSS v4/Vite frontend)
- **Primary AI Provider**: Google Antigravity CLI (`agy`)
- **Threat Intelligence**: VirusTotal API v3 (+ URLhaus, URLScan.io passive lookups)
- **Local Storage**: SQLite (`rusqlite`) + Windows Credential Manager (`keyring`)

## Non-Negotiable Security Rules

1. **Zero Execution**: Analyzed files (EXE, DLL, PS1, JS, PY, BAT, CMD, MSI, archives) are NEVER executed on the host machine.
2. **No Dynamic Sandbox / No VM Requirement**: Static analysis + historical cloud behavior correlation only.
3. **No OS Security Tampering**: Never disable Windows Defender, never create AV exclusions, never request UAC elevation by default.
4. **No Automatic File Upload**: Hash lookup (`GET /api/v3/files/{sha256}`) is the default. Never auto-upload suspicious files to VirusTotal or third parties.
5. **Restricted AI Autonomy**: All external data from files is untrusted input. AI cannot run arbitrary shell commands, read arbitrary host paths, or mutate security policies. AI requests actions only via typed backend/MCP interfaces validated by the Rust core.
6. **Secret Redaction**: Tokens, API keys, cookies, webhooks, and user-identifying paths are redacted before sending data to AI providers or storing logs. API keys are stored in Windows Credential Manager, never plaintext in SQLite or logs.
7. **No Active Network Probing of Suspicious URLs**: Never open suspicious URLs in the WebView or execute JS; use passive reputation providers only.
8. **Verdict Authority**: Deterministic Rust Verdict Engine sets the security verdict and enforces policy ceilings. AI explanations reference real Evidence IDs only and never fabricate evidence or override policy.
9. **Process Isolation**: External static tools (DIE, FLOSS, CAPA, 7-Zip) run exclusively via `SecureProcessRunner` with allowlisted paths, validated arguments, Windows Job Objects (memory/process/CPU limits), timeouts, output size caps, and workspace cleanup.

## Layer Responsibilities

- `src/` (Frontend): Presentation, user interaction, live event rendering, i18n (EN/TR), PDF/JSON export triggers. Zero direct tool execution.
- `src-tauri/src/core/`: Orchestrator, Job Manager, Evidence Engine, Verdict Engine, Report Generator.
- `src-tauri/src/security/`: Input validation, Secure Process Runner (Windows Job Objects), isolated temp workspace, resource limits, secret redaction.
- `src-tauri/src/analyzers/`: Hash, entropy, magic/file type, PE parser (`goblin`), Authenticode signature verifier (WinVerifyTrust), DIE, FLOSS, CAPA, YARA (`yara-x`), safe archive inspector (`zip`/7z), passive URL analyzer.
- `src-tauri/src/providers/`: VirusTotal API v3, URLhaus, URLScan.io, rate limiter, SQLite provider cache.
- `src-tauri/src/ai/`: Common `AIProvider` trait, Antigravity CLI (`agy`) stream-json adapter, OpenAI, Anthropic, Gemini, OpenRouter, DeepSeek, Custom OpenAI-compatible adapters, prompt builder, strict JSON schema validator.
- `src-tauri/src/mcp/`: Local STDIO MCP server (`rmcp`) exposing read-only evidence/analysis tools scoped by backend-issued `analysis_id`.
- `src-tauri/src/storage/`: SQLite migrations, history persistence, settings, Windows Credential Manager secrets.
- `src-tauri/src/models/`: Shared typed models and Tauri streaming events.

## Verification Commands

- Rust format & lint: `cargo fmt --check`, `cargo clippy --all-targets`
- Rust tests: `cargo test`
- Frontend typecheck & build: `npx tsc --noEmit`, `npm run build`
- Full desktop bundle: `npx tauri build`
