# 104Defender Security Policy & Threat Model

## Invariant Security Guarantees

1. **Zero Sample Execution**: Suspect files are never spawned, loaded via `LoadLibrary`, evaluated via script engines, or opened in a browser WebView.
2. **No Dynamic Sandbox / No VM Requirement**: No kernel drivers, no Defender tampering, no AV exclusions, and no UAC elevation requests.
3. **No Auto-Upload**: VirusTotal integration defaults strictly to SHA-256 hash lookups (`GET /api/v3/files/{sha256}` and `behaviour_summary`). Files are never uploaded automatically.
4. **Secret Protection**:
   - API keys (VirusTotal, OpenAI, Anthropic, Gemini, OpenRouter, DeepSeek, Custom) are stored in Windows Credential Manager via `keyring` (`windows-native-keyring-store`), never plaintext in SQLite or logs.
   - `SecretRedactor` masks API keys, bearer/session tokens, webhook URLs, cookies, and Windows user profile paths (`C:\Users\<name>\...`) before storing report snippets or transmitting evidence bundles to AI providers.
5. **Prompt Injection Defense**:
   - All strings extracted from analyzed binaries/archives/URLs are treated as untrusted data and wrapped in explicit untrusted-data boundaries.
   - AI permission boundaries are enforced technically (Antigravity CLI runs in an isolated empty workspace with explicit `deny` rules for shell commands, file writes, edits, and browser access; cloud APIs receive no tool execution capabilities; MCP server exposes read-only scoped tools bound to a backend-generated `analysis_id`).
   - AI output is validated against a strict JSON schema; unknown Evidence IDs are stripped/flagged; AI output is never interpreted as SQL, shell commands, or executable HTML/JS.
6. **Archive Safety**:
   - Zip Slip protection via canonicalized path checking (`enclosed_name()`).
   - Zip Bomb protection via compressed/uncompressed ratio checks, 500 MB extraction ceiling, depth <= 3, entry count <= 1,000.
   - Symlinks / reparse points are skipped and logged as indicators.
7. **Process Runner Isolation**:
   - Allowlisted binary paths only; no shell invocation (`cmd /c` / `powershell` never used for tool execution).
   - Windows Job Objects (`JOB_OBJECT_LIMIT_PROCESS_MEMORY`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOB_OBJECT_LIMIT_ACTIVE_PROCESS`) terminate entire process trees on timeout or cancellation.
   - Output stdout/stderr streams capped to prevent memory exhaustion.
8. **Passive URL Analysis**:
   - URLs are parsed structurally. Credentials, every query parameter (regardless of its name), and fragments are removed before URLs are stored in history or sent to VirusTotal and URLhaus. URLScan.io receives only the validated host.
   - The submitted URL is never opened or fetched from this device. URLScan.io data is displayed as historical observation metadata; the app does not initiate a URLScan live scan.
