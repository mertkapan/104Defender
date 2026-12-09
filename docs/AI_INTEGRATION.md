# AI Integration & MCP Architecture

## Primary Provider: Google Antigravity CLI (`agy`)

104Defender invokes `agy` in non-interactive headless mode:

```text
agy -p "<sanitized_prompt>" --output-format stream-json --json-schema <schema_path> --print-timeout 120s --disable-slash-commands --sandbox
```

- Executed inside an isolated empty working directory (`ai_empty/`) via `SecureProcessRunner`.
- `--dangerously-skip-permissions` is **never** passed.
- Sensitive API keys (`OPENAI_API_KEY`, `VT_API_KEY`, etc.) are stripped from the child process environment.
- Real-time NDJSON events (`init`, `step_update`, `result`) drive UI progress without leaking raw internal thinking prose.
- Output JSON is validated strictly against `RawAiJsonPayload`; any Evidence ID not present in the `EvidenceEngine` is rejected and logged in `invalid_evidence_ids_filtered`.

## Alternative Cloud Providers

OpenAI, Anthropic Claude, Google Gemini, OpenRouter, DeepSeek, and Custom OpenAI-compatible endpoints are supported when explicitly chosen by the user. API keys are stored in Windows Credential Manager. No automatic provider fallback occurs across paid/external APIs.

## Local MCP Server (`104defender-mcp`)

Implemented with `rmcp` over local STDIO transport only (never exposed to the network). All 12 read-only tools require a valid backend-issued `analysis_id` and return scoped evidence from SQLite.
