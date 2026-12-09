# Development Guide

## Running in Development

```powershell
npm install
npx tauri dev
```

If using the `windows-gnu` toolchain explicitly:

```powershell
$env:RUSTUP_TOOLCHAIN = "stable-x86_64-pc-windows-gnu"
npx tauri dev
```

## Workspace Structure

- `src/`: React + TypeScript + Tailwind CSS v4 frontend
- `src-tauri/src/`: Rust backend, analyzers, security isolation, VirusTotal, AI adapters, SQLite, PDF export
- `src-tauri/src/bin/mcp_server.rs`: Standalone local STDIO MCP server (`104defender-mcp`)
- `scripts/`: Optional tool setup, tool availability checks, and build automation

## Optional Analysis Tools

Third-party tool distributions are not committed to this repository. Download the
pinned DIE, FLOSS, and CAPA releases with `./scripts/setup-tools.ps1 -All`; use
`./scripts/verify-tools.ps1` to review tool availability. The application remains
usable without these optional tools and reports reduced analysis coverage.
