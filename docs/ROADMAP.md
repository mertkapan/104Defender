# 104Defender Roadmap

## v0.1.0 (Current MVP)
- Zero-execution static pipeline (Hashes, Entropy, PE, Authenticode, YARA-X, Safe ZIP/7z)
- External static tool adapters (`diec`, `floss`, `capa`) with Windows Job Object containment
- VirusTotal API v3 file + behavior summary + URL passive lookups (URLhaus, URLScan.io)
- Deterministic Verdict Engine + False Positive Investigation
- Google Antigravity CLI (`agy`) + alternative cloud AI providers + local STDIO MCP server
- SQLite persistence, JSON & PDF export, EN/TR localization

## Planned Post-MVP Enhancements
- Dedicated `.NET` IL metadata inspector (`ILSpyCmd` adapter)
- Electron `ASAR` package header analyzer
- `PyInstaller` archive table-of-contents inspector
- Optional `Rizin` / `Ghidra Headless` deep static disassembly adapter
- Tool SHA-256 manifest pinning UI
