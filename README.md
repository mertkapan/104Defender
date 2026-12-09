# 104Defender

**Don't just detect. Understand.**

[![Windows CI](https://github.com/mertkapan/104Defender/actions/workflows/windows-ci.yml/badge.svg)](https://github.com/mertkapan/104Defender/actions/workflows/windows-ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D4)](https://github.com/mertkapan/104Defender)

104Defender is a native Windows 10/11 x64 security analysis desktop application built with **Tauri v2**, **Rust**, **React**, **TypeScript**, and **Tailwind CSS v4**.

Instead of merely displaying raw antivirus detection counts, 104Defender performs **zero-execution static analysis**, integrates **VirusTotal API v3** (including historical cloud sandbox behavior summaries), normalizes findings through a traceable **Evidence Engine**, computes a deterministic verdict & false-positive analysis in Rust, and optionally correlates evidence using **Google Antigravity CLI (`agy`)** or user-configured AI providers.

---

## Screenshots

| Start an analysis | Review evidence and verdicts |
| --- | --- |
| ![104Defender file and URL analysis screen](ui-home.png) | ![Illustrative analysis report with synthetic sample data](ui-report.png) |

The report screenshot uses illustrative sample data; it is not a real scan or a security claim.

## Core Safety Guarantees

- **Never executes analyzed files.** Suspect EXEs, DLLs, scripts, and archives are opened strictly read-only.
- **No VM required & no Defender tampering.** Never disables Windows Defender or creates AV exclusions.
- **No automatic file uploads.** VirusTotal integration queries SHA-256 hashes (`GET /api/v3/files/{sha256}`) by default.
- **Passive URL reputation only.** The app never opens a submitted URL. VirusTotal and URLhaus receive a URL with credentials, query parameters, and fragments removed; URLScan.io receives only the host and returns historical observations.
- **Windows Credential Manager secrets.** API keys are stored via `keyring` (`windows-native-keyring-store`), never plaintext in SQLite or logs.
- **Prompt injection & data privacy defense.** Binary strings are secret-redacted and sandboxed inside `<untrusted_data>` delimiters; AI cannot run shell commands or mutate verdicts.
- **Isolated external tool runner.** Optional CLI tools (`diec`, `floss`, `capa`, `7z`) run inside Windows Job Objects with timeouts, memory caps, output caps, and RAII workspace cleanup.

## Architecture Overview

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SECURITY.md](docs/SECURITY.md).

## Languages

The interface and AI-generated narrative support Turkish, English, Spanish, French, German, Brazilian Portuguese, Italian, Russian, Simplified Chinese, Japanese, Korean, Hindi, and Arabic. Main navigation, analysis actions, safety notices, settings, report headings, history, and verdict labels are translated offline. Detailed technical findings in reports still fall back to English for locales other than Turkish and English. AI narrative language follows the selected locale. See [docs/LOCALIZATION.md](docs/LOCALIZATION.md) before adding or changing a locale.

## Development & Build

### Prerequisites
- Windows 10/11 x64
- Node.js 20+ & npm
- Rust (`stable-x86_64-pc-windows-gnu` with MinGW/LLVM-MinGW, or `stable-x86_64-pc-windows-msvc` with VS Build Tools)
- Optional CLI tools:
  - Google Antigravity CLI (`agy`): `irm https://antigravity.google/cli/install.ps1 | iex`
  - Static analysis CLIs (`diec`, `floss`, `capa`): `.\scripts\setup-tools.ps1 -All`

### Commands

```powershell
# Install frontend dependencies
npm install

# Run frontend typecheck + production bundle
npm run build

# Verify bundled locale catalogs
npm run test:locales

# Run Rust tests
cd src-tauri
cargo +stable-x86_64-pc-windows-gnu test -j 1

# Run focused false-positive and verdict regression tests
cd ..
cargo +stable-x86_64-pc-windows-gnu test --locked --manifest-path tests/core-regression/Cargo.toml --lib -j 1

# Run full build & Windows installer bundle
.\scripts\build.ps1
```

## License

104Defender is distributed under the [MIT License](LICENSE). Third-party dependencies and optional external tools remain under their own terms; see [docs/THIRD_PARTY_LICENSES.md](docs/THIRD_PARTY_LICENSES.md).

## Security & Contributions

Read the [security policy](SECURITY.md) before reporting a vulnerability. See
[CONTRIBUTING.md](CONTRIBUTING.md) for development, testing, and pull request
guidance.
