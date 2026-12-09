# Testing Policy & Safe Artifacts

## Rules

- Live malware samples MUST NEVER be stored or executed in tests.
- All unit and integration tests use:
  - Standard benign Windows system binaries (read-only)
  - Synthetic EICAR test string
  - Synthetic ZIP archives
  - Mock VirusTotal JSON payloads
  - Mock AI JSON outputs with fabricated Evidence IDs & prompt-injection strings
  - An inert synthetic PE with benign reference strings (static inspection only)

## Test Suite Coverage

- Streaming SHA-256 / SHA-1 / MD5 / entropy calculation (`analyzers::hash`)
- PE parsing (`analyzers::pe`)
- Authenticode signature verification (`analyzers::signature`)
- YARA-X rule matching (`analyzers::yara`)
- Safe ZIP archive inspection & Zip Slip/executable checks (`analyzers::archive`)
- Secret redaction & untrusted-data boundary sanitization (`security::redaction`)
- URL sanitization & scheme blocking (`security::validation`)
- URL credentials, arbitrary query names, fragments, and privacy-only verdict behavior
- VirusTotal & behavior summary JSON parsing (`providers::virustotal`)
- AI JSON schema validation & Evidence ID filtering (`ai::response_schema`)
- SQLite persistence & cascading delete (`storage::database`)

## Portable False-Positive Regression Suite

The focused suite compiles the production code, folder, YARA, verdict, and
redaction modules without linking the Tauri desktop shell. It includes a scan of
the complete repository tree and asserts that 104Defender does not classify its
own project as `MALICIOUS`.

Run it from the repository root:

```powershell
cargo test --locked --manifest-path tests/core-regression/Cargo.toml --lib -j 1
```

The full Windows CI workflow also runs Rust formatting, Clippy, and all Tauri
unit and integration tests on `windows-latest`. The portable suite is useful for
focused regression checks when the local desktop test runner cannot start due
to a Windows loader/toolchain issue.
