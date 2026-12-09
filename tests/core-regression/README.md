# Focused core regression tests

This small crate runs the product's real code scanner, folder scanner, YARA rules,
redaction logic, and verdict engine without linking the Tauri desktop shell. It
provides stubs only for unrelated archive, hash, PE, and signature services used
by the folder scanner's orchestration code. One regression scans the complete
repository root, including the locally installed optional tool directory, and
asserts the project's own files are not assigned a malicious verdict.
The suite also inspects `tests/fixtures/benign_reference_tool.exe`, a minimal
inert PE containing benign browser-path, webhook, and autorun-location strings;
tests never launch that file. Verdict regressions cover that fixture, isolated
webhook/download indicators, combined backup/integration strings, and common
Windows API imports. The complete project-tree regression rejects both
`SUSPICIOUS` and `MALICIOUS` verdicts for this source tree.

Run it from the repository root:

```powershell
cargo test --locked --manifest-path tests/core-regression/Cargo.toml --lib -j 1
```

The full application test suite remains authoritative for integration behavior.
