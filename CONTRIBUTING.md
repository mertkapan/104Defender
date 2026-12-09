# Contributing to 104Defender

Thanks for helping improve 104Defender. Contributions should preserve the
security guarantees in [AGENTS.md](AGENTS.md) and [docs/SECURITY.md](docs/SECURITY.md).

## Before opening a pull request

1. Keep analyzed files inert. Do not run, load, or open test samples in a
   browser. Use benign fixtures or synthetic data only.
2. Add a regression test for behavior changes, especially verdict scoring,
   file handling, URL privacy, secret redaction, and persistence.
3. Run the checks relevant to your change:

   ```powershell
   npm ci
   npm run build
   cargo fmt --manifest-path src-tauri/Cargo.toml --check
   cargo clippy --manifest-path src-tauri/Cargo.toml --locked --all-targets -- -D warnings
   cargo test --manifest-path src-tauri/Cargo.toml --locked --all-targets
   cargo test --locked --manifest-path tests/core-regression/Cargo.toml --lib -j 1
   ```

4. Describe the user-visible behavior, the evidence behind any verdict change,
   the tests run, and any limitation that remains.

## Pull requests

- Keep changes focused and explain why the change is needed.
- Never include API keys, personal URLs, private reports, databases, downloaded
  analyzer tools, or live malware samples.
- Avoid presenting an AI explanation or a single weak heuristic as proof of a
  malicious verdict. The deterministic Rust verdict engine remains authoritative.
- Do not add network behavior that opens or probes submitted URLs.

## Security reports

Please do not publish exploitable vulnerability details in a public issue.
Contact the maintainers privately once a project security contact is configured.
