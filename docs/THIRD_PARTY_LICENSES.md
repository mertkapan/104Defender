# Third-Party Licenses

## Rust Crates
- `tauri`, `tauri-plugin-dialog`: Apache-2.0 OR MIT
- `tokio`, `tokio-util`, `reqwest`, `serde`, `serde_json`, `anyhow`, `thiserror`, `sha2`, `sha1`, `md-5`, `hex`, `url`, `uuid`, `chrono`, `regex`, `tempfile`, `tracing`, `windows`, `keyring`: MIT / Apache-2.0
- `goblin`, `rusqlite`, `zip`, `printpdf`, `schemars`: MIT
- `yara-x`: BSD-3-Clause
- `rmcp`: Apache-2.0

## External Optional CLI Tools

Tool binaries are downloaded locally by `scripts/setup-tools.ps1` and are not
distributed in the source repository. Review each upstream license before
redistributing a packaged copy. DIE and FLOSS release archives are checked
against pinned SHA-256 digests from their WinGet manifests. The setup script
warns when a release does not have a pinned digest configured; CAPA currently
needs an independently verifiable release digest.

- **Detect It Easy (`diec`)**: MIT
- **Mandiant FLOSS (`floss`)**: Apache-2.0
- **Mandiant CAPA (`capa`)**: Apache-2.0
- **7-Zip (`7z`/`7za`)**: LGPL-2.1+ / BSD-3-Clause
- **Google Antigravity CLI (`agy`)**: Subject to Google Antigravity Terms of Service
