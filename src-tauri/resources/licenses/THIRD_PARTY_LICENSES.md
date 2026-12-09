# Third-Party Licenses & External Tool Attributions

104Defender integrates optional external static analysis CLI tools executed in isolated worker processes.
Tools are NOT bundled unless their license explicitly permits redistribution and they are downloaded via `scripts/setup-tools.ps1` from official upstream releases.

- **Detect It Easy (DIE / diec)**: MIT License — https://github.com/horsicq/Detect-It-Easy
- **Mandiant FLOSS**: Apache-2.0 License — https://github.com/mandiant/flare-floss
- **Mandiant CAPA**: Apache-2.0 License — https://github.com/mandiant/capa
- **7-Zip (7za / 7z)**: LGPL-2.1+ / BSD-3-Clause — https://www.7-zip.org/
- **YARA-X** (compiled Rust crate): BSD-3-Clause License — https://github.com/VirusTotal/yara-x
- **Google Antigravity CLI (`agy`)**: Installed separately by the user via official Google Antigravity installer.
