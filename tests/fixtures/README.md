# Synthetic fixtures

`benign_reference_tool.exe` is a tiny inert PE compiled from
`benign_reference_tool.c`. It contains only strings commonly found in benign
backup and integration software. Its entry point returns immediately and it
does not access files, networks, processes, the registry, or security settings.

Tests inspect the file bytes only. They never execute it.
