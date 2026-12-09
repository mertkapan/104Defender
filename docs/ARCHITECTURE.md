# 104Defender Architecture

## Overview

104Defender is a Windows x64 native desktop static security analysis and threat understanding application built with Tauri v2 (Rust backend + React/TypeScript frontend).

## Logical Layers

```
+-------------------------------------------------------------------+
|                      Tauri Desktop UI (React)                     |
|   New Analysis | Analysis Progress | Report | History | Settings  |
+-------------------------------------------------------------------+
                                  | Tauri IPC (commands + events)
+-------------------------------------------------------------------+
|                       Rust Application Core                       |
|  Commands  |  AppState  |  JobManager (CancellationToken)         |
+-------------------------------------------------------------------+
          |                       |                       |
+-------------------+   +-------------------+   +-------------------+
| Analysis          |   | Threat Intel      |   | AI Provider       |
| Orchestrator      |   | Providers         |   | Engine            |
| - Input Validate  |   | - VirusTotal v3   |   | - Antigravity CLI |
| - Hash / Entropy  |   | - URLhaus         |   | - OpenAI / Claude |
| - PE / Authenti.  |   | - URLScan.io      |   | - Gemini / OR /   |
| - DIE/FLOSS/CAPA  |   | - Rate Limiter    |   |   DeepSeek/Custom |
| - YARA-X / Zip    |   | - SQLite Cache    |   | - MCP STDIO Server|
+-------------------+   +-------------------+   +-------------------+
          |                       |                       |
+-------------------------------------------------------------------+
|             Evidence Engine  --->  Verdict Engine                 |
|  Normalized EvidenceItem (Static / CloudObserved / Inferred)      |
|  Deterministic Verdict + Risk + Confidence + Coverage + FP Check  |
+-------------------------------------------------------------------+
                                  |
+-------------------------------------------------------------------+
|                   Report Generator & Persistence                  |
|  Offline/AI Report  |  PDF (printpdf) / JSON Export  |  SQLite    |
+-------------------------------------------------------------------+
```

## Core Principles

1. **Non-execution**: Suspect artifacts are opened read-only and never executed.
2. **Deterministic Authority**: Rust's `VerdictEngine` owns the final security verdict (`MALICIOUS`, `SUSPICIOUS`, `POSSIBLE_FALSE_POSITIVE`, `NO_THREAT_DETECTED`, `INCONCLUSIVE`), risk level, and coverage metrics.
3. **Offline Resilience**: Full static analysis, VirusTotal correlation (if configured), deterministic verdict, false positive assessment, and report generation work even when AI providers are disabled or unreachable.
4. **Evidence Traceability**: Every finding is registered in the `EvidenceEngine` with an immutable `EvidenceItem.id`, `ObservationType` (`Static`, `CloudObserved`, `Inferred`), `Severity`, `Confidence`, `source`, and `limitations`. AI output claims are validated against real Evidence IDs.
5. **Process Isolation**: External CLI analyzers run exclusively through `SecureProcessRunner` with allowlisted paths, Windows Job Objects (memory/CPU/process limits), timeouts, output size caps, and RAII isolated temp workspaces.
