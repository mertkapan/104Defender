# Internal IPC & MCP Reference

## Tauri Commands

- `preview_file(filePath)` -> `FilePreviewInfo`
- `start_file_analysis(request)` -> `analysisId`
- `start_url_analysis(request)` -> `analysisId`
- `cancel_analysis(analysisId)` -> `bool`
- `get_report(analysisId)` -> `AnalysisReport | null`
- `list_history(query?)` -> `HistoryRecord[]`
- `delete_history_item(analysisId)` -> `bool`
- `clear_history()` -> `number`
- `get_settings()` / `save_settings(settings)` / `reset_settings()`
- `set_api_key(kind, value)` / `get_api_key_presence()`
- `test_virustotal_connection(apiKeyOverride?)`
- `check_antigravity_status(verifyLive)` / `launch_antigravity_login()`
- `test_ai_provider(provider, model?, apiKeyOverride?, customBaseUrl?)`
- `list_analysis_tools()` -> `ExternalToolInfo[]`
- `export_report_json(analysisId, outputPath)` / `export_report_pdf_file(analysisId, outputPath)`

## Events Emitted to Frontend

- `analysis://progress`: `AnalysisProgressEvent`
- `analysis://log`: `AnalysisLogEvent`
- `analysis://completed`: `AnalysisReport`
- `analysis://failed`: `{ analysisId, error }`
