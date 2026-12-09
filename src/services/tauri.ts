import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";
import { getCurrentWindow } from "@tauri-apps/api/window";
import type {
  AiProviderKind,
  AnalysisLogEvent,
  AnalysisProgressEvent,
  AnalysisReport,
  ApiKeyPresence,
  AppSettings,
  ExternalToolInfo,
  FilePreviewInfo,
  HistoryRecord,
  ProviderStatusReport,
  SecretKeyKind,
} from "../types/defender";

export const api = {
  previewFile: (filePath: string) =>
    invoke<FilePreviewInfo>("preview_file", { filePath }),

  startFileAnalysis: (params: {
    filePath: string;
    archivePassword?: string | null;
    deepAnalysis?: boolean | null;
  }) => invoke<string>("start_file_analysis", { request: params }),

  startFolderAnalysis: (params: {
    folderPath: string;
    deepAnalysis?: boolean | null;
  }) => invoke<string>("start_folder_analysis", { request: params }),

  startUrlAnalysis: (params: { url: string }) =>
    invoke<string>("start_url_analysis", { request: params }),

  cancelAnalysis: (analysisId: string) =>
    invoke<boolean>("cancel_analysis", { analysisId }),

  getReport: (analysisId: string) =>
    invoke<AnalysisReport | null>("get_report", { analysisId }),

  listHistory: (query?: string) =>
    invoke<HistoryRecord[]>("list_history", { query: query || null }),

  deleteHistoryItem: (analysisId: string) =>
    invoke<boolean>("delete_history_item", { analysisId }),

  clearHistory: () => invoke<number>("clear_history"),

  getSettings: () => invoke<AppSettings>("get_settings"),

  saveSettings: (settings: AppSettings) =>
    invoke<void>("save_settings", { settings }),

  resetSettings: () => invoke<AppSettings>("reset_settings"),

  setApiKey: (kind: SecretKeyKind, value: string) =>
    invoke<void>("set_api_key", { kind, value }),

  getApiKeyPresence: () => invoke<ApiKeyPresence>("get_api_key_presence"),

  testVirusTotalConnection: (apiKeyOverride?: string) =>
    invoke<string>("test_virustotal_connection", {
      apiKeyOverride: apiKeyOverride || null,
    }),

  checkAntigravityStatus: (verifyLive: boolean) =>
    invoke<ProviderStatusReport>("check_antigravity_status", { verifyLive }),

  launchAntigravityLogin: () => invoke<string>("launch_antigravity_login"),

  installAntigravityCli: () => invoke<string>("install_antigravity_cli"),

  logoutAntigravity: () => invoke<string>("logout_antigravity"),

  testAiProvider: (params: {
    provider: AiProviderKind;
    model?: string;
    apiKeyOverride?: string;
    customBaseUrl?: string;
  }) =>
    invoke<ProviderStatusReport>("test_ai_provider", {
      provider: params.provider,
      model: params.model || null,
      apiKeyOverride: params.apiKeyOverride || null,
      customBaseUrl: params.customBaseUrl || null,
    }),

  listAnalysisTools: () => invoke<ExternalToolInfo[]>("list_analysis_tools"),

  exportReportJson: (analysisId: string, outputPath: string) =>
    invoke<string>("export_report_json", { analysisId, outputPath }),

  exportReportPdf: (analysisId: string, outputPath: string) =>
    invoke<string>("export_report_pdf_file", { analysisId, outputPath }),

  pickAnalysisFile: async (): Promise<string | null> => {
    const selected = await open({
      multiple: false,
      directory: false,
      title: "Statik analiz için dosya seçin (çalıştırılmaz)",
    });
    return typeof selected === "string" ? selected : null;
  },

  pickAnalysisFolder: async (): Promise<string | null> => {
    const selected = await open({
      multiple: false,
      directory: true,
      title: "Statik analiz için klasör / proje dizini seçin (çalıştırılmaz)",
    });
    return typeof selected === "string" ? selected : null;
  },

  pickSavePath: async (defaultName: string, ext: "pdf" | "json"): Promise<string | null> => {
    const selected = await save({
      defaultPath: defaultName,
      filters: [
        {
          name: ext === "pdf" ? "PDF Report" : "JSON Report",
          extensions: [ext],
        },
      ],
    });
    return selected ?? null;
  },

  onProgress: (cb: (ev: AnalysisProgressEvent) => void): Promise<UnlistenFn> =>
    listen<AnalysisProgressEvent>("analysis://progress", (e) => cb(e.payload)),

  onLog: (cb: (ev: AnalysisLogEvent) => void): Promise<UnlistenFn> =>
    listen<AnalysisLogEvent>("analysis://log", (e) => cb(e.payload)),

  onCompleted: (cb: (report: AnalysisReport) => void): Promise<UnlistenFn> =>
    listen<AnalysisReport>("analysis://completed", (e) => cb(e.payload)),

  onFailed: (
    cb: (payload: { analysisId: string; error: string }) => void
  ): Promise<UnlistenFn> =>
    listen<{ analysisId: string; error: string }>("analysis://failed", (e) =>
      cb(e.payload)
    ),

  windowMinimize: () => getCurrentWindow().minimize(),
  windowToggleMaximize: () => getCurrentWindow().toggleMaximize(),
  windowClose: () => getCurrentWindow().close(),
};
