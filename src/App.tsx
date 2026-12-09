import React, { useEffect, useRef, useState } from "react";
import { isTauri } from "@tauri-apps/api/core";
import { AppShell, type NavTab } from "./layouts/AppShell";
import { NewAnalysis } from "./pages/NewAnalysis";
import { AnalysisProgress } from "./pages/AnalysisProgress";
import { AnalysisReport } from "./pages/AnalysisReport";
import { History } from "./pages/History";
import { Settings } from "./pages/Settings";
import { api } from "./services/tauri";
import { getTranslations } from "./i18n/translations";
import type {
  AnalysisLogEvent,
  AnalysisProgressEvent,
  AnalysisReport as ReportModel,
  AppSettings,
  HistoryRecord,
} from "./types/defender";

type ViewState =
  | { kind: "home" }
  | { kind: "progress"; progress: AnalysisProgressEvent; logs: AnalysisLogEvent[] }
  | { kind: "report"; report: ReportModel }
  | { kind: "history" }
  | { kind: "settings" };

type PendingTerminalEvent =
  | { kind: "completed"; report: ReportModel }
  | { kind: "failed"; error: string };

const DEFAULT_SETTINGS: AppSettings = {
  language: "tr",
  activeAiProvider: "antigravity_cli",
  antigravityModel: "gemini-4-hydrogen-high",
  openaiModel: "gpt-6.2-sol",
  anthropicModel: "claude-sonnet-5-5",
  geminiModel: "gemini-4-hydrogen",
  openrouterModel: "openrouter/auto",
  deepseekModel: "deepseek-v4-pro",
  customApiBaseUrl: "",
  customApiModel: "",
  keepHistoryLocally: true,
  historyRetentionDays: 30,
  deepAnalysisDefault: true,
  autoGenerateReport: true,
  allowBackgroundProcessing: true,
  virustotalCacheHours: 24,
  dataSharing: {
    sendFileIdentity: true,
    sendStaticFindings: true,
    sendVirustotalSummary: true,
    sendRedactedStrings: true,
  },
  toolPaths: {},
};

export const App: React.FC = () => {
  const [view, setView] = useState<ViewState>({ kind: "home" });
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [history, setHistory] = useState<HistoryRecord[]>([]);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const activeAnalysisId = useRef<string | null>(null);
  const pendingTerminalEvents = useRef(new Map<string, PendingTerminalEvent>());

  const rememberEarlyTerminalEvent = (analysisId: string, event: PendingTerminalEvent) => {
    if (activeAnalysisId.current !== null) return;
    const pending = pendingTerminalEvents.current;
    pending.set(analysisId, event);
    while (pending.size > 8) {
      const oldestId = pending.keys().next().value;
      if (oldestId === undefined) break;
      pending.delete(oldestId);
    }
  };

  const refreshHistory = async () => {
    try {
      const list = await api.listHistory();
      setHistory(list);
    } catch {
      setErrorBanner(getTranslations(settings.language).history.loadFailed);
    }
  };

  useEffect(() => {
    document.documentElement.lang = settings.language;
    document.documentElement.dir = settings.language === "ar" ? "rtl" : "ltr";
  }, [settings.language]);

  useEffect(() => {
    void api
      .getSettings()
      .then(setSettings)
      .catch(() => {});
    void refreshHistory();
  }, []);

  useEffect(() => {
    if (!isTauri()) return;
    let unProgress: (() => void) | undefined;
    let unLog: (() => void) | undefined;
    let unDone: (() => void) | undefined;
    let unFail: (() => void) | undefined;

    api.onProgress((ev) => {
      setView((prev) => {
        if (prev.kind !== "progress" || prev.progress.analysisId !== ev.analysisId) {
          return prev;
        }
        return { kind: "progress", progress: ev, logs: prev.logs };
      });
    }).then((u) => (unProgress = u));

    api.onLog((ev) => {
      setView((prev) => {
        if (prev.kind !== "progress" || prev.progress.analysisId !== ev.analysisId) {
          return prev;
        }
        return { kind: "progress", progress: prev.progress, logs: [...prev.logs, ev] };
      });
    }).then((u) => (unLog = u));

    api.onCompleted((report) => {
      void refreshHistory();
      if (activeAnalysisId.current === report.analysisId) {
        activeAnalysisId.current = null;
        setView({ kind: "report", report });
      } else {
        rememberEarlyTerminalEvent(report.analysisId, { kind: "completed", report });
      }
    }).then((u) => (unDone = u));

    api.onFailed(({ analysisId, error }) => {
      if (activeAnalysisId.current === analysisId) {
        activeAnalysisId.current = null;
        setErrorBanner(error);
        setView({ kind: "home" });
      } else {
        rememberEarlyTerminalEvent(analysisId, { kind: "failed", error });
      }
    }).then((u) => (unFail = u));

    return () => {
      unProgress?.();
      unLog?.();
      unDone?.();
      unFail?.();
    };
  }, []);

  const activeTab: NavTab =
    view.kind === "history"
      ? "history"
      : view.kind === "settings"
      ? "settings"
      : "new";

  const handleSelectTab = (tab: NavTab) => {
    activeAnalysisId.current = null;
    setErrorBanner(null);
    if (tab === "new") {
      setView({ kind: "home" });
    } else if (tab === "history") {
      void refreshHistory();
      setView({ kind: "history" });
    } else {
      setView({ kind: "settings" });
    }
  };

  const handleAnalysisStarted = (
    analysisId: string,
    targetName: string,
    targetSize: number
  ) => {
    activeAnalysisId.current = analysisId;
    setErrorBanner(null);
    const pendingTerminal = pendingTerminalEvents.current.get(analysisId);
    pendingTerminalEvents.current.delete(analysisId);
    if (pendingTerminal) {
      activeAnalysisId.current = null;
      if (pendingTerminal.kind === "completed") {
        void refreshHistory();
        setView({ kind: "report", report: pendingTerminal.report });
      } else {
        setErrorBanner(pendingTerminal.error);
        setView({ kind: "home" });
      }
      return;
    }
    setView({
      kind: "progress",
      progress: {
        analysisId,
        targetName,
        targetSize,
        sha256: null,
        progressPct: 2,
        currentStage: "file_identification",
        currentStageLabel: "File Identification",
        stages: [
          { id: "file_identification", status: "running" },
          { id: "static_analysis", status: "pending" },
          { id: "threat_intelligence", status: "pending" },
          { id: "behavior_analysis", status: "pending" },
          { id: "evidence_correlation", status: "pending" },
          { id: "ai_investigation", status: "pending" },
          { id: "report_generation", status: "pending" },
        ],
        status: "running",
        elapsedMs: 0,
      },
      logs: [],
    });
  };

  const handleCancel = async () => {
    if (view.kind === "progress") {
      await api.cancelAnalysis(view.progress.analysisId);
    }
  };

  const handleOpenHistoryReport = async (analysisId: string) => {
    try {
      const report = await api.getReport(analysisId);
      if (report) {
        setView({ kind: "report", report });
      }
    } catch (e) {
      setErrorBanner(String(e));
    }
  };

  const handleDeleteHistory = async (analysisId: string) => {
    await api.deleteHistoryItem(analysisId);
    void refreshHistory();
  };

  const handleClearHistory = async () => {
    await api.clearHistory();
    void refreshHistory();
  };

  return (
    <AppShell
      activeTab={activeTab}
      onSelectTab={handleSelectTab}
      language={settings.language}
    >
      {errorBanner && (
        <div className="max-w-[900px] mx-auto mb-4 px-4 py-2.5 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/35 text-[13px] text-[#EF4444] flex items-center justify-between">
          <span>{errorBanner}</span>
          <button
            type="button"
            onClick={() => setErrorBanner(null)}
            className="text-xs underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {view.kind === "home" && (
        <NewAnalysis
          language={settings.language}
          onAnalysisStarted={handleAnalysisStarted}
        />
      )}

      {view.kind === "progress" && (
        <AnalysisProgress
          language={settings.language}
          progress={view.progress}
          logs={view.logs}
          onCancel={() => void handleCancel()}
        />
      )}

      {view.kind === "report" && (
        <AnalysisReport
          language={settings.language}
          report={view.report}
          onNewAnalysis={() => setView({ kind: "home" })}
        />
      )}

      {view.kind === "history" && (
        <History
          language={settings.language}
          records={history}
          onRefresh={() => void refreshHistory()}
          onOpenReport={(id) => void handleOpenHistoryReport(id)}
          onDeleteItem={(id) => void handleDeleteHistory(id)}
          onClearAll={() => void handleClearHistory()}
        />
      )}

      {view.kind === "settings" && (
        <Settings
          language={settings.language}
          settings={settings}
          onSettingsUpdated={setSettings}
        />
      )}
    </AppShell>
  );
};

export default App;
