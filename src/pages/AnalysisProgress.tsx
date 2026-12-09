import React, { useEffect, useState } from "react";
import {
  AlertCircle,
  Check,
  ChevronDown,
  ChevronUp,
  FileText,
  Loader2,
  MinusCircle,
  ShieldCheck,
} from "lucide-react";
import { getTranslations, type Language } from "../i18n/translations";
import { localizeText } from "../i18n/inline";
import type {
  AnalysisLogEvent,
  AnalysisProgressEvent,
  AnalysisStageId,
  StageStatus,
} from "../types/defender";
import { formatBytes, formatElapsed } from "../utils/format";

interface AnalysisProgressProps {
  language: Language;
  progress: AnalysisProgressEvent;
  logs: AnalysisLogEvent[];
  onCancel: () => void;
}

const ORDERED_STAGES: AnalysisStageId[] = [
  "file_identification",
  "static_analysis",
  "threat_intelligence",
  "behavior_analysis",
  "evidence_correlation",
  "ai_investigation",
  "report_generation",
];

export const AnalysisProgress: React.FC<AnalysisProgressProps> = ({
  language,
  progress,
  logs,
  onCancel,
}) => {
  const t = getTranslations(language).progress;
  const [logsExpanded, setLogsExpanded] = useState(false);
  const [liveElapsedMs, setLiveElapsedMs] = useState(progress.elapsedMs);

  useEffect(() => {
    setLiveElapsedMs(progress.elapsedMs);
  }, [progress.elapsedMs]);

  useEffect(() => {
    if (progress.status !== "running") return;
    const timer = window.setInterval(() => {
      setLiveElapsedMs((prev) => prev + 1000);
    }, 1000);
    return () => window.clearInterval(timer);
  }, [progress.status]);

  const statusMap = new Map<AnalysisStageId, StageStatus>();
  for (const s of progress.stages) {
    statusMap.set(s.id, s.status);
  }

  const renderStageIcon = (st: StageStatus) => {
    switch (st) {
      case "completed":
        return (
          <div className="w-5 h-5 rounded-full bg-[#8046F3] flex items-center justify-center shrink-0">
            <Check className="w-3 h-3 text-white stroke-[2.5]" />
          </div>
        );
      case "running":
        return (
          <div className="w-5 h-5 rounded-full bg-[#8046F3]/25 border-2 border-[#A78BFA] flex items-center justify-center shrink-0">
            <div className="w-2 h-2 rounded-full bg-white animate-pulse" />
          </div>
        );
      case "skipped":
        return (
          <div className="w-5 h-5 rounded-full bg-[#1C1D26] border border-[#252630] flex items-center justify-center shrink-0">
            <MinusCircle className="w-3 h-3 text-[#9295A3]" />
          </div>
        );
      case "failed":
        return (
          <div className="w-5 h-5 rounded-full bg-[#EF4444]/20 border border-[#EF4444] flex items-center justify-center shrink-0">
            <AlertCircle className="w-3 h-3 text-[#EF4444]" />
          </div>
        );
      default:
        return (
          <div className="w-5 h-5 rounded-full bg-[#0C0D12] border border-[#383A47] shrink-0" />
        );
    }
  };

  return (
    <div className="max-w-[900px] mx-auto pt-2 pb-6 flex flex-col gap-6">
      {/* Top File Summary Card */}
      <div className="rounded-xl bg-[#14151C] border border-[#252630] px-5 py-4 flex items-center gap-4">
        <div className="w-10 h-10 rounded-lg bg-[#1C1D26] border border-[#252630] flex items-center justify-center shrink-0">
          <FileText className="w-5 h-5 text-[#9295A3]" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="text-[15px] font-semibold text-[#ECECF1] truncate">
            {progress.targetName}
          </div>
          <div className="text-[12.5px] text-[#9295A3] mt-0.5 flex flex-wrap items-center gap-x-2.5 gap-y-1 font-mono">
            {progress.targetSize > 0 && <span>{formatBytes(progress.targetSize)}</span>}
            {progress.targetSize > 0 && <span className="text-[#252630]">|</span>}
            <span>
              {t.elapsed}: {formatElapsed(liveElapsedMs)}
            </span>
            {progress.sha256 && (
              <>
                <span className="text-[#252630]">|</span>
                <span className="truncate">SHA-256: {progress.sha256}</span>
              </>
            )}
          </div>
        </div>
      </div>

      {/* Heading & Real Progress Bar */}
      <div>
        <h1 className="text-[22px] font-semibold text-[#ECECF1] tracking-tight mb-4">
          {t.title}
        </h1>
        <div className="flex items-center gap-4">
          <div className="flex-1 h-2.5 rounded-full bg-[#1C1D26] overflow-hidden">
            <div
              className="h-full rounded-full bg-gradient-to-r from-[#8046F3] to-[#A78BFA] transition-all duration-300"
              style={{ width: `${Math.min(100, Math.max(0, progress.progressPct))}%` }}
            />
          </div>
          <span className="text-[18px] font-semibold text-[#ECECF1] tabular-nums w-12 text-right">
            {progress.progressPct}%
          </span>
        </div>

        <div className="mt-3 flex items-center gap-2.5 text-[14px]">
          <Loader2 className="w-4 h-4 text-[#A78BFA] animate-spin shrink-0" />
          <span className="text-[#9295A3]">{t.currentStep}:</span>
          <span className="font-semibold text-[#ECECF1]">
            {t.stages[progress.currentStage] ?? progress.currentStageLabel}
          </span>
        </div>
      </div>

      {/* Stage Timeline */}
      <div className="relative pl-1 space-y-1">
        {ORDERED_STAGES.map((stageId, idx) => {
          const st = statusMap.get(stageId) ?? "pending";
          const isRunning = st === "running";
          const stageMsg = progress.stages.find((s) => s.id === stageId)?.message;
          return (
            <div key={stageId} className="relative flex items-center gap-3.5">
              {idx < ORDERED_STAGES.length - 1 && (
                <div
                  className={`absolute left-[9.5px] top-6 w-[1.5px] h-5 ${
                    st === "completed" ? "bg-[#8046F3]/70" : "bg-[#252630]"
                  }`}
                />
              )}
              <div
                className={`w-full flex items-center justify-between gap-3 px-2.5 py-2 rounded-lg transition-colors ${
                  isRunning ? "bg-[#8046F3]/15 border border-[#8046F3]/30" : ""
                }`}
              >
                <div className="flex items-center gap-3">
                  {renderStageIcon(st)}
                  <span
                    className={`text-[13.5px] ${
                      isRunning
                        ? "font-medium text-white"
                        : st === "completed"
                        ? "text-[#ECECF1]"
                        : "text-[#9295A3]"
                    }`}
                  >
                    {t.stages[stageId]}
                  </span>
                </div>
                {stageMsg && (
                  <span className="text-[11.5px] text-[#9295A3] truncate max-w-xs">
                    {stageMsg}
                  </span>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Background note */}
      <div className="flex items-center gap-2.5 text-[12.5px] text-[#9295A3]">
        <ShieldCheck className="w-4 h-4 text-[#9295A3] shrink-0" />
        <span>{t.backgroundNote}</span>
      </div>

      {/* Live Analysis Log + Cancel */}
      <div className="flex items-start gap-3">
        <div className="flex-1 rounded-lg bg-[#14151C] border border-[#252630] overflow-hidden">
          <button
            type="button"
            onClick={() => setLogsExpanded((prev) => !prev)}
            className="w-full px-4 py-2.5 flex items-center justify-between text-left hover:bg-[#1C1D26]/60 transition-colors cursor-pointer"
          >
            <div className="flex items-center gap-2.5 text-[13px]">
              {logsExpanded ? (
                <ChevronUp className="w-4 h-4 text-[#9295A3]" />
              ) : (
                <ChevronDown className="w-4 h-4 text-[#9295A3]" />
              )}
              <span className="font-medium text-[#ECECF1]">{t.liveLog}</span>
              <span className="text-[#252630]">|</span>
              <span className="text-[#9295A3] text-[12px]">
                {logs.length > 0
                  ? `${logs.length} ${localizeText(language, "events", "kayıt")}`
                  : t.technicalHidden}
              </span>
            </div>
          </button>

          {logsExpanded && (
            <div className="border-t border-[#252630] px-4 py-3 max-h-48 overflow-y-auto font-mono text-[12px] space-y-1 bg-[#0C0D12]/80 selectable">
              {logs.map((entry, idx) => {
                const lvlCls =
                  entry.level === "OK"
                    ? "text-[#22C55E]"
                    : entry.level === "WARN"
                    ? "text-[#F59E0B]"
                    : entry.level === "ERROR"
                    ? "text-[#EF4444]"
                    : "text-[#A78BFA]";
                return (
                  <div key={idx} className="flex items-start gap-2">
                    <span className={`${lvlCls} shrink-0`}>[{entry.level}]</span>
                    <span className="text-[#ECECF1]/90 break-all">{entry.message}</span>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <button
          type="button"
          onClick={onCancel}
          className="px-5 py-2.5 rounded-lg bg-[#14151C] hover:bg-[#1C1D26] border border-[#252630] text-[13px] font-medium text-[#ECECF1] transition-colors shrink-0 cursor-pointer"
        >
          {t.cancel}
        </button>
      </div>
    </div>
  );
};
