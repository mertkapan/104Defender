import React, { useMemo, useState } from "react";
import { FileText, FolderOpen, Link2, Search, Trash2 } from "lucide-react";
import { getTranslations, localeTags, type Language } from "../i18n/translations";
import { localizeText } from "../i18n/inline";
import type { HistoryRecord } from "../types/defender";
import { riskDisplay, verdictDisplay } from "../utils/format";

interface HistoryProps {
  language: Language;
  records: HistoryRecord[];
  onRefresh: (query?: string) => void;
  onOpenReport: (analysisId: string) => void;
  onDeleteItem: (analysisId: string) => void;
  onClearAll: () => void;
}

type VerdictFilter = "all" | "safe" | "suspicious" | "malicious";
type TypeFilter = "all" | "file" | "folder" | "url";

export const History: React.FC<HistoryProps> = ({
  language,
  records,
  onOpenReport,
  onDeleteItem,
  onClearAll,
}) => {
  const t = getTranslations(language).history;
  const [search, setSearch] = useState("");
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>("all");
  const [typeFilter, setTypeFilter] = useState<TypeFilter>("all");
  const [confirmClear, setConfirmClear] = useState(false);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return records.filter((rec) => {
      if (typeFilter !== "all" && rec.targetKind !== typeFilter) return false;
      if (verdictFilter === "safe" && rec.verdict !== "NO_THREAT_DETECTED") return false;
      if (
        verdictFilter === "suspicious" &&
        rec.verdict !== "SUSPICIOUS" &&
        rec.verdict !== "POSSIBLE_FALSE_POSITIVE" &&
        rec.verdict !== "INCONCLUSIVE"
      )
        return false;
      if (verdictFilter === "malicious" && rec.verdict !== "MALICIOUS") return false;

      if (q) {
        const hay = `${rec.displayName} ${rec.sha256 ?? ""} ${rec.targetUrl ?? ""} ${
          rec.threatType
        }`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [records, search, verdictFilter, typeFilter]);

  return (
    <div className="max-w-[1040px] mx-auto space-y-5 pb-10">
      <h1 className="text-[24px] font-semibold text-[#ECECF1] tracking-tight">{t.title}</h1>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 flex-1 min-w-[260px] max-w-sm px-3.5 py-2 rounded-lg bg-[#14151C] border border-[#252630] focus-within:border-[#8046F3]/70">
          <Search className="w-4 h-4 text-[#9295A3] shrink-0" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t.searchPlaceholder}
            className="w-full bg-transparent text-[13px] text-[#ECECF1] placeholder-[#9295A3]/70 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {(["all", "safe", "suspicious", "malicious"] as VerdictFilter[]).map((vf) => (
            <button
              key={vf}
              type="button"
              onClick={() => setVerdictFilter(vf)}
              className={`px-3 py-1.5 rounded-lg text-[12.5px] font-medium border transition-colors cursor-pointer ${
                verdictFilter === vf
                  ? "bg-[#8046F3] border-[#8046F3] text-white"
                  : "bg-[#14151C] border-[#252630] text-[#9295A3] hover:text-[#ECECF1]"
              }`}
            >
              {vf === "all"
                ? localizeText(language, "All", "Tümü")
                : vf === "safe"
                ? localizeText(language, "Safe", "Temiz")
                : vf === "suspicious"
                ? localizeText(language, "Suspicious", "Şüpheli")
                : localizeText(language, "Malicious", "Zararlı")}
            </button>
          ))}

          <div className="h-5 w-px bg-[#252630] mx-1" />

          {(["file", "folder", "url"] as TypeFilter[]).map((tf) => (
            <button
              key={tf}
              type="button"
              onClick={() => setTypeFilter((prev) => (prev === tf ? "all" : tf))}
              className={`px-3 py-1.5 rounded-lg text-[12.5px] font-medium border transition-colors cursor-pointer ${
                typeFilter === tf
                  ? "bg-[#8046F3]/25 border-[#8046F3]/60 text-[#A78BFA]"
                  : "bg-[#14151C] border-[#252630] text-[#9295A3] hover:text-[#ECECF1]"
              }`}
            >
              {tf === "file"
                ? localizeText(language, "File", "Dosya")
                : tf === "folder"
                ? localizeText(language, "Folder", "Klasör")
                : "URL"}
            </button>
          ))}

          {!confirmClear ? (
            <button
              type="button"
              disabled={records.length === 0}
              onClick={() => setConfirmClear(true)}
              className="ml-2 flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#14151C] hover:bg-[#1C1D26] border border-[#252630] text-[12.5px] text-[#ECECF1] disabled:opacity-40 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5 text-[#9295A3]" />
              {t.clearHistory}
            </button>
          ) : (
            <div className="ml-2 flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => {
                  onClearAll();
                  setConfirmClear(false);
                }}
                className="px-3 py-1.5 rounded-lg bg-[#EF4444] text-white text-[12px] font-medium cursor-pointer"
              >
                {localizeText(language, "Confirm", "Onayla")}
              </button>
              <button
                type="button"
                onClick={() => setConfirmClear(false)}
                className="px-2.5 py-1.5 rounded-lg bg-[#1C1D26] text-[12px] text-[#9295A3] cursor-pointer"
              >
                {localizeText(language, "Cancel", "İptal")}
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Table */}
      <div className="rounded-xl bg-[#14151C] border border-[#252630] overflow-hidden">
        {filtered.length === 0 ? (
          <div className="py-16 text-center text-[13.5px] text-[#9295A3]">{t.empty}</div>
        ) : (
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#252630] text-[12px] font-medium text-[#9295A3] bg-[#101116]/60">
                <th className="py-3 px-4">{t.columns.fileName}</th>
                <th className="py-3 px-4">{t.columns.date}</th>
                <th className="py-3 px-4">{t.columns.threatType}</th>
                <th className="py-3 px-4">{t.columns.riskLevel}</th>
                <th className="py-3 px-4">{t.columns.vtResult}</th>
                <th className="py-3 px-4 text-right">{t.columns.action}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#252630]/80 text-[13px]">
              {filtered.map((rec) => {
                const v = verdictDisplay(rec.verdict, language);
                const r = riskDisplay(rec.riskLevel, language);
                return (
                  <tr
                    key={rec.analysisId}
                    className="hover:bg-[#1C1D26]/60 transition-colors"
                  >
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2.5 max-w-[280px]">
                        {rec.targetKind === "url" ? (
                          <Link2 className="w-4 h-4 text-[#A78BFA] shrink-0" />
                        ) : rec.targetKind === "folder" ? (
                          <FolderOpen className="w-4 h-4 text-[#A78BFA] shrink-0" />
                        ) : (
                          <FileText className="w-4 h-4 text-[#9295A3] shrink-0" />
                        )}
                        <div className="min-w-0">
                          <div className="truncate font-medium text-[#ECECF1]">
                            {rec.displayName}
                          </div>
                          <div className="text-[11px] text-[#9295A3] truncate">
                            {rec.fileType}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="py-3 px-4 text-[#9295A3] whitespace-nowrap">
                      {new Date(rec.createdAt).toLocaleString(localeTags[language])}
                    </td>
                    <td className="py-3 px-4 text-[#ECECF1]/90">{rec.threatType}</td>
                    <td className="py-3 px-4">
                      <span
                        className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full border text-[12px] font-medium ${v.pillBg}`}
                      >
                        <span className={`w-1.5 h-1.5 rounded-full ${v.dot}`} />
                        {v.label} ({r.label})
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-[12.5px] text-[#ECECF1]">
                      {rec.vtDetections != null && rec.vtTotal != null
                        ? `${rec.vtDetections} / ${rec.vtTotal}`
                        : "—"}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onOpenReport(rec.analysisId)}
                          className="px-3 py-1 rounded-md bg-[#1C1D26] hover:bg-[#252630] border border-[#252630] text-[12px] text-[#ECECF1] cursor-pointer"
                        >
                          {t.viewReport}
                        </button>
                        <button
                          type="button"
                          onClick={() => onDeleteItem(rec.analysisId)}
                          className="p-1.5 rounded-md hover:bg-[#EF4444]/15 text-[#9295A3] hover:text-[#EF4444] cursor-pointer"
                          title="Delete record"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      <div className="text-[12px] text-[#9295A3]">
        Showing {filtered.length} of {records.length} stored local analyses (sample binaries are never stored).
      </div>
    </div>
  );
};
