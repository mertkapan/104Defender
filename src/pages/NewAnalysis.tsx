import React, { useEffect, useState } from "react";
import { isTauri } from "@tauri-apps/api/core";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { FileText, FolderOpen, Link2, Loader2, Lock, ShieldCheck, Upload, X } from "lucide-react";
import { api } from "../services/tauri";
import { getTranslations, type Language } from "../i18n/translations";
import type { FilePreviewInfo } from "../types/defender";
import { formatBytes } from "../utils/format";

interface NewAnalysisProps {
  language: Language;
  onAnalysisStarted: (analysisId: string, targetName: string, targetSize: number) => void;
}

export const NewAnalysis: React.FC<NewAnalysisProps> = ({
  language,
  onAnalysisStarted,
}) => {
  const t = getTranslations(language).home;

  const [selectedFile, setSelectedFile] = useState<FilePreviewInfo | null>(null);
  const [urlInput, setUrlInput] = useState("");
  const [archivePassword, setArchivePassword] = useState("");
  const [isDragging, setIsDragging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadFilePreview = async (filePath: string) => {
    setError(null);
    try {
      const info = await api.previewFile(filePath);
      setSelectedFile(info);
      setUrlInput("");
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    if (!isTauri()) return;
    let unlisten: (() => void) | undefined;
    getCurrentWebview()
      .onDragDropEvent((event) => {
        if (event.payload.type === "enter" || event.payload.type === "over") {
          setIsDragging(true);
        } else if (event.payload.type === "leave") {
          setIsDragging(false);
        } else if (event.payload.type === "drop") {
          setIsDragging(false);
          const paths = event.payload.paths;
          if (paths && paths.length > 0) {
            void loadFilePreview(paths[0]);
          }
        }
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});

    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  const handleBrowse = async () => {
    setError(null);
    try {
      const path = await api.pickAnalysisFile();
      if (path) {
        await loadFilePreview(path);
      }
    } catch (e) {
      setError(String(e));
    }
  };

  const handleBrowseFolder = async () => {
    setError(null);
    try {
      const path = await api.pickAnalysisFolder();
      if (path) {
        await loadFilePreview(path);
      }
    } catch (e) {
      setError(String(e));
    }
  };

  const isArchive =
    selectedFile &&
    !selectedFile.isDirectory &&
    ["zip", "7z", "rar", "iso", "cab", "tar", "gz"].includes(
      selectedFile.extension.toLowerCase()
    );

  const handleStart = async () => {
    setError(null);
    if (selectedFile) {
      setSubmitting(true);
      try {
        const id = selectedFile.isDirectory
          ? await api.startFolderAnalysis({ folderPath: selectedFile.path })
          : await api.startFileAnalysis({
              filePath: selectedFile.path,
              archivePassword: archivePassword.trim() || null,
            });
        onAnalysisStarted(id, selectedFile.name, selectedFile.size);
      } catch (e) {
        setError(String(e));
      } finally {
        setSubmitting(false);
      }
      return;
    }

    const trimmedUrl = urlInput.trim();
    if (trimmedUrl) {
      setSubmitting(true);
      try {
        const id = await api.startUrlAnalysis({ url: trimmedUrl });
        onAnalysisStarted(id, trimmedUrl, 0);
      } catch (e) {
        setError(String(e));
      } finally {
        setSubmitting(false);
      }
    }
  };

  const canStart = Boolean(selectedFile || urlInput.trim().length > 0) && !submitting;

  return (
    <div className="h-full flex flex-col items-center justify-center max-w-[660px] mx-auto">
      {/* Dropzone */}
      <div
        className={`relative overflow-hidden w-full rounded-xl border border-dashed transition-all duration-300 px-8 py-12 flex flex-col items-center justify-center text-center ${
          isDragging
            ? "border-[#A78BFA] bg-[#8046F3]/10 scale-[1.01] shadow-[0_0_36px_rgba(128,70,243,0.16)]"
            : "border-[#252630] bg-[#14151C]/50 hover:border-[#3A3B49]"
        }`}
      >
        {isDragging && <div aria-hidden="true" className="drop-scan-beam pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-[#C4B5FD] to-transparent" />}
        {!selectedFile ? (
          <>
            <div className={`mb-4 grid h-14 w-14 place-items-center rounded-2xl border transition-all duration-300 ${isDragging ? "border-[#8046F3]/60 bg-[#8046F3]/15 text-[#C4B5FD]" : "border-[#252630] bg-[#101116] text-[#9295A3]"}`}>
              {isDragging ? <Upload className="w-6 h-6 drop-upload-bounce" /> : <FileText className="w-6 h-6 stroke-[1.5]" />}
            </div>
            <h1 className="text-[22px] font-semibold text-[#ECECF1] tracking-tight mb-5">
              {isDragging ? t.dropActive : t.dragDropTitle}
            </h1>
            <div className="flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                onClick={() => void handleBrowse()}
                className="inline-flex items-center gap-2 px-5 py-2 rounded-lg bg-[#14151C] hover:bg-[#1C1D26] border border-[#252630] text-[13.5px] font-medium text-[#ECECF1] transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#A78BFA]"
              >
                <FileText className="w-4 h-4 text-[#A78BFA]" />
                {t.browseFiles}
              </button>
              <button
                type="button"
                onClick={() => void handleBrowseFolder()}
                className="inline-flex items-center gap-2 px-5 py-2 rounded-lg bg-[#14151C] hover:bg-[#1C1D26] border border-[#252630] text-[13.5px] font-medium text-[#ECECF1] transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#A78BFA]"
              >
                <FolderOpen className="w-4 h-4 text-[#A78BFA]" />
                {t.browseFolder}
              </button>
            </div>
          </>
        ) : (
          <div className="w-full max-w-md space-y-4 file-selection-enter">
            <div className="flex items-center justify-between gap-3 p-3.5 rounded-lg bg-[#101116] border border-[#252630] text-left">
              <div className="flex items-center gap-3 min-w-0">
                <div className="w-9 h-9 rounded-lg bg-[#8046F3]/15 border border-[#8046F3]/30 flex items-center justify-center shrink-0">
                  {selectedFile.isDirectory ? (
                    <FolderOpen className="w-4 h-4 text-[#A78BFA]" />
                  ) : (
                    <FileText className="w-4 h-4 text-[#A78BFA]" />
                  )}
                </div>
                <div className="min-w-0">
                  <div className="text-[13.5px] font-medium text-[#ECECF1] truncate">
                    {selectedFile.name}
                  </div>
                  <div className="text-[12px] text-[#9295A3]">
                    {selectedFile.isDirectory && selectedFile.itemCount != null
                      ? `${selectedFile.itemCount} ${t.itemsLabel} • `
                      : ""}
                    {formatBytes(selectedFile.size)} • {selectedFile.detectedType}
                  </div>
                </div>
              </div>
              <button
                type="button"
                aria-label={t.clearSelection}
                onClick={() => {
                  setSelectedFile(null);
                  setArchivePassword("");
                }}
                className="p-1.5 rounded hover:bg-[#1C1D26] text-[#9295A3] hover:text-[#ECECF1] cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#A78BFA]"
                title={t.clearSelection}
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {isArchive && (
              <div className="flex items-center gap-2.5 px-3 py-2 rounded-lg bg-[#101116] border border-[#252630]">
                <Lock className="w-4 h-4 text-[#9295A3] shrink-0" />
                <input
                  type="password"
                  aria-label={t.archivePasswordPlaceholder}
                  value={archivePassword}
                  onChange={(e) => setArchivePassword(e.target.value)}
                  placeholder={t.archivePasswordPlaceholder}
                  className="w-full bg-transparent text-[13px] text-[#ECECF1] placeholder-[#9295A3]/60 focus:outline-none"
                />
              </div>
            )}
          </div>
        )}
      </div>

      {/* URL Input */}
      <div className="w-full mt-5 flex items-center gap-3 px-4 py-3 rounded-lg bg-[#14151C] border border-[#252630] focus-within:border-[#8046F3]/70 transition-colors">
        <Link2 className="w-4 h-4 text-[#9295A3] shrink-0" />
        <input
          type="text"
          aria-label={t.urlPlaceholder}
          value={urlInput}
          onChange={(e) => {
            setUrlInput(e.target.value);
            if (e.target.value.trim().length > 0 && selectedFile) {
              setSelectedFile(null);
            }
          }}
          placeholder={t.urlPlaceholder}
          className="w-full bg-transparent text-[13.5px] text-[#ECECF1] placeholder-[#9295A3]/70 focus:outline-none"
        />
      </div>

      <div className="w-full mt-2 flex items-start gap-2 text-[11.5px] leading-relaxed text-[#9295A3]">
        <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#A78BFA]" />
        <span>{t.urlSafetyNote}</span>
      </div>

      {error && (
        <div className="w-full mt-3 px-3.5 py-2.5 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 text-[12.5px] text-[#EF4444]">
          {error}
        </div>
      )}

      {/* Primary Action */}
      <button
        type="button"
        disabled={!canStart}
        aria-busy={submitting}
        onClick={() => void handleStart()}
        className={`mt-6 px-12 py-3 rounded-lg text-[14px] font-medium transition-all ${
          canStart
            ? "bg-[#8046F3] hover:bg-[#7038E0] hover:-translate-y-0.5 text-white cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C4B5FD] focus-visible:ring-offset-2 focus-visible:ring-offset-[#0C0D12]"
            : "bg-[#8046F3]/35 text-white/50 cursor-not-allowed"
        }`}
      >
        {submitting && <Loader2 className="mr-2 inline h-4 w-4 animate-spin" />}
        {submitting ? t.startingAnalysis : t.startAnalysis}
      </button>

      {/* Non-execution guarantee */}
      <div className="mt-5 flex items-center gap-2 text-[12.5px] text-[#9295A3]">
        <ShieldCheck className="w-4 h-4 text-[#9295A3]" />
        <span>{t.nonExecutionNote}</span>
      </div>
    </div>
  );
};
