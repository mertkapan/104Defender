import React, { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Code2,
  Copy,
  Database,
  FileCode2,
  FileDown,
  FileText,
  FolderOpen,
  Globe,
  Layers,
  Lightbulb,
  Link2,
  Plus,
  Shield,
  ShieldAlert,
  Sparkles,
  Table2,
  Terminal,
  X,
} from "lucide-react";
import { api } from "../services/tauri";
import { getTranslations, localeTags, type Language } from "../i18n/translations";
import { localizeText } from "../i18n/inline";
import type { AnalysisReport as ReportModel } from "../types/defender";
import { formatBytes, riskDisplay, verdictDisplay } from "../utils/format";

interface AnalysisReportProps {
  language: Language;
  report: ReportModel;
  onNewAnalysis: () => void;
}

const signatureStatusLabel = (status: string | undefined, language: Language, fallback: string) => {
  if (!status) return fallback;
  if (language === "en") return status;
  const labels: Record<string, string> = {
    "Valid Authenticode signature": "Geçerli Authenticode imzası",
    "File is not digitally signed": "Dosya dijital olarak imzalanmamış",
    "File does not contain a verifiable Authenticode signature": "Dosyada doğrulanabilir Authenticode imzası yok",
    "Signature explicitly distrusted by system policy": "İmza sistem ilkesi tarafından açıkça güvenilmez sayılıyor",
    "Signature is present but subject is not trusted": "İmza mevcut ancak imza sahibi güvenilir değil",
    "Signature blocked by cryptographic security settings": "İmza, kriptografik güvenlik ayarları nedeniyle engellendi",
    "Authenticode verification is only available on Windows": "Authenticode doğrulaması yalnızca Windows'ta kullanılabilir",
  };
  return labels[status] ?? status;
};

const severityStatusLabel = (severity: string, language: Language) => {
  const value = severity.toLowerCase();
  const turkish: Record<string, string> = {
    critical: "Kritik",
    high: "Yüksek",
    medium: "Orta",
    low: "Düşük",
  };
  return localizeText(language, value, turkish[value] ?? severity);
};

export const AnalysisReport: React.FC<AnalysisReportProps> = ({
  language,
  report,
  onNewAnalysis,
}) => {
  const t = getTranslations(language).report;
  const [openSections, setOpenSections] = useState<Record<string, boolean>>({
    executive: true,
    fileInfo: Boolean(report.archiveInspection),
    codeInspection: true,
    folderContents: true,
    behavior: true,
    falsePositive: true,
    recommendations: true,
  });
  const [showTechModal, setShowTechModal] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const notify = (msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast(null), 3200);
  };

  const toggle = (key: string) => {
    setOpenSections((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const vInfo = verdictDisplay(report.verdict.category, language);
  const rInfo = riskDisplay(report.verdict.riskLevel, language);

  const targetTitle =
    report.fileIdentity?.fileName ??
    report.folderDetails?.folderName ??
    report.urlDetails?.sanitizedUrl ??
    report.analysisId;
  const targetType =
    report.fileIdentity?.detectedType ??
    (report.targetKind === "folder"
      ? localizeText(
          language,
          `Folder (${report.folderDetails?.filesScanned ?? 0} files)`,
          `Klasör / Proje (${report.folderDetails?.filesScanned ?? 0} dosya)`,
        )
      : report.targetKind === "url"
      ? localizeText(language, "URL (Passive Inspection)", "URL (Pasif İtibar Kontrolü)")
      : t.artifact);

  const vtDetText = (() => {
    if (report.virustotal?.found) {
      const det = report.virustotal.maliciousCount + report.virustotal.suspiciousCount;
      return `${det} / ${report.virustotal.totalEngines}`;
    }
    if (
      report.urlDetails?.virustotalDetections != null &&
      report.urlDetails?.virustotalTotal != null
    ) {
      return `${report.urlDetails.virustotalDetections} / ${report.urlDetails.virustotalTotal}`;
    }
    return t.notAvailable;
  })();

  const handleExportPdf = async () => {
    try {
      const safeBase = targetTitle.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 40);
      const outPath = await api.pickSavePath(`${safeBase}_104Defender.pdf`, "pdf");
      if (!outPath) return;
      await api.exportReportPdf(report.analysisId, outPath);
      notify(localizeText(language, "PDF report exported", "PDF raporu kaydedildi"));
    } catch (e) {
      notify(String(e));
    }
  };

  const handleExportJson = async () => {
    try {
      const safeBase = targetTitle.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 40);
      const outPath = await api.pickSavePath(`${safeBase}_104Defender.json`, "json");
      if (!outPath) return;
      await api.exportReportJson(report.analysisId, outPath);
      notify(localizeText(language, "JSON report exported", "JSON raporu kaydedildi"));
    } catch (e) {
      notify(String(e));
    }
  };

  const handleCopySummary = async () => {
    const summaryText = [
      `104Defender Report — ${targetTitle}`,
      `Verdict: ${vInfo.label} | Risk: ${rInfo.label} (${report.verdict.riskScore}/100) | Confidence: ${report.verdict.verdictConfidencePct}% | Coverage: ${report.verdict.analysisCoveragePct}%`,
      report.fileIdentity ? `SHA-256: ${report.fileIdentity.sha256}` : "",
      `VirusTotal: ${vtDetText}`,
      "",
      report.executiveSummary,
    ]
      .filter(Boolean)
      .join("\n");
    await navigator.clipboard.writeText(summaryText);
    notify(localizeText(language, "Summary copied to clipboard", "Özet panoya kopyalandı"));
  };

  const sections: {
    key: string;
    icon: React.ReactNode;
    title: string;
    preview: React.ReactNode;
    body: React.ReactNode;
  }[] = [
    {
      key: "executive",
      icon: <FileText className="w-4 h-4 text-[#9295A3]" />,
      title: t.sections.executiveSummary,
      preview: (
        <span className="text-[#ECECF1]/85 truncate">{report.executiveSummary}</span>
      ),
      body: (
        <div className="space-y-3 text-[13.5px] leading-relaxed text-[#ECECF1]/90 selectable">
          <p>{report.executiveSummary}</p>
          {report.aiInvestigation?.whatIsThisFile && (
            <p className="text-[#9295A3]">{report.aiInvestigation.whatIsThisFile}</p>
          )}
          {report.verdict.rationale.length > 0 && (
            <ul className="list-disc pl-5 space-y-1 text-[13px] text-[#9295A3]">
              {report.verdict.rationale.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          )}
        </div>
      ),
    },
    {
      key: "fileInfo",
      icon: <FileCode2 className="w-4 h-4 text-[#9295A3]" />,
      title: t.sections.fileInfo,
      preview: (
        <span className="text-[#9295A3] truncate">
          {report.fileIdentity
            ? `${report.fileIdentity.detectedType} • Entropy ${report.fileIdentity.entropy.toFixed(2)} • ${
                signatureStatusLabel(report.signatureInfo?.verificationStatus, language, t.noSignatureCheck)
              }`
            : report.urlDetails?.sanitizedUrl ?? t.metadata}
        </span>
      ),
      body: report.fileIdentity ? (
        <div className="space-y-4 text-[13px] selectable">
          <div className="grid grid-cols-2 gap-3 font-mono text-[12px]">
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630]">
              <div className="text-[#9295A3] mb-1">SHA-256</div>
              <div className="break-all text-[#ECECF1]">{report.fileIdentity.sha256}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630]">
              <div className="text-[#9295A3] mb-1">SHA-1 / MD5</div>
              <div className="break-all text-[#ECECF1]">{report.fileIdentity.sha1}</div>
              <div className="break-all text-[#9295A3] mt-0.5">{report.fileIdentity.md5}</div>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3 text-[12.5px]">
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630]">
              <div className="text-[#9295A3]">{t.magicHeader}</div>
              <div className="font-mono mt-1">{report.fileIdentity.magicBytesHex}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630]">
              <div className="text-[#9295A3]">{t.shannonEntropy}</div>
              <div className="mt-1">{report.fileIdentity.entropy.toFixed(3)} / 8.0</div>
            </div>
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630]">
              <div className="text-[#9295A3]">{t.digitalSignature}</div>
              <div className="mt-1">
                {signatureStatusLabel(report.signatureInfo?.verificationStatus, language, t.notApplicable)}
              </div>
            </div>
          </div>

          {report.peMetadata && (
            <div className="space-y-2">
              <div className="text-[12.5px] font-medium text-[#ECECF1]">
                {localizeText(language, "PE Structure", "PE Yapısı")} ({report.peMetadata.machine} •{" "}
                {report.peMetadata.subsystem})
              </div>
              <div className="overflow-x-auto rounded-lg border border-[#252630]">
                <table className="w-full text-left text-[12px]">
                  <thead className="bg-[#0C0D12] text-[#9295A3]">
                    <tr>
                      <th className="px-3 py-2">{localizeText(language, "Section", "Bölüm")}</th>
                      <th className="px-3 py-2">{localizeText(language, "Virtual Addr", "Sanal Adres")}</th>
                      <th className="px-3 py-2">{localizeText(language, "Raw Size", "Ham Boyut")}</th>
                      <th className="px-3 py-2">{localizeText(language, "Entropy", "Entropi")}</th>
                      <th className="px-3 py-2">{localizeText(language, "Flags", "Bayraklar")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#252630]">
                    {report.peMetadata.sections.map((s, i) => (
                      <tr key={i}>
                        <td className="px-3 py-1.5 font-mono">{s.name || "(unnamed)"}</td>
                        <td className="px-3 py-1.5 font-mono text-[#9295A3]">
                          {s.virtualAddress}
                        </td>
                        <td className="px-3 py-1.5 font-mono">{s.rawSize}</td>
                        <td className="px-3 py-1.5 font-mono">{s.entropy.toFixed(2)}</td>
                        <td className="px-3 py-1.5 text-[#9295A3]">
                          {s.characteristics.join(", ")}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {report.archiveInspection && (
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630] space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-medium text-[#ECECF1]">
                  {report.archiveInspection.format}{" "}
                  {localizeText(language, "Inspection", "Arşiv İncelemesi")} ({report.archiveInspection.entryCount}{" "}
                  {localizeText(language, "entries", "öğe")},{" "}
                  {formatBytes(report.archiveInspection.totalUncompressedBytes)}{" "}
                  {localizeText(language, "uncompressed", "açılmış")})
                </div>
                <span
                  className={`px-2.5 py-0.5 rounded text-[11px] font-medium ${
                    report.archiveInspection.decryptionStatus === "decrypted"
                      ? "bg-[#22C55E]/15 text-[#22C55E]"
                      : report.archiveInspection.decryptionStatus === "wrong_password" ||
                        report.archiveInspection.decryptionStatus === "password_required"
                      ? "bg-[#EF4444]/15 text-[#EF4444]"
                      : "bg-[#252630] text-[#9295A3]"
                  }`}
                >
                  {report.archiveInspection.decryptionStatus === "decrypted"
                    ? localizeText(
                        language,
                        `Decrypted (${report.archiveInspection.decryptedEntriesCount} files scanned)`,
                        `Şifresi Çözüldü (${report.archiveInspection.decryptedEntriesCount} dosya bellek içinde tarandı)`,
                      )
                    : report.archiveInspection.decryptionStatus === "wrong_password"
                    ? localizeText(language, "Wrong Password", "Hatalı Parola — Şifre Açılamadı")
                    : report.archiveInspection.decryptionStatus === "password_required"
                    ? localizeText(language, "Password Required", "Parola Gerekli — Kilitli Arşiv")
                    : localizeText(language, "Unencrypted", "Şifresiz Arşiv")}
                </span>
              </div>

              {report.archiveInspection.suspiciousEntries.length > 0 && (
                <div className="text-[#F59E0B] text-[12px]">
                  {localizeText(language, "Executable/flagged entries: ", "Çalıştırılabilir / işaretli öğeler: ")}
                  {report.archiveInspection.suspiciousEntries.slice(0, 10).join(", ")}
                </div>
              )}

              {report.archiveInspection.innerFindings &&
                report.archiveInspection.innerFindings.length > 0 && (
                  <div className="overflow-x-auto rounded border border-[#252630] max-h-56 overflow-y-auto">
                    <table className="w-full text-left text-[11.5px]">
                      <thead className="bg-[#14151C] text-[#9295A3]">
                        <tr>
                          <th className="px-2.5 py-1.5">{localizeText(language, "Entry", "Arşiv İçi Dosya")}</th>
                          <th className="px-2.5 py-1.5">{localizeText(language, "Type", "Tür")}</th>
                          <th className="px-2.5 py-1.5">YARA / Kod / VT</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#252630]">
                        {report.archiveInspection.innerFindings.map((inf, idx) => (
                          <tr key={idx}>
                            <td className="px-2.5 py-1.5 font-mono text-[#ECECF1] break-all">
                              {inf.entryName}
                            </td>
                            <td className="px-2.5 py-1.5 text-[#9295A3]">{inf.detectedType}</td>
                            <td className="px-2.5 py-1.5 text-[#ECECF1]/90">
                              {inf.yaraHits.length} YARA • {inf.codeFindings.length}{" "}
                              {localizeText(language, "code", "kod")}
                              {inf.decodedLayers.length > 0
                                ? ` • ${inf.decodedLayers.length} ${localizeText(language, "decoded", "çözülen katman")}`
                                : ""}
                              {inf.vtDetections != null && inf.vtTotal != null
                                ? ` • VT ${inf.vtDetections}/${inf.vtTotal}`
                                : ""}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
            </div>
          )}
        </div>
      ) : report.folderDetails ? (
        <div className="grid grid-cols-4 gap-3 text-[12.5px]">
          <StatBox
            label={localizeText(language, "Files Scanned", "Taranan Dosya")}
            value={report.folderDetails.filesScanned}
            color="text-[#ECECF1]"
          />
          <StatBox
            label={localizeText(language, "Executables", "Program / DLL")}
            value={report.folderDetails.executablesAnalyzed}
            color="text-[#A78BFA]"
          />
          <StatBox
            label={localizeText(language, "Code / Scripts", "Kod / Betik")}
            value={report.folderDetails.codeFilesAnalyzed}
            color="text-[#ECECF1]"
          />
          <StatBox
            label={localizeText(language, "Lines Inspected", "Taranan Satır")}
            value={report.folderDetails.totalLinesScanned}
            color="text-[#22C55E]"
          />
        </div>
      ) : (
        <div className="space-y-3 text-[13px] text-[#9295A3] selectable">
          <div>{report.urlDetails?.sanitizedUrl}</div>
          {report.urlDetails?.hadSensitiveQueryOrAuth && (
            <div className="rounded-lg border border-[#252630] bg-[#0C0D12] p-3">
              {localizeText(language, "Credentials, query parameters, and fragments were removed from history and reputation lookups for privacy.", "Gizlilik için kimlik bilgileri, sorgu parametreleri ve URL parçası geçmişten ve itibar sorgularından çıkarıldı.")}
            </div>
          )}
          {report.urlDetails?.urlscanVerdict && (
            <div className="rounded-lg border border-[#252630] bg-[#0C0D12] p-3 space-y-2">
              <div className="font-medium text-[#ECECF1]">
                {localizeText(language, "URLScan historical observations", "URLScan geçmiş gözlemleri")}
                <span className="ml-2 text-[11px] font-normal text-[#9295A3]">
                  {localizeText(language, "Not a live scan", "Canlı tarama değildir")}
                </span>
              </div>
              <div>{report.urlDetails.urlscanVerdict}</div>
              {report.urlDetails.urlscanIps.length > 0 && (
                <div className="break-all">{localizeText(language, "Historical IP observations:", "Geçmiş IP gözlemleri:")} {report.urlDetails.urlscanIps.join(", ")}</div>
              )}
              {report.urlDetails.urlscanObservations?.map((scan, index) => (
                <div key={`${scan.scannedAt ?? "scan"}-${index}`} className="rounded border border-[#252630] p-2 space-y-1">
                  <div className="flex flex-wrap gap-x-3 gap-y-1 text-[#ECECF1]">
                    <span>{scan.title || (localizeText(language, "No title", "Başlık yok"))}</span>
                    <span className={scan.malicious ? "text-[#EF4444]" : "text-[#22C55E]"}>
                      {scan.malicious ? (localizeText(language, "Flagged malicious", "Kötücül işaretli")) : (localizeText(language, "No malicious flag", "Kötücül işaret yok"))}
                    </span>
                  </div>
                  {scan.finalUrl && <div className="break-all font-mono text-[11px]">{scan.finalUrl}</div>}
                  <div className="text-[11px]">
                    {[scan.scannedAt, scan.status != null ? `HTTP ${scan.status}` : null, scan.server, scan.requestCount != null ? `${scan.requestCount} requests` : null, scan.redirected ? (localizeText(language, "redirect observed", "yönlendirme görüldü")) : null].filter(Boolean).join(" • ")}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      ),
    },
    ...(report.folderDetails
      ? [
          {
            key: "folderContents",
            icon: <FolderOpen className="w-4 h-4 text-[#A78BFA]" />,
            title: t.sections.folderContents,
            preview: (
              <span className="text-[#9295A3] truncate">
                {localizeText(
                  language,
                  `${report.folderDetails.filesScanned} / ${report.folderDetails.totalFilesFound} file(s) inspected`,
                  `${report.folderDetails.filesScanned} / ${report.folderDetails.totalFilesFound} dosya incelendi`,
                )}
              </span>
            ),
            body: (
              <div className="overflow-x-auto rounded-lg border border-[#252630] max-h-80 overflow-y-auto selectable">
                <table className="w-full text-left text-[12px]">
                  <thead className="bg-[#0C0D12] text-[#9295A3] sticky top-0">
                    <tr>
                      <th className="px-3 py-2">{localizeText(language, "Relative Path", "Dosya Yolu")}</th>
                      <th className="px-3 py-2">{localizeText(language, "Type", "Tür")}</th>
                      <th className="px-3 py-2">{localizeText(language, "Size", "Boyut")}</th>
                      <th className="px-3 py-2">{localizeText(language, "Signature / VT", "İmza / VT")}</th>
                      <th className="px-3 py-2">{localizeText(language, "Findings", "Not")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#252630]">
                    {report.folderDetails.fileEntries.map((entry, idx) => (
                      <tr key={idx} className="hover:bg-[#1C1D26]/40">
                        <td className="px-3 py-1.5 font-mono text-[#ECECF1] break-all">
                          {entry.relativePath}
                        </td>
                        <td className="px-3 py-1.5 text-[#9295A3]">{entry.detectedType}</td>
                        <td className="px-3 py-1.5 font-mono text-[#9295A3]">
                          {formatBytes(entry.fileSize)}
                        </td>
                        <td className="px-3 py-1.5 text-[#9295A3]">
                          {entry.vtDetections != null && entry.vtTotal != null
                            ? `VT ${entry.vtMaliciousCount ?? 0} ${localizeText(language, "malicious", "zararlı")} · ${Math.max(0, entry.vtDetections - (entry.vtMaliciousCount ?? 0))} ${localizeText(language, "suspicious", "şüpheli")} / ${entry.vtTotal}`
                            : entry.isSigned != null
                            ? entry.signatureValid
                              ? localizeText(language, "Signed", "İmzalı (Geçerli)")
                              : localizeText(language, "Unsigned", "İmzasız")
                            : "—"}
                        </td>
                        <td className="px-3 py-1.5 text-[#ECECF1]/90">{entry.riskNote}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ),
          },
        ]
      : []),
    ...(report.codeInspection && report.codeInspection.filesScanned > 0
      ? [
          {
            key: "codeInspection",
            icon: <Code2 className="w-4 h-4 text-[#A78BFA]" />,
            title: t.sections.codeInspection,
            preview: (
              <span className="text-[#ECECF1]/85 truncate">
                {localizeText(
                  language,
                  `${report.codeInspection.filesScanned} file(s), ${report.codeInspection.totalLinesScanned} lines • ${report.codeInspection.findings.length} hit(s)`,
                  `${report.codeInspection.filesScanned} dosya, ${report.codeInspection.totalLinesScanned} kod satırı incelendi • ${report.codeInspection.findings.length} riskli satır`,
                )}
              </span>
            ),
            body: (
              <div className="space-y-3 text-[12.5px] selectable">
                {report.codeInspection.decodedLayers &&
                  report.codeInspection.decodedLayers.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-[12px] font-semibold text-[#A78BFA]">
                        {localizeText(
                          language,
                          `Decoded Hidden Layers (${report.codeInspection.decodedLayers.length})`,
                          `Çözülen Gizli Katmanlar (${report.codeInspection.decodedLayers.length})`,
                        )}
                      </div>
                      {report.codeInspection.decodedLayers.map((layer, idx) => (
                        <div
                          key={idx}
                          className="p-3 rounded-lg bg-[#0C0D12] border border-[#8046F3]/40 space-y-1.5"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px]">
                            <span className="font-medium text-[#ECECF1]">
                              {layer.encodingType} • {layer.sourceLocation}
                            </span>
                            {layer.detectedIndicators.length > 0 && (
                              <span className="text-[#EF4444] font-mono">
                                {layer.detectedIndicators.join(", ")}
                              </span>
                            )}
                          </div>
                          <pre className="p-2 rounded bg-[#14151C] font-mono text-[11.5px] text-[#ECECF1]/90 overflow-x-auto">
                            {layer.decodedPreview}
                          </pre>
                        </div>
                      ))}
                    </div>
                  )}

                {report.codeInspection.findings.length === 0 ? (
                  <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630] text-[#22C55E]">
                    {localizeText(
                      language,
                      `Inspected ${report.codeInspection.totalLinesScanned} line(s); no suspicious script injection or exfiltration patterns found.`,
                      `${report.codeInspection.totalLinesScanned} satır kaynak kod ve betik satır bazlı incelendi; şüpheli komut enjeksiyonu veya gizli veri sızdırma kalıbı bulunmadı.`,
                    )}
                  </div>
                ) : (
                  report.codeInspection.findings.map((hit, idx) => (
                    <div
                      key={idx}
                      className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630] space-y-1.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span
                            className={`px-2 py-0.5 rounded text-[11px] font-semibold uppercase ${
                              hit.severity === "critical" || hit.severity === "high"
                                ? "bg-[#EF4444]/15 text-[#EF4444]"
                                : "bg-[#F59E0B]/15 text-[#F59E0B]"
                            }`}
                          >
                            {severityStatusLabel(hit.severity, language)}
                          </span>
                          <span className="font-medium text-[#ECECF1]">{hit.title}</span>
                        </div>
                        <span className="font-mono text-[11.5px] text-[#A78BFA]">
                          {hit.filePath}:{hit.lineNumber} ({hit.ruleId})
                        </span>
                      </div>
                      <div className="text-[#9295A3]">{hit.plainExplanation}</div>
                      <pre className="p-2 rounded bg-[#14151C] border border-[#252630]/80 font-mono text-[11.5px] text-[#ECECF1]/90 overflow-x-auto">
                        {hit.lineSnippet}
                      </pre>
                    </div>
                  ))
                )}
              </div>
            ),
          },
        ]
      : []),
    {
      key: "behavior",
      icon: <Layers className="w-4 h-4 text-[#A78BFA]" />,
      title: t.sections.behaviorAnalysis,
      preview: (
        <div className="flex items-center gap-2 truncate">
          {report.behaviorHighlights.length > 0 ? (
            report.behaviorHighlights.slice(0, 2).map((b, idx) => (
              <span key={idx} className="inline-flex items-center gap-1.5 truncate">
                <TagPill tag={b.sourceTag} />
                <span className="truncate text-[#ECECF1]/85">{b.title}</span>
              </span>
            ))
          ) : (
            <span className="text-[#9295A3]">
              {report.aiInvestigation?.behaviorNarrative ||
                localizeText(language, "No high-risk behavioral clusters identified.", "Yüksek riskli davranış kümeleri belirlenmedi.")}
            </span>
          )}
        </div>
      ),
      body: (
        <div className="space-y-3 text-[13px] selectable">
          {report.aiInvestigation?.behaviorNarrative && (
            <p className="text-[#ECECF1]/90">{report.aiInvestigation.behaviorNarrative}</p>
          )}
          {report.behaviorHighlights.map((b, i) => (
            <div
              key={i}
              className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630] space-y-1"
            >
              <div className="flex items-center gap-2">
                <TagPill tag={b.sourceTag} />
                <span className="font-medium text-[#ECECF1]">{b.title}</span>
              </div>
              <div className="text-[#9295A3]">{b.detail}</div>
            </div>
          ))}
          {report.capaFinding && report.capaFinding.capabilities.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[12.5px] font-medium text-[#ECECF1]">
                {localizeText(language, "CAPA Capabilities", "CAPA Yetenekleri")} ({report.capaFinding.capabilities.length})
              </div>
              <div className="flex flex-wrap gap-1.5">
                {report.capaFinding.capabilities.slice(0, 18).map((c, idx) => (
                  <span
                    key={idx}
                    className="px-2 py-1 rounded bg-[#1C1D26] border border-[#252630] text-[11.5px] text-[#ECECF1]"
                  >
                    {c.name}
                  </span>
                ))}
              </div>
            </div>
          )}
          {report.behaviorHighlights.length === 0 && !report.aiInvestigation?.behaviorNarrative && (
            <div className="text-[#9295A3]">
              {localizeText(language, "No behavioral artifacts were recorded in static capabilities or cloud sandbox summaries.", "Statik yetenek taramasında veya bulut sandbox kayıtlarında yüksek riskli davranış kümesi bulunmadı.")}
            </div>
          )}
        </div>
      ),
    },
    {
      key: "targetedData",
      icon: <Database className="w-4 h-4 text-[#9295A3]" />,
      title: t.sections.targetedData,
      preview: (
        <div className="flex items-center gap-2 truncate">
          {report.targetedDataHighlights.length > 0 ? (
            <>
              <TagPill tag={report.targetedDataHighlights[0].sourceTag} />
              <span className="truncate text-[#ECECF1]/85">
                {report.targetedDataHighlights[0].detail}
              </span>
            </>
          ) : (
            <span className="text-[#9295A3]">
              {report.aiInvestigation?.targetedDataNarrative ||
                localizeText(language, "No direct indicators of personal data targeting found.", "Kişisel verileri doğrudan hedef alan gösterge bulunmadı.")}
            </span>
          )}
        </div>
      ),
      body: (
        <div className="space-y-2.5 text-[13px] selectable">
          {report.aiInvestigation?.targetedDataNarrative && (
            <p className="text-[#ECECF1]/90">{report.aiInvestigation.targetedDataNarrative}</p>
          )}
          {report.targetedDataHighlights.map((h, i) => (
            <div key={i} className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630]">
              <div className="flex items-center gap-2 mb-1">
                <TagPill tag={h.sourceTag} />
                <span className="font-medium">{h.title}</span>
              </div>
              <div className="text-[#9295A3] font-mono text-[12px] break-all">{h.detail}</div>
            </div>
          ))}
          {report.targetedDataHighlights.length === 0 &&
            !report.aiInvestigation?.targetedDataNarrative && (
              <div className="text-[#9295A3]">
                {localizeText(language, "No sensitive personal data paths or credential-store indicators matched static inspection.", "Statik incelemede kişisel verileri veya tarayıcı/kimlik bilgilerini hedefleyen doğrudan bir iz görülmedi.")}
              </div>
            )}
        </div>
      ),
    },
    {
      key: "network",
      icon: <Globe className="w-4 h-4 text-[#9295A3]" />,
      title: t.sections.networkIndicators,
      preview: (
        <span className="text-[#9295A3] truncate">
          {report.networkIndicators.length > 0
            ? `${report.networkIndicators.length} ${localizeText(language, "indicator(s) extracted", "gösterge çıkarıldı")}`
            : localizeText(language, "No network indicators extracted", "Ağ göstergesi çıkarılmadı")}
        </span>
      ),
      body: (
        <div className="space-y-2.5 text-[13px] selectable">
          {report.aiInvestigation?.networkNarrative && (
            <p className="text-[#ECECF1]/90">{report.aiInvestigation.networkNarrative}</p>
          )}
          {report.networkIndicators.length > 0 ? (
            <div className="overflow-x-auto rounded-lg border border-[#252630]">
              <table className="w-full text-left text-[12px]">
                <thead className="bg-[#0C0D12] text-[#9295A3]">
                  <tr>
                    <th className="px-3 py-2">{localizeText(language, "Type", "Tür")}</th>
                    <th className="px-3 py-2">{localizeText(language, "Indicator", "Gösterge")}</th>
                    <th className="px-3 py-2">{localizeText(language, "Source", "Kaynak")}</th>
                    <th className="px-3 py-2">{localizeText(language, "Context", "Bağlam")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#252630]">
                  {report.networkIndicators.map((n, i) => (
                    <tr key={i}>
                      <td className="px-3 py-1.5 font-mono">{n.indicatorType}</td>
                      <td className="px-3 py-1.5 font-mono text-[#ECECF1] break-all">
                        {n.value}
                      </td>
                      <td className="px-3 py-1.5">
                        <TagPill tag={n.sourceTag} />
                      </td>
                      <td className="px-3 py-1.5 text-[#9295A3]">{n.context}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="text-[#9295A3]">
              {localizeText(language, "No domains, IPs, or URLs observed in static strings or sandbox telemetry.", "Statik metinlerde veya sandbox kayıtlarında harici alan adı / IP adresi görülmedi.")}
            </div>
          )}
        </div>
      ),
    },
    {
      key: "evidence",
      icon: <Terminal className="w-4 h-4 text-[#9295A3]" />,
      title: t.sections.technicalEvidence,
      preview: (
        <span className="text-[#9295A3]">
          {report.evidence.length} {localizeText(language, "normalized evidence item(s)", "normalleştirilmiş kanıt öğesi")}
        </span>
      ),
      body: (
        <div className="space-y-2 text-[12.5px] selectable">
          {report.evidence.map((ev) => (
            <div
              key={ev.id}
              className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630] space-y-1"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="px-1.5 py-0.5 rounded bg-[#8046F3]/20 text-[#A78BFA] font-mono text-[11px]">
                    {ev.id}
                  </span>
                  <span className="font-medium text-[#ECECF1]">{ev.title}</span>
                </div>
                <span className="text-[11px] text-[#9295A3] font-mono">
                  {ev.source} • {ev.observationType} • {severityStatusLabel(ev.severity, language)}
                </span>
              </div>
              <div className="text-[#9295A3]">{ev.description}</div>
              {ev.limitations && (
                <div className="text-[11.5px] text-[#F59E0B]/85">{localizeText(language, "Note:", "Not:")} {ev.limitations}</div>
              )}
            </div>
          ))}
        </div>
      ),
    },
    {
      key: "virustotal",
      icon: <Table2 className="w-4 h-4 text-[#9295A3]" />,
      title: t.sections.virustotalResults,
      preview: (
        <span className="text-[#ECECF1]/85 truncate">
          {report.virustotal?.found
            ? `${report.virustotal.maliciousCount + report.virustotal.suspiciousCount} / ${
                report.virustotal.totalEngines
              } security vendors flagged this artifact`
            : report.virustotal?.error ??
              (report.urlDetails?.virustotalTotal != null
                ? `${report.urlDetails.virustotalDetections ?? 0} / ${
                    report.urlDetails.virustotalTotal
                  } URL detections`
                : localizeText(language, "Not queried or not found", "Sorgulanmadı veya bulunamadı"))}
        </span>
      ),
      body: (
        <div className="space-y-3 text-[13px] selectable">
          {report.virustotal?.found ? (
            <>
              <div className="grid grid-cols-4 gap-3 text-center">
                <StatBox
                  label={localizeText(language, "Malicious", "Zararlı")}
                  value={report.virustotal.maliciousCount}
                  color="text-[#EF4444]"
                />
                <StatBox
                  label={localizeText(language, "Suspicious", "Şüpheli")}
                  value={report.virustotal.suspiciousCount}
                  color="text-[#F59E0B]"
                />
                <StatBox
                  label={localizeText(language, "Undetected", "Tespit Yok")}
                  value={report.virustotal.undetectedCount}
                  color="text-[#9295A3]"
                />
                <StatBox
                  label={localizeText(language, "Total Engines", "Toplam Motor")}
                  value={report.virustotal.totalEngines}
                  color="text-[#ECECF1]"
                />
              </div>
              {report.virustotal.vendorHits.length > 0 && (
                <div className="max-h-56 overflow-y-auto rounded-lg border border-[#252630]">
                  <table className="w-full text-left text-[12px]">
                    <thead className="bg-[#0C0D12] text-[#9295A3]">
                      <tr>
                        <th className="px-3 py-2">{localizeText(language, "Vendor", "Güvenlik Motoru")}</th>
                        <th className="px-3 py-2">{localizeText(language, "Category", "Kategori")}</th>
                        <th className="px-3 py-2">{localizeText(language, "Detection Name", "Tespit Adı")}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#252630]">
                      {report.virustotal.vendorHits.map((v, i) => (
                        <tr key={i}>
                          <td className="px-3 py-1.5">{v.engineName}</td>
                          <td className="px-3 py-1.5 text-[#EF4444]">{v.category}</td>
                          <td className="px-3 py-1.5 font-mono text-[#ECECF1]">
                            {v.result || "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          ) : (
            <div className="text-[#9295A3]">
              {report.virustotal?.error || localizeText(language, "VirusTotal data unavailable for this target.", "Bu hedef için VirusTotal verisi bulunmuyor.")}
            </div>
          )}
        </div>
      ),
    },
    {
      key: "origin",
      icon: <Code2 className="w-4 h-4 text-[#9295A3]" />,
      title: t.sections.developerTraces,
      preview: (
        <span className="text-[#9295A3] truncate">
          {report.technicalOrigin.programmingLanguage || localizeText(language, "Unknown language", "Bilinmeyen dil")} •{" "}
          {report.technicalOrigin.signatureSummary}
        </span>
      ),
      body: (
        <div className="space-y-3 text-[13px] selectable">
          {report.aiInvestigation?.developerTracesNarrative && (
            <p className="text-[#ECECF1]/90">{report.aiInvestigation.developerTracesNarrative}</p>
          )}
          <div className="grid grid-cols-3 gap-3">
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630]">
              <div className="text-[11.5px] text-[#9295A3]">{localizeText(language, "Language", "Dil")}</div>
              <div className="mt-1">
                {report.technicalOrigin.programmingLanguage || (localizeText(language, "Undetermined", "Belirlenemedi"))}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630]">
              <div className="text-[11.5px] text-[#9295A3]">{localizeText(language, "Compiler", "Derleyici")}</div>
              <div className="mt-1">
                {report.technicalOrigin.compiler || (localizeText(language, "Undetermined", "Belirlenemedi"))}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630]">
              <div className="text-[11.5px] text-[#9295A3]">
                {localizeText(language, "Packer / Protector", "Paketleyici / Koruma")}
              </div>
              <div className="mt-1">
                {report.technicalOrigin.packerOrProtector ||
                  (localizeText(language, "None detected", "Tespit edilmedi"))}
              </div>
            </div>
          </div>
          {report.technicalOrigin.pdbTracesRedacted && (
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630] font-mono text-[12px]">
              PDB (redacted): {report.technicalOrigin.pdbTracesRedacted}
            </div>
          )}
          <div className="text-[12px] text-[#9295A3]">
            {report.technicalOrigin.attributionDisclaimer}
          </div>
        </div>
      ),
    },
    {
      key: "falsePositive",
      icon: <Shield className="w-4 h-4 text-[#9295A3]" />,
      title: t.sections.falsePositive,
      preview: (
        <span className="text-[#ECECF1]/85 truncate">
          Likelihood: {report.falsePositiveAssessment.likelihood} —{" "}
          {report.falsePositiveAssessment.conclusion}
        </span>
      ),
      body: (
        <div className="space-y-3 text-[13px] selectable">
          <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630]">
            <span className="font-medium text-[#ECECF1]">
              {localizeText(language, "Likelihood: ", "Yanlış Alarm Olasılığı: ")}
            </span>
            <span className="text-[#A78BFA]">{report.falsePositiveAssessment.likelihood}</span>
            <p className="text-[#9295A3] mt-1">{report.falsePositiveAssessment.conclusion}</p>
            <p className="text-[#9295A3] mt-1">
              {localizeText(language, "Trigger context: ", "Tetiklenme bağlamı: ")}
              {report.falsePositiveAssessment.likelyTriggerReason}
            </p>
          </div>
          {report.aiInvestigation?.falsePositiveNarrative && (
            <p className="text-[#ECECF1]/90">{report.aiInvestigation.falsePositiveNarrative}</p>
          )}
          <div className="grid grid-cols-2 gap-3">
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630]">
              <div className="text-[12px] font-medium text-[#22C55E] mb-1.5">
                {localizeText(language, "Supporting False-Positive Context", "Yanlış Alarmı Destekleyen İzler")}
              </div>
              {report.falsePositiveAssessment.supportingFpEvidence.length > 0 ? (
                <ul className="list-disc pl-4 space-y-1 text-[12px] text-[#9295A3]">
                  {report.falsePositiveAssessment.supportingFpEvidence.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              ) : (
                <div className="text-[12px] text-[#9295A3]">
                  {localizeText(language, "None recorded.", "Kayıtlı gösterge yok.")}
                </div>
              )}
            </div>
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630]">
              <div className="text-[12px] font-medium text-[#EF4444] mb-1.5">
                {localizeText(language, "Contradicting / Malicious Evidence", "Zararlı / Çelişen Kanıtlar")}
              </div>
              {report.falsePositiveAssessment.contradictingEvidence.length > 0 ? (
                <ul className="list-disc pl-4 space-y-1 text-[12px] text-[#9295A3]">
                  {report.falsePositiveAssessment.contradictingEvidence.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              ) : (
                <div className="text-[12px] text-[#9295A3]">
                  {localizeText(language, "None recorded.", "Kayıtlı gösterge yok.")}
                </div>
              )}
            </div>
          </div>
        </div>
      ),
    },
    {
      key: "limitations",
      icon: <AlertTriangle className="w-4 h-4 text-[#9295A3]" />,
      title: t.sections.limitations,
      preview: (
        <span className="text-[#9295A3] truncate">
          {report.analysisLimitations.length > 0
            ? t.limitationsNoted(report.analysisLimitations.length)
            : t.allChecksCompleted}
        </span>
      ),
      body: (
        <div className="space-y-2 text-[13px] text-[#9295A3] selectable">
          {report.aiInvestigation?.limitationsNarrative && (
            <p className="text-[#ECECF1]/90">{report.aiInvestigation.limitationsNarrative}</p>
          )}
          {report.analysisLimitations.length > 0 ? (
            <ul className="list-disc pl-5 space-y-1">
              {report.analysisLimitations.map((lim, i) => (
                <li key={i}>{lim}</li>
              ))}
            </ul>
          ) : (
            <p>{t.allChecksCompleted}</p>
          )}
        </div>
      ),
    },
    {
      key: "recommendations",
      icon: <Lightbulb className="w-4 h-4 text-[#9295A3]" />,
      title: t.sections.recommendations,
      preview: (
        <span className="text-[#ECECF1]/85 truncate">
          {report.recommendations[0] ?? report.falsePositiveAssessment.userGuidance}
        </span>
      ),
      body: (
        <ul className="list-disc pl-5 space-y-1.5 text-[13px] text-[#ECECF1]/90 selectable">
          {report.recommendations.map((rec, i) => (
            <li key={i}>{rec}</li>
          ))}
        </ul>
      ),
    },
  ];

  return (
    <div className="max-w-[1040px] mx-auto pb-10 space-y-4">
      {/* Header Row */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <FileText className="w-5 h-5 text-[#ECECF1]" />
          <h1 className="text-[22px] font-semibold text-[#ECECF1] tracking-tight">
            {t.title}
          </h1>
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[#22C55E]/10 border border-[#22C55E]/30 text-[12px] text-[#22C55E]">
            <CheckCircle2 className="w-3.5 h-3.5" />
            {t.completedBadge}
          </span>
        </div>

        {toast && (
          <div className="px-3 py-1.5 rounded-lg bg-[#8046F3]/20 border border-[#8046F3]/40 text-[12.5px] text-[#A78BFA]">
            {toast}
          </div>
        )}
      </div>

      {/* Hero Summary Card */}
      <div className="rounded-xl bg-[#14151C] border border-[#252630] p-5">
        <div className="flex flex-wrap items-start justify-between gap-5">
          {/* Left Identity */}
          <div className="flex items-start gap-4 min-w-[260px] flex-1">
            <div className="w-12 h-12 rounded-xl bg-[#1C1D26] border border-[#252630] flex items-center justify-center shrink-0">
              {report.targetKind === "url" ? (
                <Link2 className="w-6 h-6 text-[#A78BFA]" />
              ) : report.targetKind === "folder" ? (
                <FolderOpen className="w-6 h-6 text-[#A78BFA]" />
              ) : (
                <FileCode2 className="w-6 h-6 text-[#ECECF1]" />
              )}
            </div>
            <div className="min-w-0 space-y-1">
              <div className="text-[17px] font-semibold text-[#ECECF1] truncate selectable">
                {targetTitle}
              </div>
              <div className="text-[12.5px] text-[#9295A3]">{targetType}</div>
              {report.fileIdentity && (
                <div className="text-[12px] text-[#9295A3] font-mono space-y-0.5 pt-0.5 selectable">
                  <div>
                    {formatBytes(report.fileIdentity.fileSize)} | SHA-256:{" "}
                    {report.fileIdentity.sha256.slice(0, 14)}...
                    {report.fileIdentity.sha256.slice(-10)}
                  </div>
                  <div>
                    {localizeText(language, "Signed:", "İmza:")}{" "}
                    {report.signatureInfo?.signatureValid
                      ? localizeText(language, "Yes (Valid)", "Geçerli")
                      : localizeText(language, "No", "Yok / Doğrulanmadı")}{" "}
                    | {localizeText(language, "Analyzed:", "Analiz:")}{" "}
                    {new Date(report.createdAt).toLocaleString(localeTags[language])}
                  </div>
                </div>
              )}
              {report.folderDetails && (
                <div className="text-[12px] text-[#9295A3] font-mono space-y-0.5 pt-0.5 selectable">
                  <div>
                    {formatBytes(report.folderDetails.totalBytesScanned)} |{" "}
                    {report.folderDetails.filesScanned}{" "}
                    {localizeText(language, "files", "dosya")} |{" "}
                    {report.folderDetails.totalLinesScanned}{" "}
                    {localizeText(language, "lines", "kod satırı")}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Center Verdict & Metrics */}
          <div className="flex flex-col gap-3">
            <div className="flex items-center gap-6">
              <div>
                <div className="text-[11.5px] text-[#9295A3] mb-1">{t.verdictLabel}</div>
                <div className={`flex items-center gap-2 text-[22px] font-bold ${vInfo.color}`}>
                  <ShieldAlert className="w-5 h-5" />
                  <span>{vInfo.label}</span>
                </div>
              </div>
              <div>
                <div className="text-[11.5px] text-[#9295A3] mb-1">{t.riskLabel}</div>
                <span
                  className={`inline-block px-3.5 py-1 rounded-md border text-[13px] font-semibold ${rInfo.cls}`}
                >
                  {rInfo.label}
                </span>
              </div>
            </div>

            <div className="flex items-center gap-6 pt-1 border-t border-[#252630]/80">
              <div>
                <div className="text-[11.5px] text-[#9295A3]">{t.confidence}</div>
                <div className="text-[16px] font-semibold tabular-nums">
                  {report.verdict.verdictConfidencePct}%
                </div>
              </div>
              <div className="h-7 w-px bg-[#252630]" />
              <div>
                <div className="text-[11.5px] text-[#9295A3]">{t.coverage}</div>
                <div className="text-[16px] font-semibold tabular-nums">
                  {report.verdict.analysisCoveragePct}%
                </div>
              </div>
              <div className="h-7 w-px bg-[#252630]" />
              <div>
                <div className="text-[11.5px] text-[#9295A3]">{t.vtDetection}</div>
                <div className="text-[16px] font-semibold tabular-nums text-[#ECECF1]">
                  {vtDetText}
                </div>
              </div>
            </div>
          </div>

          {/* Right Action Buttons */}
          <div className="flex flex-col gap-2 w-[188px] shrink-0">
            <button
              type="button"
              onClick={() => void handleExportPdf()}
              className="w-full flex items-center justify-center gap-2 px-3.5 py-2 rounded-lg bg-[#8046F3] hover:bg-[#7038E0] text-white text-[13px] font-medium transition-colors cursor-pointer"
            >
              <FileDown className="w-4 h-4" />
              {t.exportPdf}
            </button>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => void handleExportJson()}
                className="flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[#1C1D26] hover:bg-[#252630] border border-[#252630] text-[12px] text-[#ECECF1] cursor-pointer"
              >
                <FileDown className="w-3.5 h-3.5" />
                {t.exportJson.replace("Export ", "")}
              </button>
              <button
                type="button"
                onClick={() => void handleCopySummary()}
                className="flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[#1C1D26] hover:bg-[#252630] border border-[#252630] text-[12px] text-[#ECECF1] cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" />
                {localizeText(language, "Copy", "Kopyala")}
              </button>
            </div>
            <button
              type="button"
              onClick={() => setShowTechModal(true)}
              className="w-full flex items-center justify-center gap-2 px-3.5 py-1.5 rounded-lg bg-[#101116] hover:bg-[#1C1D26] border border-[#252630] text-[12.5px] text-[#ECECF1] cursor-pointer"
            >
              <Code2 className="w-3.5 h-3.5" />
              {t.viewTechnical}
            </button>
            <button
              type="button"
              onClick={onNewAnalysis}
              className="w-full flex items-center justify-center gap-2 px-3.5 py-1.5 rounded-lg bg-[#101116] hover:bg-[#1C1D26] border border-[#252630] text-[12.5px] text-[#ECECF1] cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              {t.newAnalysis}
            </button>
          </div>
        </div>

        {/* AI / Static Summary Bar */}
        <div className="mt-4 pt-3.5 border-t border-[#252630] flex items-start gap-3">
          <div className="flex items-center gap-2 shrink-0 text-[13px] font-medium text-[#A78BFA] pt-0.5">
            <Sparkles className="w-4 h-4" />
            <span>{report.aiSummary ? t.aiSummary : t.staticSummary}</span>
            <span className="text-[#252630]">|</span>
          </div>
          <p className="text-[13px] text-[#ECECF1]/90 leading-relaxed selectable">
            {report.aiSummary || report.executiveSummary}
          </p>
        </div>
      </div>

      {/* Plain-Language Overview Box ("Herkesin Anlayacağı Özet") */}
      {(report.plainWhatIsIt || report.plainWhyVerdict || report.plainUserAction) && (
        <div className="rounded-xl bg-[#14151C] border border-[#8046F3]/35 p-4 space-y-3">
          <div className="flex items-center gap-2 text-[14px] font-semibold text-[#ECECF1]">
            <Lightbulb className="w-4 h-4 text-[#A78BFA]" />
            <span>{t.sections.plainOverview}</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[12.5px] leading-relaxed selectable">
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630] space-y-1">
              <div className="text-[11.5px] font-medium text-[#A78BFA]">{t.sections.whatIsIt}</div>
              <div className="text-[#ECECF1]/90">{report.plainWhatIsIt}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630] space-y-1">
              <div className="text-[11.5px] font-medium text-[#A78BFA]">
                {t.sections.whyVerdict}
              </div>
              <div className="text-[#ECECF1]/90">{report.plainWhyVerdict}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630] space-y-1">
              <div className="text-[11.5px] font-medium text-[#A78BFA]">{t.sections.whatToDo}</div>
              <div className="text-[#ECECF1]/90">{report.plainUserAction}</div>
            </div>
          </div>

          {report.verdict.trojanAssessment && (
            <div
              className={`p-3 rounded-lg border text-[12.5px] flex flex-wrap items-center justify-between gap-3 ${
                report.verdict.trojanAssessment.trojanDetected
                  ? "bg-[#EF4444]/10 border-[#EF4444]/35 text-[#ECECF1]"
                  : "bg-[#22C55E]/10 border-[#22C55E]/30 text-[#ECECF1]"
              }`}
            >
              <div className="space-y-0.5">
                <div className="font-semibold">
                  {localizeText(language, "Trojan vs. Mod/Tool Check", "Truva Atı (Trojan) / Hile-Mod Ayrımı")}
                </div>
                <div className="text-[#ECECF1]/90">
                  {report.verdict.trojanAssessment.classificationSummary}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* 11 Accordion Sections */}
      <div className="space-y-2">
        {sections.map((sec) => {
          const isOpen = Boolean(openSections[sec.key]);
          return (
            <div
              key={sec.key}
              className="rounded-xl bg-[#14151C] border border-[#252630] overflow-hidden"
            >
              <button
                type="button"
                onClick={() => toggle(sec.key)}
                className="w-full px-4 py-3 flex items-center justify-between gap-4 hover:bg-[#1C1D26]/60 transition-colors text-left cursor-pointer"
              >
                <div className="flex items-center gap-3 min-w-0 flex-1">
                  <span className="shrink-0">{sec.icon}</span>
                  <span className="text-[13.5px] font-semibold text-[#ECECF1] shrink-0 w-[235px]">
                    {sec.title}
                  </span>
                  <span className="text-[#252630] shrink-0">|</span>
                  <div className="text-[12.5px] min-w-0 flex-1 truncate">{sec.preview}</div>
                </div>
                {isOpen ? (
                  <ChevronUp className="w-4 h-4 text-[#9295A3] shrink-0" />
                ) : (
                  <ChevronDown className="w-4 h-4 text-[#9295A3] shrink-0" />
                )}
              </button>
              {isOpen && (
                <div className="px-4 pb-4 pt-2 border-t border-[#252630]/70">
                  {sec.body}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Technical Details Raw JSON Modal */}
      {showTechModal && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-6">
          <div className="w-full max-w-4xl max-h-[85vh] rounded-xl bg-[#14151C] border border-[#252630] flex flex-col overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#252630] flex items-center justify-between">
              <div className="flex items-center gap-2 text-[14px] font-semibold">
                <Code2 className="w-4 h-4 text-[#A78BFA]" />
                <span>{localizeText(language, "Raw Technical Report Data", "Ham Teknik Rapor Verileri")}</span>
              </div>
              <button
                type="button"
                onClick={() => setShowTechModal(false)}
                className="p-1.5 rounded hover:bg-[#1C1D26] text-[#9295A3] hover:text-white cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <pre className="flex-1 overflow-auto p-4 text-[12px] font-mono text-[#ECECF1]/90 bg-[#0C0D12] selectable">
              {JSON.stringify(report, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
};

const TagPill: React.FC<{ tag: string }> = ({ tag }) => {
  const isVerified = tag.toLowerCase() === "verified";
  return (
    <span
      className={`px-2 py-0.5 rounded text-[11px] font-medium border shrink-0 ${
        isVerified
          ? "bg-[#22C55E]/15 border-[#22C55E]/35 text-[#22C55E]"
          : "bg-[#8046F3]/20 border-[#8046F3]/40 text-[#A78BFA]"
      }`}
    >
      {tag}
    </span>
  );
};

const StatBox: React.FC<{ label: string; value: number; color: string }> = ({
  label,
  value,
  color,
}) => (
  <div className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630]">
    <div className="text-[11.5px] text-[#9295A3]">{label}</div>
    <div className={`text-[18px] font-semibold tabular-nums mt-0.5 ${color}`}>{value}</div>
  </div>
);
