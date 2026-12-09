import type { RiskLevel, VerdictCategory } from "../types/defender";

export function formatBytes(bytes: number): string {
  if (bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, idx);
  return `${val >= 10 || idx === 0 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

export function formatElapsed(ms: number): string {
  const totalSecs = Math.max(0, Math.floor(ms / 1000));
  const hrs = Math.floor(totalSecs / 3600);
  const mins = Math.floor((totalSecs % 3600) / 60);
  const secs = totalSecs % 60;
  return [hrs, mins, secs].map((n) => String(n).padStart(2, "0")).join(":");
}

export function verdictDisplay(category: VerdictCategory | string, lang: "en" | "tr") {
  switch (category) {
    case "MALICIOUS":
      return {
        label: lang === "tr" ? "Zararlı" : "Malicious",
        color: "text-[#EF4444]",
        pillBg: "bg-[#EF4444]/12 border-[#EF4444]/35 text-[#EF4444]",
        dot: "bg-[#EF4444]",
      };
    case "SUSPICIOUS":
      return {
        label: lang === "tr" ? "Şüpheli" : "Suspicious",
        color: "text-[#F59E0B]",
        pillBg: "bg-[#F59E0B]/12 border-[#F59E0B]/35 text-[#F59E0B]",
        dot: "bg-[#F59E0B]",
      };
    case "POSSIBLE_FALSE_POSITIVE":
      return {
        label: lang === "tr" ? "Olası Yanlış Alarm" : "Possible False Positive",
        color: "text-[#A78BFA]",
        pillBg: "bg-[#8046F3]/15 border-[#8046F3]/40 text-[#A78BFA]",
        dot: "bg-[#A78BFA]",
      };
    case "NO_THREAT_DETECTED":
      return {
        label: lang === "tr" ? "Tehdit Tespit Edilmedi" : "No Threat Detected",
        color: "text-[#22C55E]",
        pillBg: "bg-[#22C55E]/12 border-[#22C55E]/35 text-[#22C55E]",
        dot: "bg-[#22C55E]",
      };
    default:
      return {
        label: lang === "tr" ? "Kesinleştirilemedi" : "Inconclusive",
        color: "text-[#9295A3]",
        pillBg: "bg-[#252630]/60 border-[#252630] text-[#ECECF1]",
        dot: "bg-[#9295A3]",
      };
  }
}

export function riskDisplay(level: RiskLevel | string, lang: "en" | "tr") {
  switch (level) {
    case "critical":
      return {
        label: lang === "tr" ? "Kritik" : "Critical",
        cls: "bg-[#EF4444]/15 border-[#EF4444]/40 text-[#EF4444]",
      };
    case "high":
      return {
        label: lang === "tr" ? "Yüksek" : "High",
        cls: "bg-[#EF4444]/12 border-[#EF4444]/35 text-[#EF4444]",
      };
    case "medium":
      return {
        label: lang === "tr" ? "Orta" : "Medium",
        cls: "bg-[#F59E0B]/12 border-[#F59E0B]/35 text-[#F59E0B]",
      };
    case "low":
      return {
        label: lang === "tr" ? "Düşük" : "Low",
        cls: "bg-[#8046F3]/15 border-[#8046F3]/35 text-[#A78BFA]",
      };
    case "none":
      return {
        label: lang === "tr" ? "Yok" : "None",
        cls: "bg-[#22C55E]/12 border-[#22C55E]/35 text-[#22C55E]",
      };
    default:
      return {
        label: lang === "tr" ? "Bilinmiyor" : "Unknown",
        cls: "bg-[#252630]/60 border-[#252630] text-[#9295A3]",
      };
  }
}
