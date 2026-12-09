import type { RiskLevel, VerdictCategory } from "../types/defender";
import type { Language } from "../i18n/translations";

const verdictTerms: Record<Language, Record<string, string>> = {
  en: { malicious: "Malicious", suspicious: "Suspicious", falsePositive: "Possible False Positive", clean: "No Threat Detected", inconclusive: "Inconclusive", critical: "Critical", high: "High", medium: "Medium", low: "Low", none: "None", unknown: "Unknown" },
  tr: { malicious: "Zararlı", suspicious: "Şüpheli", falsePositive: "Olası Yanlış Alarm", clean: "Tehdit Tespit Edilmedi", inconclusive: "Kesinleştirilemedi", critical: "Kritik", high: "Yüksek", medium: "Orta", low: "Düşük", none: "Yok", unknown: "Bilinmiyor" },
  es: { malicious: "Malicioso", suspicious: "Sospechoso", falsePositive: "Posible falso positivo", clean: "No se detectaron amenazas", inconclusive: "No concluyente", critical: "Crítico", high: "Alto", medium: "Medio", low: "Bajo", none: "Ninguno", unknown: "Desconocido" },
  fr: { malicious: "Malveillant", suspicious: "Suspect", falsePositive: "Faux positif possible", clean: "Aucune menace détectée", inconclusive: "Non concluant", critical: "Critique", high: "Élevé", medium: "Moyen", low: "Faible", none: "Aucun", unknown: "Inconnu" },
  de: { malicious: "Schädlich", suspicious: "Verdächtig", falsePositive: "Möglicher Fehlalarm", clean: "Keine Bedrohung erkannt", inconclusive: "Nicht eindeutig", critical: "Kritisch", high: "Hoch", medium: "Mittel", low: "Niedrig", none: "Keine", unknown: "Unbekannt" },
  "pt-BR": { malicious: "Malicioso", suspicious: "Suspeito", falsePositive: "Possível falso positivo", clean: "Nenhuma ameaça detectada", inconclusive: "Inconclusivo", critical: "Crítico", high: "Alto", medium: "Médio", low: "Baixo", none: "Nenhum", unknown: "Desconhecido" },
  it: { malicious: "Dannoso", suspicious: "Sospetto", falsePositive: "Possibile falso positivo", clean: "Nessuna minaccia rilevata", inconclusive: "Non conclusivo", critical: "Critico", high: "Alto", medium: "Medio", low: "Basso", none: "Nessuno", unknown: "Sconosciuto" },
  ru: { malicious: "Вредоносный", suspicious: "Подозрительный", falsePositive: "Возможное ложное срабатывание", clean: "Угроз не обнаружено", inconclusive: "Неопределённый", critical: "Критический", high: "Высокий", medium: "Средний", low: "Низкий", none: "Нет", unknown: "Неизвестно" },
  "zh-CN": { malicious: "恶意", suspicious: "可疑", falsePositive: "可能是误报", clean: "未发现威胁", inconclusive: "无法确定", critical: "严重", high: "高", medium: "中", low: "低", none: "无", unknown: "未知" },
  ja: { malicious: "悪意あり", suspicious: "疑わしい", falsePositive: "誤検知の可能性", clean: "脅威は検出されませんでした", inconclusive: "判定不能", critical: "重大", high: "高", medium: "中", low: "低", none: "なし", unknown: "不明" },
  ko: { malicious: "악성", suspicious: "의심", falsePositive: "오탐 가능성", clean: "위협이 탐지되지 않았습니다", inconclusive: "판정 불가", critical: "심각", high: "높음", medium: "보통", low: "낮음", none: "없음", unknown: "알 수 없음" },
  hi: { malicious: "दुर्भावनापूर्ण", suspicious: "संदिग्ध", falsePositive: "संभावित गलत पहचान", clean: "कोई खतरा नहीं मिला", inconclusive: "अनिर्णीत", critical: "गंभीर", high: "उच्च", medium: "मध्यम", low: "कम", none: "कोई नहीं", unknown: "अज्ञात" },
  ar: { malicious: "ضار", suspicious: "مريب", falsePositive: "احتمال إنذار كاذب", clean: "لم يُكتشف أي تهديد", inconclusive: "غير حاسم", critical: "حرج", high: "مرتفع", medium: "متوسط", low: "منخفض", none: "لا يوجد", unknown: "غير معروف" },
};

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

export function verdictDisplay(category: VerdictCategory | string, lang: Language) {
  const words = verdictTerms[lang] ?? verdictTerms.en;
  switch (category) {
    case "MALICIOUS":
      return {
        label: words.malicious,
        color: "text-[#EF4444]",
        pillBg: "bg-[#EF4444]/12 border-[#EF4444]/35 text-[#EF4444]",
        dot: "bg-[#EF4444]",
      };
    case "SUSPICIOUS":
      return {
        label: words.suspicious,
        color: "text-[#F59E0B]",
        pillBg: "bg-[#F59E0B]/12 border-[#F59E0B]/35 text-[#F59E0B]",
        dot: "bg-[#F59E0B]",
      };
    case "POSSIBLE_FALSE_POSITIVE":
      return {
        label: words.falsePositive,
        color: "text-[#A78BFA]",
        pillBg: "bg-[#8046F3]/15 border-[#8046F3]/40 text-[#A78BFA]",
        dot: "bg-[#A78BFA]",
      };
    case "NO_THREAT_DETECTED":
      return {
        label: words.clean,
        color: "text-[#22C55E]",
        pillBg: "bg-[#22C55E]/12 border-[#22C55E]/35 text-[#22C55E]",
        dot: "bg-[#22C55E]",
      };
    default:
      return {
        label: words.inconclusive,
        color: "text-[#9295A3]",
        pillBg: "bg-[#252630]/60 border-[#252630] text-[#ECECF1]",
        dot: "bg-[#9295A3]",
      };
  }
}

export function riskDisplay(level: RiskLevel | string, lang: Language) {
  const words = verdictTerms[lang] ?? verdictTerms.en;
  switch (level) {
    case "critical":
      return {
        label: words.critical,
        cls: "bg-[#EF4444]/15 border-[#EF4444]/40 text-[#EF4444]",
      };
    case "high":
      return {
        label: words.high,
        cls: "bg-[#EF4444]/12 border-[#EF4444]/35 text-[#EF4444]",
      };
    case "medium":
      return {
        label: words.medium,
        cls: "bg-[#F59E0B]/12 border-[#F59E0B]/35 text-[#F59E0B]",
      };
    case "low":
      return {
        label: words.low,
        cls: "bg-[#8046F3]/15 border-[#8046F3]/35 text-[#A78BFA]",
      };
    case "none":
      return {
        label: words.none,
        cls: "bg-[#22C55E]/12 border-[#22C55E]/35 text-[#22C55E]",
      };
    default:
      return {
        label: words.unknown,
        cls: "bg-[#252630]/60 border-[#252630] text-[#9295A3]",
      };
  }
}
