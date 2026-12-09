import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Cpu,
  Download,
  Eye,
  EyeOff,
  Gauge,
  Globe,
  HardDrive,
  Info,
  Lock,
  LogIn,
  LogOut,
  RefreshCw,
  Shield,
  Sparkles,
  Wrench,
} from "lucide-react";
import { api } from "../services/tauri";
import { getTranslations, languageOptions, type Language } from "../i18n/translations";
import { localizeText } from "../i18n/inline";
import type {
  AiProviderKind,
  ApiKeyPresence,
  AppSettings,
  ExternalToolInfo,
  ProviderStatusReport,
  SecretKeyKind,
} from "../types/defender";

interface SettingsProps {
  language: Language;
  settings: AppSettings;
  onSettingsUpdated: (next: AppSettings) => void;
}

type SettingsSection =
  | "ai"
  | "virustotal"
  | "tools"
  | "language"
  | "privacy"
  | "storage"
  | "about";

const DEFAULT_AGY_MODELS = [
  "gemini-4-hydrogen-high",
  "gemini-4-hydrogen-xhigh",
  "gemini-4-hydrogen-medium",
  "gemini-4-hydrogen-low",
  "gemini-3.8-flash-high",
  "gemini-3.8-flash-medium",
  "gemini-3.8-flash-low",
  "claude-sonnet-4-6",
  "claude-opus-4-6-thinking",
  "gpt-oss-120b-medium",
];

export const Settings: React.FC<SettingsProps> = ({
  language,
  settings,
  onSettingsUpdated,
}) => {
  const t = getTranslations(language).settings;
  const [section, setSection] = useState<SettingsSection>("ai");
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [presence, setPresence] = useState<ApiKeyPresence>({
    virustotal: false,
    openai: false,
    anthropic: false,
    gemini: false,
    openrouter: false,
    deepseek: false,
    customAi: false,
  });

  const [keyInputs, setKeyInputs] = useState<Record<SecretKeyKind, string>>({
    virus_total: "",
    open_ai: "",
    anthropic: "",
    gemini: "",
    open_router: "",
    deep_seek: "",
    custom_ai: "",
  });
  const [showKey, setShowKey] = useState<Record<string, boolean>>({});
  const [agyStatus, setAgyStatus] = useState<ProviderStatusReport | null>(null);
  const [agyBusy, setAgyBusy] = useState(false);
  const [vtStatus, setVtStatus] = useState<string | null>(null);
  const [providerTestMsg, setProviderTestMsg] = useState<Record<string, string>>({});
  const [tools, setTools] = useState<ExternalToolInfo[]>([]);
  const [toast, setToast] = useState<string | null>(null);

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const refreshAgyStatus = async (verifyLive: boolean) => {
    setAgyBusy(true);
    try {
      const res = await api.checkAntigravityStatus(verifyLive);
      setAgyStatus(res);
    } catch (e) {
      setProviderTestMsg((p) => ({ ...p, antigravity_cli: String(e) }));
    } finally {
      setAgyBusy(false);
    }
  };

  useEffect(() => {
    void api.getApiKeyPresence().then(setPresence).catch(() => {});
    void api.listAnalysisTools().then(setTools).catch(() => {});
    void refreshAgyStatus(true);
  }, []);

  const notify = (msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast(null), 4000);
  };

  const handleSaveSettings = async () => {
    try {
      await api.saveSettings(draft);
      onSettingsUpdated(draft);
      notify(t.savedToast);
    } catch (e) {
      notify(String(e));
    }
  };

  const handleReset = async () => {
    try {
      const def = await api.resetSettings();
      setDraft(def);
      onSettingsUpdated(def);
      notify(localizeText(language, "Reset to defaults", "Varsayılan ayarlara dönüldü"));
    } catch (e) {
      notify(String(e));
    }
  };

  const handleSaveKey = async (kind: SecretKeyKind) => {
    const val = keyInputs[kind] || "";
    try {
      await api.setApiKey(kind, val);
      setKeyInputs((prev) => ({ ...prev, [kind]: "" }));
      const nextPresence = await api.getApiKeyPresence();
      setPresence(nextPresence);
      notify(
        localizeText(language, "Key stored securely in Windows Credential Manager", "Anahtar Windows Kimlik Bilgisi Yöneticisi'ne güvenle kaydedildi")
      );
    } catch (e) {
      notify(String(e));
    }
  };

  const handleTestVt = async () => {
    setVtStatus(localizeText(language, "Testing connection...", "Bağlantı test ediliyor..."));
    try {
      const msg = await api.testVirusTotalConnection(keyInputs.virus_total || undefined);
      setVtStatus(msg);
    } catch (e) {
      setVtStatus(`${localizeText(language, "Error", "Hata")}: ${String(e)}`);
    }
  };

  const handleTestProvider = async (
    kind: AiProviderKind,
    model: string,
    secretKind?: SecretKeyKind
  ) => {
    setProviderTestMsg((p) => ({
      ...p,
      [kind]: localizeText(language, "Testing connection...", "Test ediliyor ve limitler alınıyor..."),
    }));
    try {
      if (secretKind && keyInputs[secretKind]?.trim()) {
        await api.setApiKey(secretKind, keyInputs[secretKind]);
        setKeyInputs((p) => ({ ...p, [secretKind]: "" }));
        setPresence(await api.getApiKeyPresence());
      }
      if (kind === "antigravity_cli") {
        setAgyBusy(true);
      }
      const res = await api.testAiProvider({
        provider: kind,
        model,
        customBaseUrl: kind === "custom" ? draft.customApiBaseUrl : undefined,
      });
      setProviderTestMsg((p) => ({ ...p, [kind]: res.message }));
      if (kind === "antigravity_cli") {
        setAgyStatus(res);
      }
    } catch (e) {
      setProviderTestMsg((p) => ({ ...p, [kind]: String(e) }));
    } finally {
      if (kind === "antigravity_cli") {
        setAgyBusy(false);
      }
    }
  };

  const handleLaunchAgyLogin = async () => {
    try {
      const msg = await api.launchAntigravityLogin();
      notify(msg);
    } catch (e) {
      notify(String(e));
    }
  };

  const handleInstallAgy = async () => {
    try {
      const msg = await api.installAntigravityCli();
      notify(msg);
    } catch (e) {
      notify(String(e));
    }
  };

  const handleLogoutAgy = async () => {
    setAgyBusy(true);
    try {
      const msg = await api.logoutAntigravity();
      notify(msg);
      await refreshAgyStatus(false);
    } catch (e) {
      notify(String(e));
    } finally {
      setAgyBusy(false);
    }
  };

  const subNav: { id: SettingsSection; label: string; icon: React.ReactNode }[] = [
    {
      id: "ai",
      label: localizeText(language, "AI Providers", "Yapay Zekâ Sağlayıcıları"),
      icon: <Sparkles className="w-4 h-4" />,
    },
    {
      id: "virustotal",
      label: "VirusTotal API",
      icon: <Shield className="w-4 h-4" />,
    },
    {
      id: "tools",
      label: localizeText(language, "Analysis Tools", "Analiz Araçları"),
      icon: <Wrench className="w-4 h-4" />,
    },
    {
      id: "language",
      label: localizeText(language, "Language", "Dil"),
      icon: <Globe className="w-4 h-4" />,
    },
    {
      id: "privacy",
      label: localizeText(language, "Privacy & Security", "Gizlilik ve Güvenlik"),
      icon: <Lock className="w-4 h-4" />,
    },
    {
      id: "storage",
      label: localizeText(language, "Storage", "Yerel Depolama"),
      icon: <HardDrive className="w-4 h-4" />,
    },
    {
      id: "about",
      label: localizeText(language, "About", "Hakkında"),
      icon: <Info className="w-4 h-4" />,
    },
  ];

  const agyModelOptions =
    agyStatus?.availableModels && agyStatus.availableModels.length > 0
      ? agyStatus.availableModels
      : DEFAULT_AGY_MODELS;

  const cloudProviders: {
    kind: AiProviderKind;
    secretKind: SecretKeyKind;
    label: string;
    hasKey: boolean;
    modelValue: string;
    onModelChange: (v: string) => void;
    models: string[];
  }[] = [
    {
      kind: "gemini",
      secretKind: "gemini",
      label: "Google Gemini API",
      hasKey: presence.gemini,
      modelValue: draft.geminiModel,
      onModelChange: (v) => setDraft({ ...draft, geminiModel: v }),
      models: [
        "gemini-4-hydrogen",
        "gemini-4-neon",
        "gemini-4-carbon",
        "gemini-4-argon",
        "gemini-3.8-flash",
        "gemini-flash-latest",
        "gemini-pro-latest",
      ],
    },
    {
      kind: "open_ai",
      secretKind: "open_ai",
      label: "OpenAI API",
      hasKey: presence.openai,
      modelValue: draft.openaiModel,
      onModelChange: (v) => setDraft({ ...draft, openaiModel: v }),
      models: ["gpt-6.2-sol", "gpt-6.2-astra", "gpt-6.1-terra", "gpt-6-luna"],
    },
    {
      kind: "anthropic",
      secretKind: "anthropic",
      label: "Anthropic Claude API",
      hasKey: presence.anthropic,
      modelValue: draft.anthropicModel,
      onModelChange: (v) => setDraft({ ...draft, anthropicModel: v }),
      models: [
        "claude-sonnet-5-5",
        "claude-opus-5-5",
        "claude-fable-5-2",
        "claude-haiku-5-5",
        "claude-sonnet-4-6",
      ],
    },
    {
      kind: "deep_seek",
      secretKind: "deep_seek",
      label: "DeepSeek API",
      hasKey: presence.deepseek,
      modelValue: draft.deepseekModel,
      onModelChange: (v) => setDraft({ ...draft, deepseekModel: v }),
      models: ["deepseek-v4-pro", "deepseek-flash", "deepseek-chat", "deepseek-reasoner"],
    },
    {
      kind: "open_router",
      secretKind: "open_router",
      label: "OpenRouter API",
      hasKey: presence.openrouter,
      modelValue: draft.openrouterModel,
      onModelChange: (v) => setDraft({ ...draft, openrouterModel: v }),
      models: [
        "openrouter/auto",
        "openrouter/auto-code",
        "google/gemini-4-hydrogen",
        "anthropic/claude-fable-5-2",
        "openai/gpt-6.2-astra",
        "deepseek/deepseek-v4-pro",
      ],
    },
  ];

  return (
    <div className="max-w-[1040px] mx-auto pb-12 space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-[24px] font-semibold text-[#ECECF1] tracking-tight">{t.title}</h1>
        {toast && (
          <div className="px-3.5 py-1.5 rounded-lg bg-[#8046F3]/20 border border-[#8046F3]/40 text-[12.5px] text-[#A78BFA]">
            {toast}
          </div>
        )}
      </div>

      <div className="flex gap-6 items-start">
        {/* Left Sub-navigation */}
        <div className="w-[210px] shrink-0 space-y-1">
          {subNav.map((item) => {
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSection(item.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-[13px] font-medium transition-colors cursor-pointer ${
                  active
                    ? "bg-[#8046F3] text-white"
                    : "text-[#9295A3] hover:text-[#ECECF1] hover:bg-[#14151C]"
                }`}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        {/* Right Panel */}
        <div className="flex-1 min-w-0 space-y-5">
          {section === "ai" && (
            <div className="rounded-xl bg-[#14151C] border border-[#252630] p-5 space-y-4">
              <div>
                <h2 className="text-[16px] font-semibold">
                  {localizeText(language, "AI Providers", "Yapay Zekâ Sağlayıcıları")}
                </h2>
                <p className="text-[12.5px] text-[#9295A3] mt-0.5">
                  {localizeText(language, "Primary engine is Google Antigravity CLI. Cloud providers are never switched automatically without your explicit choice.", "Ana analiz motoru Google Antigravity CLI'dir. Seçiminiz olmadan başka bir bulut sağlayıcıya otomatik geçiş yapılmaz.")}
                </p>
              </div>

              {/* Active Provider Selector */}
              <div className="flex flex-wrap items-center justify-between gap-4 p-3.5 rounded-lg bg-[#0C0D12] border border-[#252630]">
                <div>
                  <div className="text-[13px] font-medium">
                    {localizeText(language, "Active Investigation Provider", "Aktif İnceleme Sağlayıcısı")}
                  </div>
                  <div className="text-[11.5px] text-[#9295A3]">
                    {localizeText(language, "Choose which AI provider correlates redacted evidence (or disable AI for offline-only mode).", "Maskelenmiş kanıtları yorumlayacak sağlayıcıyı seçin (veya yalnızca çevrimdışı analiz için kapatın).")}
                  </div>
                </div>
                <select
                  value={draft.activeAiProvider}
                  onChange={(e) =>
                    setDraft({ ...draft, activeAiProvider: e.target.value as AiProviderKind })
                  }
                  className="px-3 py-1.5 rounded-lg bg-[#14151C] border border-[#252630] text-[13px] text-[#ECECF1] focus:outline-none"
                >
                  <option value="antigravity_cli">
                    Google Antigravity CLI ({localizeText(language, "Primary", "Ana Motor")})
                  </option>
                  <option value="gemini">Google Gemini API</option>
                  <option value="open_ai">OpenAI API</option>
                  <option value="anthropic">Anthropic Claude API</option>
                  <option value="deep_seek">DeepSeek API</option>
                  <option value="open_router">OpenRouter API</option>
                  <option value="custom">
                    {localizeText(language, "Custom OpenAI-Compatible API", "Özel OpenAI Uyumlu API")}
                  </option>
                  <option value="disabled">
                    {localizeText(language, "Disabled (Offline Static Only)", "Kapalı (Yalnızca Çevrimdışı Statik Analiz)")}
                  </option>
                </select>
              </div>

              {/* Antigravity CLI Card */}
              <div className="p-4 rounded-lg bg-[#101116] border border-[#8046F3]/35 space-y-3.5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <Cpu className="w-4 h-4 text-[#A78BFA]" />
                    <span className="font-medium text-[14px]">Google Antigravity CLI (agy)</span>
                    <span className="px-2 py-0.5 rounded bg-[#8046F3]/25 text-[#A78BFA] text-[11px] font-medium">
                      {localizeText(language, "Primary", "Ana Sağlayıcı")}
                    </span>
                    <AgyBadge state={agyStatus?.state} language={language} />
                    {agyStatus?.cliVersion && (
                      <span className="px-2 py-0.5 rounded bg-[#14151C] border border-[#252630] text-[11px] font-mono text-[#9295A3]">
                        {agyStatus.cliVersion}
                      </span>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {agyStatus?.state === "cli_not_installed" && (
                      <button
                        type="button"
                        onClick={() => void handleInstallAgy()}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#8046F3] hover:bg-[#7038E0] text-white text-[12px] font-medium cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5" />
                        {localizeText(language, "Install CLI", "Antigravity CLI Kur")}
                      </button>
                    )}

                    <button
                      type="button"
                      disabled={agyBusy}
                      onClick={() => void handleLaunchAgyLogin()}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#1C1D26] hover:bg-[#252630] border border-[#252630] text-[12px] text-[#ECECF1] cursor-pointer disabled:opacity-50"
                    >
                      <LogIn className="w-3.5 h-3.5 text-[#A78BFA]" />
                      {agyStatus?.state === "connected"
                        ? localizeText(language, "Switch Account", "Hesabı Değiştir / Yeniden Giriş")
                        : localizeText(language, "Connect Google Account", "Google ile Giriş Yap")}
                    </button>

                    {agyStatus?.state === "connected" && (
                      <button
                        type="button"
                        disabled={agyBusy}
                        onClick={() => void handleLogoutAgy()}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#1C1D26] hover:bg-[#EF4444]/15 border border-[#252630] text-[12px] text-[#9295A3] hover:text-[#EF4444] cursor-pointer disabled:opacity-50"
                      >
                        <LogOut className="w-3.5 h-3.5" />
                        {localizeText(language, "Log Out", "Çıkış Yap")}
                      </button>
                    )}

                    <button
                      type="button"
                      disabled={agyBusy}
                      onClick={() =>
                        void handleTestProvider("antigravity_cli", draft.antigravityModel)
                      }
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#8046F3] hover:bg-[#7038E0] text-white text-[12px] font-medium cursor-pointer disabled:opacity-50"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${agyBusy ? "animate-spin" : ""}`} />
                      {localizeText(language, "Test & Refresh Quota", "Yenile & Limit Gör")}
                    </button>
                  </div>
                </div>

                {/* Model selector + custom entry */}
                <div className="flex flex-wrap items-center gap-3 pt-1">
                  <span className="text-[12px] text-[#9295A3]">
                    {localizeText(language, "Model:", "Aktif Model:")}
                  </span>
                  <select
                    value={
                      agyModelOptions.includes(draft.antigravityModel)
                        ? draft.antigravityModel
                        : "__custom__"
                    }
                    onChange={(e) => {
                      if (e.target.value !== "__custom__") {
                        setDraft({ ...draft, antigravityModel: e.target.value });
                      }
                    }}
                    className="px-2.5 py-1.5 rounded-lg bg-[#14151C] border border-[#252630] text-[12.5px] text-[#ECECF1]"
                  >
                    {agyModelOptions.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                    {!agyModelOptions.includes(draft.antigravityModel) &&
                      draft.antigravityModel && (
                        <option value="__custom__">{draft.antigravityModel}</option>
                      )}
                  </select>
                  <input
                    type="text"
                    value={draft.antigravityModel}
                    onChange={(e) =>
                      setDraft({ ...draft, antigravityModel: e.target.value })
                    }
                    placeholder={localizeText(language, "or custom model slug", "veya özel model adı yazın")}
                    className="w-56 px-2.5 py-1.5 rounded-lg bg-[#14151C] border border-[#252630] text-[12px] font-mono text-[#ECECF1]"
                  />
                </div>

                {(agyStatus?.message || providerTestMsg.antigravity_cli) && (
                  <div className="text-[12px] text-[#9295A3]">
                    {providerTestMsg.antigravity_cli || agyStatus?.message}
                    {agyStatus?.cliPath && (
                      <span className="block font-mono text-[11px] text-[#9295A3]/75 mt-0.5">
                        {agyStatus.cliPath}
                      </span>
                    )}
                  </div>
                )}

                {/* Live Quota Bars */}
                {agyStatus?.quotaGroups && agyStatus.quotaGroups.length > 0 && (
                  <div className="pt-2 border-t border-[#252630] space-y-2.5">
                    <div className="flex items-center gap-2 text-[12px] font-medium text-[#ECECF1]">
                      <Gauge className="w-3.5 h-3.5 text-[#A78BFA]" />
                      <span>
                        {localizeText(language, "Live Antigravity Usage & Quota Limits", "Canlı Antigravity Kullanım ve Kota Durumu")}
                      </span>
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      {agyStatus.quotaGroups.map((grp, gIdx) => (
                        <div
                          key={gIdx}
                          className="p-3 rounded-lg bg-[#0C0D12] border border-[#252630] space-y-2"
                        >
                          <div className="text-[12px] font-semibold text-[#ECECF1]">
                            {grp.groupName}
                          </div>
                          {grp.buckets.map((b, bIdx) => {
                            const pct = b.remainingPct ?? 0;
                            const barColor =
                              pct >= 50
                                ? "bg-[#22C55E]"
                                : pct >= 20
                                ? "bg-[#F59E0B]"
                                : "bg-[#EF4444]";
                            return (
                              <div key={bIdx} className="space-y-1">
                                <div className="flex items-center justify-between text-[11.5px]">
                                  <span className="text-[#9295A3]">{b.label}</span>
                                  <span className="font-mono text-[#ECECF1]">
                                    {b.remainingPct != null
                                      ? `%${b.remainingPct} ${localizeText(language, "left", "kalan")}`
                                      : b.rawSummary}
                                  </span>
                                </div>
                                {b.remainingPct != null && (
                                  <div className="h-1.5 rounded-full bg-[#1C1D26] overflow-hidden">
                                    <div
                                      className={`h-full rounded-full ${barColor}`}
                                      style={{ width: `${Math.max(2, Math.min(100, pct))}%` }}
                                    />
                                  </div>
                                )}
                                {b.resetTime && (
                                  <div className="text-[10.5px] text-[#9295A3]/75">
                                    {localizeText(language, "Resets:", "Yenilenme:")}{" "}
                                    {new Date(b.resetTime).toLocaleString()}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* Alternative Cloud Providers */}
              <div className="divide-y divide-[#252630] rounded-lg border border-[#252630] bg-[#101116]">
                {cloudProviders.map((cp) => (
                  <div key={cp.kind} className="p-3.5 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2.5">
                      <div className="flex items-center gap-2 min-w-[175px]">
                        <span className="text-[13px] font-medium">{cp.label}</span>
                        {cp.hasKey && (
                          <span className="text-[11px] text-[#22C55E] inline-flex items-center gap-1">
                            <CheckCircle2 className="w-3 h-3" />{" "}
                            {localizeText(language, "Saved", "Kayıtlı")}
                          </span>
                        )}
                      </div>

                      <select
                        value={cp.models.includes(cp.modelValue) ? cp.modelValue : "__custom__"}
                        onChange={(e) => {
                          if (e.target.value !== "__custom__") {
                            cp.onModelChange(e.target.value);
                          }
                        }}
                        className="px-2.5 py-1.5 rounded bg-[#14151C] border border-[#252630] text-[12px] text-[#ECECF1]"
                      >
                        {cp.models.map((m) => (
                          <option key={m} value={m}>
                            {m}
                          </option>
                        ))}
                        {!cp.models.includes(cp.modelValue) && cp.modelValue && (
                          <option value="__custom__">{cp.modelValue}</option>
                        )}
                      </select>

                      <input
                        type="text"
                        value={cp.modelValue}
                        onChange={(e) => cp.onModelChange(e.target.value)}
                        placeholder={localizeText(language, "Model ID", "Model kimliği")}
                        className="w-40 px-2.5 py-1.5 rounded bg-[#14151C] border border-[#252630] text-[11.5px] font-mono text-[#ECECF1]"
                      />

                      <div className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#14151C] border border-[#252630] flex-1 min-w-[160px]">
                        <input
                          type={showKey[cp.kind] ? "text" : "password"}
                          value={keyInputs[cp.secretKind]}
                          onChange={(e) =>
                            setKeyInputs({ ...keyInputs, [cp.secretKind]: e.target.value })
                          }
                          placeholder={
                            cp.hasKey
                              ? "••••••••••••••••••••"
                              : localizeText(language, "Enter API key", "API anahtarı girin")
                          }
                          className="w-full bg-transparent text-[12px] focus:outline-none"
                        />
                        <button
                          type="button"
                          onClick={() =>
                            setShowKey((p) => ({ ...p, [cp.kind]: !p[cp.kind] }))
                          }
                          className="text-[#9295A3] hover:text-white cursor-pointer"
                        >
                          {showKey[cp.kind] ? (
                            <EyeOff className="w-3.5 h-3.5" />
                          ) : (
                            <Eye className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>

                      <button
                        type="button"
                        onClick={() =>
                          void handleTestProvider(cp.kind, cp.modelValue, cp.secretKind)
                        }
                        className="px-3.5 py-1.5 rounded-lg bg-[#8046F3] hover:bg-[#7038E0] text-white text-[12px] font-medium cursor-pointer"
                      >
                        {localizeText(language, "Connect", "Bağla & Test Et")}
                      </button>
                    </div>
                    {providerTestMsg[cp.kind] && (
                      <div className="text-[11.5px] text-[#9295A3]">
                        {providerTestMsg[cp.kind]}
                      </div>
                    )}
                  </div>
                ))}

                {/* Custom OpenAI-compatible */}
                <div className="p-3.5 space-y-2">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="text-[13px] font-medium min-w-[160px]">
                      {localizeText(language, "Custom OpenAI-Compatible API", "Özel OpenAI Uyumlu API")}
                    </span>
                    <input
                      type="text"
                      value={draft.customApiBaseUrl}
                      onChange={(e) =>
                        setDraft({ ...draft, customApiBaseUrl: e.target.value })
                      }
                      placeholder="https://endpoint.example/v1"
                      className="px-2.5 py-1.5 rounded bg-[#14151C] border border-[#252630] text-[12px] flex-1 min-w-[180px]"
                    />
                    <input
                      type="text"
                      value={draft.customApiModel}
                      onChange={(e) =>
                        setDraft({ ...draft, customApiModel: e.target.value })
                      }
                      placeholder={localizeText(language, "Model ID", "Model adı")}
                      className="px-2.5 py-1.5 rounded bg-[#14151C] border border-[#252630] text-[12px] w-36"
                    />
                    <input
                      type="password"
                      value={keyInputs.custom_ai}
                      onChange={(e) =>
                        setKeyInputs({ ...keyInputs, custom_ai: e.target.value })
                      }
                      placeholder={presence.customAi ? "••••••" : "API key"}
                      className="px-2.5 py-1.5 rounded bg-[#14151C] border border-[#252630] text-[12px] w-36"
                    />
                    <button
                      type="button"
                      onClick={() =>
                        void handleTestProvider("custom", draft.customApiModel, "custom_ai")
                      }
                      className="px-3.5 py-1.5 rounded-lg bg-[#8046F3] hover:bg-[#7038E0] text-white text-[12px] font-medium cursor-pointer"
                    >
                      {localizeText(language, "Connect", "Bağla")}
                    </button>
                  </div>
                  {providerTestMsg.custom && (
                    <div className="text-[11.5px] text-[#9295A3]">{providerTestMsg.custom}</div>
                  )}
                </div>
              </div>
            </div>
          )}

          {section === "virustotal" && (
            <div className="rounded-xl bg-[#14151C] border border-[#252630] p-5 space-y-4">
              <div>
                <h2 className="text-[16px] font-semibold">VirusTotal API v3</h2>
                <p className="text-[12.5px] text-[#9295A3] mt-0.5">
                  {localizeText(language, "Used strictly for passive SHA-256 hash lookups and historical sandbox behavior summaries. Files are never auto-uploaded.", "Yalnızca pasif SHA-256 hash sorgusu ve geçmiş sandbox davranış özetleri için kullanılır. Dosyalar asla otomatik yüklenmez.")}
                </p>
              </div>

              <div className="flex items-center gap-3">
                <div className="flex-1 flex items-center gap-2 px-3 py-2 rounded-lg bg-[#0C0D12] border border-[#252630]">
                  <input
                    type={showKey.vt ? "text" : "password"}
                    value={keyInputs.virus_total}
                    onChange={(e) =>
                      setKeyInputs({ ...keyInputs, virus_total: e.target.value })
                    }
                    placeholder={
                      presence.virustotal
                        ? localizeText(language, "Stored in Windows Credential Manager (enter to replace)", "Windows Kimlik Bilgisi Yöneticisi'nde saklanıyor (değiştirmek için yazın)")
                        : localizeText(language, "Enter VirusTotal API v3 key", "VirusTotal API v3 anahtarını girin")
                    }
                    className="w-full bg-transparent text-[13px] focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowKey((p) => ({ ...p, vt: !p.vt }))}
                    className="text-[#9295A3] hover:text-white cursor-pointer"
                  >
                    {showKey.vt ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
                <button
                  type="button"
                  onClick={() => void handleSaveKey("virus_total")}
                  className="px-4 py-2 rounded-lg bg-[#1C1D26] hover:bg-[#252630] border border-[#252630] text-[13px] cursor-pointer"
                >
                  {localizeText(language, "Save Key", "Anahtarı Kaydet")}
                </button>
                <button
                  type="button"
                  onClick={() => void handleTestVt()}
                  className="px-4 py-2 rounded-lg bg-[#8046F3] hover:bg-[#7038E0] text-white text-[13px] font-medium cursor-pointer"
                >
                  {localizeText(language, "Test Connection", "Bağlantıyı Test Et")}
                </button>
              </div>

              <div className="flex items-center justify-between text-[12.5px] text-[#9295A3]">
                <span>
                  {localizeText(language, "Status:", "Durum:")}{" "}
                  <strong className={presence.virustotal ? "text-[#22C55E]" : "text-[#F59E0B]"}>
                    {presence.virustotal
                      ? localizeText(language, "Configured", "Yapılandırıldı")
                      : localizeText(language, "Not configured", "Ayarlanmadı")}
                  </strong>
                </span>
                {vtStatus && <span className="text-[#ECECF1]">{vtStatus}</span>}
              </div>

              <div className="flex items-center justify-between pt-2 border-t border-[#252630]">
                <span className="text-[13px]">
                  {localizeText(language, "Cache VirusTotal responses locally (hours)", "VirusTotal yanıtlarını yerel olarak önbellekte tut (saat)")}
                </span>
                <input
                  type="number"
                  min={0}
                  max={168}
                  value={draft.virustotalCacheHours}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      virustotalCacheHours: Math.max(0, Number(e.target.value) || 0),
                    })
                  }
                  className="w-24 px-2.5 py-1 rounded bg-[#0C0D12] border border-[#252630] text-[13px]"
                />
              </div>
            </div>
          )}

          {section === "tools" && (
            <div className="rounded-xl bg-[#14151C] border border-[#252630] p-5 space-y-4">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <h2 className="text-[16px] font-semibold">
                    {localizeText(language, "Static Analysis Tools", "Statik Analiz Araçları")}
                  </h2>
                  <p className="text-[12.5px] text-[#9295A3] mt-0.5">
                    {localizeText(language, "External tools run in isolated Windows Job Object processes with zero execution of target samples.", "Harici araçlar incelenen dosyaları çalıştırmadan yalıtılmış Windows Job Object süreçlerinde çalıştırılır.")}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void api.listAnalysisTools().then(setTools)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#1C1D26] hover:bg-[#252630] border border-[#252630] text-[12px] cursor-pointer shrink-0"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  {localizeText(language, "Refresh", "Araçları Yenile")}
                </button>
              </div>

              <div className="space-y-2.5">
                {tools.map((tool) => (
                  <div
                    key={tool.id}
                    className="p-3.5 rounded-lg bg-[#101116] border border-[#252630] flex items-center justify-between gap-4"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="text-[13.5px] font-medium">{tool.name}</span>
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] ${
                            tool.available
                              ? "bg-[#22C55E]/15 text-[#22C55E]"
                              : "bg-[#252630] text-[#9295A3]"
                          }`}
                        >
                          {tool.available
                            ? localizeText(language, "Available", "Kurulu")
                            : localizeText(language, "Not Installed", "Kurulu Değil")}
                        </span>
                      </div>
                      <div className="text-[11.5px] text-[#9295A3] font-mono truncate mt-0.5">
                        {tool.path ?? `${localizeText(language, "License", "Lisans")}: ${tool.license}`}
                      </div>
                    </div>
                    <span className="text-[11.5px] text-[#9295A3] shrink-0">{tool.license}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {section === "language" && (
            <div className="rounded-xl bg-[#14151C] border border-[#252630] p-5 space-y-4">
              <h2 className="text-[16px] font-semibold">
                {localizeText(language, "Language", "Dil Tercihi")}
              </h2>
              <div className="flex items-center justify-between">
                <span className="text-[13px] text-[#9295A3]">
                  {localizeText(language, "Application & AI report language", "Uygulama arayüzü ve yapay zekâ rapor dili")}
                </span>
                <select
                  value={draft.language}
                  onChange={(e) =>
                    setDraft({ ...draft, language: e.target.value as Language })
                  }
                  className="px-3.5 py-2 rounded-lg bg-[#0C0D12] border border-[#252630] text-[13px] text-[#ECECF1]"
                >
                  {languageOptions.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </select>
              </div>
              <p className="text-[11px] leading-relaxed text-[#777A89]">
                {t.languageCoverage}
              </p>
            </div>
          )}

          {section === "privacy" && (
            <div className="rounded-xl bg-[#14151C] border border-[#252630] p-5 space-y-4">
              <div>
                <h2 className="text-[16px] font-semibold">
                  {localizeText(language, "Privacy & Security Controls", "Gizlilik ve Güvenlik Kontrolleri")}
                </h2>
                <p className="text-[12.5px] text-[#9295A3] mt-0.5">
                  {localizeText(language, "Using cloud AI or Antigravity sends redacted metadata categories selected below to that service. Full raw binaries are never sent.", "Yapay zekâya yalnızca aşağıda seçtiğiniz gizli bilgileri maskelenmiş özet veriler gönderilir. Ham ikili dosyalar asla gönderilmez.")}
                </p>
              </div>

              <div className="space-y-3">
                <ToggleRow
                  label={
                    localizeText(language, "Send redacted file identity (name, SHA-256, entropy, type)", "Maskelenmiş dosya kimliğini gönder (ad, SHA-256, entropi, tür)")
                  }
                  checked={draft.dataSharing.sendFileIdentity}
                  onChange={(v) =>
                    setDraft({
                      ...draft,
                      dataSharing: { ...draft.dataSharing, sendFileIdentity: v },
                    })
                  }
                />
                <ToggleRow
                  label={
                    localizeText(language, "Send static analysis findings (PE headers, DIE, CAPA, YARA)", "Statik analiz ve satır bazlı kod bulgularını gönder (PE, DIE, CAPA, YARA)")
                  }
                  checked={draft.dataSharing.sendStaticFindings}
                  onChange={(v) =>
                    setDraft({
                      ...draft,
                      dataSharing: { ...draft.dataSharing, sendStaticFindings: v },
                    })
                  }
                />
                <ToggleRow
                  label={
                    localizeText(language, "Send VirusTotal summary & sandbox indicators", "VirusTotal özetini ve sandbox göstergelerini gönder")
                  }
                  checked={draft.dataSharing.sendVirustotalSummary}
                  onChange={(v) =>
                    setDraft({
                      ...draft,
                      dataSharing: { ...draft.dataSharing, sendVirustotalSummary: v },
                    })
                  }
                />
                <ToggleRow
                  label={
                    localizeText(language, "Send secret-redacted notable strings", "Token/anahtarları temizlenmiş önemli metinleri gönder")
                  }
                  checked={draft.dataSharing.sendRedactedStrings}
                  onChange={(v) =>
                    setDraft({
                      ...draft,
                      dataSharing: { ...draft.dataSharing, sendRedactedStrings: v },
                    })
                  }
                />
                <ToggleRow
                  label={
                    localizeText(language, "Deep static analysis by default (DIE, FLOSS, CAPA)", "Varsayılan olarak derin statik analiz çalıştır (DIE, FLOSS, CAPA)")
                  }
                  checked={draft.deepAnalysisDefault}
                  onChange={(v) => setDraft({ ...draft, deepAnalysisDefault: v })}
                />
              </div>
            </div>
          )}

          {section === "storage" && (
            <div className="rounded-xl bg-[#14151C] border border-[#252630] p-5 space-y-4">
              <h2 className="text-[16px] font-semibold">
                {localizeText(language, "Local SQLite Storage", "Yerel SQLite Depolama")}
              </h2>
              <ToggleRow
                label={
                  localizeText(language, "Keep analysis history locally (metadata & reports only; binaries are never stored)", "Analiz geçmişini yerelde sakla (yalnızca raporlar tutulur, şüpheli dosyalar kopyalanmaz)")
                }
                checked={draft.keepHistoryLocally}
                onChange={(v) => setDraft({ ...draft, keepHistoryLocally: v })}
              />
              <div className="flex items-center justify-between">
                <span className="text-[13px] text-[#9295A3]">
                  {localizeText(language, "Retention period (days)", "Saklama süresi (gün)")}
                </span>
                <select
                  value={draft.historyRetentionDays}
                  onChange={(e) =>
                    setDraft({ ...draft, historyRetentionDays: Number(e.target.value) })
                  }
                  className="px-3 py-1.5 rounded-lg bg-[#0C0D12] border border-[#252630] text-[13px]"
                >
                  <option value={7}>{localizeText(language, "7 days", "7 gün")}</option>
                  <option value={30}>{localizeText(language, "30 days", "30 gün")}</option>
                  <option value={90}>{localizeText(language, "90 days", "90 gün")}</option>
                  <option value={0}>{localizeText(language, "Keep indefinitely", "Süresiz sakla")}</option>
                </select>
              </div>
            </div>
          )}

          {section === "about" && (
            <div className="rounded-xl bg-[#14151C] border border-[#252630] p-5 space-y-3 text-[13px]">
              <div className="text-[16px] font-semibold text-[#ECECF1]">104Defender v0.1.0</div>
              <div className="text-[#A78BFA] font-medium">Don't just detect. Understand.</div>
              <p className="text-[#9295A3] leading-relaxed">
                {localizeText(language, "104Defender performs non-executing static binary and code inspection, Authenticode trust checks, YARA-X rule matching, passive threat intelligence correlation, and AI-assisted explanation without running suspect samples or modifying system security settings.", "104Defender; şüpheli dosyaları, betikleri ve klasörleri bilgisayarınızda çalıştırmadan ve Windows güvenlik ayarlarını değiştirmeden statik olarak analiz eder, dijital imza ve YARA-X kurallarını doğrular, pasif tehdit istihbaratıyla ilişkilendirir ve herkesin anlayacağı netlikte açıklar.")}
              </p>
            </div>
          )}

          {/* Save / Reset Footer */}
          <div className="flex items-center justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={() => void handleReset()}
              className="px-4 py-2 rounded-lg bg-[#14151C] hover:bg-[#1C1D26] border border-[#252630] text-[13px] text-[#ECECF1] cursor-pointer"
            >
              {t.resetDefaults}
            </button>
            <button
              type="button"
              onClick={() => void handleSaveSettings()}
              className="px-5 py-2 rounded-lg bg-[#8046F3] hover:bg-[#7038E0] text-white text-[13px] font-medium cursor-pointer"
            >
              {t.saveSettings}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

const AgyBadge: React.FC<{ state?: ProviderStatusReport["state"]; language: Language }> = ({
  state,
  language,
}) => {
  switch (state) {
    case "connected":
      return (
        <span className="px-2 py-0.5 rounded-full bg-[#22C55E]/15 text-[#22C55E] text-[11px]">
          ● {localizeText(language, "Connected", "Bağlı")}
        </span>
      );
    case "auth_required":
    case "auth_expired":
      return (
        <span className="px-2 py-0.5 rounded-full bg-[#F59E0B]/15 text-[#F59E0B] text-[11px]">
          ● {localizeText(language, "Auth Required", "Giriş Gerekli")}
        </span>
      );
    case "rate_limited":
      return (
        <span className="px-2 py-0.5 rounded-full bg-[#F59E0B]/15 text-[#F59E0B] text-[11px]">
          ● {localizeText(language, "Rate Limited", "Limit Dolu")}
        </span>
      );
    case "cli_not_installed":
      return (
        <span className="px-2 py-0.5 rounded-full bg-[#252630] text-[#9295A3] text-[11px]">
          ● {localizeText(language, "CLI Not Installed", "Kurulu Değil")}
        </span>
      );
    default:
      return (
        <span className="px-2 py-0.5 rounded-full bg-[#252630] text-[#9295A3] text-[11px]">
          ● {localizeText(language, "Checking", "Kontrol Ediliyor")}
        </span>
      );
  }
};

const ToggleRow: React.FC<{
  label: string;
  checked: boolean;
  onChange: (v: boolean) => void;
}> = ({ label, checked, onChange }) => (
  <label className="flex items-center justify-between gap-4 cursor-pointer">
    <span className="text-[13px] text-[#ECECF1]/90">{label}</span>
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      onClick={() => onChange(!checked)}
      className={`w-10 h-5.5 rounded-full transition-colors p-0.5 shrink-0 cursor-pointer ${
        checked ? "bg-[#8046F3]" : "bg-[#252630]"
      }`}
    >
      <div
        className={`w-4.5 h-4.5 rounded-full bg-white transition-transform ${
          checked ? "translate-x-4.5" : "translate-x-0"
        }`}
      />
    </button>
  </label>
);
