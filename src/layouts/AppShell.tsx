import React from "react";
import { Clock, FileText, Minus, Settings, Square, X } from "lucide-react";
import logoImg from "../assets/logo.png";
import { api } from "../services/tauri";
import { getTranslations, type Language } from "../i18n/translations";
import { localizeText } from "../i18n/inline";

export type NavTab = "new" | "history" | "settings";

interface AppShellProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  language: Language;
  children: React.ReactNode;
}

export const AppShell: React.FC<AppShellProps> = ({
  activeTab,
  onSelectTab,
  language,
  children,
}) => {
  const t = getTranslations(language).nav;

  const navItems: { id: NavTab; label: string; icon: React.ReactNode }[] = [
    { id: "new", label: t.newAnalysis, icon: <FileText className="w-4 h-4" /> },
    { id: "history", label: t.history, icon: <Clock className="w-4 h-4" /> },
    { id: "settings", label: t.settings, icon: <Settings className="w-4 h-4" /> },
  ];

  return (
    <div className="flex h-screen w-screen bg-[#0C0D12] text-[#ECECF1] overflow-hidden border border-[#252630]/70">
      {/* Left Sidebar */}
      <aside className="w-[216px] shrink-0 bg-[#101116] border-r border-[#252630] flex flex-col">
        {/* Draggable brand zone using original transparent 104Defender logo */}
        <div
          data-tauri-drag-region
          className="px-4 pt-5 pb-4 flex flex-col items-center justify-center border-b border-[#252630]/40 cursor-default bg-transparent"
        >
          <img
            src={logoImg}
            alt="104Defender"
            draggable={false}
            data-tauri-drag-region
            className="w-38 h-auto object-contain bg-transparent pointer-events-none select-none"
          />
        </div>

        {/* Navigation */}
        <nav className="flex-1 px-3 py-4 space-y-1">
          {navItems.map((item) => {
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectTab(item.id)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-[13.5px] font-medium transition-colors cursor-pointer ${
                  isActive
                    ? "bg-gradient-to-r from-[#3D2278] to-[#261947] text-white border border-[#8046F3]/40"
                    : "text-[#9295A3] hover:text-[#ECECF1] hover:bg-[#1C1D26] border border-transparent"
                }`}
              >
                <span className={isActive ? "text-[#A78BFA]" : "text-[#9295A3]"}>
                  {item.icon}
                </span>
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="px-4 py-3 border-t border-[#252630]/60 text-[11px] text-[#9295A3]/70">
          v0.1.0 • {localizeText(language, "Static Engine", "Statik Analiz Motoru")}
        </div>
      </aside>

      {/* Main Content Area with custom top window titlebar */}
      <div className="flex-1 flex flex-col min-w-0 bg-[#0C0D12]">
        <header
          data-tauri-drag-region
          className="h-9 shrink-0 flex items-center justify-end px-2 select-none"
        >
          <div className="flex items-center gap-0.5">
            <button
              type="button"
              aria-label="Minimize"
              onClick={() => void api.windowMinimize()}
              className="w-9 h-7 flex items-center justify-center rounded hover:bg-[#1C1D26] text-[#9295A3] hover:text-[#ECECF1] transition-colors cursor-pointer"
            >
              <Minus className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              aria-label="Maximize"
              onClick={() => void api.windowToggleMaximize()}
              className="w-9 h-7 flex items-center justify-center rounded hover:bg-[#1C1D26] text-[#9295A3] hover:text-[#ECECF1] transition-colors cursor-pointer"
            >
              <Square className="w-3 h-3" />
            </button>
            <button
              type="button"
              aria-label="Close"
              onClick={() => void api.windowClose()}
              className="w-9 h-7 flex items-center justify-center rounded hover:bg-[#EF4444]/20 text-[#9295A3] hover:text-[#EF4444] transition-colors cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto px-8 pb-8">{children}</main>
      </div>
    </div>
  );
};
