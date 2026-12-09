export type Language =
  | "en"
  | "tr"
  | "es"
  | "fr"
  | "de"
  | "pt-BR"
  | "it"
  | "ru"
  | "zh-CN"
  | "ja"
  | "ko"
  | "hi"
  | "ar";

export const languageOptions: ReadonlyArray<{ value: Language; label: string }> = [
  { value: "tr", label: "Türkçe" },
  { value: "en", label: "English (United States)" },
  { value: "es", label: "Español" },
  { value: "fr", label: "Français" },
  { value: "de", label: "Deutsch" },
  { value: "pt-BR", label: "Português (Brasil)" },
  { value: "it", label: "Italiano" },
  { value: "ru", label: "Русский" },
  { value: "zh-CN", label: "简体中文" },
  { value: "ja", label: "日本語" },
  { value: "ko", label: "한국어" },
  { value: "hi", label: "हिन्दी" },
  { value: "ar", label: "العربية" },
];

export const localeTags: Record<Language, string> = {
  en: "en-US", tr: "tr-TR", es: "es-ES", fr: "fr-FR", de: "de-DE",
  "pt-BR": "pt-BR", it: "it-IT", ru: "ru-RU", "zh-CN": "zh-CN",
  ja: "ja-JP", ko: "ko-KR", hi: "hi-IN", ar: "ar",
};

export const translations = {
  en: {
    nav: {
      newAnalysis: "New Analysis",
      history: "History",
      settings: "Settings",
    },
    home: {
      dragDropTitle: "Drag & drop a file or folder",
      dropActive: "Release to inspect safely",
      browseFiles: "Browse File",
      browseFolder: "Browse Folder",
      urlPlaceholder: "Paste a URL (e.g. https://example.com/file.exe)",
      urlSafetyNote: "This app never opens or visits the target. VirusTotal (if configured) and URLhaus receive the URL without credentials, query, or fragment; URLScan.io receives only the host.",
      startAnalysis: "Start Analysis",
      startingAnalysis: "Preparing analysis…",
      nonExecutionNote: "Files, scripts, and folders are analyzed without execution.",
      selectedFile: "Selected target",
      selectedFolder: "Selected folder",
      itemsLabel: "files",
      archivePasswordPlaceholder: "Optional archive password (if encrypted)",
      clearSelection: "Clear",
    },
    progress: {
      title: "Analysis in Progress",
      elapsed: "Elapsed",
      currentStep: "Current step",
      backgroundNote: "Analysis runs securely in the background. You do not need to interact continuously.",
      liveLog: "Live Analysis Log",
      technicalHidden: "Click to view real-time backend logs",
      cancel: "Cancel Analysis",
      stages: {
        file_identification: "File identification",
        static_analysis: "Static analysis",
        threat_intelligence: "VirusTotal intelligence",
        behavior_analysis: "Behavior analysis",
        evidence_correlation: "Evidence correlation",
        ai_investigation: "AI investigation",
        report_generation: "Report generation",
      },
    },
    report: {
      title: "Analysis Report",
      completedBadge: "Analysis Completed (100%)",
      artifact: "Artifact",
      notAvailable: "N/A",
      noSignatureCheck: "No signature check",
      metadata: "Metadata",
      magicHeader: "Magic Header",
      shannonEntropy: "Shannon Entropy",
      digitalSignature: "Digital Signature",
      notApplicable: "Not applicable",
      limitationsNoted: (count: number) => `${count} limitation(s) noted`,
      allChecksCompleted: "All configured static analyzers completed without missing dependencies.",
      verdictLabel: "Security Verdict",
      riskLabel: "Risk Level",
      confidence: "Verdict Confidence",
      coverage: "Analysis Coverage",
      vtDetection: "VirusTotal Detection",
      exportPdf: "Export PDF",
      exportJson: "Export JSON",
      copySummary: "Copy Summary",
      viewTechnical: "View Technical Details",
      newAnalysis: "New Analysis",
      aiSummary: "AI Summary",
      staticSummary: "Summary",
      sections: {
        plainOverview: "In Plain Language",
        whatIsIt: "What is this?",
        whyVerdict: "Why did it get this verdict?",
        whatToDo: "What should I do?",
        executiveSummary: "Executive Summary",
        fileInfo: "File Information",
        folderContents: "Folder Inventory & Inspected Files",
        codeInspection: "Line-by-Line Code & Script Inspection",
        behaviorAnalysis: "Behavior Analysis",
        targetedData: "Targeted Data",
        networkIndicators: "Network Indicators",
        technicalEvidence: "Technical Evidence",
        virustotalResults: "VirusTotal Results",
        developerTraces: "Technical Origin and Developer Traces",
        falsePositive: "False Positive Investigation",
        limitations: "Analysis Limitations",
        recommendations: "Recommendations",
      },
    },
    history: {
      title: "Analysis History",
      searchPlaceholder: "Search by file name, URL, or hash...",
      clearHistory: "Clear History",
      empty: "No analysis records yet.",
      loadFailed: "Analysis history could not be loaded. Check the local database and retry.",
      viewReport: "View Report",
      columns: {
        fileName: "File / Target",
        date: "Analysis Date",
        threatType: "Threat Type",
        riskLevel: "Security Verdict",
        vtResult: "VirusTotal Result",
        action: "Report",
      },
    },
    settings: {
      title: "Settings",
      saveSettings: "Save Settings",
      resetDefaults: "Reset to Defaults",
      savedToast: "Settings saved",
      languageCoverage: "Main screens, settings, verdicts, and AI narratives are translated. Detailed technical findings in reports still fall back to English.",
    },
  },
  tr: {
    nav: {
      newAnalysis: "Yeni Analiz",
      history: "Geçmiş",
      settings: "Ayarlar",
    },
    home: {
      dragDropTitle: "Bir dosya veya klasörü sürükleyip bırakın",
      dropActive: "Güvenli inceleme için bırakın",
      browseFiles: "Dosya Seç",
      browseFolder: "Klasör Seç",
      urlPlaceholder: "Bir URL yapıştırın (ör. https://example.com/file.exe)",
      urlSafetyNote: "Uygulama hedef URL'yi açmaz veya ziyaret etmez. VirusTotal'e (yapılandırıldıysa) ve URLhaus'a kimlik bilgileri, sorgu parametreleri ve parçası çıkarılmış URL; URLScan.io'ya yalnızca alan adı gönderilir.",
      startAnalysis: "Analizi Başlat",
      startingAnalysis: "Analiz hazırlanıyor…",
      nonExecutionNote: "Dosyalar, betikler ve klasörler çalıştırılmadan statik olarak incelenir.",
      selectedFile: "Seçilen dosya",
      selectedFolder: "Seçilen klasör",
      itemsLabel: "dosya",
      archivePasswordPlaceholder: "İsteğe bağlı arşiv parolası (şifreli ise)",
      clearSelection: "Temizle",
    },
    progress: {
      title: "Analiz Devam Ediyor",
      elapsed: "Geçen süre",
      currentStep: "Mevcut aşama",
      backgroundNote: "Analiz güvenli şekilde arka planda yürütülür. Sürekli etkileşim gerekmez.",
      liveLog: "Canlı Analiz Kaydı",
      technicalHidden: "Gerçek zamanlı backend loglarını görüntülemek için tıklayın",
      cancel: "Analizi İptal Et",
      stages: {
        file_identification: "Dosya kimliği",
        static_analysis: "Statik analiz",
        threat_intelligence: "VirusTotal istihbaratı",
        behavior_analysis: "Davranış analizi",
        evidence_correlation: "Kanıt ilişkilendirme",
        ai_investigation: "Yapay zekâ incelemesi",
        report_generation: "Rapor oluşturma",
      },
    },
    report: {
      title: "Analiz Raporu",
      completedBadge: "Analiz Tamamlandı (%100)",
      artifact: "İncelenen öğe",
      notAvailable: "Yok",
      noSignatureCheck: "İmza kontrolü yapılmadı",
      metadata: "Üstveri",
      magicHeader: "Dosya imzası (magic header)",
      shannonEntropy: "Shannon entropisi",
      digitalSignature: "Dijital imza",
      notApplicable: "Uygulanamaz",
      limitationsNoted: (count: number) => `${count} analiz sınırlaması var`,
      allChecksCompleted: "Yapılandırılmış statik analizler eksik araç olmadan tamamlandı.",
      verdictLabel: "Güvenlik Kararı",
      riskLabel: "Risk Seviyesi",
      confidence: "Karar Güveni",
      coverage: "Analiz Kapsamı",
      vtDetection: "VirusTotal Tespiti",
      exportPdf: "PDF Dışa Aktar",
      exportJson: "JSON Dışa Aktar",
      copySummary: "Özeti Kopyala",
      viewTechnical: "Teknik Detaylar",
      newAnalysis: "Yeni Analiz",
      aiSummary: "AI Özeti",
      staticSummary: "Özet",
      sections: {
        plainOverview: "Herkesin Anlayacağı Özet",
        whatIsIt: "Bu dosya / klasör nedir?",
        whyVerdict: "Neden bu sonuca varıldı?",
        whatToDo: "Kullanıcı olarak ne yapmalıyım?",
        executiveSummary: "Genel Değerlendirme",
        fileInfo: "Dosya ve Kimlik Bilgileri",
        folderContents: "Klasör İçeriği ve İncelenen Dosyalar",
        codeInspection: "Satır Satır Kod ve Betik İncelemesi",
        behaviorAnalysis: "Davranış Analizi",
        targetedData: "Hedeflenen Veriler",
        networkIndicators: "Ağ Göstergeleri",
        technicalEvidence: "Teknik Kanıtlar",
        virustotalResults: "VirusTotal Sonuçları",
        developerTraces: "Teknik Köken ve Geliştirici İzleri",
        falsePositive: "Yanlış Alarm (False Positive) İncelemesi",
        limitations: "Analiz Sınırlamaları",
        recommendations: "Öneriler",
      },
    },
    history: {
      title: "Analiz Geçmişi",
      searchPlaceholder: "Dosya adı, URL veya hash ara...",
      clearHistory: "Geçmişi Temizle",
      empty: "Henüz kayıtlı analiz bulunmuyor.",
      loadFailed: "Analiz geçmişi yüklenemedi. Yerel veritabanını kontrol edip yeniden deneyin.",
      viewReport: "Raporu Aç",
      columns: {
        fileName: "Dosya / Hedef",
        date: "Analiz Tarihi",
        threatType: "Tehdit Türü",
        riskLevel: "Güvenlik Kararı",
        vtResult: "VirusTotal Sonucu",
        action: "Rapor",
      },
    },
    settings: {
      title: "Ayarlar",
      saveSettings: "Ayarları Kaydet",
      resetDefaults: "Varsayılana Sıfırla",
      savedToast: "Ayarlar kaydedildi",
      languageCoverage: "Ana ekranlar, ayarlar, güvenlik kararları ve AI anlatımı çevrilidir; teknik raporlardaki ayrıntılı bulgular şimdilik İngilizcedir.",
    },
  },
} as const;

// These offline catalogs cover the primary navigation and actions. Untranslated
// technical copy falls back to English; no UI text is sent to a translation service.
const extraLocales: Partial<Record<Language, Record<string, string>>> = {
  es: {
    "nav.newAnalysis": "Nuevo análisis", "nav.history": "Historial", "nav.settings": "Ajustes",
    "home.dragDropTitle": "Arrastra y suelta un archivo o una carpeta", "home.browseFiles": "Elegir archivo", "home.browseFolder": "Elegir carpeta", "home.startAnalysis": "Iniciar análisis", "home.startingAnalysis": "Preparando análisis…", "home.nonExecutionNote": "Los archivos, scripts y carpetas se analizan sin ejecutarse.", "home.urlPlaceholder": "Pega una URL (por ejemplo, https://example.com/archivo.exe)", "home.urlSafetyNote": "La aplicación nunca abre la URL. VirusTotal y URLhaus reciben la URL sin credenciales, consulta ni fragmento; URLScan.io recibe solo el dominio.", "home.selectedFile": "Elemento seleccionado", "home.selectedFolder": "Carpeta seleccionada", "home.itemsLabel": "archivos", "home.clearSelection": "Borrar",
    "progress.title": "Análisis en curso", "progress.currentStep": "Paso actual", "progress.cancel": "Cancelar análisis", "progress.stages.file_identification": "Identificación del archivo", "progress.stages.static_analysis": "Análisis estático", "progress.stages.threat_intelligence": "Inteligencia de VirusTotal", "progress.stages.behavior_analysis": "Análisis de comportamiento", "progress.stages.evidence_correlation": "Correlación de evidencias", "progress.stages.ai_investigation": "Revisión con IA", "progress.stages.report_generation": "Generación del informe",
    "report.title": "Informe de análisis", "report.verdictLabel": "Veredicto de seguridad", "report.exportPdf": "Exportar PDF", "report.exportJson": "Exportar JSON", "report.sections.plainOverview": "En palabras sencillas", "report.sections.whatIsIt": "¿Qué es esto?", "report.sections.whyVerdict": "¿Por qué obtuvo este veredicto?", "report.sections.whatToDo": "¿Qué debo hacer?", "report.sections.executiveSummary": "Resumen ejecutivo", "report.sections.fileInfo": "Información del archivo", "report.sections.behaviorAnalysis": "Análisis de comportamiento", "report.sections.technicalEvidence": "Evidencia técnica", "report.sections.virustotalResults": "Resultados de VirusTotal", "report.sections.limitations": "Limitaciones del análisis", "report.sections.recommendations": "Recomendaciones",
    "history.title": "Historial de análisis", "history.empty": "Aún no hay análisis guardados.", "history.viewReport": "Ver informe", "history.columns.fileName": "Archivo / destino", "history.columns.date": "Fecha del análisis", "history.columns.threatType": "Tipo de amenaza", "history.columns.riskLevel": "Veredicto de seguridad", "history.columns.vtResult": "Resultado de VirusTotal", "history.columns.action": "Informe", "settings.title": "Ajustes", "settings.saveSettings": "Guardar ajustes", "settings.resetDefaults": "Restablecer valores", "settings.savedToast": "Ajustes guardados", "settings.languageCoverage": "Las pantallas principales, los ajustes y los veredictos están traducidos; los hallazgos técnicos detallados del informe siguen en inglés.",
  },
  fr: {
    "nav.newAnalysis": "Nouvelle analyse", "nav.history": "Historique", "nav.settings": "Paramètres",
    "home.dragDropTitle": "Glissez-déposez un fichier ou un dossier", "home.browseFiles": "Choisir un fichier", "home.browseFolder": "Choisir un dossier", "home.startAnalysis": "Lancer l’analyse", "home.startingAnalysis": "Préparation de l’analyse…", "home.nonExecutionNote": "Les fichiers, scripts et dossiers sont analysés sans être exécutés.", "home.urlPlaceholder": "Collez une URL (ex. https://example.com/fichier.exe)", "home.urlSafetyNote": "L’application n’ouvre jamais l’URL. VirusTotal et URLhaus reçoivent l’URL sans identifiants, paramètres ni fragment ; URLScan.io reçoit uniquement le domaine.", "home.selectedFile": "Élément sélectionné", "home.selectedFolder": "Dossier sélectionné", "home.itemsLabel": "fichiers", "home.clearSelection": "Effacer",
    "progress.title": "Analyse en cours", "progress.currentStep": "Étape actuelle", "progress.cancel": "Annuler l’analyse", "progress.stages.file_identification": "Identification du fichier", "progress.stages.static_analysis": "Analyse statique", "progress.stages.threat_intelligence": "Renseignements VirusTotal", "progress.stages.behavior_analysis": "Analyse comportementale", "progress.stages.evidence_correlation": "Corrélation des preuves", "progress.stages.ai_investigation": "Examen par l’IA", "progress.stages.report_generation": "Génération du rapport",
    "report.title": "Rapport d’analyse", "report.verdictLabel": "Verdict de sécurité", "report.exportPdf": "Exporter en PDF", "report.exportJson": "Exporter en JSON", "report.sections.plainOverview": "En termes simples", "report.sections.whatIsIt": "Qu’est-ce que c’est ?", "report.sections.whyVerdict": "Pourquoi ce verdict ?", "report.sections.whatToDo": "Que faire ?", "report.sections.executiveSummary": "Résumé exécutif", "report.sections.fileInfo": "Informations sur le fichier", "report.sections.behaviorAnalysis": "Analyse comportementale", "report.sections.technicalEvidence": "Éléments techniques", "report.sections.virustotalResults": "Résultats VirusTotal", "report.sections.limitations": "Limites de l’analyse", "report.sections.recommendations": "Recommandations",
    "history.title": "Historique des analyses", "history.empty": "Aucune analyse enregistrée.", "history.viewReport": "Voir le rapport", "history.columns.fileName": "Fichier / cible", "history.columns.date": "Date d’analyse", "history.columns.threatType": "Type de menace", "history.columns.riskLevel": "Verdict de sécurité", "history.columns.vtResult": "Résultat VirusTotal", "history.columns.action": "Rapport", "settings.title": "Paramètres", "settings.saveSettings": "Enregistrer les paramètres", "settings.resetDefaults": "Rétablir les valeurs par défaut", "settings.savedToast": "Paramètres enregistrés", "settings.languageCoverage": "Les écrans principaux, les paramètres et les verdicts sont traduits ; les détails techniques du rapport restent en anglais.",
  },
  de: {
    "nav.newAnalysis": "Neue Analyse", "nav.history": "Verlauf", "nav.settings": "Einstellungen",
    "home.dragDropTitle": "Datei oder Ordner hier ablegen", "home.browseFiles": "Datei auswählen", "home.browseFolder": "Ordner auswählen", "home.startAnalysis": "Analyse starten", "home.startingAnalysis": "Analyse wird vorbereitet…", "home.nonExecutionNote": "Dateien, Skripte und Ordner werden ohne Ausführung analysiert.", "home.urlPlaceholder": "URL einfügen (z. B. https://example.com/datei.exe)", "home.urlSafetyNote": "Die App öffnet die URL niemals. VirusTotal und URLhaus erhalten die URL ohne Zugangsdaten, Abfrageparameter und Fragment; URLScan.io erhält nur die Domain.", "home.selectedFile": "Ausgewähltes Element", "home.selectedFolder": "Ausgewählter Ordner", "home.itemsLabel": "Dateien", "home.clearSelection": "Leeren",
    "progress.title": "Analyse läuft", "progress.currentStep": "Aktueller Schritt", "progress.cancel": "Analyse abbrechen", "progress.stages.file_identification": "Dateiidentifikation", "progress.stages.static_analysis": "Statische Analyse", "progress.stages.threat_intelligence": "VirusTotal-Bedrohungsdaten", "progress.stages.behavior_analysis": "Verhaltensanalyse", "progress.stages.evidence_correlation": "Beweiskorrelation", "progress.stages.ai_investigation": "KI-Untersuchung", "progress.stages.report_generation": "Berichterstellung",
    "report.title": "Analysebericht", "report.verdictLabel": "Sicherheitsbewertung", "report.exportPdf": "PDF exportieren", "report.exportJson": "JSON exportieren", "report.sections.plainOverview": "Einfach erklärt", "report.sections.whatIsIt": "Was ist das?", "report.sections.whyVerdict": "Warum dieses Urteil?", "report.sections.whatToDo": "Was sollte ich tun?", "report.sections.executiveSummary": "Zusammenfassung", "report.sections.fileInfo": "Dateiinformationen", "report.sections.behaviorAnalysis": "Verhaltensanalyse", "report.sections.technicalEvidence": "Technische Belege", "report.sections.virustotalResults": "VirusTotal-Ergebnisse", "report.sections.limitations": "Einschränkungen der Analyse", "report.sections.recommendations": "Empfehlungen",
    "history.title": "Analyseverlauf", "history.empty": "Noch keine Analysen gespeichert.", "history.viewReport": "Bericht anzeigen", "history.columns.fileName": "Datei / Ziel", "history.columns.date": "Analysedatum", "history.columns.threatType": "Bedrohungstyp", "history.columns.riskLevel": "Sicherheitsurteil", "history.columns.vtResult": "VirusTotal-Ergebnis", "history.columns.action": "Bericht", "settings.title": "Einstellungen", "settings.saveSettings": "Einstellungen speichern", "settings.resetDefaults": "Auf Standard zurücksetzen", "settings.savedToast": "Einstellungen gespeichert", "settings.languageCoverage": "Hauptansichten, Einstellungen und Urteile sind übersetzt; detaillierte technische Berichtsfunde bleiben auf Englisch.",
  },
  "pt-BR": {
    "nav.newAnalysis": "Nova análise", "nav.history": "Histórico", "nav.settings": "Configurações",
    "home.dragDropTitle": "Arraste e solte um arquivo ou pasta", "home.browseFiles": "Selecionar arquivo", "home.browseFolder": "Selecionar pasta", "home.startAnalysis": "Iniciar análise", "home.startingAnalysis": "Preparando análise…", "home.nonExecutionNote": "Arquivos, scripts e pastas são analisados sem execução.", "home.urlPlaceholder": "Cole uma URL (ex.: https://example.com/arquivo.exe)", "home.urlSafetyNote": "O aplicativo nunca abre a URL. VirusTotal e URLhaus recebem a URL sem credenciais, consulta ou fragmento; o URLScan.io recebe apenas o domínio.", "home.selectedFile": "Item selecionado", "home.selectedFolder": "Pasta selecionada", "home.itemsLabel": "arquivos", "home.clearSelection": "Limpar",
    "progress.title": "Análise em andamento", "progress.currentStep": "Etapa atual", "progress.cancel": "Cancelar análise", "progress.stages.file_identification": "Identificação do arquivo", "progress.stages.static_analysis": "Análise estática", "progress.stages.threat_intelligence": "Inteligência do VirusTotal", "progress.stages.behavior_analysis": "Análise de comportamento", "progress.stages.evidence_correlation": "Correlação de evidências", "progress.stages.ai_investigation": "Investigação por IA", "progress.stages.report_generation": "Geração do relatório",
    "report.title": "Relatório de análise", "report.verdictLabel": "Veredito de segurança", "report.exportPdf": "Exportar PDF", "report.exportJson": "Exportar JSON", "report.sections.plainOverview": "Em linguagem simples", "report.sections.whatIsIt": "O que é isto?", "report.sections.whyVerdict": "Por que recebeu este veredito?", "report.sections.whatToDo": "O que devo fazer?", "report.sections.executiveSummary": "Resumo executivo", "report.sections.fileInfo": "Informações do arquivo", "report.sections.behaviorAnalysis": "Análise de comportamento", "report.sections.technicalEvidence": "Evidências técnicas", "report.sections.virustotalResults": "Resultados do VirusTotal", "report.sections.limitations": "Limitações da análise", "report.sections.recommendations": "Recomendações",
    "history.title": "Histórico de análises", "history.empty": "Nenhuma análise salva ainda.", "history.viewReport": "Ver relatório", "history.columns.fileName": "Arquivo / destino", "history.columns.date": "Data da análise", "history.columns.threatType": "Tipo de ameaça", "history.columns.riskLevel": "Veredito de segurança", "history.columns.vtResult": "Resultado do VirusTotal", "history.columns.action": "Relatório", "settings.title": "Configurações", "settings.saveSettings": "Salvar configurações", "settings.resetDefaults": "Restaurar padrões", "settings.savedToast": "Configurações salvas", "settings.languageCoverage": "As telas principais, configurações e vereditos estão traduzidos; detalhes técnicos dos relatórios ainda aparecem em inglês.",
  },
  it: {
    "nav.newAnalysis": "Nuova analisi", "nav.history": "Cronologia", "nav.settings": "Impostazioni",
    "home.dragDropTitle": "Trascina qui un file o una cartella", "home.browseFiles": "Scegli file", "home.browseFolder": "Scegli cartella", "home.startAnalysis": "Avvia analisi", "home.startingAnalysis": "Preparazione dell’analisi…", "home.nonExecutionNote": "File, script e cartelle vengono analizzati senza eseguirli.", "home.urlPlaceholder": "Incolla un URL (es. https://example.com/file.exe)", "home.urlSafetyNote": "L’app non apre mai l’URL. VirusTotal e URLhaus ricevono l’URL senza credenziali, parametri o frammento; URLScan.io riceve solo il dominio.", "home.selectedFile": "Elemento selezionato", "home.selectedFolder": "Cartella selezionata", "home.itemsLabel": "file", "home.clearSelection": "Cancella",
    "progress.title": "Analisi in corso", "progress.currentStep": "Fase corrente", "progress.cancel": "Annulla analisi", "progress.stages.file_identification": "Identificazione file", "progress.stages.static_analysis": "Analisi statica", "progress.stages.threat_intelligence": "Intelligence VirusTotal", "progress.stages.behavior_analysis": "Analisi del comportamento", "progress.stages.evidence_correlation": "Correlazione delle prove", "progress.stages.ai_investigation": "Indagine IA", "progress.stages.report_generation": "Generazione rapporto",
    "report.title": "Rapporto di analisi", "report.verdictLabel": "Verdetto di sicurezza", "report.exportPdf": "Esporta PDF", "report.exportJson": "Esporta JSON", "report.sections.plainOverview": "In parole semplici", "report.sections.whatIsIt": "Che cos’è?", "report.sections.whyVerdict": "Perché questo verdetto?", "report.sections.whatToDo": "Cosa devo fare?", "report.sections.executiveSummary": "Riepilogo esecutivo", "report.sections.fileInfo": "Informazioni sul file", "report.sections.behaviorAnalysis": "Analisi del comportamento", "report.sections.technicalEvidence": "Prove tecniche", "report.sections.virustotalResults": "Risultati VirusTotal", "report.sections.limitations": "Limiti dell’analisi", "report.sections.recommendations": "Raccomandazioni",
    "history.title": "Cronologia analisi", "history.empty": "Nessuna analisi salvata.", "history.viewReport": "Visualizza rapporto", "history.columns.fileName": "File / obiettivo", "history.columns.date": "Data analisi", "history.columns.threatType": "Tipo di minaccia", "history.columns.riskLevel": "Verdetto di sicurezza", "history.columns.vtResult": "Risultato VirusTotal", "history.columns.action": "Rapporto", "settings.title": "Impostazioni", "settings.saveSettings": "Salva impostazioni", "settings.resetDefaults": "Ripristina predefiniti", "settings.savedToast": "Impostazioni salvate", "settings.languageCoverage": "Schermate principali, impostazioni e verdetti sono tradotti; i dettagli tecnici dei rapporti restano in inglese.",
  },
  ru: {
    "nav.newAnalysis": "Новый анализ", "nav.history": "История", "nav.settings": "Настройки",
    "home.dragDropTitle": "Перетащите файл или папку", "home.browseFiles": "Выбрать файл", "home.browseFolder": "Выбрать папку", "home.startAnalysis": "Начать анализ", "home.startingAnalysis": "Подготовка анализа…", "home.nonExecutionNote": "Файлы, сценарии и папки анализируются без выполнения.", "home.urlPlaceholder": "Вставьте URL (например, https://example.com/file.exe)", "home.urlSafetyNote": "Приложение никогда не открывает URL. VirusTotal и URLhaus получают URL без учётных данных, параметров и фрагмента; URLScan.io получает только домен.", "home.selectedFile": "Выбранный объект", "home.selectedFolder": "Выбранная папка", "home.itemsLabel": "файлов", "home.clearSelection": "Очистить",
    "progress.title": "Анализ выполняется", "progress.currentStep": "Текущий этап", "progress.cancel": "Отменить анализ", "progress.stages.file_identification": "Идентификация файла", "progress.stages.static_analysis": "Статический анализ", "progress.stages.threat_intelligence": "Данные VirusTotal", "progress.stages.behavior_analysis": "Анализ поведения", "progress.stages.evidence_correlation": "Сопоставление доказательств", "progress.stages.ai_investigation": "Анализ ИИ", "progress.stages.report_generation": "Создание отчёта",
    "report.title": "Отчёт об анализе", "report.verdictLabel": "Вердикт безопасности", "report.exportPdf": "Экспорт PDF", "report.exportJson": "Экспорт JSON", "report.sections.plainOverview": "Простыми словами", "report.sections.whatIsIt": "Что это?", "report.sections.whyVerdict": "Почему вынесен такой вердикт?", "report.sections.whatToDo": "Что следует сделать?", "report.sections.executiveSummary": "Краткое резюме", "report.sections.fileInfo": "Сведения о файле", "report.sections.behaviorAnalysis": "Анализ поведения", "report.sections.technicalEvidence": "Технические доказательства", "report.sections.virustotalResults": "Результаты VirusTotal", "report.sections.limitations": "Ограничения анализа", "report.sections.recommendations": "Рекомендации",
    "history.title": "История анализов", "history.empty": "Сохранённых анализов пока нет.", "history.viewReport": "Открыть отчёт", "history.columns.fileName": "Файл / объект", "history.columns.date": "Дата анализа", "history.columns.threatType": "Тип угрозы", "history.columns.riskLevel": "Вердикт безопасности", "history.columns.vtResult": "Результат VirusTotal", "history.columns.action": "Отчёт", "settings.title": "Настройки", "settings.saveSettings": "Сохранить настройки", "settings.resetDefaults": "Сбросить настройки", "settings.savedToast": "Настройки сохранены", "settings.languageCoverage": "Основные экраны, настройки и вердикты переведены; подробные технические находки в отчётах пока на английском.",
  },
  "zh-CN": {
    "nav.newAnalysis": "新建分析", "nav.history": "历史记录", "nav.settings": "设置",
    "home.dragDropTitle": "拖放文件或文件夹", "home.browseFiles": "选择文件", "home.browseFolder": "选择文件夹", "home.startAnalysis": "开始分析", "home.startingAnalysis": "正在准备分析…", "home.nonExecutionNote": "文件、脚本和文件夹均在不执行的情况下进行分析。", "home.urlPlaceholder": "粘贴 URL（例如 https://example.com/file.exe）", "home.urlSafetyNote": "应用不会打开该 URL。VirusTotal 和 URLhaus 收到的 URL 会移除凭据、查询参数和片段；URLScan.io 仅收到域名。", "home.selectedFile": "已选项目", "home.selectedFolder": "已选文件夹", "home.itemsLabel": "个文件", "home.clearSelection": "清除",
    "progress.title": "正在分析", "progress.currentStep": "当前步骤", "progress.cancel": "取消分析", "progress.stages.file_identification": "文件识别", "progress.stages.static_analysis": "静态分析", "progress.stages.threat_intelligence": "VirusTotal 威胁情报", "progress.stages.behavior_analysis": "行为分析", "progress.stages.evidence_correlation": "证据关联", "progress.stages.ai_investigation": "AI 调查", "progress.stages.report_generation": "生成报告",
    "report.title": "分析报告", "report.verdictLabel": "安全判定", "report.exportPdf": "导出 PDF", "report.exportJson": "导出 JSON", "report.sections.plainOverview": "通俗说明", "report.sections.whatIsIt": "这是什么？", "report.sections.whyVerdict": "为什么得出此判定？", "report.sections.whatToDo": "我应该怎么做？", "report.sections.executiveSummary": "执行摘要", "report.sections.fileInfo": "文件信息", "report.sections.behaviorAnalysis": "行为分析", "report.sections.technicalEvidence": "技术证据", "report.sections.virustotalResults": "VirusTotal 结果", "report.sections.limitations": "分析限制", "report.sections.recommendations": "建议",
    "history.title": "分析历史", "history.empty": "暂无分析记录。", "history.viewReport": "查看报告", "history.columns.fileName": "文件 / 目标", "history.columns.date": "分析日期", "history.columns.threatType": "威胁类型", "history.columns.riskLevel": "安全判定", "history.columns.vtResult": "VirusTotal 结果", "history.columns.action": "报告", "settings.title": "设置", "settings.saveSettings": "保存设置", "settings.resetDefaults": "恢复默认设置", "settings.savedToast": "设置已保存", "settings.languageCoverage": "主要界面、设置和安全判定已翻译；报告中的详细技术发现仍以英文显示。",
  },
  ja: {
    "nav.newAnalysis": "新しい分析", "nav.history": "履歴", "nav.settings": "設定",
    "home.dragDropTitle": "ファイルまたはフォルダーをドロップ", "home.browseFiles": "ファイルを選択", "home.browseFolder": "フォルダーを選択", "home.startAnalysis": "分析を開始", "home.startingAnalysis": "分析を準備中…", "home.nonExecutionNote": "ファイル、スクリプト、フォルダーは実行せずに分析します。", "home.urlPlaceholder": "URL を貼り付け (例: https://example.com/file.exe)", "home.urlSafetyNote": "アプリは URL を開きません。VirusTotal と URLhaus には認証情報、クエリ、フラグメントを除いた URL を送り、URLScan.io にはホスト名のみを送ります。", "home.selectedFile": "選択した項目", "home.selectedFolder": "選択したフォルダー", "home.itemsLabel": "ファイル", "home.clearSelection": "クリア",
    "progress.title": "分析中", "progress.currentStep": "現在の手順", "progress.cancel": "分析をキャンセル", "progress.stages.file_identification": "ファイル識別", "progress.stages.static_analysis": "静的解析", "progress.stages.threat_intelligence": "VirusTotal 脅威情報", "progress.stages.behavior_analysis": "動作解析", "progress.stages.evidence_correlation": "証拠の照合", "progress.stages.ai_investigation": "AI 調査", "progress.stages.report_generation": "レポート生成",
    "report.title": "分析レポート", "report.verdictLabel": "セキュリティ判定", "report.exportPdf": "PDF を出力", "report.exportJson": "JSON を出力", "report.sections.plainOverview": "わかりやすい概要", "report.sections.whatIsIt": "これは何ですか？", "report.sections.whyVerdict": "この判定の理由", "report.sections.whatToDo": "何をすればよいですか？", "report.sections.executiveSummary": "概要", "report.sections.fileInfo": "ファイル情報", "report.sections.behaviorAnalysis": "動作分析", "report.sections.technicalEvidence": "技術的な証拠", "report.sections.virustotalResults": "VirusTotal の結果", "report.sections.limitations": "分析の制限", "report.sections.recommendations": "推奨事項",
    "history.title": "分析履歴", "history.empty": "分析履歴はありません。", "history.viewReport": "レポートを表示", "history.columns.fileName": "ファイル / 対象", "history.columns.date": "分析日", "history.columns.threatType": "脅威の種類", "history.columns.riskLevel": "セキュリティ判定", "history.columns.vtResult": "VirusTotal の結果", "history.columns.action": "レポート", "settings.title": "設定", "settings.saveSettings": "設定を保存", "settings.resetDefaults": "既定値に戻す", "settings.savedToast": "設定を保存しました", "settings.languageCoverage": "主要画面、設定、判定は翻訳済みです。詳細な技術的な調査結果は現在英語で表示されます。",
  },
  ko: {
    "nav.newAnalysis": "새 분석", "nav.history": "기록", "nav.settings": "설정",
    "home.dragDropTitle": "파일 또는 폴더를 끌어다 놓으세요", "home.browseFiles": "파일 선택", "home.browseFolder": "폴더 선택", "home.startAnalysis": "분석 시작", "home.startingAnalysis": "분석 준비 중…", "home.nonExecutionNote": "파일, 스크립트, 폴더를 실행하지 않고 분석합니다.", "home.urlPlaceholder": "URL 붙여넣기 (예: https://example.com/file.exe)", "home.urlSafetyNote": "앱은 URL을 열지 않습니다. VirusTotal과 URLhaus에는 인증 정보, 쿼리, 프래그먼트를 제거한 URL을 보내고 URLScan.io에는 호스트만 보냅니다.", "home.selectedFile": "선택한 항목", "home.selectedFolder": "선택한 폴더", "home.itemsLabel": "개 파일", "home.clearSelection": "지우기",
    "progress.title": "분석 진행 중", "progress.currentStep": "현재 단계", "progress.cancel": "분석 취소", "progress.stages.file_identification": "파일 식별", "progress.stages.static_analysis": "정적 분석", "progress.stages.threat_intelligence": "VirusTotal 위협 정보", "progress.stages.behavior_analysis": "동작 분석", "progress.stages.evidence_correlation": "증거 연관 분석", "progress.stages.ai_investigation": "AI 조사", "progress.stages.report_generation": "보고서 생성",
    "report.title": "분석 보고서", "report.verdictLabel": "보안 판정", "report.exportPdf": "PDF 내보내기", "report.exportJson": "JSON 내보내기", "report.sections.plainOverview": "쉽게 설명", "report.sections.whatIsIt": "이 항목은 무엇인가요?", "report.sections.whyVerdict": "이 판정이 나온 이유", "report.sections.whatToDo": "어떻게 해야 하나요?", "report.sections.executiveSummary": "요약", "report.sections.fileInfo": "파일 정보", "report.sections.behaviorAnalysis": "동작 분석", "report.sections.technicalEvidence": "기술 증거", "report.sections.virustotalResults": "VirusTotal 결과", "report.sections.limitations": "분석 제한 사항", "report.sections.recommendations": "권장 사항",
    "history.title": "분석 기록", "history.empty": "저장된 분석이 없습니다.", "history.viewReport": "보고서 보기", "history.columns.fileName": "파일 / 대상", "history.columns.date": "분석 날짜", "history.columns.threatType": "위협 유형", "history.columns.riskLevel": "보안 판정", "history.columns.vtResult": "VirusTotal 결과", "history.columns.action": "보고서", "settings.title": "설정", "settings.saveSettings": "설정 저장", "settings.resetDefaults": "기본값으로 재설정", "settings.savedToast": "설정을 저장했습니다", "settings.languageCoverage": "주요 화면, 설정, 판정은 번역되었습니다. 보고서의 자세한 기술 결과는 현재 영어로 표시됩니다.",
  },
  hi: {
    "nav.newAnalysis": "नया विश्लेषण", "nav.history": "इतिहास", "nav.settings": "सेटिंग",
    "home.dragDropTitle": "फ़ाइल या फ़ोल्डर यहाँ छोड़ें", "home.browseFiles": "फ़ाइल चुनें", "home.browseFolder": "फ़ोल्डर चुनें", "home.startAnalysis": "विश्लेषण शुरू करें", "home.startingAnalysis": "विश्लेषण तैयार हो रहा है…", "home.nonExecutionNote": "फ़ाइलों, स्क्रिप्ट और फ़ोल्डरों का विश्लेषण बिना चलाए किया जाता है।", "home.urlPlaceholder": "URL पेस्ट करें (जैसे https://example.com/file.exe)", "home.urlSafetyNote": "ऐप URL को कभी नहीं खोलता। VirusTotal और URLhaus को क्रेडेंशियल, क्वेरी और फ़्रैगमेंट हटाया हुआ URL मिलता है; URLScan.io को केवल होस्ट मिलता है।", "home.selectedFile": "चुनी गई वस्तु", "home.selectedFolder": "चुना गया फ़ोल्डर", "home.itemsLabel": "फ़ाइलें", "home.clearSelection": "हटाएँ",
    "progress.title": "विश्लेषण जारी है", "progress.currentStep": "वर्तमान चरण", "progress.cancel": "विश्लेषण रद्द करें", "progress.stages.file_identification": "फ़ाइल की पहचान", "progress.stages.static_analysis": "स्थिर विश्लेषण", "progress.stages.threat_intelligence": "VirusTotal खतरा जानकारी", "progress.stages.behavior_analysis": "व्यवहार विश्लेषण", "progress.stages.evidence_correlation": "साक्ष्य सहसंबंध", "progress.stages.ai_investigation": "AI जाँच", "progress.stages.report_generation": "रिपोर्ट बनाना",
    "report.title": "विश्लेषण रिपोर्ट", "report.verdictLabel": "सुरक्षा निर्णय", "report.exportPdf": "PDF निर्यात करें", "report.exportJson": "JSON निर्यात करें", "report.sections.plainOverview": "सरल भाषा में", "report.sections.whatIsIt": "यह क्या है?", "report.sections.whyVerdict": "यह निर्णय क्यों दिया गया?", "report.sections.whatToDo": "मुझे क्या करना चाहिए?", "report.sections.executiveSummary": "कार्यकारी सारांश", "report.sections.fileInfo": "फ़ाइल की जानकारी", "report.sections.behaviorAnalysis": "व्यवहार विश्लेषण", "report.sections.technicalEvidence": "तकनीकी साक्ष्य", "report.sections.virustotalResults": "VirusTotal परिणाम", "report.sections.limitations": "विश्लेषण की सीमाएँ", "report.sections.recommendations": "सुझाव",
    "history.title": "विश्लेषण इतिहास", "history.empty": "अभी कोई विश्लेषण सहेजा नहीं गया है।", "history.viewReport": "रिपोर्ट देखें", "history.columns.fileName": "फ़ाइल / लक्ष्य", "history.columns.date": "विश्लेषण तिथि", "history.columns.threatType": "खतरे का प्रकार", "history.columns.riskLevel": "सुरक्षा निर्णय", "history.columns.vtResult": "VirusTotal परिणाम", "history.columns.action": "रिपोर्ट", "settings.title": "सेटिंग", "settings.saveSettings": "सेटिंग सहेजें", "settings.resetDefaults": "डिफ़ॉल्ट पर रीसेट करें", "settings.savedToast": "सेटिंग सहेजी गई", "settings.languageCoverage": "मुख्य स्क्रीन, सेटिंग और निर्णय अनूदित हैं; रिपोर्ट के विस्तृत तकनीकी निष्कर्ष अभी अंग्रेज़ी में हैं।",
  },
  ar: {
    "nav.newAnalysis": "تحليل جديد", "nav.history": "السجل", "nav.settings": "الإعدادات",
    "home.dragDropTitle": "أفلت ملفًا أو مجلدًا هنا", "home.browseFiles": "اختيار ملف", "home.browseFolder": "اختيار مجلد", "home.startAnalysis": "بدء التحليل", "home.startingAnalysis": "جارٍ تجهيز التحليل…", "home.nonExecutionNote": "تُحلَّل الملفات والبرامج النصية والمجلدات دون تشغيلها.", "home.urlPlaceholder": "ألصق رابطًا (مثل https://example.com/file.exe)", "home.urlSafetyNote": "لا يفتح التطبيق الرابط مطلقًا. يُرسل إلى VirusTotal وURLhaus بعد حذف بيانات الاعتماد والاستعلام والجزء اللاحق؛ ولا يُرسل إلى URLScan.io سوى اسم المضيف.", "home.selectedFile": "العنصر المحدد", "home.selectedFolder": "المجلد المحدد", "home.itemsLabel": "ملفات", "home.clearSelection": "مسح",
    "progress.title": "التحليل جارٍ", "progress.currentStep": "الخطوة الحالية", "progress.cancel": "إلغاء التحليل", "progress.stages.file_identification": "تحديد الملف", "progress.stages.static_analysis": "التحليل الثابت", "progress.stages.threat_intelligence": "معلومات تهديدات VirusTotal", "progress.stages.behavior_analysis": "تحليل السلوك", "progress.stages.evidence_correlation": "ربط الأدلة", "progress.stages.ai_investigation": "تحقيق الذكاء الاصطناعي", "progress.stages.report_generation": "إنشاء التقرير",
    "report.title": "تقرير التحليل", "report.verdictLabel": "الحكم الأمني", "report.exportPdf": "تصدير PDF", "report.exportJson": "تصدير JSON", "report.sections.plainOverview": "شرح مبسّط", "report.sections.whatIsIt": "ما هذا؟", "report.sections.whyVerdict": "لماذا صدر هذا الحكم؟", "report.sections.whatToDo": "ما الذي ينبغي فعله؟", "report.sections.executiveSummary": "ملخص تنفيذي", "report.sections.fileInfo": "معلومات الملف", "report.sections.behaviorAnalysis": "تحليل السلوك", "report.sections.technicalEvidence": "الأدلة التقنية", "report.sections.virustotalResults": "نتائج VirusTotal", "report.sections.limitations": "قيود التحليل", "report.sections.recommendations": "التوصيات",
    "history.title": "سجل التحليلات", "history.empty": "لا توجد تحليلات محفوظة بعد.", "history.viewReport": "عرض التقرير", "history.columns.fileName": "الملف / الهدف", "history.columns.date": "تاريخ التحليل", "history.columns.threatType": "نوع التهديد", "history.columns.riskLevel": "الحكم الأمني", "history.columns.vtResult": "نتيجة VirusTotal", "history.columns.action": "التقرير", "settings.title": "الإعدادات", "settings.saveSettings": "حفظ الإعدادات", "settings.resetDefaults": "استعادة الإعدادات الافتراضية", "settings.savedToast": "تم حفظ الإعدادات", "settings.languageCoverage": "الشاشات الرئيسية والإعدادات والأحكام مترجمة؛ تظل النتائج التقنية التفصيلية في التقارير بالإنجليزية.",
  },
};

function mergeLocale(base: unknown, locale: Record<string, string> | undefined, prefix = ""): unknown {
  if (!base || typeof base !== "object" || Array.isArray(base)) return base;
  return Object.fromEntries(
    Object.entries(base).map(([key, value]) => {
      const path = prefix ? `${prefix}.${key}` : key;
      if (typeof value === "string" && locale?.[path]) return [key, locale[path]];
      if (typeof value === "object" && value !== null) return [key, mergeLocale(value, locale, path)];
      return [key, value];
    }),
  );
}

export function getTranslations(language: Language) {
  const base = language === "tr" ? translations.tr : translations.en;
  return mergeLocale(base, extraLocales[language]) as typeof translations.en;
}
