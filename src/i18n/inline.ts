import type { Language } from "./translations";

const settingsPhrases = [
  "Reset to defaults",
  "Key stored securely in Windows Credential Manager",
  "Testing connection...",
  "Error",
  "AI Providers",
  "Analysis Tools",
  "Language",
  "Privacy & Security",
  "Storage",
  "About",
  "Primary engine is Google Antigravity CLI. Cloud providers are never switched automatically without your explicit choice.",
  "Active Investigation Provider",
  "Choose which AI provider correlates redacted evidence (or disable AI for offline-only mode).",
  "Primary",
  "Custom OpenAI-Compatible API",
  "Disabled (Offline Static Only)",
  "Install CLI",
  "Switch Account",
  "Connect Google Account",
  "Log Out",
  "Test & Refresh Quota",
  "Model:",
  "or custom model slug",
  "Live Antigravity Usage & Quota Limits",
  "left",
  "Resets:",
  "Saved",
  "Model ID",
  "Enter API key",
  "Connect",
  "Used strictly for passive SHA-256 hash lookups and historical sandbox behavior summaries. Files are never auto-uploaded.",
  "Stored in Windows Credential Manager (enter to replace)",
  "Enter VirusTotal API v3 key",
  "Save Key",
  "Test Connection",
  "Status:",
  "Configured",
  "Not configured",
  "Cache VirusTotal responses locally (hours)",
  "Static Analysis Tools",
  "External tools run in isolated Windows Job Object processes with zero execution of target samples.",
  "Refresh",
  "Available",
  "Not Installed",
  "License",
  "Application & AI report language",
  "Privacy & Security Controls",
  "Using cloud AI or Antigravity sends redacted metadata categories selected below to that service. Full raw binaries are never sent.",
  "Send redacted file identity (name, SHA-256, entropy, type)",
  "Send static analysis findings (PE headers, DIE, CAPA, YARA)",
  "Send VirusTotal summary & sandbox indicators",
  "Send secret-redacted notable strings",
  "Deep static analysis by default (DIE, FLOSS, CAPA)",
  "Local SQLite Storage",
  "Keep analysis history locally (metadata & reports only; binaries are never stored)",
  "Retention period (days)",
  "7 days",
  "30 days",
  "90 days",
  "Keep indefinitely",
  "104Defender performs non-executing static binary and code inspection, Authenticode trust checks, YARA-X rule matching, passive threat intelligence correlation, and AI-assisted explanation without running suspect samples or modifying system security settings.",
  "Connected",
  "Auth Required",
  "Rate Limited",
  "CLI Not Installed",
  "Checking",
] as const;

// Keep each locale array aligned with settingsPhrases. Missing text falls back to
// English, while Turkish retains the original reviewed translations in the UI.
const settingsLocaleText: Partial<Record<Language, readonly string[]>> = {
  es: [
    "Restablecer valores predeterminados", "Clave guardada de forma segura en el Administrador de credenciales de Windows", "Probando conexión…", "Error", "Proveedores de IA", "Herramientas de análisis", "Idioma", "Privacidad y seguridad", "Almacenamiento", "Acerca de", "Google Antigravity CLI es el motor principal. Los proveedores en la nube nunca cambian automáticamente sin tu elección explícita.", "Proveedor de investigación activo", "Elige qué proveedor de IA correlaciona las evidencias redactadas o desactiva la IA para usar solo el análisis sin conexión.", "Principal", "API compatible con OpenAI personalizada", "Desactivado (solo análisis estático sin conexión)", "Instalar CLI", "Cambiar cuenta", "Conectar cuenta de Google", "Cerrar sesión", "Probar y actualizar cuota", "Modelo:", "o escribe el identificador de un modelo personalizado", "Uso y límites de cuota de Antigravity en directo", "restante", "Se restablece:", "Guardado", "ID del modelo", "Introduce la clave API", "Conectar", "Se usa solo para consultas pasivas de hashes SHA-256 y resúmenes históricos de comportamiento en sandbox. Los archivos nunca se suben automáticamente.", "Guardada en el Administrador de credenciales de Windows (escribe para reemplazarla)", "Introduce la clave de VirusTotal API v3", "Guardar clave", "Probar conexión", "Estado:", "Configurado", "No configurado", "Guardar respuestas de VirusTotal en caché local (horas)", "Herramientas de análisis estático", "Las herramientas externas se ejecutan en procesos aislados de Windows Job Object; las muestras nunca se ejecutan.", "Actualizar", "Disponible", "No instalado", "Licencia", "Idioma de la aplicación y de los informes de IA", "Controles de privacidad y seguridad", "Al usar IA en la nube o Antigravity, se envían a ese servicio las categorías de metadatos redactadas que selecciones. Nunca se envían los binarios originales.", "Enviar identidad redactada del archivo (nombre, SHA-256, entropía, tipo)", "Enviar hallazgos del análisis estático (cabeceras PE, DIE, CAPA, YARA)", "Enviar resumen de VirusTotal e indicadores de sandbox", "Enviar cadenas relevantes tras eliminar secretos", "Análisis estático profundo por defecto (DIE, FLOSS, CAPA)", "Almacenamiento SQLite local", "Guardar el historial localmente (solo metadatos e informes; nunca se almacenan binarios)", "Periodo de conservación (días)", "7 días", "30 días", "90 días", "Conservar indefinidamente", "104Defender inspecciona archivos binarios y código sin ejecutarlos, comprueba firmas Authenticode, aplica reglas YARA-X, correlaciona inteligencia de amenazas pasiva y genera explicaciones con IA sin ejecutar muestras ni modificar la seguridad del sistema.", "Conectado", "Se requiere autenticación", "Límite de solicitudes alcanzado", "CLI no instalada", "Comprobando",
  ],
  fr: [
    "Rétablir les paramètres par défaut", "Clé enregistrée en toute sécurité dans le Gestionnaire d’informations d’identification Windows", "Test de connexion…", "Erreur", "Fournisseurs d’IA", "Outils d’analyse", "Langue", "Confidentialité et sécurité", "Stockage", "À propos", "Google Antigravity CLI est le moteur principal. Aucun fournisseur cloud n’est sélectionné automatiquement sans votre accord explicite.", "Fournisseur d’investigation actif", "Choisissez le fournisseur d’IA qui corrèle les éléments expurgés, ou désactivez l’IA pour une analyse hors ligne uniquement.", "Principal", "API personnalisée compatible avec OpenAI", "Désactivé (analyse statique hors ligne uniquement)", "Installer la CLI", "Changer de compte", "Connecter un compte Google", "Se déconnecter", "Tester et actualiser le quota", "Modèle :", "ou saisir l’identifiant d’un modèle personnalisé", "Utilisation et quotas Antigravity en direct", "restant", "Réinitialisation :", "Enregistré", "Identifiant du modèle", "Saisir la clé API", "Connecter", "Utilisé uniquement pour les recherches passives de hachages SHA-256 et les résumés historiques de comportement en sandbox. Les fichiers ne sont jamais téléversés automatiquement.", "Stockée dans le Gestionnaire d’informations d’identification Windows (saisir pour remplacer)", "Saisir la clé VirusTotal API v3", "Enregistrer la clé", "Tester la connexion", "État :", "Configuré", "Non configuré", "Mettre en cache localement les réponses VirusTotal (heures)", "Outils d’analyse statique", "Les outils externes s’exécutent dans des processus isolés Windows Job Object ; les échantillons ne sont jamais exécutés.", "Actualiser", "Disponible", "Non installé", "Licence", "Langue de l’application et des rapports IA", "Contrôles de confidentialité et de sécurité", "L’utilisation de l’IA cloud ou d’Antigravity envoie à ce service les catégories de métadonnées expurgées sélectionnées ci-dessous. Les binaires bruts ne sont jamais envoyés.", "Envoyer l’identité expurgée du fichier (nom, SHA-256, entropie, type)", "Envoyer les résultats de l’analyse statique (en-têtes PE, DIE, CAPA, YARA)", "Envoyer le résumé VirusTotal et les indicateurs sandbox", "Envoyer les chaînes pertinentes après suppression des secrets", "Analyse statique approfondie par défaut (DIE, FLOSS, CAPA)", "Stockage SQLite local", "Conserver l’historique localement (métadonnées et rapports uniquement ; aucun binaire)", "Durée de conservation (jours)", "7 jours", "30 jours", "90 jours", "Conserver indéfiniment", "104Defender inspecte les fichiers binaires et le code sans les exécuter, vérifie la confiance Authenticode, applique les règles YARA-X, corrèle les renseignements passifs sur les menaces et fournit des explications assistées par IA sans lancer les échantillons ni modifier la sécurité du système.", "Connecté", "Authentification requise", "Limite de requêtes atteinte", "CLI non installée", "Vérification en cours",
  ],
  de: [
    "Auf Standardwerte zurücksetzen", "Schlüssel sicher im Windows-Anmeldeinformationsmanager gespeichert", "Verbindung wird getestet…", "Fehler", "KI-Anbieter", "Analysetools", "Sprache", "Datenschutz und Sicherheit", "Speicher", "Info", "Google Antigravity CLI ist die Hauptanalyse-Engine. Cloud-Anbieter werden niemals ohne Ihre ausdrückliche Auswahl automatisch gewechselt.", "Aktiver Untersuchungsanbieter", "Wählen Sie den KI-Anbieter für die Korrelation geschwärzter Belege oder deaktivieren Sie KI für eine reine Offline-Analyse.", "Primär", "Benutzerdefinierte OpenAI-kompatible API", "Deaktiviert (nur statische Offline-Analyse)", "CLI installieren", "Konto wechseln", "Google-Konto verbinden", "Abmelden", "Kontingent testen und aktualisieren", "Modell:", "oder benutzerdefinierte Modellkennung eingeben", "Live-Nutzung und Kontingentlimits von Antigravity", "übrig", "Zurücksetzung:", "Gespeichert", "Modell-ID", "API-Schlüssel eingeben", "Verbinden", "Wird ausschließlich für passive SHA-256-Hashabfragen und historische Sandbox-Verhaltensberichte verwendet. Dateien werden nie automatisch hochgeladen.", "Im Windows-Anmeldeinformationsmanager gespeichert (zum Ersetzen eingeben)", "VirusTotal-API-v3-Schlüssel eingeben", "Schlüssel speichern", "Verbindung testen", "Status:", "Konfiguriert", "Nicht konfiguriert", "VirusTotal-Antworten lokal zwischenspeichern (Stunden)", "Statische Analysetools", "Externe Tools laufen in isolierten Windows-Job-Object-Prozessen; untersuchte Dateien werden nie ausgeführt.", "Aktualisieren", "Verfügbar", "Nicht installiert", "Lizenz", "Sprache für App und KI-Berichte", "Datenschutz- und Sicherheitskontrollen", "Bei Cloud-KI oder Antigravity werden nur die unten ausgewählten, bereinigten Metadatenkategorien an den Dienst gesendet. Rohe Binärdateien werden nie übertragen.", "Bereinigte Dateiidentität senden (Name, SHA-256, Entropie, Typ)", "Ergebnisse der statischen Analyse senden (PE-Header, DIE, CAPA, YARA)", "VirusTotal-Zusammenfassung und Sandbox-Indikatoren senden", "Wichtige Zeichenfolgen nach Entfernung von Geheimnissen senden", "Standardmäßig tiefe statische Analyse (DIE, FLOSS, CAPA)", "Lokaler SQLite-Speicher", "Analyseverlauf lokal speichern (nur Metadaten und Berichte; keine Binärdateien)", "Aufbewahrungsdauer (Tage)", "7 Tage", "30 Tage", "90 Tage", "Unbegrenzt speichern", "104Defender untersucht Binärdateien und Code ohne Ausführung, prüft Authenticode-Vertrauen, wendet YARA-X-Regeln an, korreliert passive Bedrohungsdaten und erstellt KI-Erklärungen, ohne Samples auszuführen oder Systemeinstellungen zu ändern.", "Verbunden", "Authentifizierung erforderlich", "Anfragelimit erreicht", "CLI nicht installiert", "Wird geprüft",
  ],
  "pt-BR": [
    "Restaurar padrões", "Chave armazenada com segurança no Gerenciador de Credenciais do Windows", "Testando conexão…", "Erro", "Provedores de IA", "Ferramentas de análise", "Idioma", "Privacidade e segurança", "Armazenamento", "Sobre", "O Google Antigravity CLI é o mecanismo principal. Provedores em nuvem nunca são alternados automaticamente sem sua escolha explícita.", "Provedor de investigação ativo", "Escolha qual provedor de IA correlaciona evidências redigidas ou desative a IA para análise somente offline.", "Principal", "API personalizada compatível com OpenAI", "Desativado (somente análise estática offline)", "Instalar CLI", "Trocar conta", "Conectar conta do Google", "Sair", "Testar e atualizar cota", "Modelo:", "ou digite o identificador de um modelo personalizado", "Uso e limites de cota do Antigravity em tempo real", "restante", "Redefine:", "Salvo", "ID do modelo", "Digite a chave de API", "Conectar", "Usado somente para consultas passivas de hash SHA-256 e resumos históricos de comportamento em sandbox. Arquivos nunca são enviados automaticamente.", "Armazenada no Gerenciador de Credenciais do Windows (digite para substituir)", "Digite a chave do VirusTotal API v3", "Salvar chave", "Testar conexão", "Status:", "Configurado", "Não configurado", "Armazenar respostas do VirusTotal em cache local (horas)", "Ferramentas de análise estática", "Ferramentas externas são executadas em processos isolados do Windows Job Object; amostras nunca são executadas.", "Atualizar", "Disponível", "Não instalado", "Licença", "Idioma do aplicativo e dos relatórios de IA", "Controles de privacidade e segurança", "Ao usar IA na nuvem ou Antigravity, somente as categorias de metadados redigidas selecionadas abaixo são enviadas ao serviço. Binários brutos nunca são enviados.", "Enviar identidade redigida do arquivo (nome, SHA-256, entropia, tipo)", "Enviar resultados da análise estática (cabeçalhos PE, DIE, CAPA, YARA)", "Enviar resumo do VirusTotal e indicadores de sandbox", "Enviar strings relevantes após remover segredos", "Análise estática profunda por padrão (DIE, FLOSS, CAPA)", "Armazenamento SQLite local", "Manter histórico localmente (somente metadados e relatórios; binários nunca são armazenados)", "Período de retenção (dias)", "7 dias", "30 dias", "90 dias", "Manter indefinidamente", "O 104Defender inspeciona arquivos binários e código sem executá-los, verifica assinaturas Authenticode, aplica regras YARA-X, correlaciona inteligência passiva de ameaças e gera explicações com IA sem executar amostras nem alterar a segurança do sistema.", "Conectado", "Autenticação necessária", "Limite de solicitações atingido", "CLI não instalada", "Verificando",
  ],
  it: [
    "Ripristina valori predefiniti", "Chiave salvata in modo sicuro in Gestione credenziali di Windows", "Connessione in corso…", "Errore", "Provider IA", "Strumenti di analisi", "Lingua", "Privacy e sicurezza", "Archiviazione", "Informazioni", "Google Antigravity CLI è il motore principale. I provider cloud non vengono mai cambiati automaticamente senza una scelta esplicita.", "Provider di indagine attivo", "Scegli quale provider IA correla le prove oscurate oppure disattiva l’IA per l’analisi solo offline.", "Principale", "API personalizzata compatibile con OpenAI", "Disattivato (solo analisi statica offline)", "Installa CLI", "Cambia account", "Collega account Google", "Esci", "Verifica e aggiorna la quota", "Modello:", "oppure inserisci l’identificatore di un modello personalizzato", "Utilizzo e limiti quota Antigravity in tempo reale", "rimanenti", "Si reimposta:", "Salvato", "ID modello", "Inserisci la chiave API", "Connetti", "Usato solo per ricerche passive degli hash SHA-256 e riepiloghi storici del comportamento sandbox. I file non vengono mai caricati automaticamente.", "Salvata in Gestione credenziali di Windows (inserisci per sostituire)", "Inserisci la chiave VirusTotal API v3", "Salva chiave", "Verifica connessione", "Stato:", "Configurato", "Non configurato", "Memorizza localmente le risposte VirusTotal (ore)", "Strumenti di analisi statica", "Gli strumenti esterni vengono eseguiti in processi Windows Job Object isolati; i campioni non vengono mai eseguiti.", "Aggiorna", "Disponibile", "Non installato", "Licenza", "Lingua dell’app e dei rapporti IA", "Controlli di privacy e sicurezza", "L’uso di IA cloud o Antigravity invia al servizio solo le categorie di metadati oscurati selezionate qui sotto. I binari originali non vengono mai inviati.", "Invia l’identità oscurata del file (nome, SHA-256, entropia, tipo)", "Invia i risultati dell’analisi statica (intestazioni PE, DIE, CAPA, YARA)", "Invia riepilogo VirusTotal e indicatori sandbox", "Invia stringhe rilevanti dopo la rimozione dei segreti", "Analisi statica approfondita predefinita (DIE, FLOSS, CAPA)", "Archiviazione SQLite locale", "Conserva la cronologia localmente (solo metadati e rapporti; nessun binario)", "Periodo di conservazione (giorni)", "7 giorni", "30 giorni", "90 giorni", "Conserva per sempre", "104Defender analizza file binari e codice senza eseguirli, verifica l’attendibilità Authenticode, applica regole YARA-X, correla informazioni passive sulle minacce e genera spiegazioni IA senza eseguire campioni né modificare la sicurezza del sistema.", "Connesso", "Autenticazione richiesta", "Limite richieste raggiunto", "CLI non installata", "Controllo in corso",
  ],
  ru: [
    "Сбросить настройки", "Ключ безопасно сохранён в Диспетчере учётных данных Windows", "Проверка подключения…", "Ошибка", "Провайдеры ИИ", "Инструменты анализа", "Язык", "Конфиденциальность и безопасность", "Хранилище", "О программе", "Основной движок — Google Antigravity CLI. Облачные провайдеры не переключаются автоматически без вашего явного выбора.", "Активный провайдер расследования", "Выберите провайдера ИИ для сопоставления очищенных данных или отключите ИИ для автономного анализа.", "Основной", "Пользовательский API, совместимый с OpenAI", "Отключено (только автономный статический анализ)", "Установить CLI", "Сменить аккаунт", "Подключить аккаунт Google", "Выйти", "Проверить и обновить квоту", "Модель:", "или введите идентификатор своей модели", "Текущее использование и лимиты Antigravity", "осталось", "Сброс:", "Сохранено", "ID модели", "Введите API-ключ", "Подключить", "Используется только для пассивного поиска SHA-256 и исторических сводок поведения в песочнице. Файлы никогда не загружаются автоматически.", "Сохранён в Диспетчере учётных данных Windows (введите новый для замены)", "Введите ключ VirusTotal API v3", "Сохранить ключ", "Проверить подключение", "Статус:", "Настроено", "Не настроено", "Локально кэшировать ответы VirusTotal (часы)", "Инструменты статического анализа", "Внешние инструменты работают в изолированных процессах Windows Job Object; образцы не запускаются.", "Обновить", "Доступно", "Не установлено", "Лицензия", "Язык интерфейса и отчётов ИИ", "Настройки конфиденциальности и безопасности", "При использовании облачного ИИ или Antigravity службе передаются только выбранные ниже очищенные категории метаданных. Исходные бинарные файлы не отправляются.", "Отправлять очищенные сведения о файле (имя, SHA-256, энтропия, тип)", "Отправлять результаты статического анализа (заголовки PE, DIE, CAPA, YARA)", "Отправлять сводку VirusTotal и индикаторы песочницы", "Отправлять важные строки после удаления секретов", "Глубокий статический анализ по умолчанию (DIE, FLOSS, CAPA)", "Локальное хранилище SQLite", "Хранить историю локально (только метаданные и отчёты; бинарные файлы не сохраняются)", "Срок хранения (дни)", "7 дней", "30 дней", "90 дней", "Хранить бессрочно", "104Defender анализирует бинарные файлы и код без запуска, проверяет доверие Authenticode, применяет правила YARA-X, сопоставляет пассивные данные об угрозах и создаёт объяснения ИИ, не запуская образцы и не меняя настройки безопасности.", "Подключено", "Требуется вход", "Достигнут лимит запросов", "CLI не установлена", "Проверка",
  ],
  "zh-CN": [
    "恢复默认设置", "密钥已安全保存到 Windows 凭据管理器", "正在测试连接…", "错误", "AI 提供商", "分析工具", "语言", "隐私与安全", "存储", "关于", "Google Antigravity CLI 是主分析引擎。未经明确选择，绝不会自动切换云服务提供商。", "当前调查提供商", "选择用于关联脱敏证据的 AI 提供商，或关闭 AI 以仅进行离线分析。", "主要", "自定义 OpenAI 兼容 API", "已禁用（仅离线静态分析）", "安装 CLI", "切换账户", "连接 Google 账户", "退出登录", "测试并刷新配额", "模型：", "或输入自定义模型标识", "Antigravity 实时用量和配额限制", "剩余", "重置：", "已保存", "模型 ID", "输入 API 密钥", "连接", "仅用于被动 SHA-256 哈希查询和历史沙箱行为摘要。文件不会自动上传。", "保存在 Windows 凭据管理器中（输入新密钥以替换）", "输入 VirusTotal API v3 密钥", "保存密钥", "测试连接", "状态：", "已配置", "未配置", "在本地缓存 VirusTotal 响应（小时）", "静态分析工具", "外部工具在隔离的 Windows Job Object 进程中运行，不会执行待分析样本。", "刷新", "可用", "未安装", "许可证", "应用界面和 AI 报告语言", "隐私与安全控制", "使用云端 AI 或 Antigravity 时，仅会将你在下方选择的脱敏元数据类别发送给该服务。不会发送原始二进制文件。", "发送经过脱敏的文件信息（名称、SHA-256、熵、类型）", "发送静态分析结果（PE 头、DIE、CAPA、YARA）", "发送 VirusTotal 摘要和沙箱指标", "发送已清除机密信息的重要字符串", "默认进行深度静态分析（DIE、FLOSS、CAPA）", "本地 SQLite 存储", "在本地保留分析历史（仅元数据和报告；不存储二进制文件）", "保留期限（天）", "7 天", "30 天", "90 天", "永久保留", "104Defender 在不运行样本、不修改系统安全设置的情况下检查二进制文件和代码，验证 Authenticode 信任，匹配 YARA-X 规则，关联被动威胁情报，并生成 AI 辅助说明。", "已连接", "需要身份验证", "已达到速率限制", "未安装 CLI", "正在检查",
  ],
  ja: [
    "既定値に戻す", "キーは Windows 資格情報マネージャーに安全に保存されました", "接続をテスト中…", "エラー", "AI プロバイダー", "解析ツール", "言語", "プライバシーとセキュリティ", "ストレージ", "概要", "Google Antigravity CLI がメインエンジンです。明示的な選択なしにクラウドプロバイダーが自動で切り替わることはありません。", "現在の調査プロバイダー", "伏せ字処理した証拠を照合する AI プロバイダーを選ぶか、AI を無効にしてオフライン解析のみを行います。", "メイン", "カスタム OpenAI 互換 API", "無効（オフライン静的解析のみ）", "CLI をインストール", "アカウントを切り替え", "Google アカウントを接続", "ログアウト", "テストしてクォータを更新", "モデル：", "またはカスタムモデル ID を入力", "Antigravity の利用状況とクォータ上限", "残り", "リセット：", "保存済み", "モデル ID", "API キーを入力", "接続", "パッシブな SHA-256 ハッシュ検索と過去のサンドボックス動作概要にのみ使用します。ファイルが自動アップロードされることはありません。", "Windows 資格情報マネージャーに保存済み（置き換える場合は入力）", "VirusTotal API v3 キーを入力", "キーを保存", "接続をテスト", "状態：", "設定済み", "未設定", "VirusTotal の応答をローカルにキャッシュ（時間）", "静的解析ツール", "外部ツールは分離された Windows Job Object 内で動作し、解析対象を実行しません。", "更新", "利用可能", "未インストール", "ライセンス", "アプリと AI レポートの言語", "プライバシーとセキュリティの制御", "クラウド AI または Antigravity を使用すると、下で選択した伏せ字処理済みメタデータのみが送信されます。生のバイナリは送信されません。", "伏せ字処理済みのファイル情報を送信（名前、SHA-256、エントロピー、種類）", "静的解析の結果を送信（PE ヘッダー、DIE、CAPA、YARA）", "VirusTotal の概要とサンドボックス指標を送信", "秘密情報を除去した注目文字列を送信", "既定で詳細な静的解析を行う（DIE、FLOSS、CAPA）", "ローカル SQLite ストレージ", "解析履歴をローカルに保存（メタデータとレポートのみ。バイナリは保存しません）", "保存期間（日）", "7 日", "30 日", "90 日", "無期限で保存", "104Defender はサンプルを実行したりシステムのセキュリティ設定を変更したりせずに、バイナリとコードを検査し、Authenticode の信頼性を確認し、YARA-X ルールを照合し、受動的な脅威情報を関連付けて AI による説明を提供します。", "接続済み", "認証が必要", "レート制限中", "CLI 未インストール", "確認中",
  ],
  ko: [
    "기본값으로 재설정", "키가 Windows 자격 증명 관리자에 안전하게 저장되었습니다", "연결 테스트 중…", "오류", "AI 제공자", "분석 도구", "언어", "개인정보 및 보안", "저장소", "정보", "Google Antigravity CLI가 기본 엔진입니다. 명시적으로 선택하지 않으면 클라우드 제공자를 자동 전환하지 않습니다.", "활성 조사 제공자", "마스킹된 증거를 연관 분석할 AI 제공자를 선택하거나 AI를 끄고 오프라인 분석만 사용하세요.", "기본", "사용자 지정 OpenAI 호환 API", "비활성화됨(오프라인 정적 분석만)", "CLI 설치", "계정 전환", "Google 계정 연결", "로그아웃", "쿼터 테스트 및 새로고침", "모델:", "또는 사용자 지정 모델 ID 입력", "Antigravity 실시간 사용량 및 쿼터 한도", "남음", "초기화:", "저장됨", "모델 ID", "API 키 입력", "연결", "수동 SHA-256 해시 조회와 과거 샌드박스 동작 요약에만 사용됩니다. 파일은 자동 업로드되지 않습니다.", "Windows 자격 증명 관리자에 저장됨(교체하려면 입력)", "VirusTotal API v3 키 입력", "키 저장", "연결 테스트", "상태:", "구성됨", "구성되지 않음", "VirusTotal 응답을 로컬에 캐시(시간)", "정적 분석 도구", "외부 도구는 격리된 Windows Job Object 프로세스에서 실행되며 분석 대상 샘플은 실행하지 않습니다.", "새로고침", "사용 가능", "설치되지 않음", "라이선스", "앱 및 AI 보고서 언어", "개인정보 및 보안 제어", "클라우드 AI 또는 Antigravity 사용 시 아래에서 선택한 마스킹된 메타데이터 범주만 서비스로 전송됩니다. 원본 바이너리는 전송되지 않습니다.", "마스킹된 파일 정보 전송(이름, SHA-256, 엔트로피, 유형)", "정적 분석 결과 전송(PE 헤더, DIE, CAPA, YARA)", "VirusTotal 요약 및 샌드박스 지표 전송", "비밀정보를 제거한 주요 문자열 전송", "기본 심층 정적 분석(DIE, FLOSS, CAPA)", "로컬 SQLite 저장소", "분석 기록을 로컬에 보관(메타데이터와 보고서만, 바이너리는 저장하지 않음)", "보관 기간(일)", "7일", "30일", "90일", "무기한 보관", "104Defender는 샘플을 실행하거나 시스템 보안 설정을 변경하지 않고 바이너리와 코드를 검사하고 Authenticode 신뢰를 확인하며 YARA-X 규칙을 적용하고 수동 위협 정보를 연관 분석해 AI 설명을 제공합니다.", "연결됨", "인증 필요", "요청 한도 도달", "CLI가 설치되지 않음", "확인 중",
  ],
  hi: [
    "डिफ़ॉल्ट पर रीसेट करें", "कुंजी Windows क्रेडेंशियल मैनेजर में सुरक्षित रूप से सहेजी गई", "कनेक्शन जाँचा जा रहा है…", "त्रुटि", "AI प्रदाता", "विश्लेषण उपकरण", "भाषा", "गोपनीयता और सुरक्षा", "स्टोरेज", "परिचय", "Google Antigravity CLI मुख्य इंजन है। आपकी स्पष्ट अनुमति के बिना क्लाउड प्रदाता अपने-आप नहीं बदले जाते।", "सक्रिय जाँच प्रदाता", "मास्क किए गए साक्ष्यों का मिलान करने वाला AI प्रदाता चुनें या केवल ऑफ़लाइन विश्लेषण के लिए AI बंद करें।", "मुख्य", "कस्टम OpenAI-संगत API", "बंद (केवल ऑफ़लाइन स्थिर विश्लेषण)", "CLI इंस्टॉल करें", "खाता बदलें", "Google खाते से कनेक्ट करें", "लॉग आउट", "कोटा जाँचें और रीफ़्रेश करें", "मॉडल:", "या कस्टम मॉडल पहचान लिखें", "Antigravity का लाइव उपयोग और कोटा सीमा", "शेष", "रीसेट:", "सहेजा गया", "मॉडल ID", "API कुंजी दर्ज करें", "कनेक्ट करें", "केवल निष्क्रिय SHA-256 हैश खोज और पुराने सैंडबॉक्स व्यवहार सारांश के लिए उपयोग किया जाता है। फ़ाइलें कभी अपने-आप अपलोड नहीं होतीं।", "Windows क्रेडेंशियल मैनेजर में सहेजी गई (बदलने के लिए नई कुंजी दर्ज करें)", "VirusTotal API v3 कुंजी दर्ज करें", "कुंजी सहेजें", "कनेक्शन जाँचें", "स्थिति:", "कॉन्फ़िगर किया गया", "कॉन्फ़िगर नहीं किया गया", "VirusTotal प्रतिक्रियाएँ स्थानीय कैश में रखें (घंटे)", "स्थिर विश्लेषण उपकरण", "बाहरी उपकरण अलग Windows Job Object प्रक्रियाओं में चलते हैं; नमूनों को चलाया नहीं जाता।", "रीफ़्रेश करें", "उपलब्ध", "इंस्टॉल नहीं", "लाइसेंस", "ऐप और AI रिपोर्ट की भाषा", "गोपनीयता और सुरक्षा नियंत्रण", "क्लाउड AI या Antigravity का उपयोग करने पर नीचे चुनी गई मास्क की गई मेटाडेटा श्रेणियाँ ही भेजी जाती हैं। कच्ची बाइनरी कभी नहीं भेजी जाती।", "मास्क की गई फ़ाइल पहचान भेजें (नाम, SHA-256, एंट्रॉपी, प्रकार)", "स्थिर विश्लेषण निष्कर्ष भेजें (PE हेडर, DIE, CAPA, YARA)", "VirusTotal सारांश और सैंडबॉक्स संकेत भेजें", "गुप्त जानकारी हटाए गए प्रमुख स्ट्रिंग भेजें", "डिफ़ॉल्ट रूप से गहरा स्थिर विश्लेषण (DIE, FLOSS, CAPA)", "स्थानीय SQLite स्टोरेज", "विश्लेषण इतिहास स्थानीय रखें (केवल मेटाडेटा और रिपोर्ट; बाइनरी सहेजी नहीं जाती)", "रखने की अवधि (दिन)", "7 दिन", "30 दिन", "90 दिन", "अनिश्चित काल तक रखें", "104Defender नमूनों को चलाए या सिस्टम सुरक्षा बदले बिना बाइनरी और कोड की जाँच करता है, Authenticode भरोसा सत्यापित करता है, YARA-X नियम लागू करता है, निष्क्रिय खतरा जानकारी का मिलान करता है और AI-सहायता प्राप्त व्याख्या देता है।", "कनेक्टेड", "प्रमाणीकरण आवश्यक", "अनुरोध सीमा पूरी", "CLI इंस्टॉल नहीं है", "जाँच हो रही है",
  ],
  ar: [
    "إعادة الإعدادات الافتراضية", "حُفظ المفتاح بأمان في مدير بيانات اعتماد Windows", "جارٍ اختبار الاتصال…", "خطأ", "موفرو الذكاء الاصطناعي", "أدوات التحليل", "اللغة", "الخصوصية والأمان", "التخزين", "حول التطبيق", "Google Antigravity CLI هو المحرك الأساسي. لا يتم التبديل إلى موفري السحابة تلقائيًا دون اختيارك الصريح.", "موفر التحقيق النشط", "اختر موفر الذكاء الاصطناعي لربط الأدلة المنقحة أو عطّل الذكاء الاصطناعي للتحليل دون اتصال فقط.", "أساسي", "واجهة API مخصصة متوافقة مع OpenAI", "معطّل (تحليل ثابت دون اتصال فقط)", "تثبيت CLI", "تبديل الحساب", "ربط حساب Google", "تسجيل الخروج", "اختبار الحصة وتحديثها", "النموذج:", "أو أدخل معرّف نموذج مخصص", "استخدام Antigravity وحدود الحصة مباشرة", "متبقٍ", "إعادة التعيين:", "محفوظ", "معرّف النموذج", "أدخل مفتاح API", "اتصال", "يُستخدم فقط للاستعلامات السلبية عن SHA-256 وملخصات سلوك البيئة المعزولة السابقة. لا تُرفع الملفات تلقائيًا مطلقًا.", "محفوظ في مدير بيانات اعتماد Windows (أدخل قيمة جديدة للاستبدال)", "أدخل مفتاح VirusTotal API v3", "حفظ المفتاح", "اختبار الاتصال", "الحالة:", "تم الإعداد", "غير مُعدّ", "تخزين ردود VirusTotal مؤقتًا محليًا (بالساعات)", "أدوات التحليل الثابت", "تعمل الأدوات الخارجية في عمليات Windows Job Object معزولة ولا تشغّل العينات.", "تحديث", "متاح", "غير مثبت", "الترخيص", "لغة التطبيق وتقارير الذكاء الاصطناعي", "ضوابط الخصوصية والأمان", "عند استخدام الذكاء الاصطناعي السحابي أو Antigravity، تُرسل فئات البيانات الوصفية المنقحة التي تختارها أدناه فقط. لا تُرسل الملفات الثنائية الخام مطلقًا.", "إرسال هوية الملف المنقحة (الاسم، SHA-256، الإنتروبيا، النوع)", "إرسال نتائج التحليل الثابت (ترويسات PE وDIE وCAPA وYARA)", "إرسال ملخص VirusTotal ومؤشرات البيئة المعزولة", "إرسال السلاسل المهمة بعد إزالة الأسرار", "تحليل ثابت عميق افتراضيًا (DIE وFLOSS وCAPA)", "تخزين SQLite محلي", "الاحتفاظ بسجل التحليلات محليًا (بيانات وصفية وتقارير فقط؛ لا تُحفظ الملفات الثنائية)", "مدة الاحتفاظ (بالأيام)", "7 أيام", "30 يومًا", "90 يومًا", "الاحتفاظ إلى أجل غير مسمى", "يفحص 104Defender الملفات الثنائية والتعليمات البرمجية دون تشغيلها، ويتحقق من موثوقية Authenticode، ويطابق قواعد YARA-X، ويربط معلومات التهديدات السلبية، ويقدم شرحًا بمساعدة الذكاء الاصطناعي دون تشغيل العينات أو تغيير إعدادات أمان النظام.", "متصل", "المصادقة مطلوبة", "تم بلوغ حد الطلبات", "CLI غير مثبت", "جارٍ التحقق",
  ],
};

const settingsPhraseIndex = new Map<string, number>(settingsPhrases.map((phrase, index) => [phrase, index]));

const reportPhrases = [
  "URL (Passive Inspection)", "PE Structure", "Section", "Virtual Addr", "Raw Size", "Entropy", "Flags", "Inspection", "entries", "uncompressed", "Wrong Password", "Password Required", "Unencrypted", "Executable/flagged entries: ", "Entry", "Type", "code", "decoded", "Files Scanned", "Executables", "Code / Scripts", "Lines Inspected", "Credentials, query parameters, and fragments were removed from history and reputation lookups for privacy.", "URLScan historical observations", "Not a live scan", "Historical IP observations:", "No title", "Flagged malicious", "No malicious flag", "redirect observed", "Relative Path", "Size", "Signature / VT", "Findings", "malicious", "suspicious", "Signed", "Unsigned", "No behavioral artifacts were recorded in static capabilities or cloud sandbox summaries.", "No sensitive personal data paths or credential-store indicators matched static inspection.", "No domains, IPs, or URLs observed in static strings or sandbox telemetry.", "Malicious", "Suspicious", "Undetected", "Total Engines", "Vendor", "Category", "Detection Name", "Language", "Undetermined", "Compiler", "Packer / Protector", "None detected", "Likelihood: ", "Trigger context: ", "Supporting False-Positive Context", "None recorded.", "Contradicting / Malicious Evidence", "Signed:", "Yes (Valid)", "No", "Analyzed:", "files", "lines", "Copy", "Trojan vs. Mod/Tool Check",
] as const;

const reportLocaleText: Partial<Record<Language, readonly string[]>> = {
  es: ["URL (inspección pasiva)", "Estructura PE", "Sección", "Dirección virtual", "Tamaño sin comprimir", "Entropía", "Indicadores", "Inspección", "entradas", "descomprimido", "Contraseña incorrecta", "Se requiere contraseña", "Sin cifrar", "Entradas ejecutables o marcadas: ", "Entrada", "Tipo", "código", "decodificado", "Archivos analizados", "Ejecutables", "Código / scripts", "Líneas inspeccionadas", "Por privacidad, se eliminaron las credenciales, los parámetros de consulta y los fragmentos del historial y de las consultas de reputación.", "Observaciones históricas de URLScan", "No es un análisis en directo", "Observaciones históricas de IP:", "Sin título", "Marcado como malicioso", "Sin marca de contenido malicioso", "redirección observada", "Ruta relativa", "Tamaño", "Firma / VT", "Hallazgos", "malicioso", "sospechoso", "Firmado", "Sin firma", "No se registraron comportamientos en las capacidades estáticas ni en los resúmenes del sandbox en la nube.", "La inspección estática no encontró rutas de datos personales sensibles ni indicadores de almacenes de credenciales.", "No se observaron dominios, IP ni URL en cadenas estáticas ni en la telemetría del sandbox.", "Malicioso", "Sospechoso", "No detectado", "Motores totales", "Proveedor", "Categoría", "Nombre de detección", "Lenguaje", "No determinado", "Compilador", "Empaquetador / protector", "Ninguno detectado", "Probabilidad: ", "Contexto del hallazgo: ", "Contexto que respalda un falso positivo", "No hay datos registrados.", "Evidencia contradictoria o maliciosa", "Firmado:", "Sí (válida)", "No", "Analizado:", "archivos", "líneas", "Copiar", "Comprobación de troyano frente a mod/herramienta"],
  fr: ["URL (inspection passive)", "Structure PE", "Section", "Adresse virtuelle", "Taille brute", "Entropie", "Indicateurs", "Inspection", "entrées", "décompressé", "Mot de passe incorrect", "Mot de passe requis", "Non chiffré", "Entrées exécutables ou signalées : ", "Entrée", "Type", "code", "décodé", "Fichiers analysés", "Exécutables", "Code / scripts", "Lignes inspectées", "Pour protéger la confidentialité, les identifiants, paramètres de requête et fragments ont été supprimés de l’historique et des recherches de réputation.", "Observations historiques URLScan", "Pas une analyse en direct", "Observations historiques des IP :", "Sans titre", "Signalé comme malveillant", "Aucun signalement malveillant", "redirection observée", "Chemin relatif", "Taille", "Signature / VT", "Résultats", "malveillant", "suspect", "Signé", "Non signé", "Aucun comportement n’a été relevé dans les capacités statiques ni dans les résumés de sandbox cloud.", "L’inspection statique n’a relevé aucun chemin de données personnelles sensibles ni indicateur de stockage d’identifiants.", "Aucun domaine, IP ou URL observé dans les chaînes statiques ni dans la télémétrie sandbox.", "Malveillant", "Suspect", "Non détecté", "Nombre total de moteurs", "Fournisseur", "Catégorie", "Nom de détection", "Langage", "Indéterminé", "Compilateur", "Compresseur / protecteur", "Aucun détecté", "Probabilité : ", "Contexte du déclenchement : ", "Éléments en faveur d’un faux positif", "Aucun élément enregistré.", "Éléments contradictoires ou malveillants", "Signé :", "Oui (valide)", "Non", "Analysé :", "fichiers", "lignes", "Copier", "Vérification cheval de Troie ou mod/outil"],
  de: ["URL (passive Prüfung)", "PE-Struktur", "Abschnitt", "Virtuelle Adresse", "Rohgröße", "Entropie", "Flags", "Prüfung", "Einträge", "entpackt", "Falsches Passwort", "Passwort erforderlich", "Unverschlüsselt", "Ausführbare oder markierte Einträge: ", "Eintrag", "Typ", "Code", "dekodiert", "Gescannte Dateien", "Ausführbare Dateien", "Code / Skripte", "Geprüfte Zeilen", "Zum Schutz der Privatsphäre wurden Zugangsdaten, Abfrageparameter und Fragmente aus Verlauf und Reputationsabfragen entfernt.", "Historische URLScan-Beobachtungen", "Kein Live-Scan", "Historische IP-Beobachtungen:", "Kein Titel", "Als schädlich markiert", "Keine Schadsoftware-Markierung", "Weiterleitung beobachtet", "Relativer Pfad", "Größe", "Signatur / VT", "Ergebnisse", "schädlich", "verdächtig", "Signiert", "Nicht signiert", "In statischen Fähigkeiten und historischen Cloud-Sandbox-Berichten wurden keine Verhaltensartefakte erfasst.", "Die statische Prüfung fand keine Pfade zu sensiblen personenbezogenen Daten und keine Hinweise auf Zugangsdaten-Speicher.", "In statischen Zeichenfolgen oder Sandbox-Telemetrie wurden keine Domains, IPs oder URLs beobachtet.", "Schädlich", "Verdächtig", "Nicht erkannt", "Engines gesamt", "Anbieter", "Kategorie", "Erkennungsname", "Sprache", "Nicht bestimmt", "Compiler", "Packer / Schutz", "Nichts erkannt", "Wahrscheinlichkeit: ", "Auslöserkontext: ", "Hinweise für einen Fehlalarm", "Keine erfasst.", "Widersprüchliche oder schädliche Belege", "Signiert:", "Ja (gültig)", "Nein", "Analysiert:", "Dateien", "Zeilen", "Kopieren", "Prüfung auf Trojaner oder Mod/Tool"],
  "pt-BR": ["URL (inspeção passiva)", "Estrutura PE", "Seção", "Endereço virtual", "Tamanho bruto", "Entropia", "Sinalizadores", "Inspeção", "entradas", "descompactado", "Senha incorreta", "Senha necessária", "Sem criptografia", "Entradas executáveis ou sinalizadas: ", "Entrada", "Tipo", "código", "decodificado", "Arquivos analisados", "Executáveis", "Código / scripts", "Linhas inspecionadas", "Por privacidade, credenciais, parâmetros de consulta e fragmentos foram removidos do histórico e das consultas de reputação.", "Observações históricas do URLScan", "Não é uma verificação ao vivo", "Observações históricas de IP:", "Sem título", "Sinalizado como malicioso", "Sem sinalização maliciosa", "redirecionamento observado", "Caminho relativo", "Tamanho", "Assinatura / VT", "Resultados", "malicioso", "suspeito", "Assinado", "Sem assinatura", "Nenhum comportamento foi registrado em recursos estáticos ou resumos históricos de sandbox na nuvem.", "A inspeção estática não encontrou caminhos de dados pessoais sensíveis nem indicadores de armazenamento de credenciais.", "Nenhum domínio, IP ou URL foi observado em strings estáticas ou telemetria de sandbox.", "Malicioso", "Suspeito", "Não detectado", "Total de mecanismos", "Fornecedor", "Categoria", "Nome da detecção", "Linguagem", "Indeterminado", "Compilador", "Empacotador / protetor", "Nenhum detectado", "Probabilidade: ", "Contexto do acionamento: ", "Indícios que apoiam um falso positivo", "Nenhum registro.", "Evidências contraditórias ou maliciosas", "Assinado:", "Sim (válida)", "Não", "Analisado:", "arquivos", "linhas", "Copiar", "Verificação de trojan versus mod/ferramenta"],
  it: ["URL (ispezione passiva)", "Struttura PE", "Sezione", "Indirizzo virtuale", "Dimensione grezza", "Entropia", "Flag", "Ispezione", "voci", "decompresso", "Password errata", "Password richiesta", "Non crittografato", "Voci eseguibili o segnalate: ", "Voce", "Tipo", "codice", "decodificato", "File analizzati", "Eseguibili", "Codice / script", "Righe ispezionate", "Per tutelare la privacy, credenziali, parametri di query e frammenti sono stati rimossi dalla cronologia e dalle ricerche di reputazione.", "Osservazioni storiche URLScan", "Non è una scansione in tempo reale", "Osservazioni storiche IP:", "Nessun titolo", "Segnalato come dannoso", "Nessuna segnalazione dannosa", "reindirizzamento osservato", "Percorso relativo", "Dimensione", "Firma / VT", "Rilevamenti", "dannoso", "sospetto", "Firmato", "Non firmato", "Nessun artefatto comportamentale registrato nelle capacità statiche o nei riepiloghi sandbox cloud.", "L’ispezione statica non ha trovato percorsi verso dati personali sensibili né indicatori di archivi di credenziali.", "Nessun dominio, IP o URL osservato nelle stringhe statiche o nella telemetria sandbox.", "Dannoso", "Sospetto", "Non rilevato", "Motori totali", "Fornitore", "Categoria", "Nome rilevamento", "Linguaggio", "Non determinato", "Compilatore", "Packer / protezione", "Nessuno rilevato", "Probabilità: ", "Contesto dell’attivazione: ", "Elementi a supporto di un falso positivo", "Nessun elemento registrato.", "Prove contraddittorie o dannose", "Firmato:", "Sì (valida)", "No", "Analizzato:", "file", "righe", "Copia", "Verifica trojan rispetto a mod/strumento"],
  ru: ["URL (пассивная проверка)", "Структура PE", "Секция", "Виртуальный адрес", "Исходный размер", "Энтропия", "Флаги", "Проверка", "записей", "распаковано", "Неверный пароль", "Требуется пароль", "Не зашифрован", "Исполняемые или отмеченные записи: ", "Запись", "Тип", "код", "декодировано", "Проверено файлов", "Исполняемые файлы", "Код / сценарии", "Проверено строк кода", "Для защиты конфиденциальности из истории и запросов репутации удалены учётные данные, параметры запроса и фрагменты URL.", "Исторические наблюдения URLScan", "Это не текущая проверка", "Исторические наблюдения IP:", "Без заголовка", "Помечено как вредоносное", "Вредоносная отметка отсутствует", "обнаружено перенаправление", "Относительный путь", "Размер", "Подпись / VT", "Находки", "вредоносный", "подозрительный", "Подписан", "Не подписан", "В статических возможностях и сводках облачной песочницы поведенческих артефактов не зарегистрировано.", "Статическая проверка не выявила пути к чувствительным персональным данным или признаки хранилища учётных данных.", "В статических строках и телеметрии песочницы домены, IP и URL не обнаружены.", "Вредоносный", "Подозрительный", "Не обнаружен", "Всего движков", "Поставщик", "Категория", "Название обнаружения", "Язык", "Не определён", "Компилятор", "Упаковщик / защита", "Не обнаружено", "Вероятность: ", "Контекст срабатывания: ", "Признаки в пользу ложного срабатывания", "Записей нет.", "Противоречащие или вредоносные доказательства", "Подписан:", "Да (действительна)", "Нет", "Проанализировано:", "файлов", "строк", "Копировать", "Проверка на троян или мод/инструмент"],
  "zh-CN": ["URL（被动检查）", "PE 结构", "节", "虚拟地址", "原始大小", "熵", "标志", "检查", "个条目", "已解压", "密码错误", "需要密码", "未加密", "可执行或已标记条目：", "条目", "类型", "代码", "已解码", "已扫描文件", "可执行文件", "代码 / 脚本", "已检查行数", "出于隐私考虑，历史记录和信誉查询中已移除凭据、查询参数和片段。", "URLScan 历史观察", "不是实时扫描", "历史 IP 观察：", "无标题", "标记为恶意", "未标记为恶意", "观察到重定向", "相对路径", "大小", "签名 / VT", "发现", "恶意", "可疑", "已签名", "未签名", "静态能力和云端沙箱摘要中没有记录行为迹象。", "静态检查未发现指向敏感个人数据的路径或凭据存储指标。", "静态字符串或沙箱遥测中未观察到域名、IP 或 URL。", "恶意", "可疑", "未检测到", "引擎总数", "厂商", "类别", "检测名称", "语言", "未确定", "编译器", "加壳器 / 保护器", "未检测到", "可能性：", "触发背景：", "支持误报判断的线索", "没有记录。", "相反或恶意证据", "签名：", "是（有效）", "否", "分析时间：", "个文件", "行", "复制", "木马与 Mod/工具辨别"],
  ja: ["URL（パッシブ検査）", "PE 構造", "セクション", "仮想アドレス", "生サイズ", "エントロピー", "フラグ", "検査", "エントリ", "展開済み", "パスワードが違います", "パスワードが必要です", "暗号化なし", "実行可能またはフラグ付きのエントリ：", "エントリ", "種類", "コード", "デコード済み", "スキャンしたファイル", "実行可能ファイル", "コード / スクリプト", "確認した行数", "プライバシー保護のため、認証情報、クエリパラメーター、フラグメントは履歴とレピュテーション照会から削除されました。", "URLScan の過去の観測", "ライブスキャンではありません", "過去の IP 観測：", "タイトルなし", "悪意ありとしてマーク", "悪意ありのマークなし", "リダイレクトを観測", "相対パス", "サイズ", "署名 / VT", "検出結果", "悪意あり", "疑わしい", "署名済み", "未署名", "静的機能やクラウドサンドボックスの要約に行動の痕跡は記録されていません。", "静的検査では、機密性の高い個人データへのパスや資格情報ストアの指標は見つかりませんでした。", "静的文字列やサンドボックスのテレメトリーにドメイン、IP、URLは見つかりませんでした。", "悪意あり", "疑わしい", "未検出", "エンジン合計", "ベンダー", "カテゴリ", "検出名", "言語", "不明", "コンパイラー", "パッカー / 保護機能", "検出なし", "可能性：", "検出の文脈：", "誤検知を支持する要素", "記録なし。", "矛盾する証拠または悪意ある証拠", "署名：", "はい（有効）", "いいえ", "解析日時：", "ファイル", "行", "コピー", "トロイの木馬と Mod/ツールの判別"],
  ko: ["URL(수동 검사)", "PE 구조", "섹션", "가상 주소", "원시 크기", "엔트로피", "플래그", "검사", "개 항목", "압축 해제됨", "잘못된 암호", "암호 필요", "암호화되지 않음", "실행 가능 또는 표시된 항목: ", "항목", "유형", "코드", "디코딩됨", "검사한 파일", "실행 파일", "코드 / 스크립트", "검사한 줄", "개인정보 보호를 위해 자격 증명, 쿼리 매개변수, 프래그먼트를 기록과 평판 조회에서 제거했습니다.", "URLScan 과거 관찰", "실시간 검사가 아닙니다", "과거 IP 관찰:", "제목 없음", "악성으로 표시됨", "악성 표시 없음", "리디렉션 관찰됨", "상대 경로", "크기", "서명 / VT", "탐지 결과", "악성", "의심", "서명됨", "서명되지 않음", "정적 기능이나 클라우드 샌드박스 요약에 동작 흔적이 기록되지 않았습니다.", "정적 검사에서 민감한 개인 데이터 경로나 자격 증명 저장소 지표를 찾지 못했습니다.", "정적 문자열이나 샌드박스 텔레메트리에서 도메인, IP, URL이 관찰되지 않았습니다.", "악성", "의심", "미탐지", "전체 엔진", "공급업체", "범주", "탐지 이름", "언어", "확인되지 않음", "컴파일러", "패커 / 보호기", "탐지되지 않음", "가능성: ", "발생 맥락: ", "오탐을 뒷받침하는 정황", "기록 없음.", "상충하거나 악성인 증거", "서명:", "예(유효)", "아니요", "분석:", "개 파일", "줄", "복사", "트로이 목마와 Mod/도구 구분"],
  hi: ["डिफ़ॉल्ट पर रीसेट", "PE संरचना", "सेक्शन", "वर्चुअल पता", "कच्चा आकार", "एंट्रॉपी", "फ़्लैग", "निरीक्षण", "प्रविष्टियाँ", "अनपैक किया गया", "गलत पासवर्ड", "पासवर्ड आवश्यक", "एन्क्रिप्शन नहीं", "चलने योग्य या चिह्नित प्रविष्टियाँ: ", "प्रविष्टि", "प्रकार", "कोड", "डिकोड किया गया", "स्कैन की गई फ़ाइलें", "एक्ज़ीक्यूटेबल", "कोड / स्क्रिप्ट", "जाँची गई पंक्तियाँ", "गोपनीयता के लिए क्रेडेंशियल, क्वेरी पैरामीटर और फ़्रैगमेंट इतिहास व प्रतिष्ठा खोजों से हटा दिए गए।", "URLScan के ऐतिहासिक अवलोकन", "यह लाइव स्कैन नहीं है", "ऐतिहासिक IP अवलोकन:", "कोई शीर्षक नहीं", "दुर्भावनापूर्ण चिह्नित", "दुर्भावनापूर्ण चिह्न नहीं", "रीडायरेक्ट देखा गया", "सापेक्ष पथ", "आकार", "हस्ताक्षर / VT", "निष्कर्ष", "दुर्भावनापूर्ण", "संदिग्ध", "हस्ताक्षरित", "हस्ताक्षर रहित", "स्थिर क्षमताओं या क्लाउड सैंडबॉक्स सारांश में कोई व्यवहार संबंधी निशान दर्ज नहीं हुआ।", "स्थिर निरीक्षण में संवेदनशील व्यक्तिगत डेटा पथ या क्रेडेंशियल स्टोर संकेत नहीं मिले।", "स्थिर स्ट्रिंग या सैंडबॉक्स टेलीमेट्री में कोई डोमेन, IP या URL नहीं मिला।", "दुर्भावनापूर्ण", "संदिग्ध", "पता नहीं चला", "कुल इंजन", "विक्रेता", "श्रेणी", "पहचान का नाम", "भाषा", "निर्धारित नहीं", "कंपाइलर", "पैकर / प्रोटेक्टर", "कुछ नहीं मिला", "संभावना: ", "ट्रिगर संदर्भ: ", "गलत पहचान का समर्थन करने वाले संकेत", "कुछ दर्ज नहीं।", "विरोधी या दुर्भावनापूर्ण साक्ष्य", "हस्ताक्षरित:", "हाँ (वैध)", "नहीं", "विश्लेषण:", "फ़ाइलें", "पंक्तियाँ", "कॉपी करें", "ट्रोजन बनाम मॉड/टूल जाँच"],
  ar: ["URL (فحص سلبي)", "بنية PE", "القسم", "العنوان الافتراضي", "الحجم الخام", "الإنتروبيا", "الأعلام", "الفحص", "إدخالات", "تم فك الضغط", "كلمة المرور غير صحيحة", "كلمة المرور مطلوبة", "غير مشفر", "إدخالات قابلة للتنفيذ أو محددة: ", "إدخال", "النوع", "رمز", "تم فك الترميز", "الملفات التي فُحصت", "ملفات قابلة للتنفيذ", "رمز / نصوص برمجية", "الأسطر التي فُحصت", "أُزيلت بيانات الاعتماد ومعلمات الاستعلام وأجزاء الرابط من السجل وعمليات التحقق من السمعة حفاظًا على الخصوصية.", "ملاحظات URLScan التاريخية", "ليس فحصًا مباشرًا", "ملاحظات IP التاريخية:", "بلا عنوان", "محدد كضار", "لا توجد إشارة ضارة", "تمت ملاحظة إعادة توجيه", "مسار نسبي", "الحجم", "التوقيع / VT", "النتائج", "ضار", "مريب", "موقّع", "غير موقّع", "لم تُسجل آثار سلوكية في الإمكانات الثابتة أو ملخصات بيئة الاختبار السحابية.", "لم يعثر الفحص الثابت على مسارات لبيانات شخصية حساسة أو مؤشرات لمخازن بيانات الاعتماد.", "لم تُلاحظ نطاقات أو عناوين IP أو روابط في السلاسل الثابتة أو بيانات بيئة الاختبار.", "ضار", "مريب", "لم يُكتشف", "إجمالي المحركات", "المورّد", "الفئة", "اسم الكشف", "اللغة", "غير محدد", "المترجم", "أداة التغليف / الحماية", "لم يُكتشف شيء", "الاحتمال: ", "سياق التفعيل: ", "مؤشرات تدعم احتمال الإنذار الكاذب", "لا توجد سجلات.", "أدلة متعارضة أو ضارة", "موقّع:", "نعم (صالح)", "لا", "تاريخ التحليل:", "ملفات", "أسطر", "نسخ", "التحقق من حصان طروادة مقابل تعديل/أداة"],
};

const reportPhraseIndex = new Map<string, number>(reportPhrases.map((phrase, index) => [phrase, index]));

const commonUiText: Partial<Record<Language, Record<string, string>>> = {
  es: { "PDF report exported": "Informe PDF exportado", "JSON report exported": "Informe JSON exportado", "Summary copied to clipboard": "Resumen copiado al portapapeles", "Static Engine": "Motor estático", events: "eventos", Confirm: "Confirmar", Cancel: "Cancelar" },
  fr: { "PDF report exported": "Rapport PDF exporté", "JSON report exported": "Rapport JSON exporté", "Summary copied to clipboard": "Résumé copié dans le presse-papiers", "Static Engine": "Moteur statique", events: "événements", Confirm: "Confirmer", Cancel: "Annuler" },
  de: { "PDF report exported": "PDF-Bericht exportiert", "JSON report exported": "JSON-Bericht exportiert", "Summary copied to clipboard": "Zusammenfassung in die Zwischenablage kopiert", "Static Engine": "Statische Engine", events: "Ereignisse", Confirm: "Bestätigen", Cancel: "Abbrechen" },
  "pt-BR": { "PDF report exported": "Relatório PDF exportado", "JSON report exported": "Relatório JSON exportado", "Summary copied to clipboard": "Resumo copiado para a área de transferência", "Static Engine": "Mecanismo estático", events: "eventos", Confirm: "Confirmar", Cancel: "Cancelar" },
  it: { "PDF report exported": "Rapporto PDF esportato", "JSON report exported": "Rapporto JSON esportato", "Summary copied to clipboard": "Riepilogo copiato negli appunti", "Static Engine": "Motore statico", events: "eventi", Confirm: "Conferma", Cancel: "Annulla" },
  ru: { "PDF report exported": "Отчёт PDF экспортирован", "JSON report exported": "Отчёт JSON экспортирован", "Summary copied to clipboard": "Сводка скопирована в буфер обмена", "Static Engine": "Статический движок", events: "событий", Confirm: "Подтвердить", Cancel: "Отмена" },
  "zh-CN": { "PDF report exported": "PDF 报告已导出", "JSON report exported": "JSON 报告已导出", "Summary copied to clipboard": "摘要已复制到剪贴板", "Static Engine": "静态分析引擎", events: "个事件", Confirm: "确认", Cancel: "取消" },
  ja: { "PDF report exported": "PDF レポートをエクスポートしました", "JSON report exported": "JSON レポートをエクスポートしました", "Summary copied to clipboard": "概要をクリップボードにコピーしました", "Static Engine": "静的解析エンジン", events: "件のイベント", Confirm: "確認", Cancel: "キャンセル" },
  ko: { "PDF report exported": "PDF 보고서를 내보냈습니다", "JSON report exported": "JSON 보고서를 내보냈습니다", "Summary copied to clipboard": "요약을 클립보드에 복사했습니다", "Static Engine": "정적 분석 엔진", events: "개 이벤트", Confirm: "확인", Cancel: "취소" },
  hi: { "PDF report exported": "PDF रिपोर्ट निर्यात की गई", "JSON report exported": "JSON रिपोर्ट निर्यात की गई", "Summary copied to clipboard": "सारांश क्लिपबोर्ड पर कॉपी किया गया", "Static Engine": "स्थिर विश्लेषण इंजन", events: "इवेंट", Confirm: "पुष्टि करें", Cancel: "रद्द करें" },
  ar: { "PDF report exported": "تم تصدير تقرير PDF", "JSON report exported": "تم تصدير تقرير JSON", "Summary copied to clipboard": "تم نسخ الملخص إلى الحافظة", "Static Engine": "محرك التحليل الثابت", events: "أحداث", Confirm: "تأكيد", Cancel: "إلغاء" },
};

const commonUiPhrases = [
  "PDF report exported",
  "JSON report exported",
  "Summary copied to clipboard",
  "Static Engine",
  "events",
  "Confirm",
  "Cancel",
] as const;

const reportUiPhrases = [
  "No high-risk behavioral clusters identified.",
  "No direct indicators of personal data targeting found.",
  "No network indicators extracted",
  "indicator(s) extracted",
  "Indicator",
  "Source",
  "Context",
  "CAPA Capabilities",
  "normalized evidence item(s)",
  "Note:",
  "Not queried or not found",
  "VirusTotal data unavailable for this target.",
  "Unknown language",
  "Raw Technical Report Data",
  "critical",
  "high",
  "medium",
  "low",
  "Valid Authenticode signature",
  "File is not digitally signed",
  "File does not contain a verifiable Authenticode signature",
  "Signature explicitly distrusted by system policy",
  "Signature is present but subject is not trusted",
  "Signature blocked by cryptographic security settings",
  "Authenticode verification is only available on Windows",
] as const;

const reportUiText: Partial<Record<Language, Record<string, string>>> = {
  es: {
    "Valid Authenticode signature": "Firma Authenticode válida", "File is not digitally signed": "El archivo no está firmado digitalmente",
    "File does not contain a verifiable Authenticode signature": "El archivo no contiene una firma Authenticode verificable", "Signature explicitly distrusted by system policy": "La política del sistema desconfía explícitamente de la firma",
    "Signature is present but subject is not trusted": "La firma está presente, pero el sujeto no es de confianza", "Signature blocked by cryptographic security settings": "La firma está bloqueada por la configuración de seguridad criptográfica",
    "Authenticode verification is only available on Windows": "La verificación Authenticode solo está disponible en Windows",
    "No high-risk behavioral clusters identified.": "No se identificaron grupos de comportamiento de alto riesgo.",
    "No direct indicators of personal data targeting found.": "No se encontraron indicadores directos de recopilación de datos personales.",
    "No network indicators extracted": "No se extrajeron indicadores de red",
    "indicator(s) extracted": "indicador(es) extraído(s)", Indicator: "Indicador", Source: "Origen", Context: "Contexto",
    "CAPA Capabilities": "Capacidades de CAPA", "normalized evidence item(s)": "elementos de evidencia normalizados",
    "Note:": "Nota:", "Not queried or not found": "No consultado o sin resultados",
    "VirusTotal data unavailable for this target.": "No hay datos de VirusTotal para este objetivo.", "Unknown language": "Idioma desconocido",
    "Raw Technical Report Data": "Datos técnicos sin procesar", critical: "crítico", high: "alto", medium: "medio", low: "bajo",
  },
  fr: {
    "Valid Authenticode signature": "Signature Authenticode valide", "File is not digitally signed": "Le fichier n’est pas signé numériquement",
    "File does not contain a verifiable Authenticode signature": "Le fichier ne contient pas de signature Authenticode vérifiable", "Signature explicitly distrusted by system policy": "La signature est explicitement déclarée non fiable par la politique système",
    "Signature is present but subject is not trusted": "La signature est présente, mais son sujet n’est pas fiable", "Signature blocked by cryptographic security settings": "La signature est bloquée par les paramètres de sécurité cryptographique",
    "Authenticode verification is only available on Windows": "La vérification Authenticode est uniquement disponible sous Windows",
    "No high-risk behavioral clusters identified.": "Aucun groupe de comportements à haut risque n’a été identifié.",
    "No direct indicators of personal data targeting found.": "Aucun indice direct de ciblage de données personnelles n’a été trouvé.",
    "No network indicators extracted": "Aucun indicateur réseau extrait", "indicator(s) extracted": "indicateur(s) extrait(s)",
    Indicator: "Indicateur", Source: "Source", Context: "Contexte", "CAPA Capabilities": "Capacités CAPA",
    "normalized evidence item(s)": "élément(s) de preuve normalisé(s)", "Note:": "Remarque:", "Not queried or not found": "Non interrogé ou introuvable",
    "VirusTotal data unavailable for this target.": "Données VirusTotal indisponibles pour cette cible.", "Unknown language": "Langage inconnu",
    "Raw Technical Report Data": "Données techniques brutes", critical: "critique", high: "élevé", medium: "moyen", low: "faible",
  },
  de: {
    "Valid Authenticode signature": "Gültige Authenticode-Signatur", "File is not digitally signed": "Die Datei ist nicht digital signiert",
    "File does not contain a verifiable Authenticode signature": "Die Datei enthält keine überprüfbare Authenticode-Signatur", "Signature explicitly distrusted by system policy": "Die Signatur wird durch die Systemrichtlinie ausdrücklich als nicht vertrauenswürdig eingestuft",
    "Signature is present but subject is not trusted": "Die Signatur ist vorhanden, aber der Signaturinhaber ist nicht vertrauenswürdig", "Signature blocked by cryptographic security settings": "Die Signatur wird durch kryptografische Sicherheitseinstellungen blockiert",
    "Authenticode verification is only available on Windows": "Die Authenticode-Prüfung ist nur unter Windows verfügbar",
    "No high-risk behavioral clusters identified.": "Keine Verhaltensmuster mit hohem Risiko erkannt.",
    "No direct indicators of personal data targeting found.": "Keine direkten Hinweise auf das gezielte Erfassen personenbezogener Daten gefunden.",
    "No network indicators extracted": "Keine Netzwerkindikatoren extrahiert", "indicator(s) extracted": "Indikator(en) extrahiert",
    Indicator: "Indikator", Source: "Quelle", Context: "Kontext", "CAPA Capabilities": "CAPA-Fähigkeiten",
    "normalized evidence item(s)": "normalisierte Belege", "Note:": "Hinweis:", "Not queried or not found": "Nicht abgefragt oder nicht gefunden",
    "VirusTotal data unavailable for this target.": "Keine VirusTotal-Daten für dieses Ziel verfügbar.", "Unknown language": "Unbekannte Sprache",
    "Raw Technical Report Data": "Unverarbeitete technische Berichtsdaten", critical: "kritisch", high: "hoch", medium: "mittel", low: "niedrig",
  },
  "pt-BR": {
    "Valid Authenticode signature": "Assinatura Authenticode válida", "File is not digitally signed": "O arquivo não está assinado digitalmente",
    "File does not contain a verifiable Authenticode signature": "O arquivo não contém uma assinatura Authenticode verificável", "Signature explicitly distrusted by system policy": "A política do sistema desconfia explicitamente da assinatura",
    "Signature is present but subject is not trusted": "A assinatura está presente, mas o titular não é confiável", "Signature blocked by cryptographic security settings": "A assinatura foi bloqueada pelas configurações de segurança criptográfica",
    "Authenticode verification is only available on Windows": "A verificação Authenticode está disponível somente no Windows",
    "No high-risk behavioral clusters identified.": "Nenhum grupo de comportamento de alto risco foi identificado.",
    "No direct indicators of personal data targeting found.": "Nenhum indício direto de coleta direcionada de dados pessoais foi encontrado.",
    "No network indicators extracted": "Nenhum indicador de rede extraído", "indicator(s) extracted": "indicador(es) extraído(s)",
    Indicator: "Indicador", Source: "Origem", Context: "Contexto", "CAPA Capabilities": "Recursos do CAPA",
    "normalized evidence item(s)": "item(ns) de evidência normalizado(s)", "Note:": "Observação:", "Not queried or not found": "Não consultado ou não encontrado",
    "VirusTotal data unavailable for this target.": "Dados do VirusTotal indisponíveis para este alvo.", "Unknown language": "Idioma desconhecido",
    "Raw Technical Report Data": "Dados técnicos brutos do relatório", critical: "crítico", high: "alto", medium: "médio", low: "baixo",
  },
  it: {
    "Valid Authenticode signature": "Firma Authenticode valida", "File is not digitally signed": "Il file non è firmato digitalmente",
    "File does not contain a verifiable Authenticode signature": "Il file non contiene una firma Authenticode verificabile", "Signature explicitly distrusted by system policy": "La firma è esplicitamente considerata non attendibile dai criteri di sistema",
    "Signature is present but subject is not trusted": "La firma è presente, ma il soggetto non è attendibile", "Signature blocked by cryptographic security settings": "La firma è bloccata dalle impostazioni di sicurezza crittografica",
    "Authenticode verification is only available on Windows": "La verifica Authenticode è disponibile solo su Windows",
    "No high-risk behavioral clusters identified.": "Non sono stati identificati gruppi di comportamenti ad alto rischio.",
    "No direct indicators of personal data targeting found.": "Nessun indicatore diretto di acquisizione mirata di dati personali.",
    "No network indicators extracted": "Nessun indicatore di rete estratto", "indicator(s) extracted": "indicatore/i estratto/i",
    Indicator: "Indicatore", Source: "Fonte", Context: "Contesto", "CAPA Capabilities": "Funzionalità CAPA",
    "normalized evidence item(s)": "elemento/i di prova normalizzato/i", "Note:": "Nota:", "Not queried or not found": "Non interrogato o non trovato",
    "VirusTotal data unavailable for this target.": "Dati VirusTotal non disponibili per questo obiettivo.", "Unknown language": "Lingua sconosciuta",
    "Raw Technical Report Data": "Dati tecnici grezzi del rapporto", critical: "critico", high: "alto", medium: "medio", low: "basso",
  },
  ru: {
    "Valid Authenticode signature": "Действительная подпись Authenticode", "File is not digitally signed": "Файл не имеет цифровой подписи",
    "File does not contain a verifiable Authenticode signature": "Файл не содержит проверяемую подпись Authenticode", "Signature explicitly distrusted by system policy": "Системная политика явно не доверяет этой подписи",
    "Signature is present but subject is not trusted": "Подпись присутствует, но её владелец не является доверенным", "Signature blocked by cryptographic security settings": "Подпись заблокирована настройками криптографической безопасности",
    "Authenticode verification is only available on Windows": "Проверка Authenticode доступна только в Windows",
    "No high-risk behavioral clusters identified.": "Группы поведения высокого риска не обнаружены.",
    "No direct indicators of personal data targeting found.": "Прямых признаков целевого сбора персональных данных не обнаружено.",
    "No network indicators extracted": "Сетевые индикаторы не извлечены", "indicator(s) extracted": "извлечено индикаторов",
    Indicator: "Индикатор", Source: "Источник", Context: "Контекст", "CAPA Capabilities": "Возможности CAPA",
    "normalized evidence item(s)": "нормализованных элементов доказательств", "Note:": "Примечание:", "Not queried or not found": "Не запрашивалось или не найдено",
    "VirusTotal data unavailable for this target.": "Данные VirusTotal для этого объекта недоступны.", "Unknown language": "Неизвестный язык",
    "Raw Technical Report Data": "Необработанные технические данные отчёта", critical: "критический", high: "высокий", medium: "средний", low: "низкий",
  },
  "zh-CN": {
    "Valid Authenticode signature": "Authenticode 签名有效", "File is not digitally signed": "文件未进行数字签名",
    "File does not contain a verifiable Authenticode signature": "文件不包含可验证的 Authenticode 签名", "Signature explicitly distrusted by system policy": "系统策略明确不信任此签名",
    "Signature is present but subject is not trusted": "签名存在，但签名主体不受信任", "Signature blocked by cryptographic security settings": "签名被加密安全设置阻止",
    "Authenticode verification is only available on Windows": "Authenticode 验证仅适用于 Windows",
    "No high-risk behavioral clusters identified.": "未发现高风险行为簇。", "No direct indicators of personal data targeting found.": "未发现直接针对个人数据的迹象。",
    "No network indicators extracted": "未提取到网络指标", "indicator(s) extracted": "个指标已提取", Indicator: "指标", Source: "来源", Context: "上下文",
    "CAPA Capabilities": "CAPA 功能", "normalized evidence item(s)": "条标准化证据", "Note:": "备注：", "Not queried or not found": "未查询或未找到",
    "VirusTotal data unavailable for this target.": "此目标暂无 VirusTotal 数据。", "Unknown language": "未知语言", "Raw Technical Report Data": "原始技术报告数据",
    critical: "严重", high: "高", medium: "中", low: "低",
  },
  ja: {
    "Valid Authenticode signature": "有効な Authenticode 署名", "File is not digitally signed": "ファイルはデジタル署名されていません",
    "File does not contain a verifiable Authenticode signature": "ファイルに検証可能な Authenticode 署名がありません", "Signature explicitly distrusted by system policy": "システムポリシーにより署名は明示的に信頼されていません",
    "Signature is present but subject is not trusted": "署名はありますが、署名者は信頼されていません", "Signature blocked by cryptographic security settings": "暗号化セキュリティ設定により署名がブロックされました",
    "Authenticode verification is only available on Windows": "Authenticode の検証は Windows でのみ利用できます",
    "No high-risk behavioral clusters identified.": "高リスクの動作クラスターは検出されませんでした。", "No direct indicators of personal data targeting found.": "個人データを直接狙う兆候は見つかりませんでした。",
    "No network indicators extracted": "ネットワーク指標は抽出されませんでした", "indicator(s) extracted": "件の指標を抽出", Indicator: "指標", Source: "ソース", Context: "コンテキスト",
    "CAPA Capabilities": "CAPA の機能", "normalized evidence item(s)": "件の正規化された証拠", "Note:": "注記:", "Not queried or not found": "未照会または見つかりません",
    "VirusTotal data unavailable for this target.": "この対象の VirusTotal データはありません。", "Unknown language": "不明な言語", "Raw Technical Report Data": "未加工の技術レポートデータ",
    critical: "重大", high: "高", medium: "中", low: "低",
  },
  ko: {
    "Valid Authenticode signature": "유효한 Authenticode 서명", "File is not digitally signed": "파일이 디지털 서명되지 않았습니다",
    "File does not contain a verifiable Authenticode signature": "파일에 검증 가능한 Authenticode 서명이 없습니다", "Signature explicitly distrusted by system policy": "시스템 정책에서 서명을 명시적으로 신뢰하지 않습니다",
    "Signature is present but subject is not trusted": "서명은 있지만 서명 주체를 신뢰할 수 없습니다", "Signature blocked by cryptographic security settings": "암호화 보안 설정으로 서명이 차단되었습니다",
    "Authenticode verification is only available on Windows": "Authenticode 검증은 Windows에서만 사용할 수 있습니다",
    "No high-risk behavioral clusters identified.": "고위험 동작 그룹이 발견되지 않았습니다.", "No direct indicators of personal data targeting found.": "개인 데이터를 직접 표적으로 삼는 징후가 발견되지 않았습니다.",
    "No network indicators extracted": "네트워크 지표가 추출되지 않았습니다", "indicator(s) extracted": "개 지표 추출", Indicator: "지표", Source: "출처", Context: "맥락",
    "CAPA Capabilities": "CAPA 기능", "normalized evidence item(s)": "개의 정규화된 증거 항목", "Note:": "참고:", "Not queried or not found": "조회되지 않았거나 찾을 수 없음",
    "VirusTotal data unavailable for this target.": "이 대상의 VirusTotal 데이터를 사용할 수 없습니다.", "Unknown language": "알 수 없는 언어", "Raw Technical Report Data": "원시 기술 보고서 데이터",
    critical: "심각", high: "높음", medium: "보통", low: "낮음",
  },
  hi: {
    "Valid Authenticode signature": "मान्य Authenticode हस्ताक्षर", "File is not digitally signed": "फ़ाइल डिजिटल रूप से हस्ताक्षरित नहीं है",
    "File does not contain a verifiable Authenticode signature": "फ़ाइल में सत्यापित किया जा सकने वाला Authenticode हस्ताक्षर नहीं है", "Signature explicitly distrusted by system policy": "सिस्टम नीति इस हस्ताक्षर को स्पष्ट रूप से अविश्वसनीय मानती है",
    "Signature is present but subject is not trusted": "हस्ताक्षर मौजूद है, लेकिन हस्ताक्षरकर्ता विश्वसनीय नहीं है", "Signature blocked by cryptographic security settings": "क्रिप्टोग्राफ़िक सुरक्षा सेटिंग्स ने हस्ताक्षर को रोक दिया",
    "Authenticode verification is only available on Windows": "Authenticode सत्यापन केवल Windows पर उपलब्ध है",
    "No high-risk behavioral clusters identified.": "कोई उच्च-जोखिम व्यवहार समूह नहीं मिला।", "No direct indicators of personal data targeting found.": "व्यक्तिगत डेटा को सीधे निशाना बनाने के संकेत नहीं मिले।",
    "No network indicators extracted": "कोई नेटवर्क संकेतक नहीं निकाला गया", "indicator(s) extracted": "संकेतक निकाले गए", Indicator: "संकेतक", Source: "स्रोत", Context: "संदर्भ",
    "CAPA Capabilities": "CAPA क्षमताएँ", "normalized evidence item(s)": "सामान्यीकृत साक्ष्य आइटम", "Note:": "नोट:", "Not queried or not found": "क्वेरी नहीं की गई या नहीं मिला",
    "VirusTotal data unavailable for this target.": "इस लक्ष्य के लिए VirusTotal डेटा उपलब्ध नहीं है।", "Unknown language": "अज्ञात भाषा", "Raw Technical Report Data": "कच्चा तकनीकी रिपोर्ट डेटा",
    critical: "गंभीर", high: "उच्च", medium: "मध्यम", low: "कम",
  },
  ar: {
    "Valid Authenticode signature": "توقيع Authenticode صالح", "File is not digitally signed": "الملف غير موقّع رقميًا",
    "File does not contain a verifiable Authenticode signature": "لا يحتوي الملف على توقيع Authenticode قابل للتحقق", "Signature explicitly distrusted by system policy": "سياسة النظام لا تثق بهذا التوقيع صراحةً",
    "Signature is present but subject is not trusted": "التوقيع موجود لكن صاحبه غير موثوق", "Signature blocked by cryptographic security settings": "حُظر التوقيع بسبب إعدادات الأمان المشفّر",
    "Authenticode verification is only available on Windows": "يتوفر التحقق من Authenticode على Windows فقط",
    "No high-risk behavioral clusters identified.": "لم تُكتشف مجموعات سلوك عالية الخطورة.", "No direct indicators of personal data targeting found.": "لم تُعثر على مؤشرات مباشرة لاستهداف البيانات الشخصية.",
    "No network indicators extracted": "لم تُستخرج مؤشرات شبكة", "indicator(s) extracted": "مؤشرًا مستخرجًا", Indicator: "المؤشر", Source: "المصدر", Context: "السياق",
    "CAPA Capabilities": "إمكانات CAPA", "normalized evidence item(s)": "عنصر دليل مُوحّد", "Note:": "ملاحظة:", "Not queried or not found": "لم يُستعلم عنه أو لم يُعثر عليه",
    "VirusTotal data unavailable for this target.": "بيانات VirusTotal غير متاحة لهذا الهدف.", "Unknown language": "لغة غير معروفة", "Raw Technical Report Data": "بيانات التقرير التقني الخام",
    critical: "حرج", high: "مرتفع", medium: "متوسط", low: "منخفض",
  },
};

export function localizeText(language: Language, english: string, turkish: string): string {
  const settingsIndex = settingsPhraseIndex.get(english);
  if (settingsIndex !== undefined) {
    const translated = settingsLocaleText[language]?.[settingsIndex];
    if (translated) return translated;
  }
  const reportIndex = reportPhraseIndex.get(english);
  if (reportIndex !== undefined) {
    const translated = reportLocaleText[language]?.[reportIndex];
    if (translated) return translated;
  }
  const commonTranslation = commonUiText[language]?.[english];
  if (commonTranslation) return commonTranslation;
  const reportTranslation = reportUiText[language]?.[english];
  if (reportTranslation) return reportTranslation;
  return language === "tr" ? turkish : english;
}

export function getInlineLocaleCoverage(language: Language): { translated: number; total: number } {
  const total = settingsPhrases.length + reportPhrases.length + commonUiPhrases.length;
  // English and Turkish are the source strings passed directly by components.
  if (language === "en" || language === "tr") return { translated: total, total };

  const settings = settingsLocaleText[language] ?? [];
  const report = reportLocaleText[language] ?? [];
  const common = commonUiText[language] ?? {};
  return {
    translated:
      settingsPhrases.filter((_, index) => Boolean(settings[index]?.trim())).length +
      reportPhrases.filter((_, index) => Boolean(report[index]?.trim())).length +
      commonUiPhrases.filter((phrase) => Boolean(common[phrase]?.trim())).length +
      reportUiPhrases.filter((phrase) => Boolean(reportUiText[language]?.[phrase]?.trim())).length,
    total: total + reportUiPhrases.length,
  };
}
