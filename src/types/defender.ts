import type { Language } from "../i18n/translations";

export type AnalysisTargetKind = "file" | "url" | "folder";

export type AnalysisStageId =
  | "file_identification"
  | "static_analysis"
  | "threat_intelligence"
  | "behavior_analysis"
  | "evidence_correlation"
  | "ai_investigation"
  | "report_generation";

export type StageStatus = "pending" | "running" | "completed" | "skipped" | "failed";

export interface StageState {
  id: AnalysisStageId;
  status: StageStatus;
  message?: string | null;
}

export type AnalysisJobStatus = "running" | "completed" | "cancelled" | "failed";

export interface AnalysisProgressEvent {
  analysisId: string;
  targetName: string;
  targetSize: number;
  sha256?: string | null;
  progressPct: number;
  currentStage: AnalysisStageId;
  currentStageLabel: string;
  stages: StageState[];
  status: AnalysisJobStatus;
  elapsedMs: number;
  error?: string | null;
}

export interface AnalysisLogEvent {
  analysisId: string;
  timestamp: string;
  level: "INFO" | "OK" | "WARN" | "ERROR";
  message: string;
}

export interface FilePreviewInfo {
  name: string;
  path: string;
  size: number;
  extension: string;
  detectedType: string;
  isDirectory: boolean;
  itemCount?: number | null;
}

export interface CodeLineFinding {
  filePath: string;
  lineNumber: number;
  lineSnippet: string;
  ruleId: string;
  category: string;
  severity: string;
  title: string;
  plainExplanation: string;
}

export interface DecodedPayloadLayer {
  sourceLocation: string;
  encodingType: string;
  decodedPreview: string;
  detectedIndicators: string[];
}

export interface CodeInspectionSummary {
  filesScanned: number;
  totalLinesScanned: number;
  languageSummary: string[];
  findings: CodeLineFinding[];
  decodedLayers: DecodedPayloadLayer[];
}

export interface FolderFileSummary {
  relativePath: string;
  fileSize: number;
  detectedType: string;
  sha256?: string | null;
  isSigned?: boolean | null;
  signatureValid?: boolean | null;
  yaraHitsCount: number;
  codeFindingsCount: number;
  vtDetections?: number | null;
  vtMaliciousCount?: number | null;
  vtTotal?: number | null;
  riskNote: string;
}

export interface FolderAnalysisDetails {
  folderName: string;
  totalFilesFound: number;
  filesScanned: number;
  executablesAnalyzed: number;
  codeFilesAnalyzed: number;
  archivesInspected: number;
  totalLinesScanned: number;
  totalBytesScanned: number;
  skippedFilesCount: number;
  fileEntries: FolderFileSummary[];
  codeFindings: CodeLineFinding[];
}

export interface FileIdentity {
  fileName: string;
  fileSize: number;
  extension: string;
  magicBytesHex: string;
  detectedType: string;
  extensionMatchesMagic: boolean;
  sha256: string;
  sha1: string;
  md5: string;
  entropy: number;
  architecture?: string | null;
  modifiedAt?: string | null;
}

export interface PeSectionInfo {
  name: string;
  virtualAddress: string;
  virtualSize: number;
  rawSize: number;
  entropy: number;
  characteristics: string[];
}

export interface PeImportInfo {
  dll: string;
  functions: string[];
}

export interface PeMetadata {
  machine: string;
  is64bit: boolean;
  isDll: boolean;
  subsystem: string;
  compileTimestamp?: string | null;
  entryPoint: string;
  imageBase: string;
  hasClrDotnet: boolean;
  hasTlsCallbacks: boolean;
  hasOverlay: boolean;
  overlaySize: number;
  pdbPathRedacted?: string | null;
  imphashNote?: string | null;
  sections: PeSectionInfo[];
  imports: PeImportInfo[];
  exports: string[];
  suspiciousApis: string[];
}

export interface SignatureInfo {
  isSigned: boolean;
  signatureValid: boolean;
  verificationStatus: string;
  signerSubject?: string | null;
  issuer?: string | null;
  timestampPresent: boolean;
}

export interface DieFinding {
  toolAvailable: boolean;
  fileType?: string | null;
  compiler: string[];
  language: string[];
  packer: string[];
  linker: string[];
  rawDetections: string[];
  error?: string | null;
}

export interface FlossFinding {
  toolAvailable: boolean;
  totalStringsExtracted: number;
  decodedStringsCount: number;
  stackStringsCount: number;
  notableStrings: string[];
  networkStrings: string[];
  sensitivePathOrDataStrings: string[];
  redactedSecretsCount: number;
  error?: string | null;
}

export interface CapaCapability {
  name: string;
  namespace?: string | null;
  attackTactics: string[];
  attackTechniques: string[];
  mbc: string[];
  matchCount: number;
}

export interface CapaFinding {
  toolAvailable: boolean;
  capabilities: CapaCapability[];
  error?: string | null;
}

export interface YaraMatchInfo {
  ruleName: string;
  namespace: string;
  description?: string | null;
  severity?: string | null;
  category?: string | null;
}

export interface ArchiveEntrySummary {
  name: string;
  compressedSize: number;
  uncompressedSize: number;
  isDir: boolean;
  isEncrypted: boolean;
  isExecutableLike: boolean;
  skippedUnsafePath: boolean;
}

export interface ArchiveInnerFinding {
  entryName: string;
  sha256: string;
  detectedType: string;
  fileSize: number;
  yaraHits: YaraMatchInfo[];
  codeFindings: CodeLineFinding[];
  decodedLayers: DecodedPayloadLayer[];
  peSuspiciousApis: string[];
  vtDetections?: number | null;
  vtTotal?: number | null;
}

export interface ArchiveInspection {
  format: string;
  entryCount: number;
  totalUncompressedBytes: number;
  maxDepthReached: number;
  encryptedEntries: number;
  decryptedEntriesCount: number;
  decryptionStatus: string;
  suspiciousEntries: string[];
  entries: ArchiveEntrySummary[];
  warnings: string[];
  innerFindings: ArchiveInnerFinding[];
}

export interface UrlAnalysisDetails {
  sanitizedUrl: string;
  scheme: string;
  host: string;
  path: string;
  hadSensitiveQueryOrAuth: boolean;
  looksLikeDirectBinaryDownload: boolean;
  phishingHeuristics: string[];
  virustotalDetections?: number | null;
  virustotalTotal?: number | null;
  virustotalCategories: string[];
  urlhausStatus?: string | null;
  urlhausThreat?: string | null;
  urlhausTags: string[];
  urlscanExistingCount?: number | null;
  urlscanVerdict?: string | null;
  urlscanIps: string[];
    urlscanObservations?: Array<{
      title?: string | null;
      finalUrl?: string | null;
      server?: string | null;
      status?: number | null;
      scannedAt?: string | null;
      requestCount?: number | null;
      redirected: boolean;
      malicious: boolean;
    }>;
}

export interface VirusTotalVendorHit {
  engineName: string;
  category: string;
  result?: string | null;
  method?: string | null;
}

export interface VirusTotalBehaviorSummary {
  available: boolean;
  note?: string | null;
  filesWritten: string[];
  filesDeleted: string[];
  registryKeysSet: string[];
  processesCreated: string[];
  dnsLookups: string[];
  ipTraffic: string[];
  httpConversations: string[];
  mitreAttackTechniques: string[];
  verdicts: string[];
}

export interface VirusTotalReport {
  queried: boolean;
  found: boolean;
  maliciousCount: number;
  suspiciousCount: number;
  harmlessCount: number;
  undetectedCount: number;
  totalEngines: number;
  popularThreatLabel?: string | null;
  threatCategories: string[];
  firstSubmissionDate?: string | null;
  lastAnalysisDate?: string | null;
  meaningfulName?: string | null;
  typeDescription?: string | null;
  vendorHits: VirusTotalVendorHit[];
  behaviorSummary?: VirusTotalBehaviorSummary | null;
  error?: string | null;
}

export type VerdictCategory =
  | "MALICIOUS"
  | "SUSPICIOUS"
  | "POSSIBLE_FALSE_POSITIVE"
  | "NO_THREAT_DETECTED"
  | "INCONCLUSIVE";

export type RiskLevel = "none" | "low" | "medium" | "high" | "critical" | "unknown";

export interface TrojanRiskAssessment {
  trojanDetected: boolean;
  memoryOrModToolingDetected: boolean;
  classificationSummary: string;
  trojanIndicators: string[];
  toolingOrModIndicators: string[];
}

export interface VerdictResult {
  category: VerdictCategory;
  riskLevel: RiskLevel;
  riskScore: number;
  verdictConfidencePct: number;
  analysisCoveragePct: number;
  threatType: string;
  rationale: string[];
  supportingEvidenceIds: string[];
  trojanAssessment?: TrojanRiskAssessment | null;
}

export interface FalsePositiveAssessment {
  likelihood: string;
  likelyTriggerReason: string;
  supportingFpEvidence: string[];
  contradictingEvidence: string[];
  limitations: string[];
  conclusion: string;
  userGuidance: string;
}

export interface TechnicalOrigin {
  programmingLanguage?: string | null;
  compiler?: string | null;
  packerOrProtector?: string | null;
  buildArtifacts: string[];
  pdbTracesRedacted?: string | null;
  signatureSummary: string;
  infrastructureIndicators: string[];
  attributionDisclaimer: string;
}

export interface BehaviorHighlight {
  sourceTag: string;
  title: string;
  detail: string;
  evidenceIds: string[];
}

export interface NetworkIndicator {
  indicatorType: string;
  value: string;
  sourceTag: string;
  context: string;
  evidenceIds: string[];
}

export interface EvidenceItem {
  id: string;
  analysisId: string;
  source: string;
  sourceVersion: string;
  category: string;
  title: string;
  description: string;
  severity: "informational" | "low" | "medium" | "high" | "critical";
  confidence: "low" | "medium" | "high";
  observationType: "static" | "cloud_observed" | "inferred";
  artifactSha256?: string | null;
  timestamp: string;
  references: string[];
  limitations?: string | null;
}

export interface AiInvestigationOutput {
  providerUsed: string;
  modelUsed?: string | null;
  executiveSummary: string;
  whatIsThisFile: string;
  behaviorNarrative: string;
  targetedDataNarrative: string;
  networkNarrative: string;
  developerTracesNarrative: string;
  falsePositiveNarrative: string;
  limitationsNarrative: string;
  recommendations: string[];
  referencedEvidenceIds: string[];
  invalidEvidenceIdsFiltered: string[];
}

export interface AnalysisReport {
  reportId: string;
  analysisId: string;
  targetKind: AnalysisTargetKind;
  createdAt: string;
  durationMs: number;
  fileIdentity?: FileIdentity | null;
  peMetadata?: PeMetadata | null;
  signatureInfo?: SignatureInfo | null;
  dieFinding?: DieFinding | null;
  flossFinding?: FlossFinding | null;
  capaFinding?: CapaFinding | null;
  yaraMatches: YaraMatchInfo[];
  archiveInspection?: ArchiveInspection | null;
  urlDetails?: UrlAnalysisDetails | null;
  virustotal?: VirusTotalReport | null;
  codeInspection?: CodeInspectionSummary | null;
  folderDetails?: FolderAnalysisDetails | null;
  verdict: VerdictResult;
  falsePositiveAssessment: FalsePositiveAssessment;
  technicalOrigin: TechnicalOrigin;
  executiveSummary: string;
  plainWhatIsIt: string;
  plainWhyVerdict: string;
  plainUserAction: string;
  aiSummary?: string | null;
  aiInvestigation?: AiInvestigationOutput | null;
  behaviorHighlights: BehaviorHighlight[];
  targetedDataHighlights: BehaviorHighlight[];
  networkIndicators: NetworkIndicator[];
  evidence: EvidenceItem[];
  analysisLimitations: string[];
  recommendations: string[];
}

export interface HistoryRecord {
  analysisId: string;
  targetKind: AnalysisTargetKind;
  displayName: string;
  fileType: string;
  sha256?: string | null;
  targetUrl?: string | null;
  createdAt: string;
  verdict: VerdictCategory;
  riskLevel: RiskLevel;
  threatType: string;
  vtDetections?: number | null;
  vtTotal?: number | null;
}

export type AiProviderKind =
  | "antigravity_cli"
  | "open_ai"
  | "anthropic"
  | "gemini"
  | "open_router"
  | "deep_seek"
  | "custom"
  | "disabled";

export type SecretKeyKind =
  | "virus_total"
  | "open_ai"
  | "anthropic"
  | "gemini"
  | "open_router"
  | "deep_seek"
  | "custom_ai";

export interface AppSettings {
  language: Language;
  activeAiProvider: AiProviderKind;
  antigravityModel: string;
  openaiModel: string;
  anthropicModel: string;
  geminiModel: string;
  openrouterModel: string;
  deepseekModel: string;
  customApiBaseUrl: string;
  customApiModel: string;
  keepHistoryLocally: boolean;
  historyRetentionDays: number;
  deepAnalysisDefault: boolean;
  autoGenerateReport: boolean;
  allowBackgroundProcessing: boolean;
  virustotalCacheHours: number;
  dataSharing: {
    sendFileIdentity: boolean;
    sendStaticFindings: boolean;
    sendVirustotalSummary: boolean;
    sendRedactedStrings: boolean;
  };
  toolPaths: {
    diecPath?: string | null;
    flossPath?: string | null;
    capaPath?: string | null;
    sevenZipPath?: string | null;
    agyPath?: string | null;
  };
}

export interface ApiKeyPresence {
  virustotal: boolean;
  openai: boolean;
  anthropic: boolean;
  gemini: boolean;
  openrouter: boolean;
  deepseek: boolean;
  customAi: boolean;
}

export type ProviderConnectionState =
  | "cli_not_installed"
  | "auth_required"
  | "connected"
  | "auth_expired"
  | "rate_limited"
  | "unavailable";

export interface AntigravityQuotaBucket {
  label: string;
  remainingPct?: number | null;
  resetTime?: string | null;
  rawSummary: string;
}

export interface AntigravityQuotaGroup {
  groupName: string;
  buckets: AntigravityQuotaBucket[];
}

export interface ProviderStatusReport {
  provider: string;
  state: ProviderConnectionState;
  message: string;
  cliPath?: string | null;
  cliVersion?: string | null;
  availableModels: string[];
  quotaGroups: AntigravityQuotaGroup[];
}

export interface ExternalToolInfo {
  id: string;
  name: string;
  available: boolean;
  path?: string | null;
  version?: string | null;
  license: string;
  requiredForMvp: boolean;
}
