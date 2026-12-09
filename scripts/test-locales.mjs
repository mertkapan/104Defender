import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const require = createRequire(import.meta.url);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function loadTypeScript(relativePath) {
  const filePath = path.join(root, relativePath);
  const source = readFileSync(filePath, "utf8");
  const { outputText, diagnostics } = ts.transpileModule(source, {
    fileName: filePath,
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
    },
    reportDiagnostics: true,
  });
  const errors = diagnostics.filter((diagnostic) => diagnostic.category === ts.DiagnosticCategory.Error);
  assert.deepEqual(errors, [], `TypeScript transpilation failed for ${relativePath}`);
  const module = { exports: {} };
  new Function("exports", "require", "module", "__filename", "__dirname", outputText)(
    module.exports,
    require,
    module,
    filePath,
    path.dirname(filePath),
  );
  return module.exports;
}

const { getTranslations, languageOptions, localeTags } = loadTypeScript("src/i18n/translations.ts");
const { getInlineLocaleCoverage, localizeText } = loadTypeScript("src/i18n/inline.ts");
const { riskDisplay, verdictDisplay } = loadTypeScript("src/utils/format.ts");
const languages = languageOptions.map(({ value }) => value);
const localeComponents = [
  "src/layouts/AppShell.tsx",
  "src/pages/AnalysisProgress.tsx",
  "src/pages/AnalysisReport.tsx",
  "src/pages/History.tsx",
  "src/pages/NewAnalysis.tsx",
  "src/pages/Settings.tsx",
];

assert.equal(languages.length, 13, "the language picker should expose every supported locale");
assert.equal(new Set(languages).size, languages.length, "locale codes should be unique");
for (const relativePath of localeComponents) {
  const source = readFileSync(path.join(root, relativePath), "utf8");
  assert.doesNotMatch(source, /\bisTr\s*\?|language\s*===\s*["']tr["']/, `${relativePath}: inline bilingual branches bypass the locale catalog`);
}

for (const locale of languages) {
  const t = getTranslations(locale);
  assert.ok(t.nav.newAnalysis, `${locale}: navigation label is missing`);
  assert.ok(t.home.urlSafetyNote, `${locale}: passive URL safety notice is missing`);
  assert.ok(t.home.nonExecutionNote, `${locale}: zero-execution notice is missing`);
  assert.ok(t.progress.stages.static_analysis, `${locale}: progress stage is missing`);
  assert.ok(t.report.sections.executiveSummary, `${locale}: report section is missing`);
  assert.ok(t.history.columns.fileName, `${locale}: history column is missing`);
  assert.ok(t.settings.languageCoverage, `${locale}: translation coverage notice is missing`);
  assert.ok(verdictDisplay("MALICIOUS", locale).label, `${locale}: malicious verdict label is missing`);
  assert.ok(riskDisplay("high", locale).label, `${locale}: risk label is missing`);
  assert.ok(new Intl.DateTimeFormat(localeTags[locale]).format(new Date(0)));
  const coverage = getInlineLocaleCoverage(locale);
  assert.equal(coverage.translated, coverage.total, `${locale}: settings/report copy has empty or missing translations`);
}

assert.equal(getTranslations("unknown").nav.newAnalysis, getTranslations("en").nav.newAnalysis);
assert.equal(verdictDisplay("MALICIOUS", "unknown").label, verdictDisplay("MALICIOUS", "en").label);
assert.equal(localizeText("tr", "AI Providers", "Yapay Zekâ Sağlayıcıları"), "Yapay Zekâ Sağlayıcıları");
assert.equal(localizeText("es", "AI Providers", "Yapay Zekâ Sağlayıcıları"), "Proveedores de IA");
assert.equal(localizeText("es", "No network indicators extracted", "Ağ göstergesi çıkarılmadı"), "No se extrajeron indicadores de red");
assert.equal(localizeText("es", "Valid Authenticode signature", "Geçerli Authenticode imzası"), "Firma Authenticode válida");
assert.equal(localizeText("ja", "Signature explicitly distrusted by system policy", "İmza sistem ilkesi tarafından açıkça güvenilmez sayılıyor"), "システムポリシーにより署名は明示的に信頼されていません");
assert.equal(localizeText("ar", "Authenticode verification is only available on Windows", "Authenticode doğrulaması yalnızca Windows'ta kullanılabilir"), "يتوفر التحقق من Authenticode على Windows فقط");
assert.equal(localizeText("en", "Valid Authenticode signature", "Geçerli Authenticode imzası"), "Valid Authenticode signature");
assert.equal(localizeText("tr", "Valid Authenticode signature", "Geçerli Authenticode imzası"), "Geçerli Authenticode imzası");
assert.equal(localizeText("ja", "PE Structure", "PE Yapısı"), "PE 構造");
assert.equal(localizeText("ja", "critical", "Kritik"), "重大");
assert.equal(localizeText("ar", "Supporting False-Positive Context", "Yanlış Alarmı Destekleyen İzler"), "مؤشرات تدعم احتمال الإنذار الكاذب");
assert.equal(localizeText("ar", "Raw Technical Report Data", "Ham Teknik Rapor Verileri"), "بيانات التقرير التقني الخام");
console.log(`Validated ${languages.length} locale catalogs, settings/report copy, safety notices, verdicts, and date locales.`);
