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
const { riskDisplay, verdictDisplay } = loadTypeScript("src/utils/format.ts");
const languages = languageOptions.map(({ value }) => value);

assert.equal(languages.length, 13, "the language picker should expose every supported locale");
assert.equal(new Set(languages).size, languages.length, "locale codes should be unique");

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
}

assert.equal(getTranslations("unknown").nav.newAnalysis, getTranslations("en").nav.newAnalysis);
assert.equal(verdictDisplay("MALICIOUS", "unknown").label, verdictDisplay("MALICIOUS", "en").label);
console.log(`Validated ${languages.length} locale catalogs, safety notices, report/history labels, verdicts, and date locales.`);
