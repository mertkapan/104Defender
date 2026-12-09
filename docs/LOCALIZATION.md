# Localization

104Defender performs no network-based UI translation. Locale strings are bundled with the application.

## Supported locales

| Code | Locale |
| --- | --- |
| `tr` | Turkish |
| `en` | English (United States) |
| `es` | Spanish |
| `fr` | French |
| `de` | German |
| `pt-BR` | Brazilian Portuguese |
| `it` | Italian |
| `ru` | Russian |
| `zh-CN` | Simplified Chinese |
| `ja` | Japanese |
| `ko` | Korean |
| `hi` | Hindi |
| `ar` | Arabic |

The primary navigation, file/folder selection, URL privacy notice, analysis actions, settings, report headings, history, and verdict/risk labels have bundled translations. AI-generated narrative is requested in the selected language. Detailed static findings in reports are currently fully translated only in English and Turkish; other locales fall back to English for those findings.

## Adding a locale

Keep the locale code aligned across:

- `src/i18n/translations.ts`: language type, picker labels, locale tag, and bundled UI strings.
- `src/i18n/inline.ts`: bundled translations for inline settings/report strings; preserve the ordered phrase catalog and test all locale array lengths.
- `src/utils/format.ts`: verdict and risk labels.
- `src-tauri/src/ai/prompt.rs`: the AI narrative language name and locale mapping test.
- `src-tauri/src/storage/settings.rs`: the supported-locale comment, when the supported set changes.

Use a standard BCP-47 code, preserve the no-network translation behavior, and provide a safe English fallback for unknown stored values. Do not translate or alter evidence identifiers, file paths, hashes, verdict enum values, or vendor-provided detection names.
