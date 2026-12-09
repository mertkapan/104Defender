use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderKind {
    AntigravityCli,
    OpenAi,
    Anthropic,
    Gemini,
    OpenRouter,
    DeepSeek,
    Custom,
    Disabled,
}

impl AiProviderKind {
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::AntigravityCli => "Google Antigravity CLI",
            Self::OpenAi => "OpenAI API",
            Self::Anthropic => "Anthropic Claude API",
            Self::Gemini => "Google Gemini API",
            Self::OpenRouter => "OpenRouter API",
            Self::DeepSeek => "DeepSeek API",
            Self::Custom => "Custom OpenAI-Compatible API",
            Self::Disabled => "Disabled (Offline Static Engine Only)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataSharingSettings {
    pub send_file_identity: bool,
    pub send_static_findings: bool,
    pub send_virustotal_summary: bool,
    pub send_redacted_strings: bool,
}

impl Default for DataSharingSettings {
    fn default() -> Self {
        Self {
            send_file_identity: true,
            send_static_findings: true,
            send_virustotal_summary: true,
            send_redacted_strings: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolPathsConfig {
    pub diec_path: Option<String>,
    pub floss_path: Option<String>,
    pub capa_path: Option<String>,
    pub seven_zip_path: Option<String>,
    pub agy_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub language: String, // BCP-47 UI locale, currently en/tr/es/fr/de/pt-BR/it/ru/zh-CN/ja/ko/hi/ar
    pub active_ai_provider: AiProviderKind,
    pub antigravity_model: String,
    pub openai_model: String,
    pub anthropic_model: String,
    pub gemini_model: String,
    pub openrouter_model: String,
    pub deepseek_model: String,
    pub custom_api_base_url: String,
    pub custom_api_model: String,
    pub keep_history_locally: bool,
    pub history_retention_days: u32,
    pub deep_analysis_default: bool,
    pub auto_generate_report: bool,
    pub allow_background_processing: bool,
    pub virustotal_cache_hours: u32,
    pub data_sharing: DataSharingSettings,
    pub tool_paths: ToolPathsConfig,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            language: "tr".to_string(),
            active_ai_provider: AiProviderKind::AntigravityCli,
            antigravity_model: "gemini-4-hydrogen-high".to_string(),
            openai_model: "gpt-6.2-sol".to_string(),
            anthropic_model: "claude-sonnet-5-5".to_string(),
            gemini_model: "gemini-4-hydrogen".to_string(),
            openrouter_model: "openrouter/auto".to_string(),
            deepseek_model: "deepseek-v4-pro".to_string(),
            custom_api_base_url: String::new(),
            custom_api_model: String::new(),
            keep_history_locally: true,
            history_retention_days: 30,
            deep_analysis_default: true,
            auto_generate_report: true,
            allow_background_processing: true,
            virustotal_cache_hours: 24,
            data_sharing: DataSharingSettings::default(),
            tool_paths: ToolPathsConfig::default(),
        }
    }
}
