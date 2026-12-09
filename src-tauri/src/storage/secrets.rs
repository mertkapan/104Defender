use keyring::Entry;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const SERVICE_NAME: &str = "104Defender";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SecretKeyKind {
    VirusTotal,
    OpenAi,
    Anthropic,
    Gemini,
    OpenRouter,
    DeepSeek,
    CustomAi,
}

impl SecretKeyKind {
    pub fn account_name(&self) -> &'static str {
        match self {
            Self::VirusTotal => "virustotal_api_key",
            Self::OpenAi => "openai_api_key",
            Self::Anthropic => "anthropic_api_key",
            Self::Gemini => "gemini_api_key",
            Self::OpenRouter => "openrouter_api_key",
            Self::DeepSeek => "deepseek_api_key",
            Self::CustomAi => "custom_ai_api_key",
        }
    }
}

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("Credential store access failed: {0}")]
    Keyring(String),
}

pub struct SecretStore;

impl SecretStore {
    pub fn set_secret(kind: SecretKeyKind, value: &str) -> Result<(), SecretError> {
        let trimmed = value.trim();
        let entry = Entry::new(SERVICE_NAME, kind.account_name())
            .map_err(|e| SecretError::Keyring(e.to_string()))?;
        if trimmed.is_empty() {
            match entry.delete_credential() {
                Ok(_) | Err(keyring::Error::NoEntry) => return Ok(()),
                Err(e) => return Err(SecretError::Keyring(e.to_string())),
            }
        }
        entry
            .set_password(trimmed)
            .map_err(|e| SecretError::Keyring(e.to_string()))
    }

    pub fn get_secret(kind: SecretKeyKind) -> Result<Option<String>, SecretError> {
        let entry = Entry::new(SERVICE_NAME, kind.account_name())
            .map_err(|e| SecretError::Keyring(e.to_string()))?;
        match entry.get_password() {
            Ok(secret) => {
                if secret.trim().is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(secret))
                }
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(SecretError::Keyring(e.to_string())),
        }
    }

    pub fn has_secret(kind: SecretKeyKind) -> bool {
        Self::get_secret(kind).ok().flatten().is_some()
    }

    pub fn delete_secret(kind: SecretKeyKind) -> Result<(), SecretError> {
        let entry = Entry::new(SERVICE_NAME, kind.account_name())
            .map_err(|e| SecretError::Keyring(e.to_string()))?;
        match entry.delete_credential() {
            Ok(_) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(SecretError::Keyring(e.to_string())),
        }
    }
}
