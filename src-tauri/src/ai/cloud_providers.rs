use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use crate::ai::provider::{AiProviderError, ProviderConnectionState, ProviderStatusReport};
use crate::ai::response_schema::parse_and_validate_ai_response;
use crate::models::AiInvestigationOutput;
use crate::storage::AiProviderKind;

fn build_client(timeout_secs: u64) -> Result<Client, AiProviderError> {
    Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("104Defender/0.1.0")
        .build()
        .map_err(|e| AiProviderError::Unavailable(e.to_string()))
}

pub async fn test_cloud_provider(
    kind: AiProviderKind,
    api_key: &str,
    model: &str,
    custom_base_url: Option<&str>,
    cancel: CancellationToken,
) -> ProviderStatusReport {
    if api_key.trim().is_empty() {
        return ProviderStatusReport {
            provider: format!("{kind:?}"),
            state: ProviderConnectionState::AuthRequired,
            message: "API anahtarı eksik. Önce anahtarınızı girip kaydedin.".to_string(),
            cli_path: None,
            cli_version: None,
            available_models: vec![],
            quota_groups: vec![],
        };
    }

    match run_cloud_completion(
        kind,
        api_key,
        model,
        custom_base_url,
        "Reply with exactly: OK",
        false,
        20,
        cancel,
    )
    .await
    {
        Ok(_) => ProviderStatusReport {
            provider: kind.display_name().to_string(),
            state: ProviderConnectionState::Connected,
            message: format!("Bağlandı: {} ({})", kind.display_name(), model),
            cli_path: None,
            cli_version: None,
            available_models: vec![],
            quota_groups: vec![],
        },
        Err(AiProviderError::AuthRequired(m) | AiProviderError::AuthExpired(m)) => {
            ProviderStatusReport {
                provider: kind.display_name().to_string(),
                state: ProviderConnectionState::AuthRequired,
                message: m,
                cli_path: None,
                cli_version: None,
                available_models: vec![],
                quota_groups: vec![],
            }
        }
        Err(AiProviderError::RateLimited(m)) => ProviderStatusReport {
            provider: kind.display_name().to_string(),
            state: ProviderConnectionState::RateLimited,
            message: m,
            cli_path: None,
            cli_version: None,
            available_models: vec![],
            quota_groups: vec![],
        },
        Err(e) => ProviderStatusReport {
            provider: kind.display_name().to_string(),
            state: ProviderConnectionState::Unavailable,
            message: e.to_string(),
            cli_path: None,
            cli_version: None,
            available_models: vec![],
            quota_groups: vec![],
        },
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_cloud_investigation(
    kind: AiProviderKind,
    api_key: &str,
    model: &str,
    custom_base_url: Option<&str>,
    prompt: &str,
    valid_evidence_ids: &HashSet<String>,
    timeout_secs: u64,
    cancel: CancellationToken,
) -> Result<AiInvestigationOutput, AiProviderError> {
    let text = run_cloud_completion(
        kind,
        api_key,
        model,
        custom_base_url,
        prompt,
        true,
        timeout_secs,
        cancel,
    )
    .await?;

    parse_and_validate_ai_response(
        &text,
        None,
        valid_evidence_ids,
        kind.display_name(),
        Some(model.to_string()),
    )
    .map_err(AiProviderError::InvalidOutput)
}

#[allow(clippy::too_many_arguments)]
async fn run_cloud_completion(
    kind: AiProviderKind,
    api_key: &str,
    model: &str,
    custom_base_url: Option<&str>,
    prompt: &str,
    json_mode: bool,
    timeout_secs: u64,
    cancel: CancellationToken,
) -> Result<String, AiProviderError> {
    let client = build_client(timeout_secs)?;
    let key = api_key.trim();

    match kind {
        AiProviderKind::Anthropic => {
            let body = json!({
                "model": model,
                "max_tokens": if json_mode { 2400 } else { 32 },
                "messages": [{ "role": "user", "content": prompt }],
            });
            let resp = tokio::select! {
                _ = cancel.cancelled() => return Err(AiProviderError::Cancelled),
                r = client
                    .post("https://api.anthropic.com/v1/messages")
                    .header("x-api-key", key)
                    .header("anthropic-version", "2023-06-01")
                    .json(&body)
                    .send() => r.map_err(|e| AiProviderError::Unavailable(e.to_string()))?
            };
            let val = handle_http_json(resp).await?;
            let text = val
                .pointer("/content/0/text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AiProviderError::InvalidOutput("Missing Anthropic content text".into())
                })?;
            Ok(text.to_string())
        }
        AiProviderKind::Gemini => {
            let endpoint = format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
                model.trim()
            );
            let mut gen_cfg = json!({ "maxOutputTokens": if json_mode { 2400 } else { 32 } });
            if json_mode {
                gen_cfg["responseMimeType"] = json!("application/json");
            }
            let body = json!({
                "contents": [{ "parts": [{ "text": prompt }] }],
                "generationConfig": gen_cfg,
            });
            let resp = tokio::select! {
                _ = cancel.cancelled() => return Err(AiProviderError::Cancelled),
                r = client
                    .post(&endpoint)
                    .header("x-goog-api-key", key)
                    .json(&body)
                    .send() => r.map_err(|e| AiProviderError::Unavailable(e.to_string()))?
            };
            let val = handle_http_json(resp).await?;
            let text = val
                .pointer("/candidates/0/content/parts/0/text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AiProviderError::InvalidOutput("Missing Gemini candidate text".into())
                })?;
            Ok(text.to_string())
        }
        AiProviderKind::OpenAi
        | AiProviderKind::OpenRouter
        | AiProviderKind::DeepSeek
        | AiProviderKind::Custom => {
            let base = match kind {
                AiProviderKind::OpenAi => "https://api.openai.com/v1",
                AiProviderKind::OpenRouter => "https://openrouter.ai/api/v1",
                AiProviderKind::DeepSeek => "https://api.deepseek.com/v1",
                AiProviderKind::Custom => {
                    let b = custom_base_url.unwrap_or("").trim().trim_end_matches('/');
                    if !b.starts_with("https://") && !b.starts_with("http://") {
                        return Err(AiProviderError::Unavailable(
                            "Custom API Base URL must start with https:// or http://".into(),
                        ));
                    }
                    b
                }
                _ => unreachable!(),
            };
            let url = format!("{base}/chat/completions");
            let mut body = json!({
                "model": model,
                "messages": [{ "role": "user", "content": prompt }],
                "max_tokens": if json_mode { 2400 } else { 32 },
            });
            if json_mode && kind != AiProviderKind::Custom {
                body["response_format"] = json!({ "type": "json_object" });
            }

            let mut req = client.post(&url).bearer_auth(key).json(&body);
            if kind == AiProviderKind::OpenRouter {
                req = req.header("X-Title", "104Defender");
            }

            let resp = tokio::select! {
                _ = cancel.cancelled() => return Err(AiProviderError::Cancelled),
                r = req.send() => r.map_err(|e| AiProviderError::Unavailable(e.to_string()))?
            };
            let val = handle_http_json(resp).await?;
            let text = val
                .pointer("/choices/0/message/content")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AiProviderError::InvalidOutput(
                        "Missing OpenAI-compatible message content".into(),
                    )
                })?;
            Ok(text.to_string())
        }
        AiProviderKind::AntigravityCli | AiProviderKind::Disabled => Err(
            AiProviderError::Unavailable("Not a cloud HTTP provider".into()),
        ),
    }
}

async fn handle_http_json(resp: reqwest::Response) -> Result<Value, AiProviderError> {
    let status = resp.status();
    let body_text = resp
        .text()
        .await
        .map_err(|e| AiProviderError::Unavailable(e.to_string()))?;
    match status {
        StatusCode::OK => serde_json::from_str(&body_text)
            .map_err(|e| AiProviderError::InvalidOutput(format!("Invalid provider JSON: {e}"))),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(AiProviderError::AuthRequired(
            format!("Provider rejected API key (HTTP {status})"),
        )),
        StatusCode::TOO_MANY_REQUESTS => Err(AiProviderError::RateLimited(
            "Provider rate limit or quota exceeded (HTTP 429)".to_string(),
        )),
        _ => Err(AiProviderError::Unavailable(format!(
            "Provider HTTP {status}: {}",
            body_text.chars().take(240).collect::<String>()
        ))),
    }
}
