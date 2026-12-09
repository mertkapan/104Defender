use reqwest::Client;
use serde_json::Value;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct UrlHausLookup {
    pub query_status: Option<String>,
    pub threat: Option<String>,
    pub tags: Vec<String>,
}

pub async fn query_urlhaus_passive(
    url_to_check: &str,
    cancel: CancellationToken,
) -> Result<UrlHausLookup, String> {
    let client = Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent("104Defender/0.1.0")
        .build()
        .map_err(|e| e.to_string())?;

    let encoded_url: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("url", url_to_check)
        .finish();

    let resp = tokio::select! {
        _ = cancel.cancelled() => return Err("Cancelled".to_string()),
        r = client
            .post("https://urlhaus-api.abuse.ch/v1/url/")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(encoded_url)
            .send() => r.map_err(|e| e.to_string())?,
    };

    if !resp.status().is_success() {
        return Err(format!("URLhaus returned HTTP {}", resp.status()));
    }

    let val: Value = resp.json().await.map_err(|e| e.to_string())?;
    let query_status = val
        .get("query_status")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let threat = val
        .get("threat")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let tags = val
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    Ok(UrlHausLookup {
        query_status,
        threat,
        tags,
    })
}
