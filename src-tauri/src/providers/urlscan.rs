use reqwest::Client;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use super::urlscan_data::{append_bounded_chunk, parse_search_response, MAX_SEARCH_RESPONSE_BYTES};
pub use super::urlscan_data::{UrlScanObservation, UrlScanPassiveResult};

pub async fn query_urlscan_passive(
    host: &str,
    cancel: CancellationToken,
) -> Result<UrlScanPassiveResult, String> {
    let client = Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent("104Defender/0.1.0")
        .build()
        .map_err(|e| e.to_string())?;

    let sanitized_host: String = host
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    let endpoint = format!("https://urlscan.io/api/v1/search/?q=domain:{sanitized_host}&size=10");

    let resp = tokio::select! {
        _ = cancel.cancelled() => return Err("Cancelled".to_string()),
        r = client.get(&endpoint).send() => r.map_err(|e| e.to_string())?,
    };

    if !resp.status().is_success() {
        return Err(format!("URLScan.io returned HTTP {}", resp.status()));
    }

    if resp
        .content_length()
        .is_some_and(|length| length > MAX_SEARCH_RESPONSE_BYTES as u64)
    {
        return Err("URLScan.io response exceeds the 2 MiB size limit".to_string());
    }
    let mut body = Vec::new();
    let mut response = resp;
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if !append_bounded_chunk(&mut body, &chunk) {
            return Err("URLScan.io response exceeds the 2 MiB size limit".to_string());
        }
    }
    let value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    Ok(parse_search_response(&value))
}
