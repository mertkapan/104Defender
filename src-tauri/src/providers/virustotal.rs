use chrono::{TimeZone, Utc};
use reqwest::{Client, StatusCode};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use crate::models::{VirusTotalBehaviorSummary, VirusTotalReport, VirusTotalVendorHit};
use crate::providers::rate_limiter::IntervalRateLimiter;
use crate::storage::Database;

const VT_BASE: &str = "https://www.virustotal.com/api/v3";
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

#[derive(Debug, Error)]
pub enum VtError {
    #[error("VirusTotal API key is invalid or unauthorized (HTTP 401)")]
    Unauthorized,
    #[error("Access forbidden to this VirusTotal endpoint (HTTP 403)")]
    Forbidden,
    #[error("VirusTotal API rate limit or quota exceeded (HTTP 429)")]
    RateLimited,
    #[error("VirusTotal service temporarily unavailable (HTTP {0})")]
    ServiceUnavailable(u16),
    #[error("VirusTotal network request failed: {0}")]
    Network(String),
    #[error("VirusTotal query cancelled")]
    Cancelled,
}

pub struct VirusTotalClient {
    http: Client,
    limiter: IntervalRateLimiter,
}

impl Default for VirusTotalClient {
    fn default() -> Self {
        Self::new()
    }
}

impl VirusTotalClient {
    pub fn new() -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent("104Defender/0.1.0")
            .build()
            .expect("reqwest client");
        Self {
            http,
            // Respectful spacing between calls (supports free public tier without aggressive bursts)
            limiter: IntervalRateLimiter::new(Duration::from_millis(450)),
        }
    }

    pub async fn test_connection(&self, api_key: &str) -> Result<String, VtError> {
        let trimmed = api_key.trim();
        if trimmed.is_empty() {
            return Err(VtError::Unauthorized);
        }
        let url = format!("{VT_BASE}/files/{EICAR_SHA256}");
        let resp = self
            .http
            .get(&url)
            .header("x-apikey", trimmed)
            .send()
            .await
            .map_err(|e| VtError::Network(e.to_string()))?;

        match resp.status() {
            StatusCode::OK => Ok("Connected to VirusTotal API v3".to_string()),
            StatusCode::UNAUTHORIZED => Err(VtError::Unauthorized),
            StatusCode::FORBIDDEN => Err(VtError::Forbidden),
            StatusCode::TOO_MANY_REQUESTS => Err(VtError::RateLimited),
            s if s.is_server_error() => Err(VtError::ServiceUnavailable(s.as_u16())),
            s => Err(VtError::Network(format!("Unexpected HTTP status: {s}"))),
        }
    }

    async fn get_json_with_retry(
        &self,
        url: &str,
        api_key: &str,
        cancel: &CancellationToken,
    ) -> Result<Option<Value>, VtError> {
        let mut attempts = 0;
        loop {
            if cancel.is_cancelled() {
                return Err(VtError::Cancelled);
            }
            self.limiter.wait_turn().await;
            if cancel.is_cancelled() {
                return Err(VtError::Cancelled);
            }

            let resp = tokio::select! {
                _ = cancel.cancelled() => return Err(VtError::Cancelled),
                r = self.http.get(url).header("x-apikey", api_key).send() => {
                    r.map_err(|e| VtError::Network(e.to_string()))?
                }
            };

            match resp.status() {
                StatusCode::OK => {
                    let json = resp
                        .json::<Value>()
                        .await
                        .map_err(|e| VtError::Network(e.to_string()))?;
                    return Ok(Some(json));
                }
                StatusCode::NOT_FOUND => return Ok(None),
                StatusCode::UNAUTHORIZED => return Err(VtError::Unauthorized),
                StatusCode::FORBIDDEN => return Err(VtError::Forbidden),
                StatusCode::TOO_MANY_REQUESTS => return Err(VtError::RateLimited),
                s if s.is_server_error() && attempts < 2 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(600 * attempts as u64)).await;
                }
                s if s.is_server_error() => return Err(VtError::ServiceUnavailable(s.as_u16())),
                s => return Err(VtError::Network(format!("Unexpected HTTP {s}"))),
            }
        }
    }

    pub async fn lookup_file_report(
        &self,
        sha256: &str,
        api_key: &str,
        db: &Arc<Database>,
        cache_hours: u32,
        cancel: CancellationToken,
    ) -> VirusTotalReport {
        let cache_key = format!("vt_file_{}", sha256);
        if cache_hours > 0 {
            if let Ok(Some(cached)) = db.get_cached_provider(&cache_key) {
                if let Ok(report) = serde_json::from_str::<VirusTotalReport>(&cached) {
                    return report;
                }
            }
        }

        let file_url = format!("{VT_BASE}/files/{sha256}");
        let file_json = match self.get_json_with_retry(&file_url, api_key, &cancel).await {
            Ok(Some(v)) => v,
            Ok(None) => {
                let not_found = VirusTotalReport {
                    queried: true,
                    found: false,
                    malicious_count: 0,
                    suspicious_count: 0,
                    harmless_count: 0,
                    undetected_count: 0,
                    total_engines: 0,
                    popular_threat_label: None,
                    threat_categories: vec![],
                    first_submission_date: None,
                    last_analysis_date: None,
                    meaningful_name: None,
                    type_description: None,
                    vendor_hits: vec![],
                    behavior_summary: None,
                    error: Some(
                        "File hash not found in VirusTotal database (automatic upload is disabled for privacy)."
                            .to_string(),
                    ),
                };
                return not_found;
            }
            Err(e) => {
                return VirusTotalReport {
                    queried: true,
                    found: false,
                    malicious_count: 0,
                    suspicious_count: 0,
                    harmless_count: 0,
                    undetected_count: 0,
                    total_engines: 0,
                    popular_threat_label: None,
                    threat_categories: vec![],
                    first_submission_date: None,
                    last_analysis_date: None,
                    meaningful_name: None,
                    type_description: None,
                    vendor_hits: vec![],
                    behavior_summary: None,
                    error: Some(e.to_string()),
                };
            }
        };

        let mut report = parse_vt_file_response(&file_json);

        // Fetch behaviour_summary
        let beh_url = format!("{VT_BASE}/files/{sha256}/behaviour_summary");
        match self.get_json_with_retry(&beh_url, api_key, &cancel).await {
            Ok(Some(beh_json)) => {
                report.behavior_summary = Some(parse_vt_behavior_summary(&beh_json));
            }
            Ok(None) => {
                report.behavior_summary = Some(VirusTotalBehaviorSummary {
                    available: false,
                    note: Some(
                        "No prior sandbox behavior report recorded on VirusTotal.".to_string(),
                    ),
                    files_written: vec![],
                    files_deleted: vec![],
                    registry_keys_set: vec![],
                    processes_created: vec![],
                    dns_lookups: vec![],
                    ip_traffic: vec![],
                    http_conversations: vec![],
                    mitre_attack_techniques: vec![],
                    verdicts: vec![],
                });
            }
            Err(VtError::Forbidden) => {
                report.behavior_summary = Some(VirusTotalBehaviorSummary {
                    available: false,
                    note: Some(
                        "VirusTotal API key lacks permission for behaviour_summary endpoint."
                            .to_string(),
                    ),
                    files_written: vec![],
                    files_deleted: vec![],
                    registry_keys_set: vec![],
                    processes_created: vec![],
                    dns_lookups: vec![],
                    ip_traffic: vec![],
                    http_conversations: vec![],
                    mitre_attack_techniques: vec![],
                    verdicts: vec![],
                });
            }
            Err(e) => {
                report.behavior_summary = Some(VirusTotalBehaviorSummary {
                    available: false,
                    note: Some(format!("Behavior summary unavailable: {e}")),
                    files_written: vec![],
                    files_deleted: vec![],
                    registry_keys_set: vec![],
                    processes_created: vec![],
                    dns_lookups: vec![],
                    ip_traffic: vec![],
                    http_conversations: vec![],
                    mitre_attack_techniques: vec![],
                    verdicts: vec![],
                });
            }
        }

        if cache_hours > 0 {
            if let Ok(serialized) = serde_json::to_string(&report) {
                let _ = db.put_cached_provider(&cache_key, "virustotal", &serialized, cache_hours);
            }
        }

        report
    }

    pub async fn lookup_url_report(
        &self,
        url_to_lookup: &str,
        api_key: &str,
        cancel: CancellationToken,
    ) -> Result<(u32, u32, Vec<String>), String> {
        let encoded = base64_url_unpadded(url_to_lookup.as_bytes());
        let endpoint = format!("{VT_BASE}/urls/{encoded}");
        let json = self
            .get_json_with_retry(&endpoint, api_key, &cancel)
            .await
            .map_err(|e| e.to_string())?;

        let Some(val) = json else {
            return Err("URL not found in VirusTotal database".to_string());
        };
        let attrs = val.pointer("/data/attributes");
        let stats = attrs.and_then(|a| a.get("last_analysis_stats"));
        let mal = stats
            .and_then(|s| s.get("malicious"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let susp = stats
            .and_then(|s| s.get("suspicious"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let harmless = stats
            .and_then(|s| s.get("harmless"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let undet = stats
            .and_then(|s| s.get("undetected"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let total = mal + susp + harmless + undet;

        let mut cats = Vec::new();
        if let Some(obj) = attrs
            .and_then(|a| a.get("categories"))
            .and_then(|c| c.as_object())
        {
            for (_k, v) in obj {
                if let Some(s) = v.as_str() {
                    if !cats.contains(&s.to_string()) {
                        cats.push(s.to_string());
                    }
                }
            }
        }

        Ok((mal + susp, total, cats))
    }
}

pub fn parse_vt_file_response(val: &Value) -> VirusTotalReport {
    let attrs = val.pointer("/data/attributes");
    let stats = attrs.and_then(|a| a.get("last_analysis_stats"));

    let malicious_count = stats
        .and_then(|s| s.get("malicious"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let suspicious_count = stats
        .and_then(|s| s.get("suspicious"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let harmless_count = stats
        .and_then(|s| s.get("harmless"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let undetected_count = stats
        .and_then(|s| s.get("undetected"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let total_engines = malicious_count + suspicious_count + harmless_count + undetected_count;

    let popular_threat_label = attrs
        .and_then(|a| a.pointer("/popular_threat_classification/suggested_threat_label"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let mut threat_categories = Vec::new();
    if let Some(cats) = attrs
        .and_then(|a| a.pointer("/popular_threat_classification/popular_threat_category"))
        .and_then(|v| v.as_array())
    {
        for c in cats {
            if let Some(label) = c.get("value").and_then(|v| v.as_str()) {
                threat_categories.push(label.to_string());
            }
        }
    }

    let first_submission_date = attrs
        .and_then(|a| a.get("first_submission_date"))
        .and_then(|v| v.as_i64())
        .and_then(|ts| Utc.timestamp_opt(ts, 0).single())
        .map(|dt| dt.to_rfc3339());
    let last_analysis_date = attrs
        .and_then(|a| a.get("last_analysis_date"))
        .and_then(|v| v.as_i64())
        .and_then(|ts| Utc.timestamp_opt(ts, 0).single())
        .map(|dt| dt.to_rfc3339());

    let meaningful_name = attrs
        .and_then(|a| a.get("meaningful_name"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let type_description = attrs
        .and_then(|a| a.get("type_description"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let mut vendor_hits = Vec::new();
    if let Some(results) = attrs
        .and_then(|a| a.get("last_analysis_results"))
        .and_then(|v| v.as_object())
    {
        for (engine, item) in results {
            let category = item
                .get("category")
                .and_then(|v| v.as_str())
                .unwrap_or("undetected")
                .to_string();
            if category == "malicious" || category == "suspicious" {
                vendor_hits.push(VirusTotalVendorHit {
                    engine_name: engine.clone(),
                    category,
                    result: item
                        .get("result")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                    method: item
                        .get("method")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                });
            }
        }
    }
    vendor_hits.sort_by(|a, b| a.engine_name.cmp(&b.engine_name));

    VirusTotalReport {
        queried: true,
        found: true,
        malicious_count,
        suspicious_count,
        harmless_count,
        undetected_count,
        total_engines,
        popular_threat_label,
        threat_categories,
        first_submission_date,
        last_analysis_date,
        meaningful_name,
        type_description,
        vendor_hits,
        behavior_summary: None,
        error: None,
    }
}

pub fn parse_vt_behavior_summary(val: &Value) -> VirusTotalBehaviorSummary {
    let data = val.get("data").unwrap_or(val);

    let extract_str_array = |key: &str, cap: usize| -> Vec<String> {
        data.get(key)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .take(cap)
                    .collect()
            })
            .unwrap_or_default()
    };

    let dns_lookups: Vec<String> = data
        .get("dns_lookups")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.get("hostname")
                        .and_then(|h| h.as_str())
                        .map(|h| h.to_string())
                })
                .take(40)
                .collect()
        })
        .unwrap_or_default();

    let ip_traffic: Vec<String> = data
        .get("ip_traffic")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let ip = item.get("destination_ip").and_then(|v| v.as_str())?;
                    let port = item.get("destination_port").and_then(|v| v.as_u64());
                    Some(match port {
                        Some(p) => format!("{ip}:{p}"),
                        None => ip.to_string(),
                    })
                })
                .take(40)
                .collect()
        })
        .unwrap_or_default();

    let http_conversations: Vec<String> = data
        .get("http_conversations")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let url = item.get("url").and_then(|v| v.as_str())?;
                    let method = item
                        .get("request_method")
                        .and_then(|v| v.as_str())
                        .unwrap_or("GET");
                    Some(format!("{method} {url}"))
                })
                .take(30)
                .collect()
        })
        .unwrap_or_default();

    let mitre_attack_techniques: Vec<String> = data
        .get("mitre_attack_techniques")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let desc = item
                        .get("signature_description")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if id.is_empty() && desc.is_empty() {
                        None
                    } else if desc.is_empty() {
                        Some(id.to_string())
                    } else {
                        Some(format!("{id}: {desc}"))
                    }
                })
                .take(40)
                .collect()
        })
        .unwrap_or_default();

    let registry_keys_set: Vec<String> = data
        .get("registry_keys_set")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    if let Some(s) = item.as_str() {
                        Some(s.to_string())
                    } else {
                        item.get("key")
                            .and_then(|k| k.as_str())
                            .map(|s| s.to_string())
                    }
                })
                .take(40)
                .collect()
        })
        .unwrap_or_default();

    let files_written = extract_str_array("files_written", 40);
    let files_deleted = extract_str_array("files_deleted", 30);
    let processes_created = extract_str_array("processes_created", 30);
    let verdicts = extract_str_array("verdicts", 15);

    let has_any = !files_written.is_empty()
        || !files_deleted.is_empty()
        || !registry_keys_set.is_empty()
        || !processes_created.is_empty()
        || !dns_lookups.is_empty()
        || !ip_traffic.is_empty()
        || !http_conversations.is_empty()
        || !mitre_attack_techniques.is_empty()
        || !verdicts.is_empty();

    VirusTotalBehaviorSummary {
        available: has_any,
        note: if has_any {
            Some(
                "Observed in past VirusTotal cloud sandbox runs (not executed locally)."
                    .to_string(),
            )
        } else {
            Some(
                "Behavior summary endpoint returned no populated behavioral artifacts.".to_string(),
            )
        },
        files_written,
        files_deleted,
        registry_keys_set,
        processes_created,
        dns_lookups,
        ip_traffic,
        http_conversations,
        mitre_attack_techniques,
        verdicts,
    }
}

fn base64_url_unpadded(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() {
            input[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            input[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        }
        i += 3;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mock_virustotal_and_behavior() {
        let mock_file = serde_json::json!({
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 38,
                        "suspicious": 2,
                        "harmless": 0,
                        "undetected": 32
                    },
                    "popular_threat_classification": {
                        "suggested_threat_label": "trojan.test/generic",
                        "popular_threat_category": [{ "value": "trojan", "count": 12 }]
                    },
                    "last_analysis_results": {
                        "EngineA": { "category": "malicious", "result": "Trojan.Test", "method": "blacklist" },
                        "EngineB": { "category": "undetected", "result": null, "method": "blacklist" }
                    }
                }
            }
        });
        let parsed = parse_vt_file_response(&mock_file);
        assert!(parsed.found);
        assert_eq!(parsed.malicious_count, 38);
        assert_eq!(parsed.total_engines, 72);
        assert_eq!(parsed.vendor_hits.len(), 1);
        assert_eq!(
            parsed.popular_threat_label.as_deref(),
            Some("trojan.test/generic")
        );

        let mock_beh = serde_json::json!({
            "data": {
                "files_written": ["C:\\Temp\\drop.tmp"],
                "dns_lookups": [{ "hostname": "cdn.example.invalid" }],
                "ip_traffic": [{ "destination_ip": "198.51.100.10", "destination_port": 443 }]
            }
        });
        let beh = parse_vt_behavior_summary(&mock_beh);
        assert!(beh.available);
        assert_eq!(beh.dns_lookups, vec!["cdn.example.invalid"]);
        assert_eq!(beh.ip_traffic, vec!["198.51.100.10:443"]);
    }
}
