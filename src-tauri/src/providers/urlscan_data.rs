use serde_json::Value;
use std::net::IpAddr;

pub const MAX_SEARCH_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_OBSERVED_IPS: usize = 10;

pub fn append_bounded_chunk(buffer: &mut Vec<u8>, chunk: &[u8]) -> bool {
    if chunk.len() > MAX_SEARCH_RESPONSE_BYTES.saturating_sub(buffer.len()) {
        return false;
    }
    buffer.extend_from_slice(chunk);
    true
}

#[derive(Debug, Clone)]
pub struct UrlScanPassiveResult {
    pub existing_results_count: usize,
    pub verdict_summary: Option<String>,
    pub observed_ips: Vec<String>,
    pub observations: Vec<UrlScanObservation>,
}

#[derive(Debug, Clone)]
pub struct UrlScanObservation {
    pub title: Option<String>,
    pub final_url: Option<String>,
    pub server: Option<String>,
    pub status: Option<u16>,
    pub scanned_at: Option<String>,
    pub request_count: Option<usize>,
    pub redirected: bool,
    pub malicious: bool,
}

fn safe_text(value: Option<&Value>, max_len: usize) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(max_len).collect())
}

fn safe_historical_url(value: Option<&Value>) -> Option<String> {
    let raw = safe_text(value, 2048)?;
    let mut parsed = url::Url::parse(&raw).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_query(None);
    parsed.set_fragment(None);
    Some(parsed.to_string())
}

pub fn parse_search_response(value: &Value) -> UrlScanPassiveResult {
    let results = value
        .get("results")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();

    let mut observed_ips = Vec::new();
    let mut malicious_hits = 0usize;
    let mut observations = Vec::new();
    for result in results {
        if let Some(ip) = result
            .pointer("/page/ip")
            .and_then(Value::as_str)
            .filter(|ip| ip.parse::<IpAddr>().is_ok())
        {
            if observed_ips.len() < MAX_OBSERVED_IPS && !observed_ips.iter().any(|seen| seen == ip)
            {
                observed_ips.push(ip.to_owned());
            }
        }
        let malicious = result
            .pointer("/verdicts/overall/malicious")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        malicious_hits += usize::from(malicious);

        if observations.len() < 5 {
            observations.push(UrlScanObservation {
                title: safe_text(result.pointer("/page/title"), 200),
                final_url: safe_historical_url(result.pointer("/page/url")),
                server: safe_text(result.pointer("/page/server"), 120),
                status: result
                    .pointer("/page/status")
                    .and_then(Value::as_u64)
                    .and_then(|n| u16::try_from(n).ok()),
                scanned_at: safe_text(result.pointer("/task/time"), 40),
                request_count: result
                    .pointer("/stats/requests")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok()),
                redirected: result
                    .pointer("/page/redirected")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                malicious,
            });
        }
    }

    let verdict_summary = if results.is_empty() {
        Some("No historical URLScan.io reports found for domain.".to_string())
    } else if malicious_hits > 0 {
        Some(format!(
            "{} of {} historical scans flagged domain as malicious",
            malicious_hits,
            results.len()
        ))
    } else {
        Some(format!(
            "{} historical scans found with no malicious overall verdict",
            results.len()
        ))
    };

    UrlScanPassiveResult {
        existing_results_count: results.len(),
        verdict_summary,
        observed_ips,
        observations,
    }
}

#[cfg(test)]
mod tests {
    use super::{append_bounded_chunk, parse_search_response, MAX_SEARCH_RESPONSE_BYTES};
    use serde_json::{json, Value};

    #[test]
    fn parses_historical_page_metadata_and_redacts_url_secrets() {
        let result = parse_search_response(&json!({"results": [{
            "page": {"title": "Example", "url": "https://user:secret@example.test/final?token=private#x", "server": "nginx", "status": 200, "ip": "203.0.113.4", "redirected": true},
            "task": {"time": "2026-12-08T10:00:00.000Z"}, "stats": {"requests": 12},
            "verdicts": {"overall": {"malicious": true}}
        }]}));
        assert_eq!(result.existing_results_count, 1);
        assert_eq!(result.observed_ips, ["203.0.113.4"]);
        let scan = &result.observations[0];
        assert_eq!(
            scan.final_url.as_deref(),
            Some("https://example.test/final")
        );
        assert_eq!(scan.title.as_deref(), Some("Example"));
        assert_eq!(scan.status, Some(200));
        assert_eq!(scan.request_count, Some(12));
        assert!(scan.redirected && scan.malicious);
        assert!(!result.verdict_summary.unwrap().is_empty());
    }

    #[test]
    fn rejects_non_http_final_urls_and_invalid_ip_observations() {
        let result = parse_search_response(&json!({"results": [{
            "page": {"url": "file:///private.txt", "ip": "not-an-ip"}
        }]}));
        assert_eq!(result.observations[0].final_url, None);
        assert!(result.observed_ips.is_empty());
    }

    #[test]
    fn limits_observations_to_five_and_bounds_untrusted_text() {
        let results: Vec<Value> = (0..8)
            .map(|_| json!({"page": {"title": "x".repeat(240)}}))
            .collect();
        let result = parse_search_response(&json!({"results": results}));
        assert_eq!(result.existing_results_count, 8);
        assert_eq!(result.observations.len(), 5);
        assert_eq!(result.observations[0].title.as_ref().unwrap().len(), 200);
    }

    #[test]
    fn response_chunk_appender_enforces_total_byte_limit_without_growth() {
        let mut body = vec![0; MAX_SEARCH_RESPONSE_BYTES - 2];
        assert!(append_bounded_chunk(&mut body, b"ok"));
        let len_at_limit = body.len();
        assert!(!append_bounded_chunk(&mut body, b"!"));
        assert_eq!(body.len(), len_at_limit);
    }

    #[test]
    fn observed_ip_list_is_bounded_and_deduplicated() {
        let results: Vec<Value> = (1..=12)
            .map(|n| json!({"page": {"ip": format!("192.0.2.{n}")}}))
            .chain(std::iter::once(json!({"page": {"ip": "192.0.2.1"}})))
            .collect();
        let parsed = parse_search_response(&json!({"results": results}));
        assert_eq!(parsed.observed_ips.len(), 10);
        assert_eq!(parsed.observed_ips[0], "192.0.2.1");
    }
}
