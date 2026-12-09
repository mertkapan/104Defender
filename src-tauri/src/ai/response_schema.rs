use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::models::AiInvestigationOutput;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct RawAiJsonPayload {
    pub executive_summary: String,
    pub what_is_this_file: String,
    pub behavior_narrative: String,
    pub targeted_data_narrative: String,
    pub network_narrative: String,
    pub developer_traces_narrative: String,
    pub false_positive_narrative: String,
    pub limitations_narrative: String,
    #[serde(default)]
    pub recommendations: Vec<String>,
    #[serde(default)]
    pub referenced_evidence_ids: Vec<String>,
}

pub fn ai_output_json_schema_str() -> &'static str {
    r#"{"type":"object","properties":{"executive_summary":{"type":"string"},"what_is_this_file":{"type":"string"},"behavior_narrative":{"type":"string"},"targeted_data_narrative":{"type":"string"},"network_narrative":{"type":"string"},"developer_traces_narrative":{"type":"string"},"false_positive_narrative":{"type":"string"},"limitations_narrative":{"type":"string"},"recommendations":{"type":"array","items":{"type":"string"}},"referenced_evidence_ids":{"type":"array","items":{"type":"string"}}},"required":["executive_summary","what_is_this_file","behavior_narrative","targeted_data_narrative","network_narrative","developer_traces_narrative","false_positive_narrative","limitations_narrative","recommendations","referenced_evidence_ids"]}"#
}

pub fn parse_and_validate_ai_response(
    raw_text: &str,
    structured_value: Option<&serde_json::Value>,
    valid_evidence_ids: &HashSet<String>,
    provider_used: &str,
    model_used: Option<String>,
) -> Result<AiInvestigationOutput, String> {
    let parsed: RawAiJsonPayload = if let Some(val) = structured_value {
        serde_json::from_value(val.clone())
            .map_err(|e| format!("AI structured_output failed schema validation: {e}"))?
    } else {
        let json_slice = extract_json_object(raw_text)
            .ok_or_else(|| "AI response did not contain a valid JSON object".to_string())?;
        serde_json::from_str(json_slice)
            .map_err(|e| format!("AI JSON failed schema validation: {e}"))?
    };

    let mut valid_refs = Vec::new();
    let mut invalid_refs = Vec::new();
    for id in parsed.referenced_evidence_ids {
        let trimmed = id.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        if valid_evidence_ids.contains(&trimmed) {
            if !valid_refs.contains(&trimmed) {
                valid_refs.push(trimmed);
            }
        } else {
            invalid_refs.push(trimmed);
        }
    }

    Ok(AiInvestigationOutput {
        provider_used: provider_used.to_string(),
        model_used,
        executive_summary: parsed.executive_summary.trim().to_string(),
        what_is_this_file: parsed.what_is_this_file.trim().to_string(),
        behavior_narrative: parsed.behavior_narrative.trim().to_string(),
        targeted_data_narrative: parsed.targeted_data_narrative.trim().to_string(),
        network_narrative: parsed.network_narrative.trim().to_string(),
        developer_traces_narrative: parsed.developer_traces_narrative.trim().to_string(),
        false_positive_narrative: parsed.false_positive_narrative.trim().to_string(),
        limitations_narrative: parsed.limitations_narrative.trim().to_string(),
        recommendations: parsed
            .recommendations
            .into_iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .take(10)
            .collect(),
        referenced_evidence_ids: valid_refs,
        invalid_evidence_ids_filtered: invalid_refs,
    })
}

fn extract_json_object(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return Some(trimmed);
    }
    let start = trimmed.find('{')?;
    let end = trimmed.rfind('}')?;
    if end > start {
        Some(&trimmed[start..=end])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_fabricated_evidence_ids() {
        let mut valid = HashSet::new();
        valid.insert("EV-001".to_string());
        let raw = r#"```json
{
  "executive_summary": "Summary",
  "what_is_this_file": "A PE binary",
  "behavior_narrative": "No behavior observed",
  "targeted_data_narrative": "None",
  "network_narrative": "None",
  "developer_traces_narrative": "Unsigned",
  "false_positive_narrative": "Low",
  "limitations_narrative": "Static only",
  "recommendations": ["Inspect source"],
  "referenced_evidence_ids": ["EV-001", "EV-999"]
}
```"#;
        let out = parse_and_validate_ai_response(raw, None, &valid, "test", None).unwrap();
        assert_eq!(out.referenced_evidence_ids, vec!["EV-001"]);
        assert_eq!(out.invalid_evidence_ids_filtered, vec!["EV-999"]);
    }
}
