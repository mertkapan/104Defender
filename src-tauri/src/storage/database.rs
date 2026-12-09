use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::Mutex;

use crate::models::{AnalysisReport, AnalysisTargetKind, HistoryRecord};

use super::migrations::run_migrations;
use super::settings::AppSettings;

pub struct Database {
    conn: Mutex<Connection>,
}

impl Database {
    pub fn open(db_path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = db_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(db_path)?;
        run_migrations(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let conn = Connection::open_in_memory()?;
        run_migrations(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn load_settings(&self) -> rusqlite::Result<AppSettings> {
        let conn = self.conn.lock().expect("db lock poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT value_json FROM settings WHERE key = 'app_settings'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(json) = raw {
            if let Ok(parsed) = serde_json::from_str::<AppSettings>(&json) {
                return Ok(parsed);
            }
        }
        Ok(AppSettings::default())
    }

    pub fn save_settings(&self, settings: &AppSettings) -> rusqlite::Result<()> {
        let json = serde_json::to_string(settings).unwrap_or_else(|_| "{}".to_string());
        let conn = self.conn.lock().expect("db lock poisoned");
        conn.execute(
            "INSERT INTO settings (key, value_json, updated_at) VALUES ('app_settings', ?1, datetime('now'))
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![json],
        )?;
        Ok(())
    }

    pub fn save_report(&self, report: &AnalysisReport) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("db lock poisoned");
        let tx = conn.transaction()?;

        let target_kind_str = match report.target_kind {
            AnalysisTargetKind::File => "file",
            AnalysisTargetKind::Url => "url",
            AnalysisTargetKind::Folder => "folder",
        };
        let display_name = if let Some(ref fi) = report.file_identity {
            fi.file_name.clone()
        } else if let Some(ref fol) = report.folder_details {
            fol.folder_name.clone()
        } else if let Some(ref u) = report.url_details {
            u.sanitized_url.clone()
        } else {
            report.analysis_id.clone()
        };
        let file_type = if let Some(ref fi) = report.file_identity {
            fi.detected_type.clone()
        } else if report.folder_details.is_some() {
            "Folder / Directory".to_string()
        } else {
            "URL".to_string()
        };
        let sha256 = report.file_identity.as_ref().map(|f| f.sha256.clone());
        let target_url = report.url_details.as_ref().map(|u| u.sanitized_url.clone());

        tx.execute(
            "INSERT OR REPLACE INTO analyses (analysis_id, target_kind, display_name, file_type, sha256, target_url, status, created_at, duration_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'completed', ?7, ?8)",
            params![
                report.analysis_id,
                target_kind_str,
                display_name,
                file_type,
                sha256,
                target_url,
                report.created_at.to_rfc3339(),
                report.duration_ms as i64,
            ],
        )?;

        if let Some(ref fi) = report.file_identity {
            tx.execute(
                "INSERT OR REPLACE INTO artifacts (id, analysis_id, file_name, file_size, sha256, sha1, md5, detected_type, entropy, metadata_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    format!("art_{}", report.analysis_id),
                    report.analysis_id,
                    fi.file_name,
                    fi.file_size as i64,
                    fi.sha256,
                    fi.sha1,
                    fi.md5,
                    fi.detected_type,
                    fi.entropy,
                    serde_json::to_string(&report.pe_metadata).unwrap_or_default(),
                ],
            )?;
        }

        tx.execute(
            "DELETE FROM evidence WHERE analysis_id = ?1",
            params![report.analysis_id],
        )?;
        for ev in &report.evidence {
            tx.execute(
                "INSERT INTO evidence (id, analysis_id, source, category, title, description, severity, confidence, observation_type, artifact_sha256, timestamp, payload_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    ev.id,
                    ev.analysis_id,
                    ev.source,
                    ev.category,
                    ev.title,
                    ev.description,
                    format!("{:?}", ev.severity).to_lowercase(),
                    format!("{:?}", ev.confidence).to_lowercase(),
                    format!("{:?}", ev.observation_type).to_lowercase(),
                    ev.artifact_sha256,
                    ev.timestamp.to_rfc3339(),
                    serde_json::to_string(ev).unwrap_or_default(),
                ],
            )?;
        }

        let (vt_det, vt_tot) = match (&report.virustotal, &report.url_details) {
            (Some(vt), _) if vt.queried => (
                Some((vt.malicious_count + vt.suspicious_count) as i64),
                Some(vt.total_engines as i64),
            ),
            (_, Some(u)) if u.virustotal_total.is_some() => (
                u.virustotal_detections.map(|d| d as i64),
                u.virustotal_total.map(|t| t as i64),
            ),
            _ => (None, None),
        };

        tx.execute(
            "INSERT OR REPLACE INTO verdicts (analysis_id, category, risk_level, risk_score, confidence_pct, coverage_pct, threat_type, vt_detections, vt_total, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                report.analysis_id,
                report.verdict.category.as_str(),
                format!("{:?}", report.verdict.risk_level).to_lowercase(),
                report.verdict.risk_score as i64,
                report.verdict.verdict_confidence_pct as i64,
                report.verdict.analysis_coverage_pct as i64,
                report.verdict.threat_type,
                vt_det,
                vt_tot,
                serde_json::to_string(&report.verdict).unwrap_or_default(),
            ],
        )?;

        let report_json = serde_json::to_string(report).unwrap_or_default();
        tx.execute(
            "INSERT OR REPLACE INTO reports (report_id, analysis_id, report_json, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                report.report_id,
                report.analysis_id,
                report_json,
                report.created_at.to_rfc3339(),
            ],
        )?;

        tx.commit()?;
        Ok(())
    }

    pub fn record_tool_run(
        &self,
        analysis_id: &str,
        tool_name: &str,
        status: &str,
        duration_ms: u64,
        summary: Option<&str>,
    ) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("db lock poisoned");
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM analyses WHERE analysis_id = ?1)",
                params![analysis_id],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if !exists {
            return Ok(());
        }
        conn.execute(
            "INSERT INTO tool_runs (analysis_id, tool_name, status, duration_ms, summary, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, datetime('now'))",
            params![analysis_id, tool_name, status, duration_ms as i64, summary],
        )?;
        Ok(())
    }

    pub fn list_history(&self, query: Option<&str>) -> rusqlite::Result<Vec<HistoryRecord>> {
        let conn = self.conn.lock().expect("db lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT a.analysis_id, a.target_kind, a.display_name, a.file_type, a.sha256, a.target_url,
                    a.created_at, v.category, v.risk_level, v.threat_type, v.vt_detections, v.vt_total
             FROM analyses a
             JOIN verdicts v ON v.analysis_id = a.analysis_id
             ORDER BY a.created_at DESC
             LIMIT 500",
        )?;

        let filter = query
            .map(|q| q.trim().to_ascii_lowercase())
            .filter(|q| !q.is_empty());

        let rows = stmt.query_map([], |row| {
            let kind_str: String = row.get(1)?;
            let target_kind = match kind_str.as_str() {
                "url" => AnalysisTargetKind::Url,
                "folder" => AnalysisTargetKind::Folder,
                _ => AnalysisTargetKind::File,
            };
            let created_raw: String = row.get(6)?;
            let created_at = DateTime::parse_from_rfc3339(&created_raw)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let vt_det: Option<i64> = row.get(10)?;
            let vt_tot: Option<i64> = row.get(11)?;

            Ok(HistoryRecord {
                analysis_id: row.get(0)?,
                target_kind,
                display_name: row.get(2)?,
                file_type: row.get(3)?,
                sha256: row.get(4)?,
                target_url: row.get(5)?,
                created_at,
                verdict: row.get(7)?,
                risk_level: row.get(8)?,
                threat_type: row.get(9)?,
                vt_detections: vt_det.map(|v| v.max(0) as u32),
                vt_total: vt_tot.map(|v| v.max(0) as u32),
            })
        })?;

        let mut records = Vec::new();
        for rec in rows.flatten() {
            if let Some(ref f) = filter {
                let hay = format!(
                    "{} {} {} {}",
                    rec.display_name,
                    rec.sha256.as_deref().unwrap_or(""),
                    rec.target_url.as_deref().unwrap_or(""),
                    rec.threat_type
                )
                .to_ascii_lowercase();
                if !hay.contains(f) {
                    continue;
                }
            }
            records.push(rec);
        }
        Ok(records)
    }

    pub fn get_report(&self, analysis_id: &str) -> rusqlite::Result<Option<AnalysisReport>> {
        let conn = self.conn.lock().expect("db lock poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT report_json FROM reports WHERE analysis_id = ?1",
                params![analysis_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(raw.and_then(|s| serde_json::from_str::<AnalysisReport>(&s).ok()))
    }

    pub fn delete_analysis(&self, analysis_id: &str) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().expect("db lock poisoned");
        let changed = conn.execute(
            "DELETE FROM analyses WHERE analysis_id = ?1",
            params![analysis_id],
        )?;
        Ok(changed > 0)
    }

    pub fn clear_history(&self) -> rusqlite::Result<usize> {
        let conn = self.conn.lock().expect("db lock poisoned");
        let deleted = conn.execute("DELETE FROM analyses", [])?;
        Ok(deleted)
    }

    pub fn prune_older_than_days(&self, days: u32) -> rusqlite::Result<usize> {
        if days == 0 {
            return Ok(0);
        }
        let cutoff = (Utc::now() - Duration::days(days as i64)).to_rfc3339();
        let conn = self.conn.lock().expect("db lock poisoned");
        let deleted = conn.execute(
            "DELETE FROM analyses WHERE created_at < ?1",
            params![cutoff],
        )?;
        Ok(deleted)
    }

    pub fn get_cached_provider(&self, cache_key: &str) -> rusqlite::Result<Option<String>> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("db lock poisoned");
        let payload: Option<String> = conn
            .query_row(
                "SELECT payload_json FROM provider_cache WHERE cache_key = ?1 AND expires_at > ?2",
                params![cache_key, now],
                |row| row.get(0),
            )
            .optional()?;
        Ok(payload)
    }

    pub fn put_cached_provider(
        &self,
        cache_key: &str,
        provider: &str,
        payload_json: &str,
        ttl_hours: u32,
    ) -> rusqlite::Result<()> {
        let now = Utc::now();
        let expires = now + Duration::hours(ttl_hours.max(1) as i64);
        let conn = self.conn.lock().expect("db lock poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO provider_cache (cache_key, provider, payload_json, cached_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                cache_key,
                provider,
                payload_json,
                now.to_rfc3339(),
                expires.to_rfc3339(),
            ],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::*;

    #[test]
    fn persists_and_cascades_deletes() {
        let db = Database::open_in_memory().expect("in memory db");
        let report = AnalysisReport {
            report_id: "rep-1".into(),
            analysis_id: "ana-1".into(),
            target_kind: AnalysisTargetKind::File,
            created_at: Utc::now(),
            duration_ms: 150,
            file_identity: Some(FileIdentity {
                file_name: "sample.exe".into(),
                file_size: 1024,
                extension: "exe".into(),
                magic_bytes_hex: "4d5a".into(),
                detected_type: "PE/EXE".into(),
                extension_matches_magic: true,
                sha256: "abc123".into(),
                sha1: "def".into(),
                md5: "ghi".into(),
                entropy: 5.1,
                architecture: Some("x64".into()),
                modified_at: None,
            }),
            pe_metadata: None,
            signature_info: None,
            die_finding: None,
            floss_finding: None,
            capa_finding: None,
            yara_matches: vec![],
            archive_inspection: None,
            url_details: None,
            virustotal: None,
            code_inspection: None,
            folder_details: None,
            verdict: VerdictResult {
                category: VerdictCategory::Inconclusive,
                risk_level: RiskLevel::Low,
                risk_score: 10,
                verdict_confidence_pct: 60,
                analysis_coverage_pct: 50,
                threat_type: "None".into(),
                rationale: vec!["Offline test".into()],
                supporting_evidence_ids: vec!["EV-001".into()],
                trojan_assessment: None,
            },
            false_positive_assessment: FalsePositiveAssessment {
                likelihood: "Low".into(),
                likely_trigger_reason: "None".into(),
                supporting_fp_evidence: vec![],
                contradicting_evidence: vec![],
                limitations: vec![],
                conclusion: "Ok".into(),
                user_guidance: "Review".into(),
            },
            technical_origin: TechnicalOrigin {
                programming_language: Some("Rust".into()),
                compiler: None,
                packer_or_protector: None,
                build_artifacts: vec![],
                pdb_traces_redacted: None,
                signature_summary: "Unsigned".into(),
                infrastructure_indicators: vec![],
                attribution_disclaimer: "Not attribution".into(),
            },
            executive_summary: "Summary".into(),
            plain_what_is_it: "Test file".into(),
            plain_why_verdict: "Test".into(),
            plain_user_action: "Review".into(),
            ai_summary: None,
            ai_investigation: None,
            behavior_highlights: vec![],
            targeted_data_highlights: vec![],
            network_indicators: vec![],
            evidence: vec![EvidenceItem {
                id: "EV-001".into(),
                analysis_id: "ana-1".into(),
                source: "pe".into(),
                source_version: "0.10".into(),
                category: "identity".into(),
                title: "PE header".into(),
                description: "Valid PE".into(),
                severity: Severity::Informational,
                confidence: Confidence::High,
                observation_type: ObservationType::Static,
                artifact_sha256: Some("abc123".into()),
                timestamp: Utc::now(),
                references: vec![],
                limitations: None,
            }],
            analysis_limitations: vec![],
            recommendations: vec![],
        };

        db.save_report(&report).expect("save");
        let list = db.list_history(None).expect("list");
        assert_eq!(list.len(), 1);
        assert!(db.get_report("ana-1").expect("get").is_some());
        assert!(db.delete_analysis("ana-1").expect("del"));
        assert!(db.list_history(None).expect("list2").is_empty());
        assert!(db.get_report("ana-1").expect("get2").is_none());
    }
}
