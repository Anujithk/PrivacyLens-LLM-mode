use crate::error::AppResult;
use crate::models::{PrivacyAnalysisResponse, StoredAnalysisRecord};
use chrono::Utc;
use sqlx::{Row, SqlitePool, sqlite::SqlitePoolOptions};
use std::time::Duration;

/// Lightweight SQLx repository storing analysis summaries & masked JSON only.
/// Raw OCR text and unmasked secrets are intentionally never persisted.
#[derive(Clone)]
pub struct AnalysisRepository {
    pool: SqlitePool,
}

impl AnalysisRepository {
    pub async fn connect_and_init(database_url: &str) -> AppResult<Self> {
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .acquire_timeout(Duration::from_secs(5))
            .connect(database_url)
            .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS privacy_analyses (
                id TEXT PRIMARY KEY,
                image_id TEXT,
                ocr_hash TEXT NOT NULL,
                engine_used TEXT NOT NULL,
                privacy_score INTEGER NOT NULL,
                overall_risk TEXT NOT NULL,
                total_detections INTEGER NOT NULL,
                protection_required INTEGER NOT NULL,
                response_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            "#,
        )
        .execute(&pool)
        .await?;

        Ok(Self { pool })
    }

    pub async fn save(
        &self,
        analysis_id: &str,
        image_id: Option<&str>,
        ocr_hash: &str,
        engine_used: &str,
        analysis: &PrivacyAnalysisResponse,
    ) -> AppResult<()> {
        let response_json = serde_json::to_string(analysis)
            .map_err(|e| crate::error::AppError::Internal(e.to_string()))?;
        let created_at = Utc::now().to_rfc3339();

        sqlx::query(
            r#"
            INSERT INTO privacy_analyses (
                id, image_id, ocr_hash, engine_used, privacy_score,
                overall_risk, total_detections, protection_required,
                response_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(analysis_id)
        .bind(image_id)
        .bind(ocr_hash)
        .bind(engine_used)
        .bind(i64::from(analysis.analysis_summary.privacy_score))
        .bind(analysis.analysis_summary.overall_risk.as_str())
        .bind(analysis.analysis_summary.total_detections as i64)
        .bind(if analysis.protection_required { 1i64 } else { 0i64 })
        .bind(response_json)
        .bind(created_at)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn get_by_id(&self, analysis_id: &str) -> AppResult<Option<StoredAnalysisRecord>> {
        let row = sqlx::query(
            r#"
            SELECT id, image_id, ocr_hash, engine_used, privacy_score,
                   overall_risk, total_detections, protection_required,
                   response_json, created_at
            FROM privacy_analyses
            WHERE id = ?
            "#,
        )
        .bind(analysis_id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| StoredAnalysisRecord {
            id: r.get("id"),
            image_id: r.get("image_id"),
            ocr_hash: r.get("ocr_hash"),
            engine_used: r.get("engine_used"),
            privacy_score: r.get::<i64, _>("privacy_score").clamp(0, 100) as u8,
            overall_risk: r.get("overall_risk"),
            total_detections: r.get::<i64, _>("total_detections").max(0) as usize,
            protection_required: r.get::<i64, _>("protection_required") != 0,
            response_json: r.get("response_json"),
            created_at: r.get("created_at"),
        }))
    }
}
