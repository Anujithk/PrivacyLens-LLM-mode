use crate::config::PublicModelConfig;
use crate::db::AnalysisRepository;
use crate::error::{AppError, AppResult};
use crate::llm::PrivacyAnalyzer;
use crate::models::{
    AnalyzeImageRequest, AnalyzeWithRegionsResponse, BatchAnalyzeRequest, BatchAnalyzeResponse,
    PrivacyAnalysisResponse, StoredAnalysisRecord,
};
use axum::{
    Json, Router,
    extract::{Path, State},
    response::Html,
    routing::{get, post},
};
use serde::Serialize;
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing::warn;

#[derive(Clone)]
pub struct AppState {
    pub analyzer: PrivacyAnalyzer,
    pub repository: Option<Arc<AnalysisRepository>>,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    database_connected: bool,
}

#[derive(Serialize)]
struct ModelsResponse {
    small_model: PublicModelConfig,
    large_model: PublicModelConfig,
    fallback_to_rules: bool,
}

const DASHBOARD_HTML: &str = include_str!("../web/index.html");

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/health", get(health))
        .route("/api/v1/config/models", get(get_models))
        .route("/api/v1/analyze", post(analyze_single))
        .route("/api/v1/analyze/with-regions", post(analyze_with_regions))
        .route("/api/v1/analyze/batch", post(analyze_batch))
        .route("/api/v1/analyses/{id}", get(get_analysis_by_id))
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn dashboard() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "privacylens-llm-engine",
        database_connected: state.repository.is_some(),
    })
}

async fn get_models(State(state): State<AppState>) -> Json<ModelsResponse> {
    let cfg = state.analyzer.config();
    Json(ModelsResponse {
        small_model: cfg.small_model.public_view(),
        large_model: cfg.large_model.public_view(),
        fallback_to_rules: cfg.fallback_to_rules,
    })
}

/// Returns strictly the canonical privacyLens JSON response schema (Section 4).
async fn analyze_single(
    State(state): State<AppState>,
    Json(payload): Json<AnalyzeImageRequest>,
) -> AppResult<Json<PrivacyAnalysisResponse>> {
    let image_id = payload.metadata.image_id.clone();
    let (res, ocr_hash) = state.analyzer.analyze_image(payload).await?;

    if let Some(repo) = &state.repository {
        if let Err(err) = repo
            .save(
                &res.analysis_id,
                image_id.as_deref(),
                &ocr_hash,
                &res.engine_used,
                &res.analysis,
            )
            .await
        {
            warn!(error = %err, "Failed to persist analysis summary to database");
        }
    }

    Ok(Json(res.analysis))
}

/// Returns both the canonical analysis JSON and verified coordinate-mapped protection regions.
async fn analyze_with_regions(
    State(state): State<AppState>,
    Json(payload): Json<AnalyzeImageRequest>,
) -> AppResult<Json<AnalyzeWithRegionsResponse>> {
    let image_id = payload.metadata.image_id.clone();
    let (res, ocr_hash) = state.analyzer.analyze_image(payload).await?;

    if let Some(repo) = &state.repository {
        if let Err(err) = repo
            .save(
                &res.analysis_id,
                image_id.as_deref(),
                &ocr_hash,
                &res.engine_used,
                &res.analysis,
            )
            .await
        {
            warn!(error = %err, "Failed to persist analysis summary to database");
        }
    }

    Ok(Json(res))
}

async fn analyze_batch(
    State(state): State<AppState>,
    Json(payload): Json<BatchAnalyzeRequest>,
) -> AppResult<Json<BatchAnalyzeResponse>> {
    if payload.images.is_empty() {
        return Err(AppError::BadRequest(
            "Batch request must include at least one image".to_string(),
        ));
    }

    let response = state.analyzer.analyze_batch(payload).await;
    Ok(Json(response))
}

async fn get_analysis_by_id(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<StoredAnalysisRecord>> {
    let repo = state
        .repository
        .as_ref()
        .ok_or_else(|| AppError::NotFound("Database persistence is disabled".to_string()))?;

    let record = repo
        .get_by_id(&id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("Analysis '{id}' not found")))?;

    Ok(Json(record))
}
