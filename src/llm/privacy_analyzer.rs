use crate::config::{AppConfig, ExecutionMode, ModelConfig, ModelTier};
use crate::coordinate_mapper::map_detections_to_regions;
use crate::error::{AppError, AppResult};
use crate::llm::client::describe_model;
use crate::llm::prompt_builder::{SYSTEM_PROMPT, build_user_prompt};
use crate::llm::provider::{LlmProvider, LlmRequest};
use crate::llm::recommendation_engine::build_recommendations;
use crate::llm::response_parser::parse_llm_response;
use crate::llm::response_validator::{compute_privacy_score, default_summary, validate_and_reconcile};
use crate::models::{
    AnalysisSummary, AnalyzeImageRequest, AnalyzeWithRegionsResponse, BatchAnalyzeRequest,
    BatchAnalyzeResponse, BatchItemResult, Detection, OcrBlock, PrivacyAnalysisResponse,
    RuleCandidate,
};
use crate::rules::{detect_candidates, normalize_blocks};
use futures::stream::{self, StreamExt};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{info, warn};
use uuid::Uuid;

#[derive(Clone)]
struct CachedEntry {
    response: PrivacyAnalysisResponse,
    engine_used: String,
    inserted_at: Instant,
}

/// Core privacyLens AI Intelligence Engine orchestrating:
/// normalization -> regex pre-scan -> cache -> tier selection -> LLM ->
/// parsing -> validation/reconciliation -> recommendations -> coordinate mapping.
#[derive(Clone)]
pub struct PrivacyAnalyzer {
    config: Arc<AppConfig>,
    provider: Arc<dyn LlmProvider>,
    cache: Arc<RwLock<HashMap<String, CachedEntry>>>,
}

impl PrivacyAnalyzer {
    pub fn new(config: AppConfig, provider: Arc<dyn LlmProvider>) -> Self {
        Self {
            config: Arc::new(config),
            provider,
            cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    /// Analyze a single image and return both the canonical LLM JSON schema and verified protection regions.
    pub async fn analyze_image(
        &self,
        request: AnalyzeImageRequest,
    ) -> AppResult<(AnalyzeWithRegionsResponse, String)> {
        if request.blocks.is_empty() {
            return Err(AppError::BadRequest(
                "At least one OCR/visual block is required".to_string(),
            ));
        }

        // Step 3: Preprocess and normalize extracted text.
        let normalized_blocks = normalize_blocks(&request.blocks);
        if normalized_blocks.is_empty() {
            return Err(AppError::BadRequest(
                "All supplied OCR blocks were empty after normalization".to_string(),
            ));
        }

        // Step 4: Deterministic regex and rule-based detection.
        let rule_candidates = detect_candidates(&normalized_blocks);

        // Model selection: use smaller model for simple payloads, larger for complex ones.
        let selected_model = self.select_model(&normalized_blocks, &rule_candidates);
        let ocr_hash = hash_blocks(&normalized_blocks, selected_model.tier);

        // Cache check (stores only safe masked analysis results).
        if !request.rules_only {
            if let Some(hit) = self.get_cached(&ocr_hash).await {
                let protection_plan = map_detections_to_regions(
                    request.metadata.image_id.clone(),
                    &normalized_blocks,
                    &hit.response.detections,
                );
                return Ok((
                    AnalyzeWithRegionsResponse {
                        analysis_id: Uuid::new_v4().to_string(),
                        engine_used: format!("{} (cached)", hit.engine_used),
                        analysis: hit.response,
                        protection_plan,
                    },
                    ocr_hash,
                ));
            }
        }

        let (analysis, engine_used) = if request.rules_only {
            (
                run_rule_based_fallback(&rule_candidates),
                "rule_engine_only".to_string(),
            )
        } else {
            // Privacy gate: never send data to a cloud/external LLM without explicit user consent.
            if selected_model.execution_mode == ExecutionMode::Cloud && !request.allow_cloud_llm {
                if self.config.fallback_to_rules {
                    warn!("Cloud LLM skipped because user consent was not provided; using rule fallback");
                    (
                        run_rule_based_fallback(&rule_candidates),
                        "rule_engine_fallback (cloud_consent_required)".to_string(),
                    )
                } else {
                    return Err(AppError::CloudConsentRequired);
                }
            } else {
                // Steps 5–9: LLM contextual analysis, parsing, validation, recommendations.
                match self
                    .run_llm_pipeline(&request, &normalized_blocks, &rule_candidates, selected_model)
                    .await
                {
                    Ok((validated, engine)) => {
                        self.put_cached(ocr_hash.clone(), validated.clone(), engine.clone())
                            .await;
                        (validated, engine)
                    }
                    Err(err) if self.config.fallback_to_rules => {
                        warn!(error = %err, "LLM unavailable or invalid; falling back to rule-based engine");
                        (
                            run_rule_based_fallback(&rule_candidates),
                            "rule_engine_fallback".to_string(),
                        )
                    }
                    Err(err) => return Err(err),
                }
            }
        };

        // Step 11–12: Map validated detections to verified OCR/visual coordinates.
        let protection_plan = map_detections_to_regions(
            request.metadata.image_id.clone(),
            &normalized_blocks,
            &analysis.detections,
        );

        Ok((
            AnalyzeWithRegionsResponse {
                analysis_id: Uuid::new_v4().to_string(),
                engine_used,
                analysis,
                protection_plan,
            },
            ocr_hash,
        ))
    }

    /// Analyze a batch of images concurrently with bounded parallelism.
    pub async fn analyze_batch(&self, batch: BatchAnalyzeRequest) -> BatchAnalyzeResponse {
        let concurrency = self.config.batch_concurrency;
        let total = batch.images.len();

        let results: Vec<BatchItemResult> = stream::iter(batch.images.into_iter().enumerate())
            .map(|(index, req)| {
                let image_id = req.metadata.image_id.clone();
                let analyzer = self.clone();
                async move {
                    match analyzer.analyze_image(req).await {
                        Ok((res, _hash)) => BatchItemResult {
                            index,
                            image_id,
                            success: true,
                            result: Some(res),
                            error: None,
                        },
                        Err(e) => BatchItemResult {
                            index,
                            image_id,
                            success: false,
                            result: None,
                            error: Some(e.to_string()),
                        },
                    }
                }
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;

        let mut sorted = results;
        sorted.sort_by_key(|r| r.index);

        BatchAnalyzeResponse {
            total,
            results: sorted,
        }
    }

    async fn run_llm_pipeline(
        &self,
        request: &AnalyzeImageRequest,
        blocks: &[OcrBlock],
        rule_candidates: &[RuleCandidate],
        model: &ModelConfig,
    ) -> AppResult<(PrivacyAnalysisResponse, String)> {
        let user_prompt = build_user_prompt(
            &request.metadata,
            blocks,
            rule_candidates,
            model.execution_mode,
            self.config.max_ocr_chars,
        );

        // Privacy rule: never log prompt content containing OCR/personal data.
        info!(
            model = %model.model_name,
            tier = ?model.tier,
            mode = ?model.execution_mode,
            block_count = blocks.len(),
            rule_candidates = rule_candidates.len(),
            "Dispatching privacyLens analysis request to LLM"
        );

        let llm_resp = self
            .provider
            .generate(LlmRequest {
                system_prompt: SYSTEM_PROMPT.to_string(),
                user_prompt,
                model: model.clone(),
            })
            .await?;

        let parsed = parse_llm_response(&llm_resp.raw_text)?;
        let (mut validated, report) = validate_and_reconcile(parsed, blocks, rule_candidates);

        if report.dropped_invalid_bbox_ids > 0
            || report.masked_leaked_values > 0
            || report.merged_rule_candidates > 0
            || report.escalated_actions > 0
        {
            info!(
                dropped_invalid_bbox_ids = report.dropped_invalid_bbox_ids,
                masked_leaked_values = report.masked_leaked_values,
                merged_rule_candidates = report.merged_rule_candidates,
                escalated_actions = report.escalated_actions,
                "Applied validation safeguards to LLM response"
            );
        }

        validated.recommendations =
            build_recommendations(&validated.detections, validated.recommendations);

        Ok((validated, describe_model(model)))
    }

    fn select_model(&self, blocks: &[OcrBlock], candidates: &[RuleCandidate]) -> &ModelConfig {
        let total_chars: usize = blocks.iter().map(|b| b.text.len()).sum();
        let has_ambiguous = candidates.iter().any(|c| c.confidence < 0.85);
        let is_complex = blocks.len() >= self.config.complex_block_threshold
            || total_chars >= self.config.complex_char_threshold
            || has_ambiguous;

        if is_complex {
            &self.config.large_model
        } else {
            &self.config.small_model
        }
    }

    async fn get_cached(&self, key: &str) -> Option<CachedEntry> {
        let ttl = Duration::from_secs(self.config.cache_ttl_secs);
        let guard = self.cache.read().await;
        if let Some(entry) = guard.get(key) {
            if entry.inserted_at.elapsed() <= ttl {
                return Some(entry.clone());
            }
        }
        None
    }

    async fn put_cached(
        &self,
        key: String,
        response: PrivacyAnalysisResponse,
        engine_used: String,
    ) {
        let mut guard = self.cache.write().await;
        if guard.len() >= self.config.cache_capacity {
            let ttl = Duration::from_secs(self.config.cache_ttl_secs);
            guard.retain(|_, v| v.inserted_at.elapsed() <= ttl);
            if guard.len() >= self.config.cache_capacity {
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.inserted_at)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                }
            }
        }
        guard.insert(
            key,
            CachedEntry {
                response,
                engine_used,
                inserted_at: Instant::now(),
            },
        );
    }
}

/// Deterministic fallback engine used when the LLM is unavailable, times out, or cloud consent is denied.
pub fn run_rule_based_fallback(candidates: &[RuleCandidate]) -> PrivacyAnalysisResponse {
    let detections: Vec<Detection> = candidates
        .iter()
        .enumerate()
        .map(|(idx, c)| Detection {
            id: format!("det_{:03}", idx + 1),
            detection_type: c.detection_type.clone(),
            category: c.category.clone(),
            masked_value: c.masked_value.clone(),
            risk_level: c.risk_level,
            confidence: c.confidence,
            bounding_box_id: c.bounding_box_id.clone(),
            reason: c.reason.clone(),
            recommended_action: c.recommended_action,
        })
        .collect();

    let (privacy_score, overall_risk) = compute_privacy_score(&detections);
    let protection_required = detections.iter().any(|d| {
        d.risk_level != crate::models::RiskLevel::Safe
            && d.recommended_action != crate::models::RecommendedAction::None
    });
    let summary = default_summary(&detections, overall_risk);
    let recommendations = build_recommendations(&detections, Vec::new());

    PrivacyAnalysisResponse {
        analysis_summary: AnalysisSummary {
            total_detections: detections.len(),
            privacy_score,
            overall_risk,
            summary,
        },
        detections,
        recommendations,
        protection_required,
    }
}

fn hash_blocks(blocks: &[OcrBlock], tier: ModelTier) -> String {
    let mut hasher = Sha256::new();
    hasher.update(match tier {
        ModelTier::Small => b"small",
        ModelTier::Large => b"large",
    });
    for b in blocks {
        hasher.update(b.id.as_bytes());
        hasher.update(b"|");
        hasher.update(b.text.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}
