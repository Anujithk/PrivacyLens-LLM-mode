use crate::models::{
    Detection, OcrBlock, PrivacyAnalysisResponse, RecommendedAction, RiskLevel, RuleCandidate,
};
use crate::rules::{contains_unmasked_secret, mask_value};
use std::collections::{HashMap, HashSet};

/// Report of corrections applied during validation.
#[derive(Debug, Default, Clone)]
pub struct ValidationReport {
    pub dropped_invalid_bbox_ids: usize,
    pub masked_leaked_values: usize,
    pub merged_rule_candidates: usize,
    pub escalated_actions: usize,
}

/// Validates and hardens a parsed LLM response against verified OCR block IDs,
/// deterministic rule candidates, risk classification rules, and masking rules.
pub fn validate_and_reconcile(
    mut response: PrivacyAnalysisResponse,
    blocks: &[OcrBlock],
    rule_candidates: &[RuleCandidate],
) -> (PrivacyAnalysisResponse, ValidationReport) {
    let mut report = ValidationReport::default();
    let valid_bbox_ids: HashSet<&str> = blocks.iter().map(|b| b.id.as_str()).collect();
    let block_text_by_id: HashMap<&str, &str> =
        blocks.iter().map(|b| (b.id.as_str(), b.text.as_str())).collect();

    // 1. Keep only detections referencing verified OCR block IDs (LLM must never invent coordinates/IDs).
    let mut valid_detections: Vec<Detection> = Vec::with_capacity(response.detections.len());
    let mut seen_keys: HashSet<(String, String)> = HashSet::new();

    for mut det in response.detections.drain(..) {
        if !valid_bbox_ids.contains(det.bounding_box_id.as_str()) {
            report.dropped_invalid_bbox_ids += 1;
            continue;
        }

        // Normalize type & category
        det.detection_type = det.detection_type.trim().to_ascii_lowercase();
        det.category = det.category.trim().to_ascii_lowercase();
        det.confidence = det.confidence.clamp(0.0, 1.0);

        // Enforce masking so unmasked secrets never leak through LLM output.
        if contains_unmasked_secret(&det.masked_value)
            || looks_unmasked_relative_to_source(&det.detection_type, &det.masked_value, &block_text_by_id, &det.bounding_box_id)
        {
            det.masked_value = mask_value(&det.detection_type, &det.masked_value);
            report.masked_leaked_values += 1;
        }
        if contains_unmasked_secret(&det.reason) {
            det.reason = "Sensitive authentication or financial secret detected.".to_string();
            report.masked_leaked_values += 1;
        }

        // Enforce minimum protection action for critical/high credentials & government IDs.
        if det.risk_level == RiskLevel::Critical
            && det.recommended_action != RecommendedAction::Redact
        {
            det.recommended_action = RecommendedAction::Redact;
            report.escalated_actions += 1;
        } else if det.risk_level == RiskLevel::High
            && matches!(
                det.detection_type.as_str(),
                "aadhaar_number" | "pan_number" | "passport_number" | "bank_account" | "card_number"
            )
            && det.recommended_action.severity_rank() < RecommendedAction::Redact.severity_rank()
        {
            det.recommended_action = RecommendedAction::Redact;
            report.escalated_actions += 1;
        }

        let key = (det.bounding_box_id.clone(), det.detection_type.clone());
        if seen_keys.insert(key) {
            valid_detections.push(det);
        }
    }

    // 2. Ensure high-confidence critical/high rule detections are never silently dropped by the LLM.
    for cand in rule_candidates {
        if !valid_bbox_ids.contains(cand.bounding_box_id.as_str()) {
            continue;
        }
        let key = (cand.bounding_box_id.clone(), cand.detection_type.clone());
        if cand.confidence >= 0.90
            && cand.risk_level >= RiskLevel::High
            && !seen_keys.contains(&key)
        {
            seen_keys.insert(key);
            valid_detections.push(Detection {
                id: String::new(), // reassigned deterministically below
                detection_type: cand.detection_type.clone(),
                category: cand.category.clone(),
                masked_value: cand.masked_value.clone(),
                risk_level: cand.risk_level,
                confidence: cand.confidence,
                bounding_box_id: cand.bounding_box_id.clone(),
                reason: cand.reason.clone(),
                recommended_action: cand.recommended_action,
            });
            report.merged_rule_candidates += 1;
        }
    }

    // 3. Reassign deterministic sequential IDs (det_001, det_002, ...).
    for (idx, det) in valid_detections.iter_mut().enumerate() {
        det.id = format!("det_{:03}", idx + 1);
    }

    // 4. Recompute privacy score & overall risk consistently from validated detections.
    let (privacy_score, overall_risk) = compute_privacy_score(&valid_detections);
    let protection_required = valid_detections
        .iter()
        .any(|d| d.risk_level != RiskLevel::Safe && d.recommended_action != RecommendedAction::None);

    response.analysis_summary.total_detections = valid_detections.len();
    response.analysis_summary.privacy_score = privacy_score;
    response.analysis_summary.overall_risk = overall_risk;
    if response.analysis_summary.summary.trim().is_empty() {
        response.analysis_summary.summary = default_summary(&valid_detections, overall_risk);
    }
    response.detections = valid_detections;
    response.protection_required = protection_required;

    (response, report)
}

/// Separate confidence from severity while computing overall privacy score (0..=100).
/// Accounts for:
/// - severity weight of each detection
/// - detection confidence
/// - contextual amplifiers (e.g., name + residential address, identity + financial combo)
/// - number of sensitive elements (capped cleanly at 100)
pub fn compute_privacy_score(detections: &[Detection]) -> (u8, RiskLevel) {
    let active: Vec<&Detection> = detections
        .iter()
        .filter(|d| d.risk_level != RiskLevel::Safe)
        .collect();

    if active.is_empty() {
        return (0, RiskLevel::Safe);
    }

    // Base score anchored by highest single severity * confidence factor
    let max_weighted = active
        .iter()
        .map(|d| d.risk_level.severity_weight() * (0.65 + 0.35 * d.confidence))
        .fold(0.0f32, f32::max);

    // Additional detections add diminishing exposure risk
    let mut sorted_weights: Vec<f32> = active
        .iter()
        .map(|d| d.risk_level.severity_weight() * (0.5 + 0.5 * d.confidence))
        .collect();
    sorted_weights.sort_by(|a, b| b.total_cmp(a));
    let extra_sum: f32 = sorted_weights.iter().skip(1).map(|w| w * 0.25).sum();

    // Contextual compounding bonuses
    let has_name = active.iter().any(|d| d.detection_type == "full_name");
    let has_address = active
        .iter()
        .any(|d| d.detection_type == "residential_address" || d.detection_type == "gps_coordinates");
    let has_gov_id = active.iter().any(|d| d.category == "government_identity");
    let has_financial = active.iter().any(|d| d.category == "financial_information");
    let has_creds = active
        .iter()
        .any(|d| d.category == "authentication_credentials");

    let mut combo_bonus = 0.0f32;
    if has_name && has_address {
        combo_bonus += 10.0;
    }
    if has_gov_id && has_financial {
        combo_bonus += 12.0;
    }
    if has_creds {
        combo_bonus += 10.0;
    }

    let raw_score = (max_weighted + extra_sum + combo_bonus).round().clamp(0.0, 100.0) as u8;

    // Ensure overall risk reflects both score and highest critical/high item present.
    let highest_item = active
        .iter()
        .map(|d| d.risk_level)
        .max()
        .unwrap_or(RiskLevel::Safe);
    let score_risk = RiskLevel::from_score(raw_score);
    let overall_risk = if highest_item == RiskLevel::Critical {
        RiskLevel::Critical
    } else {
        score_risk.max(highest_item)
    };

    (raw_score, overall_risk)
}

pub fn default_summary(detections: &[Detection], overall_risk: RiskLevel) -> String {
    if detections.is_empty() {
        "No obvious sensitive information was detected in the extracted OCR text, though this does not guarantee the image is completely safe; review visually before sharing."
            .to_string()
    } else {
        format!(
            "{} sensitive item(s) detected with overall {} privacy risk.",
            detections.len(),
            overall_risk.as_str()
        )
    }
}

fn looks_unmasked_relative_to_source(
    detection_type: &str,
    masked_value: &str,
    block_text_by_id: &HashMap<&str, &str>,
    bbox_id: &str,
) -> bool {
    if matches!(
        detection_type,
        "password" | "api_key" | "access_token" | "jwt_token" | "auth_credential"
    ) && !masked_value.contains("REDACTED")
        && !masked_value.contains("***")
    {
        return true;
    }
    if masked_value.contains('*') || masked_value.contains('X') || masked_value.contains('[') {
        return false;
    }
    if let Some(src) = block_text_by_id.get(bbox_id) {
        return masked_value.len() >= 6 && src.contains(masked_value);
    }
    false
}
