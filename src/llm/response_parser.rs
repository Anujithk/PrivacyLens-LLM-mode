use crate::error::{AppError, AppResult};
use crate::models::PrivacyAnalysisResponse;

/// Parse raw LLM output into a `PrivacyAnalysisResponse`, gracefully stripping
/// accidental markdown code fences or leading/trailing prose around a single JSON object.
pub fn parse_llm_response(raw: &str) -> AppResult<PrivacyAnalysisResponse> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::LlmParse("LLM returned empty response".to_string()));
    }

    // Fast path: direct valid JSON
    if let Ok(parsed) = serde_json::from_str::<PrivacyAnalysisResponse>(trimmed) {
        return Ok(parsed);
    }

    // Fallback: extract outermost JSON object {...}
    let json_slice = extract_json_object(trimmed).ok_or_else(|| {
        AppError::LlmParse("No JSON object found in LLM response".to_string())
    })?;

    serde_json::from_str::<PrivacyAnalysisResponse>(json_slice).map_err(|e| {
        AppError::LlmParse(format!("Failed to deserialize LLM JSON: {e}"))
    })
}

fn extract_json_object(input: &str) -> Option<&str> {
    let start = input.find('{')?;
    let end = input.rfind('}')?;
    if end <= start {
        return None;
    }
    Some(&input[start..=end])
}
