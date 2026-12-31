use serde::{Deserialize, Serialize};

/// Verified bounding box produced by OCR, QR/barcode detection, or another visual detector.
/// The LLM must never invent or modify these coordinates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BoundingBox {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

/// Source of a visual text block.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BlockSource {
    #[default]
    Ocr,
    QrCode,
    Barcode,
    SignatureDetector,
    Other,
}

/// A single extracted text block with its verified bounding box identifier and geometry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcrBlock {
    pub id: String,
    pub text: String,
    pub bounding_box: BoundingBox,
    #[serde(default)]
    pub confidence: Option<f32>,
    #[serde(default)]
    pub source: BlockSource,
}

/// Image metadata accompanying OCR extraction.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ImageMetadata {
    pub image_id: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub format: Option<String>,
    pub source_hint: Option<String>,
}

/// Request payload for analyzing a single image's OCR output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzeImageRequest {
    #[serde(default)]
    pub metadata: ImageMetadata,
    pub blocks: Vec<OcrBlock>,
    /// Explicit user consent to send (masked) OCR text to a cloud/external LLM provider.
    /// Defaults to false to protect user privacy.
    #[serde(default)]
    pub allow_cloud_llm: bool,
    /// Optional hint to skip the LLM and run only the deterministic rule-based engine.
    #[serde(default)]
    pub rules_only: bool,
}

/// Request payload for batch image analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchAnalyzeRequest {
    pub images: Vec<AnalyzeImageRequest>,
}

/// Privacy risk severity levels (separate from detection confidence).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Safe,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskLevel::Safe => "safe",
            RiskLevel::Low => "low",
            RiskLevel::Medium => "medium",
            RiskLevel::High => "high",
            RiskLevel::Critical => "critical",
        }
    }

    pub fn severity_weight(&self) -> f32 {
        match self {
            RiskLevel::Safe => 0.0,
            RiskLevel::Low => 12.0,
            RiskLevel::Medium => 28.0,
            RiskLevel::High => 50.0,
            RiskLevel::Critical => 75.0,
        }
    }

    pub fn from_score(score: u8) -> Self {
        match score {
            0..=10 => RiskLevel::Safe,
            11..=30 => RiskLevel::Low,
            31..=59 => RiskLevel::Medium,
            60..=84 => RiskLevel::High,
            _ => RiskLevel::Critical,
        }
    }
}

/// Protection action recommended for the image-processing engine.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum RecommendedAction {
    None,
    Review,
    Blur,
    Pixelate,
    Redact,
}

impl RecommendedAction {
    pub fn severity_rank(&self) -> u8 {
        match self {
            RecommendedAction::None => 0,
            RecommendedAction::Review => 1,
            RecommendedAction::Blur => 2,
            RecommendedAction::Pixelate => 3,
            RecommendedAction::Redact => 4,
        }
    }
}

/// Summary block matching the required privacyLens JSON schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisSummary {
    pub total_detections: usize,
    pub privacy_score: u8,
    pub overall_risk: RiskLevel,
    pub summary: String,
}

/// A single validated sensitive-information detection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detection {
    pub id: String,
    #[serde(rename = "type")]
    pub detection_type: String,
    pub category: String,
    pub masked_value: String,
    pub risk_level: RiskLevel,
    pub confidence: f32,
    pub bounding_box_id: String,
    pub reason: String,
    pub recommended_action: RecommendedAction,
}

/// Actionable privacy recommendation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Recommendation {
    pub priority: RiskLevel,
    pub title: String,
    pub description: String,
}

/// Canonical structured response matching Section 4 of the privacyLens specification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyAnalysisResponse {
    pub analysis_summary: AnalysisSummary,
    pub detections: Vec<Detection>,
    pub recommendations: Vec<Recommendation>,
    pub protection_required: bool,
}

/// A region mapped back to verified OCR/visual coordinates for the image-protection engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionRegion {
    pub detection_id: String,
    pub bounding_box_id: String,
    pub bounding_box: BoundingBox,
    pub source: BlockSource,
    pub detection_type: String,
    pub risk_level: RiskLevel,
    pub action: RecommendedAction,
}

/// Output of the coordinate mapper handed to the image-protection module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionPlan {
    pub image_id: Option<String>,
    pub regions: Vec<ProtectionRegion>,
    pub unmapped_detection_ids: Vec<String>,
}

/// Extended response pairing the exact canonical analysis schema with verified protection regions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzeWithRegionsResponse {
    pub analysis_id: String,
    pub engine_used: String,
    pub analysis: PrivacyAnalysisResponse,
    pub protection_plan: ProtectionPlan,
}

/// Response payload for batch analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchAnalyzeResponse {
    pub total: usize,
    pub results: Vec<BatchItemResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchItemResult {
    pub index: usize,
    pub image_id: Option<String>,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<AnalyzeWithRegionsResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Intermediate candidate produced by the regex/rule-based pre-scanner.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleCandidate {
    pub bounding_box_id: String,
    pub detection_type: String,
    pub category: String,
    pub masked_value: String,
    pub risk_level: RiskLevel,
    pub confidence: f32,
    pub reason: String,
    pub recommended_action: RecommendedAction,
}

/// Stored metadata record for database persistence (never stores raw unmasked secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAnalysisRecord {
    pub id: String,
    pub image_id: Option<String>,
    pub ocr_hash: String,
    pub engine_used: String,
    pub privacy_score: u8,
    pub overall_risk: String,
    pub total_detections: usize,
    pub protection_required: bool,
    pub response_json: String,
    pub created_at: String,
}
