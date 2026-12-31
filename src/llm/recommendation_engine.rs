use crate::models::{Detection, Recommendation, RiskLevel};
use std::collections::HashSet;

/// Generates concise, actionable, deduplicated recommendations for validated detections.
/// Enriches or fills in recommendations produced by the LLM and supplies complete
/// recommendations when running the rule-based fallback engine.
pub fn build_recommendations(
    detections: &[Detection],
    existing: Vec<Recommendation>,
) -> Vec<Recommendation> {
    let mut recs = existing;
    let mut covered_titles: HashSet<String> = recs
        .iter()
        .map(|r| r.title.trim().to_ascii_lowercase())
        .collect();

    let mut push_unique = |priority: RiskLevel, title: &str, description: &str| {
        let key = title.trim().to_ascii_lowercase();
        if covered_titles.insert(key) {
            recs.push(Recommendation {
                priority,
                title: title.to_string(),
                description: description.to_string(),
            });
        }
    };

    for det in detections {
        if det.risk_level == RiskLevel::Safe {
            continue;
        }
        match det.detection_type.as_str() {
            "password" => push_unique(
                RiskLevel::Critical,
                "Redact exposed password",
                "A password appears in the image. Immediately redact it and consider changing the exposed password.",
            ),
            "api_key" | "access_token" | "jwt_token" | "auth_credential" => push_unique(
                RiskLevel::Critical,
                "Redact and rotate authentication credential",
                "An API key or access token is visible. Permanently redact it before sharing and revoke or rotate the credential.",
            ),
            "aadhaar_number" => push_unique(
                RiskLevel::High,
                "Protect government identification",
                "An Aadhaar number is visible. Completely redact the number before sharing.",
            ),
            "pan_number" | "passport_number" | "driving_licence" => push_unique(
                RiskLevel::High,
                "Redact government ID details",
                "Government identification details were detected. Permanently redact them to prevent identity theft.",
            ),
            "bank_account" | "card_number" => push_unique(
                RiskLevel::High,
                "Protect financial account details",
                "Bank account or payment card details are visible. Permanently redact them before sharing.",
            ),
            "upi_id" | "ifsc_code" => push_unique(
                RiskLevel::Medium,
                "Blur payment identifiers",
                "Payment details such as a UPI ID or IFSC code were detected. Blur or redact them before publishing.",
            ),
            "residential_address" | "gps_coordinates" => push_unique(
                RiskLevel::High,
                "Protect personal location privacy",
                "A residential address or GPS coordinates are visible. Remove or redact them to protect location privacy.",
            ),
            "phone_number" => push_unique(
                RiskLevel::Medium,
                "Blur contact phone number",
                "A phone number was detected. Consider blurring the contact information before sharing.",
            ),
            "email_address" => push_unique(
                RiskLevel::Medium,
                "Blur personal email address",
                "A personal email address was detected. Blur it if you do not intend to share contact details publicly.",
            ),
            "qr_code" => push_unique(
                RiskLevel::Medium,
                "Inspect QR code content",
                "A QR code may contain personal or payment information. Decode and inspect its content before publishing.",
            ),
            "signature" => push_unique(
                RiskLevel::High,
                "Redact handwritten signature",
                "A signature is visible. Redact it to reduce the risk of forgery or impersonation.",
            ),
            "private_url" => push_unique(
                RiskLevel::High,
                "Redact private or tokenized URL",
                "An internal or tokenized URL was detected. Redact the URL before sharing the image.",
            ),
            "confidential_medical" => push_unique(
                RiskLevel::High,
                "Review confidential medical details",
                "Potential medical or confidential document content was detected. Review and redact sensitive fields before sharing.",
            ),
            "full_name" => push_unique(
                RiskLevel::Low,
                "Review visible personal name",
                "A personal name was detected. Blur it if combined with other identifying information.",
            ),
            _ => push_unique(
                det.risk_level,
                "Review sensitive region",
                "Potentially sensitive information was detected. Inspect and mask this region before sharing.",
            ),
        }
    }

    if detections.iter().all(|d| d.risk_level == RiskLevel::Safe) && recs.is_empty() {
        recs.push(Recommendation {
            priority: RiskLevel::Safe,
            title: "Perform manual visual review".to_string(),
            description: "No high-risk text was detected via OCR, but images may still contain unextracted text, faces, or visual clues. Review before sharing publicly.".to_string(),
        });
    }

    // Sort highest priority first.
    recs.sort_by(|a, b| b.priority.cmp(&a.priority));
    recs
}
