use crate::models::{
    Detection, OcrBlock, ProtectionPlan, ProtectionRegion, RecommendedAction, RiskLevel,
};
use std::collections::HashMap;

/// Maps validated LLM/rule detections strictly onto verified OCR/QR/visual bounding boxes.
/// Never invents coordinates; any detection whose `bounding_box_id` is absent from the
/// supplied OCR blocks is recorded in `unmapped_detection_ids` and excluded from `regions`.
pub fn map_detections_to_regions(
    image_id: Option<String>,
    blocks: &[OcrBlock],
    detections: &[Detection],
) -> ProtectionPlan {
    let block_map: HashMap<&str, &OcrBlock> =
        blocks.iter().map(|b| (b.id.as_str(), b)).collect();

    let mut regions = Vec::new();
    let mut unmapped_detection_ids = Vec::new();

    for det in detections {
        if det.risk_level == RiskLevel::Safe || det.recommended_action == RecommendedAction::None {
            continue;
        }

        if let Some(block) = block_map.get(det.bounding_box_id.as_str()) {
            regions.push(ProtectionRegion {
                detection_id: det.id.clone(),
                bounding_box_id: block.id.clone(),
                bounding_box: block.bounding_box.clone(),
                source: block.source,
                detection_type: det.detection_type.clone(),
                risk_level: det.risk_level,
                action: det.recommended_action,
            });
        } else {
            unmapped_detection_ids.push(det.id.clone());
        }
    }

    // Sort highest severity first so downstream image-protection applies redactions cleanly.
    regions.sort_by(|a, b| {
        b.risk_level
            .cmp(&a.risk_level)
            .then_with(|| b.action.severity_rank().cmp(&a.action.severity_rank()))
    });

    ProtectionPlan {
        image_id,
        regions,
        unmapped_detection_ids,
    }
}
