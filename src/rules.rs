use crate::models::{BlockSource, OcrBlock, RecommendedAction, RiskLevel, RuleCandidate};
use regex::Regex;
use std::sync::OnceLock;

/// Compiled regex patterns for deterministic privacy detection.
struct RulePatterns {
    aadhaar: Regex,
    pan: Regex,
    passport_in: Regex,
    driving_licence: Regex,
    email: Regex,
    phone_in: Regex,
    phone_intl: Regex,
    upi_id: Regex,
    credit_card: Regex,
    ifsc: Regex,
    bank_account_ctx: Regex,
    password_ctx: Regex,
    api_key_sk: Regex,
    api_key_aws: Regex,
    api_key_gh: Regex,
    jwt_token: Regex,
    bearer_token: Regex,
    gps_coords: Regex,
    private_url: Regex,
    address_ctx: Regex,
    order_or_invoice_ctx: Regex,
    public_contact_ctx: Regex,
    medical_ctx: Regex,
}

fn patterns() -> &'static RulePatterns {
    static PATTERNS: OnceLock<RulePatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| RulePatterns {
        // 12-digit Aadhaar (optionally grouped 4-4-4 with space/hyphen)
        aadhaar: Regex::new(r"(?i)\b([2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4})\b").unwrap(),
        // Indian PAN: 5 letters, 4 digits, 1 letter
        pan: Regex::new(r"\b([A-Z]{5}\d{4}[A-Z])\b").unwrap(),
        // Passport (India format: 1 letter + 7 digits, paired with passport context)
        passport_in: Regex::new(r"(?i)(?:passport(?:\s*(?:no|num|number|#))?[:\s-]*)([A-Z][0-9]{7})\b").unwrap(),
        // Driving licence (common Indian state format, e.g., MH12 20190012345 or DL-0420110149646)
        driving_licence: Regex::new(r"(?i)\b([A-Z]{2}[-\s]?\d{2}[-\s]?(?:19|20)\d{2}\d{7})\b").unwrap(),
        // Email address
        email: Regex::new(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b").unwrap(),
        // Indian mobile number (optionally +91 / 0 prefix)
        phone_in: Regex::new(r"(?:^|[\s:(,])(?:\+?91[\s-]?|0)?([6-9]\d{4}[\s-]?\d{5})(?:$|[\s),.])").unwrap(),
        // General international phone number
        phone_intl: Regex::new(r"(?i)(?:tel|phone|mob|mobile|call|contact|ph)(?:\s*(?:no|num|number|#))?[:\s-]*(\+?\d[\d\s()-]{7,16}\d)").unwrap(),
        // UPI ID (local@psp) excluding common email domains
        upi_id: Regex::new(r"\b([a-zA-Z0-9._-]{2,256}@[a-zA-Z]{2,64})\b").unwrap(),
        // 13-19 digit card candidate (Luhn validated below)
        credit_card: Regex::new(r"\b((?:\d[\s-]?){13,19})\b").unwrap(),
        // Indian IFSC code
        ifsc: Regex::new(r"\b([A-Z]{4}0[A-Z0-9]{6})\b").unwrap(),
        // Bank account number when labeled
        bank_account_ctx: Regex::new(r"(?i)(?:a/c|acct|account(?:\s*(?:no|num|number|#))?|acc\s*no)[:\s#-]*(\d{9,18})\b").unwrap(),
        // Password / PIN / Passcode in context
        password_ctx: Regex::new(r"(?i)(?:password|passwd|pwd|passcode|pin|secret(?:\s*key)?)[:\s=]+([^\s,;]{4,64})").unwrap(),
        // Common API key formats
        api_key_sk: Regex::new(r"\b(sk-[A-Za-z0-9_-]{16,})\b").unwrap(),
        api_key_aws: Regex::new(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b").unwrap(),
        api_key_gh: Regex::new(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,})\b").unwrap(),
        // JWT token
        jwt_token: Regex::new(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b").unwrap(),
        // Bearer / auth token
        bearer_token: Regex::new(r"(?i)\b(?:bearer|access_token|auth_token|api[_-]?key)[:\s=]+([A-Za-z0-9._~+/=-]{12,})").unwrap(),
        // GPS coordinates (lat, lon)
        gps_coords: Regex::new(r"\b(-?(?:[1-8]?\d(?:\.\d{3,})|90(?:\.0+)?))\s*,\s*(-?(?:1[0-7]\d(?:\.\d{3,})|180(?:\.0+)?|\d{1,2}(?:\.\d{3,})))\b").unwrap(),
        // Private/authenticated URLs or internal network URLs
        private_url: Regex::new(r"(?i)(https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|[A-Za-z0-9.-]+/(?:[^\s]*?(?:token|key|secret|sig|session|reset)=[^\s]+))[^\s]*)").unwrap(),
        // Address indicators
        address_ctx: Regex::new(r"(?i)\b(?:address|addr|flat\s*no|house\s*no|plot\s*no|street|road|rd|nagar|colony|sector|lane|apartment|apt|zip|pin\s*code|pincode)\b").unwrap(),
        // False-positive contexts (order IDs, invoice IDs)
        order_or_invoice_ctx: Regex::new(r"(?i)\b(?:order\s*(?:id|no|#)|invoice\s*(?:id|no|#)|inv\s*no|receipt\s*(?:no|#)|tracking\s*(?:id|no)|ref\s*(?:no|id)|txn\s*id|ticket\s*(?:no|id))\b").unwrap(),
        // Public business contact indicators
        public_contact_ctx: Regex::new(r"(?i)\b(?:support@|info@|contact@|sales@|help@|noreply@|hello@|customer\s*care|toll[-\s]?free|1800[-\s]?\d{3}[-\s]?\d{4})\b").unwrap(),
        // Medical / confidential indicators
        medical_ctx: Regex::new(r"(?i)\b(?:patient\s*(?:id|name)|diagnosis|prescription|blood\s*group|medical\s*record|hospital|clinic|mrn|confidential|strictly\s*private)\b").unwrap(),
    })
}

/// Normalize OCR text: collapse repeated whitespace, remove null/control characters, trim.
pub fn normalize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;
    for ch in input.chars() {
        if ch.is_control() && ch != '\n' && ch != '\t' {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out.trim().to_string()
}

/// Normalize all OCR blocks without altering their verified bounding boxes or IDs.
pub fn normalize_blocks(blocks: &[OcrBlock]) -> Vec<OcrBlock> {
    blocks
        .iter()
        .map(|b| {
            let mut copy = b.clone();
            copy.text = normalize_text(&b.text);
            copy
        })
        .filter(|b| !b.text.is_empty() || b.source != BlockSource::Ocr)
        .collect()
}

/// Mask a sensitive string preserving only minimal trailing context (or none for secrets).
pub fn mask_value(detection_type: &str, raw: &str) -> String {
    let trimmed = raw.trim();
    match detection_type {
        "password" | "api_key" | "access_token" | "jwt_token" | "auth_credential" => {
            "[REDACTED]".to_string()
        }
        "aadhaar_number" => {
            let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() >= 4 {
                format!("XXXX-XXXX-{}", &digits[digits.len() - 4..])
            } else {
                "XXXX-XXXX-XXXX".to_string()
            }
        }
        "pan_number" => {
            if trimmed.len() >= 4 {
                format!("XXXXX{}{}", "*".repeat(trimmed.len().saturating_sub(7)), &trimmed[trimmed.len() - 2..])
            } else {
                "XXXXXXXXXX".to_string()
            }
        }
        "phone_number" => {
            let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() >= 4 {
                format!("{}{}", "*".repeat(digits.len().saturating_sub(4).max(6)), &digits[digits.len() - 4..])
            } else {
                "**********".to_string()
            }
        }
        "card_number" => {
            let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() >= 4 {
                format!("XXXX-XXXX-XXXX-{}", &digits[digits.len() - 4..])
            } else {
                "XXXX-XXXX-XXXX-XXXX".to_string()
            }
        }
        "bank_account" => {
            let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() >= 4 {
                format!("{}{}", "*".repeat(digits.len().saturating_sub(4).max(4)), &digits[digits.len() - 4..])
            } else {
                "********".to_string()
            }
        }
        "email_address" => {
            if let Some((local, domain)) = trimmed.split_once('@') {
                let prefix = local.chars().next().unwrap_or('*');
                format!("{}***@{}", prefix, domain)
            } else {
                "***@***".to_string()
            }
        }
        "upi_id" => {
            if let Some((handle, psp)) = trimmed.split_once('@') {
                let prefix: String = handle.chars().take(2).collect();
                format!("{}***@{}", prefix, psp)
            } else {
                "***@upi".to_string()
            }
        }
        "gps_coordinates" => "[COORDINATES REDACTED]".to_string(),
        "private_url" => "[PRIVATE URL REDACTED]".to_string(),
        "address" | "residential_address" => "[ADDRESS REDACTED]".to_string(),
        _ => {
            let len = trimmed.chars().count();
            if len <= 4 {
                "****".to_string()
            } else {
                let tail: String = trimmed.chars().skip(len - 4).collect();
                format!("{}{}", "*".repeat(len.saturating_sub(4).min(8)), tail)
            }
        }
    }
}

/// Mask known sensitive literals in OCR text before sending to an external/cloud LLM.
/// Preserves structural labels (e.g., "Aadhaar No:", "Password:") so contextual analysis still works!
pub fn mask_text_for_cloud(text: &str) -> String {
    let p = patterns();
    let mut masked = text.to_string();

    masked = p
        .jwt_token
        .replace_all(&masked, "[REDACTED_JWT]")
        .into_owned();
    masked = p
        .api_key_sk
        .replace_all(&masked, "[REDACTED_API_KEY]")
        .into_owned();
    masked = p
        .api_key_aws
        .replace_all(&masked, "[REDACTED_AWS_KEY]")
        .into_owned();
    masked = p
        .api_key_gh
        .replace_all(&masked, "[REDACTED_GH_TOKEN]")
        .into_owned();
    masked = p
        .password_ctx
        .replace_all(&masked, |caps: &regex::Captures<'_>| {
            let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let secret = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            full.replacen(secret, "[REDACTED_SECRET]", 1)
        })
        .into_owned();
    masked = p
        .bearer_token
        .replace_all(&masked, |caps: &regex::Captures<'_>| {
            let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let tok = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            full.replacen(tok, "[REDACTED_TOKEN]", 1)
        })
        .into_owned();
    masked = p
        .credit_card
        .replace_all(&masked, |caps: &regex::Captures<'_>| {
            let candidate = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            if luhn_valid(candidate) {
                mask_value("card_number", candidate)
            } else {
                candidate.to_string()
            }
        })
        .into_owned();
    masked = p
        .aadhaar
        .replace_all(&masked, |caps: &regex::Captures<'_>| {
            let val = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            mask_value("aadhaar_number", val)
        })
        .into_owned();
    masked = p
        .pan
        .replace_all(&masked, |caps: &regex::Captures<'_>| {
            let val = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            mask_value("pan_number", val)
        })
        .into_owned();
    masked = p
        .email
        .replace_all(&masked, |caps: &regex::Captures<'_>| {
            let val = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            mask_value("email_address", val)
        })
        .into_owned();
    masked = p
        .phone_in
        .replace_all(&masked, |caps: &regex::Captures<'_>| {
            let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let num = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            full.replacen(num, &mask_value("phone_number", num), 1)
        })
        .into_owned();

    masked
}

/// Checks if a string contains unmasked high-risk secrets (used by response validator).
pub fn contains_unmasked_secret(text: &str) -> bool {
    let p = patterns();
    if p.jwt_token.is_match(text)
        || p.api_key_sk.is_match(text)
        || p.api_key_aws.is_match(text)
        || p.api_key_gh.is_match(text)
    {
        return true;
    }
    if let Some(m) = p.credit_card.find(text) {
        if luhn_valid(m.as_str()) {
            return true;
        }
    }
    false
}

/// Luhn checksum validation to drastically reduce card-number false positives.
pub fn luhn_valid(raw: &str) -> bool {
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = d;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum % 10 == 0
}

fn is_likely_email_domain(domain: &str) -> bool {
    let d = domain.to_ascii_lowercase();
    matches!(
        d.as_str(),
        "gmail" | "yahoo" | "outlook" | "hotmail" | "proton" | "icloud" | "example"
    )
}

/// Run deterministic regex + rule-based privacy detection across normalized OCR blocks.
pub fn detect_candidates(blocks: &[OcrBlock]) -> Vec<RuleCandidate> {
    let p = patterns();
    let mut candidates = Vec::new();

    for block in blocks {
        let text = block.text.as_str();
        let lower = text.to_ascii_lowercase();
        let is_order_or_invoice = p.order_or_invoice_ctx.is_match(text);
        let is_public_contact = p.public_contact_ctx.is_match(text);

        // QR code or signature blocks always merit inspection/protection
        if block.source == BlockSource::QrCode {
            candidates.push(RuleCandidate {
                bounding_box_id: block.id.clone(),
                detection_type: "qr_code".to_string(),
                category: "financial_or_personal_qr".to_string(),
                masked_value: "[QR CODE CONTENT]".to_string(),
                risk_level: if lower.contains("upi://") || lower.contains("pay") {
                    RiskLevel::High
                } else {
                    RiskLevel::Medium
                },
                confidence: 0.85,
                reason: "A QR code may encode personal, authentication, or payment identifiers."
                    .to_string(),
                recommended_action: RecommendedAction::Review,
            });
        } else if block.source == BlockSource::SignatureDetector {
            candidates.push(RuleCandidate {
                bounding_box_id: block.id.clone(),
                detection_type: "signature".to_string(),
                category: "personal_information".to_string(),
                masked_value: "[SIGNATURE]".to_string(),
                risk_level: RiskLevel::High,
                confidence: block.confidence.unwrap_or(0.85).clamp(0.0, 1.0),
                reason: "A handwritten or digital signature can be misused for impersonation."
                    .to_string(),
                recommended_action: RecommendedAction::Redact,
            });
        }

        // Credentials & secrets (Critical)
        for cap in p.password_ctx.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                candidates.push(RuleCandidate {
                    bounding_box_id: block.id.clone(),
                    detection_type: "password".to_string(),
                    category: "authentication_credentials".to_string(),
                    masked_value: mask_value("password", m.as_str()),
                    risk_level: RiskLevel::Critical,
                    confidence: 0.96,
                    reason: "Detected a password or passcode value paired with a credential label."
                        .to_string(),
                    recommended_action: RecommendedAction::Redact,
                });
            }
        }
        for (re, det_type, reason) in [
            (&p.api_key_sk, "api_key", "Matches a secret API key prefix pattern."),
            (&p.api_key_aws, "api_key", "Matches an AWS access key ID pattern."),
            (&p.api_key_gh, "access_token", "Matches a GitHub personal access token pattern."),
            (&p.jwt_token, "jwt_token", "Matches a JSON Web Token (JWT) structure."),
        ] {
            for m in re.find_iter(text) {
                candidates.push(RuleCandidate {
                    bounding_box_id: block.id.clone(),
                    detection_type: det_type.to_string(),
                    category: "authentication_credentials".to_string(),
                    masked_value: mask_value(det_type, m.as_str()),
                    risk_level: RiskLevel::Critical,
                    confidence: 0.98,
                    reason: reason.to_string(),
                    recommended_action: RecommendedAction::Redact,
                });
            }
        }
        for cap in p.bearer_token.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                candidates.push(RuleCandidate {
                    bounding_box_id: block.id.clone(),
                    detection_type: "access_token".to_string(),
                    category: "authentication_credentials".to_string(),
                    masked_value: mask_value("access_token", m.as_str()),
                    risk_level: RiskLevel::Critical,
                    confidence: 0.93,
                    reason: "Detected an authentication token beside a token/key label.".to_string(),
                    recommended_action: RecommendedAction::Redact,
                });
            }
        }

        // Government IDs (High)
        let has_aadhaar_ctx = lower.contains("aadhaar") || lower.contains("aadhar") || lower.contains("uidai");
        for cap in p.aadhaar.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                // Avoid flagging invoice/order IDs unless explicitly labeled as Aadhaar
                if is_order_or_invoice && !has_aadhaar_ctx {
                    continue;
                }
                let confidence = if has_aadhaar_ctx { 0.98 } else { 0.72 };
                candidates.push(RuleCandidate {
                    bounding_box_id: block.id.clone(),
                    detection_type: "aadhaar_number".to_string(),
                    category: "government_identity".to_string(),
                    masked_value: mask_value("aadhaar_number", m.as_str()),
                    risk_level: RiskLevel::High,
                    confidence,
                    reason: if has_aadhaar_ctx {
                        "12-digit identifier associated with an Aadhaar label.".to_string()
                    } else {
                        "12-digit number matching Aadhaar formatting; verify context.".to_string()
                    },
                    recommended_action: RecommendedAction::Redact,
                });
            }
        }
        for cap in p.pan.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                candidates.push(RuleCandidate {
                    bounding_box_id: block.id.clone(),
                    detection_type: "pan_number".to_string(),
                    category: "government_identity".to_string(),
                    masked_value: mask_value("pan_number", m.as_str()),
                    risk_level: RiskLevel::High,
                    confidence: if lower.contains("pan") { 0.98 } else { 0.88 },
                    reason: "Matches Indian PAN identifier format (5 letters, 4 digits, 1 letter)."
                        .to_string(),
                    recommended_action: RecommendedAction::Redact,
                });
            }
        }
        for cap in p.passport_in.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                candidates.push(RuleCandidate {
                    bounding_box_id: block.id.clone(),
                    detection_type: "passport_number".to_string(),
                    category: "government_identity".to_string(),
                    masked_value: mask_value("passport_number", m.as_str()),
                    risk_level: RiskLevel::High,
                    confidence: 0.94,
                    reason: "Passport number detected alongside a passport label.".to_string(),
                    recommended_action: RecommendedAction::Redact,
                });
            }
        }
        for cap in p.driving_licence.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                candidates.push(RuleCandidate {
                    bounding_box_id: block.id.clone(),
                    detection_type: "driving_licence".to_string(),
                    category: "government_identity".to_string(),
                    masked_value: mask_value("driving_licence", m.as_str()),
                    risk_level: RiskLevel::High,
                    confidence: 0.90,
                    reason: "Matches driving licence format.".to_string(),
                    recommended_action: RecommendedAction::Redact,
                });
            }
        }

        // Financial details (High)
        for cap in p.credit_card.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                if !is_order_or_invoice && luhn_valid(m.as_str()) {
                    candidates.push(RuleCandidate {
                        bounding_box_id: block.id.clone(),
                        detection_type: "card_number".to_string(),
                        category: "financial_information".to_string(),
                        masked_value: mask_value("card_number", m.as_str()),
                        risk_level: RiskLevel::High,
                        confidence: 0.96,
                        reason: "Payment card number validated with Luhn checksum.".to_string(),
                        recommended_action: RecommendedAction::Redact,
                    });
                }
            }
        }
        for cap in p.bank_account_ctx.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                if !is_order_or_invoice {
                    candidates.push(RuleCandidate {
                        bounding_box_id: block.id.clone(),
                        detection_type: "bank_account".to_string(),
                        category: "financial_information".to_string(),
                        masked_value: mask_value("bank_account", m.as_str()),
                        risk_level: RiskLevel::High,
                        confidence: 0.92,
                        reason: "Bank account number identified from its surrounding account label."
                            .to_string(),
                        recommended_action: RecommendedAction::Redact,
                    });
                }
            }
        }
        for cap in p.ifsc.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                candidates.push(RuleCandidate {
                    bounding_box_id: block.id.clone(),
                    detection_type: "ifsc_code".to_string(),
                    category: "financial_information".to_string(),
                    masked_value: mask_value("ifsc_code", m.as_str()),
                    risk_level: RiskLevel::Medium,
                    confidence: 0.90,
                    reason: "Indian bank branch IFSC code detected.".to_string(),
                    recommended_action: RecommendedAction::Blur,
                });
            }
        }

        // Email & UPI
        let mut matched_emails = Vec::new();
        for cap in p.email.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                let email = m.as_str();
                matched_emails.push(email.to_string());
                let risk = if is_public_contact {
                    RiskLevel::Safe
                } else {
                    RiskLevel::Medium
                };
                candidates.push(RuleCandidate {
                    bounding_box_id: block.id.clone(),
                    detection_type: "email_address".to_string(),
                    category: "personal_information".to_string(),
                    masked_value: mask_value("email_address", email),
                    risk_level: risk,
                    confidence: if is_public_contact { 0.85 } else { 0.95 },
                    reason: if is_public_contact {
                        "Appears to be a public business contact email.".to_string()
                    } else {
                        "Personal email address detected.".to_string()
                    },
                    recommended_action: if is_public_contact {
                        RecommendedAction::None
                    } else {
                        RecommendedAction::Blur
                    },
                });
            }
        }
        for cap in p.upi_id.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                let val = m.as_str();
                // Skip full emails (already have a dot TLD)
                if matched_emails.iter().any(|e| e.starts_with(val)) {
                    continue;
                }
                if let Some((_, psp)) = val.split_once('@') {
                    if !is_likely_email_domain(psp) {
                        candidates.push(RuleCandidate {
                            bounding_box_id: block.id.clone(),
                            detection_type: "upi_id".to_string(),
                            category: "financial_information".to_string(),
                            masked_value: mask_value("upi_id", val),
                            risk_level: RiskLevel::Medium,
                            confidence: if lower.contains("upi") || lower.contains("pay") {
                                0.94
                            } else {
                                0.72
                            },
                            reason: "Potential UPI payment identifier detected.".to_string(),
                            recommended_action: RecommendedAction::Blur,
                        });
                    }
                }
            }
        }

        // Phone numbers (Medium, downgraded if public toll-free or ignored if order/invoice ID)
        let has_phone_ctx = lower.contains("phone")
            || lower.contains("mobile")
            || lower.contains("mob")
            || lower.contains("tel")
            || lower.contains("contact")
            || lower.contains("call");
        if !is_order_or_invoice {
            let mut found_phone = false;
            for cap in p.phone_intl.captures_iter(text) {
                if let Some(m) = cap.get(1) {
                    found_phone = true;
                    candidates.push(RuleCandidate {
                        bounding_box_id: block.id.clone(),
                        detection_type: "phone_number".to_string(),
                        category: "personal_information".to_string(),
                        masked_value: mask_value("phone_number", m.as_str()),
                        risk_level: if is_public_contact {
                            RiskLevel::Low
                        } else {
                            RiskLevel::Medium
                        },
                        confidence: 0.95,
                        reason: "Identified as a phone number from its surrounding label."
                            .to_string(),
                        recommended_action: if is_public_contact {
                            RecommendedAction::Review
                        } else {
                            RecommendedAction::Blur
                        },
                    });
                }
            }
            if !found_phone {
                for cap in p.phone_in.captures_iter(text) {
                    if let Some(m) = cap.get(1) {
                        candidates.push(RuleCandidate {
                            bounding_box_id: block.id.clone(),
                            detection_type: "phone_number".to_string(),
                            category: "personal_information".to_string(),
                            masked_value: mask_value("phone_number", m.as_str()),
                            risk_level: if is_public_contact {
                                RiskLevel::Low
                            } else {
                                RiskLevel::Medium
                            },
                            confidence: if has_phone_ctx { 0.96 } else { 0.78 },
                            reason: if has_phone_ctx {
                                "10-digit number associated with a phone/mobile label.".to_string()
                            } else {
                                "10-digit number matching Indian mobile format; verify context."
                                    .to_string()
                            },
                            recommended_action: if is_public_contact {
                                RecommendedAction::Review
                            } else {
                                RecommendedAction::Blur
                            },
                        });
                    }
                }
            }
        }

        // Location & GPS
        for m in p.gps_coords.find_iter(text) {
            candidates.push(RuleCandidate {
                bounding_box_id: block.id.clone(),
                detection_type: "gps_coordinates".to_string(),
                category: "location_information".to_string(),
                masked_value: mask_value("gps_coordinates", m.as_str()),
                risk_level: RiskLevel::High,
                confidence: 0.91,
                reason: "Latitude/longitude coordinates may reveal exact personal location."
                    .to_string(),
                recommended_action: RecommendedAction::Redact,
            });
        }
        if p.address_ctx.is_match(text) && text.len() > 16 {
            candidates.push(RuleCandidate {
                bounding_box_id: block.id.clone(),
                detection_type: "residential_address".to_string(),
                category: "location_information".to_string(),
                masked_value: mask_value("residential_address", text),
                risk_level: RiskLevel::High,
                confidence: 0.74,
                reason: "Text contains address-related keywords and location details.".to_string(),
                recommended_action: RecommendedAction::Redact,
            });
        }

        // Private URLs
        for cap in p.private_url.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                candidates.push(RuleCandidate {
                    bounding_box_id: block.id.clone(),
                    detection_type: "private_url".to_string(),
                    category: "confidential_information".to_string(),
                    masked_value: mask_value("private_url", m.as_str()),
                    risk_level: RiskLevel::High,
                    confidence: 0.90,
                    reason: "URL points to an internal network address or contains sensitive query parameters.".to_string(),
                    recommended_action: RecommendedAction::Redact,
                });
            }
        }

        // Medical / confidential indicators
        if p.medical_ctx.is_match(text) {
            candidates.push(RuleCandidate {
                bounding_box_id: block.id.clone(),
                detection_type: "confidential_medical".to_string(),
                category: "confidential_information".to_string(),
                masked_value: "[CONFIDENTIAL CONTENT]".to_string(),
                risk_level: RiskLevel::High,
                confidence: 0.76,
                reason: "Contains medical or confidentiality indicators.".to_string(),
                recommended_action: RecommendedAction::Review,
            });
        }
    }

    candidates
}
