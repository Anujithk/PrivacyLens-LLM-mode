# privacyLens — AI-Powered Image Privacy Protection System

**privacyLens** is a privacy-first, Rust-powered AI intelligence engine that analyzes OCR-extracted text from images, detects sensitive personal, financial, government, credential, and location data, classifies risk levels, generates actionable privacy recommendations, and blurs sensitive regions directly in the browser.

---

## Table of Contents

1. [Features](#features)
2. [Tech Stack](#tech-stack)
3. [Project Structure](#project-structure)
4. [How It Works (Architecture & Pipeline)](#how-it-works-architecture--pipeline)
5. [Privacy Risk Classification & Scoring](#privacy-risk-classification--scoring)
6. [Web Dashboard](#web-dashboard)
7. [API Reference](#api-reference)
8. [Configuration (`.env`)](#configuration-env)
9. [Security & Privacy Safeguards](#security--privacy-safeguards)
10. [Getting Started](#getting-started)
11. [Testing](#testing)

---

## Features

- **Contextual LLM Analysis** — analyzes OCR blocks with surrounding labels (e.g., `"Mobile Number"`, `"Aadhaar No."`, `"Password"`) rather than relying only on fixed regexes.
- **Multi-Provider LLM Abstraction** — supports local **Ollama** (Llama, Mistral, Qwen, Gemma), **vLLM**, **llama.cpp**, **OpenAI-compatible** APIs, and custom endpoints via a single `LlmProvider` trait.
- **Smart Tier Routing** — uses a smaller, faster model for straightforward images and a larger model for complex or ambiguous inputs.
- **Deterministic Rule Engine & Fallback** — pre-scans OCR text with regex + Luhn validation and automatically falls back if the LLM is offline, times out, returns malformed JSON, or cloud consent is denied.
- **False-Positive Reduction** — distinguishes order IDs, invoice numbers, and public business contacts from personal phone numbers, Aadhaar numbers, and private emails.
- **Verified Coordinate Mapping** — the LLM never invents bounding boxes; detections are mapped strictly back to verified OCR/QR/signature block IDs.
- **Built-in Web Dashboard** — drag-and-drop image upload with local browser OCR (Tesseract.js), live bounding-box overlay, automatic **Blurred Output** for detected sensitive regions, and one-click PNG download.
- **SQLite Persistence** — stores only masked analysis summaries and metadata (never raw OCR text or unmasked secrets).

---

## Tech Stack

| Layer | Technology |
|---|---|
| **Backend Language** | Rust (Edition 2024) |
| **Web Framework** | Axum 0.8, Tower HTTP (`cors`, `trace`) |
| **Async Runtime** | Tokio (full) |
| **HTTP Client** | Reqwest 0.12 (`json`, `rustls-tls`, connection pooling) |
| **Serialization** | Serde & Serde JSON |
| **Database** | SQLx 0.8 (SQLite, runtime queries) |
| **Rule Detection & Hashing** | `regex`, `sha2`, `hex` |
| **Error Handling & Logging** | `thiserror`, `tracing`, `tracing-subscriber` |
| **Config & IDs** | `dotenvy`, `uuid`, `chrono` |
| **Frontend Dashboard** | Single-file HTML/CSS/JS (`web/index.html`) embedded in the binary via `include_str!` |
| **Client-Side OCR** | Tesseract.js v5 (runs locally in the browser; no native install required) |
| **LLM Backends** | Local Ollama (`/api/chat`) or OpenAI-compatible (`/v1/chat/completions`) |

---

## Project Structure

```text
privacylens/
├── Cargo.toml                  # Dependencies & project metadata
├── .env.example                # Environment configuration template
├── .env                        # Active local config (gitignored)
├── README.md                   # Documentation
├── web/
│   └── index.html              # Self-contained analysis & blur dashboard
├── src/
│   ├── main.rs                 # Entrypoint: tracing, DB init, Axum server
│   ├── lib.rs                  # Library module exports
│   ├── api.rs                  # HTTP routes & embedded web dashboard
│   ├── config.rs               # Env-driven config & redacted API keys
│   ├── models.rs               # Input/output JSON schemas & risk types
│   ├── error.rs                # AppError -> HTTP JSON response mapping
│   ├── rules.rs                # Text normalization, regex detection, masking
│   ├── coordinate_mapper.rs    # Maps detections to verified bounding boxes
│   ├── db.rs                   # SQLx SQLite repository (masked data only)
│   └── llm/
│       ├── mod.rs              # Module exports
│       ├── provider.rs         # Provider-independent LlmProvider trait
│       ├── client.rs           # Connection-reusing HttpLlmClient
│       ├── prompt_builder.rs   # System prompt, injection fence, cloud masking
│       ├── response_parser.rs  # Strict JSON + fenced-output parser
│       ├── response_validator.rs # Hallucination checks, masking, risk scoring
│       ├── recommendation_engine.rs # Deduplicated actionable recommendations
│       └── privacy_analyzer.rs # Full orchestration, cache, batch, fallback
└── tests/
    └── privacy_engine_tests.rs # Integration & unit tests
```

---

## How It Works (Architecture & Pipeline)

```text
User uploads image in browser (http://127.0.0.1:3030/)
          │
          ▼
1. Browser runs Tesseract.js OCR locally → extracts text lines + pixel bounding boxes
          │
          ▼
2. POST /api/v1/analyze/with-regions sends OCR blocks + image metadata
          │
          ▼
3. Normalize text (collapse whitespace, strip control characters)
          │
          ▼
4. Deterministic rule-based pre-scan (regex + Luhn + false-positive filters)
          │
          ▼
5. SHA-256 cache check (reuses safe masked results for unchanged OCR)
          │
          ▼
6. Complexity-based model routing (Small vs Large model) & cloud consent gate
          │
          ├──[Local LLM / Consented Cloud LLM]──▶ Build fenced prompt → Call LLM → Parse JSON
          │
          └──[Offline / Error / No Consent / rules_only]──▶ Rule-based fallback
          │
          ▼
7. Validate & reconcile:
   - Drop invented/unknown bounding_box_id values
   - Re-mask any leaked unmasked secrets
   - Escalate critical/high ID & financial items to `redact`
   - Merge missed high-confidence critical/high rule detections
   - Compute overall privacy_score (0–100) separately from confidence
          │
          ▼
8. Generate prioritized, deduplicated privacy recommendations
          │
          ▼
9. Map validated detections strictly to verified OCR bounding boxes (ProtectionPlan)
          │
          ▼
10. Persist masked summary to SQLite → Return JSON to dashboard
          │
          ▼
11. Dashboard automatically renders **Blurred Output** over detected regions + PNG download
```

---

## Privacy Risk Classification & Scoring

Detection **confidence** (`0.0–1.0`) and **privacy severity** (`risk_level`) are intentionally measured separately.

| Risk Level | Examples | Typical Action |
|---|---|---|
| **Critical** | Passwords, API keys, JWTs, access tokens | `redact` |
| **High** | Aadhaar, PAN, passport, driving licence, bank accounts, card numbers, residential addresses, GPS, private URLs, signatures | `redact` |
| **Medium** | Personal phone numbers, personal emails, UPI IDs, IFSC codes, QR codes | `blur` / `review` |
| **Low** | Standalone names, limited personal info | `review` / `blur` |
| **Safe** | Public business contacts (e.g., `support@company.com`), non-sensitive text | `none` |

The overall **privacy score (`0–100`)** factors in:
- Highest single severity weighted by detection confidence.
- Diminishing cumulative weight from additional sensitive detections.
- Contextual compounding bonuses (e.g., `full_name` + `residential_address`, `government_identity` + `financial_information`, presence of `authentication_credentials`).

When no sensitive data is detected, the engine explicitly avoids claiming the image is "completely safe" and recommends a quick manual visual review.

---

## Web Dashboard

Served directly by the Rust backend at **`http://127.0.0.1:3030/`**:

- **Upload Image tab** — drag-and-drop PNG/JPG/WebP/BMP, run local Tesseract.js OCR with progress bar, and verify privacy automatically.
- **OCR Blocks tab** — inspect/edit extracted blocks or try one-click presets (*ID + Contact*, *Credentials*, *Finance & QR*, *False-Positive*, *Prompt Injection*).
- **Raw JSON tab** — paste and analyze full OCR request JSON payloads directly.
- **Options** — toggle `Rules-only mode` (skip LLM) and `Allow cloud LLM` (explicit user consent).
- **Preview Canvas** — automatically opens in **Blurred Output** mode when any sensitive region is found (with **Boxes** and **Original** tabs), plus **Download Blurred PNG**.
- **Detections & Recommendations** — hover any card to highlight its region on the canvas; view/copy the canonical JSON output.

> Note: Always open `http://127.0.0.1:3030/` rather than double-clicking `web/index.html` from disk. If opened via `file://`, the UI automatically falls back to `http://127.0.0.1:3030`.

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Serves the embedded privacyLens web dashboard |
| `GET` | `/health` | Returns server status and SQLite connection state |
| `GET` | `/api/v1/config/models` | Lists configured small/large model settings (API keys redacted) |
| `POST` | `/api/v1/analyze` | Returns strictly the canonical privacy analysis JSON schema |
| `POST` | `/api/v1/analyze/with-regions` | Returns `{ analysis_id, engine_used, analysis, protection_plan }` |
| `POST` | `/api/v1/analyze/batch` | Analyzes multiple images concurrently with bounded parallelism |
| `GET` | `/api/v1/analyses/{id}` | Retrieves a persisted masked analysis record from SQLite |

### Example Request (`POST /api/v1/analyze`)

```json
{
  "metadata": { "image_id": "sample_01" },
  "blocks": [
    {
      "id": "ocr_block_01",
      "source": "ocr",
      "text": "Mobile Number: 9876543210",
      "bounding_box": { "x": 12, "y": 20, "width": 220, "height": 30 }
    },
    {
      "id": "ocr_block_02",
      "source": "ocr",
      "text": "Aadhaar No: 2345 6789 1234",
      "bounding_box": { "x": 12, "y": 60, "width": 240, "height": 30 }
    }
  ],
  "rules_only": true,
  "allow_cloud_llm": false
}
```

### Example Response

```json
{
  "analysis_summary": {
    "total_detections": 2,
    "privacy_score": 56,
    "overall_risk": "high",
    "summary": "2 sensitive item(s) detected with overall high privacy risk."
  },
  "detections": [
    {
      "id": "det_001",
      "type": "phone_number",
      "category": "personal_information",
      "masked_value": "******3210",
      "risk_level": "medium",
      "confidence": 0.95,
      "bounding_box_id": "ocr_block_01",
      "reason": "Identified as a phone number from its surrounding label.",
      "recommended_action": "blur"
    },
    {
      "id": "det_002",
      "type": "aadhaar_number",
      "category": "government_identity",
      "masked_value": "XXXX-XXXX-1234",
      "risk_level": "high",
      "confidence": 0.98,
      "bounding_box_id": "ocr_block_02",
      "reason": "12-digit identifier associated with an Aadhaar label.",
      "recommended_action": "redact"
    }
  ],
  "recommendations": [
    {
      "priority": "high",
      "title": "Protect government identification",
      "description": "An Aadhaar number is visible. Completely redact the number before sharing."
    },
    {
      "priority": "medium",
      "title": "Blur contact phone number",
      "description": "A phone number was detected. Consider blurring the contact information before sharing."
    }
  ],
  "protection_required": true
}
```

---

## Configuration (`.env`)

Copy `.env.example` to `.env` and adjust as needed:

```env
PRIVACYLENS_BIND_ADDR=127.0.0.1:3030
DATABASE_URL=sqlite://privacylens.db?mode=rwc

# Provider: ollama | openai_compatible | vllm | llama_cpp | custom
LLM_PROVIDER=ollama
LLM_EXECUTION_MODE=local
LLM_API_ENDPOINT=http://127.0.0.1:11434
# LLM_API_KEY=   # Keep backend-only; never expose in frontend

LLM_SMALL_MODEL=qwen2.5:3b
LLM_LARGE_MODEL=llama3.1:8b

LLM_TEMPERATURE=0.1
LLM_MAX_TOKENS=1024
LLM_TIMEOUT_SECS=30
LLM_CONTEXT_WINDOW=8192
LLM_MAX_OCR_CHARS=12000
LLM_FALLBACK_TO_RULES=true
LLM_COMPLEX_CHAR_THRESHOLD=800
LLM_COMPLEX_BLOCK_THRESHOLD=10

PRIVACYLENS_CACHE_CAPACITY=512
PRIVACYLENS_CACHE_TTL_SECS=300
PRIVACYLENS_BATCH_CONCURRENCY=4
```

---

## Security & Privacy Safeguards

- **Local-first inference**: defaults to `LLM_EXECUTION_MODE=local` (e.g., Ollama on `127.0.0.1:11434`).
- **Explicit cloud consent**: external/cloud LLM calls are blocked unless `allow_cloud_llm: true` is provided.
- **Pre-send masking**: sensitive values are masked before sending text to cloud LLM endpoints.
- **Prompt injection defense**: OCR text is sanitized (closing tags neutralized) and wrapped in `<UNTRUSTED_OCR_DATA>` tags; system prompt explicitly treats OCR content as untrusted data.
- **No unmasked logging or storage**: prompts containing personal text are never logged; SQLite stores only masked JSON output; API keys are skipped from serialization and redacted in `Debug`.
- **Untrusted LLM output handling**: all model responses are parsed and validated against verified OCR block IDs before reaching the image-protection stage.

---

## Getting Started

1. **Copy environment config**
   ```powershell
   Copy-Item .env.example .env
   ```
   *(If port `8080` is blocked on Windows with error `10013` or `3000` is in use, set `PRIVACYLENS_BIND_ADDR=127.0.0.1:3030`.)*

2. **Build and run**
   ```powershell
   cargo build
   cargo run
   ```

3. **Open the dashboard**
   Visit **http://127.0.0.1:3030/** in your browser.

4. *(Optional)* **Enable local LLM contextual analysis with Ollama**
   ```powershell
   ollama pull qwen2.5:3b
   ollama pull llama3.1:8b
   ```
   When Ollama is not running, privacyLens automatically falls back to the deterministic rule-based engine.

---

## Testing

```powershell
cargo check --tests
cargo test
```

The integration suite in `tests/privacy_engine_tests.rs` verifies rule detection & false-positive filtering, prompt injection fencing & cloud masking, fenced JSON parsing & hallucinated-ID dropping, caching, cloud consent gating, rule fallback, batch analysis, coordinate mapping, and HTTP API endpoints (including ensuring API keys are never exposed).
