use serde::{Deserialize, Serialize};
use std::env;
use std::fmt;

/// Supported LLM provider backends.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// Local Ollama server (Llama, Mistral, Qwen, Gemma, etc.) via `/api/chat`.
    Ollama,
    /// OpenAI-compatible chat completions API (vLLM, LM Studio, llama.cpp server, OpenRouter, hosted APIs).
    OpenAiCompatible,
    /// Local vLLM server (OpenAI-compatible).
    Vllm,
    /// Local llama.cpp HTTP server (OpenAI-compatible).
    LlamaCpp,
    /// Custom HTTP endpoint expecting OpenAI-compatible chat completion JSON.
    Custom,
}

/// Execution locality mode for privacy enforcement.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ExecutionMode {
    Local,
    Cloud,
}

/// Model tier for cost/latency-aware routing.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ModelTier {
    /// Smaller, faster model for straightforward classification.
    Small,
    /// Larger, stronger model for complex contextual analysis.
    Large,
}

/// Configuration for a single LLM model endpoint.
#[derive(Clone, Serialize, Deserialize)]
pub struct ModelConfig {
    pub model_name: String,
    pub provider: ProviderKind,
    pub api_endpoint: String,
    /// API key is never serialized into public responses or printed in Debug logs.
    #[serde(skip_serializing)]
    pub api_key: Option<String>,
    pub temperature: f32,
    pub max_tokens: u32,
    pub request_timeout_secs: u64,
    pub context_window: usize,
    pub execution_mode: ExecutionMode,
    pub tier: ModelTier,
}

impl fmt::Debug for ModelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelConfig")
            .field("model_name", &self.model_name)
            .field("provider", &self.provider)
            .field("api_endpoint", &self.api_endpoint)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("temperature", &self.temperature)
            .field("max_tokens", &self.max_tokens)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("context_window", &self.context_window)
            .field("execution_mode", &self.execution_mode)
            .field("tier", &self.tier)
            .finish()
    }
}

impl ModelConfig {
    /// Safe public view of model configuration without secrets.
    pub fn public_view(&self) -> PublicModelConfig {
        PublicModelConfig {
            model_name: self.model_name.clone(),
            provider: self.provider,
            api_endpoint: self.api_endpoint.clone(),
            has_api_key: self.api_key.as_ref().is_some_and(|k| !k.is_empty()),
            temperature: self.temperature,
            max_tokens: self.max_tokens,
            request_timeout_secs: self.request_timeout_secs,
            context_window: self.context_window,
            execution_mode: self.execution_mode,
            tier: self.tier,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicModelConfig {
    pub model_name: String,
    pub provider: ProviderKind,
    pub api_endpoint: String,
    pub has_api_key: bool,
    pub temperature: f32,
    pub max_tokens: u32,
    pub request_timeout_secs: u64,
    pub context_window: usize,
    pub execution_mode: ExecutionMode,
    pub tier: ModelTier,
}

/// Top-level application configuration loaded from environment variables.
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub bind_addr: String,
    pub database_url: String,
    pub small_model: ModelConfig,
    pub large_model: ModelConfig,
    /// Maximum characters of OCR text allowed to be forwarded to the LLM.
    pub max_ocr_chars: usize,
    /// In-memory cache capacity for safe analysis results.
    pub cache_capacity: usize,
    /// Cache TTL in seconds.
    pub cache_ttl_secs: u64,
    /// Max concurrent tasks during batch image analysis.
    pub batch_concurrency: usize,
    /// Whether to fall back to the deterministic rule engine if the LLM fails or is unreachable.
    pub fallback_to_rules: bool,
    /// Complexity threshold (character count) above which the large model is selected.
    pub complex_char_threshold: usize,
    /// Complexity threshold (block count) above which the large model is selected.
    pub complex_block_threshold: usize,
}

impl AppConfig {
    pub fn from_env() -> Self {
        let bind_addr =
            env::var("PRIVACYLENS_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
        let database_url = env::var("DATABASE_URL")
            .unwrap_or_else(|_| "sqlite://privacylens.db?mode=rwc".to_string());

        let provider = parse_provider(
            &env::var("LLM_PROVIDER").unwrap_or_else(|_| "ollama".to_string()),
        );
        let execution_mode = parse_execution_mode(
            &env::var("LLM_EXECUTION_MODE").unwrap_or_else(|_| "local".to_string()),
        );
        let default_endpoint = match provider {
            ProviderKind::Ollama => "http://127.0.0.1:11434".to_string(),
            _ => "http://127.0.0.1:8000".to_string(),
        };
        let api_endpoint = env::var("LLM_API_ENDPOINT").unwrap_or(default_endpoint);
        let api_key = env::var("LLM_API_KEY").ok().filter(|s| !s.trim().is_empty());

        let temperature = env::var("LLM_TEMPERATURE")
            .ok()
            .and_then(|v| v.parse::<f32>().ok())
            .unwrap_or(0.1)
            .clamp(0.0, 2.0);
        let max_tokens = env::var("LLM_MAX_TOKENS")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(1024);
        let request_timeout_secs = env::var("LLM_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(30);
        let context_window = env::var("LLM_CONTEXT_WINDOW")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(8192);

        let small_model_name =
            env::var("LLM_SMALL_MODEL").unwrap_or_else(|_| "qwen2.5:3b".to_string());
        let large_model_name =
            env::var("LLM_LARGE_MODEL").unwrap_or_else(|_| "llama3.1:8b".to_string());

        let small_model = ModelConfig {
            model_name: small_model_name,
            provider,
            api_endpoint: api_endpoint.clone(),
            api_key: api_key.clone(),
            temperature,
            max_tokens,
            request_timeout_secs,
            context_window,
            execution_mode,
            tier: ModelTier::Small,
        };

        let large_model = ModelConfig {
            model_name: large_model_name,
            provider,
            api_endpoint,
            api_key,
            temperature,
            max_tokens,
            request_timeout_secs,
            context_window,
            execution_mode,
            tier: ModelTier::Large,
        };

        Self {
            bind_addr,
            database_url,
            small_model,
            large_model,
            max_ocr_chars: env::var("LLM_MAX_OCR_CHARS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(12_000),
            cache_capacity: env::var("PRIVACYLENS_CACHE_CAPACITY")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(512),
            cache_ttl_secs: env::var("PRIVACYLENS_CACHE_TTL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(300),
            batch_concurrency: env::var("PRIVACYLENS_BATCH_CONCURRENCY")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(4)
                .max(1),
            fallback_to_rules: env::var("LLM_FALLBACK_TO_RULES")
                .map(|v| !matches!(v.to_ascii_lowercase().as_str(), "false" | "0" | "no"))
                .unwrap_or(true),
            complex_char_threshold: env::var("LLM_COMPLEX_CHAR_THRESHOLD")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(800),
            complex_block_threshold: env::var("LLM_COMPLEX_BLOCK_THRESHOLD")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(10),
        }
    }
}

fn parse_provider(raw: &str) -> ProviderKind {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ollama" => ProviderKind::Ollama,
        "openai" | "openai_compatible" | "openai-compatible" => ProviderKind::OpenAiCompatible,
        "vllm" => ProviderKind::Vllm,
        "llama_cpp" | "llama.cpp" | "llamacpp" => ProviderKind::LlamaCpp,
        _ => ProviderKind::Custom,
    }
}

fn parse_execution_mode(raw: &str) -> ExecutionMode {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cloud" | "external" | "hosted" => ExecutionMode::Cloud,
        _ => ExecutionMode::Local,
    }
}
