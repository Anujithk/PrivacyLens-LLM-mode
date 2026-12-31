use crate::config::ModelConfig;
use crate::error::AppResult;
use async_trait::async_trait;

/// Request handed to any LLM provider implementation.
#[derive(Debug, Clone)]
pub struct LlmRequest {
    pub system_prompt: String,
    pub user_prompt: String,
    pub model: ModelConfig,
}

/// Raw text response returned by an LLM provider before parsing and validation.
#[derive(Debug, Clone)]
pub struct LlmResponse {
    pub raw_text: String,
    pub model_name: String,
    pub provider_name: String,
}

/// Provider-independent interface allowing Llama, Mistral, Qwen, Gemma, vLLM,
/// llama.cpp, Ollama, and hosted OpenAI-compatible APIs to be swapped cleanly.
#[async_trait]
pub trait LlmProvider: Send + Sync {
    async fn generate(&self, request: LlmRequest) -> AppResult<LlmResponse>;
    fn provider_name(&self) -> &'static str;
}
