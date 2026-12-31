use crate::config::{ModelConfig, ProviderKind};
use crate::error::{AppError, AppResult};
use crate::llm::provider::{LlmProvider, LlmRequest, LlmResponse};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Connection-reusing HTTP LLM client supporting local Ollama and OpenAI-compatible APIs
/// (vLLM, llama.cpp server, LM Studio, hosted APIs, etc.).
#[derive(Clone)]
pub struct HttpLlmClient {
    http: reqwest::Client,
}

impl HttpLlmClient {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .pool_max_idle_per_host(8)
            .tcp_keepalive(Duration::from_secs(60))
            .build()
            .expect("failed to build reqwest client");
        Self { http }
    }

    async fn call_ollama(&self, request: &LlmRequest) -> AppResult<LlmResponse> {
        let endpoint = format!(
            "{}/api/chat",
            request.model.api_endpoint.trim_end_matches('/')
        );

        let body = OllamaChatRequest {
            model: &request.model.model_name,
            stream: false,
            format: "json",
            options: OllamaOptions {
                temperature: request.model.temperature,
                num_predict: request.model.max_tokens,
                num_ctx: request.model.context_window,
            },
            messages: vec![
                ChatMessage {
                    role: "system",
                    content: &request.system_prompt,
                },
                ChatMessage {
                    role: "user",
                    content: &request.user_prompt,
                },
            ],
        };

        let mut req_builder = self
            .http
            .post(&endpoint)
            .timeout(Duration::from_secs(request.model.request_timeout_secs))
            .json(&body);

        if let Some(key) = request.model.api_key.as_deref() {
            if !key.is_empty() {
                req_builder = req_builder.bearer_auth(key);
            }
        }

        let resp = req_builder
            .send()
            .await
            .map_err(|e| map_reqwest_error(e, request.model.request_timeout_secs))?;

        let status = resp.status();
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            return Err(AppError::LlmProvider(format!(
                "Ollama returned HTTP {}: {}",
                status.as_u16(),
                truncate_error(&err_body)
            )));
        }

        let parsed: OllamaChatResponse = resp
            .json()
            .await
            .map_err(|e| AppError::LlmParse(format!("Invalid Ollama JSON envelope: {e}")))?;

        Ok(LlmResponse {
            raw_text: parsed.message.content,
            model_name: request.model.model_name.clone(),
            provider_name: "ollama".to_string(),
        })
    }

    async fn call_openai_compatible(&self, request: &LlmRequest) -> AppResult<LlmResponse> {
        let base = request.model.api_endpoint.trim_end_matches('/');
        let endpoint = if base.ends_with("/v1") {
            format!("{base}/chat/completions")
        } else {
            format!("{base}/v1/chat/completions")
        };

        let body = OpenAiChatRequest {
            model: &request.model.model_name,
            temperature: request.model.temperature,
            max_tokens: request.model.max_tokens,
            response_format: OpenAiResponseFormat {
                kind: "json_object",
            },
            messages: vec![
                ChatMessage {
                    role: "system",
                    content: &request.system_prompt,
                },
                ChatMessage {
                    role: "user",
                    content: &request.user_prompt,
                },
            ],
        };

        let mut req_builder = self
            .http
            .post(&endpoint)
            .timeout(Duration::from_secs(request.model.request_timeout_secs))
            .json(&body);

        if let Some(key) = request.model.api_key.as_deref() {
            if !key.is_empty() {
                req_builder = req_builder.bearer_auth(key);
            }
        }

        let resp = req_builder
            .send()
            .await
            .map_err(|e| map_reqwest_error(e, request.model.request_timeout_secs))?;

        let status = resp.status();
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            return Err(AppError::LlmProvider(format!(
                "LLM API returned HTTP {}: {}",
                status.as_u16(),
                truncate_error(&err_body)
            )));
        }

        let parsed: OpenAiChatResponse = resp
            .json()
            .await
            .map_err(|e| AppError::LlmParse(format!("Invalid chat completion envelope: {e}")))?;

        let content = parsed
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .ok_or_else(|| AppError::LlmParse("Missing message content in LLM response".to_string()))?;

        Ok(LlmResponse {
            raw_text: content,
            model_name: request.model.model_name.clone(),
            provider_name: provider_label(request.model.provider).to_string(),
        })
    }
}

impl Default for HttpLlmClient {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl LlmProvider for HttpLlmClient {
    async fn generate(&self, request: LlmRequest) -> AppResult<LlmResponse> {
        match request.model.provider {
            ProviderKind::Ollama => self.call_ollama(&request).await,
            ProviderKind::OpenAiCompatible
            | ProviderKind::Vllm
            | ProviderKind::LlamaCpp
            | ProviderKind::Custom => self.call_openai_compatible(&request).await,
        }
    }

    fn provider_name(&self) -> &'static str {
        "http_multi_provider"
    }
}

fn provider_label(kind: ProviderKind) -> &'static str {
    match kind {
        ProviderKind::Ollama => "ollama",
        ProviderKind::OpenAiCompatible => "openai_compatible",
        ProviderKind::Vllm => "vllm",
        ProviderKind::LlamaCpp => "llama_cpp",
        ProviderKind::Custom => "custom",
    }
}

fn map_reqwest_error(err: reqwest::Error, timeout_secs: u64) -> AppError {
    if err.is_timeout() {
        AppError::LlmTimeout(timeout_secs)
    } else {
        AppError::LlmProvider(err.to_string())
    }
}

fn truncate_error(s: &str) -> String {
    s.chars().take(240).collect()
}

/// Helper to build a provider-specific label for logging/metadata without leaking credentials.
pub fn describe_model(model: &ModelConfig) -> String {
    format!("{}:{}", provider_label(model.provider), model.model_name)
}

#[derive(Serialize)]
struct ChatMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Serialize)]
struct OllamaOptions {
    temperature: f32,
    num_predict: u32,
    num_ctx: usize,
}

#[derive(Serialize)]
struct OllamaChatRequest<'a> {
    model: &'a str,
    stream: bool,
    format: &'static str,
    options: OllamaOptions,
    messages: Vec<ChatMessage<'a>>,
}

#[derive(Deserialize)]
struct OllamaChatResponse {
    message: OllamaMessage,
}

#[derive(Deserialize)]
struct OllamaMessage {
    content: String,
}

#[derive(Serialize)]
struct OpenAiResponseFormat {
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Serialize)]
struct OpenAiChatRequest<'a> {
    model: &'a str,
    temperature: f32,
    max_tokens: u32,
    response_format: OpenAiResponseFormat,
    messages: Vec<ChatMessage<'a>>,
}

#[derive(Deserialize)]
struct OpenAiChatResponse {
    choices: Vec<OpenAiChoice>,
}

#[derive(Deserialize)]
struct OpenAiChoice {
    message: OpenAiMessage,
}

#[derive(Deserialize)]
struct OpenAiMessage {
    content: Option<String>,
}
