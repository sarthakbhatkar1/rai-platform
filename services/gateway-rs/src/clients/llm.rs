//! HTTP client for the model, speaking the OpenAI chat completions protocol
//! (today through the LiteLLM proxy). The turn id is sent as an idempotency
//! key. Unavailability becomes a 503 with Retry-After.

use std::time::Duration;

use reqwest::Url;
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::GatewayError;

const TARGET: &str = "litellm";
const RETRY_AFTER_SECONDS: u64 = 2;

/// One chat message, as sent to the model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub role: String,
    pub content: String,
}

#[derive(Clone, Debug)]
pub struct LlmClient {
    http: reqwest::Client,
    chat_url: Url,
}

impl LlmClient {
    pub fn new(base_url: &str, timeout: Duration) -> Result<Self, String> {
        let http = super::http_client()
            .timeout(timeout)
            .build()
            .map_err(|e| e.to_string())?;
        // Appended to the base URL's path, so a base URL with a path prefix
        // works as it does with the Python gateway.
        let mut chat_url = Url::parse(base_url).map_err(|e| format!("{base_url}: {e}"))?;
        chat_url
            .path_segments_mut()
            .map_err(|()| format!("{base_url} cannot be a base URL"))?
            .pop_if_empty()
            .extend(["v1", "chat", "completions"]);
        Ok(Self { http, chat_url })
    }

    /// Request a chat completion and return the OpenAI shaped response.
    pub async fn chat_completion(
        &self,
        model: &str,
        messages: &[Message],
        turn_id: Uuid,
    ) -> Result<Value, GatewayError> {
        let unavailable = |message: String| GatewayError::UpstreamUnavailable {
            target: TARGET,
            message,
            retry_after_seconds: RETRY_AFTER_SECONDS,
        };
        let response = self
            .http
            .post(self.chat_url.clone())
            .header("x-idempotency-key", turn_id.to_string())
            .json(&json!({ "model": model, "messages": messages }))
            .send()
            .await
            .map_err(|e| unavailable(format!("litellm transport error: {e}")))?;
        let status = response.status();
        if !status.is_success() {
            return Err(unavailable(format!("litellm returned {}", status.as_u16())));
        }
        response
            .json()
            .await
            .map_err(|e| unavailable(format!("litellm transport error: {e}")))
    }
}

/// The assistant text of an OpenAI shaped completion, or "" when it has none.
pub fn completion_text(completion: &Value) -> &str {
    completion
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// A copy of `completion` with its first message's text replaced.
pub fn with_completion_text(completion: &Value, text: &str) -> Value {
    let mut copy = completion.clone();
    if let Some(Value::Object(choice)) = copy.pointer_mut("/choices/0") {
        let message = choice
            .entry("message")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Value::Object(message) = message {
            message.insert("content".into(), Value::String(text.to_owned()));
        } else {
            *message = json!({ "content": text });
        }
    }
    copy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_text_reads_the_first_choice() {
        let c = json!({"choices": [{"message": {"role": "assistant", "content": "hi"}}]});
        assert_eq!(completion_text(&c), "hi");
        assert_eq!(completion_text(&json!({"choices": []})), "");
        assert_eq!(completion_text(&json!({})), "");
    }

    #[test]
    fn replacing_the_text_keeps_everything_else() {
        let c = json!({"id": "x", "choices": [{"index": 0, "message": {"role": "assistant", "content": "SSN 1"}}, {"index": 1}]});
        let r = with_completion_text(&c, "[REDACTED]");
        assert_eq!(completion_text(&r), "[REDACTED]");
        assert_eq!(r["id"], "x");
        assert_eq!(r["choices"][0]["message"]["role"], "assistant");
        assert_eq!(r["choices"][1], json!({"index": 1}));
        assert_eq!(completion_text(&c), "SSN 1", "the original is unchanged");
    }
}
