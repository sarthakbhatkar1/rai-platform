//! HTTP client for the model, speaking the OpenAI protocol (today through the
//! LiteLLM proxy). The turn id is sent as an idempotency
//! key. Unavailability becomes a 503 with Retry-After; a request the model
//! rejects (a bad parameter, an unknown model) is passed back as it came.

use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{StatusCode, Url};
use serde::Serialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::error::GatewayError;

const TARGET: &str = "litellm";
const RETRY_AFTER_SECONDS: u64 = 2;

/// The text of one chat message: what the guardrails scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub role: String,
    pub content: String,
}

/// The caller's original OpenAI request, for the OpenAI compatible route.
/// Every parameter is forwarded unchanged; only redacted messages are
/// rewritten.
#[derive(Clone, Debug)]
pub struct Passthrough {
    /// Every request field except model and messages.
    pub params: Map<String, Value>,
    pub messages: Vec<Value>,
}

#[derive(Clone, Debug)]
pub struct LlmClient {
    http: reqwest::Client,
    /// For streamed replies: no limit on the whole reply, only on each read,
    /// so a long generation is not cut off while it is still flowing.
    stream_http: reqwest::Client,
    chat_url: Url,
    embeddings_url: Url,
}

impl LlmClient {
    pub fn new(base_url: &str, api_key: &str, timeout: Duration) -> Result<Self, String> {
        let mut headers = HeaderMap::new();
        if !api_key.is_empty() {
            let mut authorization = HeaderValue::from_str(&format!("Bearer {api_key}"))
                .map_err(|_| "GATEWAY_LITELLM_API_KEY is not a valid header value")?;
            authorization.set_sensitive(true);
            headers.insert(AUTHORIZATION, authorization);
        }
        let http = super::http_client()
            .default_headers(headers.clone())
            .timeout(timeout)
            .build()
            .map_err(|e| e.to_string())?;
        let stream_http = super::http_client()
            .default_headers(headers)
            .connect_timeout(timeout)
            .read_timeout(timeout)
            .build()
            .map_err(|e| e.to_string())?;
        // Appended to the base URL's path, so a base URL with a path prefix
        // works as it does with the Python gateway.
        let endpoint = |path: &[&str]| {
            let mut url = Url::parse(base_url).map_err(|e| format!("{base_url}: {e}"))?;
            url.path_segments_mut()
                .map_err(|()| format!("{base_url} cannot be a base URL"))?
                .pop_if_empty()
                .extend(path);
            Ok::<_, String>(url)
        };
        Ok(Self {
            http,
            stream_http,
            chat_url: endpoint(&["v1", "chat", "completions"])?,
            embeddings_url: endpoint(&["v1", "embeddings"])?,
        })
    }

    /// Send a chat completions request body and return the OpenAI shaped
    /// response.
    pub async fn chat_completion(
        &self,
        body: &Value,
        turn_id: Uuid,
    ) -> Result<Value, GatewayError> {
        let response = self.send(&self.http, &self.chat_url, body, turn_id).await?;
        response
            .json()
            .await
            .map_err(|e| unavailable(format!("litellm transport error: {e}")))
    }

    /// Send an embeddings request body and return the OpenAI shaped response.
    pub async fn embeddings(&self, body: &Value, turn_id: Uuid) -> Result<Value, GatewayError> {
        let response = self
            .send(&self.http, &self.embeddings_url, body, turn_id)
            .await?;
        response
            .json()
            .await
            .map_err(|e| unavailable(format!("litellm transport error: {e}")))
    }

    /// Send a streaming chat completions request and return the response
    /// once the model has started answering. Its body is the server sent
    /// events stream.
    pub async fn chat_completion_stream(
        &self,
        body: &Value,
        turn_id: Uuid,
    ) -> Result<reqwest::Response, GatewayError> {
        let response = self
            .send(&self.stream_http, &self.chat_url, body, turn_id)
            .await?;
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !content_type.starts_with("text/event-stream") {
            return Err(unavailable(format!(
                "litellm answered a streaming request with {content_type:?}, not an event stream"
            )));
        }
        Ok(response)
    }

    /// POST the body and check the status: a rejection is passed back as it
    /// came, any other failure is an outage.
    async fn send(
        &self,
        http: &reqwest::Client,
        url: &Url,
        body: &Value,
        turn_id: Uuid,
    ) -> Result<reqwest::Response, GatewayError> {
        let response = http
            .post(url.clone())
            .header("x-idempotency-key", turn_id.to_string())
            .json(body)
            .send()
            .await
            .map_err(|e| unavailable(format!("litellm transport error: {e}")))?;
        let status = response.status();
        if is_rejection(status) {
            let text = response.text().await.unwrap_or_default();
            let body = serde_json::from_str(&text).unwrap_or_else(
                |_| json!({ "error": { "message": text, "type": "invalid_request_error" } }),
            );
            return Err(GatewayError::UpstreamRejected {
                status: status.as_u16(),
                body,
            });
        }
        if !status.is_success() {
            return Err(unavailable(format!("litellm returned {}", status.as_u16())));
        }
        Ok(response)
    }
}

fn unavailable(message: String) -> GatewayError {
    GatewayError::UpstreamUnavailable {
        target: TARGET,
        message,
        retry_after_seconds: RETRY_AFTER_SECONDS,
    }
}

/// Whether the model rejected the request itself. 401 and 403 mean the
/// gateway's own provider credentials are wrong, and 408 is a timeout: those
/// are outages, not the caller's mistake.
fn is_rejection(status: StatusCode) -> bool {
    status.is_client_error()
        && !matches!(
            status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::REQUEST_TIMEOUT
        )
}

/// The text of an OpenAI message: its content when that is a string, its text
/// parts joined by newlines when it is a list of parts, and "" otherwise (an
/// assistant message with only tool calls).
pub fn message_text(message: &Value) -> String {
    match message.get("content") {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter(|part| part.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// A copy of an OpenAI message with its text replaced. For a list of parts,
/// the text parts become one part holding `text`, and other parts (images,
/// audio) are kept.
pub fn with_message_text(message: &Value, text: &str) -> Value {
    let mut copy = message.clone();
    let Some(object) = copy.as_object_mut() else {
        return copy;
    };
    let content = match object.get("content") {
        Some(Value::Array(parts)) => {
            let mut kept = vec![json!({ "type": "text", "text": text })];
            kept.extend(
                parts
                    .iter()
                    .filter(|part| part.get("type").and_then(Value::as_str) != Some("text"))
                    .cloned(),
            );
            Value::Array(kept)
        }
        _ => Value::String(text.to_owned()),
    };
    object.insert("content".into(), content);
    copy
}

/// How many choices a completion has.
pub fn choice_count(completion: &Value) -> usize {
    completion
        .get("choices")
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

/// The assistant text of one choice of an OpenAI shaped completion, or ""
/// when it has none.
pub fn completion_text(completion: &Value, choice: usize) -> &str {
    completion
        .pointer(&format!("/choices/{choice}/message/content"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// A copy of `completion` with one choice's message text replaced.
pub fn with_completion_text(completion: &Value, choice: usize, text: &str) -> Value {
    let mut copy = completion.clone();
    if let Some(Value::Object(choice)) = copy.pointer_mut(&format!("/choices/{choice}")) {
        let message = choice
            .entry("message")
            .or_insert_with(|| Value::Object(Map::new()));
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
    fn completion_text_reads_a_choice() {
        let c = json!({"choices": [
            {"message": {"role": "assistant", "content": "hi"}},
            {"message": {"role": "assistant", "content": "there"}}
        ]});
        assert_eq!(completion_text(&c, 0), "hi");
        assert_eq!(completion_text(&c, 1), "there");
        assert_eq!(completion_text(&c, 2), "");
        assert_eq!(choice_count(&c), 2);
        assert_eq!(completion_text(&json!({}), 0), "");
        assert_eq!(choice_count(&json!({})), 0);
    }

    #[test]
    fn replacing_a_choice_keeps_everything_else() {
        let c = json!({"id": "x", "choices": [{"index": 0, "message": {"role": "assistant", "content": "SSN 1"}}, {"index": 1}]});
        let r = with_completion_text(&c, 0, "[REDACTED]");
        assert_eq!(completion_text(&r, 0), "[REDACTED]");
        assert_eq!(r["id"], "x");
        assert_eq!(r["choices"][0]["message"]["role"], "assistant");
        assert_eq!(r["choices"][1], json!({"index": 1}));
        assert_eq!(completion_text(&c, 0), "SSN 1", "the original is unchanged");
    }

    #[test]
    fn message_text_reads_strings_and_text_parts() {
        assert_eq!(
            message_text(&json!({"role": "user", "content": "hi"})),
            "hi"
        );
        let parts = json!({"role": "user", "content": [
            {"type": "text", "text": "look at"},
            {"type": "image_url", "image_url": {"url": "https://x/y.png"}},
            {"type": "text", "text": "this"}
        ]});
        assert_eq!(message_text(&parts), "look at\nthis");
        let tool_calls_only = json!({"role": "assistant", "content": null, "tool_calls": []});
        assert_eq!(message_text(&tool_calls_only), "");
    }

    #[test]
    fn replacing_message_text_keeps_other_parts_and_fields() {
        let parts = json!({"role": "user", "name": "n", "content": [
            {"type": "text", "text": "SSN 1"},
            {"type": "image_url", "image_url": {"url": "u"}}
        ]});
        assert_eq!(
            with_message_text(&parts, "[REDACTED]"),
            json!({"role": "user", "name": "n", "content": [
                {"type": "text", "text": "[REDACTED]"},
                {"type": "image_url", "image_url": {"url": "u"}}
            ]})
        );
        let plain = json!({"role": "tool", "tool_call_id": "c1", "content": "SSN 1"});
        assert_eq!(
            with_message_text(&plain, "[REDACTED]"),
            json!({"role": "tool", "tool_call_id": "c1", "content": "[REDACTED]"})
        );
    }

    #[test]
    fn only_the_callers_mistakes_count_as_rejections() {
        assert!(is_rejection(StatusCode::BAD_REQUEST));
        assert!(is_rejection(StatusCode::NOT_FOUND));
        assert!(is_rejection(StatusCode::TOO_MANY_REQUESTS));
        assert!(!is_rejection(StatusCode::UNAUTHORIZED));
        assert!(!is_rejection(StatusCode::REQUEST_TIMEOUT));
        assert!(!is_rejection(StatusCode::BAD_GATEWAY));
    }
}
