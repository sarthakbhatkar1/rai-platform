//! Streamed replies with windowed output scanning.
//!
//! The model's server sent events are parsed, and each choice's text is held
//! back and released in windows. A window ends at a sentence or word
//! boundary near [`StreamSettings::window_chars`], so a token such as an
//! email address or an SSN is not split between two windows. Each window is
//! scanned together with the end of the text already released
//! ([`StreamSettings::context_chars`]), so something spanning a boundary is
//! still seen whole. Then the window is released (redacted where a guardrail
//! redacted it), or the stream stops with an OpenAI style error event, which
//! OpenAI SDKs raise as an exception.
//!
//! Text already released cannot be recalled: a block found late in a reply
//! stops the stream part way. Everything else in the events (roles, tool
//! calls, finish reasons, usage) is passed on in order. Tool call arguments
//! are not scanned yet (ADR 005).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Bytes;
use futures::StreamExt;
use futures::stream::BoxStream;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use crate::clients::guardrail::Verdict;
use crate::orchestrator::{
    Dependencies, GuardrailGate, Outcome, StreamSettings, TurnRequest, record_verdict,
};
use crate::policy::{Direction, TenantPolicy};

/// Splits a server sent events byte stream into the data of each event.
#[derive(Default)]
pub(crate) struct SseParser {
    buffer: Vec<u8>,
}

impl SseParser {
    /// Add bytes and return the data of every event they completed. Events
    /// may arrive split anywhere, even inside a UTF-8 character.
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Vec<String> {
        self.buffer.extend_from_slice(bytes);
        let mut events = Vec::new();
        while let Some((end, separator)) = event_end(&self.buffer) {
            let event: Vec<u8> = self.buffer.drain(..end + separator).take(end).collect();
            if let Some(data) = event_data(&event) {
                events.push(data);
            }
        }
        events
    }

    /// The last event, when the stream ended without a blank line after it.
    pub(crate) fn finish(&mut self) -> Option<String> {
        let rest = std::mem::take(&mut self.buffer);
        event_data(&rest)
    }
}

/// The end of the first complete event, and the length of the blank line
/// that ends it.
fn event_end(buffer: &[u8]) -> Option<(usize, usize)> {
    let find = |separator: &[u8]| {
        buffer
            .windows(separator.len())
            .position(|w| w == separator)
            .map(|i| (i, separator.len()))
    };
    match (find(b"\n\n"), find(b"\r\n\r\n")) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (a, b) => a.or(b),
    }
}

/// The joined `data:` lines of one event, if it has any.
fn event_data(event: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(event);
    let lines: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(|data| data.strip_prefix(' ').unwrap_or(data))
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// Where to cut the unreleased text for the next window, as a byte index, or
/// None to wait for more. Cuts within the first `window` characters: after
/// the last sentence end in their second half, else after the last
/// whitespace there, else (one very long word) at `window`.
fn cut_point(pending: &str, window: usize) -> Option<usize> {
    let mut indices = pending.char_indices().map(|(i, _)| i);
    let end = match indices.nth(window) {
        Some(end) => end,
        None if pending.chars().count() == window => pending.len(),
        None => return None,
    };
    let half = pending.char_indices().nth(window / 2).map_or(0, |(i, _)| i);
    let region = &pending[..end];
    let (mut sentence, mut space) = (None, None);
    let mut previous = ' ';
    for (i, c) in region.char_indices() {
        let after = i + c.len_utf8();
        if i >= half {
            if c == '\n' {
                sentence = Some(after);
            } else if c.is_whitespace() {
                space = Some(after);
                if matches!(previous, '.' | '!' | '?') {
                    sentence = Some(after);
                }
            }
        }
        previous = c;
    }
    Some(sentence.or(space).unwrap_or(end))
}

/// The last `chars` characters of `text`.
fn tail(text: &str, chars: usize) -> &str {
    let count = text.chars().count();
    let skip = count.saturating_sub(chars);
    let start = text.char_indices().nth(skip).map_or(text.len(), |(i, _)| i);
    &text[start..]
}

fn event(value: &Value) -> Bytes {
    Bytes::from(format!("data: {value}\n\n"))
}

fn error_event(code: &str, message: &str, kind: &str) -> Bytes {
    event(&json!({ "error": { "message": message, "type": kind, "param": null, "code": code } }))
}

/// Relay the model's event stream to the caller, scanning its text in
/// windows. Nothing is held back when the policy has no output guardrails.
pub(crate) fn relay(
    deps: Arc<Dependencies>,
    request: Arc<TurnRequest>,
    policy: Arc<TenantPolicy>,
    upstream: reqwest::Response,
) -> BoxStream<'static, Bytes> {
    if policy.enabled_output_ids().is_empty() {
        return upstream
            .bytes_stream()
            .map(|chunk| {
                chunk.unwrap_or_else(|e| {
                    error_event(
                        "upstream_unavailable",
                        &format!("the model's stream failed: {e}"),
                        "api_error",
                    )
                })
            })
            .boxed();
    }
    // A task does the work and hands events over a small channel. When the
    // caller disconnects the channel closes, the task stops at its next
    // send, and dropping the upstream response closes the model's stream.
    let (sender, receiver) = mpsc::channel(16);
    let settings = deps.stream;
    let relay = Relay {
        deps,
        request,
        policy,
        settings,
        sender,
        choices: BTreeMap::new(),
        template: None,
        output: Outcome::default(),
        scanned: false,
    };
    tokio::spawn(relay.run(upstream));
    futures::stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|bytes| (bytes, receiver))
    })
    .boxed()
}

/// Why relaying stopped early.
enum Stop {
    /// A window was blocked.
    Blocked,
    /// The model's stream failed or could not be read.
    Upstream(String),
    /// The model sent its own error event, already passed on.
    UpstreamError,
    /// The caller went away.
    Gone,
}

/// One choice's text: what is not released yet, and the end of what was.
#[derive(Default)]
struct ChoiceText {
    pending: String,
    released_tail: String,
}

struct Relay {
    deps: Arc<Dependencies>,
    request: Arc<TurnRequest>,
    policy: Arc<TenantPolicy>,
    settings: StreamSettings,
    sender: mpsc::Sender<Bytes>,
    choices: BTreeMap<u64, ChoiceText>,
    /// The first event's fields other than choices and usage (id, model,
    /// created), reused for the events carrying released text.
    template: Option<Map<String, Value>>,
    /// Every window's outcome combined, for the metric and the summary.
    output: Outcome,
    scanned: bool,
}

impl Relay {
    async fn run(mut self, upstream: reqwest::Response) {
        let stopped = self.pump(upstream).await;
        let tenant_id = self.request.tenant_id.clone();
        match stopped {
            Ok(()) => {
                if self.scanned {
                    record_verdict(&tenant_id, Direction::Output, self.output.verdict);
                }
            }
            Err(Stop::Blocked) => {
                record_verdict(&tenant_id, Direction::Output, Verdict::Block);
                tracing::info!(turn_id = %self.request.turn_id, "stream_blocked_on_output");
                let _ = self
                    .sender
                    .send(error_event(
                        "content_policy_violation",
                        "The response was blocked by guardrail policy.",
                        "invalid_request_error",
                    ))
                    .await;
            }
            Err(Stop::Upstream(message)) => {
                tracing::warn!(turn_id = %self.request.turn_id, error = message, "stream_upstream_failed");
                let _ = self
                    .sender
                    .send(error_event(
                        "upstream_unavailable",
                        &format!("the model's stream failed: {message}"),
                        "api_error",
                    ))
                    .await;
            }
            Err(Stop::UpstreamError | Stop::Gone) => {}
        }
    }

    async fn pump(&mut self, upstream: reqwest::Response) -> Result<(), Stop> {
        let mut parser = SseParser::default();
        let mut body = upstream.bytes_stream();
        while let Some(bytes) = body.next().await {
            let bytes = bytes.map_err(|e| Stop::Upstream(e.to_string()))?;
            for data in parser.push(&bytes) {
                if data.trim() == "[DONE]" {
                    return self.finish().await;
                }
                self.handle(&data).await?;
            }
        }
        if let Some(data) = parser.finish()
            && data.trim() != "[DONE]"
        {
            self.handle(&data).await?;
        }
        self.finish().await
    }

    async fn send(&self, bytes: Bytes) -> Result<(), Stop> {
        self.sender.send(bytes).await.map_err(|_| Stop::Gone)
    }

    /// One chunk from the model: hold back its text, release whatever windows
    /// are ready, and pass on everything else in order.
    async fn handle(&mut self, data: &str) -> Result<(), Stop> {
        let chunk: Value = serde_json::from_str(data)
            .map_err(|e| Stop::Upstream(format!("malformed stream event: {e}")))?;
        if chunk.get("error").is_some() {
            self.send(event(&chunk)).await?;
            return Err(Stop::UpstreamError);
        }
        let Value::Object(mut meta) = chunk else {
            return Err(Stop::Upstream("a stream event is not a JSON object".into()));
        };
        let choices = meta.remove("choices");
        let usage = meta.remove("usage").filter(|u| !u.is_null());
        if self.template.is_none() {
            self.template = Some(meta.clone());
        }
        for choice in choices
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Value::Object(mut choice) = choice.clone() else {
                continue;
            };
            let index = choice.get("index").and_then(Value::as_u64).unwrap_or(0);
            let delta = choice.get_mut("delta").and_then(Value::as_object_mut);
            let text = delta.and_then(|d| d.remove("content"));
            if let Some(Value::String(text)) = text {
                self.choices
                    .entry(index)
                    .or_default()
                    .pending
                    .push_str(&text);
            }
            let finished = choice.get("finish_reason").is_some_and(|f| !f.is_null());
            let rest = choice
                .get("delta")
                .and_then(Value::as_object)
                .is_some_and(|d| !d.is_empty())
                || choice.get("logprobs").is_some_and(|l| !l.is_null());
            // A role or tool call goes out before the text it precedes; a
            // finish reason after the last of the text.
            if rest && !finished {
                self.send_choice(&meta, Value::Object(choice.clone()))
                    .await?;
            }
            self.release(index, finished).await?;
            if finished {
                self.send_choice(&meta, Value::Object(choice)).await?;
            }
        }
        if let Some(usage) = usage {
            let mut chunk = meta;
            chunk.insert("choices".into(), json!([]));
            chunk.insert("usage".into(), usage);
            self.send(event(&Value::Object(chunk))).await?;
        }
        Ok(())
    }

    async fn send_choice(&self, meta: &Map<String, Value>, choice: Value) -> Result<(), Stop> {
        let mut chunk = meta.clone();
        chunk.insert("choices".into(), Value::Array(vec![choice]));
        self.send(event(&Value::Object(chunk))).await
    }

    /// Scan and send every window of a choice that is ready; with `all`, the
    /// rest of its text too.
    async fn release(&mut self, index: u64, all: bool) -> Result<(), Stop> {
        loop {
            let Some(choice) = self.choices.get_mut(&index) else {
                return Ok(());
            };
            let cut = if all {
                if choice.pending.is_empty() {
                    return Ok(());
                }
                choice.pending.len()
            } else {
                match cut_point(&choice.pending, self.settings.window_chars) {
                    Some(cut) => cut,
                    None => return Ok(()),
                }
            };
            let window: String = choice.pending.drain(..cut).collect();
            let context = choice.released_tail.clone();
            let released = self.scan_window(&context, window).await?;
            let choice = self.choices.entry(index).or_default();
            let joined = format!("{context}{released}");
            choice.released_tail = tail(&joined, self.settings.context_chars).to_owned();
            self.send_text(index, &released).await?;
        }
    }

    /// Scan one window with its context and return the text to release.
    async fn scan_window(&mut self, context: &str, window: String) -> Result<String, Stop> {
        let (deps, request, policy) =
            (self.deps.clone(), self.request.clone(), self.policy.clone());
        let gate = GuardrailGate::new(&deps, policy.fail_mode);
        let outcome = gate
            .scan_output_text(&request, &policy, format!("{context}{window}"))
            .await;
        self.combine(&outcome);
        match outcome.verdict {
            Verdict::Block => Err(Stop::Blocked),
            Verdict::Redact => match outcome.redacted_content {
                Some(redacted) => match redacted.strip_prefix(context) {
                    Some(released) => Ok(released.to_owned()),
                    // The redaction reached into the context, which was
                    // already released: redact this window on its own.
                    None => {
                        let alone = gate
                            .scan_output_text(&request, &policy, window.clone())
                            .await;
                        self.combine(&alone);
                        match alone.verdict {
                            Verdict::Block => Err(Stop::Blocked),
                            Verdict::Redact => Ok(alone.redacted_content.unwrap_or(window)),
                            _ => Ok(window),
                        }
                    }
                },
                None => Ok(window),
            },
            Verdict::Pass | Verdict::Flag => Ok(window),
        }
    }

    fn combine(&mut self, outcome: &Outcome) {
        self.scanned = true;
        self.output.verdict = self.output.verdict.max(outcome.verdict);
        self.output.latency_ms += outcome.latency_ms;
        for rule in &outcome.triggered_rules {
            if !self.output.triggered_rules.contains(rule) {
                self.output.triggered_rules.push(rule.clone());
            }
        }
    }

    async fn send_text(&self, index: u64, text: &str) -> Result<(), Stop> {
        if text.is_empty() {
            return Ok(());
        }
        let meta = self.template.clone().unwrap_or_default();
        let choice = json!({ "index": index, "delta": { "content": text }, "finish_reason": null });
        self.send_choice(&meta, choice).await
    }

    /// The model is done: release what is left, then a summary comment
    /// (ignored by SSE clients, useful for debugging) and `[DONE]`.
    async fn finish(&mut self) -> Result<(), Stop> {
        let open: Vec<u64> = self.choices.keys().copied().collect();
        for index in open {
            self.release(index, true).await?;
        }
        let summary = format!(
            ": vanllm output_verdict={} triggered_rules={} scan_latency_ms={}\n\n",
            self.output.verdict.as_str(),
            self.output.triggered_rules.join(","),
            self.output.latency_ms,
        );
        self.send(Bytes::from(summary)).await?;
        self.send(Bytes::from_static(b"data: [DONE]\n\n")).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_parsed_however_the_bytes_are_split() {
        let stream = "data: {\"a\":1}\n\ndata: {\"b\":\"é\"}\r\n\r\n: comment\n\ndata: [DONE]\n\n";
        let bytes = stream.as_bytes();
        for split in 1..bytes.len() {
            let mut parser = SseParser::default();
            let mut events = parser.push(&bytes[..split]);
            events.extend(parser.push(&bytes[split..]));
            assert_eq!(
                events,
                ["{\"a\":1}", "{\"b\":\"é\"}", "[DONE]"],
                "split at {split}"
            );
        }
    }

    #[test]
    fn a_last_event_without_a_blank_line_is_kept() {
        let mut parser = SseParser::default();
        assert!(parser.push(b"data: {\"a\":1}").is_empty());
        assert_eq!(parser.finish().as_deref(), Some("{\"a\":1}"));
    }

    #[test]
    fn windows_wait_until_full() {
        assert_eq!(cut_point("short text", 20), None);
    }

    #[test]
    fn windows_end_at_a_sentence_then_a_space() {
        let text = "Hello there. Three four five six";
        let cut = cut_point(text, 20).unwrap();
        assert_eq!(&text[..cut], "Hello there. ");
        // A sentence end in the first half would make tiny windows; the last
        // space wins instead.
        let text = "One two. Three four five six";
        let cut = cut_point(text, 20).unwrap();
        assert_eq!(&text[..cut], "One two. Three four ");
        let text = "aaaa bbbb cccc ddddd eeee";
        let cut = cut_point(text, 20).unwrap();
        assert_eq!(&text[..cut], "aaaa bbbb cccc ");
    }

    #[test]
    fn a_token_is_not_split_between_windows() {
        let text = "My number is 123-45-6789 and more";
        let cut = cut_point(text, 20).unwrap();
        assert_eq!(&text[..cut], "My number is ");
    }

    #[test]
    fn a_long_word_is_cut_at_the_window() {
        let text = "x".repeat(30);
        assert_eq!(cut_point(&text, 20), Some(20));
        let text = "é".repeat(30);
        assert_eq!(cut_point(&text, 20), Some(40));
    }

    #[test]
    fn tail_counts_characters() {
        assert_eq!(tail("abcdef", 3), "def");
        assert_eq!(tail("ab", 5), "ab");
        assert_eq!(tail("ééé", 2), "éé");
    }
}
