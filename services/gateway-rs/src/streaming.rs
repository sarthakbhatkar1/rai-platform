//! Streamed replies with windowed output scanning.
//!
//! The model's server sent events are parsed, and each choice's text is held
//! back and released in windows. The first window is small
//! ([`StreamSettings::first_window_chars`]), so the first text arrives soon,
//! and each after it doubles, up to [`StreamSettings::window_chars`]. A
//! window ends at a sentence or word boundary, so a token such as an email
//! address or an SSN is not split between two windows. Each window is
//! scanned together with the end of the text already released
//! ([`StreamSettings::context_chars`]), so something spanning a boundary is
//! still seen whole. Then the window is released (redacted where a guardrail
//! redacted it), or the stream stops with an OpenAI style error event, which
//! OpenAI SDKs raise as an exception.
//!
//! Text already released cannot be recalled: a block found late in a reply
//! stops the stream part way. Everything else in the events (roles, tool
//! calls, finish reasons) is passed on in order. Tool call arguments are not
//! scanned yet (ADR 005). Logprobs are dropped when text is being scanned:
//! they spell out the model's tokens, ahead of the scan.
//!
//! Legacy completions stream the same way, with each choice's text in `text`
//! rather than `delta.content`.
//!
//! The model is always asked for its usage at the end of the stream, and the
//! stream's usage is recorded when it ends (estimated from the text if the
//! model sent none, or the stream was cut short). The caller only gets the
//! usage event if they asked for it with `stream_options.include_usage`.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Bytes;
use futures::StreamExt;
use futures::stream::BoxStream;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use crate::clients::guardrail::Verdict;
use crate::clients::llm::Generation;
use crate::orchestrator::{
    Dependencies, GuardrailGate, Outcome, StreamSettings, TurnRequest, UpstreamStream,
    record_verdict,
};
use crate::policy::{Direction, TenantPolicy};
use crate::usage::{Usage, UsageMeter};

/// Splits a server sent events byte stream into events.
#[derive(Default)]
pub(crate) struct SseParser {
    buffer: Vec<u8>,
}

/// One event: its bytes as received, blank line included, and its data.
pub(crate) struct RawEvent {
    pub raw: Bytes,
    pub data: Option<String>,
}

impl SseParser {
    /// Add bytes and return the data of every event they completed. Events
    /// may arrive split anywhere, even inside a UTF-8 character.
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Vec<String> {
        self.push_raw(bytes)
            .into_iter()
            .filter_map(|e| e.data)
            .collect()
    }

    /// Add bytes and return every event they completed, as received.
    pub(crate) fn push_raw(&mut self, bytes: &[u8]) -> Vec<RawEvent> {
        self.buffer.extend_from_slice(bytes);
        let mut events = Vec::new();
        while let Some((end, separator)) = event_end(&self.buffer) {
            let raw: Vec<u8> = self.buffer.drain(..end + separator).collect();
            let data = event_data(&raw[..end]);
            events.push(RawEvent {
                raw: Bytes::from(raw),
                data,
            });
        }
        events
    }

    /// The last event, when the stream ended without a blank line after it.
    pub(crate) fn finish(&mut self) -> Option<String> {
        self.finish_raw().and_then(|e| e.data)
    }

    /// The last event as received, when the stream ended without a blank
    /// line after it.
    pub(crate) fn finish_raw(&mut self) -> Option<RawEvent> {
        let rest = std::mem::take(&mut self.buffer);
        if rest.iter().all(u8::is_ascii_whitespace) {
            return None;
        }
        let data = event_data(&rest);
        Some(RawEvent {
            raw: Bytes::from(rest),
            data,
        })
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
/// whitespace there.
///
/// Without a boundary there, a word runs past the window (an email address,
/// a URL). Splitting it would release its first half before the guardrail
/// sees it whole, so the cut moves to the whitespace after it, waiting for
/// more text if need be, up to `max_window` characters; only a single word
/// longer than that is cut, at `max_window`.
fn cut_point(pending: &str, window: usize, max_window: usize) -> Option<usize> {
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
    if let Some(cut) = sentence.or(space) {
        return Some(cut);
    }
    let max_end = pending.char_indices().nth(max_window).map(|(i, _)| i);
    let after = &pending[end..max_end.unwrap_or(pending.len())];
    if let Some((i, c)) = after.char_indices().find(|(_, c)| c.is_whitespace()) {
        return Some(end + i + c.len_utf8());
    }
    match max_end {
        Some(max_end) => Some(max_end),
        None if pending.chars().count() >= max_window => Some(pending.len()),
        None => None,
    }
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

fn upstream_failed(message: &str) -> Bytes {
    error_event(
        "upstream_unavailable",
        &format!("the model's stream failed: {message}"),
        "api_error",
    )
}

/// The number of characters of text in a chunk's choices.
fn text_chars(chunk: &Map<String, Value>) -> usize {
    chunk
        .get("choices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| {
            c.get("delta")
                .and_then(|delta| delta.get("content"))
                .or_else(|| c.get("text"))?
                .as_str()
        })
        .map(|text| text.chars().count())
        .sum()
}

/// Relay the model's event stream to the caller, scanning its text in
/// windows. Nothing is held back when the policy has no output guardrails.
pub(crate) fn relay(
    deps: Arc<Dependencies>,
    request: Arc<TurnRequest>,
    policy: Arc<TenantPolicy>,
    upstream: UpstreamStream,
) -> BoxStream<'static, Bytes> {
    // A task does the work and hands events over a small channel. When the
    // caller disconnects the channel closes, the task stops at its next
    // send, and dropping the upstream response closes the model's stream.
    let (sender, receiver) = mpsc::channel(16);
    let UpstreamStream { response, meter } = upstream;
    if policy.enabled_output_ids().is_empty() {
        let passthrough = Passthrough {
            sender,
            wants_usage: request.wants_stream_usage(),
            usage: None,
            completion_chars: 0,
        };
        tokio::spawn(passthrough.run(response, meter));
    } else {
        let settings = deps.stream;
        let relay = Relay {
            wants_usage: request.wants_stream_usage(),
            generation: request.generation(),
            deps,
            request,
            policy,
            settings,
            sender,
            choices: BTreeMap::new(),
            template: None,
            output: Outcome::default(),
            scanned: false,
            usage: None,
            completion_chars: 0,
        };
        tokio::spawn(relay.run(response, meter));
    }
    futures::stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|bytes| (bytes, receiver))
    })
    .boxed()
}

/// Passes the model's events on as they come, except the usage event when
/// the caller did not ask for it, noting the usage on the way.
struct Passthrough {
    sender: mpsc::Sender<Bytes>,
    wants_usage: bool,
    usage: Option<Usage>,
    completion_chars: usize,
}

impl Passthrough {
    async fn run(mut self, response: reqwest::Response, meter: UsageMeter) {
        let _ = self.pump(response).await;
        meter.settle(self.usage, self.completion_chars);
    }

    async fn pump(&mut self, response: reqwest::Response) -> Result<(), Stop> {
        let mut parser = SseParser::default();
        let mut body = response.bytes_stream();
        while let Some(bytes) = body.next().await {
            let bytes = match bytes {
                Ok(bytes) => bytes,
                Err(error) => {
                    let _ = self.sender.send(upstream_failed(&error.to_string())).await;
                    return Err(Stop::Upstream(error.to_string()));
                }
            };
            for event in parser.push_raw(&bytes) {
                self.forward(event).await?;
            }
        }
        if let Some(event) = parser.finish_raw() {
            self.forward(event).await?;
        }
        Ok(())
    }

    async fn forward(&mut self, event: RawEvent) -> Result<(), Stop> {
        let chunk = event
            .data
            .as_deref()
            .and_then(|data| serde_json::from_str::<Value>(data).ok());
        if let Some(Value::Object(mut chunk)) = chunk {
            self.completion_chars += text_chars(&chunk);
            let usage = chunk.get("usage").filter(|u| !u.is_null()).cloned();
            if let Some(usage) = usage {
                self.usage = Usage::reported(&usage);
                if !self.wants_usage {
                    chunk.remove("usage");
                    let has_choices = chunk
                        .get("choices")
                        .and_then(Value::as_array)
                        .is_some_and(|c| !c.is_empty());
                    if has_choices {
                        return self.send(event_bytes(chunk)).await;
                    }
                    return Ok(());
                }
            }
        }
        self.send(event.raw).await
    }

    async fn send(&self, bytes: Bytes) -> Result<(), Stop> {
        self.sender.send(bytes).await.map_err(|_| Stop::Gone)
    }
}

fn event_bytes(chunk: Map<String, Value>) -> Bytes {
    event(&Value::Object(chunk))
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

/// One choice's text: what is not released yet, the end of what was, and
/// the size of its next window (0 before its first).
#[derive(Default)]
struct ChoiceText {
    pending: String,
    released_tail: String,
    next_window: usize,
}

struct Relay {
    wants_usage: bool,
    /// Where each choice's text is in the events.
    generation: Generation,
    /// The usage the model reported, if it did.
    usage: Option<Usage>,
    /// Characters of text the model sent, for an estimate without usage.
    completion_chars: usize,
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
    async fn run(mut self, upstream: reqwest::Response, meter: UsageMeter) {
        let stopped = self.pump(upstream).await;
        meter.settle(self.usage, self.completion_chars);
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
                let _ = self.sender.send(upstream_failed(&message)).await;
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
            choice.remove("logprobs");
            let text = match self.generation {
                Generation::Chat => choice
                    .get_mut("delta")
                    .and_then(Value::as_object_mut)
                    .and_then(|d| d.remove("content")),
                Generation::Text => choice.remove("text"),
            };
            if let Some(Value::String(text)) = text {
                self.completion_chars += text.chars().count();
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
                .is_some_and(|d| !d.is_empty());
            // A role or tool call goes out before the text it precedes; a
            // finish reason after the last of the text.
            if rest && !finished {
                self.send_choice(&meta, Value::Object(choice.clone()))
                    .await?;
            }
            self.release(index, finished).await?;
            if finished {
                if self.generation == Generation::Text {
                    choice.insert("text".into(), json!(""));
                }
                self.send_choice(&meta, Value::Object(choice)).await?;
            }
        }
        if let Some(usage) = usage {
            self.usage = Usage::reported(&usage);
            if !self.wants_usage {
                return Ok(());
            }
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
            let (first, full) = (self.settings.first_window_chars, self.settings.window_chars);
            let size = if choice.next_window == 0 {
                first
            } else {
                choice.next_window
            };
            let cut = if all {
                if choice.pending.is_empty() {
                    return Ok(());
                }
                choice.pending.len()
            } else {
                match cut_point(&choice.pending, size, full) {
                    Some(cut) => cut,
                    None => return Ok(()),
                }
            };
            choice.next_window = (size * 2).min(full);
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
        let choice = match self.generation {
            Generation::Chat => {
                json!({ "index": index, "delta": { "content": text }, "finish_reason": null })
            }
            Generation::Text => json!({ "index": index, "text": text, "finish_reason": null }),
        };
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
    fn raw_events_keep_their_bytes_and_comments() {
        let mut parser = SseParser::default();
        let events = parser.push_raw(b"data: {\"a\":1}\n\n: note\r\n\r\ndata: [DO");
        assert_eq!(events.len(), 2);
        assert_eq!(&events[0].raw[..], b"data: {\"a\":1}\n\n");
        assert_eq!(events[0].data.as_deref(), Some("{\"a\":1}"));
        assert_eq!(&events[1].raw[..], b": note\r\n\r\n");
        assert_eq!(events[1].data, None);
        let last = parser.finish_raw().unwrap();
        assert_eq!(&last.raw[..], b"data: [DO");
        assert!(parser.finish_raw().is_none());
    }

    #[test]
    fn a_last_event_without_a_blank_line_is_kept() {
        let mut parser = SseParser::default();
        assert!(parser.push(b"data: {\"a\":1}").is_empty());
        assert_eq!(parser.finish().as_deref(), Some("{\"a\":1}"));
    }

    #[test]
    fn windows_wait_until_full() {
        assert_eq!(cut_point("short text", 20, 20), None);
    }

    #[test]
    fn windows_end_at_a_sentence_then_a_space() {
        let text = "Hello there. Three four five six";
        let cut = cut_point(text, 20, 20).unwrap();
        assert_eq!(&text[..cut], "Hello there. ");
        // A sentence end in the first half would make tiny windows; the last
        // space wins instead.
        let text = "One two. Three four five six";
        let cut = cut_point(text, 20, 20).unwrap();
        assert_eq!(&text[..cut], "One two. Three four ");
        let text = "aaaa bbbb cccc ddddd eeee";
        let cut = cut_point(text, 20, 20).unwrap();
        assert_eq!(&text[..cut], "aaaa bbbb cccc ");
    }

    #[test]
    fn a_token_is_not_split_between_windows() {
        let text = "My number is 123-45-6789 and more";
        let cut = cut_point(text, 20, 20).unwrap();
        assert_eq!(&text[..cut], "My number is ");
    }

    #[test]
    fn a_word_running_past_a_small_window_is_kept_whole() {
        // No boundary in the window's second half: the address runs past it.
        let text = "Mail a.very.long.name@example-company.com today";
        let cut = cut_point(text, 24, 256).unwrap();
        assert_eq!(&text[..cut], "Mail a.very.long.name@example-company.com ");
        // Until the word ends, wait for more text rather than split it.
        assert_eq!(cut_point("Mail a.very.long.name@exam", 24, 256), None);
    }

    #[test]
    fn only_a_word_longer_than_the_largest_window_is_split() {
        let text = "x".repeat(300);
        assert_eq!(cut_point(&text, 24, 256), Some(256));
        assert_eq!(cut_point(&"x".repeat(256), 24, 256), Some(256));
        assert_eq!(cut_point(&"x".repeat(255), 24, 256), None);
    }

    #[test]
    fn a_long_word_is_cut_at_the_window() {
        let text = "x".repeat(30);
        assert_eq!(cut_point(&text, 20, 20), Some(20));
        let text = "é".repeat(30);
        assert_eq!(cut_point(&text, 20, 20), Some(40));
    }

    #[test]
    fn tail_counts_characters() {
        assert_eq!(tail("abcdef", 3), "def");
        assert_eq!(tail("ab", 5), "ab");
        assert_eq!(tail("ééé", 2), "éé");
    }
}
