//! OpenAI compatible embeddings: the text is scanned, redacted where a
//! guardrail says so, and sent to the model.
//!
//! Embedding sends text to the provider and on into a vector store, so what
//! matters is what leaves, and the scan always finishes before the model sees
//! anything, whatever the tenant's execution mode. By default only the PII
//! guardrail runs ([`TenantPolicy::embedding_scan`]). The reply is a list of
//! numbers, so there is no output to scan.
//!
//! Ingestion sends large batches, so a batch is scanned in several small calls
//! rather than one: the guardrail runs a call's texts together, and in one
//! large call the last would wait in its queue until the scanner timeout, and
//! then count as blocked.
//!
//! Text given as token ids cannot be scanned: only the provider's tokenizer
//! can read it. It is refused when any guardrail would run, because accepting
//! it would be a way around them.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;
use std::time::Instant;

use futures::StreamExt;
use futures::stream;
use serde_json::{Map, Value};

use crate::clients::guardrail::{ScanRequest, Verdict};
use crate::clients::llm::Message;
use crate::error::GatewayError;
use crate::orchestrator::{
    Dependencies, GuardrailGate, Outcome, TurnRequest, VanllmMeta, record_verdict, through_breaker,
    turn_started,
};
use crate::policy::{Direction, ExecutionMode, TenantPolicy};
use crate::rate_limiter::estimated_tokens;
use crate::usage::{Usage, UsageMeter};

/// The most inputs in one request, as OpenAI allows.
const MAX_INPUTS: usize = 2048;
/// The largest single text. Far beyond what any embedding model takes, and it
/// keeps every text small enough for a scan call: one over the guardrail's gRPC
/// message limit could not be scanned, and a fail open tenant would let it
/// through unscanned.
const MAX_TEXT_BYTES: usize = 1024 * 1024;
/// A scan call holds at most this many texts...
const SCAN_BATCH_TEXTS: usize = 8;
/// ...and this many bytes, unless a single text is all it holds.
const SCAN_BATCH_BYTES: usize = MAX_TEXT_BYTES;
/// How many blocked inputs an error message names.
const BLOCKED_INPUTS_SHOWN: usize = 10;

/// The form the caller gave the input in, which the model must get back.
#[derive(Clone, Debug, PartialEq)]
enum InputShape {
    /// `"input": "text"`.
    One,
    /// `"input": ["text", ...]`.
    Many,
    /// `"input": [1, 2]` or `"input": [[1, 2], [3]]`, forwarded as it came.
    Tokens(Value),
}

/// An embeddings request, apart from its texts, which are carried as the
/// messages of the turn.
#[derive(Clone, Debug)]
pub struct EmbeddingRequest {
    pub model: String,
    /// Tokens the input should come to, for rate limits and for usage when
    /// the model reports none.
    pub estimated_tokens: u64,
    shape: InputShape,
    /// Every request field except model and input, forwarded unchanged.
    params: Map<String, Value>,
}

fn invalid(message: impl Into<String>) -> GatewayError {
    GatewayError::InvalidRequest {
        message: message.into(),
    }
}

impl EmbeddingRequest {
    /// Validate a request body. Returns the request and its texts, of which
    /// there are none when the input is token ids.
    pub fn parse(mut params: Map<String, Value>) -> Result<(Self, Vec<String>), GatewayError> {
        let model = match params.remove("model") {
            Some(Value::String(model)) if !model.is_empty() => model,
            _ => return Err(invalid("model is required")),
        };
        let input = params.remove("input").unwrap_or(Value::Null);
        let (shape, texts, token_count) = parse_input(input)?;
        if let Some(text) = texts.iter().find(|text| text.len() > MAX_TEXT_BYTES) {
            return Err(invalid(format!(
                "every input must be at most {MAX_TEXT_BYTES} bytes; one is {} bytes",
                text.len()
            )));
        }
        let estimated_tokens = match shape {
            InputShape::Tokens(_) => token_count,
            _ => estimated_tokens(texts.iter().map(String::as_str)),
        };
        let request = Self {
            model,
            estimated_tokens,
            shape,
            params,
        };
        Ok((request, texts))
    }

    /// Refuse token ids when the tenant's policy would scan the text.
    pub fn check_scannable(&self, policy: &TenantPolicy) -> Result<(), GatewayError> {
        if matches!(self.shape, InputShape::Tokens(_)) && !policy.embedding_scan().0.is_empty() {
            return Err(invalid(
                "input given as token ids cannot be scanned by guardrails, so this tenant's \
                 policy requires text. Send strings instead (in LangChain's OpenAIEmbeddings, \
                 set check_embedding_ctx_length=False).",
            ));
        }
        Ok(())
    }
}

/// Read the input: its shape, its texts, and how many token ids it holds.
fn parse_input(input: Value) -> Result<(InputShape, Vec<String>, u64), GatewayError> {
    const EXPECTED: &str = "input must be a string, a list of strings, or token ids (a list of \
                            integers, or a list of lists of integers), and must not be empty";
    let items = match input {
        Value::String(text) => return Ok((InputShape::One, vec![text], 0)),
        Value::Array(items) if !items.is_empty() => items,
        _ => return Err(invalid(EXPECTED)),
    };
    let is_token_list = |value: &Value| value.as_array().is_some_and(|ids| is_token_ids(ids));
    if is_token_ids(&items) {
        let count = items.len() as u64;
        return Ok((InputShape::Tokens(Value::Array(items)), Vec::new(), count));
    }
    if items.len() > MAX_INPUTS {
        return Err(invalid(format!(
            "input must hold at most {MAX_INPUTS} items; it holds {}",
            items.len()
        )));
    }
    if items.iter().all(is_token_list) {
        let count = items
            .iter()
            .filter_map(Value::as_array)
            .map(Vec::len)
            .sum::<usize>();
        return Ok((
            InputShape::Tokens(Value::Array(items)),
            Vec::new(),
            count as u64,
        ));
    }
    let texts = items
        .into_iter()
        .map(|item| match item {
            Value::String(text) => Ok(text),
            _ => Err(invalid(EXPECTED)),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((InputShape::Many, texts, 0))
}

fn is_token_ids(items: &[Value]) -> bool {
    !items.is_empty() && items.iter().all(Value::is_u64)
}

/// What an embeddings request came to.
#[derive(Debug)]
pub enum EmbeddingResult {
    /// The model's reply, as it came.
    Embedded(Value),
    /// A guardrail blocked the request; the model was not called. `inputs`
    /// are the indexes of the blocked inputs, when the scan got that far (a
    /// guardrail that could not be reached blocks without naming any).
    Blocked { inputs: Vec<usize> },
}

#[derive(Debug)]
pub struct EmbeddingReply {
    pub meta: VanllmMeta,
    pub result: EmbeddingResult,
}

/// The message for a blocked request: which inputs, so an ingestion job can
/// find them, and never what they held.
pub fn blocked_message(inputs: &[usize]) -> String {
    if inputs.is_empty() {
        return "The request was blocked by guardrail policy.".into();
    }
    let shown = inputs
        .iter()
        .take(BLOCKED_INPUTS_SHOWN)
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    match inputs.len().checked_sub(BLOCKED_INPUTS_SHOWN) {
        None | Some(0) => format!("The request was blocked by guardrail policy: inputs {shown}."),
        Some(more) => {
            format!("The request was blocked by guardrail policy: inputs {shown}, and {more} more.")
        }
    }
}

/// Split the texts into the ranges scanned by one call each.
fn scan_batches(messages: &[Message]) -> Vec<Range<usize>> {
    let mut batches = Vec::new();
    let mut start = 0;
    let mut bytes = 0;
    for (index, message) in messages.iter().enumerate() {
        let full =
            index - start >= SCAN_BATCH_TEXTS || bytes + message.content.len() > SCAN_BATCH_BYTES;
        if full && index > start {
            batches.push(start..index);
            start = index;
            bytes = 0;
        }
        bytes += message.content.len();
    }
    if start < messages.len() {
        batches.push(start..messages.len());
    }
    batches
}

/// What scanning a whole request came to.
#[derive(Debug)]
struct Scan {
    verdict: Verdict,
    triggered_rules: Vec<String>,
    latency_ms: i64,
    /// Input index to its redacted text.
    redactions: BTreeMap<usize, String>,
    /// Indexes of the inputs a guardrail blocked.
    blocked: Vec<usize>,
}

impl Scan {
    /// Merge the outcomes of the scan calls, each with the index of its first
    /// input. A call's verdict covers everything in it, so the overall verdict
    /// holds even where a failed call names no input.
    fn merge(outcomes: Vec<(usize, Outcome)>, latency_ms: i64) -> Self {
        let mut scan = Self {
            verdict: Verdict::Pass,
            triggered_rules: Vec::new(),
            latency_ms,
            redactions: BTreeMap::new(),
            blocked: Vec::new(),
        };
        for (start, outcome) in outcomes {
            scan.verdict = scan.verdict.max(outcome.verdict);
            scan.triggered_rules.extend(outcome.triggered_rules);
            if let Some(text) = outcome.redacted_content {
                scan.redactions.insert(start, text);
            }
            if outcome.content_blocked {
                scan.blocked.push(start);
            }
            for (offset, segment) in outcome.extra_results.into_iter().enumerate() {
                let index = start + 1 + offset;
                if segment.verdict == Some(Verdict::Block) {
                    scan.blocked.push(index);
                }
                if let Some(text) = segment.redacted_content {
                    scan.redactions.insert(index, text);
                }
            }
        }
        scan.triggered_rules.sort();
        scan.triggered_rules.dedup();
        scan
    }
}

/// Scan every text with the guardrails the policy names for embeddings.
async fn scan(deps: &Dependencies, turn: &TurnRequest, policy: &TenantPolicy) -> Scan {
    let (guardrail_ids, parameters) = policy.embedding_scan();
    if guardrail_ids.is_empty() {
        return Scan::merge(Vec::new(), 0);
    }
    let started = Instant::now();
    let gate = GuardrailGate::new(deps, policy.fail_mode);
    let calls = scan_batches(&turn.messages).into_iter().map(|batch| {
        let start = batch.start;
        let mut texts = turn.messages[batch].iter().map(|m| m.content.clone());
        let content = texts.next().unwrap_or_default();
        let request = ScanRequest {
            turn_id: turn.turn_id,
            tenant_id: &turn.tenant_id,
            conversation_id: turn.conversation_id,
            guardrail_ids: guardrail_ids.clone(),
            content,
            direction: Direction::Input,
            parameters: parameters.clone(),
            extra_contents: texts.collect(),
        };
        let gate = &gate;
        async move { (start, gate.scan_unrecorded(request).await) }
    });
    let outcomes = stream::iter(calls)
        .buffered(deps.embedding_scan_concurrency)
        .collect()
        .await;
    let latency_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let scan = Scan::merge(outcomes, latency_ms);
    // One verdict for the request, however many calls it took.
    record_verdict(&turn.tenant_id, Direction::Input, scan.verdict);
    scan
}

/// Scan the input and, unless it is blocked, call the model with redacted
/// texts replaced.
pub async fn execute(
    deps: &Arc<Dependencies>,
    mut turn: TurnRequest,
    request: EmbeddingRequest,
    policy: &TenantPolicy,
) -> Result<EmbeddingReply, GatewayError> {
    let mode = ExecutionMode::Sequential;
    turn_started(&turn, mode);
    let scan = scan(deps, &turn, policy).await;
    let meta = |blocked| VanllmMeta {
        turn_id: turn.turn_id,
        blocked,
        input_verdict: scan.verdict,
        output_verdict: None,
        triggered_rules: scan.triggered_rules.clone(),
        execution_mode: mode.as_str(),
        scan_latency_ms: scan.latency_ms,
    };
    if scan.verdict == Verdict::Block {
        tracing::info!(turn_id = %turn.turn_id, "embedding_blocked_on_input");
        return Ok(EmbeddingReply {
            meta: meta(true),
            result: EmbeddingResult::Blocked {
                inputs: scan.blocked.clone(),
            },
        });
    }
    let meta = meta(false);
    // The body takes over the texts: a batch can be many megabytes, and usage
    // needs only the estimate from here on.
    let texts = std::mem::take(&mut turn.messages);
    let body = upstream_body(
        request.params,
        &request.shape,
        &request.model,
        texts,
        scan.redactions,
    );
    let turn = Arc::new(turn);
    let meter = UsageMeter::start_with_estimate(&deps.usage, &turn, request.estimated_tokens);
    let call = deps.llm.embeddings(&body, turn.turn_id);
    match through_breaker(&deps.embedding_breaker, call).await {
        Ok(embeddings) => {
            let reported = embeddings.get("usage").and_then(Usage::reported_input);
            meter.settle(reported, 0);
            Ok(EmbeddingReply {
                meta,
                result: EmbeddingResult::Embedded(embeddings),
            })
        }
        Err(error) => {
            meter.cancel();
            Err(error)
        }
    }
}

/// The embeddings body for the model, in the shape the caller sent, with every
/// redacted text replaced.
fn upstream_body(
    params: Map<String, Value>,
    shape: &InputShape,
    model: &str,
    texts: Vec<Message>,
    mut redactions: BTreeMap<usize, String>,
) -> Value {
    let mut texts = texts.into_iter().enumerate().map(|(index, message)| {
        Value::String(redactions.remove(&index).unwrap_or(message.content))
    });
    let input = match shape {
        InputShape::One => texts.next().unwrap_or(Value::Null),
        InputShape::Many => Value::Array(texts.collect()),
        InputShape::Tokens(ids) => ids.clone(),
    };
    let mut body = params;
    body.insert("model".into(), Value::String(model.to_owned()));
    body.insert("input".into(), input);
    Value::Object(body)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::clients::guardrail::SegmentResult;

    fn parse(body: Value) -> Result<(EmbeddingRequest, Vec<String>), GatewayError> {
        let Value::Object(params) = body else {
            panic!("not an object");
        };
        EmbeddingRequest::parse(params)
    }

    fn message(content: &str) -> Message {
        Message {
            role: "input".into(),
            content: content.into(),
        }
    }

    #[test]
    fn every_input_form_is_read() {
        let (request, texts) = parse(json!({"model": "m", "input": "hello there!"})).unwrap();
        assert_eq!(request.shape, InputShape::One);
        assert_eq!(texts, ["hello there!"]);
        assert_eq!(request.estimated_tokens, 3);

        let (request, texts) = parse(json!({"model": "m", "input": ["a", "b"]})).unwrap();
        assert_eq!(request.shape, InputShape::Many);
        assert_eq!(texts, ["a", "b"]);

        let (request, texts) = parse(json!({"model": "m", "input": [1, 2, 3]})).unwrap();
        assert!(matches!(request.shape, InputShape::Tokens(_)));
        assert!(texts.is_empty());
        assert_eq!(request.estimated_tokens, 3);

        let (request, texts) = parse(json!({"model": "m", "input": [[1, 2], [3]]})).unwrap();
        assert!(matches!(request.shape, InputShape::Tokens(_)));
        assert!(texts.is_empty());
        assert_eq!(request.estimated_tokens, 3);
    }

    #[test]
    fn bad_requests_are_refused() {
        for body in [
            json!({"input": "x"}),
            json!({"model": "", "input": "x"}),
            json!({"model": "m"}),
            json!({"model": "m", "input": null}),
            json!({"model": "m", "input": 1}),
            json!({"model": "m", "input": []}),
            json!({"model": "m", "input": ["a", 1]}),
            json!({"model": "m", "input": [[1], "a"]}),
            json!({"model": "m", "input": [[]]}),
            json!({"model": "m", "input": [-1]}),
            json!({"model": "m", "input": [{"text": "a"}]}),
        ] {
            assert!(parse(body.clone()).is_err(), "{body}");
        }
    }

    #[test]
    fn oversized_requests_are_refused() {
        let too_many = vec!["a"; MAX_INPUTS + 1];
        assert!(parse(json!({"model": "m", "input": too_many})).is_err());
        let enough = vec!["a"; MAX_INPUTS];
        assert!(parse(json!({"model": "m", "input": enough})).is_ok());

        let too_long = "a".repeat(MAX_TEXT_BYTES + 1);
        assert!(parse(json!({"model": "m", "input": too_long})).is_err());
        let too_long = "a".repeat(MAX_TEXT_BYTES + 1);
        assert!(parse(json!({"model": "m", "input": ["ok", too_long]})).is_err());
        let long_enough = "a".repeat(MAX_TEXT_BYTES);
        assert!(parse(json!({"model": "m", "input": long_enough})).is_ok());
    }

    #[test]
    fn batches_cover_every_text_once_within_the_limits() {
        assert!(scan_batches(&[]).is_empty());
        let one = [message("a")];
        assert_eq!(scan_batches(&one).first(), Some(&(0..1)));
        assert_eq!(scan_batches(&one).len(), 1);

        let many: Vec<Message> = (0..SCAN_BATCH_TEXTS * 2 + 1)
            .map(|_| message("a"))
            .collect();
        assert_eq!(
            scan_batches(&many),
            [
                0..SCAN_BATCH_TEXTS,
                SCAN_BATCH_TEXTS..SCAN_BATCH_TEXTS * 2,
                SCAN_BATCH_TEXTS * 2..SCAN_BATCH_TEXTS * 2 + 1
            ]
        );

        // Bytes close a batch too; a text at the limit is a batch of its own.
        let big = "a".repeat(SCAN_BATCH_BYTES);
        let mixed = [message("a"), message(&big), message("b"), message("c")];
        assert_eq!(scan_batches(&mixed), [0..1, 1..2, 2..4]);
        let half = "a".repeat(SCAN_BATCH_BYTES / 2 + 1);
        let halves = [message(&half), message(&half)];
        assert_eq!(scan_batches(&halves), [0..1, 1..2]);
    }

    #[test]
    fn merging_maps_each_result_back_to_its_input() {
        let first = Outcome {
            verdict: Verdict::Redact,
            triggered_rules: vec!["PII".into()],
            extra_results: vec![SegmentResult {
                verdict: Some(Verdict::Redact),
                triggered_rules: vec!["PII".into()],
                redacted_content: Some("one".into()),
            }],
            ..Outcome::default()
        };
        let second = Outcome {
            verdict: Verdict::Block,
            content_blocked: true,
            redacted_content: Some("two".into()),
            triggered_rules: vec!["JAILBREAK".into(), "PII".into()],
            extra_results: vec![SegmentResult {
                verdict: Some(Verdict::Pass),
                ..SegmentResult::default()
            }],
            ..Outcome::default()
        };
        let scan = Scan::merge(vec![(0, first), (2, second)], 7);
        assert_eq!(scan.verdict, Verdict::Block);
        assert_eq!(scan.triggered_rules, ["JAILBREAK", "PII"]);
        assert_eq!(scan.latency_ms, 7);
        assert_eq!(scan.blocked, [2]);
        assert_eq!(scan.redactions[&1], "one");
        assert_eq!(scan.redactions[&2], "two");
        assert_eq!(scan.redactions.len(), 2);
    }

    #[test]
    fn a_failed_scan_call_blocks_without_naming_inputs() {
        let failed = Outcome {
            verdict: Verdict::Block,
            triggered_rules: vec!["GUARDRAIL_UNAVAILABLE_FAIL_CLOSED".into()],
            ..Outcome::default()
        };
        let scan = Scan::merge(vec![(0, failed)], 0);
        assert_eq!(scan.verdict, Verdict::Block);
        assert!(scan.blocked.is_empty());
    }

    #[test]
    fn the_model_gets_the_callers_shape_with_redactions_applied() {
        let params = |value: Value| value.as_object().unwrap().clone();
        let redactions = BTreeMap::from([(1, "[REDACTED]".to_owned())]);
        let body = upstream_body(
            params(json!({"encoding_format": "base64", "dimensions": 8})),
            &InputShape::Many,
            "m",
            vec![message("a"), message("SSN")],
            redactions,
        );
        assert_eq!(
            body,
            json!({
                "model": "m",
                "input": ["a", "[REDACTED]"],
                "encoding_format": "base64",
                "dimensions": 8
            })
        );

        let redactions = BTreeMap::from([(0, "[REDACTED]".to_owned())]);
        let body = upstream_body(
            Map::new(),
            &InputShape::One,
            "m",
            vec![message("SSN")],
            redactions,
        );
        assert_eq!(body, json!({"model": "m", "input": "[REDACTED]"}));

        let body = upstream_body(
            Map::new(),
            &InputShape::Tokens(json!([[1, 2], [3]])),
            "m",
            Vec::new(),
            BTreeMap::new(),
        );
        assert_eq!(body, json!({"model": "m", "input": [[1, 2], [3]]}));
    }

    #[test]
    fn blocked_messages_name_inputs_up_to_a_limit() {
        assert_eq!(
            blocked_message(&[]),
            "The request was blocked by guardrail policy."
        );
        assert_eq!(
            blocked_message(&[3, 17]),
            "The request was blocked by guardrail policy: inputs 3, 17."
        );
        let many: Vec<usize> = (0..12).collect();
        assert_eq!(
            blocked_message(&many),
            "The request was blocked by guardrail policy: \
             inputs 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, and 2 more."
        );
    }
}
