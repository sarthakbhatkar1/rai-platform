//! Routes whose model generates no text: embeddings, moderations, and rerank.
//! The text is scanned, redacted where a guardrail says so, and sent to the
//! model, and the reply (vectors, categories, scores) needs no scan.
//!
//! What matters on these routes is what leaves for the provider, so the scan
//! always finishes before the model sees anything, whatever the tenant's
//! execution mode. By default only the PII guardrail runs
//! ([`TenantPolicy::non_generative_scan`]).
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

use crate::circuit_breaker::CircuitBreaker;
use crate::clients::guardrail::{ScanRequest, Verdict};
use crate::clients::llm::{Endpoint, Message};
use crate::error::GatewayError;
use crate::orchestrator::{
    Dependencies, GuardrailGate, Outcome, TurnRequest, VanllmMeta, record_verdict, through_breaker,
    turn_started,
};
use crate::policy::{Direction, ExecutionMode, TenantPolicy};
use crate::rate_limiter::estimated_tokens;
use crate::usage::{Usage, UsageMeter};

/// The most inputs in one request, as OpenAI allows for embeddings.
const MAX_INPUTS: usize = 2048;
/// The largest single text. Far beyond what any such model takes, and it keeps
/// every text small enough for a scan call: one over the guardrail's gRPC
/// message limit could not be scanned, and a fail open tenant would let it
/// through unscanned.
const MAX_TEXT_BYTES: usize = 1024 * 1024;
/// A scan call holds at most this many texts...
const SCAN_BATCH_TEXTS: usize = 8;
/// ...and this many bytes, unless a single text is all it holds.
const SCAN_BATCH_BYTES: usize = MAX_TEXT_BYTES;
/// How many blocked inputs an error message names.
const BLOCKED_INPUTS_SHOWN: usize = 10;
/// OpenAI's default, named so a key's model allowlist and prices can apply to
/// a request that leaves the model out.
const DEFAULT_MODERATION_MODEL: &str = "omni-moderation-latest";

/// The form the caller gave the input in, which the model must get back.
#[derive(Clone, Debug, PartialEq)]
enum InputShape {
    /// `"input": "text"`.
    One,
    /// `"input": ["text", ...]`.
    Many,
    /// `"input": [1, 2]` or `"input": [[1, 2], [3]]`, forwarded as it came.
    Tokens(Value),
    /// Moderations' `"input": [{"type": "text", "text": "..."}, ...]`. Images
    /// are forwarded unscanned, as in chat. `origins` gives the item each text
    /// came from.
    Parts {
        items: Vec<Value>,
        origins: Vec<usize>,
    },
    /// Rerank's `query` (the first text) and `documents`, each a string or an
    /// object of strings, every one of which may be ranked on and so is
    /// scanned. `origins` gives the document each later text came from.
    Rerank {
        documents: Vec<Value>,
        origins: Vec<usize>,
    },
}

/// A request to one of these routes, apart from its texts, which are carried
/// as the messages of the turn.
#[derive(Clone, Debug)]
pub struct NonGenerativeRequest {
    pub endpoint: Endpoint,
    pub model: String,
    /// Tokens the input should come to, for rate limits and for usage when
    /// the model reports none.
    pub estimated_tokens: u64,
    shape: InputShape,
    /// Every other request field, forwarded unchanged.
    params: Map<String, Value>,
}

fn invalid(message: impl Into<String>) -> GatewayError {
    GatewayError::InvalidRequest {
        message: message.into(),
    }
}

impl NonGenerativeRequest {
    /// Validate a request body. Returns the request and its texts, of which
    /// there are none when the input is token ids.
    pub fn parse(
        endpoint: Endpoint,
        mut params: Map<String, Value>,
    ) -> Result<(Self, Vec<String>), GatewayError> {
        let model = match (endpoint, params.remove("model")) {
            (_, Some(Value::String(model))) if !model.is_empty() => model,
            (Endpoint::Moderations, None | Some(Value::Null)) => {
                DEFAULT_MODERATION_MODEL.to_owned()
            }
            _ => return Err(invalid("model is required")),
        };
        let (shape, texts, token_count) = match endpoint {
            Endpoint::Embeddings => {
                parse_embedding_input(params.remove("input").unwrap_or(Value::Null))?
            }
            Endpoint::Moderations => {
                parse_moderation_input(params.remove("input").unwrap_or(Value::Null))?
            }
            Endpoint::Rerank => parse_rerank_input(
                params.remove("query").unwrap_or(Value::Null),
                params.remove("documents").unwrap_or(Value::Null),
            )?,
        };
        if let Some(text) = texts.iter().find(|text| text.len() > MAX_TEXT_BYTES) {
            return Err(invalid(format!(
                "every text must be at most {MAX_TEXT_BYTES} bytes; one is {} bytes",
                text.len()
            )));
        }
        let estimated_tokens = match shape {
            InputShape::Tokens(_) => token_count,
            _ => estimated_tokens(texts.iter().map(String::as_str)),
        };
        let request = Self {
            endpoint,
            model,
            estimated_tokens,
            shape,
            params,
        };
        Ok((request, texts))
    }

    /// Refuse token ids when the tenant's policy would scan the text.
    pub fn check_scannable(&self, policy: &TenantPolicy) -> Result<(), GatewayError> {
        if matches!(self.shape, InputShape::Tokens(_)) && !policy.non_generative_scan().0.is_empty()
        {
            return Err(invalid(
                "input given as token ids cannot be scanned by guardrails, so this tenant's \
                 policy requires text. Send strings instead (in LangChain's OpenAIEmbeddings, \
                 set check_embedding_ctx_length=False).",
            ));
        }
        Ok(())
    }

    /// The message for a blocked request: which inputs, so an ingestion job
    /// can find them, and never what they held.
    fn blocked_message(&self, texts: &[usize]) -> String {
        const BLOCKED: &str = "The request was blocked by guardrail policy";
        let list = |kind: &str, mut items: Vec<usize>| {
            items.dedup();
            let shown = items
                .iter()
                .take(BLOCKED_INPUTS_SHOWN)
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            match items.len().checked_sub(BLOCKED_INPUTS_SHOWN) {
                None | Some(0) => format!("{kind} {shown}"),
                Some(more) => format!("{kind} {shown}, and {more} more"),
            }
        };
        if texts.is_empty() {
            return format!("{BLOCKED}.");
        }
        match &self.shape {
            InputShape::Parts { origins, .. } => {
                let items = texts.iter().filter_map(|i| origins.get(*i).copied());
                format!("{BLOCKED}: {}.", list("inputs", items.collect()))
            }
            InputShape::Rerank { origins, .. } => {
                let documents: Vec<usize> = texts
                    .iter()
                    .filter_map(|i| origins.get(i.checked_sub(1)?).copied())
                    .collect();
                let mut named = Vec::new();
                if texts.first() == Some(&0) {
                    named.push("the query".to_owned());
                }
                if !documents.is_empty() {
                    named.push(list("documents", documents));
                }
                format!("{BLOCKED}: {}.", named.join(" and "))
            }
            _ => format!("{BLOCKED}: {}.", list("inputs", texts.to_vec())),
        }
    }

    /// The body for the model, in the shape the caller sent, with every
    /// redacted text replaced.
    fn upstream_body(self, texts: Vec<Message>, mut redactions: BTreeMap<usize, String>) -> Value {
        let mut texts = texts.into_iter().enumerate().map(|(index, message)| {
            Value::String(redactions.remove(&index).unwrap_or(message.content))
        });
        let mut body = self.params;
        body.insert("model".into(), Value::String(self.model));
        match self.shape {
            InputShape::One => {
                body.insert("input".into(), texts.next().unwrap_or(Value::Null));
            }
            InputShape::Many => {
                body.insert("input".into(), Value::Array(texts.collect()));
            }
            InputShape::Tokens(ids) => {
                body.insert("input".into(), ids);
            }
            InputShape::Parts { items, .. } => {
                let items = items
                    .into_iter()
                    .map(|mut item| {
                        if is_text_part(&item) {
                            item["text"] = texts.next().unwrap_or(Value::Null);
                        }
                        item
                    })
                    .collect();
                body.insert("input".into(), Value::Array(items));
            }
            InputShape::Rerank { documents, .. } => {
                body.insert("query".into(), texts.next().unwrap_or(Value::Null));
                let documents = documents
                    .into_iter()
                    .map(|document| match document {
                        Value::Object(mut fields) => {
                            for value in fields.values_mut() {
                                *value = texts.next().unwrap_or(Value::Null);
                            }
                            Value::Object(fields)
                        }
                        _ => texts.next().unwrap_or(Value::Null),
                    })
                    .collect();
                body.insert("documents".into(), Value::Array(documents));
            }
        }
        Value::Object(body)
    }
}

/// The tokens the model reported using, if it did. Zero on text that is not
/// empty means a provider that does not count them, and an estimate is better
/// than charging nothing against a budget.
fn reported_usage(endpoint: Endpoint, reply: &Value) -> Option<Usage> {
    let usage = match endpoint {
        Endpoint::Rerank => [
            "/meta/tokens/input_tokens",
            "/meta/billed_units/input_tokens",
        ]
        .iter()
        .find_map(|path| reply.pointer(path)?.as_u64())
        .map(|tokens| Usage {
            prompt_tokens: tokens,
            completion_tokens: 0,
            estimated: false,
        }),
        _ => None,
    };
    usage
        .or_else(|| reply.get("usage").and_then(Usage::reported_input))
        .filter(|usage| usage.prompt_tokens > 0)
}

/// Read an embeddings input: its shape, its texts, and how many token ids it
/// holds.
fn parse_embedding_input(input: Value) -> Result<(InputShape, Vec<String>, u64), GatewayError> {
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
    check_input_count(items.len())?;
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
    let texts = all_strings(items).ok_or_else(|| invalid(EXPECTED))?;
    Ok((InputShape::Many, texts, 0))
}

/// Read a moderations input: a string, a list of strings, or a list of parts.
fn parse_moderation_input(input: Value) -> Result<(InputShape, Vec<String>, u64), GatewayError> {
    const EXPECTED: &str = "input must be a string, a list of strings, or a list of text and \
                            image parts, and must not be empty";
    let items = match input {
        Value::String(text) => return Ok((InputShape::One, vec![text], 0)),
        Value::Array(items) if !items.is_empty() => items,
        _ => return Err(invalid(EXPECTED)),
    };
    check_input_count(items.len())?;
    if items.iter().all(Value::is_string) {
        let texts = all_strings(items).ok_or_else(|| invalid(EXPECTED))?;
        return Ok((InputShape::Many, texts, 0));
    }
    let (mut texts, mut origins) = (Vec::new(), Vec::new());
    for (index, item) in items.iter().enumerate() {
        if is_text_part(item) {
            texts.push(item["text"].as_str().unwrap_or_default().to_owned());
            origins.push(index);
        } else if item.get("type").and_then(Value::as_str) != Some("image_url") {
            return Err(invalid(EXPECTED));
        }
    }
    Ok((InputShape::Parts { items, origins }, texts, 0))
}

/// Read a rerank request's query and documents.
fn parse_rerank_input(
    query: Value,
    documents: Value,
) -> Result<(InputShape, Vec<String>, u64), GatewayError> {
    const EXPECTED: &str = "documents must be a non-empty list of strings, or of objects whose \
                            values are all strings";
    let Value::String(query) = query else {
        return Err(invalid("query must be a string"));
    };
    let documents = match documents {
        Value::Array(documents) if !documents.is_empty() => documents,
        _ => return Err(invalid(EXPECTED)),
    };
    check_input_count(documents.len())?;
    let mut texts = vec![query];
    let mut origins = Vec::new();
    for (index, document) in documents.iter().enumerate() {
        match document {
            Value::String(text) => {
                texts.push(text.clone());
                origins.push(index);
            }
            Value::Object(fields) => {
                for value in fields.values() {
                    let text = value.as_str().ok_or_else(|| invalid(EXPECTED))?;
                    texts.push(text.to_owned());
                    origins.push(index);
                }
            }
            _ => return Err(invalid(EXPECTED)),
        }
    }
    Ok((InputShape::Rerank { documents, origins }, texts, 0))
}

pub(crate) fn check_input_count(count: usize) -> Result<(), GatewayError> {
    if count > MAX_INPUTS {
        return Err(invalid(format!(
            "a request must hold at most {MAX_INPUTS} inputs; it holds {count}"
        )));
    }
    Ok(())
}

fn all_strings(items: Vec<Value>) -> Option<Vec<String>> {
    items
        .into_iter()
        .map(|item| match item {
            Value::String(text) => Some(text),
            _ => None,
        })
        .collect()
}

fn is_text_part(item: &Value) -> bool {
    item.get("type").and_then(Value::as_str) == Some("text")
        && item.get("text").is_some_and(Value::is_string)
}

pub(crate) fn is_token_ids(items: &[Value]) -> bool {
    !items.is_empty() && items.iter().all(Value::is_u64)
}

/// What a request to one of these routes came to.
#[derive(Debug)]
pub enum NonGenerativeResult {
    /// The model's reply, as it came.
    Answered(Value),
    /// A guardrail blocked the request; the model was not called.
    Blocked { message: String },
}

#[derive(Debug)]
pub struct NonGenerativeReply {
    pub meta: VanllmMeta,
    pub result: NonGenerativeResult,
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
    /// Text index to its redacted text.
    redactions: BTreeMap<usize, String>,
    /// Indexes of the texts a guardrail blocked, in order.
    blocked: Vec<usize>,
}

impl Scan {
    /// Merge the outcomes of the scan calls, each with the index of its first
    /// text. A call's verdict covers everything in it, so the overall verdict
    /// holds even where a failed call names no text.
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

/// Scan every text with the guardrails the policy names for these routes.
async fn scan(deps: &Dependencies, turn: &TurnRequest, policy: &TenantPolicy) -> Scan {
    let (guardrail_ids, parameters) = policy.non_generative_scan();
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
        .buffered(deps.non_generative_scan_concurrency)
        .collect()
        .await;
    let latency_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let scan = Scan::merge(outcomes, latency_ms);
    // One verdict for the request, however many calls it took.
    record_verdict(&turn.tenant_id, Direction::Input, scan.verdict);
    scan
}

/// Each endpoint has its own breaker: they are often different providers from
/// chat and from each other, so one being down must not stop the rest.
fn breaker(deps: &Dependencies, endpoint: Endpoint) -> &CircuitBreaker {
    match endpoint {
        Endpoint::Embeddings => &deps.embedding_breaker,
        Endpoint::Moderations => &deps.moderation_breaker,
        Endpoint::Rerank => &deps.rerank_breaker,
    }
}

/// Scan the input and, unless it is blocked, call the model with redacted
/// texts replaced.
pub async fn execute(
    deps: &Arc<Dependencies>,
    mut turn: TurnRequest,
    request: NonGenerativeRequest,
    policy: &TenantPolicy,
) -> Result<NonGenerativeReply, GatewayError> {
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
        tracing::info!(turn_id = %turn.turn_id, "non_generative_blocked_on_input");
        return Ok(NonGenerativeReply {
            meta: meta(true),
            result: NonGenerativeResult::Blocked {
                message: request.blocked_message(&scan.blocked),
            },
        });
    }
    let meta = meta(false);
    let (endpoint, estimate) = (request.endpoint, request.estimated_tokens);
    // The body takes over the texts: a batch can be many megabytes, and usage
    // needs only the estimate from here on.
    let texts = std::mem::take(&mut turn.messages);
    let body = request.upstream_body(texts, scan.redactions);
    let turn = Arc::new(turn);
    let meter = UsageMeter::start_with_estimate(&deps.usage, &turn, estimate);
    let call = deps.llm.non_generative(endpoint, &body, turn.turn_id);
    match through_breaker(breaker(deps, endpoint), call).await {
        Ok(reply) => {
            meter.settle(reported_usage(endpoint, &reply), 0);
            Ok(NonGenerativeReply {
                meta,
                result: NonGenerativeResult::Answered(reply),
            })
        }
        Err(error) => {
            meter.cancel();
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::clients::guardrail::SegmentResult;

    fn parse_as(
        endpoint: Endpoint,
        body: Value,
    ) -> Result<(NonGenerativeRequest, Vec<String>), GatewayError> {
        let Value::Object(params) = body else {
            panic!("not an object");
        };
        NonGenerativeRequest::parse(endpoint, params)
    }

    fn parse(body: Value) -> Result<(NonGenerativeRequest, Vec<String>), GatewayError> {
        parse_as(Endpoint::Embeddings, body)
    }

    fn message(content: &str) -> Message {
        Message {
            role: "input".into(),
            content: content.into(),
        }
    }

    /// The body for the model, with `redactions` replacing some texts.
    fn body_for(endpoint: Endpoint, request: Value, redactions: &[(usize, &str)]) -> Value {
        let (request, texts) = parse_as(endpoint, request).unwrap();
        let texts = texts.iter().map(|t| message(t)).collect();
        let redactions = redactions
            .iter()
            .map(|(i, text)| (*i, (*text).to_owned()))
            .collect();
        request.upstream_body(texts, redactions)
    }

    #[test]
    fn every_embedding_input_form_is_read() {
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
    fn bad_embedding_requests_are_refused() {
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

        let too_many = vec!["a"; MAX_INPUTS + 1];
        let body = json!({"model": "m", "query": "q", "documents": too_many});
        assert!(parse_as(Endpoint::Rerank, body).is_err());
        let too_long = "a".repeat(MAX_TEXT_BYTES + 1);
        let body = json!({"model": "m", "query": too_long, "documents": ["d"]});
        assert!(parse_as(Endpoint::Rerank, body).is_err());
    }

    #[test]
    fn a_moderation_without_a_model_names_the_default() {
        let (request, _) = parse_as(Endpoint::Moderations, json!({"input": "x"})).unwrap();
        assert_eq!(request.model, DEFAULT_MODERATION_MODEL);
        let (request, _) =
            parse_as(Endpoint::Moderations, json!({"model": "m", "input": "x"})).unwrap();
        assert_eq!(request.model, "m");
        // Only moderations have a default.
        assert!(parse(json!({"input": "x"})).is_err());
        assert!(parse_as(Endpoint::Rerank, json!({"query": "q", "documents": ["d"]})).is_err());
    }

    #[test]
    fn moderation_parts_scan_their_text_and_keep_their_images() {
        let image = json!({"type": "image_url", "image_url": {"url": "u"}});
        let request = json!({"input": [
            image,
            {"type": "text", "text": "first"},
            {"type": "text", "text": "SSN"}
        ]});
        let (_, texts) = parse_as(Endpoint::Moderations, request.clone()).unwrap();
        assert_eq!(texts, ["first", "SSN"]);
        assert_eq!(
            body_for(Endpoint::Moderations, request, &[(1, "[REDACTED]")]),
            json!({"model": DEFAULT_MODERATION_MODEL, "input": [
                image,
                {"type": "text", "text": "first"},
                {"type": "text", "text": "[REDACTED]"}
            ]})
        );
    }

    #[test]
    fn bad_moderation_requests_are_refused_rather_than_forwarded_unscanned() {
        for body in [
            json!({}),
            json!({"input": []}),
            json!({"input": 1}),
            json!({"input": [1, 2]}),
            json!({"input": ["a", 1]}),
            json!({"model": 1, "input": "x"}),
            // A part of a kind the scan does not know could hold anything.
            json!({"input": [{"type": "audio", "audio": "x"}]}),
            json!({"input": [{"type": "text"}]}),
            json!({"input": [{"type": "text", "text": 1}]}),
        ] {
            assert!(
                parse_as(Endpoint::Moderations, body.clone()).is_err(),
                "{body}"
            );
        }
    }

    #[test]
    fn rerank_scans_the_query_and_every_field_of_every_document() {
        let request = json!({
            "model": "m",
            "query": "the query",
            "top_n": 2,
            "documents": ["plain", {"author": "SSN", "text": "body"}, "last"]
        });
        let (parsed, texts) = parse_as(Endpoint::Rerank, request.clone()).unwrap();
        assert_eq!(texts, ["the query", "plain", "SSN", "body", "last"]);
        assert_eq!(parsed.estimated_tokens, 6);
        assert_eq!(
            body_for(
                Endpoint::Rerank,
                request,
                &[(0, "[Q]"), (2, "[A]"), (4, "[L]")]
            ),
            json!({
                "model": "m",
                "query": "[Q]",
                "top_n": 2,
                "documents": ["plain", {"author": "[A]", "text": "body"}, "[L]"]
            })
        );
    }

    #[test]
    fn bad_rerank_requests_are_refused_rather_than_forwarded_unscanned() {
        for body in [
            json!({"model": "m", "documents": ["d"]}),
            json!({"model": "m", "query": 1, "documents": ["d"]}),
            json!({"model": "m", "query": "q"}),
            json!({"model": "m", "query": "q", "documents": []}),
            json!({"model": "m", "query": "q", "documents": "d"}),
            json!({"model": "m", "query": "q", "documents": [1]}),
            json!({"model": "m", "query": "q", "documents": [{"text": "a", "n": 1}]}),
            json!({"model": "m", "query": "q", "documents": [{"nested": {"text": "a"}}]}),
        ] {
            assert!(parse_as(Endpoint::Rerank, body.clone()).is_err(), "{body}");
        }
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
        assert_eq!(
            body_for(
                Endpoint::Embeddings,
                json!({
                    "model": "m",
                    "input": ["a", "SSN"],
                    "encoding_format": "base64",
                    "dimensions": 8
                }),
                &[(1, "[REDACTED]")]
            ),
            json!({
                "model": "m",
                "input": ["a", "[REDACTED]"],
                "encoding_format": "base64",
                "dimensions": 8
            })
        );
        assert_eq!(
            body_for(
                Endpoint::Embeddings,
                json!({"model": "m", "input": "SSN"}),
                &[(0, "[REDACTED]")]
            ),
            json!({"model": "m", "input": "[REDACTED]"})
        );
        assert_eq!(
            body_for(
                Endpoint::Embeddings,
                json!({"model": "m", "input": [[1, 2], [3]]}),
                &[]
            ),
            json!({"model": "m", "input": [[1, 2], [3]]})
        );
    }

    #[test]
    fn blocked_messages_name_inputs_up_to_a_limit() {
        let (request, _) = parse(json!({"model": "m", "input": "x"})).unwrap();
        assert_eq!(
            request.blocked_message(&[]),
            "The request was blocked by guardrail policy."
        );
        assert_eq!(
            request.blocked_message(&[3, 17]),
            "The request was blocked by guardrail policy: inputs 3, 17."
        );
        let many: Vec<usize> = (0..12).collect();
        assert_eq!(
            request.blocked_message(&many),
            "The request was blocked by guardrail policy: \
             inputs 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, and 2 more."
        );
    }

    #[test]
    fn blocked_rerank_messages_name_the_query_and_the_documents() {
        let (request, _) = parse_as(
            Endpoint::Rerank,
            json!({"model": "m", "query": "q", "documents": ["a", {"x": "b", "y": "c"}, "d"]}),
        )
        .unwrap();
        assert_eq!(
            request.blocked_message(&[0]),
            "The request was blocked by guardrail policy: the query."
        );
        // Texts 2 and 3 are two fields of one document, which is named once.
        assert_eq!(
            request.blocked_message(&[2, 3, 4]),
            "The request was blocked by guardrail policy: documents 1, 2."
        );
        assert_eq!(
            request.blocked_message(&[0, 1]),
            "The request was blocked by guardrail policy: the query and documents 0."
        );
    }

    #[test]
    fn blocked_part_messages_name_the_item() {
        let (request, _) = parse_as(
            Endpoint::Moderations,
            json!({"input": [
                {"type": "image_url", "image_url": {"url": "u"}},
                {"type": "text", "text": "x"}
            ]}),
        )
        .unwrap();
        assert_eq!(
            request.blocked_message(&[0]),
            "The request was blocked by guardrail policy: inputs 1."
        );
    }

    #[test]
    fn usage_is_read_where_each_endpoint_reports_it() {
        let usage =
            |endpoint, reply: Value| reported_usage(endpoint, &reply).map(|u| u.prompt_tokens);
        let openai = json!({"usage": {"prompt_tokens": 5, "total_tokens": 5}});
        assert_eq!(usage(Endpoint::Embeddings, openai.clone()), Some(5));
        assert_eq!(usage(Endpoint::Rerank, openai), Some(5));

        let cohere = json!({"meta": {"tokens": {"input_tokens": 9}}});
        assert_eq!(usage(Endpoint::Rerank, cohere.clone()), Some(9));
        assert_eq!(usage(Endpoint::Embeddings, cohere), None);
        let billed = json!({"meta": {"billed_units": {"input_tokens": 4, "search_units": 1}}});
        assert_eq!(usage(Endpoint::Rerank, billed), Some(4));

        // Search units are not tokens, and a count of zero counts nothing.
        let units = json!({"meta": {"billed_units": {"search_units": 1}}});
        assert_eq!(usage(Endpoint::Rerank, units), None);
        let zero = json!({"meta": {"tokens": {"input_tokens": 0}}});
        assert_eq!(usage(Endpoint::Rerank, zero), None);
        assert_eq!(usage(Endpoint::Moderations, json!({"results": []})), None);
    }
}
