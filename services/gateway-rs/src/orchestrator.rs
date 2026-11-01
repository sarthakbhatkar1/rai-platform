//! Turn orchestration: the guardrail gate, the LLM invoker, the three
//! execution modes, and response assembly.
//!
//! - Sequential scans the input, then calls the model with any redactions
//!   applied, then scans the output. The model never sees content the input
//!   guardrails would block.
//! - Parallel starts the model call and the input scan together and aborts
//!   the model call if the input is blocked. The model receives the original
//!   input, so input redaction cannot apply (policy validation rejects
//!   redacting guardrails in this mode).
//! - Conditional runs the policy's stages in order. A stage's guardrails run
//!   together, and a stage may start the model call, which then gets the
//!   redactions of the stages before it.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use axum::body::Bytes;
use futures::stream::BoxStream;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::circuit_breaker::CircuitBreaker;
use crate::clients::guardrail::{GuardrailClient, ScanRequest, SegmentResult, Verdict};
use crate::clients::llm::{
    Generation, LlmClient, Message, ModelInput, Passthrough, PromptForm, choice_count,
    completion_text, with_completion_text, with_message_text,
};
use crate::error::GatewayError;
use crate::metrics::{GUARDRAIL_DEGRADED, VERDICTS};
use crate::policy::{Direction, ExecutionMode, FailMode, TenantPolicy};
use crate::usage::{Usage, UsageMeter, UsageRecorder};

/// One normalized conversation turn.
#[derive(Clone, Debug)]
pub struct TurnRequest {
    pub tenant_id: String,
    /// For correlating audit events; OpenAI requests may not have one.
    pub conversation_id: Option<Uuid>,
    pub turn_id: Uuid,
    /// The API key the turn was made with, for usage; None when management
    /// predates scoped keys.
    pub key_id: Option<Uuid>,
    /// The text of each message, as scanned.
    pub messages: Vec<Message>,
    pub model: String,
    /// The caller's original OpenAI request, when it came in on the OpenAI
    /// route; None sends just the model and messages, as the Python gateway.
    pub passthrough: Option<Passthrough>,
}

impl TurnRequest {
    /// The message the turn is about: the most recent user message, or the
    /// last message when there is no user message.
    fn primary_index(&self) -> Option<usize> {
        self.messages
            .iter()
            .rposition(|m| m.role == "user")
            .or_else(|| self.messages.len().checked_sub(1))
    }
}

/// The result of one guardrail scan phase.
#[derive(Clone, Debug)]
pub struct Outcome {
    pub verdict: Verdict,
    pub redacted_content: Option<String>,
    /// A guardrail blocked the main content itself, rather than an extra
    /// content. False when the scan failed: then no guardrail judged any text,
    /// and only `verdict` says what happens to the turn.
    pub content_blocked: bool,
    pub triggered_rules: Vec<String>,
    pub latency_ms: i64,
    pub extra_results: Vec<SegmentResult>,
    /// Input scans only: message index to its redacted text, for every
    /// message a guardrail redacted. Applied before the model sees the turn.
    pub message_redactions: BTreeMap<usize, String>,
}

impl Default for Outcome {
    fn default() -> Self {
        Self {
            verdict: Verdict::Pass,
            redacted_content: None,
            content_blocked: false,
            triggered_rules: Vec::new(),
            latency_ms: 0,
            extra_results: Vec::new(),
            message_redactions: BTreeMap::new(),
        }
    }
}

impl Outcome {
    fn is_block(&self) -> bool {
        self.verdict == Verdict::Block
    }

    /// Merge several stage outcomes into one input outcome.
    fn combine(outcomes: &[Outcome]) -> Outcome {
        let mut combined = Outcome::default();
        for outcome in outcomes {
            combined.verdict = combined.verdict.max(outcome.verdict);
            combined
                .triggered_rules
                .extend(outcome.triggered_rules.iter().cloned());
            combined.latency_ms += outcome.latency_ms;
            if outcome.redacted_content.is_some() {
                combined
                    .redacted_content
                    .clone_from(&outcome.redacted_content);
            }
            combined.message_redactions.extend(
                outcome
                    .message_redactions
                    .iter()
                    .map(|(i, text)| (*i, text.clone())),
            );
        }
        combined
    }
}

impl TurnRequest {
    /// Whether the caller asked for a streamed reply (OpenAI route only).
    pub fn streams(&self) -> bool {
        self.passthrough
            .as_ref()
            .is_some_and(|p| p.params.get("stream").and_then(Value::as_bool) == Some(true))
    }

    /// Which of the model's generation routes the turn goes to.
    pub fn generation(&self) -> Generation {
        match self.passthrough.as_ref().map(|p| &p.input) {
            Some(ModelInput::Prompt { .. }) => Generation::Text,
            _ => Generation::Chat,
        }
    }

    /// Whether the caller asked for the usage event at the end of a stream.
    /// The model is always asked for it, for usage tracking, but the caller
    /// only gets it if they asked.
    pub fn wants_stream_usage(&self) -> bool {
        self.passthrough.as_ref().is_some_and(|p| {
            p.params
                .get("stream_options")
                .and_then(|o| o.get("include_usage"))
                .and_then(Value::as_bool)
                == Some(true)
        })
    }
}

/// How streamed replies are scanned. See [`crate::streaming`].
#[derive(Clone, Copy, Debug)]
pub struct StreamSettings {
    pub window_chars: usize,
    /// At most `window_chars`.
    pub first_window_chars: usize,
    pub context_chars: usize,
}

/// The gateway's long lived dependencies, shared by every request.
pub struct Dependencies {
    pub guardrail: GuardrailClient,
    pub guardrail_breaker: CircuitBreaker,
    pub llm: LlmClient,
    pub llm_breaker: CircuitBreaker,
    /// Each of these is separate from the chat breaker and from the others:
    /// they are often different providers, so one being down must not stop the
    /// rest.
    pub embedding_breaker: CircuitBreaker,
    pub moderation_breaker: CircuitBreaker,
    pub rerank_breaker: CircuitBreaker,
    /// How many scan calls one request to those routes runs at a time.
    pub non_generative_scan_concurrency: usize,
    pub stream: StreamSettings,
    pub usage: UsageRecorder,
}

/// Wraps the guardrail client with its circuit breaker and the tenant's fail
/// mode. Scanning never fails: when the guardrail cannot answer, the fail
/// mode decides the verdict.
pub(crate) struct GuardrailGate<'a> {
    deps: &'a Dependencies,
    fail_mode: FailMode,
}

impl<'a> GuardrailGate<'a> {
    pub(crate) fn new(deps: &'a Dependencies, fail_mode: FailMode) -> Self {
        Self { deps, fail_mode }
    }

    /// Scan every message of the turn, not only the latest: the model sees the
    /// whole conversation and the caller controls all of it, so an injection
    /// can sit in the system prompt or any earlier turn.
    async fn scan_input(
        &self,
        request: &TurnRequest,
        policy: &TenantPolicy,
        guardrail_ids: Vec<String>,
    ) -> Outcome {
        let Some(primary) = request.primary_index() else {
            return Outcome::default();
        };
        let others: Vec<usize> = (0..request.messages.len())
            .filter(|i| *i != primary)
            .collect();
        let mut outcome = self
            .scan(ScanRequest {
                turn_id: request.turn_id,
                tenant_id: &request.tenant_id,
                conversation_id: request.conversation_id,
                guardrail_ids,
                content: request.messages[primary].content.clone(),
                direction: Direction::Input,
                parameters: policy.guardrail_parameters(Direction::Input),
                extra_contents: others
                    .iter()
                    .map(|i| request.messages[*i].content.clone())
                    .collect(),
            })
            .await;
        if let Some(text) = &outcome.redacted_content {
            outcome.message_redactions.insert(primary, text.clone());
        }
        for (index, segment) in others.iter().zip(&outcome.extra_results) {
            if let Some(text) = &segment.redacted_content {
                outcome.message_redactions.insert(*index, text.clone());
            }
        }
        outcome
    }

    /// Scan every choice of the completion: the first as the main content,
    /// the rest (when the caller asked for several) as extra contents.
    async fn scan_output(
        &self,
        request: &TurnRequest,
        policy: &TenantPolicy,
        completion: &Value,
    ) -> Outcome {
        self.scan(ScanRequest {
            turn_id: request.turn_id,
            tenant_id: &request.tenant_id,
            conversation_id: request.conversation_id,
            guardrail_ids: policy.enabled_output_ids(),
            content: completion_text(completion, 0).to_owned(),
            direction: Direction::Output,
            parameters: policy.guardrail_parameters(Direction::Output),
            extra_contents: (1..choice_count(completion))
                .map(|choice| completion_text(completion, choice).to_owned())
                .collect(),
        })
        .await
    }

    /// Scan one window of a streamed reply. Not counted in the verdict
    /// metric: a stream records one verdict, when it ends.
    pub(crate) async fn scan_output_text(
        &self,
        request: &TurnRequest,
        policy: &TenantPolicy,
        text: String,
    ) -> Outcome {
        self.scan_unrecorded(ScanRequest {
            turn_id: request.turn_id,
            tenant_id: &request.tenant_id,
            conversation_id: request.conversation_id,
            guardrail_ids: policy.enabled_output_ids(),
            content: text,
            direction: Direction::Output,
            parameters: policy.guardrail_parameters(Direction::Output),
            extra_contents: Vec::new(),
        })
        .await
    }

    async fn scan(&self, scan: ScanRequest<'_>) -> Outcome {
        if scan.guardrail_ids.is_empty() {
            return Outcome::default();
        }
        let tenant_id = scan.tenant_id;
        let direction = scan.direction;
        let outcome = self.scan_unrecorded(scan).await;
        record_verdict(tenant_id, direction, outcome.verdict);
        outcome
    }

    pub(crate) async fn scan_unrecorded(&self, scan: ScanRequest<'_>) -> Outcome {
        if scan.guardrail_ids.is_empty() {
            return Outcome::default();
        }
        let result = self
            .deps
            .guardrail_breaker
            .call(self.deps.guardrail.scan_batch(scan))
            .await;
        match result {
            Ok(response) => {
                let mut outcome = Outcome {
                    verdict: response.overall_verdict,
                    latency_ms: response.total_latency_ms,
                    ..Outcome::default()
                };
                for r in response.results {
                    outcome.content_blocked |= r.verdict == Some(Verdict::Block);
                    outcome.triggered_rules.extend(r.triggered_rules);
                    if r.redacted_content.is_some() {
                        outcome.redacted_content = r.redacted_content;
                    }
                }
                for segment in &response.extra_results {
                    outcome
                        .triggered_rules
                        .extend(segment.triggered_rules.iter().cloned());
                }
                outcome.extra_results = response.extra_results;
                outcome
            }
            // Every failure, including a rejected token or an incomplete
            // response, follows the fail mode rather than escaping as a 500.
            Err(error) => self.degraded(&error),
        }
    }

    fn degraded(&self, error: &GatewayError) -> Outcome {
        GUARDRAIL_DEGRADED
            .with_label_values(&[self.fail_mode.as_str()])
            .inc();
        let (verdict, rule) = match self.fail_mode {
            FailMode::FailOpen => {
                tracing::warn!(error = %error, "guardrail_fail_open");
                (Verdict::Pass, "GUARDRAIL_UNAVAILABLE_FAIL_OPEN")
            }
            FailMode::FailClosed => {
                tracing::warn!(error = %error, "guardrail_fail_closed");
                (Verdict::Block, "GUARDRAIL_UNAVAILABLE_FAIL_CLOSED")
            }
        };
        Outcome {
            verdict,
            triggered_rules: vec![rule.to_owned()],
            ..Outcome::default()
        }
    }
}

/// Count one verdict applied to a request, for the block rate dashboards.
pub(crate) fn record_verdict(tenant_id: &str, direction: Direction, verdict: Verdict) {
    VERDICTS
        .with_label_values(&[tenant_id, direction.as_str(), verdict.as_str()])
        .inc();
}

/// What the model call returned: the whole completion, or, when the caller
/// asked to stream, the start of the event stream.
pub(crate) enum ModelReply {
    /// Its usage is already recorded.
    Complete(Value),
    Stream(UpstreamStream),
}

/// The model's event stream, and the meter that records its usage when the
/// stream ends (or, if it is dropped unread, an estimate).
pub(crate) struct UpstreamStream {
    pub response: reqwest::Response,
    pub meter: UsageMeter,
}

/// The number of characters of every choice's text in a completion.
fn completion_chars(completion: &Value) -> usize {
    (0..choice_count(completion))
        .map(|i| completion_text(completion, i).chars().count())
        .sum()
}

/// A spawned model call that is aborted when dropped, so a blocked turn, or a
/// caller that disconnects, never leaves a model call running.
struct LlmCall(JoinHandle<Result<ModelReply, GatewayError>>);

impl LlmCall {
    fn spawn(
        deps: Arc<Dependencies>,
        request: Arc<TurnRequest>,
        redactions: BTreeMap<usize, String>,
    ) -> Self {
        Self(tokio::spawn(async move {
            invoke(&deps, &request, &redactions).await
        }))
    }

    async fn join(mut self) -> Result<ModelReply, GatewayError> {
        match (&mut self.0).await {
            Ok(result) => result,
            Err(error) => Err(GatewayError::Internal {
                code: "llm_task_failed",
                message: error.to_string(),
            }),
        }
    }
}

impl Drop for LlmCall {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Run a model call through a circuit breaker. A request the model rejects is
/// the caller's mistake, not an outage, so it does not count as a failure and
/// trip the breaker for every tenant.
pub(crate) async fn through_breaker<T>(
    breaker: &CircuitBreaker,
    call: impl Future<Output = Result<T, GatewayError>>,
) -> Result<T, GatewayError> {
    let call = async {
        match call.await {
            Err(rejected @ GatewayError::UpstreamRejected { .. }) => Ok(Err(rejected)),
            other => other.map(Ok),
        }
    };
    match breaker.call(call).await {
        Ok(result) => result,
        Err(GatewayError::CircuitOpen { .. }) => Err(GatewayError::UpstreamUnavailable {
            target: "litellm",
            message: "litellm circuit open".into(),
            retry_after_seconds: 2,
        }),
        Err(error) => Err(error),
    }
}

/// Call the model through its circuit breaker, with redacted messages
/// replaced so the model only sees their redacted versions. A streamed call
/// returns once the model starts answering.
///
/// The call's usage is metered from the start: a complete reply records it
/// here, a stream when it ends, and a call cut short (this future dropped
/// while waiting) records an estimate. A call that failed records nothing.
async fn invoke(
    deps: &Dependencies,
    request: &Arc<TurnRequest>,
    redactions: &BTreeMap<usize, String>,
) -> Result<ModelReply, GatewayError> {
    let meter = UsageMeter::start(&deps.usage, request);
    let body = upstream_body(request, redactions);
    let call = async {
        let generation = request.generation();
        if request.streams() {
            deps.llm
                .generate_stream(generation, &body, request.turn_id)
                .await
                .map(Raw::Stream)
        } else {
            deps.llm
                .generate(generation, &body, request.turn_id)
                .await
                .map(Raw::Complete)
        }
    };
    match through_breaker(&deps.llm_breaker, call).await {
        Ok(Raw::Complete(completion)) => {
            let reported = completion.get("usage").and_then(Usage::reported);
            meter.settle(reported, completion_chars(&completion));
            Ok(ModelReply::Complete(completion))
        }
        Ok(Raw::Stream(response)) => Ok(ModelReply::Stream(UpstreamStream { response, meter })),
        Err(error) => {
            meter.cancel();
            Err(error)
        }
    }
}

/// The model's reply before its usage is accounted for.
enum Raw {
    Complete(Value),
    Stream(reqwest::Response),
}

/// The body for the model, with every redacted message replaced by its
/// redacted version.
fn upstream_body(request: &TurnRequest, redactions: &BTreeMap<usize, String>) -> Value {
    let Some(passthrough) = &request.passthrough else {
        let mut messages = request.messages.clone();
        for (index, text) in redactions {
            if let Some(message) = messages.get_mut(*index) {
                message.content.clone_from(text);
            }
        }
        return json!({ "model": request.model, "messages": messages });
    };
    let mut body = passthrough.params.clone();
    body.insert("model".into(), Value::String(request.model.clone()));
    match &passthrough.input {
        ModelInput::Messages(messages) => {
            let messages = messages
                .iter()
                .enumerate()
                .map(|(index, message)| match redactions.get(&index) {
                    Some(text) => with_message_text(message, text),
                    None => message.clone(),
                })
                .collect();
            body.insert("messages".into(), Value::Array(messages));
        }
        ModelInput::Prompt { form, has_suffix } => {
            let mut texts: Vec<Value> = request
                .messages
                .iter()
                .enumerate()
                .map(|(index, message)| {
                    let text = redactions.get(&index).unwrap_or(&message.content);
                    Value::String(text.clone())
                })
                .collect();
            if *has_suffix && let Some(suffix) = texts.pop() {
                body.insert("suffix".into(), suffix);
            }
            let prompt = match form {
                PromptForm::One => texts.into_iter().next().unwrap_or(Value::Null),
                PromptForm::Many => Value::Array(texts),
                PromptForm::Tokens(ids) => ids.clone(),
            };
            body.insert("prompt".into(), prompt);
        }
    }
    if request.streams() {
        // Ask for the usage event at the end of the stream, for usage
        // tracking, keeping any other stream options the caller set.
        let options = body.entry("stream_options").or_insert_with(|| json!({}));
        match options {
            Value::Object(options) => {
                options.insert("include_usage".into(), Value::Bool(true));
            }
            other => *other = json!({ "include_usage": true }),
        }
    }
    Value::Object(body)
}

/// Guardrail metadata attached to every response.
#[derive(Debug, Serialize)]
pub struct VanllmMeta {
    pub turn_id: Uuid,
    pub blocked: bool,
    pub input_verdict: Verdict,
    pub output_verdict: Option<Verdict>,
    pub triggered_rules: Vec<String>,
    pub execution_mode: &'static str,
    pub scan_latency_ms: i64,
}

/// The gateway's response: a completion, or the reason it was blocked.
#[derive(Debug, Serialize)]
pub struct ChatResponse {
    pub vanllm: VanllmMeta,
    pub completion: Option<Value>,
    pub message: Option<String>,
}

fn blocked(
    request: &TurnRequest,
    input: &Outcome,
    output: Option<&Outcome>,
    mode: ExecutionMode,
) -> ChatResponse {
    let mut triggered = input.triggered_rules.clone();
    if let Some(output) = output {
        triggered.extend(output.triggered_rules.iter().cloned());
    }
    ChatResponse {
        vanllm: VanllmMeta {
            turn_id: request.turn_id,
            blocked: true,
            input_verdict: input.verdict,
            output_verdict: output.map(|o| o.verdict),
            triggered_rules: triggered,
            execution_mode: mode.as_str(),
            scan_latency_ms: input.latency_ms + output.map_or(0, |o| o.latency_ms),
        },
        completion: None,
        message: Some("Request blocked by guardrail policy.".into()),
    }
}

/// A successful response. When the output was redacted, each redacted
/// choice's text is replaced with its redacted text.
fn success(
    request: &TurnRequest,
    mut completion: Value,
    input: &Outcome,
    output: &Outcome,
    mode: ExecutionMode,
) -> ChatResponse {
    if output.verdict == Verdict::Redact {
        let redactions = std::iter::once(&output.redacted_content)
            .chain(output.extra_results.iter().map(|s| &s.redacted_content))
            .enumerate();
        for (choice, redacted) in redactions {
            if let Some(text) = redacted {
                completion = with_completion_text(&completion, choice, text);
            }
        }
    }
    let mut triggered = input.triggered_rules.clone();
    triggered.extend(output.triggered_rules.iter().cloned());
    ChatResponse {
        vanllm: VanllmMeta {
            turn_id: request.turn_id,
            blocked: false,
            input_verdict: input.verdict,
            output_verdict: Some(output.verdict),
            triggered_rules: triggered,
            execution_mode: mode.as_str(),
            scan_latency_ms: input.latency_ms + output.latency_ms,
        },
        completion: Some(completion),
        message: None,
    }
}

pub(crate) fn turn_started(request: &TurnRequest, mode: ExecutionMode) {
    tracing::info!(
        tenant_id = %request.tenant_id,
        turn_id = %request.turn_id,
        mode = mode.as_str(),
        stream = request.streams(),
        "turn_started"
    );
}

/// Run one turn under the tenant's policy.
pub async fn execute(
    deps: &Arc<Dependencies>,
    request: TurnRequest,
    policy: &TenantPolicy,
) -> Result<ChatResponse, GatewayError> {
    let request = Arc::new(request);
    let gate = GuardrailGate::new(deps, policy.fail_mode);
    let mode = policy.resolved_mode();
    turn_started(&request, mode);
    let (input, completion) = match input_phase(deps, &gate, &request, policy, mode).await? {
        InputPhase::Blocked(input) => return Ok(blocked(&request, &input, None, mode)),
        InputPhase::Ready(input, ModelReply::Complete(completion)) => (input, completion),
        InputPhase::Ready(_, ModelReply::Stream(_)) => {
            return Err(GatewayError::Internal {
                code: "unexpected_stream",
                message: "the model streamed a reply that was not asked to stream".into(),
            });
        }
    };
    let output = gate.scan_output(&request, policy, &completion).await;
    if output.is_block() {
        tracing::info!(turn_id = %request.turn_id, mode = mode.as_str(), "blocked_on_output");
        return Ok(blocked(&request, &input, Some(&output), mode));
    }
    Ok(success(&request, completion, &input, &output, mode))
}

/// A streamed turn: blocked before any output was produced, or streaming.
pub enum StreamTurn {
    Blocked(ChatResponse),
    Streaming {
        /// The input side of the guardrail metadata; the output verdict is
        /// only known when the stream ends.
        meta: VanllmMeta,
        /// Server sent events for the caller, scanned window by window.
        events: BoxStream<'static, Bytes>,
    },
}

/// Run one streamed turn: the input phase as in [`execute`], then the model's
/// event stream relayed with windowed output scanning.
pub async fn execute_stream(
    deps: &Arc<Dependencies>,
    request: TurnRequest,
    policy: Arc<TenantPolicy>,
) -> Result<StreamTurn, GatewayError> {
    let request = Arc::new(request);
    let gate = GuardrailGate::new(deps, policy.fail_mode);
    let mode = policy.resolved_mode();
    turn_started(&request, mode);
    match input_phase(deps, &gate, &request, &policy, mode).await? {
        InputPhase::Blocked(input) => {
            Ok(StreamTurn::Blocked(blocked(&request, &input, None, mode)))
        }
        InputPhase::Ready(input, ModelReply::Stream(upstream)) => {
            let meta = VanllmMeta {
                turn_id: request.turn_id,
                blocked: false,
                input_verdict: input.verdict,
                output_verdict: None,
                triggered_rules: input.triggered_rules.clone(),
                execution_mode: mode.as_str(),
                scan_latency_ms: input.latency_ms,
            };
            let events = crate::streaming::relay(deps.clone(), request, policy, upstream);
            Ok(StreamTurn::Streaming { meta, events })
        }
        InputPhase::Ready(_, ModelReply::Complete(_)) => Err(GatewayError::Internal {
            code: "unexpected_completion",
            message: "the model did not stream a reply that was asked to stream".into(),
        }),
    }
}

/// Where the input side of a turn ended: blocked, or with the model's reply
/// in hand (the whole completion, or the start of its stream).
enum InputPhase {
    Blocked(Outcome),
    Ready(Outcome, ModelReply),
}

/// Scan the input and call the model, as the execution mode orders them.
async fn input_phase(
    deps: &Arc<Dependencies>,
    gate: &GuardrailGate<'_>,
    request: &Arc<TurnRequest>,
    policy: &TenantPolicy,
    mode: ExecutionMode,
) -> Result<InputPhase, GatewayError> {
    match mode {
        ExecutionMode::Sequential => {
            let input = gate
                .scan_input(request, policy, policy.enabled_input_ids())
                .await;
            if input.is_block() {
                tracing::info!(turn_id = %request.turn_id, "sequential_blocked_on_input");
                return Ok(InputPhase::Blocked(input));
            }
            let reply = invoke(deps, request, &input.message_redactions).await?;
            Ok(InputPhase::Ready(input, reply))
        }
        ExecutionMode::Parallel => {
            let llm = LlmCall::spawn(deps.clone(), request.clone(), BTreeMap::new());
            let input = gate
                .scan_input(request, policy, policy.enabled_input_ids())
                .await;
            if input.is_block() {
                drop(llm);
                tracing::info!(turn_id = %request.turn_id, "parallel_blocked_on_input");
                return Ok(InputPhase::Blocked(input));
            }
            Ok(InputPhase::Ready(input, llm.join().await?))
        }
        ExecutionMode::Conditional => conditional_input(deps, gate, request, policy).await,
    }
}

/// Run the conditional stages and the model call.
async fn conditional_input(
    deps: &Arc<Dependencies>,
    gate: &GuardrailGate<'_>,
    request: &Arc<TurnRequest>,
    policy: &TenantPolicy,
) -> Result<InputPhase, GatewayError> {
    let mut outcomes: Vec<Outcome> = Vec::new();
    let mut reply: Option<ModelReply> = None;
    for stage in &policy.stages {
        let llm = (stage.run_llm && reply.is_none()).then(|| {
            // Apply what earlier stages redacted. This stage's own scans run
            // at the same time, so their redactions cannot apply.
            let earlier = Outcome::combine(&outcomes).message_redactions;
            LlmCall::spawn(deps.clone(), request.clone(), earlier)
        });
        let outcome = gate
            .scan_input(request, policy, policy.enabled_stage_ids(stage))
            .await;
        let block = stage.blocking && outcome.is_block();
        outcomes.push(outcome);
        if block {
            drop(llm);
            tracing::info!(stage = %stage.name, turn_id = %request.turn_id, "conditional_blocked");
            return Ok(InputPhase::Blocked(Outcome::combine(&outcomes)));
        }
        if let Some(llm) = llm {
            reply = Some(llm.join().await?);
        }
    }
    let input = Outcome::combine(&outcomes);
    let reply = match reply {
        Some(reply) => reply,
        None => invoke(deps, request, &input.message_redactions).await?,
    };
    Ok(InputPhase::Ready(input, reply))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(role: &str, content: &str) -> Message {
        Message {
            role: role.into(),
            content: content.into(),
        }
    }

    fn turn(messages: Vec<Message>) -> TurnRequest {
        TurnRequest {
            tenant_id: "t1".into(),
            conversation_id: Some(Uuid::new_v4()),
            turn_id: Uuid::new_v4(),
            key_id: None,
            messages,
            model: "m".into(),
            passthrough: None,
        }
    }

    #[test]
    fn the_primary_message_is_the_latest_user_message() {
        let t = turn(vec![
            message("system", "s"),
            message("user", "u1"),
            message("assistant", "a"),
        ]);
        assert_eq!(t.primary_index(), Some(1));
        let t = turn(vec![message("system", "s"), message("assistant", "a")]);
        assert_eq!(t.primary_index(), Some(1));
        assert_eq!(turn(vec![]).primary_index(), None);
    }

    #[test]
    fn combining_takes_the_most_severe_verdict_and_merges_redactions() {
        let first = Outcome {
            verdict: Verdict::Redact,
            triggered_rules: vec!["PII".into()],
            latency_ms: 3,
            message_redactions: BTreeMap::from([(0, "[REDACTED]".into())]),
            ..Outcome::default()
        };
        let second = Outcome {
            verdict: Verdict::Flag,
            triggered_rules: vec!["TOPIC".into()],
            latency_ms: 4,
            ..Outcome::default()
        };
        let combined = Outcome::combine(&[first, second]);
        assert_eq!(combined.verdict, Verdict::Redact);
        assert_eq!(combined.triggered_rules, ["PII", "TOPIC"]);
        assert_eq!(combined.latency_ms, 7);
        assert_eq!(combined.message_redactions[&0], "[REDACTED]");
        assert_eq!(Outcome::combine(&[]).verdict, Verdict::Pass);
    }
}
