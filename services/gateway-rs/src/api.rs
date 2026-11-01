//! HTTP surface: routes, authentication, and health probes.
//!
//! Handlers hold no business logic. They validate and normalize the request,
//! enforce the tenant's and the API key's limits, and hand the turn to the
//! orchestrator.
//!
//! Two APIs share the same pipeline. `/v1/chat` and `/v1/complete` are the
//! VanLLM API, identical to the Python gateway's. `/v1/chat/completions` and
//! `/v1/embeddings` are OpenAI compatible: standard bodies and errors, with the
//! guardrail results in `x-vanllm-*` response headers, so OpenAI SDKs work by
//! changing only their base URL.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use futures::StreamExt;
use futures::stream::BoxStream;
use redis::aio::ConnectionManager;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::clients::guardrail::Verdict;
use crate::clients::llm::{Message, Passthrough, message_text};
use crate::clients::management::{KeyScope, ManagementClient, VerifiedKey};
use crate::embeddings::{self, EmbeddingReply, EmbeddingRequest, EmbeddingResult};
use crate::error::{GatewayError, error_response, openai_error_response};
use crate::metrics::{self, AUTH_FAILURES, RATE_LIMITED};
use crate::orchestrator::{self, ChatResponse, Dependencies, StreamTurn, TurnRequest, VanllmMeta};
use crate::policy::TenantPolicy;
use crate::policy_cache::PolicyCache;
use crate::rate_limiter::{RateLimiter, Subject, estimated_tokens};

/// Everything a request handler needs, shared across requests.
pub struct AppState {
    pub api_key_header: String,
    pub api_key_pepper: String,
    pub embedding_max_body_bytes: usize,
    pub management: ManagementClient,
    pub policy_cache: Arc<PolicyCache>,
    pub rate_limiter: RateLimiter,
    pub redis: ConnectionManager,
    pub deps: Arc<Dependencies>,
}

/// Paths served without an API key.
const PUBLIC_PATHS: &[&str] = &["/health/live", "/health/ready", "/metrics"];

/// Header naming the tenant the API key belongs to. Optional: without it,
/// the tenant is found from the key alone.
const TENANT_HEADER: &str = "x-vanllm-tenant";

/// The OpenAI compatible routes. Their errors, including authentication
/// errors, are OpenAI shaped.
const OPENAI_CHAT_PATH: &str = "/v1/chat/completions";
const OPENAI_EMBEDDINGS_PATH: &str = "/v1/embeddings";

/// Optional header tying an OpenAI request to a conversation in the audit log.
const CONVERSATION_HEADER: &str = "x-vanllm-conversation-id";

/// The API key the auth middleware verified: its tenant and scope.
#[derive(Clone, Debug)]
struct AuthenticatedKey(VerifiedKey);

pub fn router(state: Arc<AppState>) -> Router {
    // Ingestion batches are far larger than chat requests, so this route has
    // its own limit in place of the default 2 MB.
    let embeddings_limit = DefaultBodyLimit::max(state.embedding_max_body_bytes);
    Router::new()
        .route("/v1/chat", post(chat))
        .route("/v1/complete", post(complete))
        .route(OPENAI_CHAT_PATH, post(chat_completions))
        .route(
            OPENAI_EMBEDDINGS_PATH,
            post(create_embeddings).layer(embeddings_limit),
        )
        .route("/health/live", get(health_live))
        .route("/health/ready", get(health_ready))
        .route("/metrics", get(metrics_text))
        .fallback(not_found)
        // Layers run outermost last: metrics, then authentication.
        .layer(middleware::from_fn_with_state(state.clone(), authenticate))
        .layer(middleware::from_fn(metrics::track_http))
        .with_state(state)
}

/// The peppered SHA-256 hex hash management stores for an API key.
pub fn hash_api_key(raw_key: &str, pepper: &str) -> String {
    hex::encode(Sha256::digest(format!("{pepper}:{raw_key}")))
}

fn header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
}

/// The key from `Authorization: Bearer <key>`, as OpenAI SDKs send it.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = header_value(headers, header::AUTHORIZATION.as_str())?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// Authenticate every route except the public ones. Unknown paths need a key
/// too, so they reveal nothing.
///
/// The key comes from the API key header or a bearer token. With the tenant
/// header, the key is verified against that tenant; without it, the tenant is
/// the one the key belongs to.
async fn authenticate(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if PUBLIC_PATHS.contains(&path) {
        return next.run(request).await;
    }
    let render = if path == OPENAI_CHAT_PATH || path == OPENAI_EMBEDDINGS_PATH {
        openai_error_response
    } else {
        error_response
    };
    let headers = request.headers();
    let Some(raw_key) =
        header_value(headers, &state.api_key_header).or_else(|| bearer_token(headers))
    else {
        AUTH_FAILURES
            .with_label_values(&["missing_credentials"])
            .inc();
        return render(
            StatusCode::UNAUTHORIZED,
            "missing_credentials",
            "API key required.",
        );
    };
    let key_hash = hash_api_key(raw_key, &state.api_key_pepper);
    let claimed = header_value(headers, TENANT_HEADER).map(str::to_owned);
    let verified = match claimed {
        Some(tenant_id) => state.management.verify_api_key(&tenant_id, &key_hash).await,
        None => state.management.resolve_api_key(&key_hash).await,
    };
    match verified {
        Ok(Some(key)) => {
            request.extensions_mut().insert(AuthenticatedKey(key));
            next.run(request).await
        }
        Ok(None) => {
            AUTH_FAILURES.with_label_values(&["invalid_key"]).inc();
            render(StatusCode::UNAUTHORIZED, "invalid_key", "Invalid API key.")
        }
        Err(error) => {
            tracing::warn!(error = %error, "auth_unavailable");
            AUTH_FAILURES.with_label_values(&["auth_unavailable"]).inc();
            let mut response = render(
                StatusCode::SERVICE_UNAVAILABLE,
                "auth_unavailable",
                "Auth service down.",
            );
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(2));
            response
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatRequest {
    tenant_id: String,
    conversation_id: Uuid,
    turn_id: Uuid,
    messages: Vec<Message>,
    #[serde(default)]
    model: Option<String>,
    /// Opaque caller metadata, accepted for compatibility and not used.
    #[serde(default)]
    #[allow(dead_code)]
    metadata: Map<String, Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompleteRequest {
    tenant_id: String,
    conversation_id: Uuid,
    turn_id: Uuid,
    prompt: String,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    metadata: Map<String, Value>,
}

fn parse<T: DeserializeOwned>(body: &Bytes) -> Result<T, GatewayError> {
    serde_json::from_slice(body).map_err(|e| GatewayError::InvalidRequest {
        message: e.to_string(),
    })
}

/// The verified tenant. The body still carries tenant_id for compatibility,
/// but it is never trusted on its own: only the tenant the key was verified
/// for may have its policy and limits applied.
fn authenticated_tenant(
    verified: &AuthenticatedKey,
    claimed: &str,
) -> Result<String, GatewayError> {
    if claimed.is_empty() {
        return Err(GatewayError::InvalidRequest {
            message: "tenant_id must not be empty".into(),
        });
    }
    if claimed != verified.0.tenant_id {
        AUTH_FAILURES.with_label_values(&["tenant_mismatch"]).inc();
        return Err(GatewayError::Forbidden {
            code: "tenant_mismatch",
            message: "tenant_id in the request body does not match the authenticated tenant".into(),
        });
    }
    Ok(verified.0.tenant_id.clone())
}

async fn chat(
    State(state): State<Arc<AppState>>,
    Extension(key): Extension<AuthenticatedKey>,
    body: Bytes,
) -> Result<Json<ChatResponse>, GatewayError> {
    let body: ChatRequest = parse(&body)?;
    if body.messages.is_empty() {
        return Err(GatewayError::InvalidRequest {
            message: "messages must not be empty".into(),
        });
    }
    let turn = TurnRequest {
        tenant_id: authenticated_tenant(&key, &body.tenant_id)?,
        conversation_id: Some(body.conversation_id),
        turn_id: body.turn_id,
        key_id: key.0.scope.key_id,
        messages: body.messages,
        model: body.model.unwrap_or_default(),
        passthrough: None,
    };
    handle_turn(&state, turn, &key.0.scope).await.map(Json)
}

/// A raw prompt, wrapped as one user message so it takes the same path.
async fn complete(
    State(state): State<Arc<AppState>>,
    Extension(key): Extension<AuthenticatedKey>,
    body: Bytes,
) -> Result<Json<ChatResponse>, GatewayError> {
    let body: CompleteRequest = parse(&body)?;
    let turn = TurnRequest {
        tenant_id: authenticated_tenant(&key, &body.tenant_id)?,
        conversation_id: Some(body.conversation_id),
        turn_id: body.turn_id,
        key_id: key.0.scope.key_id,
        messages: vec![Message {
            role: "user".into(),
            content: body.prompt,
        }],
        model: body.model.unwrap_or_default(),
        passthrough: None,
    };
    handle_turn(&state, turn, &key.0.scope).await.map(Json)
}

/// OpenAI compatible chat completions. Every request field is forwarded to
/// the model; only messages a guardrail redacted are rewritten.
async fn chat_completions(
    State(state): State<Arc<AppState>>,
    Extension(key): Extension<AuthenticatedKey>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match openai_turn(&state, key.0, &headers, &body).await {
        Ok(OpenAiReply::Complete(response)) => openai_response(response),
        Ok(OpenAiReply::Stream(StreamTurn::Blocked(response))) => openai_response(response),
        Ok(OpenAiReply::Stream(StreamTurn::Streaming { meta, events })) => {
            stream_response(&meta, events)
        }
        Err(error) => error.into_openai_response(),
    }
}

/// OpenAI compatible embeddings: the text is scanned, then sent to the model.
async fn create_embeddings(
    State(state): State<Arc<AppState>>,
    Extension(key): Extension<AuthenticatedKey>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match body {
        Ok(body) => body,
        Err(rejection) => {
            return openai_error_response(
                rejection.status(),
                "request_too_large",
                "The request could not be read: it may be over the size limit for embeddings.",
            );
        }
    };
    match embedding_turn(&state, key.0, &headers, &body).await {
        Ok(reply) => embedding_response(reply),
        Err(error) => error.into_openai_response(),
    }
}

async fn embedding_turn(
    state: &AppState,
    key: VerifiedKey,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<EmbeddingReply, GatewayError> {
    let Value::Object(params) = parse::<Value>(body)? else {
        return Err(invalid("the request body must be a JSON object"));
    };
    let (request, texts) = EmbeddingRequest::parse(params)?;
    let policy = state.policy_cache.get(&key.tenant_id).await?;
    // Before the limits are charged, so a refused request uses up none.
    request.check_scannable(&policy)?;
    let mut turn = TurnRequest {
        tenant_id: key.tenant_id,
        conversation_id: conversation_id(headers)?,
        turn_id: Uuid::new_v4(),
        key_id: key.scope.key_id,
        messages: texts
            .into_iter()
            .map(|content| Message {
                role: "input".into(),
                content,
            })
            .collect(),
        model: request.model.clone(),
        passthrough: None,
    };
    let tokens = request.estimated_tokens;
    let policy = admit_turn(state, &mut turn, &key.scope, tokens).await?;
    embeddings::execute(&state.deps, turn, request, &policy).await
}

fn embedding_response(reply: EmbeddingReply) -> Response {
    let mut http = match &reply.result {
        EmbeddingResult::Embedded(embeddings) => (StatusCode::OK, Json(embeddings)).into_response(),
        EmbeddingResult::Blocked { inputs } => openai_error_response(
            StatusCode::BAD_REQUEST,
            "content_policy_violation",
            &embeddings::blocked_message(inputs),
        ),
    };
    set_vanllm_headers(&mut http, &reply.meta);
    http
}

fn invalid(message: &str) -> GatewayError {
    GatewayError::InvalidRequest {
        message: message.into(),
    }
}

enum OpenAiReply {
    Complete(ChatResponse),
    Stream(StreamTurn),
}

async fn openai_turn(
    state: &AppState,
    key: VerifiedKey,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<OpenAiReply, GatewayError> {
    let Value::Object(mut params) = parse::<Value>(body)? else {
        return Err(invalid("the request body must be a JSON object"));
    };
    let model = match params.remove("model") {
        Some(Value::String(model)) if !model.is_empty() => model,
        _ => return Err(invalid("model is required")),
    };
    let messages = match params.remove("messages") {
        Some(Value::Array(messages)) if !messages.is_empty() => messages,
        _ => return Err(invalid("messages must be a non-empty array")),
    };
    let scanned = messages
        .iter()
        .map(|message| {
            let role = message.get("role").and_then(Value::as_str);
            let content_ok = matches!(
                message.get("content"),
                None | Some(Value::Null | Value::String(_) | Value::Array(_))
            );
            match role {
                Some(role) if content_ok => Ok(Message {
                    role: role.to_owned(),
                    content: message_text(message),
                }),
                _ => Err(invalid(
                    "every message needs a role, and content that is a string or a list of parts",
                )),
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let turn = TurnRequest {
        tenant_id: key.tenant_id,
        conversation_id: conversation_id(headers)?,
        turn_id: Uuid::new_v4(),
        key_id: key.scope.key_id,
        messages: scanned,
        model,
        passthrough: Some(Passthrough { params, messages }),
    };
    let mut turn = turn;
    let policy = prepare_turn(state, &mut turn, &key.scope).await?;
    if turn.streams() {
        let streamed = orchestrator::execute_stream(&state.deps, turn, policy).await?;
        Ok(OpenAiReply::Stream(streamed))
    } else {
        let response = orchestrator::execute(&state.deps, turn, &policy).await?;
        Ok(OpenAiReply::Complete(response))
    }
}

/// The conversation the caller tied an OpenAI request to, if any.
fn conversation_id(headers: &HeaderMap) -> Result<Option<Uuid>, GatewayError> {
    header_value(headers, CONVERSATION_HEADER)
        .map(|value| {
            Uuid::parse_str(value).map_err(|_| invalid("x-vanllm-conversation-id must be a UUID"))
        })
        .transpose()
}

/// The OpenAI shaped response: the completion as the model returned it (with
/// redactions applied), or a 400 content_policy_violation error when blocked.
/// Either way the guardrail results are in `x-vanllm-*` headers.
fn openai_response(response: ChatResponse) -> Response {
    let meta = &response.vanllm;
    let mut http = match (&response.completion, meta.blocked) {
        (Some(completion), false) => (StatusCode::OK, Json(completion)).into_response(),
        _ => {
            let message = if meta.output_verdict == Some(Verdict::Block) {
                "The response was blocked by guardrail policy."
            } else {
                "The request was blocked by guardrail policy."
            };
            openai_error_response(StatusCode::BAD_REQUEST, "content_policy_violation", message)
        }
    };
    set_vanllm_headers(&mut http, meta);
    http
}

/// A streamed reply: server sent events, with the input side of the
/// guardrail results in headers (the output verdict is only known at the end,
/// and is summarised in a comment event before `[DONE]`).
fn stream_response(meta: &VanllmMeta, events: BoxStream<'static, Bytes>) -> Response {
    let body = Body::from_stream(events.map(Ok::<_, Infallible>));
    let mut http = Response::new(body);
    let headers = http.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    // Proxies such as nginx buffer responses by default, which would hold
    // every event back until the reply ends.
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    set_vanllm_headers(&mut http, meta);
    http
}

fn set_vanllm_headers(http: &mut Response, meta: &VanllmMeta) {
    let mut set = |name: &'static str, value: String| {
        if let Ok(value) = HeaderValue::from_str(&value) {
            http.headers_mut().insert(name, value);
        }
    };
    set("x-vanllm-turn-id", meta.turn_id.to_string());
    set("x-vanllm-blocked", meta.blocked.to_string());
    set("x-vanllm-input-verdict", meta.input_verdict.as_str().into());
    if let Some(verdict) = meta.output_verdict {
        set("x-vanllm-output-verdict", verdict.as_str().into());
    }
    if !meta.triggered_rules.is_empty() {
        set("x-vanllm-triggered-rules", meta.triggered_rules.join(","));
    }
    set("x-vanllm-execution-mode", meta.execution_mode.into());
    set("x-vanllm-scan-latency-ms", meta.scan_latency_ms.to_string());
}

/// Resolve the policy, check the key's scope, charge the rate limits, and
/// run the turn.
async fn handle_turn(
    state: &AppState,
    mut turn: TurnRequest,
    scope: &KeyScope,
) -> Result<ChatResponse, GatewayError> {
    let policy = prepare_turn(state, &mut turn, scope).await?;
    orchestrator::execute(&state.deps, turn, &policy).await
}

/// Resolve the tenant's policy, fill in its default model when the request
/// names none, check the key may use that model and has budget left, and
/// charge the key's and the tenant's rate limits.
///
/// The model and the budgets are checked first, so a refused request uses
/// up no limit. The key's limits are charged before the tenant's, so a key
/// over its own limit does not use up its tenant's.
async fn prepare_turn(
    state: &AppState,
    turn: &mut TurnRequest,
    scope: &KeyScope,
) -> Result<Arc<TenantPolicy>, GatewayError> {
    let tokens = estimated_tokens(turn.messages.iter().map(|m| m.content.as_str()));
    admit_turn(state, turn, scope, tokens).await
}

/// [`prepare_turn`], for a turn whose size in tokens is already known.
async fn admit_turn(
    state: &AppState,
    turn: &mut TurnRequest,
    scope: &KeyScope,
    tokens: u64,
) -> Result<Arc<TenantPolicy>, GatewayError> {
    let policy = state.policy_cache.get(&turn.tenant_id).await?;
    if turn.model.is_empty() {
        turn.model.clone_from(&policy.default_model);
    }
    if !scope.allows_model(&turn.model) {
        AUTH_FAILURES
            .with_label_values(&["model_not_allowed"])
            .inc();
        return Err(GatewayError::Forbidden {
            code: "model_not_allowed",
            message: format!("this API key may not use model {}", turn.model),
        });
    }
    if !scope.can_price(&turn.model) {
        AUTH_FAILURES.with_label_values(&["model_not_priced"]).inc();
        return Err(GatewayError::Forbidden {
            code: "model_not_priced",
            message: format!(
                "model {} has no price, so its use cannot be counted against a budget",
                turn.model
            ),
        });
    }
    if let Some(budget) = scope.exceeded_budget() {
        let label = if budget.subject == "tenant" {
            "tenant_budget"
        } else {
            "key_budget"
        };
        RATE_LIMITED.with_label_values(&[label]).inc();
        tracing::warn!(tenant_id = %turn.tenant_id, subject = %budget.subject, "budget_exceeded");
        return Err(GatewayError::BudgetExceeded {
            message: budget.refusal(),
        });
    }
    let limiter = &state.rate_limiter;
    let tenant = Subject::Tenant(&turn.tenant_id);
    let key = scope.key_id.map(Subject::Key);
    let limits = &policy.rate_limit;
    if let Some(key) = key {
        limiter
            .check_request(key, scope.requests_per_minute)
            .await?;
    }
    limiter
        .check_request(tenant, limits.requests_per_minute)
        .await?;
    if let Some(key) = key {
        limiter
            .check_tokens(key, tokens, scope.tokens_per_minute)
            .await?;
    }
    limiter
        .check_tokens(tenant, tokens, limits.tokens_per_minute)
        .await?;
    Ok(policy)
}

fn health(healthy: bool, details: Value) -> Response {
    let status = if healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let body = json!({
        "status": if healthy { "healthy" } else { "unhealthy" },
        "details": details,
    });
    (status, Json(body)).into_response()
}

/// Liveness: the process is running and serving requests.
async fn health_live() -> Response {
    health(true, json!({ "event_loop": true }))
}

/// Readiness: Redis answers.
async fn health_ready(State(state): State<Arc<AppState>>) -> Response {
    let mut redis = state.redis.clone();
    let command = redis::cmd("PING");
    let ping = command.query_async::<String>(&mut redis);
    let ok = matches!(
        tokio::time::timeout(Duration::from_secs(1), ping).await,
        Ok(Ok(_))
    );
    health(ok, json!({ "redis": ok }))
}

async fn metrics_text() -> Response {
    let (content_type, body) = metrics::render();
    ([(header::CONTENT_TYPE, content_type)], body).into_response()
}

async fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "detail": "Not Found" })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_hash_matches_the_python_gateway() {
        // Computed with services/gateway/src/api/middleware.py hash_api_key.
        assert_eq!(
            hash_api_key("van_key", "pepper"),
            "60335dd0f67268040e2e114bf24f69a924a21aaa18fa62716738c80eacd2e11e"
        );
    }
}
