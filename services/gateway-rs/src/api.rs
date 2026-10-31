//! HTTP surface: routes, authentication, and health probes.
//!
//! Handlers hold no business logic. They validate and normalize the request,
//! enforce the tenant's limits, and hand the turn to the orchestrator.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use redis::aio::ConnectionManager;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::clients::llm::Message;
use crate::clients::management::ManagementClient;
use crate::error::{GatewayError, error_response};
use crate::metrics::{self, AUTH_FAILURES};
use crate::orchestrator::{self, ChatResponse, Dependencies, TurnRequest};
use crate::policy_cache::PolicyCache;
use crate::rate_limiter::{RateLimiter, estimated_tokens};

/// Everything a request handler needs, shared across requests.
pub struct AppState {
    pub api_key_header: String,
    pub api_key_pepper: String,
    pub management: ManagementClient,
    pub policy_cache: Arc<PolicyCache>,
    pub rate_limiter: RateLimiter,
    pub redis: ConnectionManager,
    pub deps: Arc<Dependencies>,
}

/// Paths served without an API key.
const PUBLIC_PATHS: &[&str] = &["/health/live", "/health/ready", "/metrics"];

/// Header naming the tenant the API key belongs to.
const TENANT_HEADER: &str = "x-vanllm-tenant";

/// The tenant whose API key the auth middleware verified.
#[derive(Clone, Debug)]
struct AuthenticatedTenant(String);

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/v1/chat", post(chat))
        .route("/v1/complete", post(complete))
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

/// Verify the API key against the tenant it claims, for every route except
/// the public ones. Unknown paths need a key too, so they reveal nothing.
async fn authenticate(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Response {
    if PUBLIC_PATHS.contains(&request.uri().path()) {
        return next.run(request).await;
    }
    let headers = request.headers();
    let (Some(raw_key), Some(tenant_id)) = (
        header_value(headers, &state.api_key_header),
        header_value(headers, TENANT_HEADER),
    ) else {
        AUTH_FAILURES
            .with_label_values(&["missing_credentials"])
            .inc();
        return error_response(
            StatusCode::UNAUTHORIZED,
            "missing_credentials",
            "API key required.",
        );
    };
    let tenant_id = tenant_id.to_owned();
    let key_hash = hash_api_key(raw_key, &state.api_key_pepper);
    match state.management.verify_api_key(&tenant_id, &key_hash).await {
        Ok(true) => {
            request
                .extensions_mut()
                .insert(AuthenticatedTenant(tenant_id));
            next.run(request).await
        }
        Ok(false) => {
            AUTH_FAILURES.with_label_values(&["invalid_key"]).inc();
            error_response(StatusCode::UNAUTHORIZED, "invalid_key", "Invalid API key.")
        }
        Err(error) => {
            tracing::warn!(error = %error, "auth_unavailable");
            AUTH_FAILURES.with_label_values(&["auth_unavailable"]).inc();
            let mut response = error_response(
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
    verified: &AuthenticatedTenant,
    claimed: &str,
) -> Result<String, GatewayError> {
    if claimed.is_empty() {
        return Err(GatewayError::InvalidRequest {
            message: "tenant_id must not be empty".into(),
        });
    }
    if claimed != verified.0 {
        AUTH_FAILURES.with_label_values(&["tenant_mismatch"]).inc();
        return Err(GatewayError::Forbidden {
            code: "tenant_mismatch",
            message: "tenant_id in the request body does not match the authenticated tenant".into(),
        });
    }
    Ok(verified.0.clone())
}

async fn chat(
    State(state): State<Arc<AppState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    body: Bytes,
) -> Result<Json<ChatResponse>, GatewayError> {
    let body: ChatRequest = parse(&body)?;
    if body.messages.is_empty() {
        return Err(GatewayError::InvalidRequest {
            message: "messages must not be empty".into(),
        });
    }
    let turn = TurnRequest {
        tenant_id: authenticated_tenant(&tenant, &body.tenant_id)?,
        conversation_id: body.conversation_id,
        turn_id: body.turn_id,
        messages: body.messages,
        model: body.model.unwrap_or_default(),
    };
    handle_turn(&state, turn).await.map(Json)
}

/// A raw prompt, wrapped as one user message so it takes the same path.
async fn complete(
    State(state): State<Arc<AppState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    body: Bytes,
) -> Result<Json<ChatResponse>, GatewayError> {
    let body: CompleteRequest = parse(&body)?;
    let turn = TurnRequest {
        tenant_id: authenticated_tenant(&tenant, &body.tenant_id)?,
        conversation_id: body.conversation_id,
        turn_id: body.turn_id,
        messages: vec![Message {
            role: "user".into(),
            content: body.prompt,
        }],
        model: body.model.unwrap_or_default(),
    };
    handle_turn(&state, turn).await.map(Json)
}

/// Resolve the policy, charge the rate limits, and run the turn.
async fn handle_turn(
    state: &AppState,
    mut turn: TurnRequest,
) -> Result<ChatResponse, GatewayError> {
    let policy = state.policy_cache.get(&turn.tenant_id).await?;
    let limits = &policy.rate_limit;
    state
        .rate_limiter
        .check_request(&turn.tenant_id, limits.requests_per_minute)
        .await?;
    let tokens = estimated_tokens(turn.messages.iter().map(|m| m.content.as_str()));
    state
        .rate_limiter
        .check_tokens(&turn.tenant_id, tokens, limits.tokens_per_minute)
        .await?;
    if turn.model.is_empty() {
        turn.model.clone_from(&policy.default_model);
    }
    orchestrator::execute(&state.deps, turn, &policy).await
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
