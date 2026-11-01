//! Prometheus metrics, named and labelled exactly as in the Python gateway so
//! the Grafana dashboards work with either.
//!
//! vanllm_verdict_total feeds the gateway dashboard's block rate by tenant. The
//! other gateway counters are security signals worth alerting on: a jump in
//! auth failures, any fail open activation, or a tenant hitting its rate limit.
//! tenant_id is a label, which suits deployments with up to a few thousand
//! tenants.

use std::sync::LazyLock;
use std::time::Instant;

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use prometheus::{
    Encoder, HistogramVec, IntCounterVec, TextEncoder, register_histogram_vec,
    register_int_counter_vec,
};

pub static VERDICTS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "vanllm_verdict_total",
        "Guardrail verdicts applied to requests, by tenant, direction, and verdict.",
        &["tenant_id", "direction", "verdict"]
    )
    .expect("metric registers once")
});

pub static AUTH_FAILURES: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "vanllm_auth_failures_total",
        "Requests rejected before reaching a tenant policy, by reason.",
        &["reason"]
    )
    .expect("metric registers once")
});

pub static GUARDRAIL_DEGRADED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "vanllm_guardrail_degraded_total",
        "Scans the guardrail service could not answer, so the tenant fail mode decided \
         (fail_open lets the request through unscanned).",
        &["fail_mode"]
    )
    .expect("metric registers once")
});

pub static RATE_LIMITED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "vanllm_rate_limited_total",
        "Requests rejected by a rate limit or budget, by limit: rpm and tpm for the \
         tenant's, key_rpm and key_tpm for the API key's, key_budget and tenant_budget.",
        &["limit"]
    )
    .expect("metric registers once")
});

pub static USAGE_TOKENS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "vanllm_usage_tokens_total",
        "Tokens used by model calls, by tenant and kind (prompt or completion), \
         including estimates where the model reported none.",
        &["tenant_id", "kind"]
    )
    .expect("metric registers once")
});

pub static USAGE_DROPPED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "vanllm_usage_dropped_total",
        "Usage events never delivered to management, by reason (queue_full, \
         undelivered, closed). Usage reports undercount by this much.",
        &["reason"]
    )
    .expect("metric registers once")
});

static HTTP_REQUESTS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "http_requests_total",
        "HTTP requests handled, by method, route template, and status code.",
        &["method", "route", "status"]
    )
    .expect("metric registers once")
});

static HTTP_LATENCY: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec!(
        "http_request_duration_seconds",
        "HTTP request duration, by method and route template.",
        &["method", "route"],
        vec![
            0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0
        ]
    )
    .expect("metric registers once")
});

/// The gateway's routes. Every route is a fixed path, so a request's route
/// template is its path when the path is one of these.
const ROUTES: &[&str] = &[
    "/v1/chat",
    "/v1/complete",
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/embeddings",
    "/v1/moderations",
    "/v1/rerank",
    "/v1/models",
    "/health/live",
    "/health/ready",
    "/metrics",
];

/// Label for requests that matched no route, so random paths cannot create
/// unbounded label values.
const UNMATCHED: &str = "unmatched";

fn route_label(path: &str) -> &'static str {
    // One label for every model, however many there are.
    if path.starts_with("/v1/models/") {
        return "/v1/models/{id}";
    }
    ROUTES
        .iter()
        .find(|r| **r == path)
        .copied()
        .unwrap_or(UNMATCHED)
}

/// Middleware recording a count and a duration for every HTTP request.
pub async fn track_http(request: Request, next: Next) -> Response {
    let method = request.method().as_str().to_owned();
    let route = route_label(request.uri().path());
    let started = Instant::now();
    let response = next.run(request).await;
    HTTP_REQUESTS
        .with_label_values(&[method.as_str(), route, response.status().as_str()])
        .inc();
    HTTP_LATENCY
        .with_label_values(&[method.as_str(), route])
        .observe(started.elapsed().as_secs_f64());
    response
}

/// Render every registered metric in the Prometheus text format.
pub fn render() -> (String, String) {
    let encoder = TextEncoder::new();
    let mut buffer = Vec::new();
    // Encoding into a Vec only fails on malformed metric families, which the
    // registry never produces.
    let _ = encoder.encode(&prometheus::gather(), &mut buffer);
    (
        encoder.format_type().to_owned(),
        String::from_utf8_lossy(&buffer).into_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_paths_share_one_label() {
        assert_eq!(route_label("/v1/chat"), "/v1/chat");
        assert_eq!(route_label("/wp-admin/x"), UNMATCHED);
        assert_eq!(route_label("/v1/models"), "/v1/models");
        assert_eq!(route_label("/v1/models/openai/gpt-4o"), "/v1/models/{id}");
    }
}
