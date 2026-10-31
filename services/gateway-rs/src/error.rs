//! Domain errors and their HTTP translation.
//!
//! Every error carries the same stable code as its Python counterpart, and
//! [`IntoResponse`] maps each to the status code and headers the Python
//! gateway's error middleware uses, with the body
//! `{"error": code, "message": text}`. The OpenAI compatible route uses
//! [`GatewayError::into_openai_response`] instead, so OpenAI SDKs raise their
//! usual exceptions.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    /// The tenant exceeded a rate limit.
    #[error("{message}")]
    RateLimited {
        message: String,
        retry_after_seconds: u64,
    },
    /// A key's or tenant's budget is used up. Not worth retrying until the
    /// budget starts over, so there is no Retry-After.
    #[error("{message}")]
    BudgetExceeded { message: String },
    /// A dependency could not be reached or answered with an error.
    #[error("{message}")]
    UpstreamUnavailable {
        target: &'static str,
        message: String,
        retry_after_seconds: u64,
    },
    /// The model rejected the request itself (a bad parameter, an unknown
    /// model). The OpenAI route returns the model's status and body as they
    /// came; the legacy routes report it as unavailable, as the Python
    /// gateway does.
    #[error("litellm returned {status}")]
    UpstreamRejected { status: u16, body: Value },
    /// A circuit breaker is short circuiting calls to a dependency.
    #[error("circuit open for {target}")]
    CircuitOpen { target: &'static str },
    /// The caller is authenticated but not allowed to do this.
    #[error("{message}")]
    Forbidden { code: &'static str, message: String },
    /// The tenant has no active policy.
    #[error("{message}")]
    PolicyNotFound { message: String },
    /// The guardrail service failed for a reason other than being unreachable.
    /// The guardrail gate turns this into the tenant fail mode.
    #[error("{message}")]
    Guardrail { code: &'static str, message: String },
    /// The request body is not valid.
    #[error("{message}")]
    InvalidRequest { message: String },
    /// Anything else. Logged, and returned as a 500.
    #[error("{message}")]
    Internal { code: &'static str, message: String },
}

impl GatewayError {
    /// The stable machine readable code, matching vanllm_commons.errors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::RateLimited { .. } => "rate_limited",
            Self::BudgetExceeded { .. } => "budget_exceeded",
            Self::UpstreamUnavailable { .. } | Self::UpstreamRejected { .. } => {
                "upstream_unavailable"
            }
            Self::CircuitOpen { .. } => "circuit_open",
            Self::Forbidden { code, .. }
            | Self::Guardrail { code, .. }
            | Self::Internal { code, .. } => code,
            Self::PolicyNotFound { .. } => "policy_not_found",
            Self::InvalidRequest { .. } => "invalid_request",
        }
    }

    pub fn upstream(target: &'static str, message: impl Into<String>) -> Self {
        Self::UpstreamUnavailable {
            target,
            message: message.into(),
            retry_after_seconds: 1,
        }
    }

    fn status_and_retry_after(&self) -> (StatusCode, Option<u64>) {
        match self {
            Self::RateLimited {
                retry_after_seconds,
                ..
            } => (StatusCode::TOO_MANY_REQUESTS, Some(*retry_after_seconds)),
            Self::BudgetExceeded { .. } => (StatusCode::TOO_MANY_REQUESTS, None),
            Self::UpstreamUnavailable {
                retry_after_seconds,
                ..
            } => (StatusCode::SERVICE_UNAVAILABLE, Some(*retry_after_seconds)),
            Self::UpstreamRejected { .. } => (StatusCode::SERVICE_UNAVAILABLE, Some(2)),
            Self::CircuitOpen { .. } => (StatusCode::SERVICE_UNAVAILABLE, Some(5)),
            Self::Forbidden { .. } => (StatusCode::FORBIDDEN, None),
            Self::PolicyNotFound { .. } => (StatusCode::NOT_FOUND, None),
            Self::InvalidRequest { .. } => (StatusCode::UNPROCESSABLE_ENTITY, None),
            Self::Guardrail { .. } | Self::Internal { .. } => {
                (StatusCode::INTERNAL_SERVER_ERROR, None)
            }
        }
    }
}

/// A JSON error body with a status code, used for errors raised outside the
/// domain layer (authentication) as well as by [`GatewayError`].
pub fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        axum::Json(json!({ "error": code, "message": message })),
    )
        .into_response()
}

/// An OpenAI shaped error body:
/// `{"error": {"message", "type", "param", "code"}}`.
pub fn openai_error_response(status: StatusCode, code: &str, message: &str) -> Response {
    let kind = match status {
        // OpenAI's type for spend that is used up; clients treat it as not
        // worth retrying, unlike a rate limit.
        StatusCode::TOO_MANY_REQUESTS if code == "budget_exceeded" => "insufficient_quota",
        StatusCode::UNAUTHORIZED => "authentication_error",
        StatusCode::FORBIDDEN => "permission_error",
        StatusCode::NOT_FOUND => "not_found_error",
        StatusCode::TOO_MANY_REQUESTS => "rate_limit_error",
        s if s.is_client_error() => "invalid_request_error",
        _ => "api_error",
    };
    let body =
        json!({ "error": { "message": message, "type": kind, "param": null, "code": code } });
    (status, Json(body)).into_response()
}

impl GatewayError {
    fn respond(self, render: fn(StatusCode, &str, &str) -> Response, openai: bool) -> Response {
        let (mut status, retry_after) = self.status_and_retry_after();
        if openai && status == StatusCode::UNPROCESSABLE_ENTITY {
            // OpenAI reports invalid requests as 400.
            status = StatusCode::BAD_REQUEST;
        }
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!(code = self.code(), message = %self, "unhandled_gateway_error");
        }
        let mut response = render(status, self.code(), &self.to_string());
        if let Some(seconds) = retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }

    /// The response for the OpenAI compatible route. A request the model
    /// rejected is passed back with the model's own status and body.
    pub fn into_openai_response(self) -> Response {
        if let Self::UpstreamRejected { status, body } = self {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            return (status, Json(body)).into_response();
        }
        self.respond(openai_error_response, true)
    }
}

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        self.respond(error_response, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(err: GatewayError) -> (StatusCode, Option<String>) {
        let response = err.into_response();
        let retry = response
            .headers()
            .get(header::RETRY_AFTER)
            .map(|v| v.to_str().unwrap().to_owned());
        (response.status(), retry)
    }

    #[test]
    fn statuses_and_retry_after_match_the_python_gateway() {
        let limited = GatewayError::RateLimited {
            message: "x".into(),
            retry_after_seconds: 60,
        };
        assert_eq!(
            parts(limited),
            (StatusCode::TOO_MANY_REQUESTS, Some("60".into()))
        );
        let upstream = GatewayError::UpstreamUnavailable {
            target: "litellm",
            message: "x".into(),
            retry_after_seconds: 2,
        };
        assert_eq!(
            parts(upstream),
            (StatusCode::SERVICE_UNAVAILABLE, Some("2".into()))
        );
        let open = GatewayError::CircuitOpen { target: "litellm" };
        assert_eq!(
            parts(open),
            (StatusCode::SERVICE_UNAVAILABLE, Some("5".into()))
        );
        let missing = GatewayError::PolicyNotFound {
            message: "x".into(),
        };
        assert_eq!(parts(missing), (StatusCode::NOT_FOUND, None));
    }
}
