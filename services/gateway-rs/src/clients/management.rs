//! HTTP client for the management control plane: API key verification and
//! tenant policy fetches. Every call is bounded by a timeout.

use std::time::Duration;

use reqwest::{StatusCode, Url, header};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::GatewayError;
use crate::policy::TenantPolicy;
use crate::usage::UsageEvent;

const TARGET: &str = "management";

/// What a key may do, beyond its tenant's policy. The default, no scope,
/// allows every model and adds no rate limits.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct KeyScope {
    pub key_id: Option<Uuid>,
    /// Empty allows every model.
    #[serde(default)]
    pub allowed_models: Vec<String>,
    /// Zero means no limit beyond the tenant's.
    #[serde(default)]
    pub requests_per_minute: u64,
    #[serde(default)]
    pub tokens_per_minute: u64,
    /// The key's and its tenant's budgets, where they have one.
    #[serde(default)]
    pub budgets: Vec<BudgetState>,
    /// With a budget, the models that have a price. Use of any other model
    /// could not be counted against the budget, so it is refused.
    #[serde(default)]
    pub priced_models: Option<Vec<String>>,
}

/// One budget and how much of it is spent. Management decides whether it is
/// used up, in exact decimals; the amounts are only for the message.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct BudgetState {
    /// "key" or "tenant".
    pub subject: String,
    /// USD as a decimal string.
    pub limit_usd: String,
    pub spent_usd: String,
    pub period: String,
    pub resets_at: Option<String>,
    pub exceeded: bool,
}

impl KeyScope {
    pub fn allows_model(&self, model: &str) -> bool {
        self.allowed_models.is_empty() || self.allowed_models.iter().any(|m| m == model)
    }

    /// Whether the key's budgets can count this model's use: always without
    /// a budget, and otherwise only when the model has a price.
    pub fn can_price(&self, model: &str) -> bool {
        self.priced_models
            .as_ref()
            .is_none_or(|priced| priced.iter().any(|m| m == model))
    }

    /// The first budget that is used up, if any.
    pub fn exceeded_budget(&self) -> Option<&BudgetState> {
        self.budgets.iter().find(|b| b.exceeded)
    }
}

impl BudgetState {
    /// Why a request is refused, for the caller.
    pub fn refusal(&self) -> String {
        let owner = if self.subject == "tenant" {
            "tenant"
        } else {
            "API key"
        };
        let period = match self.period.as_str() {
            "day" => "daily ",
            "week" => "weekly ",
            "month" => "monthly ",
            _ => "",
        };
        let resets = self
            .resets_at
            .as_deref()
            .map(|at| format!("; it resets at {at}"))
            .unwrap_or_default();
        format!(
            "the {owner}'s {period}budget of ${} is used up{resets}",
            usd(&self.limit_usd)
        )
    }
}

/// A decimal amount without trailing zeros: 10.500000000 is 10.5.
fn usd(amount: &str) -> &str {
    if amount.contains('.') {
        amount.trim_end_matches('0').trim_end_matches('.')
    } else {
        amount
    }
}

/// A key management accepted: its tenant and its scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedKey {
    pub tenant_id: String,
    pub scope: KeyScope,
}

/// Management's answer to verify and resolve.
#[derive(Debug, Deserialize)]
struct AuthAnswer {
    valid: bool,
    #[serde(default)]
    tenant_id: Option<String>,
    /// Absent from a management that predates scoped keys, which has none.
    #[serde(default)]
    key: Option<KeyScope>,
}

#[derive(Clone, Debug)]
pub struct ManagementClient {
    http: reqwest::Client,
    base_url: Url,
}

impl ManagementClient {
    pub fn new(base_url: &str, timeout: Duration, service_token: &str) -> Result<Self, String> {
        let mut headers = header::HeaderMap::new();
        let mut auth = header::HeaderValue::from_str(&format!("Bearer {service_token}"))
            .map_err(|_| "the management service token is not a valid header value")?;
        auth.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, auth);
        let http = super::http_client()
            .timeout(timeout)
            .default_headers(headers)
            .build()
            .map_err(|e| e.to_string())?;
        let base_url = Url::parse(base_url).map_err(|e| format!("{base_url}: {e}"))?;
        Ok(Self { http, base_url })
    }

    /// `base_url` joined with path segments, each percent encoded, so a tenant
    /// id cannot change which route is called.
    fn url(&self, segments: &[&str]) -> Url {
        let mut url = self.base_url.clone();
        url.path_segments_mut()
            .expect("an http base URL has path segments")
            .pop_if_empty()
            .extend(segments);
        url
    }

    /// Fetch the active policy for a tenant.
    pub async fn get_policy(&self, tenant_id: &str) -> Result<TenantPolicy, GatewayError> {
        let url = self.url(&["v1", "tenants", tenant_id, "policy"]);
        let response = self.http.get(url).send().await.map_err(|e| {
            GatewayError::upstream(TARGET, format!("management transport error: {e}"))
        })?;
        match response.status() {
            StatusCode::NOT_FOUND => {
                return Err(GatewayError::PolicyNotFound {
                    message: format!("no active policy for tenant {tenant_id}"),
                });
            }
            status if !status.is_success() => {
                return Err(GatewayError::upstream(
                    TARGET,
                    format!("management returned {}", status.as_u16()),
                ));
            }
            _ => {}
        }
        let body = response.bytes().await.map_err(|e| {
            GatewayError::upstream(TARGET, format!("management transport error: {e}"))
        })?;
        serde_json::from_slice(&body).map_err(|e| GatewayError::Internal {
            code: "invalid_policy",
            message: format!("policy for tenant {tenant_id} does not match the schema: {e}"),
        })
    }

    /// Verify a hashed API key against the tenant it claims. None means the
    /// key is not valid for the tenant (unknown, revoked, expired, or the
    /// tenant is suspended).
    ///
    /// Both calls tell management this gateway enforces key scopes; scoped
    /// keys are only valid for gateways that do.
    pub async fn verify_api_key(
        &self,
        tenant_id: &str,
        key_hash: &str,
    ) -> Result<Option<VerifiedKey>, GatewayError> {
        let body = json!({ "tenant_id": tenant_id, "key_hash": key_hash, "enforces_scopes": true });
        let answer = self.auth_call("verify", &body).await?;
        Ok(answer.filter(|a| a.valid).map(|a| VerifiedKey {
            tenant_id: tenant_id.to_owned(),
            scope: a.key.unwrap_or_default(),
        }))
    }

    /// A hashed API key's tenant and scope, from the key alone, or None when
    /// the key is not valid.
    pub async fn resolve_api_key(
        &self,
        key_hash: &str,
    ) -> Result<Option<VerifiedKey>, GatewayError> {
        let body = json!({ "key_hash": key_hash, "enforces_scopes": true });
        let answer = self.auth_call("resolve", &body).await?;
        Ok(answer.filter(|a| a.valid).and_then(|a| {
            Some(VerifiedKey {
                tenant_id: a.tenant_id?,
                scope: a.key.unwrap_or_default(),
            })
        }))
    }

    /// Store a batch of usage events. Management skips events it already has,
    /// so a batch that may or may not have arrived can be sent again.
    pub async fn record_usage(&self, events: &[UsageEvent]) -> Result<(), GatewayError> {
        let response = self
            .http
            .post(self.url(&["v1", "usage", "events"]))
            .json(&json!({ "events": events }))
            .send()
            .await
            .map_err(|e| GatewayError::upstream(TARGET, format!("management usage error: {e}")))?;
        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(GatewayError::upstream(
                TARGET,
                format!("management usage returned {}", status.as_u16()),
            ))
        }
    }

    /// POST to /v1/auth/{action}. None when management refuses the gateway's
    /// token (treated as an invalid key, as in the Python gateway).
    async fn auth_call(
        &self,
        action: &str,
        body: &Value,
    ) -> Result<Option<AuthAnswer>, GatewayError> {
        let unavailable =
            |e: String| GatewayError::upstream(TARGET, format!("management auth error: {e}"));
        let response = self
            .http
            .post(self.url(&["v1", "auth", action]))
            .json(body)
            .send()
            .await
            .map_err(|e| unavailable(e.to_string()))?;
        let status = response.status();
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(unavailable(format!("status {}", status.as_u16())));
        }
        let answer = response
            .json()
            .await
            .map_err(|e| unavailable(e.to_string()))?;
        Ok(Some(answer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_ids_are_encoded_as_one_path_segment() {
        let client =
            ManagementClient::new("http://management:8003", Duration::from_secs(1), "t").unwrap();
        let url = client.url(&["v1", "tenants", "../auth/verify?x", "policy"]);
        assert_eq!(
            url.as_str(),
            "http://management:8003/v1/tenants/..%2Fauth%2Fverify%3Fx/policy"
        );
    }

    #[test]
    fn a_key_without_an_allowlist_may_use_any_model() {
        let open = KeyScope::default();
        assert!(open.allows_model("gpt-4o"));
        let scoped = KeyScope {
            allowed_models: vec!["mock-model".into()],
            ..KeyScope::default()
        };
        assert!(scoped.allows_model("mock-model"));
        assert!(!scoped.allows_model("gpt-4o"));
        assert!(!scoped.allows_model("Mock-Model"));
        assert!(!scoped.allows_model(""));
    }

    #[test]
    fn answers_from_management_without_a_scope_mean_no_scope() {
        let answer: AuthAnswer = serde_json::from_value(json!({"valid": true})).unwrap();
        assert_eq!(answer.key.unwrap_or_default(), KeyScope::default());
        let answer: AuthAnswer = serde_json::from_value(json!({
            "valid": true,
            "tenant_id": "t1",
            "key": {
                "key_id": "6f1f6c1e-2d0e-4c55-9b51-6c4f5d1a7e10",
                "allowed_models": ["a"],
                "requests_per_minute": 5,
                "tokens_per_minute": 0
            }
        }))
        .unwrap();
        let scope = answer.key.unwrap();
        assert_eq!(scope.allowed_models, ["a"]);
        assert_eq!(scope.requests_per_minute, 5);
        assert!(scope.key_id.is_some());
        assert!(scope.budgets.is_empty());
        assert!(scope.can_price("anything"));
    }

    #[test]
    fn budgets_refuse_unpriced_models_and_explain_themselves() {
        let scope: KeyScope = serde_json::from_value(json!({
            "budgets": [
                {"subject": "key", "limit_usd": "10.000000000", "spent_usd": "2.5",
                 "period": "month", "resets_at": "2026-11-01T00:00:00Z", "exceeded": false},
                {"subject": "tenant", "limit_usd": "100.500000000", "spent_usd": "100.5",
                 "period": "total", "resets_at": null, "exceeded": true}
            ],
            "priced_models": ["a"]
        }))
        .unwrap();
        assert!(scope.can_price("a"));
        assert!(!scope.can_price("b"));
        let budget = scope.exceeded_budget().unwrap();
        assert_eq!(budget.subject, "tenant");
        assert_eq!(budget.refusal(), "the tenant's budget of $100.5 is used up");
        assert_eq!(
            scope.budgets[0].refusal(),
            "the API key's monthly budget of $10 is used up; it resets at 2026-11-01T00:00:00Z"
        );
        assert_eq!(usd("7"), "7");
    }
}
