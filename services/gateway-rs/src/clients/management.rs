//! HTTP client for the management control plane: API key verification and
//! tenant policy fetches. Every call is bounded by a timeout.

use std::time::Duration;

use reqwest::{StatusCode, Url, header};
use serde_json::{Value, json};

use crate::error::GatewayError;
use crate::policy::TenantPolicy;

const TARGET: &str = "management";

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

    /// Verify a hashed API key. Ok(false) means the key is not valid for the
    /// tenant (unknown, revoked, or the tenant is suspended).
    pub async fn verify_api_key(
        &self,
        tenant_id: &str,
        key_hash: &str,
    ) -> Result<bool, GatewayError> {
        let body = json!({ "tenant_id": tenant_id, "key_hash": key_hash });
        let answer = self.auth_call("verify", &body).await?;
        Ok(answer.is_some_and(|a| a.get("valid").and_then(Value::as_bool) == Some(true)))
    }

    /// The tenant of a hashed API key, from the key alone, or None when the
    /// key is not valid.
    pub async fn resolve_api_key(&self, key_hash: &str) -> Result<Option<String>, GatewayError> {
        let answer = self
            .auth_call("resolve", &json!({ "key_hash": key_hash }))
            .await?;
        Ok(answer
            .filter(|a| a.get("valid").and_then(Value::as_bool) == Some(true))
            .and_then(|a| {
                a.get("tenant_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            }))
    }

    /// POST to /v1/auth/{action}. None when management refuses the gateway's
    /// token (treated as an invalid key, as in the Python gateway).
    async fn auth_call(&self, action: &str, body: &Value) -> Result<Option<Value>, GatewayError> {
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
}
