//! gRPC client for the guardrail service, generated from proto/guardrail.proto.
//!
//! Translates proto messages into the gateway's own types. Every call has a
//! deadline. Failures are typed so the guardrail gate can apply the tenant
//! fail mode to all of them.

use std::time::Duration;

use serde_json::{Map, Value};
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request};
use uuid::Uuid;

use crate::error::GatewayError;
use crate::policy::Direction;

pub mod proto {
    tonic::include_proto!("vanllm.guardrail.v1");
}

use proto::guardrail_service_client::GuardrailServiceClient;

const TARGET: &str = "guardrail";

/// The verdict of a scan, ordered by severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum Verdict {
    #[serde(rename = "PASS")]
    Pass,
    #[serde(rename = "FLAG")]
    Flag,
    #[serde(rename = "REDACT")]
    Redact,
    #[serde(rename = "BLOCK")]
    Block,
}

impl Verdict {
    /// Decode a proto verdict. VERDICT_UNSPECIFIED (0) is also what an unset
    /// field decodes to, so it, and any value this version does not know,
    /// fails closed as BLOCK.
    pub fn from_proto(value: i32) -> Self {
        match proto::Verdict::try_from(value) {
            Ok(proto::Verdict::Pass) => Self::Pass,
            Ok(proto::Verdict::Flag) => Self::Flag,
            Ok(proto::Verdict::Redact) => Self::Redact,
            Ok(proto::Verdict::Block | proto::Verdict::Unspecified) | Err(_) => Self::Block,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Flag => "FLAG",
            Self::Redact => "REDACT",
            Self::Block => "BLOCK",
        }
    }
}

/// One scan call: the main content plus further texts scanned separately.
#[derive(Debug)]
pub struct ScanRequest<'a> {
    pub turn_id: Uuid,
    pub tenant_id: &'a str,
    pub conversation_id: Option<Uuid>,
    pub guardrail_ids: Vec<String>,
    pub content: String,
    pub direction: Direction,
    pub parameters: Vec<(String, Map<String, Value>)>,
    pub extra_contents: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ScannerResult {
    pub verdict: Option<Verdict>,
    pub triggered_rules: Vec<String>,
    pub redacted_content: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct SegmentResult {
    pub verdict: Option<Verdict>,
    pub triggered_rules: Vec<String>,
    pub redacted_content: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ScanResponse {
    pub results: Vec<ScannerResult>,
    pub overall_verdict: Verdict,
    pub total_latency_ms: i64,
    /// One entry per request extra content, in the same order.
    pub extra_results: Vec<SegmentResult>,
}

#[derive(Clone, Debug)]
pub struct GuardrailClient {
    client: GuardrailServiceClient<Channel>,
    timeout: Duration,
    authorization: MetadataValue<tonic::metadata::Ascii>,
}

impl GuardrailClient {
    /// Create a client. The channel connects lazily, so the gateway starts
    /// even while the guardrail service is still coming up.
    pub fn new(uri: &str, timeout: Duration, service_token: &str) -> Result<Self, String> {
        let channel = Endpoint::from_shared(uri.to_owned())
            .map_err(|e| format!("{uri}: {e}"))?
            .connect_timeout(timeout)
            .connect_lazy();
        let mut authorization: MetadataValue<_> = format!("Bearer {service_token}")
            .parse()
            .map_err(|_| "the guardrail service token is not a valid header value")?;
        authorization.set_sensitive(true);
        Ok(Self {
            client: GuardrailServiceClient::new(channel),
            timeout,
            authorization,
        })
    }

    pub async fn scan_batch(&self, scan: ScanRequest<'_>) -> Result<ScanResponse, GatewayError> {
        let expected_segments = scan.extra_contents.len();
        let mut request = Request::new(proto::BatchScanRequest {
            turn_id: scan.turn_id.to_string(),
            tenant_id: scan.tenant_id.to_owned(),
            guardrail_ids: scan.guardrail_ids,
            content: scan.content,
            direction: match scan.direction {
                Direction::Input => proto::Direction::Input,
                Direction::Output => proto::Direction::Output,
            } as i32,
            params: scan
                .parameters
                .into_iter()
                .map(|(guardrail_id, parameters)| proto::GuardrailParams {
                    guardrail_id,
                    parameters_json: Value::Object(parameters).to_string(),
                })
                .collect(),
            conversation_id: scan
                .conversation_id
                .map(|id| id.to_string())
                .unwrap_or_default(),
            extra_contents: scan.extra_contents,
        });
        request.set_timeout(self.timeout);
        request
            .metadata_mut()
            .insert("authorization", self.authorization.clone());

        // The deadline also covers connecting, which set_timeout does not.
        let mut client = self.client.clone();
        let response = match tokio::time::timeout(self.timeout, client.scan_batch(request)).await {
            Err(_) => {
                return Err(GatewayError::upstream(
                    TARGET,
                    "guardrail unavailable: deadline exceeded",
                ));
            }
            Ok(Err(status)) => return Err(Self::status_error(&status)),
            Ok(Ok(response)) => response.into_inner(),
        };

        if response.extra_results.len() != expected_segments {
            // An older guardrail ignores extra_contents (an unknown field) and
            // returns no results for them. Treating that as a clean scan would
            // let unscanned messages through, so fail and let the tenant fail
            // mode decide.
            return Err(GatewayError::Guardrail {
                code: "guardrail_incomplete_scan",
                message: format!(
                    "guardrail returned {} results for {expected_segments} extra contents",
                    response.extra_results.len()
                ),
            });
        }
        Ok(Self::from_proto(response))
    }

    fn status_error(status: &tonic::Status) -> GatewayError {
        match status.code() {
            Code::Unavailable | Code::DeadlineExceeded => GatewayError::upstream(
                TARGET,
                format!("guardrail unavailable: {}", status.message()),
            ),
            Code::Unauthenticated => {
                // A configuration error, not an outage: every scan will fail and
                // fail open tenants will go unscanned. Make it impossible to miss.
                tracing::error!(
                    hint = "GATEWAY_GUARDRAIL_SERVICE_TOKEN must match GUARDRAIL_SERVICE_TOKEN",
                    "guardrail_auth_rejected"
                );
                GatewayError::Guardrail {
                    code: "guardrail_auth_failed",
                    message: "guardrail rejected the service token".into(),
                }
            }
            _ => GatewayError::Guardrail {
                code: "guardrail_rpc_error",
                message: format!("guardrail scan failed: {}", status.message()),
            },
        }
    }

    fn from_proto(response: proto::BatchScanResponse) -> ScanResponse {
        ScanResponse {
            results: response
                .results
                .into_iter()
                .map(|r| ScannerResult {
                    verdict: Some(Verdict::from_proto(r.verdict)),
                    triggered_rules: r.triggered_rules,
                    redacted_content: r.has_redacted_content.then_some(r.redacted_content),
                })
                .collect(),
            overall_verdict: Verdict::from_proto(response.overall_verdict),
            total_latency_ms: i64::from(response.total_latency_ms),
            extra_results: response
                .extra_results
                .into_iter()
                .map(|s| SegmentResult {
                    verdict: Some(Verdict::from_proto(s.verdict)),
                    triggered_rules: s.triggered_rules,
                    redacted_content: s.has_redacted_content.then_some(s.redacted_content),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_and_unset_verdicts_fail_closed() {
        assert_eq!(Verdict::from_proto(0), Verdict::Block);
        assert_eq!(Verdict::from_proto(1), Verdict::Pass);
        assert_eq!(Verdict::from_proto(3), Verdict::Redact);
        assert_eq!(Verdict::from_proto(99), Verdict::Block);
    }

    #[test]
    fn severity_order_matches_vanllm_commons() {
        assert!(Verdict::Pass < Verdict::Flag);
        assert!(Verdict::Flag < Verdict::Redact);
        assert!(Verdict::Redact < Verdict::Block);
    }
}
