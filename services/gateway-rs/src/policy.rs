//! The tenant policy, mirroring vanllm_commons.schemas.policy.
//!
//! Unknown fields are rejected, as in the pydantic model, so a field added on
//! the Python side without this side fails loudly instead of being ignored.

use serde::Deserialize;
use serde_json::{Map, Value};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    Parallel,
    #[default]
    Sequential,
    Conditional,
}

impl ExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Parallel => "parallel",
            Self::Sequential => "sequential",
            Self::Conditional => "conditional",
        }
    }
}

/// What to do when the guardrail service cannot answer.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailMode {
    /// Treat the scan as PASS so traffic keeps flowing.
    FailOpen,
    /// Treat the scan as BLOCK so unsafe content cannot slip through.
    #[default]
    FailClosed,
}

impl FailMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FailOpen => "fail_open",
            Self::FailClosed => "fail_closed",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardrailConfig {
    pub guardrail_id: String,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    /// Validated as part of the schema; the gateway goes by which list
    /// (input or output) a guardrail is in.
    #[allow(dead_code)]
    #[serde(default = "input_only")]
    pub direction: Vec<String>,
    #[serde(default)]
    pub parameters: Map<String, Value>,
}

/// One stage of a conditional policy. The stage's guardrails run in
/// parallel; the stage may also start the LLM call.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionStage {
    pub name: String,
    #[serde(default)]
    pub guardrail_ids: Vec<String>,
    #[serde(default)]
    pub run_llm: bool,
    /// When true, a BLOCK verdict in this stage halts the pipeline.
    #[serde(default = "enabled_by_default")]
    pub blocking: bool,
}

/// Per tenant limits. Zero disables a limit.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    #[serde(default = "default_rpm")]
    pub requests_per_minute: u64,
    #[serde(default = "default_tpm")]
    pub tokens_per_minute: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            requests_per_minute: default_rpm(),
            tokens_per_minute: default_tpm(),
        }
    }
}

/// The guardrails to run on some text, and the parameters of those that
/// define any.
pub type GuardrailSelection = (Vec<String>, Vec<(String, Map<String, Value>)>);

/// Guardrail ids whose scanner looks for PII, which the routes that generate
/// no text would send to the provider, and on into a vector store. Mirrors
/// vanllm_commons.schemas.policy.REDACTING_GUARDRAILS; a guardrail test checks
/// that they match.
const REDACTING_GUARDRAILS: &[&str] = &["pii-v1"];

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantPolicy {
    pub tenant_id: String,
    pub version: u64,
    #[serde(default)]
    pub execution_mode: ExecutionMode,
    #[serde(default)]
    pub input_guardrails: Vec<GuardrailConfig>,
    #[serde(default)]
    pub output_guardrails: Vec<GuardrailConfig>,
    /// The guardrails for text sent to a model that generates none: embeddings,
    /// moderations, and rerank. None means the enabled input guardrails that
    /// look for PII; an empty list scans nothing.
    #[serde(default)]
    pub non_generative_guardrails: Option<Vec<GuardrailConfig>>,
    #[serde(default)]
    pub stages: Vec<ExecutionStage>,
    #[serde(default)]
    pub fail_mode: FailMode,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default = "default_model")]
    pub default_model: String,
}

/// Direction of scanned content relative to the model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Input,
    Output,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Output => "output",
        }
    }
}

impl TenantPolicy {
    pub fn enabled_input_ids(&self) -> Vec<String> {
        enabled_ids(&self.input_guardrails)
    }

    pub fn enabled_output_ids(&self) -> Vec<String> {
        enabled_ids(&self.output_guardrails)
    }

    /// Parameters for each enabled guardrail of a direction that defines any.
    pub fn guardrail_parameters(&self, direction: Direction) -> Vec<(String, Map<String, Value>)> {
        let configs = match direction {
            Direction::Input => &self.input_guardrails,
            Direction::Output => &self.output_guardrails,
        };
        configs
            .iter()
            .filter(|g| g.enabled && !g.parameters.is_empty())
            .map(|g| (g.guardrail_id.clone(), g.parameters.clone()))
            .collect()
    }

    /// Whether any guardrail would scan the input of a generation turn. Only
    /// then is text that a guardrail cannot read, such as token ids, a way
    /// around them.
    pub fn scans_input(&self) -> bool {
        !self.enabled_input_ids().is_empty()
            || (self.execution_mode == ExecutionMode::Conditional
                && self
                    .stages
                    .iter()
                    .any(|stage| !self.enabled_stage_ids(stage).is_empty()))
    }

    /// The guardrails to run on text sent to a model that generates none.
    ///
    /// Without an explicit list, only the input guardrails that look for PII
    /// run. This text is stored or scored, not followed as instructions, so
    /// the other input guardrails would slow ingestion and flag documents for
    /// little gain; PII is what leaves for the provider either way.
    pub fn non_generative_scan(&self) -> GuardrailSelection {
        let configs: Vec<&GuardrailConfig> = match &self.non_generative_guardrails {
            Some(configs) => configs.iter().filter(|g| g.enabled).collect(),
            None => self
                .input_guardrails
                .iter()
                .filter(|g| g.enabled && REDACTING_GUARDRAILS.contains(&g.guardrail_id.as_str()))
                .collect(),
        };
        let ids = configs.iter().map(|g| g.guardrail_id.clone()).collect();
        let parameters = configs
            .iter()
            .filter(|g| !g.parameters.is_empty())
            .map(|g| (g.guardrail_id.clone(), g.parameters.clone()))
            .collect();
        (ids, parameters)
    }

    /// The guardrails of a stage that should actually run: those not
    /// disabled among the input guardrails.
    pub fn enabled_stage_ids(&self, stage: &ExecutionStage) -> Vec<String> {
        let disabled: Vec<&str> = self
            .input_guardrails
            .iter()
            .filter(|g| !g.enabled)
            .map(|g| g.guardrail_id.as_str())
            .collect();
        stage
            .guardrail_ids
            .iter()
            .filter(|id| !disabled.contains(&id.as_str()))
            .cloned()
            .collect()
    }

    /// The execution mode to use. A conditional policy without stages falls
    /// back to sequential, as in the Python gateway.
    pub fn resolved_mode(&self) -> ExecutionMode {
        if self.execution_mode == ExecutionMode::Conditional && self.stages.is_empty() {
            tracing::warn!(tenant_id = %self.tenant_id, "conditional_without_stages_falling_back");
            return ExecutionMode::Sequential;
        }
        self.execution_mode
    }
}

fn enabled_ids(configs: &[GuardrailConfig]) -> Vec<String> {
    configs
        .iter()
        .filter(|g| g.enabled)
        .map(|g| g.guardrail_id.clone())
        .collect()
}

fn enabled_by_default() -> bool {
    true
}

fn input_only() -> Vec<String> {
    vec!["input".into()]
}

fn default_rpm() -> u64 {
    600
}

fn default_tpm() -> u64 {
    200_000
}

fn default_model() -> String {
    "gpt-4o-mini".into()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn policy(value: Value) -> TenantPolicy {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn defaults_match_the_pydantic_model() {
        let p = policy(json!({"tenant_id": "t1", "version": 1}));
        assert_eq!(p.execution_mode, ExecutionMode::Sequential);
        assert_eq!(p.fail_mode, FailMode::FailClosed);
        assert_eq!(p.rate_limit.requests_per_minute, 600);
        assert_eq!(p.rate_limit.tokens_per_minute, 200_000);
        assert_eq!(p.default_model, "gpt-4o-mini");
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let result: Result<TenantPolicy, _> =
            serde_json::from_value(json!({"tenant_id": "t1", "version": 1, "surprise": true}));
        assert!(result.is_err());
    }

    #[test]
    fn disabled_guardrails_and_empty_parameters_are_left_out() {
        let p = policy(json!({
            "tenant_id": "t1",
            "version": 1,
            "input_guardrails": [
                {"guardrail_id": "pii-v1", "parameters": {"entities": ["US_SSN"]}},
                {"guardrail_id": "jailbreak", "enabled": false},
                {"guardrail_id": "toxicity"}
            ],
            "stages": [{"name": "s1", "guardrail_ids": ["jailbreak", "pii-v1"]}]
        }));
        assert_eq!(p.enabled_input_ids(), ["pii-v1", "toxicity"]);
        let params = p.guardrail_parameters(Direction::Input);
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].0, "pii-v1");
        assert_eq!(p.enabled_stage_ids(&p.stages[0]), ["pii-v1"]);
    }

    #[test]
    fn embeddings_default_to_the_enabled_pii_guardrail_only() {
        let p = policy(json!({
            "tenant_id": "t1",
            "version": 1,
            "input_guardrails": [
                {"guardrail_id": "pii-v1", "parameters": {"entities": ["US_SSN"]}},
                {"guardrail_id": "jailbreak-v1"}
            ]
        }));
        let (ids, parameters) = p.non_generative_scan();
        assert_eq!(ids, ["pii-v1"]);
        assert_eq!(parameters[0].1["entities"], json!(["US_SSN"]));

        let p = policy(json!({
            "tenant_id": "t1",
            "version": 1,
            "input_guardrails": [{"guardrail_id": "pii-v1", "enabled": false}]
        }));
        assert!(p.non_generative_scan().0.is_empty());
    }

    #[test]
    fn an_explicit_embedding_list_replaces_the_default() {
        let p = policy(json!({
            "tenant_id": "t1",
            "version": 1,
            "input_guardrails": [{"guardrail_id": "pii-v1"}],
            "non_generative_guardrails": [
                {"guardrail_id": "jailbreak-v1"},
                {"guardrail_id": "toxicity", "enabled": false}
            ]
        }));
        assert_eq!(p.non_generative_scan().0, ["jailbreak-v1"]);

        let p = policy(json!({
            "tenant_id": "t1",
            "version": 1,
            "input_guardrails": [{"guardrail_id": "pii-v1"}],
            "non_generative_guardrails": []
        }));
        assert!(
            p.non_generative_scan().0.is_empty(),
            "an empty list scans nothing"
        );

        // Management stores the unset field as null.
        let p = policy(json!({
            "tenant_id": "t1",
            "version": 1,
            "input_guardrails": [{"guardrail_id": "pii-v1"}],
            "non_generative_guardrails": null
        }));
        assert_eq!(p.non_generative_scan().0, ["pii-v1"]);
    }

    #[test]
    fn scanning_the_input_counts_stages_only_in_conditional_mode() {
        let scans = |value: Value| policy(value).scans_input();
        assert!(!scans(json!({"tenant_id": "t1", "version": 1})));
        assert!(scans(json!({
            "tenant_id": "t1", "version": 1,
            "input_guardrails": [{"guardrail_id": "pii-v1"}]
        })));
        assert!(!scans(json!({
            "tenant_id": "t1", "version": 1,
            "input_guardrails": [{"guardrail_id": "pii-v1", "enabled": false}]
        })));
        assert!(scans(json!({
            "tenant_id": "t1", "version": 1, "execution_mode": "conditional",
            "stages": [{"name": "s1", "guardrail_ids": ["pii-v1"]}]
        })));
        assert!(!scans(json!({
            "tenant_id": "t1", "version": 1,
            "stages": [{"name": "s1", "guardrail_ids": ["pii-v1"]}]
        })));
    }

    #[test]
    fn conditional_without_stages_runs_sequential() {
        let p = policy(json!({"tenant_id": "t1", "version": 1, "execution_mode": "conditional"}));
        assert_eq!(p.resolved_mode(), ExecutionMode::Sequential);
    }
}
