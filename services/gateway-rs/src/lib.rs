//! VanLLM gateway data plane. See docs/adr/005-rust-gateway.md.

pub mod api;
pub mod circuit_breaker;
pub mod clients;
pub mod config;
pub mod error;
pub mod metrics;
pub mod non_generative;
pub mod orchestrator;
pub mod policy;
pub mod policy_cache;
pub mod rate_limiter;
pub mod streaming;
pub mod usage;

use std::sync::Arc;

use redis::aio::{ConnectionManager, ConnectionManagerConfig};

use crate::api::AppState;
use crate::circuit_breaker::CircuitBreaker;
use crate::clients::guardrail::GuardrailClient;
use crate::clients::llm::LlmClient;
use crate::clients::management::ManagementClient;
use crate::config::Settings;
use crate::orchestrator::{Dependencies, StreamSettings};
use crate::policy_cache::PolicyCache;
use crate::rate_limiter::RateLimiter;
use crate::usage::UsageRecorder;

/// Build the application state from settings. Nothing connects yet: Redis,
/// the guardrail, and management are reached on first use, so the gateway
/// starts while its dependencies are still coming up. Starts the usage
/// delivery task, so it must be called inside a Tokio runtime.
pub fn build_state(settings: &Settings) -> Result<(Arc<AppState>, redis::Client), String> {
    let breaker = |name| {
        CircuitBreaker::new(
            name,
            settings.circuit_failure_threshold,
            settings.circuit_reset_timeout,
            settings.circuit_half_open_max_calls,
        )
    };
    let management = ManagementClient::new(
        &settings.management_base_url,
        settings.management_timeout,
        &settings.management_service_token,
    )?;
    let deps = Dependencies {
        guardrail: GuardrailClient::new(
            &settings.guardrail_uri(),
            settings.guardrail_timeout,
            &settings.guardrail_service_token,
        )?,
        guardrail_breaker: breaker("guardrail"),
        llm: LlmClient::new(
            &settings.litellm_base_url,
            &settings.litellm_api_key,
            settings.litellm_timeout,
        )?,
        llm_breaker: breaker("litellm"),
        embedding_breaker: breaker("litellm-embeddings"),
        moderation_breaker: breaker("litellm-moderations"),
        rerank_breaker: breaker("litellm-rerank"),
        non_generative_scan_concurrency: settings.non_generative_scan_concurrency,
        stream: StreamSettings {
            window_chars: settings.stream_window_chars,
            first_window_chars: settings
                .stream_first_window_chars
                .min(settings.stream_window_chars),
            context_chars: settings.stream_context_chars,
        },
        usage: UsageRecorder::start(
            management.clone(),
            settings.usage_flush_interval,
            settings.usage_queue_size,
        ),
    };

    let redis_client = redis::Client::open(settings.redis_url.as_str())
        .map_err(|e| format!("GATEWAY_REDIS_URL: {e}"))?;
    let redis_config = ConnectionManagerConfig::new()
        .set_connection_timeout(Some(std::time::Duration::from_secs(1)))
        .set_number_of_retries(1);
    let redis = ConnectionManager::new_lazy_with_config(redis_client.clone(), redis_config)
        .map_err(|e| format!("redis: {e}"))?;

    let policy_cache = Arc::new(PolicyCache::new(
        management.clone(),
        settings.policy_cache_ttl,
        settings.policy_invalidation_channel_prefix.clone(),
    ));
    let state = AppState {
        api_key_header: settings.api_key_header.clone(),
        api_key_pepper: settings.api_key_pepper.clone(),
        non_generative_max_body_bytes: settings.non_generative_max_body_bytes,
        management,
        policy_cache,
        rate_limiter: RateLimiter::new(redis.clone()),
        redis,
        deps: Arc::new(deps),
    };
    Ok((Arc::new(state), redis_client))
}
