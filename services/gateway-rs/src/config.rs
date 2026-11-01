//! Gateway configuration, read once from `GATEWAY_*` environment variables.
//!
//! The names and defaults match the Python gateway's settings, so Compose and
//! Helm can run either gateway with the same environment. A value that does
//! not parse stops the gateway at startup rather than falling back silently.

use std::time::Duration;

/// Runtime configuration for the gateway.
#[derive(Clone, Debug)]
pub struct Settings {
    pub host: String,
    pub http_port: u16,
    pub log_level: String,

    pub guardrail_grpc_target: String,
    /// Bearer token sent on every guardrail scan. Must match GUARDRAIL_SERVICE_TOKEN.
    pub guardrail_service_token: String,
    pub litellm_base_url: String,
    /// Sent as a bearer token. LiteLLM refuses every call without it when it
    /// has a master key. Empty sends none, for a model server without auth.
    pub litellm_api_key: String,
    pub management_base_url: String,
    /// Bearer token for the management routes the gateway calls. Must match
    /// MANAGEMENT_SERVICE_TOKEN.
    pub management_service_token: String,

    /// Redis for rate limiting and policy invalidation pub/sub.
    pub redis_url: String,

    pub guardrail_timeout: Duration,
    pub litellm_timeout: Duration,
    pub management_timeout: Duration,

    pub circuit_failure_threshold: u32,
    pub circuit_reset_timeout: Duration,
    pub circuit_half_open_max_calls: u32,

    pub policy_cache_ttl: Duration,
    pub policy_invalidation_channel_prefix: String,

    /// Streamed replies are released in windows of about this many
    /// characters, each scanned before it is sent.
    pub stream_window_chars: usize,
    /// The first window of a reply, smaller so the first text arrives sooner.
    /// Each window after it doubles, up to `stream_window_chars`.
    pub stream_first_window_chars: usize,
    /// How much already released text each window is scanned with, so
    /// something spanning a window boundary is still seen whole.
    pub stream_context_chars: usize,

    /// How often queued usage events are sent to management.
    pub non_generative_max_body_bytes: usize,
    pub non_generative_scan_concurrency: usize,

    pub usage_flush_interval: Duration,
    /// How many usage events may wait to be sent; more are dropped.
    pub usage_queue_size: usize,

    /// Header carrying the caller's API key.
    pub api_key_header: String,
    /// Server side secret mixed into API key hashes.
    pub api_key_pepper: String,
}

/// A configuration value that is missing or does not parse.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{name} must be set")]
    Missing { name: String },
    #[error("{name}={value:?} is not a valid {kind}")]
    Invalid {
        name: String,
        value: String,
        kind: &'static str,
    },
}

impl Settings {
    /// Read settings from the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Read settings through `lookup`, which maps a variable name to its value.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let env = Env { lookup: &lookup };
        let settings = Self {
            host: env.string("HOST", "0.0.0.0"),
            http_port: env.parse("HTTP_PORT", 8000, "port")?,
            log_level: env.string("LOG_LEVEL", "INFO"),

            guardrail_grpc_target: env.string("GUARDRAIL_GRPC_TARGET", "guardrail:50051"),
            guardrail_service_token: env.string("GUARDRAIL_SERVICE_TOKEN", ""),
            litellm_base_url: env.string("LITELLM_BASE_URL", "http://litellm:8002"),
            litellm_api_key: env.string("LITELLM_API_KEY", ""),
            management_base_url: env.string("MANAGEMENT_BASE_URL", "http://management:8003"),
            management_service_token: env.string("MANAGEMENT_SERVICE_TOKEN", ""),

            redis_url: env.string("REDIS_URL", "redis://redis:6379/0"),

            guardrail_timeout: env.seconds("GUARDRAIL_TIMEOUT_SECONDS", 5.0)?,
            litellm_timeout: env.seconds("LITELLM_TIMEOUT_SECONDS", 30.0)?,
            management_timeout: env.seconds("MANAGEMENT_TIMEOUT_SECONDS", 2.0)?,

            circuit_failure_threshold: env.parse("CIRCUIT_FAILURE_THRESHOLD", 5, "integer")?,
            circuit_reset_timeout: env.seconds("CIRCUIT_RESET_TIMEOUT_SECONDS", 15.0)?,
            circuit_half_open_max_calls: env.parse("CIRCUIT_HALF_OPEN_MAX_CALLS", 2, "integer")?,

            policy_cache_ttl: env.seconds("POLICY_CACHE_TTL_SECONDS", 60.0)?,
            policy_invalidation_channel_prefix: env.string(
                "POLICY_INVALIDATION_CHANNEL_PREFIX",
                "vanllm:policy:invalidated:",
            ),

            stream_window_chars: env.parse("STREAM_WINDOW_CHARS", 256, "positive integer")?,
            stream_first_window_chars: env.parse(
                "STREAM_FIRST_WINDOW_CHARS",
                64,
                "positive integer",
            )?,
            stream_context_chars: env.parse("STREAM_CONTEXT_CHARS", 128, "integer")?,

            non_generative_max_body_bytes: env.parse(
                "NON_GENERATIVE_MAX_BODY_BYTES",
                32 * 1024 * 1024,
                "positive integer",
            )?,
            non_generative_scan_concurrency: env.parse(
                "NON_GENERATIVE_SCAN_CONCURRENCY",
                4,
                "positive integer",
            )?,

            usage_flush_interval: env.seconds("USAGE_FLUSH_INTERVAL_SECONDS", 1.0)?,
            usage_queue_size: env.parse("USAGE_QUEUE_SIZE", 10_000, "positive integer")?,

            api_key_header: env
                .string("API_KEY_HEADER", "x-vanllm-key")
                .to_ascii_lowercase(),
            api_key_pepper: env.string("API_KEY_PEPPER", ""),
        };
        settings.require_tokens()?;
        for (name, value) in [
            ("GATEWAY_STREAM_WINDOW_CHARS", settings.stream_window_chars),
            (
                "GATEWAY_STREAM_FIRST_WINDOW_CHARS",
                settings.stream_first_window_chars,
            ),
            ("GATEWAY_USAGE_QUEUE_SIZE", settings.usage_queue_size),
            (
                "GATEWAY_NON_GENERATIVE_MAX_BODY_BYTES",
                settings.non_generative_max_body_bytes,
            ),
            (
                "GATEWAY_NON_GENERATIVE_SCAN_CONCURRENCY",
                settings.non_generative_scan_concurrency,
            ),
        ] {
            if value == 0 {
                return Err(ConfigError::Invalid {
                    name: name.into(),
                    value: "0".into(),
                    kind: "positive integer",
                });
            }
        }
        if settings.usage_flush_interval.is_zero() {
            return Err(ConfigError::Invalid {
                name: "GATEWAY_USAGE_FLUSH_INTERVAL_SECONDS".into(),
                value: "0".into(),
                kind: "positive number of seconds",
            });
        }
        Ok(settings)
    }

    /// The gateway must not start without the tokens its dependencies require:
    /// every scan or policy fetch would fail, and fail open tenants would go
    /// unscanned.
    fn require_tokens(&self) -> Result<(), ConfigError> {
        for (name, value) in [
            (
                "GATEWAY_GUARDRAIL_SERVICE_TOKEN",
                &self.guardrail_service_token,
            ),
            (
                "GATEWAY_MANAGEMENT_SERVICE_TOKEN",
                &self.management_service_token,
            ),
        ] {
            if value.is_empty() {
                return Err(ConfigError::Missing { name: name.into() });
            }
        }
        Ok(())
    }

    /// The guardrail target as a URI. The setting is `host:port`, as in the
    /// Python gateway; tonic needs a scheme.
    pub fn guardrail_uri(&self) -> String {
        if self.guardrail_grpc_target.contains("://") {
            self.guardrail_grpc_target.clone()
        } else {
            format!("http://{}", self.guardrail_grpc_target)
        }
    }
}

/// Reads `GATEWAY_` prefixed variables, by their upper case names.
struct Env<'a> {
    lookup: &'a dyn Fn(&str) -> Option<String>,
}

impl Env<'_> {
    fn raw(&self, name: &str) -> (String, Option<String>) {
        let full = format!("GATEWAY_{name}");
        let value = (self.lookup)(&full);
        (full, value)
    }

    fn string(&self, name: &str, default: &str) -> String {
        self.raw(name).1.unwrap_or_else(|| default.to_owned())
    }

    fn parse<T: std::str::FromStr>(
        &self,
        name: &str,
        default: T,
        kind: &'static str,
    ) -> Result<T, ConfigError> {
        match self.raw(name) {
            (_, None) => Ok(default),
            (full, Some(value)) => value.trim().parse().map_err(|_| ConfigError::Invalid {
                name: full,
                value,
                kind,
            }),
        }
    }

    fn seconds(&self, name: &str, default: f64) -> Result<Duration, ConfigError> {
        let seconds: f64 = self.parse(name, default, "number of seconds")?;
        Duration::try_from_secs_f64(seconds).map_err(|_| ConfigError::Invalid {
            name: format!("GATEWAY_{name}"),
            value: seconds.to_string(),
            kind: "number of seconds",
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn settings(pairs: &[(&str, &str)]) -> Result<Settings, ConfigError> {
        let mut env: HashMap<String, String> = [
            ("GATEWAY_GUARDRAIL_SERVICE_TOKEN", "g"),
            ("GATEWAY_MANAGEMENT_SERVICE_TOKEN", "m"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        for (k, v) in pairs {
            env.insert((*k).to_owned(), (*v).to_owned());
        }
        Settings::from_lookup(|name| env.get(name).cloned())
    }

    #[test]
    fn defaults_match_the_python_gateway() {
        let s = settings(&[]).unwrap();
        assert_eq!(s.http_port, 8000);
        assert_eq!(s.guardrail_uri(), "http://guardrail:50051");
        assert_eq!(s.litellm_timeout, Duration::from_secs(30));
        assert_eq!(s.policy_cache_ttl, Duration::from_secs(60));
        assert_eq!(s.api_key_header, "x-vanllm-key");
        assert_eq!(
            s.policy_invalidation_channel_prefix,
            "vanllm:policy:invalidated:"
        );
    }

    #[test]
    fn values_are_read_from_the_environment() {
        let s = settings(&[
            ("GATEWAY_HTTP_PORT", "8100"),
            ("GATEWAY_GUARDRAIL_TIMEOUT_SECONDS", "0.5"),
            ("GATEWAY_GUARDRAIL_GRPC_TARGET", "http://127.0.0.1:50051"),
        ])
        .unwrap();
        assert_eq!(s.http_port, 8100);
        assert_eq!(s.guardrail_timeout, Duration::from_millis(500));
        assert_eq!(s.guardrail_uri(), "http://127.0.0.1:50051");
    }

    #[test]
    fn startup_refuses_to_run_without_tokens() {
        let err = settings(&[("GATEWAY_GUARDRAIL_SERVICE_TOKEN", "")]).unwrap_err();
        assert!(err.to_string().contains("GATEWAY_GUARDRAIL_SERVICE_TOKEN"));
    }

    #[test]
    fn an_unparsable_value_is_an_error_not_a_default() {
        let err = settings(&[("GATEWAY_HTTP_PORT", "eighty")]).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid { .. }), "{err}");
        assert!(settings(&[("GATEWAY_LITELLM_TIMEOUT_SECONDS", "-1")]).is_err());
    }
}
