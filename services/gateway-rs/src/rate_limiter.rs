//! Rate limits in Redis: requests per minute and tokens per minute, per
//! tenant and per API key.
//!
//! Each limit is a fixed window counter. The check and the increment run in
//! one Lua script, so concurrent gateway replicas cannot race past a limit.
//! The tenant keys and the script are the Python gateway's, so both gateways
//! can share one Redis. A limit of zero disables it.

use std::fmt;
use std::time::Duration;

use redis::Script;
use redis::aio::ConnectionManager;
use uuid::Uuid;

use crate::error::GatewayError;
use crate::metrics::RATE_LIMITED;

/// Increments the counter by ARGV[3], sets the window expiry on first use, and
/// returns 1 when the limit ARGV[1] is exceeded.
const LIMIT_SCRIPT: &str = r"
local current = redis.call('INCRBY', KEYS[1], tonumber(ARGV[3]))
if current == tonumber(ARGV[3]) then
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
end
if tonumber(ARGV[1]) > 0 and current > tonumber(ARGV[1]) then
    return 1
end
return 0
";

const WINDOW_SECONDS: u64 = 60;
const REDIS_TIMEOUT: Duration = Duration::from_millis(250);

/// Whose limit a request is charged to.
#[derive(Clone, Copy, Debug)]
pub enum Subject<'a> {
    Tenant(&'a str),
    /// An API key with its own limits, within its tenant's.
    Key(Uuid),
}

impl Subject<'_> {
    /// The counter's Redis key. Key counters have their own prefix, so no
    /// tenant id can collide with one.
    fn counter(&self, limit: &str) -> String {
        match self {
            Self::Tenant(tenant_id) => format!("vanllm:ratelimit:{limit}:{tenant_id}"),
            Self::Key(key_id) => format!("vanllm:ratelimit:key:{limit}:{key_id}"),
        }
    }
}

impl fmt::Display for Subject<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tenant(tenant_id) => f.write_str(tenant_id),
            Self::Key(key_id) => write!(f, "API key {key_id}"),
        }
    }
}

#[derive(Clone)]
pub struct RateLimiter {
    redis: ConnectionManager,
    script: Script,
}

impl RateLimiter {
    pub fn new(redis: ConnectionManager) -> Self {
        Self {
            redis,
            script: Script::new(LIMIT_SCRIPT),
        }
    }

    /// Consume one request from the subject's requests per minute budget.
    pub async fn check_request(
        &self,
        subject: Subject<'_>,
        rpm_limit: u64,
    ) -> Result<(), GatewayError> {
        if rpm_limit == 0 {
            return Ok(());
        }
        if self.exceeded(&subject.counter("rpm"), rpm_limit, 1).await {
            tracing::warn!(subject = %subject, limit = rpm_limit, "rate_limited_rpm");
            RATE_LIMITED
                .with_label_values(&[label(subject, "rpm")])
                .inc();
            return Err(GatewayError::RateLimited {
                message: format!("requests per minute limit exceeded for {subject}"),
                retry_after_seconds: WINDOW_SECONDS,
            });
        }
        Ok(())
    }

    /// Consume an estimated number of tokens from the subject's tokens per
    /// minute budget.
    pub async fn check_tokens(
        &self,
        subject: Subject<'_>,
        tokens: u64,
        tpm_limit: u64,
    ) -> Result<(), GatewayError> {
        if tpm_limit == 0 || tokens == 0 {
            return Ok(());
        }
        if self
            .exceeded(&subject.counter("tpm"), tpm_limit, tokens)
            .await
        {
            tracing::warn!(subject = %subject, limit = tpm_limit, "rate_limited_tpm");
            RATE_LIMITED
                .with_label_values(&[label(subject, "tpm")])
                .inc();
            return Err(GatewayError::RateLimited {
                message: format!("tokens per minute limit exceeded for {subject}"),
                retry_after_seconds: WINDOW_SECONDS,
            });
        }
        Ok(())
    }

    /// Run the script. Fails open: a broken limiter must not take down the
    /// gateway, so a Redis error or timeout counts as within the limit.
    async fn exceeded(&self, key: &str, limit: u64, amount: u64) -> bool {
        let mut redis = self.redis.clone();
        let mut invocation = self.script.key(key);
        invocation.arg(limit).arg(WINDOW_SECONDS).arg(amount);
        match tokio::time::timeout(REDIS_TIMEOUT, invocation.invoke_async::<i64>(&mut redis)).await
        {
            Ok(Ok(result)) => result == 1,
            Ok(Err(error)) => {
                tracing::warn!(key, error = %error, "rate_limiter_unavailable");
                false
            }
            Err(_) => {
                tracing::warn!(key, error = "timeout", "rate_limiter_unavailable");
                false
            }
        }
    }
}

/// The vanllm_rate_limited_total label: rpm and tpm for tenant limits, as in
/// the Python gateway, and key_rpm and key_tpm for key limits.
fn label(subject: Subject<'_>, limit: &'static str) -> &'static str {
    match (subject, limit) {
        (Subject::Tenant(_), limit) => limit,
        (Subject::Key(_), "rpm") => "key_rpm",
        (Subject::Key(_), _) => "key_tpm",
    }
}

/// The token estimate charged before the real usage is known: about four
/// characters per token, and at least one.
pub fn estimated_tokens<'a>(contents: impl Iterator<Item = &'a str>) -> u64 {
    let chars: usize = contents.map(|c| c.chars().count()).sum();
    (chars as u64 / 4).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_estimate_counts_characters_not_bytes() {
        assert_eq!(estimated_tokens(["abcdefgh"].into_iter()), 2);
        assert_eq!(estimated_tokens(["ééééé", "ééé"].into_iter()), 2);
        assert_eq!(estimated_tokens([""].into_iter()), 1);
    }

    #[test]
    fn tenant_counters_keep_the_python_gateway_keys_and_key_counters_are_apart() {
        assert_eq!(
            Subject::Tenant("t1").counter("rpm"),
            "vanllm:ratelimit:rpm:t1"
        );
        let key_id = Uuid::nil();
        assert_eq!(
            Subject::Key(key_id).counter("tpm"),
            format!("vanllm:ratelimit:key:tpm:{key_id}")
        );
        // A tenant cannot be named so that its counter is a key's.
        assert_ne!(
            Subject::Tenant(&format!("key:tpm:{key_id}")).counter("tpm"),
            Subject::Key(key_id).counter("tpm")
        );
        assert_eq!(label(Subject::Tenant("t1"), "tpm"), "tpm");
        assert_eq!(label(Subject::Key(key_id), "rpm"), "key_rpm");
        assert_eq!(label(Subject::Key(key_id), "tpm"), "key_tpm");
    }
}
