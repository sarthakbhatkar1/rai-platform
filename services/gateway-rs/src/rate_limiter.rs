//! Per tenant rate limits in Redis: requests per minute and tokens per minute.
//!
//! Each limit is a fixed window counter. The check and the increment run in
//! one Lua script, so concurrent gateway replicas cannot race past a limit.
//! The keys and the script are the Python gateway's, so both gateways can
//! share one Redis. A limit of zero disables it.

use std::time::Duration;

use redis::Script;
use redis::aio::ConnectionManager;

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

    /// Consume one request from the tenant's requests per minute budget.
    pub async fn check_request(&self, tenant_id: &str, rpm_limit: u64) -> Result<(), GatewayError> {
        if rpm_limit == 0 {
            return Ok(());
        }
        let key = format!("vanllm:ratelimit:rpm:{tenant_id}");
        if self.exceeded(&key, rpm_limit, 1).await {
            tracing::warn!(tenant_id, limit = rpm_limit, "rate_limited_rpm");
            RATE_LIMITED.with_label_values(&["rpm"]).inc();
            return Err(GatewayError::RateLimited {
                message: format!("requests per minute limit exceeded for {tenant_id}"),
                retry_after_seconds: WINDOW_SECONDS,
            });
        }
        Ok(())
    }

    /// Consume an estimated number of tokens from the tenant's tokens per
    /// minute budget.
    pub async fn check_tokens(
        &self,
        tenant_id: &str,
        tokens: u64,
        tpm_limit: u64,
    ) -> Result<(), GatewayError> {
        if tpm_limit == 0 || tokens == 0 {
            return Ok(());
        }
        let key = format!("vanllm:ratelimit:tpm:{tenant_id}");
        if self.exceeded(&key, tpm_limit, tokens).await {
            tracing::warn!(tenant_id, limit = tpm_limit, "rate_limited_tpm");
            RATE_LIMITED.with_label_values(&["tpm"]).inc();
            return Err(GatewayError::RateLimited {
                message: format!("tokens per minute limit exceeded for {tenant_id}"),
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
}
