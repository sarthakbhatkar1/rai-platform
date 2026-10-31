//! In process tenant policy cache, refreshed by Redis pub/sub and bounded by
//! a TTL.
//!
//! Policies are fetched lazily from management. The gateway subscribes to the
//! per tenant invalidation channels and drops an entry when its tenant's
//! channel fires; the TTL heals any missed message. When management is
//! unavailable a stale entry is served rather than failing the request.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::StreamExt;

use crate::clients::management::ManagementClient;
use crate::error::GatewayError;
use crate::policy::TenantPolicy;

const RECONNECT_INITIAL_DELAY: Duration = Duration::from_secs(1);
const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(30);

struct Entry {
    policy: Arc<TenantPolicy>,
    fetched_at: Instant,
}

pub struct PolicyCache {
    management: ManagementClient,
    ttl: Duration,
    channel_prefix: String,
    entries: Mutex<HashMap<String, Entry>>,
    // One fetch at a time per tenant, so a burst of requests after expiry
    // makes one management call rather than one each.
    fetch_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl PolicyCache {
    pub fn new(management: ManagementClient, ttl: Duration, channel_prefix: String) -> Self {
        Self {
            management,
            ttl,
            channel_prefix,
            entries: Mutex::new(HashMap::new()),
            fetch_locks: Mutex::new(HashMap::new()),
        }
    }

    /// The active policy for a tenant, fetched or refreshed as needed.
    pub async fn get(&self, tenant_id: &str) -> Result<Arc<TenantPolicy>, GatewayError> {
        if let Some(policy) = self.fresh(tenant_id) {
            return Ok(policy);
        }
        let lock = self
            .lock_map(&self.fetch_locks)
            .entry(tenant_id.to_owned())
            .or_default()
            .clone();
        let _guard = lock.lock().await;
        // Another request may have refreshed it while this one waited.
        if let Some(policy) = self.fresh(tenant_id) {
            return Ok(policy);
        }
        self.refresh(tenant_id).await
    }

    fn fresh(&self, tenant_id: &str) -> Option<Arc<TenantPolicy>> {
        let entries = self.lock_map(&self.entries);
        entries
            .get(tenant_id)
            .filter(|e| e.fetched_at.elapsed() < self.ttl)
            .map(|e| e.policy.clone())
    }

    async fn refresh(&self, tenant_id: &str) -> Result<Arc<TenantPolicy>, GatewayError> {
        match self.management.get_policy(tenant_id).await {
            Ok(policy) => {
                tracing::debug!(tenant_id, version = policy.version, "policy_cached");
                let policy = Arc::new(policy);
                self.lock_map(&self.entries).insert(
                    tenant_id.to_owned(),
                    Entry {
                        policy: policy.clone(),
                        fetched_at: Instant::now(),
                    },
                );
                Ok(policy)
            }
            Err(error @ GatewayError::UpstreamUnavailable { .. }) => {
                let stale = self
                    .lock_map(&self.entries)
                    .get(tenant_id)
                    .map(|e| e.policy.clone());
                match stale {
                    Some(policy) => {
                        tracing::warn!(tenant_id, "policy_serving_stale");
                        Ok(policy)
                    }
                    None => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Drop a tenant's cached policy so the next request refetches it.
    pub fn invalidate(&self, tenant_id: &str) {
        self.lock_map(&self.entries).remove(tenant_id);
        tracing::info!(tenant_id, "policy_invalidated");
    }

    fn clear(&self) {
        self.lock_map(&self.entries).clear();
    }

    fn lock_map<'a, T>(&self, map: &'a Mutex<T>) -> std::sync::MutexGuard<'a, T> {
        // Never held across an await, and a panic cannot leave a map invalid.
        map.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The tenant named by an invalidation channel. Strips the known prefix
    /// rather than splitting on ":", because tenant ids may contain ":".
    fn tenant_from_channel<'a>(&self, channel: &'a str) -> &'a str {
        channel
            .strip_prefix(&self.channel_prefix)
            .unwrap_or(channel)
    }

    /// Listen for invalidations until the task is aborted. If Redis drops the
    /// connection it reconnects with backoff instead of giving up; otherwise
    /// every later policy change would wait for the TTL.
    pub async fn run_subscriber(self: Arc<Self>, redis: redis::Client) {
        let pattern = format!("{}*", self.channel_prefix);
        let mut delay = RECONNECT_INITIAL_DELAY;
        let mut connected_before = false;
        loop {
            let error = match self
                .listen(&redis, &pattern, &mut connected_before, &mut delay)
                .await
            {
                Ok(()) => "connection closed".to_owned(),
                Err(error) => error.to_string(),
            };
            tracing::warn!(
                error,
                retry_in_s = delay.as_secs(),
                "policy_subscriber_disconnected"
            );
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(RECONNECT_MAX_DELAY);
        }
    }

    async fn listen(
        &self,
        redis: &redis::Client,
        pattern: &str,
        connected_before: &mut bool,
        delay: &mut Duration,
    ) -> redis::RedisResult<()> {
        let mut pubsub = redis.get_async_pubsub().await?;
        pubsub.psubscribe(pattern).await?;
        tracing::info!(pattern, "policy_subscriber_started");
        *delay = RECONNECT_INITIAL_DELAY;
        if *connected_before {
            // Invalidations published while disconnected were missed, so
            // cached policies can no longer be trusted.
            self.clear();
            tracing::info!("policy_cache_cleared_after_reconnect");
        }
        *connected_before = true;
        let mut messages = pubsub.on_message();
        while let Some(message) = messages.next().await {
            self.invalidate(self.tenant_from_channel(message.get_channel_name()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache() -> PolicyCache {
        let management =
            ManagementClient::new("http://127.0.0.1:9", Duration::from_millis(100), "t").unwrap();
        PolicyCache::new(
            management,
            Duration::from_secs(60),
            "vanllm:policy:invalidated:".into(),
        )
    }

    #[test]
    fn tenant_ids_containing_colons_survive() {
        let c = cache();
        assert_eq!(
            c.tenant_from_channel("vanllm:policy:invalidated:org:team"),
            "org:team"
        );
    }

    #[tokio::test]
    async fn a_stale_policy_is_served_when_management_is_down() {
        let c = PolicyCache {
            ttl: Duration::ZERO,
            ..cache()
        };
        let policy: TenantPolicy =
            serde_json::from_value(serde_json::json!({"tenant_id": "t1", "version": 3})).unwrap();
        c.entries.lock().unwrap().insert(
            "t1".into(),
            Entry {
                policy: Arc::new(policy),
                fetched_at: Instant::now(),
            },
        );
        // The entry is expired (TTL zero) and nothing listens on port 9.
        assert_eq!(c.get("t1").await.unwrap().version, 3);
        assert!(matches!(
            c.get("t2").await.unwrap_err(),
            GatewayError::UpstreamUnavailable { .. }
        ));
    }
}
