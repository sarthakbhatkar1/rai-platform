//! Per dependency circuit breaker.
//!
//! CLOSED lets calls through. After a threshold of consecutive failures it
//! trips to OPEN and short circuits calls for a reset timeout. It then moves to
//! HALF_OPEN and allows a few probe calls: a success closes it, a failure
//! reopens it at once.

use std::future::Future;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::GatewayError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug)]
struct Inner {
    state: CircuitState,
    failure_count: u32,
    opened_at: Instant,
    half_open_calls: u32,
}

/// A circuit breaker protecting one dependency.
#[derive(Debug)]
pub struct CircuitBreaker {
    name: &'static str,
    failure_threshold: u32,
    reset_timeout: Duration,
    half_open_max_calls: u32,
    // A plain mutex: it is only held for bookkeeping, never across an await.
    inner: Mutex<Inner>,
}

impl CircuitBreaker {
    pub fn new(
        name: &'static str,
        failure_threshold: u32,
        reset_timeout: Duration,
        half_open_max_calls: u32,
    ) -> Self {
        Self {
            name,
            failure_threshold,
            reset_timeout,
            half_open_max_calls,
            inner: Mutex::new(Inner {
                state: CircuitState::Closed,
                failure_count: 0,
                opened_at: Instant::now(),
                half_open_calls: 0,
            }),
        }
    }

    pub fn state(&self) -> CircuitState {
        self.lock().state
    }

    /// Run `call` through the breaker. Any error it returns counts as a
    /// failure and is passed back unchanged.
    pub async fn call<T, F>(&self, call: F) -> Result<T, GatewayError>
    where
        F: Future<Output = Result<T, GatewayError>>,
    {
        self.before_call()?;
        let result = call.await;
        match &result {
            Ok(_) => self.on_success(),
            Err(_) => self.on_failure(),
        }
        result
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while holding the lock cannot leave the counters invalid,
        // so a poisoned lock is still usable.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn before_call(&self) -> Result<(), GatewayError> {
        let mut inner = self.lock();
        if inner.state == CircuitState::Open {
            if inner.opened_at.elapsed() >= self.reset_timeout {
                inner.state = CircuitState::HalfOpen;
                inner.half_open_calls = 0;
                tracing::info!(target_name = self.name, "circuit_half_open");
            } else {
                return Err(GatewayError::CircuitOpen { target: self.name });
            }
        }
        if inner.state == CircuitState::HalfOpen {
            if inner.half_open_calls >= self.half_open_max_calls {
                return Err(GatewayError::CircuitOpen { target: self.name });
            }
            inner.half_open_calls += 1;
        }
        Ok(())
    }

    fn on_success(&self) {
        let mut inner = self.lock();
        if inner.state == CircuitState::HalfOpen {
            tracing::info!(target_name = self.name, "circuit_closed");
        }
        inner.state = CircuitState::Closed;
        inner.failure_count = 0;
    }

    fn on_failure(&self) {
        let mut inner = self.lock();
        inner.failure_count += 1;
        if inner.state == CircuitState::HalfOpen || inner.failure_count >= self.failure_threshold {
            inner.state = CircuitState::Open;
            inner.opened_at = Instant::now();
            tracing::warn!(
                target_name = self.name,
                failure_count = inner.failure_count,
                "circuit_open"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn breaker(reset: Duration) -> CircuitBreaker {
        CircuitBreaker::new("dep", 2, reset, 1)
    }

    async fn fail(b: &CircuitBreaker) -> Result<(), GatewayError> {
        b.call(async { Err::<(), _>(GatewayError::upstream("dep", "down")) })
            .await
    }

    async fn succeed(b: &CircuitBreaker) -> Result<(), GatewayError> {
        b.call(async { Ok(()) }).await
    }

    #[tokio::test]
    async fn trips_after_the_threshold_and_short_circuits() {
        let b = breaker(Duration::from_secs(60));
        assert!(fail(&b).await.is_err());
        assert_eq!(b.state(), CircuitState::Closed);
        assert!(fail(&b).await.is_err());
        assert_eq!(b.state(), CircuitState::Open);
        let err = succeed(&b).await.unwrap_err();
        assert!(matches!(err, GatewayError::CircuitOpen { .. }));
    }

    #[tokio::test]
    async fn a_success_resets_the_failure_count() {
        let b = breaker(Duration::from_secs(60));
        let _ = fail(&b).await;
        succeed(&b).await.unwrap();
        let _ = fail(&b).await;
        assert_eq!(b.state(), CircuitState::Closed);
    }

    #[tokio::test]
    async fn half_open_probe_closes_on_success_and_reopens_on_failure() {
        let b = breaker(Duration::ZERO);
        let _ = fail(&b).await;
        let _ = fail(&b).await;
        assert_eq!(b.state(), CircuitState::Open);
        succeed(&b).await.unwrap();
        assert_eq!(b.state(), CircuitState::Closed);

        let _ = fail(&b).await;
        let _ = fail(&b).await;
        let _ = fail(&b).await; // the probe fails
        assert_eq!(b.state(), CircuitState::Open);
    }
}
