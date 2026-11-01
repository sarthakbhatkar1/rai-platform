//! Usage: the tokens each model call used, reported to management, which
//! prices and stores them.
//!
//! Every model call gets a [`UsageMeter`] when it starts. A complete reply
//! settles it with the reply's `usage`; a streamed reply hands it to the
//! stream, which settles it when the stream ends. A call that is cut short (a
//! parallel call aborted because the input was blocked, or a caller that went
//! away) settles when the meter is dropped, with the prompt estimated, so no
//! call the model may have charged for goes unrecorded. Where the model
//! reports no usage, the tokens are estimated from the text and marked so.
//!
//! Events go to management in batches from a background task. Recording
//! never waits: if the queue is full, or a batch cannot be delivered after a
//! few tries, the events are dropped and counted in
//! `vanllm_usage_dropped_total`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::clients::management::ManagementClient;
use crate::metrics::{USAGE_DROPPED, USAGE_TOKENS};
use crate::orchestrator::TurnRequest;

/// The most events sent in one request; management accepts up to 1000.
const BATCH_SIZE: usize = 500;
/// Delivery attempts per batch while running; one when shutting down.
const ATTEMPTS: u32 = 5;

/// Tokens one model call used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    /// Estimated from the text, because the model did not report usage.
    pub estimated: bool,
}

impl Usage {
    /// The usage a model reported, from an OpenAI `usage` object.
    pub fn reported(usage: &Value) -> Option<Self> {
        Some(Self {
            prompt_tokens: usage.get("prompt_tokens")?.as_u64()?,
            completion_tokens: usage.get("completion_tokens")?.as_u64()?,
            estimated: false,
        })
    }

    /// The usage an embedding model reported. Embeddings have only input, so
    /// OpenAI's `usage` has no completion tokens, and some providers report
    /// only the total.
    pub fn reported_input(usage: &Value) -> Option<Self> {
        let count = |name| usage.get(name).and_then(Value::as_u64);
        Some(Self {
            prompt_tokens: count("prompt_tokens").or_else(|| count("total_tokens"))?,
            completion_tokens: 0,
            estimated: false,
        })
    }

    /// An estimate from the text: about four characters per token.
    pub fn estimate(prompt_tokens: u64, completion_chars: usize) -> Self {
        Self {
            prompt_tokens,
            completion_tokens: completion_chars.div_ceil(4) as u64,
            estimated: true,
        }
    }
}

/// One event as management takes it.
#[derive(Clone, Debug, Serialize)]
pub struct UsageEvent {
    /// Chosen here, so management can skip a batch delivered twice.
    pub event_id: Uuid,
    pub tenant_id: String,
    pub key_id: Option<Uuid>,
    pub turn_id: Uuid,
    pub model: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub estimated: bool,
}

/// Hands usage events to the background task that delivers them.
#[derive(Clone)]
pub struct UsageRecorder {
    sender: mpsc::Sender<UsageEvent>,
    stop: Arc<Notify>,
    task: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl UsageRecorder {
    /// Start the delivery task. Must be called inside a Tokio runtime.
    pub fn start(
        management: ManagementClient,
        flush_interval: Duration,
        queue_size: usize,
    ) -> Self {
        let (sender, receiver) = mpsc::channel(queue_size.max(1));
        let stop = Arc::new(Notify::new());
        let flusher = Flusher {
            receiver,
            management,
            flush_interval,
            stop: stop.clone(),
        };
        let task = tokio::spawn(flusher.run());
        Self {
            sender,
            stop,
            task: Arc::new(Mutex::new(Some(task))),
        }
    }

    /// Queue an event for a turn. Never waits.
    pub fn record(&self, request: &TurnRequest, usage: Usage) {
        let tenant = request.tenant_id.as_str();
        USAGE_TOKENS
            .with_label_values(&[tenant, "prompt"])
            .inc_by(usage.prompt_tokens);
        USAGE_TOKENS
            .with_label_values(&[tenant, "completion"])
            .inc_by(usage.completion_tokens);
        let event = UsageEvent {
            event_id: Uuid::new_v4(),
            tenant_id: request.tenant_id.clone(),
            key_id: request.key_id,
            turn_id: request.turn_id,
            model: request.model.clone(),
            prompt_tokens: usage.prompt_tokens,
            completion_tokens: usage.completion_tokens,
            estimated: usage.estimated,
        };
        if let Err(error) = self.sender.try_send(event) {
            let reason = match error {
                mpsc::error::TrySendError::Full(_) => "queue_full",
                mpsc::error::TrySendError::Closed(_) => "closed",
            };
            tracing::warn!(turn_id = %request.turn_id, reason, "usage_dropped");
            USAGE_DROPPED.with_label_values(&[reason]).inc();
        }
    }

    /// Deliver what is queued and stop, waiting at most `timeout`.
    pub async fn close(&self, timeout: Duration) {
        self.stop.notify_one();
        let task = self.task.lock().expect("usage task lock").take();
        if let Some(task) = task
            && tokio::time::timeout(timeout, task).await.is_err()
        {
            tracing::warn!("usage_flush_timed_out");
        }
    }
}

struct Flusher {
    receiver: mpsc::Receiver<UsageEvent>,
    management: ManagementClient,
    flush_interval: Duration,
    stop: Arc<Notify>,
}

impl Flusher {
    async fn run(mut self) {
        let mut batch = Vec::new();
        let mut tick = tokio::time::interval(self.flush_interval);
        loop {
            tokio::select! {
                event = self.receiver.recv() => match event {
                    Some(event) => {
                        batch.push(event);
                        if batch.len() >= BATCH_SIZE {
                            self.deliver(std::mem::take(&mut batch), ATTEMPTS).await;
                        }
                    }
                    None => break,
                },
                _ = tick.tick() => {
                    if !batch.is_empty() {
                        self.deliver(std::mem::take(&mut batch), ATTEMPTS).await;
                    }
                }
                () = self.stop.notified() => break,
            }
        }
        // Shutting down: send everything still queued, one try each.
        while let Ok(event) = self.receiver.try_recv() {
            batch.push(event);
        }
        for chunk in batch.chunks(BATCH_SIZE) {
            self.deliver(chunk.to_vec(), 1).await;
        }
    }

    /// Send a batch, retrying with backoff; drop it after `attempts` tries.
    async fn deliver(&self, batch: Vec<UsageEvent>, attempts: u32) {
        let mut wait = self.flush_interval;
        for attempt in 1..=attempts {
            match self.management.record_usage(&batch).await {
                Ok(()) => return,
                Err(error) if attempt < attempts => {
                    tracing::warn!(attempt, error = %error, "usage_delivery_retry");
                    tokio::time::sleep(wait).await;
                    wait *= 2;
                }
                Err(error) => {
                    tracing::error!(events = batch.len(), error = %error, "usage_undelivered");
                }
            }
        }
        USAGE_DROPPED
            .with_label_values(&["undelivered"])
            .inc_by(batch.len() as u64);
    }
}

/// Records one model call's usage exactly once: when settled, or, if never
/// settled, with the prompt estimated when dropped.
pub struct UsageMeter {
    recorder: UsageRecorder,
    request: Arc<TurnRequest>,
    prompt_estimate: u64,
    settled: bool,
}

impl UsageMeter {
    /// Start metering a model call for a turn.
    pub fn start(recorder: &UsageRecorder, request: &Arc<TurnRequest>) -> Self {
        let prompt_chars: usize = request
            .messages
            .iter()
            .map(|m| m.content.chars().count())
            .sum();
        Self::start_with_estimate(recorder, request, prompt_chars.div_ceil(4) as u64)
    }

    /// Start metering a model call whose prompt size is already known.
    pub fn start_with_estimate(
        recorder: &UsageRecorder,
        request: &Arc<TurnRequest>,
        prompt_estimate: u64,
    ) -> Self {
        Self {
            recorder: recorder.clone(),
            request: request.clone(),
            prompt_estimate,
            settled: false,
        }
    }

    /// Record what the model reported, or, without a report, an estimate
    /// from the completion's length.
    pub fn settle(mut self, reported: Option<Usage>, completion_chars: usize) {
        self.settled = true;
        let usage =
            reported.unwrap_or_else(|| Usage::estimate(self.prompt_estimate, completion_chars));
        self.recorder.record(&self.request, usage);
    }

    /// The call failed before the model did any work: record nothing.
    pub fn cancel(mut self) {
        self.settled = true;
    }
}

impl Drop for UsageMeter {
    fn drop(&mut self) {
        if !self.settled {
            self.recorder
                .record(&self.request, Usage::estimate(self.prompt_estimate, 0));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reported_usage_needs_both_counts() {
        let usage = Usage::reported(
            &json!({"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}),
        );
        assert_eq!(
            usage,
            Some(Usage {
                prompt_tokens: 3,
                completion_tokens: 4,
                estimated: false
            })
        );
        assert_eq!(Usage::reported(&json!({"total_tokens": 7})), None);
        assert_eq!(
            Usage::reported(&json!({"prompt_tokens": -1, "completion_tokens": 4})),
            None
        );
        assert_eq!(Usage::reported(&Value::Null), None);
    }

    #[test]
    fn embedding_usage_needs_only_the_input_count() {
        let expected = Some(Usage {
            prompt_tokens: 3,
            completion_tokens: 0,
            estimated: false,
        });
        assert_eq!(
            Usage::reported_input(&json!({"prompt_tokens": 3, "total_tokens": 3})),
            expected
        );
        assert_eq!(Usage::reported_input(&json!({"total_tokens": 3})), expected);
        assert_eq!(Usage::reported_input(&json!({})), None);
        assert_eq!(Usage::reported_input(&Value::Null), None);
    }

    #[test]
    fn estimates_round_up_and_count_nothing_as_nothing() {
        assert_eq!(Usage::estimate(5, 0).completion_tokens, 0);
        assert_eq!(Usage::estimate(5, 1).completion_tokens, 1);
        assert_eq!(Usage::estimate(5, 8).completion_tokens, 2);
        assert!(Usage::estimate(5, 8).estimated);
    }
}
