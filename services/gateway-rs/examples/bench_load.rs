//! An open loop HTTP load generator for benchmarks (bench/README.md).
//!
//! Requests are sent on a fixed schedule, `--rate` per second, whether or not
//! earlier ones have answered, and each latency is measured from when its
//! request was due, not from when it was actually sent. A server that stalls
//! therefore shows the stall in every request that queued behind it, instead
//! of slowing the generator down and hiding it ("coordinated omission").
//!
//!     cargo run --release --example bench_load -- \
//!       --url http://localhost:8000/v1/chat/completions --rate 200 \
//!       --duration 30 --warmup 10 \
//!       --header "authorization: Bearer van_..." --body '{"model": ...}'
//!
//! In the body, `{{seq}}` becomes the request's number and `{{uuid}}` a new
//! UUID, so every request can differ: identical prompts would be answered
//! from the guardrail's scan cache, and measure the cache instead of the
//! scanners.
//!
//! With --stream, it also measures the time to the first piece of text
//! (the first event with non-empty `"content"`).
//!
//! Prints one JSON object: requests due, succeeded, errors by kind, the
//! achieved rate, and latency percentiles in milliseconds.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use futures::StreamExt;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior};

struct Config {
    url: String,
    rate: f64,
    duration: Duration,
    warmup: Duration,
    headers: Vec<(String, String)>,
    body: String,
    stream: bool,
    max_in_flight: usize,
    sequence: AtomicU64,
}

/// One request's outcome.
enum Outcome {
    Ok {
        latency: Duration,
        ttft: Option<Duration>,
    },
    Error(String),
}

fn value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].as_str())
}

fn number(args: &[String], name: &str, default: f64) -> f64 {
    value(args, name).map_or(default, |v| {
        v.parse()
            .unwrap_or_else(|_| panic!("{name} needs a number"))
    })
}

fn config() -> Config {
    let args: Vec<String> = std::env::args().collect();
    let headers = args
        .windows(2)
        .filter(|pair| pair[0] == "--header")
        .map(|pair| {
            let (name, value) = pair[1]
                .split_once(':')
                .expect("--header takes \"name: value\"");
            (name.trim().to_owned(), value.trim().to_owned())
        })
        .collect();
    let rate = number(&args, "--rate", 100.0);
    assert!(rate > 0.0, "--rate must be positive");
    Config {
        url: value(&args, "--url").expect("--url is required").to_owned(),
        rate,
        duration: Duration::from_secs_f64(number(&args, "--duration", 30.0)),
        warmup: Duration::from_secs_f64(number(&args, "--warmup", 5.0)),
        headers,
        body: value(&args, "--body").unwrap_or("{}").to_owned(),
        stream: args.iter().any(|a| a == "--stream"),
        max_in_flight: number(&args, "--max-in-flight", 20_000.0) as usize,
        sequence: AtomicU64::new(0),
    }
}

#[tokio::main]
async fn main() {
    let config = Arc::new(config());
    let client = vanllm_gateway::clients::http_client()
        .timeout(Duration::from_secs(60))
        .pool_max_idle_per_host(usize::MAX)
        .build()
        .expect("http client");
    if !config.warmup.is_zero() {
        run(&client, &config, config.warmup).await;
    }
    let outcomes = run(&client, &config, config.duration).await;
    println!("{}", summary(&config, &outcomes));
}

/// Send requests on schedule for `length`, then wait for all of them.
async fn run(client: &reqwest::Client, config: &Arc<Config>, length: Duration) -> Vec<Outcome> {
    let (sender, mut receiver) = mpsc::unbounded_channel();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let mut schedule = tokio::time::interval(Duration::from_secs_f64(1.0 / config.rate));
    // Catch up on ticks the timer could not fire on time, so the rate holds.
    schedule.set_missed_tick_behavior(MissedTickBehavior::Burst);
    let end = Instant::now() + length;
    let mut outcomes = Vec::new();
    loop {
        let due = schedule.tick().await;
        if due >= end {
            break;
        }
        if in_flight.load(Ordering::Relaxed) >= config.max_in_flight {
            outcomes.push(Outcome::Error("not_sent_overloaded".into()));
            continue;
        }
        in_flight.fetch_add(1, Ordering::Relaxed);
        let (client, config, sender, in_flight) = (
            client.clone(),
            config.clone(),
            sender.clone(),
            in_flight.clone(),
        );
        tokio::spawn(async move {
            let outcome = send(&client, &config, due).await;
            in_flight.fetch_sub(1, Ordering::Relaxed);
            let _ = sender.send(outcome);
        });
    }
    drop(sender);
    while let Some(outcome) = receiver.recv().await {
        outcomes.push(outcome);
    }
    outcomes
}

async fn send(client: &reqwest::Client, config: &Config, due: Instant) -> Outcome {
    let mut request = client
        .post(&config.url)
        .header("content-type", "application/json")
        .body(body(config));
    for (name, value) in &config.headers {
        request = request.header(name, value);
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) if error.is_timeout() => return Outcome::Error("timeout".into()),
        Err(_) => return Outcome::Error("connection".into()),
    };
    let status = response.status();
    let mut body = response.bytes_stream();
    let mut ttft = None;
    let mut text = Vec::new();
    while let Some(chunk) = body.next().await {
        let Ok(chunk) = chunk else {
            return Outcome::Error("body".into());
        };
        if config.stream && ttft.is_none() && has_text(&chunk) {
            ttft = Some(due.elapsed());
        }
        if config.stream {
            text.extend_from_slice(&chunk);
        }
    }
    let latency = due.elapsed();
    if !status.is_success() {
        return Outcome::Error(format!("status_{}", status.as_u16()));
    }
    if config.stream && contains(&text, b"\"error\"") {
        return Outcome::Error("stream_error_event".into());
    }
    Outcome::Ok { latency, ttft }
}

/// The request body, with its placeholders filled in.
fn body(config: &Config) -> String {
    if !config.body.contains("{{") {
        return config.body.clone();
    }
    let seq = config.sequence.fetch_add(1, Ordering::Relaxed);
    config
        .body
        .replace("{{seq}}", &seq.to_string())
        .replace("{{uuid}}", &uuid::Uuid::new_v4().to_string())
}

/// Whether a piece of a stream carries text: `"content":"` followed by
/// something other than the closing quote. Both the gateway and the mock
/// write JSON without spaces.
fn has_text(chunk: &[u8]) -> bool {
    let marker = b"\"content\":\"";
    chunk
        .windows(marker.len() + 1)
        .any(|w| &w[..marker.len()] == marker && w[marker.len()] != b'"')
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Nearest rank percentiles, in milliseconds, of sorted durations.
fn percentiles(mut values: Vec<Duration>) -> Value {
    if values.is_empty() {
        return Value::Null;
    }
    values.sort_unstable();
    // Integer per mille, so a rank never lands one off through float rounding.
    let at = |per_mille: usize| {
        let rank = (per_mille * values.len()).div_ceil(1000).max(1);
        ms(values[rank.min(values.len()) - 1])
    };
    let mean = values.iter().sum::<Duration>() / values.len() as u32;
    json!({
        "p50": at(500),
        "p90": at(900),
        "p99": at(990),
        "p99_9": at(999),
        "max": ms(values[values.len() - 1]),
        "mean": ms(mean),
    })
}

fn ms(duration: Duration) -> f64 {
    (duration.as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}

fn summary(config: &Config, outcomes: &[Outcome]) -> Value {
    let mut errors: BTreeMap<String, usize> = BTreeMap::new();
    let (mut latencies, mut ttfts) = (Vec::new(), Vec::new());
    for outcome in outcomes {
        match outcome {
            Outcome::Ok { latency, ttft } => {
                latencies.push(*latency);
                ttfts.extend(*ttft);
            }
            Outcome::Error(kind) => *errors.entry(kind.clone()).or_default() += 1,
        }
    }
    let ok = latencies.len();
    let mut result = json!({
        "url": config.url,
        "target_rps": config.rate,
        "duration_s": config.duration.as_secs_f64(),
        "requests": outcomes.len(),
        "ok": ok,
        "errors": errors,
        "achieved_rps": ((ok as f64 / config.duration.as_secs_f64()) * 10.0).round() / 10.0,
        "latency_ms": percentiles(latencies),
    });
    if config.stream {
        result["ttft_ms"] = percentiles(ttfts);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_found_only_in_non_empty_content() {
        assert!(has_text(br#"data: {"delta":{"content":"The"}}"#));
        assert!(!has_text(
            br#"data: {"delta":{"role":"assistant","content":""}}"#
        ));
        assert!(!has_text(br#"data: {"delta":{}}"#));
    }

    #[test]
    fn placeholders_make_every_body_different() {
        let config = Config {
            url: String::new(),
            rate: 1.0,
            duration: Duration::ZERO,
            warmup: Duration::ZERO,
            headers: Vec::new(),
            body: r#"{"n": "{{seq}}", "id": "{{uuid}}"}"#.into(),
            stream: false,
            max_in_flight: 1,
            sequence: AtomicU64::new(0),
        };
        let (first, second) = (body(&config), body(&config));
        assert!(first.starts_with(r#"{"n": "0", "id": ""#), "{first}");
        assert!(second.starts_with(r#"{"n": "1", "id": ""#), "{second}");
        assert_ne!(first[16..], second[16..]);
        assert!(!first.contains("{{"));
    }

    #[test]
    fn percentiles_use_the_nearest_rank() {
        let values: Vec<Duration> = (1..=1000).map(Duration::from_millis).collect();
        let p = percentiles(values);
        assert_eq!(p["p50"], 500.0);
        assert_eq!(p["p99"], 990.0);
        assert_eq!(p["p99_9"], 999.0);
        assert_eq!(p["max"], 1000.0);
        assert_eq!(percentiles(vec![Duration::from_millis(7)])["p50"], 7.0);
        assert_eq!(percentiles(Vec::new()), Value::Null);
    }
}
