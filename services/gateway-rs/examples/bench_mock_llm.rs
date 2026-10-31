//! A fast mock OpenAI compatible model for benchmarks (bench/README.md).
//!
//! Answers every chat completion after a fixed delay, so a benchmark measures
//! the gateway rather than a model. Streamed replies arrive in small pieces at
//! a fixed pace, as tokens do from a real model, so the time to first token
//! through the gateway can be compared with the model's own.
//!
//!     cargo run --release --example bench_mock_llm -- --port 8002 --delay-ms 50
//!
//! Options (all optional): --host, --port, --delay-ms (before the reply or
//! the first piece), --reply-chars (reply length), --piece-chars and
//! --piece-ms (streamed piece size and the time between pieces).

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::StreamExt;
use serde_json::{Value, json};

#[derive(Clone)]
struct Config {
    delay: Duration,
    reply: Arc<String>,
    piece_chars: usize,
    piece_delay: Duration,
}

/// `--name value` pairs from the command line.
fn option(args: &[String], name: &str, default: u64) -> u64 {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| {
            pair[1]
                .parse()
                .unwrap_or_else(|_| panic!("{name} needs a number"))
        })
        .unwrap_or(default)
}

/// Plain sentences, so the gateway's windows cut at sentence ends as they
/// would in a real reply.
fn reply_text(chars: usize) -> String {
    let sentence = "The quick brown fox jumps over the lazy dog near the river bank. ";
    sentence.chars().cycle().take(chars).collect()
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let host = args
        .windows(2)
        .find(|pair| pair[0] == "--host")
        .map_or("127.0.0.1".to_owned(), |pair| pair[1].clone());
    let port = option(&args, "--port", 8002);
    let config = Config {
        delay: Duration::from_millis(option(&args, "--delay-ms", 50)),
        reply: Arc::new(reply_text(option(&args, "--reply-chars", 600) as usize)),
        piece_chars: option(&args, "--piece-chars", 4).max(1) as usize,
        piece_delay: Duration::from_millis(option(&args, "--piece-ms", 20)),
    };
    let app = Router::new()
        .route("/v1/chat/completions", post(completions))
        .route("/health", get(|| async { "ok" }))
        .with_state(config);
    let address = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&address)
        .await
        .unwrap_or_else(|e| panic!("cannot listen on {address}: {e}"));
    eprintln!("bench mock model on http://{address}");
    axum::serve(listener, app).await.expect("server runs");
}

/// About four characters per token.
fn tokens(chars: usize) -> usize {
    chars.div_ceil(4)
}

async fn completions(State(config): State<Config>, Json(body): Json<Value>) -> Response {
    let prompt_chars: usize = body["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m["content"].as_str())
        .map(str::len)
        .sum();
    let usage = json!({
        "prompt_tokens": tokens(prompt_chars),
        "completion_tokens": tokens(config.reply.len()),
        "total_tokens": tokens(prompt_chars) + tokens(config.reply.len()),
    });
    let model = body["model"].as_str().unwrap_or("bench").to_owned();
    tokio::time::sleep(config.delay).await;
    if body["stream"] == true {
        let include_usage = body["stream_options"]["include_usage"] == true;
        return stream(config, model, usage, include_usage);
    }
    Json(json!({
        "id": "chatcmpl-bench",
        "object": "chat.completion",
        "created": 0,
        "model": model,
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": config.reply.as_str()},
            "finish_reason": "stop"
        }],
        "usage": usage,
    }))
    .into_response()
}

fn stream(config: Config, model: String, usage: Value, include_usage: bool) -> Response {
    let chunk = move |choices: Value, usage: Option<&Value>| {
        let mut event = json!({
            "id": "chatcmpl-bench",
            "object": "chat.completion.chunk",
            "created": 0,
            "model": model,
            "choices": choices,
        });
        if let Some(usage) = usage {
            event["usage"] = usage.clone();
        }
        Bytes::from(format!("data: {event}\n\n"))
    };
    let chars: Vec<char> = config.reply.chars().collect();
    let pieces: Vec<String> = chars
        .chunks(config.piece_chars)
        .map(|p| p.iter().collect())
        .collect();
    let mut events = vec![chunk(
        json!([{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": null}]),
        None,
    )];
    events.extend(pieces.iter().map(|piece| {
        chunk(
            json!([{"index": 0, "delta": {"content": piece}, "finish_reason": null}]),
            None,
        )
    }));
    events.push(chunk(
        json!([{"index": 0, "delta": {}, "finish_reason": "stop"}]),
        None,
    ));
    if include_usage {
        events.push(chunk(json!([]), Some(&usage)));
    }
    events.push(Bytes::from_static(b"data: [DONE]\n\n"));
    let piece_delay = config.piece_delay;
    let body =
        futures::stream::iter(events.into_iter().enumerate()).then(move |(i, event)| async move {
            // The role event goes out at once; each piece after a pause.
            if i > 0 {
                tokio::time::sleep(piece_delay).await;
            }
            Ok::<_, Infallible>(event)
        });
    (
        [(header::CONTENT_TYPE, "text/event-stream")],
        Body::from_stream(body),
    )
        .into_response()
}
