//! Gateway entrypoint: read settings, start the policy subscriber, and serve
//! until a shutdown signal arrives.
//!
//! `vanllm-gateway healthcheck` instead checks a running gateway's readiness
//! and exits 0 when it is ready. The container image has no shell or curl,
//! so this is what its health check runs.

use std::process::ExitCode;
use std::time::Duration;

use tracing_subscriber::EnvFilter;
use vanllm_gateway::config::Settings;
use vanllm_gateway::{api, build_state};

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return healthcheck().await;
    }
    let settings = match Settings::from_env() {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("vanllm-gateway: {error}");
            return ExitCode::FAILURE;
        }
    };
    init_logging(&settings.log_level);
    match run(settings).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error, "gateway_failed");
            ExitCode::FAILURE
        }
    }
}

/// Exit 0 when the local gateway reports ready. Plain HTTP, no settings
/// needed beyond the port.
async fn healthcheck() -> ExitCode {
    let port = std::env::var("GATEWAY_HTTP_PORT").unwrap_or_else(|_| "8000".into());
    let url = format!("http://127.0.0.1:{port}/health/ready");
    let ready = async {
        let client = vanllm_gateway::clients::http_client()
            .timeout(Duration::from_secs(3))
            .build()
            .ok()?;
        Some(client.get(&url).send().await.ok()?.status().is_success())
    };
    if ready.await == Some(true) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// JSON logs, one object per line, at the configured level.
fn init_logging(level: &str) {
    let filter =
        EnvFilter::try_new(level.to_ascii_lowercase()).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(false)
        .with_env_filter(filter)
        .init();
}

async fn run(settings: Settings) -> Result<(), String> {
    tracing::info!(service = "vanllm-gateway", "gateway_starting");
    let (state, redis_client) = build_state(&settings)?;
    let subscriber = tokio::spawn(state.policy_cache.clone().run_subscriber(redis_client));
    let usage = state.deps.usage.clone();

    let address = format!("{}:{}", settings.host, settings.http_port);
    let listener = tokio::net::TcpListener::bind(&address)
        .await
        .map_err(|e| format!("cannot listen on {address}: {e}"))?;
    tracing::info!(address, "gateway_ready");
    axum::serve(listener, api::router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| e.to_string())?;

    tracing::info!("gateway_stopping");
    subscriber.abort();
    usage.close(Duration::from_secs(5)).await;
    Ok(())
}

/// Resolves on Ctrl+C, or on SIGTERM where there is one (as in Kubernetes).
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
