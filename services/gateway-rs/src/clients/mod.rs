//! Clients for the gateway's dependencies.

pub mod guardrail;
pub mod llm;
pub mod management;

/// A reqwest client builder with TLS ready. HTTPS uses rustls with the ring
/// provider, which must be installed before any client is built; every HTTP
/// client in the gateway starts here.
pub fn http_client() -> reqwest::ClientBuilder {
    static PROVIDER: std::sync::Once = std::sync::Once::new();
    PROVIDER.call_once(|| {
        // Fails only when a provider is already installed, which is fine.
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    reqwest::Client::builder()
}
