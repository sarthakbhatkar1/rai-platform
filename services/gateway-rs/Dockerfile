# Multi-stage build for the Rust gateway (docs/adr/005-rust-gateway.md).
#
# The builder compiles a release binary, generating the gRPC client from the
# shared proto. The runtime image is distroless (no shell or package manager)
# and runs as a non-root user. Both stages are Debian trixie, so the binary's
# glibc matches.

FROM rust:1.99.1-slim-trixie AS builder

# Use the image's toolchain rather than letting rust-toolchain.toml download
# the same version again with its developer components.
ENV RUSTUP_TOOLCHAIN=1.99.1

WORKDIR /build
COPY proto /build/proto
COPY services/gateway-rs /build/services/gateway-rs

WORKDIR /build/services/gateway-rs
RUN cargo build --release --locked


FROM gcr.io/distroless/cc-debian13:nonroot AS runtime

COPY --from=builder /build/services/gateway-rs/target/release/vanllm-gateway /usr/local/bin/vanllm-gateway

EXPOSE 8000

ENTRYPOINT ["/usr/local/bin/vanllm-gateway"]
