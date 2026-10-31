# The benchmark tools (bench/README.md): the mock model and the open loop load
# generator, both cargo examples of the Rust gateway crate, so they build from
# its locked dependencies. Not a product image; built only to benchmark.

FROM rust:1.99.1-slim-trixie AS builder

ENV RUSTUP_TOOLCHAIN=1.99.1

WORKDIR /build
COPY proto /build/proto
COPY services/gateway-rs /build/services/gateway-rs

WORKDIR /build/services/gateway-rs
RUN cargo build --release --locked --example bench_mock_llm --example bench_load


FROM gcr.io/distroless/cc-debian13:nonroot AS runtime

COPY --from=builder /build/services/gateway-rs/target/release/examples/bench_mock_llm /usr/local/bin/bench_mock_llm
COPY --from=builder /build/services/gateway-rs/target/release/examples/bench_load /usr/local/bin/bench_load

ENTRYPOINT ["/usr/local/bin/bench_mock_llm"]
