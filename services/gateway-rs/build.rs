//! Generates the guardrail gRPC client (and a server, used by tests) from the
//! repository's proto file, which stays the single source of truth.
//!
//! protox compiles the proto in Rust, so builds need no protoc binary.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_dir = "../../proto";
    let proto = format!("{proto_dir}/guardrail.proto");
    println!("cargo:rerun-if-changed={proto}");

    let descriptors = protox::compile([&proto], [proto_dir])?;
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_fds(descriptors)?;
    Ok(())
}
