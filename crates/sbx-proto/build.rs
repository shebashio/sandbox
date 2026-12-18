//! Compiles the protobuf API with `protox` (pure Rust), so building needs no
//! `protoc` on the machine.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protos = [
        "proto/sbx/v1/exec.proto",
        "proto/sbx/v1/sandbox.proto",
        "proto/sbx/v1/guest.proto",
        "proto/sbx/v1/policy.proto",
        "proto/sbx/v1/secret.proto",
    ];
    for p in &protos {
        println!("cargo:rerun-if-changed={p}");
    }
    let fds = protox::compile(protos, ["proto"])?;
    // proto3 JSON for the web API, only when the `json` feature asks.
    if std::env::var_os("CARGO_FEATURE_JSON").is_some() {
        use prost::Message as _;
        let out = std::path::PathBuf::from(std::env::var("OUT_DIR")?);
        pbjson_build::Builder::new()
            .register_descriptors(&fds.encode_to_vec())?
            .out_dir(&out)
            .build(&[".sbx.v1"])?;
    }
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_fds(fds)?;
    Ok(())
}
