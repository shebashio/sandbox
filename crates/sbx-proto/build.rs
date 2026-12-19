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
        // Generate a compact catalog at build time. No reflection runtime or
        // descriptor files are shipped in the CLI, daemon or guest.
        let pool = protox::prost_reflect::DescriptorPool::from_file_descriptor_set(fds.clone())?;
        let mut catalog = String::from(
            "pub fn schema(service: &str, method: &str) -> Option<Schema> { match (service, method) {\n",
        );
        for service in pool.services().filter(|s| s.package_name() == "sbx.v1") {
            for method in service.methods() {
                if method.is_client_streaming() || method.is_server_streaming() {
                    continue;
                }
                let fields: Vec<_> = method
                    .input()
                    .fields()
                    .map(|field| {
                        use protox::prost_reflect::Kind;
                        let ty = match field.kind() {
                            Kind::Message(msg) => msg.name().to_owned(),
                            Kind::Enum(en) => en
                                .values()
                                .map(|v| v.name().to_owned())
                                .collect::<Vec<_>>()
                                .join(" | "),
                            kind => format!("{kind:?}").to_lowercase(),
                        };
                        (field.json_name().to_owned(), ty, field.is_list())
                    })
                    .collect();
                catalog.push_str(&format!("({:?}, {:?}) => Some(Schema {{ input: {:?}, output: {:?}, fields: &{:?} }}),\n",
                    service.name(), method.name(), method.input().name(), method.output().name(), fields));
            }
        }
        catalog.push_str("_ => None, } }");
        std::fs::write(out.join("catalog.rs"), catalog)?;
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
