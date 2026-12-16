//! Verifies an image's cosign signature with sbxd's built-in trust policy,
//! anonymously, exactly as sbxd does before it pulls a template:
//! `verify <repository> <sha256:digest>`. The template publish workflow runs
//! this before it promotes an image.

use std::process::ExitCode;

use sbx_image::{Policy, Verifier};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [repository, digest] = args.as_slice() else {
        eprintln!("usage: verify <repository> <sha256:digest>");
        return ExitCode::from(2);
    };
    let cache = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("verify: cannot make a trust-root cache: {e}");
            return ExitCode::FAILURE;
        }
    };
    let policy = Policy::builtin();
    match Verifier::new(cache.path())
        .verify(repository, digest, &policy.rules_for(repository))
        .await
    {
        Ok(v) => {
            println!(
                "verified {repository}@{digest} issuer={} identity={}",
                v.issuer, v.identity
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("verify: {repository}@{digest}: {e}");
            ExitCode::FAILURE
        }
    }
}
