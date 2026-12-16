//! `git-remote-sbx`: git's remote helper for `sbx::<sandbox>` URLs, which
//! `sbx run --clone` sets up. git runs it; see `sbx::remote_helper`.

#![forbid(unsafe_code)]

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    match sbx::remote_helper::run(&args).await {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("git-remote-sbx: {e:#}");
            std::process::exit(1);
        }
    }
}
