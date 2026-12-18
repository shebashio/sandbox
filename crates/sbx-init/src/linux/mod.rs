mod docker;
mod monitor;
mod process;
mod reaper;
mod server;
mod state;
mod system;
mod tools;
mod workspace;

use tracing::{error, info};

pub fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = tools::run(&args) {
        std::process::exit(code);
    }

    // Logs go to the console, which the host captures to console.log.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        .init();

    std::panic::set_hook(Box::new(|p| {
        eprintln!("sbx-init panic: {p}");
    }));

    let pid1 = std::process::id() == 1;
    if pid1 {
        if let Err(e) = system::setup() {
            error!(error = %e, "system setup failed");
            system::fatal();
        }
        // Before anything else is spawned, so every process is audited.
        monitor::start();
    } else if let Err(e) = nix::sys::prctl::set_child_subreaper(true) {
        // Outside a VM (tests), become the reaper for our own subtree.
        error!(error = %e, "cannot become child subreaper");
    }
    if !pid1 {
        monitor::unavailable("sbx-init is not the guest's init");
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            error!(error = %e, "cannot start runtime");
            system::fatal();
        }
    };
    rt.block_on(async {
        if let Err(e) = reaper::start() {
            error!(error = %e, "cannot start the child reaper");
            system::fatal();
        }
        info!(version = env!("CARGO_PKG_VERSION"), pid1, "sbx-init ready");
        if let Err(e) = server::serve(sbx_proto::GUEST_PORT).await {
            error!(error = %e, "guest API stopped");
        }
    });
    system::fatal();
}
