//! `sbxd`: the SHE BASH Sandbox daemon.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Result, bail};
use clap::Parser;
use sbx_driver::Driver;
use sbxd::{daemon::Daemon, paths};
use tracing::info;

#[cfg(target_os = "macos")]
const DEFAULT_DRIVER: &str = "vz";
#[cfg(not(target_os = "macos"))]
const DEFAULT_DRIVER: &str = "fake";

#[derive(Debug, Parser)]
#[command(name = "sbxd", version, about = "SHE BASH Sandbox daemon")]
struct Args {
    /// State directory (default: $SBX_HOME or the platform data dir + /sbx).
    #[arg(long)]
    home: Option<PathBuf>,
    /// Directory holding the guest kernel (`Image`), builder disk
    /// (`builder.img`) and guest init (`sbx-init`).
    #[arg(long, env = "SBX_GUEST_DIR")]
    guest_dir: Option<PathBuf>,
    /// VM backend: `vz` (macOS) or `fake` (no hypervisor, development only).
    #[arg(long, default_value = DEFAULT_DRIVER)]
    driver: String,
    /// Log filter, e.g. `info` or `sbxd=debug`.
    #[arg(long, env = "SBX_LOG", default_value = "info")]
    log: String,
    /// Human-readable logs instead of JSON.
    #[arg(long)]
    log_pretty: bool,
    /// Use template images that no trust rule covers without verifying a
    /// signature. For local testing only; images a rule covers are always
    /// verified.
    #[arg(long, env = "SBX_ALLOW_UNVERIFIED_TEMPLATES")]
    allow_unverified_templates: bool,
    /// Add or redirect a template name: `NAME=REFERENCE` (repeatable), e.g.
    /// `claude=registry.example/mirror/agent:latest`. The reference is
    /// verified like any other.
    #[arg(long = "template", value_name = "NAME=REF", value_parser = sbxd::templates::parse_alias)]
    templates: Vec<(String, String)>,
    /// Pull from this registry (`host:port`) over plain HTTP, e.g. a local
    /// registry in development (repeatable).
    #[arg(long = "insecure-registry", value_name = "HOST:PORT")]
    insecure_registries: Vec<String>,
}

fn make_driver(name: &str) -> Result<Arc<dyn Driver>> {
    match name {
        "fake" => Ok(Arc::new(sbx_driver::fake::FakeDriver::new())),
        #[cfg(target_os = "macos")]
        "vz" => Ok(Arc::new(driver_vz::VzDriver::new()?)),
        other => bail!("unknown driver {other:?} on this platform"),
    }
}

async fn shutdown_signal() {
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let filter = tracing_subscriber::EnvFilter::try_new(&args.log)?;
    if args.log_pretty {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init();
    } else {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init();
    }

    let home = match args.home {
        Some(h) => h,
        None => paths::default_home()?,
    };
    let paths = paths::Paths::new(home, args.guest_dir);
    paths.ensure()?;

    let driver = make_driver(&args.driver)?;
    let policy = sbx_image::Policy::load(&paths.trust_file)?;
    if args.allow_unverified_templates {
        tracing::warn!(
            event = "daemon.unverified_templates",
            "templates without a trust rule will be used unverified"
        );
    }
    for registry in &args.insecure_registries {
        tracing::warn!(event = "daemon.insecure_registry", registry = %registry, "pulling over plain HTTP");
    }
    let templates = Arc::new(
        sbxd::templates::OciTemplates::new(
            paths.clone(),
            driver.clone(),
            policy,
            args.allow_unverified_templates,
        )
        .with_aliases(args.templates.into_iter().collect())
        .with_insecure_registries(args.insecure_registries),
    );
    let daemon = Arc::new(Daemon::new(paths.clone(), driver, templates)?);
    daemon.restore().await?;

    let listener = sbxd::bind_socket(&paths.socket).await?;
    info!(event = "daemon.start", socket = %paths.socket.display(), driver = %args.driver, version = env!("CARGO_PKG_VERSION"));

    let result = sbxd::serve(daemon.clone(), listener, shutdown_signal()).await;
    info!(event = "daemon.stopping");
    daemon.stop_all().await;
    let _ = std::fs::remove_file(&paths.socket);
    result
}
