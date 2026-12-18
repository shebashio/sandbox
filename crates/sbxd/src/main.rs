//! `sbxd`: the SHE BASH Sandbox daemon.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Result, bail};
use clap::Parser;
use sbx_audit::{AuditLog, OtlpSink};
use sbx_driver::Driver;
use sbxd::{daemon::Daemon, paths};
use tracing::info;
use tracing_subscriber::{Layer as _, layer::SubscriberExt as _, util::SubscriberInitExt as _};

#[cfg(target_os = "macos")]
const DEFAULT_DRIVER: &str = "vz";
#[cfg(target_os = "linux")]
const DEFAULT_DRIVER: &str = "kvm";
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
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
    /// VM backend: `vz` (macOS), `kvm` (Linux) or `fake` (no hypervisor,
    /// development only).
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
    /// Also export audit events over OTLP (HTTP/protobuf) to this logs URL,
    /// e.g. `http://collector:4318/v1/logs`. Without it, audit events are
    /// exported when `OTEL_EXPORTER_OTLP_ENDPOINT` or
    /// `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` is set.
    #[arg(long, env = "SBX_OTLP_ENDPOINT", value_name = "URL")]
    otlp_endpoint: Option<String>,
    /// Save and stop running sandboxes after this long idle (`30m`, `2h`),
    /// unless a sandbox has its own setting (`sbx idle`). Default: off.
    #[arg(long, env = "SBX_IDLE_STOP", value_name = "PERIOD", value_parser = sbxd::idle::parse_period)]
    idle_stop: Option<std::time::Duration>,
    /// The API socket (default: `sbxd.sock` in the state directory).
    #[arg(long, env = "SBX_SOCKET", value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Hosted: also serve this user (a uid or a user name), the control
    /// plane (sbx-api) that serves this user through the browser. The socket
    /// is then made reachable by it; its directory must not be reachable by
    /// other users. Off by default.
    #[arg(
        long,
        env = "SBX_CONTROL_UID",
        value_name = "USER",
        value_parser = parse_user,
        requires = "workspace_root"
    )]
    control_uid: Option<u32>,
    /// Hosted: make every workspace in this directory, and refuse host
    /// paths, extra workspaces, host-repository clones and published ports.
    #[arg(long, env = "SBX_WORKSPACE_ROOT", value_name = "DIR")]
    workspace_root: Option<PathBuf>,
}

/// A uid, or the name of a user on this host.
fn parse_user(s: &str) -> Result<u32, String> {
    if let Ok(uid) = s.parse::<u32>() {
        return Ok(uid);
    }
    match nix::unistd::User::from_name(s) {
        Ok(Some(u)) => Ok(u.uid.as_raw()),
        Ok(None) => Err(format!("no user {s:?}")),
        Err(e) => Err(format!("looking up {s:?}: {e}")),
    }
}

/// Opens the audit log, with an OTLP exporter when one is configured.
async fn open_audit(paths: &paths::Paths, endpoint: Option<String>) -> Result<Arc<AuditLog>> {
    let log = AuditLog::open(&paths.audit)?;
    let from_env = [
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
    ]
    .iter()
    .any(|v| std::env::var_os(v).is_some_and(|s| !s.is_empty()));
    if endpoint.is_none() && !from_env {
        return Ok(Arc::new(log));
    }
    // The blocking HTTP client must not be made on a runtime thread.
    let sink = tokio::task::spawn_blocking(move || {
        OtlpSink::new(endpoint.as_deref(), env!("CARGO_PKG_VERSION"))
    })
    .await??;
    Ok(Arc::new(log.with_sink(Box::new(sink))))
}

fn make_driver(name: &str, paths: &paths::Paths) -> Result<Arc<dyn Driver>> {
    let _ = paths;
    match name {
        "fake" => Ok(Arc::new(sbx_driver::fake::FakeDriver::new())),
        #[cfg(target_os = "macos")]
        "vz" => Ok(Arc::new(driver_vz::VzDriver::new()?)),
        #[cfg(target_os = "linux")]
        "kvm" => {
            let cfg = driver_kvm::Config::discover(paths.run_dir(), paths.vmm_saves())?;
            Ok(Arc::new(driver_kvm::KvmDriver::new(cfg)?))
        }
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

fn main() -> Result<()> {
    // sbxd re-runs itself to start a helper under Landlock (driver-kvm).
    #[cfg(target_os = "linux")]
    {
        let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
        if argv.get(1).is_some_and(|a| a == driver_kvm::confine::ENTRY) {
            let err = driver_kvm::confine::run(&argv[2..]);
            eprintln!("sbxd: cannot start a confined helper: {err}");
            std::process::exit(126);
        }
    }
    run()
}

#[tokio::main]
async fn run() -> Result<()> {
    let args = Args::parse();
    let filter = tracing_subscriber::EnvFilter::try_new(&args.log)?;
    let home = match args.home {
        Some(h) => h,
        None => paths::default_home()?,
    };
    let mut paths = paths::Paths::new(home, args.guest_dir);
    if let Some(socket) = args.socket {
        paths.socket = socket;
    }
    paths.ensure()?;
    // One sbxd per home: claim the socket before writing to the audit log.
    let access = sbxd::api::Access {
        control: args.control_uid,
        ..sbxd::api::Access::owner_only()
    };
    let listener = if access.control.is_some() {
        sbxd::bind_shared_socket(&paths.socket).await?
    } else {
        sbxd::bind_socket(&paths.socket).await?
    };
    let audit = open_audit(&paths, args.otlp_endpoint).await?;

    let console = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    let console = if args.log_pretty {
        console.with_filter(filter).boxed()
    } else {
        console.json().with_filter(filter).boxed()
    };
    tracing_subscriber::registry()
        .with(console)
        .with(sbx_audit::layer(audit.clone()))
        .init();

    let driver = make_driver(&args.driver, &paths)?;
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
    let daemon = Arc::new(
        match args.workspace_root.clone() {
            Some(root) => Daemon::new(paths.clone(), driver, templates)?.with_workspace_root(root),
            None => Daemon::new(paths.clone(), driver, templates)?,
        }
        .with_idle_stop_default(args.idle_stop),
    );
    daemon.restore().await?;
    let idle = sbxd::idle::spawn(daemon.clone());
    if let Some(period) = args.idle_stop {
        info!(event = "daemon.idle_stop", period = %sbxd::idle::format_period(period), "sandboxes that follow the default stop when idle");
    }

    info!(event = "daemon.start", socket = %paths.socket.display(), driver = %args.driver, version = env!("CARGO_PKG_VERSION"));

    if let Some(uid) = access.control {
        info!(event = "daemon.control_uid", uid, workspace_root = ?args.workspace_root, "also serving the control plane's uid");
    }
    let result = sbxd::serve_with(daemon.clone(), listener, access, shutdown_signal()).await;
    info!(event = "daemon.stopping");
    idle.shutdown().await;
    daemon.stop_all().await;
    let _ = std::fs::remove_file(&paths.socket);
    let _ = tokio::task::spawn_blocking(move || audit.shutdown()).await;
    result
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn control_users_are_uids_or_names() {
        assert_eq!(parse_user("1234").unwrap(), 1234);
        assert_eq!(parse_user("root").unwrap(), 0);
        assert!(parse_user("no-such-user-sbx").is_err());
    }
}
