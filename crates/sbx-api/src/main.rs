//! `sbx-api serve` runs the hosted control plane, as the service user;
//! `sbx-api tenant …` and `sbx-api usage export` manage tenants on the host.
//! Run as root, those do only the host operations as root and everything
//! else as the service user (see `sbx_api::privsep`).

use std::io::IsTerminal as _;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use sbx_api::meter::unix_now;
use sbx_api::privsep::{self, HelperHost};
use sbx_api::provision::{Provisioner, SystemHost, usage_csv};
use sbx_api::store::{Quota, Store, Tenant, tenant_n};
use sbx_api::{Layout, ServeArgs};

#[derive(Debug, Parser)]
#[command(
    name = "sbx-api",
    version,
    about = "SHE BASH Sandbox hosted control plane"
)]
struct Cli {
    /// Log filter (`info`, `sbx_api=debug,warn`, …).
    #[arg(long, env = "SBX_LOG", default_value = "info", global = true)]
    log: String,
    /// The unprivileged user the server runs as. Run as root, `tenant` and
    /// `usage` open the store and the audit log as this user.
    #[arg(long, env = "SBX_API_USER", default_value = "sbx-api", global = true)]
    service_user: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Serve the web UI and API (as the unprivileged service user).
    Serve(Box<ServeArgs>),
    /// Add, list, change, suspend or remove tenants (as root).
    Tenant {
        #[command(flatten)]
        layout: Layout,
        #[command(subcommand)]
        cmd: TenantCmd,
    },
    /// Metered usage.
    Usage {
        #[command(flatten)]
        layout: Layout,
        #[command(subcommand)]
        cmd: UsageCmd,
    },
    /// sbx-api's audit logs: the server's and the tenant commands'.
    Audit {
        #[command(flatten)]
        layout: Layout,
        #[command(subcommand)]
        cmd: AuditCmd,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCmd {
    /// Check that no line of either chain was changed, removed, inserted or
    /// reordered. Exits 1 if one is broken.
    Verify,
}

#[derive(Debug, clap::Args)]
struct QuotaArgs {
    /// Sandboxes in all (0: no limit).
    #[arg(long)]
    max_sandboxes: Option<u32>,
    /// Sandboxes running at once (0: no limit).
    #[arg(long)]
    max_running: Option<u32>,
    /// vCPUs of the running sandboxes together (0: no limit).
    #[arg(long)]
    max_cpus: Option<u32>,
    /// Memory of the running sandboxes together, MiB (0: no limit).
    #[arg(long)]
    max_memory_mib: Option<u64>,
}

impl QuotaArgs {
    fn apply(&self, q: &mut Quota) {
        if let Some(v) = self.max_sandboxes {
            q.max_sandboxes = v;
        }
        if let Some(v) = self.max_running {
            q.max_running = v;
        }
        if let Some(v) = self.max_cpus {
            q.max_cpus = v;
        }
        if let Some(v) = self.max_memory_mib {
            q.max_memory_mib = v;
        }
    }
}

/// A new tenant's quota unless told otherwise.
const DEFAULT_QUOTA: Quota = Quota {
    max_sandboxes: 5,
    max_running: 2,
    max_cpus: 8,
    max_memory_mib: 16384,
};

#[derive(Debug, Subcommand)]
enum TenantCmd {
    /// Make a tenant for EMAIL: its Linux user, home and sbxd service.
    Add {
        email: String,
        #[command(flatten)]
        quota: QuotaArgs,
    },
    /// List tenants.
    Ls,
    /// Change a tenant's quota (only the limits given).
    Quota {
        tenant: String,
        #[command(flatten)]
        quota: QuotaArgs,
    },
    /// Refuse a tenant's calls and stop its sbxd (sandboxes are saved).
    Suspend { tenant: String },
    /// Start a suspended tenant's sbxd and accept its calls again.
    Resume { tenant: String },
    /// Remove a tenant: stop and disable its service, delete its user and
    /// move its home aside (kept until you delete it).
    Rm {
        tenant: String,
        /// Confirm without asking.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum UsageCmd {
    /// Every metered 15 s slot as CSV on stdout.
    Export {
        /// The last N days.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(i64).range(1..=3660))]
        days: i64,
    },
}

fn tenant_arg(s: &str) -> Result<i64> {
    tenant_n(s)
        .or_else(|| s.parse().ok().filter(|n| *n > 0))
        .with_context(|| format!("{s:?} is not a tenant id (t3, or 3)"))
}

fn print(t: &Tenant) {
    let q = t.quota;
    println!(
        "{:<5} {:<9} {:<32} sandboxes {:>3}  running {:>3}  vcpus {:>4}  memory {:>7} MiB",
        t.id,
        t.state.as_str(),
        t.email,
        q.max_sandboxes,
        q.max_running,
        q.max_cpus,
        q.max_memory_mib
    );
}

/// Who runs a tenant command, for the audit log.
fn operator() -> String {
    let user = std::env::var("SUDO_USER")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown".into());
    format!("cli:{user}")
}

/// Run as root: answer the host requests of this command run again as the
/// service user, and exit as it did.
fn split_privileges(service_user: &str, layout: &Layout) -> Result<()> {
    let host = SystemHost {
        tenant_root: layout.tenant_root.clone(),
    };
    let code = privsep::run_as(service_user, &host)?;
    std::process::exit(code)
}

fn tenant(layout: &Layout, cmd: TenantCmd) -> Result<()> {
    let host = HelperHost::inherited()?;
    let store = Store::open(&layout.db)
        .with_context(|| format!("opening the tenant store {}", layout.db.display()))?;
    if matches!(cmd, TenantCmd::Ls) {
        for t in store.list()? {
            print(&t);
        }
        return Ok(());
    }
    let Some(host) = host else {
        anyhow::bail!("tenant changes make Linux users and services: run as root (sudo)");
    };
    // Its own chain: the server appends to the main one, and one chain must
    // have one writer.
    let audit = sbx_api::audit::Audit::open(&layout.audit_dir.join("cli"))?;
    let p = Provisioner {
        store: &store,
        host: &host,
        audit: Some(&audit),
        by: operator(),
    };
    let result = match cmd {
        TenantCmd::Ls => Ok(()),
        TenantCmd::Add { email, quota } => {
            let mut q = DEFAULT_QUOTA;
            quota.apply(&mut q);
            p.add(&email, q, unix_now()).map(|t| print(&t))
        }
        TenantCmd::Quota { tenant, quota } => p
            .quota(tenant_arg(&tenant)?, |q| quota.apply(q))
            .map(|t| print(&t)),
        TenantCmd::Suspend { tenant } => p.suspend(tenant_arg(&tenant)?).map(|t| print(&t)),
        TenantCmd::Resume { tenant } => p.resume(tenant_arg(&tenant)?).map(|t| print(&t)),
        TenantCmd::Rm { tenant, yes } => {
            let n = tenant_arg(&tenant)?;
            let t = store
                .get(n)?
                .with_context(|| format!("no tenant {tenant}"))?;
            if !yes {
                anyhow::ensure!(
                    std::io::stdin().is_terminal(),
                    "add --yes to remove {} without a terminal",
                    t.id
                );
                eprint!(
                    "Remove {} ({})? Its sandboxes stop, its user is deleted and its home is moved aside. Type the id to confirm: ",
                    t.id, t.email
                );
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                anyhow::ensure!(line.trim() == t.id, "not removed");
            }
            p.remove(n, unix_now()).map(|kept| {
                println!("{} removed; its home is kept in {}", t.id, kept.display());
            })
        }
    };
    audit.shutdown();
    result
}

fn usage(layout: &Layout, cmd: UsageCmd) -> Result<()> {
    let store = Store::open(&layout.db)
        .with_context(|| format!("opening the tenant store {}", layout.db.display()))?;
    match cmd {
        UsageCmd::Export { days } => {
            let to = unix_now() + 1;
            let mut out = std::io::stdout().lock();
            usage_csv(&store, to - days * 86_400, to, &mut out)
        }
    }
}

/// Verifies the server's chain and the tenant commands' own; true if both
/// are intact (a chain not yet written is fine).
fn audit(layout: &Layout, cmd: AuditCmd) -> Result<bool> {
    let AuditCmd::Verify = cmd;
    let mut intact = true;
    for (what, dir) in [
        ("server", layout.audit_dir.clone()),
        ("tenant commands", layout.audit_dir.join("cli")),
    ] {
        if !dir.join(sbx_audit::CURRENT).exists() {
            println!("{what}: no audit log yet in {}", dir.display());
            continue;
        }
        match sbx_audit::verify(&dir) {
            Ok(r) => println!(
                "{what}: intact, {} events (seq {}-{}), last hash {}",
                r.records, r.first_seq, r.last_seq, r.last_hash
            ),
            Err(e) => {
                intact = false;
                println!(
                    "{what}: BROKEN at {} line {}: {}",
                    e.file.display(),
                    e.line,
                    e.reason
                );
            }
        }
    }
    Ok(intact)
}

async fn stop_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            let _ = ctrl_c.await;
            return;
        }
    };
    tokio::select! {
        _ = ctrl_c => {}
        _ = term.recv() => {}
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let filter = tracing_subscriber::EnvFilter::try_new(&cli.log)?;
    let root = nix::unistd::geteuid().is_root();
    match cli.cmd {
        Cmd::Serve(args) => {
            anyhow::ensure!(
                !root,
                "sbx-api serve runs as the service user ({}), never as root",
                cli.service_user
            );
            // JSON lines for journald and log shippers.
            tracing_subscriber::fmt()
                .json()
                .with_writer(std::io::stderr)
                .with_env_filter(filter)
                .init();
            sbx_api::serve(*args, env!("CARGO_PKG_VERSION"), stop_signal()).await
        }
        Cmd::Tenant { layout, cmd } => {
            tracing_subscriber::fmt()
                .with_writer(std::io::stderr)
                .with_env_filter(filter)
                .init();
            if root {
                return split_privileges(&cli.service_user, &layout);
            }
            tenant(&layout, cmd)
        }
        Cmd::Usage { layout, cmd } => {
            if root {
                return split_privileges(&cli.service_user, &layout);
            }
            usage(&layout, cmd)
        }
        Cmd::Audit { layout, cmd } => {
            if root {
                return split_privileges(&cli.service_user, &layout);
            }
            if !audit(&layout, cmd)? {
                std::process::exit(1);
            }
            Ok(())
        }
    }
}
