//! `sbx`: the SHE BASH Sandbox CLI.

#![forbid(unsafe_code)]

use std::io::IsTerminal;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use sbx::{Client, connect, exec, socket_for, status_error};
use sbx_proto::v1::{
    CreateRequest, GetRequest, InfoRequest, ListRequest, RemoveRequest, Sandbox, StartRequest,
    State, StopRequest,
};

#[derive(Debug, Parser)]
#[command(
    name = "sbx",
    version,
    about = "SHE BASH Sandbox: run coding agents in microVMs"
)]
struct Cli {
    /// Daemon state directory (default: $SBX_HOME or the platform data dir + /sbx).
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Create or resume the sandbox for a folder and attach to it.
    Run {
        /// Template: a built-in name (`base`) or an OCI image reference,
        /// ideally pinned by digest (`registry/repo@sha256:…`).
        #[arg(default_value = "base")]
        template: String,
        /// Project folder (the sandbox's workspace).
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Sandbox name (default: <folder>-<template>).
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        cpus: Option<u32>,
        /// Memory in MiB.
        #[arg(long)]
        memory: Option<u64>,
        /// Command to run instead of a login shell.
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// List sandboxes.
    Ls,
    /// Start a sandbox.
    Start { sandbox: String },
    /// Stop a sandbox (clean guest shutdown unless --force).
    Stop {
        sandbox: String,
        #[arg(long)]
        force: bool,
    },
    /// Remove a sandbox and its disks.
    Rm {
        sandbox: String,
        /// Stop it first if it is running.
        #[arg(long, short)]
        force: bool,
    },
    /// Run a command in a running sandbox.
    Exec {
        /// Allocate a terminal (default: when stdin and stdout are terminals).
        #[arg(short = 't', long, conflicts_with = "no_tty")]
        tty: bool,
        /// Never allocate a terminal.
        #[arg(short = 'T', long)]
        no_tty: bool,
        sandbox: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Open a shell in a running sandbox.
    Shell { sandbox: String },
    /// Check that this machine can run sandboxes.
    Doctor,
}

fn state_name(s: i32) -> &'static str {
    match State::try_from(s).unwrap_or(State::Unspecified) {
        State::Unspecified => "unknown",
        State::Created => "created",
        State::Starting => "starting",
        State::Running => "running",
        State::Stopping => "stopping",
        State::Stopped => "stopped",
        State::Error => "error",
    }
}

fn auto_tty() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

fn print_table(sandboxes: &[Sandbox]) {
    println!(
        "{:<28} {:<12} {:<9} {:<10} {:>4} {:>7}  WORKSPACE",
        "NAME", "ID", "STATE", "TEMPLATE", "CPUS", "MEM"
    );
    for s in sandboxes {
        println!(
            "{:<28} {:<12} {:<9} {:<10} {:>4} {:>6}M  {}",
            s.name,
            s.id,
            state_name(s.state),
            s.template,
            s.cpus,
            s.memory_mib,
            s.workspace
        );
        if !s.error.is_empty() {
            println!("  error: {}", s.error);
        }
    }
}

async fn ensure_running(c: &mut Client, s: Sandbox) -> Result<Sandbox> {
    if s.state == i32::from(State::Running) {
        return Ok(s);
    }
    eprintln!("Starting {}…", s.name);
    Ok(c.sandboxes
        .start(StartRequest { sandbox: s.id })
        .await
        .map_err(status_error)?
        .into_inner())
}

async fn run(cli: Cli) -> Result<i32> {
    let socket = socket_for(cli.home.as_deref())?;
    if let Cmd::Doctor = cli.cmd {
        return doctor(&socket).await;
    }
    let mut c = connect(&socket).await?;
    match cli.cmd {
        Cmd::Run {
            template,
            path,
            name,
            cpus,
            memory,
            command,
        } => {
            let workspace = path
                .canonicalize()
                .with_context(|| format!("workspace {}", path.display()))?;
            let s = c
                .sandboxes
                .create(CreateRequest {
                    name: name.unwrap_or_default(),
                    workspace: workspace.to_string_lossy().into_owned(),
                    template,
                    cpus: cpus.unwrap_or(0),
                    memory_mib: memory.unwrap_or(0),
                })
                .await
                .map_err(status_error)?
                .into_inner();
            let s = ensure_running(&mut c, s).await?;
            Ok(exec::run(&mut c.sandboxes, &s.id, command, auto_tty())
                .await?
                .code)
        }
        Cmd::Ls => {
            let list = c
                .sandboxes
                .list(ListRequest {})
                .await
                .map_err(status_error)?
                .into_inner();
            print_table(&list.sandboxes);
            Ok(0)
        }
        Cmd::Start { sandbox } => {
            let s = c
                .sandboxes
                .get(GetRequest { sandbox })
                .await
                .map_err(status_error)?
                .into_inner();
            let s = ensure_running(&mut c, s).await?;
            println!("{} running", s.name);
            Ok(0)
        }
        Cmd::Stop { sandbox, force } => {
            let s = c
                .sandboxes
                .stop(StopRequest { sandbox, force })
                .await
                .map_err(status_error)?
                .into_inner();
            println!("{} {}", s.name, state_name(s.state));
            Ok(0)
        }
        Cmd::Rm { sandbox, force } => {
            c.sandboxes
                .remove(RemoveRequest {
                    sandbox: sandbox.clone(),
                    force,
                })
                .await
                .map_err(status_error)?;
            println!("removed {sandbox}");
            Ok(0)
        }
        Cmd::Exec {
            tty,
            no_tty,
            sandbox,
            command,
        } => {
            let tty = if tty {
                true
            } else if no_tty {
                false
            } else {
                auto_tty()
            };
            Ok(exec::run(&mut c.sandboxes, &sandbox, command, tty)
                .await?
                .code)
        }
        Cmd::Shell { sandbox } => Ok(
            exec::run(&mut c.sandboxes, &sandbox, Vec::new(), auto_tty())
                .await?
                .code,
        ),
        Cmd::Doctor => unreachable!("handled above"),
    }
}

async fn doctor(socket: &std::path::Path) -> Result<i32> {
    let mut c = match connect(socket).await {
        Ok(c) => c,
        Err(e) => {
            println!("✗ daemon: {e}");
            return Ok(1);
        }
    };
    let info = c
        .system
        .info(InfoRequest {})
        .await
        .map_err(status_error)?
        .into_inner();
    println!(
        "✓ daemon: sbxd {} ({} driver) on {}",
        info.version,
        info.driver,
        socket.display()
    );
    let mut ok = true;
    for check in info.checks {
        println!(
            "{} {}: {}",
            if check.ok { "✓" } else { "✗" },
            check.name,
            check.detail
        );
        ok &= check.ok;
    }
    Ok(if ok { 0 } else { 1 })
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("sbx: {e:#}");
            std::process::exit(1);
        }
    }
}
