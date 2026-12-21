//! `sbx`: the SHE BASH Sandbox CLI.

#![forbid(unsafe_code)]

mod host;

use std::io::IsTerminal;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use sbx::{connect, ensure_running, exec, socket_for, state_name, status_error, unix_now};
use sbx_proto::v1::{
    CreateRequest, GetRequest, InfoRequest, ListRequest, RemoveRequest, Sandbox, StopRequest,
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
    /// Target a registered daemon for lifecycle commands (place before the command).
    // Not global: secret set-custom has its own repeatable --host.
    #[arg(long, value_name = "NAME")]
    host: Option<String>,
    /// Require this specific registration, even if the host name is reused.
    #[arg(long, requires = "host", value_name = "GENERATION")]
    host_generation: Option<String>,
    /// Without a command, opens the dashboard (`sbx tui`) in a terminal.
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Manage approved SSH profiles and remote daemons.
    #[command(subcommand)]
    Host(host::Command),
    /// Discover web RPCs, inspect request fields and run read-only queries.
    Api(sbx::explorer::ApiArgs),
    /// Save, share and launch reusable sandbox settings.
    #[command(subcommand, alias = "blueprints")]
    Blueprint(sbx::blueprints::Command),
    /// Create or resume the sandbox for a folder and attach to it.
    Run {
        /// Template: a built-in name (`base`, or an agent: `claude`,
        /// `codex`, `gemini`) or an OCI image reference, ideally pinned by
        /// digest (`registry/repo@sha256:…`).
        #[arg(default_value = "base")]
        template: String,
        /// Workspaces: the first is the primary (default: the current
        /// folder locally, required absolute path with --host), mounted read-write at its own path; more are
        /// `PATH[:TARGET][:ro]`, mounted at TARGET (default: their own path).
        #[arg(value_name = "PATH")]
        paths: Vec<String>,
        /// Clone the workspace (a git repository) into the sandbox instead of
        /// mounting it. The host repository is shared read-only; fetch the
        /// agent's commits with `git fetch sandbox-<name>`.
        #[arg(long)]
        clone: bool,
        /// Sandbox name (default: <folder>-<template>).
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        cpus: Option<u32>,
        /// Memory in MiB.
        #[arg(long)]
        memory: Option<u64>,
        /// Publish a sandbox port on the host (repeatable):
        /// [[HOST_IP:]HOST_PORT:]SANDBOX_PORT[/tcp], on 127.0.0.1 unless
        /// HOST_IP is given. Applied when the sandbox is created; ignored
        /// when re-attaching (use `sbx port publish`).
        #[arg(short = 'p', long = "publish", value_name = "SPEC")]
        publish: Vec<String>,
        /// Egress policy (see `sbx policy show`; default: the default
        /// policy). Applied when the sandbox is created; ignored when
        /// re-attaching (use `sbx policy use NAME --sandbox NAME`).
        #[arg(long)]
        policy: Option<String>,
        /// Save and stop the sandbox after this long idle (`30m`, `2h`) or
        /// `off` (default: the daemon's default). Applied when the sandbox
        /// is created; ignored when re-attaching (use `sbx idle`).
        #[arg(long, value_name = "PERIOD")]
        idle_stop: Option<String>,
        /// Working directory in the sandbox (default: the primary workspace).
        #[arg(short = 'w', long)]
        workdir: Option<String>,
        /// Command to run instead of a login shell; for an agent template,
        /// arguments for the agent (`sbx run claude . -- --continue`).
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Live dashboard of every sandbox and the network log.
    Tui,
    /// The dashboard in your browser: serves the web UI on this machine and
    /// opens it.
    Web(sbx::web::WebArgs),
    /// Configure or run local sandbox lifecycle webhooks.
    Hooks {
        #[command(subcommand)]
        cmd: sbx::hooks::HooksCmd,
    },
    /// Attach to a sandbox's agent session, starting the sandbox if needed.
    Attach {
        sandbox: String,
        /// Arguments for the agent (`sbx attach NAME -- --continue`).
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// List sandboxes.
    Ls {
        /// Match names, IDs, workspaces, templates, policies, states or ports.
        #[arg(long, default_value = "")]
        search: String,
        /// Match a lifecycle state.
        #[arg(long, value_parser = ["created", "starting", "running", "stopping", "stopped", "error"])]
        state: Option<String>,
        /// Exact agent template or image reference.
        #[arg(long, default_value = "")]
        template: String,
        /// Exact policy name.
        #[arg(long, default_value = "")]
        policy: String,
        /// Print a JSON array, including an empty array when nothing matches.
        #[arg(long, conflicts_with = "quiet")]
        json: bool,
        /// Print only sandbox IDs, one per line.
        #[arg(short, long)]
        quiet: bool,
    },
    /// Show how a sandbox was made (template, image, resources, workspace)
    /// and what can still change (ports, network rules, secrets).
    Inspect {
        sandbox: String,
        #[arg(long)]
        json: bool,
    },
    /// Start, stop or checkpoint selected sandbox IDs.
    Bulk(sbx::bulk::BulkArgs),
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
    /// Snapshot a stopped sandbox's disks (and saved VM): `sbx checkpoint
    /// NAME [LABEL]`; `ls` and `rm` manage them.
    Checkpoint(sbx::checkpoint::CheckpointArgs),
    /// Roll a stopped sandbox back to a checkpoint.
    Restore(sbx::checkpoint::RestoreArgs),
    /// Run a command in a running sandbox.
    Exec {
        /// Allocate a terminal (default: when stdin and stdout are terminals).
        #[arg(short = 't', long, conflicts_with = "no_tty")]
        tty: bool,
        /// Never allocate a terminal.
        #[arg(short = 'T', long)]
        no_tty: bool,
        #[command(flatten)]
        session: SessionArgs,
        sandbox: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Open a shell in a running sandbox.
    Shell {
        #[command(flatten)]
        session: SessionArgs,
        sandbox: String,
    },
    /// What programs ran in sandboxes: every program each one started, who
    /// started it, and how it ended (the command monitor).
    Activity(sbx::activity::ActivityArgs),
    /// Sample CPU, memory and network activity for a sandbox.
    History(sbx::history::HistoryArgs),
    /// Rebuild a stopped sandbox's root disk with the current guest (for
    /// example, to get the command monitor). /root, /home and
    /// /var/lib/docker, settings, ports, policy and secrets are kept.
    Upgrade { sandbox: String },
    /// What a sandbox logged: its guest console and sbxd's events about it,
    /// merged by time.
    Logs(sbx::logs::LogsArgs),
    /// Host ports published into a sandbox.
    Port {
        #[command(subcommand)]
        cmd: sbx::ports::PortCmd,
    },
    /// Egress policy: what sandboxes may reach on the network.
    Policy {
        #[command(subcommand)]
        cmd: sbx::policy::PolicyCmd,
    },
    /// Credentials kept on the host; sandboxes only see placeholders.
    Secret {
        #[command(subcommand)]
        cmd: sbx::secrets::SecretCmd,
    },
    /// Run sbxd as a user service: a launchd agent on macOS, a systemd user
    /// unit on Linux (starts at login, restarts on crash).
    Daemon {
        #[command(subcommand)]
        cmd: sbx::service::DaemonCmd,
    },
    /// The daemon's tamper-evident audit log.
    Audit {
        #[command(subcommand)]
        cmd: sbx::audit::AuditCmd,
    },
    /// Check that this machine can run sandboxes.
    Doctor,
    /// Save and stop a sandbox once it has been idle this long (`30m`,
    /// `2h`), `off`, or `default` (the daemon's); without one, show it.
    Idle {
        sandbox: String,
        #[arg(value_name = "PERIOD|off|default")]
        setting: Option<String>,
    },
}

/// Who runs a command, and where.
#[derive(Debug, clap::Args)]
struct SessionArgs {
    /// User to run as: `agent` (default) or `root`.
    #[arg(short = 'u', long)]
    user: Option<String>,
    /// Working directory (default: the primary workspace).
    #[arg(short = 'w', long)]
    workdir: Option<String>,
}

impl SessionArgs {
    fn session(self, argv: Vec<String>, tty: bool) -> exec::Session {
        exec::Session {
            argv,
            tty,
            user: self.user.unwrap_or_default(),
            cwd: self.workdir.unwrap_or_default(),
            agent: false,
        }
    }
}

fn auto_tty() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

fn ports_cell(s: &Sandbox) -> String {
    if s.ports.is_empty() {
        "-".into()
    } else {
        s.ports
            .iter()
            .map(sbx::ports::display)
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn print_table(sandboxes: &[Sandbox]) {
    let ports: Vec<String> = sandboxes.iter().map(ports_cell).collect();
    let pw = ports.iter().map(String::len).max().unwrap_or(0).max(5);
    let polw = sandboxes
        .iter()
        .map(|s| s.policy.len())
        .max()
        .unwrap_or(0)
        .max(6);
    println!(
        "{:<28} {:<12} {:<9} {:<10} {:>4} {:>7}  {:<pw$}  {:<polw$}  WORKSPACE",
        "NAME", "ID", "STATE", "TEMPLATE", "CPUS", "MEM", "PORTS", "POLICY"
    );
    for (s, ports) in sandboxes.iter().zip(&ports) {
        println!(
            "{:<28} {:<12} {:<9} {:<10} {:>4} {:>6}M  {:<pw$}  {:<polw$}  {}",
            s.name,
            s.id,
            state_name(s.state),
            s.template,
            s.cpus,
            s.memory_mib,
            ports,
            if s.policy.is_empty() { "-" } else { &s.policy },
            s.workspace
        );
        if !s.error.is_empty() {
            println!("  error: {}", s.error);
        }
    }
}

/// Adds the host remote for a `--clone` sandbox. A failure is reported but
/// does not stop the session: the sandbox itself is fine.
fn link_clone(s: &Sandbox) {
    let remote = sbx_proto::workspace::remote_name(&s.name);
    match sbx::git::ensure_remote(std::path::Path::new(&s.workspace), &s.name) {
        Ok(true) => eprintln!(
            "Added git remote {remote}: fetch the agent's commits with `git fetch {remote}` \
             (needs git-remote-sbx on PATH)"
        ),
        Ok(false) => {}
        Err(e) => eprintln!("sbx: warning: could not add git remote {remote}: {e:#}"),
    }
}

fn unlink_clone(s: &Sandbox) {
    let remote = sbx_proto::workspace::remote_name(&s.name);
    match sbx::git::remove_remote(std::path::Path::new(&s.workspace), &s.name) {
        Ok(true) => println!("removed git remote {remote}"),
        Ok(false) => {}
        Err(e) => eprintln!("sbx: warning: could not remove git remote {remote}: {e:#}"),
    }
}

async fn run(cli: Cli) -> Result<i32> {
    let cmd = match cli.cmd {
        Some(cmd) => cmd,
        None if auto_tty() => Cmd::Tui,
        None => {
            use clap::CommandFactory;
            Cli::command().print_help()?;
            return Ok(2);
        }
    };
    // Reject local commands before any of their setup or filesystem work.
    let remote_paths = if cli.host.is_some() {
        match &cmd {
            Cmd::Run { paths, clone, .. } => {
                anyhow::ensure!(!clone, "--clone is unavailable with --host");
                Some(host::workspace(paths)?)
            }
            Cmd::Ls { .. }
            | Cmd::Inspect { .. }
            | Cmd::Bulk(_)
            | Cmd::Start { .. }
            | Cmd::Stop { .. }
            | Cmd::Rm { .. }
            | Cmd::Upgrade { .. }
            | Cmd::Attach { .. }
            | Cmd::Exec { .. }
            | Cmd::Shell { .. }
            | Cmd::Checkpoint(_)
            | Cmd::Restore(_)
            | Cmd::Port { .. }
            | Cmd::Activity(_)
            | Cmd::History(_)
            | Cmd::Logs(_)
            | Cmd::Idle { .. }
            | Cmd::Policy { .. }
            | Cmd::Api(_)
            | Cmd::Doctor => None,
            _ => anyhow::bail!("this command does not support --host"),
        }
    } else {
        None
    };
    let cmd = match cmd {
        Cmd::Host(command) => return host::run(cli.home.as_deref(), command).await,
        Cmd::Blueprint(command) => {
            let Some((b, workspace, name)) = command.execute(cli.home.as_deref())? else {
                return Ok(0);
            };
            Cmd::Run {
                template: b.template,
                paths: vec![workspace],
                clone: b.git_clone,
                name,
                cpus: Some(b.cpus),
                memory: Some(b.memory_mib),
                publish: vec![],
                policy: (!b.policy.is_empty()).then_some(b.policy),
                idle_stop: Some(b.idle_stop),
                workdir: None,
                command: vec![],
            }
        }
        other => other,
    };
    match cmd {
        Cmd::Audit { cmd } => {
            return sbx::audit::run(&sbx::audit::dir_for(cli.home.as_deref())?, cmd);
        }
        Cmd::Daemon { cmd } => return sbx::service::run(cli.home.as_deref(), cmd).await,
        _ => {}
    }
    // Keep the child alive for the entire RPC or interactive session.
    let tunnel;
    let socket = if let Some(name) = cli.host.as_deref() {
        let registry = sbx::registry::Registry::new(cli.home.as_deref())?;
        tunnel = host::open(&registry, name, cli.host_generation.as_deref()).await?;
        tunnel.socket().to_owned()
    } else {
        socket_for(cli.home.as_deref())?
    };
    if let Cmd::Api(args) = cmd {
        return sbx::explorer::run(socket, args).await;
    }
    if let Cmd::Doctor = cmd {
        return doctor(&socket).await;
    }
    if let Cmd::Hooks { cmd } = cmd {
        return sbx::hooks::run(socket, cmd).await;
    }
    if let Cmd::Web(args) = cmd {
        return sbx::web::run(cli.home.as_deref(), socket, args).await;
    }
    let mut c = connect(&socket).await?;
    match cmd {
        Cmd::Tui => {
            if !auto_tty() {
                anyhow::bail!("the dashboard needs a terminal; use `sbx ls` in scripts");
            }
            sbx::tui::run(c, cli.home).await
        }
        Cmd::Attach { sandbox, args } => {
            let s = c
                .sandboxes
                .get(GetRequest { sandbox })
                .await
                .map_err(status_error)?
                .into_inner();
            let s = ensure_running(&mut c, s).await?;
            let session = exec::Session {
                argv: args,
                tty: auto_tty(),
                user: String::new(),
                cwd: String::new(),
                agent: true,
            };
            Ok(exec::run(&mut c.sandboxes, &s.id, session).await?.code)
        }
        Cmd::Run {
            template,
            paths,
            clone,
            name,
            cpus,
            memory,
            publish,
            policy,
            idle_stop,
            workdir,
            command,
        } => {
            let (workspace, mounts) = match remote_paths {
                Some(resolved) => resolved,
                None => sbx::mounts::resolve(&paths)?,
            };
            // A sandbox given a policy needs no default.
            if policy.is_none() {
                sbx::policy::ensure_initialised(&mut c).await?;
            }
            let s = c
                .sandboxes
                .create(CreateRequest {
                    name: name.unwrap_or_default(),
                    workspace: workspace.to_string_lossy().into_owned(),
                    template,
                    cpus: cpus.unwrap_or(0),
                    memory_mib: memory.unwrap_or(0),
                    mounts,
                    git_clone: clone,
                    publish: publish.clone(),
                    policy: policy.unwrap_or_default(),
                    idle_stop: idle_stop.unwrap_or_default(),
                })
                .await
                .map_err(status_error)?
                .into_inner();
            if cli.host.is_none() && s.git_clone {
                link_clone(&s);
            }
            let s = ensure_running(&mut c, s).await?;
            for p in &s.ports {
                if p.state == "failed" {
                    eprintln!(
                        "sbx: warning: port {} not published: {}",
                        sbx::ports::display(p),
                        p.error
                    );
                } else if !publish.is_empty() {
                    eprintln!("Published {}", sbx::ports::display(p));
                }
            }
            let session = exec::Session {
                argv: command,
                tty: auto_tty(),
                user: String::new(),
                cwd: workdir.unwrap_or_default(),
                agent: true,
            };
            Ok(exec::run(&mut c.sandboxes, &s.id, session).await?.code)
        }
        Cmd::Ls {
            search,
            state,
            template,
            policy,
            json,
            quiet,
        } => {
            let state = match state {
                Some(name) => sbx_proto::v1::State::from_str_name(&format!(
                    "STATE_{}",
                    name.to_ascii_uppercase()
                ))
                .ok_or_else(|| anyhow::anyhow!("unknown state {name}"))?,
                None => sbx_proto::v1::State::Unspecified,
            };
            let list = c
                .sandboxes
                .filtered_list(ListRequest {
                    search,
                    state: state as i32,
                    template,
                    policy,
                })
                .await
                .map_err(status_error)?
                .into_inner();
            if json {
                println!("{}", serde_json::to_string_pretty(&list.sandboxes)?);
            } else if quiet {
                for s in list.sandboxes {
                    println!("{}", s.id);
                }
            } else {
                print_table(&list.sandboxes);
            }
            Ok(0)
        }
        Cmd::Inspect { sandbox, json } => {
            let i = sbx::inspect::gather(&mut c, &sandbox).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&sbx::inspect::json(&i))?);
            } else {
                print!("{}", sbx::inspect::table(&i, unix_now()));
            }
            Ok(0)
        }
        Cmd::Bulk(args) => sbx::bulk::run(&mut c, args).await,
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
        Cmd::Activity(args) => sbx::activity::run(&mut c, args).await,
        Cmd::History(args) => sbx::history::run(&mut c, args).await,
        Cmd::Upgrade { sandbox } => {
            eprintln!("Upgrading {sandbox}… (a template disk may be built first)");
            let s = c
                .sandboxes
                .upgrade(sbx_proto::v1::UpgradeRequest { sandbox })
                .await
                .map_err(status_error)?
                .into_inner();
            println!(
                "{} upgraded; its next start boots the current guest (`sbx start {}`)",
                s.name, s.name
            );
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
            let s = c
                .sandboxes
                .get(GetRequest {
                    sandbox: sandbox.clone(),
                })
                .await
                .map_err(status_error)?
                .into_inner();
            c.sandboxes
                .remove(RemoveRequest {
                    sandbox: s.id.clone(),
                    force,
                })
                .await
                .map_err(status_error)?;
            println!("removed {}", s.name);
            if cli.host.is_none() && s.git_clone {
                unlink_clone(&s);
            }
            Ok(0)
        }
        Cmd::Exec {
            tty,
            no_tty,
            session,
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
            let session = session.session(command, tty);
            Ok(exec::run(&mut c.sandboxes, &sandbox, session).await?.code)
        }
        Cmd::Shell { session, sandbox } => {
            let session = session.session(Vec::new(), auto_tty());
            Ok(exec::run(&mut c.sandboxes, &sandbox, session).await?.code)
        }
        Cmd::Checkpoint(args) => sbx::checkpoint::run(&mut c, args).await,
        Cmd::Restore(args) => sbx::checkpoint::restore(&mut c, args).await,
        Cmd::Port { cmd } => sbx::ports::run(&mut c, cmd).await,
        Cmd::Policy { cmd } => sbx::policy::run(&mut c, cmd).await,
        Cmd::Secret { cmd } => sbx::secrets::run(&mut c, cmd).await,
        Cmd::Logs(args) => sbx::logs::run(&mut c, args).await,
        Cmd::Idle { sandbox, setting } => sbx::idle::run(&mut c, sandbox, setting).await,
        Cmd::Host(_)
        | Cmd::Blueprint(_)
        | Cmd::Api(_)
        | Cmd::Doctor
        | Cmd::Audit { .. }
        | Cmd::Daemon { .. }
        | Cmd::Web(_)
        | Cmd::Hooks { .. } => {
            unreachable!("handled above")
        }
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
