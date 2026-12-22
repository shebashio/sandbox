//! `sbx`: the SHE BASH Sandbox CLI.

#![forbid(unsafe_code)]

mod host;

use std::io::IsTerminal;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use sbx::kube::{Backend, oauth};
use sbx::{connect, ensure_running, exec, socket_for, state_name, status_error, unix_now};
use sbx_proto::v1::{CreateRequest, GetRequest, InfoRequest, RemoveRequest, Sandbox, StopRequest};

#[derive(Debug, Parser)]
#[command(
    name = "sbx",
    version,
    about = "SHE BASH Sandbox: run coding agents in microVMs"
)]
struct Cli {
    /// Use the local daemon, SSH registry or local Kubernetes profiles instead of OAuth.
    #[arg(long, global = true)]
    local: bool,
    /// Daemon state directory (default: $SBX_HOME or the platform data dir + /sbx).
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    /// Target a registered daemon (place before the command). After login, also pass --local.
    // Not global: secret set-custom has its own repeatable --host.
    #[arg(long, value_name = "NAME")]
    host: Option<String>,
    /// Require this specific registration, even if the host name is reused.
    #[arg(long, requires = "host", value_name = "GENERATION")]
    host_generation: Option<String>,
    /// Select a local cluster profile or confirm the signed-in cluster.
    /// Select a sandbox by full ID, qualified ID or unique name in that cluster.
    #[arg(long, global = true, value_name = "NAME")]
    cluster: Option<String>,
    /// Without a command, local mode opens the dashboard in a terminal.
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Sign in to a trusted SBX origin and --cluster NAME using OAuth device authorization.
    Login(oauth::Login),
    /// Delete the OAuth credential and stay in signed-out cluster mode.
    Logout,
    /// Manage approved SSH profiles and remote daemons.
    #[command(subcommand)]
    Host(host::Command),
    /// Manage sandboxes on approved Kubernetes clusters.
    Kube(sbx::kube::KubeArgs),
    /// Discover web RPCs, inspect request fields and run read-only queries.
    Api(sbx::explorer::ApiArgs),
    /// Save, share and launch reusable sandbox settings.
    #[command(subcommand, alias = "blueprints")]
    Blueprint(sbx::blueprints::Command),
    /// Create or resume a folder sandbox. On Kubernetes, create and boot using --name NAME.
    #[command(after_help = sbx::kube::AGENT_HELP)]
    Run {
        /// Template: a built-in name (`base`, or an agent: `claude`,
        /// `codex`, `gemini`) or an OCI image reference, ideally pinned by
        /// digest (`registry/repo@sha256:…`).
        /// Kubernetes accepts the built-ins and the legacy ubuntu-24.04 name.
        template: Option<String>,
        /// With --cluster, print the operation or command result as JSON without attaching.
        #[arg(long)]
        json: bool,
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
        /// Daemon only. Egress policy (see `sbx policy show`; default: the default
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
        /// On Kubernetes, supplying a command uses noninteractive exec.
        /// Interactive runs without a command open the selected agent or a shell.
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
    /// List sandboxes. In local mode, --all includes registered SSH and Kubernetes targets.
    #[command(visible_alias = "list")]
    Ls(sbx::list::ListArgs),
    /// Show how a sandbox was made (template, image, resources, workspace)
    /// and what can still change (ports, network rules, secrets).
    ///
    /// With --cluster, show the guest's policy, save mode when reported,
    /// and what is retained on removal.
    Inspect {
        sandbox: String,
        #[arg(long)]
        json: bool,
    },
    /// Start, stop or checkpoint selected sandbox IDs.
    Bulk(sbx::bulk::BulkArgs),
    /// Start a sandbox or resume a saved one. With --cluster, wait for guest readiness.
    Start { sandbox: String },
    /// With --cluster, save to disk and release compute, or pause a legacy guest in RAM.
    #[command(after_help = sbx::kube::SAVE_HELP)]
    Save { sandbox: String },
    /// With --cluster, resume saved processes from disk or a legacy RAM pause.
    Resume { sandbox: String },
    /// Stop a sandbox. Kubernetes disk guests keep their system disk.
    #[command(after_help = sbx::kube::STOP_HELP)]
    Stop {
        sandbox: String,
        #[arg(long)]
        force: bool,
    },
    /// Remove a local sandbox and its disks. Kubernetes retains the stopped workspace.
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
    /// Run a command in a running sandbox. Kubernetes exec is noninteractive (15 seconds).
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
    /// Open a shell in a running sandbox. Kubernetes uses an unprivileged user in /workspace.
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
    /// Kubernetes supports ls, allow, deny and rm for a single sandbox.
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

async fn run_cluster(cluster: String, cmd: Cmd, backend: &Backend) -> Result<i32> {
    use sbx::kube::Standard;
    let action = match cmd {
        Cmd::Ls(args) => return args.cluster(&cluster, backend).await,
        Cmd::Policy { cmd } => return cmd.cluster(&cluster, backend).await,
        Cmd::Inspect { sandbox, json } => Standard::Inspect { sandbox, json },
        Cmd::Start { sandbox } => Standard::Start(sandbox),
        Cmd::Save { sandbox } => Standard::Save(sandbox),
        Cmd::Resume { sandbox } => Standard::Resume(sandbox),
        Cmd::Shell { sandbox, session } => {
            anyhow::ensure!(
                session.user.is_none() && session.workdir.is_none(),
                "Kubernetes shell does not support --user or --workdir"
            );
            Standard::Shell(sandbox)
        }
        Cmd::Stop { sandbox, force } => {
            anyhow::ensure!(!force, "Kubernetes stop does not support --force");
            Standard::Stop(sandbox)
        }
        Cmd::Rm { sandbox, force } => {
            anyhow::ensure!(
                !force,
                "Kubernetes rm does not support --force. Stop the sandbox first"
            );
            Standard::Remove(sandbox)
        }
        Cmd::Exec {
            tty,
            session,
            sandbox,
            command,
            ..
        } => {
            anyhow::ensure!(
                !tty && session.user.is_none() && session.workdir.is_none(),
                "Kubernetes exec does not support --tty, --user or --workdir"
            );
            Standard::Exec { sandbox, command }
        }
        Cmd::Run {
            template,
            json,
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
            anyhow::ensure!(
                paths.is_empty()
                    && !clone
                    && cpus.is_none()
                    && memory.is_none()
                    && publish.is_empty()
                    && policy.is_none()
                    && idle_stop.is_none()
                    && workdir.is_none(),
                "Kubernetes run uses a fixed isolated /workspace. Host paths, cloning and custom settings are unsupported"
            );
            Standard::Create {
                name: name.ok_or_else(|| anyhow::anyhow!("Kubernetes run requires --name NAME"))?,
                template,
                json,
                command,
            }
        }
        _ => anyhow::bail!(
            "this command does not support --cluster. Use --local for daemon commands"
        ),
    };
    action.run(cluster, backend).await
}

async fn run(cli: Cli) -> Result<i32> {
    // Keep isolated daemon homes isolated. Never discover a profile from
    // HOME, a caller-supplied --home directory or a project's working tree.
    if cli.home.is_none()
        && std::env::var_os("SBX_HOME").is_none()
        && let Some(user) = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?
    {
        sbx_web::kubernetes::set_local_profile_default(&user.dir)
            .map_err(|_| anyhow::anyhow!("cannot configure local cluster profiles"))?;
    }
    dispatch(cli, oauth::DefaultMode::current, oauth::Session::load).await
}

async fn dispatch(
    mut cli: Cli,
    default_mode: impl FnOnce() -> Result<oauth::DefaultMode>,
    login: impl FnOnce() -> Result<oauth::Session>,
) -> Result<i32> {
    use oauth::DefaultMode;
    if cli.cluster.is_some() {
        anyhow::ensure!(
            cli.host.is_none(),
            "--cluster cannot be combined with --host"
        );
        anyhow::ensure!(cli.cmd.is_some(), "--cluster requires a command");
    }
    match cli.cmd {
        Some(Cmd::Login(args)) => {
            anyhow::ensure!(
                !cli.local && cli.host.is_none(),
                "login cannot be combined with --local or --host"
            );
            return args.run(cli.cluster).await;
        }
        Some(Cmd::Logout) => {
            anyhow::ensure!(
                !cli.local && cli.host.is_none() && cli.cluster.is_none(),
                "logout takes no target flags"
            );
            return oauth::logout();
        }
        _ => {}
    }

    // Resolve the transport before any daemon, profile or SSH setup. Only
    // never-configured users and explicit --local calls use the legacy path.
    let mode = if cli.local {
        DefaultMode::Local
    } else {
        default_mode()?
    };
    if mode != DefaultMode::Local {
        anyhow::ensure!(
            cli.host.is_none(),
            "--host requires --local in cluster mode"
        );
    }
    anyhow::ensure!(
        mode != DefaultMode::SignedOut,
        "signed out of SBX. Run `sbx login` or use `sbx --local` for local access"
    );
    let mut cmd = match cli.cmd {
        Some(cmd) => cmd,
        None if mode == DefaultMode::Local && auto_tty() => Cmd::Tui,
        None => {
            use clap::CommandFactory;
            Cli::command().print_help()?;
            return Ok(2);
        }
    };
    if mode == DefaultMode::Cluster || cli.cluster.is_some() || matches!(cmd, Cmd::Kube(_)) {
        anyhow::ensure!(cli.host.is_none(), "Kubernetes does not support --host");
        let backend = if mode == DefaultMode::Cluster {
            Backend::OAuth(login()?)
        } else {
            Backend::Local
        };
        if let Cmd::Kube(args) = cmd {
            return sbx::kube::run(args, &backend).await;
        }
        return run_cluster(backend.select(cli.cluster)?, cmd, &backend).await;
    }
    let qualified = match &mut cmd {
        Cmd::Policy { cmd } => {
            cmd.validate_daemon()?;
            None
        }
        Cmd::Save { .. } | Cmd::Resume { .. } | Cmd::Run { json: true, .. } => {
            anyhow::bail!("this command requires --cluster NAME")
        }
        Cmd::Start { sandbox }
        | Cmd::Shell { sandbox, .. }
        | Cmd::Stop { sandbox, .. }
        | Cmd::Inspect { sandbox, .. }
        | Cmd::Exec { sandbox, .. } => {
            let id =
                sbx::list::daemon_selector(sandbox, cli.host.as_deref(), &mut cli.host_generation)?;
            if let Some(id) = &id {
                sandbox.clone_from(id);
            }
            id
        }
        _ => None,
    };
    if let Cmd::Ls(args) = &cmd
        && args.all
    {
        anyhow::ensure!(cli.host.is_none(), "--all cannot be combined with --host");
        return args.unified(cli.home.as_deref()).await;
    }
    // Reject local commands before any of their setup or filesystem work.
    let remote_paths = if cli.host.is_some() {
        match &cmd {
            Cmd::Run { paths, clone, .. } => {
                anyhow::ensure!(!clone, "--clone is unavailable with --host");
                Some(host::workspace(paths)?)
            }
            Cmd::Ls(_)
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
                template: Some(b.template),
                json: false,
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
    if let Some(id) = qualified {
        // The daemon also accepts names and prefixes. A stale qualified ID
        // must not silently resolve to another sandbox by name.
        let found = c
            .sandboxes
            .get(GetRequest {
                sandbox: id.clone(),
            })
            .await
            .map_err(status_error)?
            .into_inner();
        anyhow::ensure!(
            found.id == id,
            "stale sandbox ID. Refresh with sbx ls --all"
        );
    }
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
            json: _,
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
                    template: template.unwrap_or_else(|| "base".into()),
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
        Cmd::Ls(args) => {
            let list = c
                .sandboxes
                .filtered_list(args.daemon_request()?)
                .await
                .map_err(status_error)?
                .into_inner();
            if args.json {
                println!("{}", serde_json::to_string_pretty(&list.sandboxes)?);
            } else if args.quiet {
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
        | Cmd::Login(_)
        | Cmd::Logout
        | Cmd::Save { .. }
        | Cmd::Resume { .. }
        | Cmd::Kube(_)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_dispatch_skips_keyring_and_explicit_local_bypasses_marker() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for explicit in [false, true] {
            let mut cli = Cli::try_parse_from(["sbx", "--host", "missing", "ls"])?;
            cli.local = explicit;
            cli.home = Some(dir.path().to_owned());
            let result = dispatch(
                cli,
                || {
                    assert!(!explicit, "--local must bypass marker lookup");
                    Ok(oauth::DefaultMode::Local)
                },
                || panic!("local path accessed keyring"),
            )
            .await;
            let error = result
                .err()
                .ok_or_else(|| anyhow::anyhow!("unexpected host"))?;
            assert!(error.to_string().contains("unknown fleet host"), "{error}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn signed_out_and_unsafe_markers_never_consult_credentials_or_host_registry() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let home = dir.path().join("absent");
        for (args, mode, reason) in [
            (vec!["ls"], Ok(oauth::DefaultMode::SignedOut), "signed out"),
            (
                vec!["--host", "lab", "ls"],
                Ok(oauth::DefaultMode::Cluster),
                "--local",
            ),
            (
                vec!["kube", "clusters"],
                Err(anyhow::anyhow!("unsafe marker")),
                "unsafe marker",
            ),
        ] {
            let mut cli = Cli::try_parse_from(std::iter::once("sbx").chain(args))?;
            cli.home = Some(home.clone());
            let result = dispatch(cli, || mode, || panic!("unexpected keyring read")).await;
            let error = result
                .err()
                .ok_or_else(|| anyhow::anyhow!("unexpected dispatch"))?;
            assert!(error.to_string().contains(reason));
            assert!(!home.exists());
        }
        Ok(())
    }

    #[tokio::test]
    async fn unavailable_login_never_dispatches_to_a_daemon_or_local_profile() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = dir.path().join("absent");
        for args in [
            vec!["ls"],
            vec!["list", "--all"],
            vec!["--cluster", "lab", "ls"],
            vec!["policy", "ls", "box"],
            vec![
                "policy",
                "deny",
                "network",
                "--sandbox",
                "box",
                "example.com",
            ],
            vec!["kube", "clusters"],
            vec!["kube", "--cluster", "lab", "list"],
            vec!["start", "box"],
            vec!["run", "--name", "box"],
            vec!["inspect", "box"],
            vec!["exec", "box", "--", "echo", "--local"],
            vec!["shell", "box"],
            vec!["daemon", "status"],
        ] {
            let mut cli = Cli::try_parse_from(std::iter::once("sbx").chain(args))?;
            cli.home = Some(home.clone());
            let error = dispatch(
                cli,
                || Ok(oauth::DefaultMode::Cluster),
                || anyhow::bail!("locked credential store"),
            )
            .await
            .err()
            .ok_or_else(|| anyhow::anyhow!("unexpected dispatch"))?;
            assert_eq!(error.to_string(), "locked credential store");
            assert!(!home.exists());
        }
        Ok(())
    }
}
