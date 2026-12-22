//! `sbx policy`: the egress policy, as in Docker Sandboxes.

use std::io::{BufRead, IsTerminal, Write};

use anyhow::{Result, bail};
use clap::{Subcommand, ValueEnum};
use sbx_proto::v1::{
    AddRulesRequest, CheckPolicyRequest, CreatePolicyRequest, Decision, DeletePolicyRequest,
    GetPolicyRequest, InitPolicyRequest, ListPoliciesRequest, LogEntry, LogRequest, NamedPolicy,
    Policy, PolicyRule, RemoveRulesRequest, ResetPolicyRequest, UsePolicyRequest,
    remove_rules_request, use_policy_request,
};

use sbx_policy::Preset;

use crate::{Client, status_error};

/// What a rule governs. Only network rules exist today; the word is kept so
/// commands read as in Docker Sandboxes (`sbx policy allow network …`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Kind {
    Network,
}

#[derive(Debug, Subcommand)]
pub enum PolicyCmd {
    /// Choose the default policy: allow-all, balanced (recommended) or
    /// deny-all. Only when there is none yet; after that, use
    /// `sbx policy use NAME --default`.
    Init { preset: String },
    /// Forget the default, which sandbox uses which policy, and every
    /// sandbox's own rules; sandboxes lose network access until
    /// `sbx policy init`. Custom policies are kept.
    Reset {
        /// Do not ask for confirmation.
        #[arg(long)]
        force: bool,
    },
    /// Allow hosts, domains, IPs or CIDRs (comma-separated) in the default
    /// policy, a custom policy (`--policy`) or one sandbox (`--sandbox`).
    /// Examples: `api.example.com`, `*.example.com` (one level),
    /// `**.example.com` (any depth), `example.com:443`, `10.1.2.3:22`,
    /// `**` (everything).
    /// On Kubernetes, specify --sandbox and one exact public HTTPS host.
    Allow {
        kind: Kind,
        /// A rule for one sandbox (name or id), on top of its policy.
        #[arg(long, conflicts_with = "policy")]
        sandbox: Option<String>,
        /// A custom policy to add to, instead of the default.
        #[arg(long)]
        policy: Option<String>,
        /// Kubernetes only. Atomically replace this sandbox override by ID.
        #[arg(long, value_name = "ID")]
        replace_id: Option<String>,
        #[arg(required = true, value_name = "RESOURCES")]
        resources: Vec<String>,
    },
    /// Deny hosts, domains, IPs or CIDRs. Deny beats allow.
    /// On Kubernetes, specify --sandbox and one exact public HTTPS host.
    /// Denying an inherited host overrides its built-in allow rule.
    Deny {
        kind: Kind,
        #[arg(long, conflicts_with = "policy")]
        sandbox: Option<String>,
        #[arg(long)]
        policy: Option<String>,
        /// Kubernetes only. Atomically replace this sandbox override by ID.
        #[arg(long, value_name = "ID")]
        replace_id: Option<String>,
        #[arg(required = true, value_name = "RESOURCES")]
        resources: Vec<String>,
    },
    /// Remove rules by id, or every rule for a resource in the default
    /// policy, a custom policy or one sandbox.
    /// On Kubernetes, remove one --sandbox override to restore the built-in decision.
    Rm {
        kind: Kind,
        #[arg(long, conflicts_with = "id", required_unless_present = "id")]
        resource: Option<String>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long, conflicts_with = "policy")]
        sandbox: Option<String>,
        #[arg(long)]
        policy: Option<String>,
    },
    /// Make a custom policy: a copy of every rule another has now. Later
    /// changes to either do not reach the other.
    Create {
        name: String,
        /// The policy to copy: a built-in or a custom one.
        #[arg(long)]
        from: String,
    },
    /// Delete a custom policy that is not the default and no sandbox uses.
    Delete { name: String },
    /// Give a sandbox a policy, from its next connection, or make one the
    /// default.
    Use {
        name: String,
        /// The sandbox (name or id).
        #[arg(long, conflicts_with = "default", required_unless_present = "default")]
        sandbox: Option<String>,
        /// Make it the default: for sandboxes made from now on without
        /// `--policy`, and those never given one.
        #[arg(long)]
        default: bool,
    },
    /// List the policies, or one policy's rules.
    Show {
        name: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// The rules in force: the default policy's and every sandbox's own, or
    /// those for one sandbox.
    /// Kubernetes requires a sandbox and shows inherited rules and overrides.
    Ls {
        sandbox: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Whether a sandbox may reach host[:port] (port 443 when left out).
    /// Exits 1 when denied.
    Check {
        kind: Kind,
        target: String,
        #[arg(long)]
        sandbox: Option<String>,
    },
    /// What sandboxes tried to reach since sbxd started, blocked and
    /// allowed: one row per host, rule and reason, most recent first.
    Log {
        /// Only this sandbox (name or id).
        sandbox: Option<String>,
        /// At most this many blocked and this many allowed rows.
        #[arg(long, default_value_t = 50, conflicts_with = "follow")]
        limit: u32,
        #[arg(long)]
        json: bool,
        /// Print each decision as it is made, until interrupted.
        #[arg(short, long)]
        follow: bool,
    },
}

impl PolicyCmd {
    /// Refuse cluster-only edits before opening a daemon socket or SSH connection.
    pub fn validate_daemon(&self) -> Result<()> {
        if matches!(
            self,
            Self::Allow {
                replace_id: Some(_),
                ..
            } | Self::Deny {
                replace_id: Some(_),
                ..
            }
        ) {
            bail!("--replace-id requires a Kubernetes cluster and cannot be used with a daemon");
        }
        let selector = match self {
            Self::Ls { sandbox, .. }
            | Self::Allow { sandbox, .. }
            | Self::Deny { sandbox, .. }
            | Self::Rm { sandbox, .. } => sandbox.as_deref(),
            _ => None,
        };
        if selector.is_some_and(|s| s.starts_with("kube:")) {
            bail!("select the matching Kubernetes cluster with --cluster NAME");
        }
        Ok(())
    }
}

pub(crate) fn decision_name(d: i32) -> &'static str {
    match Decision::try_from(d) {
        Ok(Decision::Allow) => "allow",
        Ok(Decision::Deny) => "deny",
        _ => "?",
    }
}

fn scope(r: &PolicyRule) -> String {
    match (r.sandbox_id.as_str(), r.sandbox_name.as_str()) {
        ("", _) if r.policy.is_empty() => "all sandboxes".into(),
        ("", _) => format!("policy {}", r.policy),
        (id, "") => format!("sandbox {id} (removed)"),
        (_, name) => format!("sandbox {name}"),
    }
}

/// "built-in", or "custom, from balanced".
pub fn kind_of(builtin: bool, from: &str) -> String {
    if builtin {
        "built-in".into()
    } else if from.is_empty() {
        "custom".into()
    } else {
        format!("custom, from {from}")
    }
}

/// The `sbx policy ls` and `sbx policy show NAME` table.
pub fn table(p: &Policy) -> String {
    rules_table(p, 6, |_| "")
}

pub(crate) fn rules_table(
    p: &Policy,
    id_width: usize,
    note: impl Fn(&PolicyRule) -> &'static str,
) -> String {
    let mut out = String::new();
    if p.name.is_empty() {
        out.push_str(
            "No egress policy: sandboxes have no network. Run `sbx policy init balanced`.\n",
        );
        return out;
    }
    out.push_str(&format!(
        "Policy: {} ({}){}\n",
        p.name,
        kind_of(p.builtin, &p.from),
        if p.default == p.name {
            ", the default"
        } else {
            ""
        }
    ));
    if p.rules.is_empty() {
        out.push_str("No rules: every destination is denied.\n");
        return out;
    }
    let width = p
        .rules
        .iter()
        .map(|r| r.resource.len())
        .max()
        .unwrap_or(8)
        .max(8);
    out.push_str(&format!(
        "{:<id_width$} {:<8} {:<width$} {:<8} SCOPE\n",
        "ID", "DECISION", "RESOURCE", "ORIGIN"
    ));
    for r in &p.rules {
        out.push_str(&format!(
            "{:<id_width$} {:<8} {:<width$} {:<8} {}{}\n",
            r.id,
            decision_name(r.decision),
            r.resource,
            r.origin,
            scope(r),
            note(r)
        ));
    }
    out
}

/// The `sbx policy ls --json` document.
pub fn json(p: &Policy) -> serde_json::Value {
    serde_json::json!({
        "policy": null_if_empty(&p.name),
        "builtin": p.builtin,
        "from": null_if_empty(&p.from),
        "default": null_if_empty(&p.default),
        "rules": p.rules.iter().map(|r| serde_json::json!({
            "id": r.id,
            "decision": decision_name(r.decision),
            "resource": r.resource,
            "origin": r.origin,
            "policy": null_if_empty(&r.policy),
            "sandbox_id": if r.sandbox_id.is_empty() { serde_json::Value::Null } else { r.sandbox_id.clone().into() },
            "sandbox_name": if r.sandbox_name.is_empty() { serde_json::Value::Null } else { r.sandbox_name.clone().into() },
        })).collect::<Vec<_>>(),
    })
}

/// The `sbx policy show` table: every policy and what uses it.
pub fn policies_table(list: &[NamedPolicy]) -> String {
    let rows: Vec<[String; 5]> = list
        .iter()
        .map(|p| {
            [
                if p.default {
                    format!("{} *", p.name)
                } else {
                    p.name.clone()
                },
                if p.builtin { "built-in" } else { "custom" }.into(),
                or_dash(&p.from).to_owned(),
                p.rule_count.to_string(),
                if p.sandboxes.is_empty() {
                    "-".into()
                } else {
                    p.sandboxes.join(", ")
                },
            ]
        })
        .collect();
    let header = ["NAME", "KIND", "FROM", "RULES", "USED BY"];
    let mut width = header.map(str::len);
    for row in &rows {
        for (w, cell) in width.iter_mut().zip(row) {
            *w = (*w).max(cell.len());
        }
    }
    let line = |cells: [&str; 5]| {
        let mut s = String::new();
        for (i, (cell, w)) in cells.iter().zip(width).enumerate() {
            if i + 1 == cells.len() {
                s.push_str(cell);
            } else {
                s.push_str(&format!("{cell:<w$}  "));
            }
        }
        s.push('\n');
        s
    };
    let mut out = line(header);
    for row in &rows {
        out.push_str(&line(row.each_ref().map(String::as_str)));
    }
    if list.iter().any(|p| p.default) {
        out.push_str("* the default: sandboxes made without --policy use it\n");
    } else {
        out.push_str("No default: run `sbx policy init balanced`.\n");
    }
    out
}

/// The `sbx policy show --json` document.
pub fn policies_json(list: &[NamedPolicy]) -> serde_json::Value {
    serde_json::json!({
        "policies": list.iter().map(|p| serde_json::json!({
            "name": p.name,
            "builtin": p.builtin,
            "from": null_if_empty(&p.from),
            "rules": p.rule_count,
            "sandboxes": p.sandboxes,
            "default": p.default,
        })).collect::<Vec<_>>(),
    })
}

/// How long ago, roughly: `12s ago`, `5m ago`, `3h ago`, `2d ago`.
fn ago(then_ms: i64, now_ms: i64) -> String {
    let s = (now_ms - then_ms).max(0) / 1000;
    match s {
        0..60 => format!("{s}s ago"),
        60..3600 => format!("{}m ago", s / 60),
        3600..86_400 => format!("{}h ago", s / 3600),
        _ => format!("{}d ago", s / 86_400),
    }
}

fn log_host(e: &LogEntry) -> String {
    if e.port == 0 {
        format!("{} (lookup)", e.host)
    } else {
        format!("{}:{}", e.host, e.port)
    }
}

fn log_sandbox(e: &LogEntry) -> &str {
    if e.sandbox_name.is_empty() {
        &e.sandbox_id
    } else {
        &e.sandbox_name
    }
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

/// The `sbx policy log` table: a BLOCKED section, then an ALLOWED one.
pub fn log_table(entries: &[LogEntry], now_ms: i64) -> String {
    if entries.is_empty() {
        return "Nothing recorded since sbxd started.\n".into();
    }
    let rows: Vec<[String; 6]> = entries
        .iter()
        .map(|e| {
            [
                log_sandbox(e).to_owned(),
                log_host(e),
                or_dash(&e.rule).to_owned(),
                reason_with_secrets(e),
                ago(e.last_seen_ms, now_ms),
                e.count.to_string(),
            ]
        })
        .collect();
    let header = ["SANDBOX", "HOST", "RULE", "REASON", "LAST SEEN", "COUNT"];
    let mut width = header.map(str::len);
    for row in &rows {
        for (w, cell) in width.iter_mut().zip(row) {
            *w = (*w).max(cell.len());
        }
    }
    let line = |cells: [&str; 6]| {
        let mut s = String::new();
        for (i, (cell, w)) in cells.iter().zip(width).enumerate() {
            if i + 1 == cells.len() {
                s.push_str(cell);
            } else {
                s.push_str(&format!("{cell:<w$}  "));
            }
        }
        s.push('\n');
        s
    };
    let mut out = String::new();
    for (title, allowed) in [("BLOCKED", false), ("ALLOWED", true)] {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(title);
        out.push('\n');
        let mut any = false;
        for (e, row) in entries.iter().zip(&rows) {
            if e.allowed == allowed {
                if !any {
                    out.push_str(&line(header));
                    any = true;
                }
                out.push_str(&line(row.each_ref().map(String::as_str)));
            }
        }
        if !any {
            out.push_str("(none)\n");
        }
    }
    out
}

/// The reason, noting any stored secret the gateway sent.
fn reason_with_secrets(e: &LogEntry) -> String {
    if e.secrets.is_empty() {
        e.reason.clone()
    } else {
        format!("{}; secret: {}", e.reason, e.secrets.join(", "))
    }
}

fn null_if_empty(s: &str) -> serde_json::Value {
    if s.is_empty() {
        serde_json::Value::Null
    } else {
        s.into()
    }
}

/// One log entry as JSON, as in `sbx policy log --json`.
pub fn log_entry_json(e: &LogEntry) -> serde_json::Value {
    serde_json::json!({
        "sandbox_id": e.sandbox_id,
        "sandbox_name": null_if_empty(&e.sandbox_name),
        "verdict": if e.allowed { "allowed" } else { "blocked" },
        "host": e.host,
        "port": if e.port == 0 { serde_json::Value::Null } else { e.port.into() },
        "lookup": e.port == 0,
        "sni": null_if_empty(&e.sni),
        "rule_id": null_if_empty(&e.rule_id),
        "rule": null_if_empty(&e.rule),
        "reason": e.reason,
        "count": e.count,
        "first_seen_ms": e.first_seen_ms,
        "last_seen_ms": e.last_seen_ms,
        "bytes_up": e.bytes_up,
        "bytes_down": e.bytes_down,
        "duration_ms": e.duration_ms,
        "secrets": e.secrets,
    })
}

/// The `sbx policy log --json` document.
pub fn log_json(entries: &[LogEntry]) -> serde_json::Value {
    let section = |allowed: bool| {
        entries
            .iter()
            .filter(|e| e.allowed == allowed)
            .map(log_entry_json)
            .collect::<Vec<_>>()
    };
    serde_json::json!({ "blocked": section(false), "allowed": section(true) })
}

/// One line per decision for `sbx policy log -f`, stamped in UTC.
pub fn log_line(e: &LogEntry) -> String {
    let s = (e.last_seen_ms / 1000).rem_euclid(86_400);
    let mut line = format!(
        "{:02}:{:02}:{:02}Z {} {} {}",
        s / 3600,
        s / 60 % 60,
        s % 60,
        if e.allowed { "ALLOWED" } else { "BLOCKED" },
        log_sandbox(e),
        log_host(e),
    );
    if !e.sni.is_empty() && e.sni != e.host {
        line.push_str(&format!(" sni={}", e.sni));
    }
    if !e.rule.is_empty() {
        line.push_str(&format!(" rule={}", e.rule));
    }
    line.push_str(&format!(" ({})", reason_with_secrets(e)));
    if e.port != 0 && e.allowed {
        line.push_str(&format!(
            " up={} down={} {}ms",
            e.bytes_up, e.bytes_down, e.duration_ms
        ));
    }
    line
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub(crate) fn describe(r: &PolicyRule) -> String {
    format!(
        "{} {} {} ({}, {})",
        r.id,
        decision_name(r.decision),
        r.resource,
        scope(r),
        r.origin
    )
}

type Policies = sbx_proto::v1::policies_client::PoliciesClient<tonic::transport::Channel>;

async fn add(
    p: &mut Policies,
    decision: Decision,
    sandbox: Option<String>,
    policy: Option<String>,
    resources: Vec<String>,
) -> Result<()> {
    let added = p
        .add_rules(AddRulesRequest {
            decision: decision.into(),
            resources,
            sandbox: sandbox.unwrap_or_default(),
            policy: policy.unwrap_or_default(),
        })
        .await
        .map_err(status_error)?
        .into_inner();
    for r in &added.rules {
        println!("{}", describe(r));
    }
    Ok(())
}

/// Runs one `sbx policy` command; returns the exit code.
pub async fn run(c: &mut Client, cmd: PolicyCmd) -> Result<i32> {
    cmd.validate_daemon()?;
    let p = &mut c.policies;
    match cmd {
        PolicyCmd::Init { preset } => {
            let pol = p
                .init(InitPolicyRequest { preset })
                .await
                .map_err(status_error)?
                .into_inner();
            println!(
                "Default egress policy: {} ({} rules).",
                pol.name,
                pol.rules.len()
            );
        }
        PolicyCmd::Reset { force } => {
            if !force
                && !confirm(
                    "Forget the default policy, every sandbox's policy and their own rules? Sandboxes lose network access until `sbx policy init`.",
                )?
            {
                bail!("not reset");
            }
            p.reset(ResetPolicyRequest {}).await.map_err(status_error)?;
            println!(
                "Egress policy reset; custom policies are kept. Run `sbx policy init <preset>` \
                 or `sbx policy use NAME --default` to choose a default."
            );
        }
        PolicyCmd::Allow {
            kind: Kind::Network,
            sandbox,
            policy,
            resources,
            replace_id: _,
        } => add(p, Decision::Allow, sandbox, policy, resources).await?,
        PolicyCmd::Deny {
            kind: Kind::Network,
            sandbox,
            policy,
            resources,
            replace_id: _,
        } => add(p, Decision::Deny, sandbox, policy, resources).await?,
        PolicyCmd::Rm {
            kind: Kind::Network,
            resource,
            id,
            sandbox,
            policy,
        } => {
            let by = match (id, resource) {
                (Some(id), _) => remove_rules_request::By::Id(id),
                (None, Some(r)) => remove_rules_request::By::Resource(r),
                (None, None) => bail!("give --id or --resource"),
            };
            let removed = p
                .remove_rules(RemoveRulesRequest {
                    by: Some(by),
                    sandbox: sandbox.unwrap_or_default(),
                    policy: policy.unwrap_or_default(),
                })
                .await
                .map_err(status_error)?
                .into_inner();
            for r in &removed.removed {
                println!("removed {}", describe(r));
            }
        }
        PolicyCmd::Ls {
            sandbox,
            json: as_json,
        } => {
            let pol = p
                .get(GetPolicyRequest {
                    sandbox: sandbox.unwrap_or_default(),
                    policy: String::new(),
                })
                .await
                .map_err(status_error)?
                .into_inner();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&json(&pol))?);
            } else {
                print!("{}", table(&pol));
            }
        }
        PolicyCmd::Create { name, from } => {
            let made = p
                .create_policy(CreatePolicyRequest {
                    name,
                    from: from.clone(),
                })
                .await
                .map_err(status_error)?
                .into_inner();
            println!(
                "Created {} from {from} ({} rules). Use it with `sbx policy use {} --sandbox NAME`.",
                made.name, made.rule_count, made.name
            );
        }
        PolicyCmd::Delete { name } => {
            p.delete_policy(DeletePolicyRequest { name: name.clone() })
                .await
                .map_err(status_error)?;
            println!("Deleted {name}.");
        }
        PolicyCmd::Use {
            name,
            sandbox,
            default,
        } => {
            let target = match sandbox {
                Some(s) => use_policy_request::Target::Sandbox(s),
                None => use_policy_request::Target::Default(default),
            };
            let was = p
                .use_policy(UsePolicyRequest {
                    name: name.clone(),
                    target: Some(target.clone()),
                })
                .await
                .map_err(status_error)?
                .into_inner()
                .previous;
            let was = if was.is_empty() {
                String::new()
            } else {
                format!(" (was {was})")
            };
            match target {
                use_policy_request::Target::Sandbox(s) => println!(
                    "{s} uses {name}{was}. New connections follow it; open ones are not re-checked."
                ),
                use_policy_request::Target::Default(_) => {
                    println!("Default policy: {name}{was}.");
                }
            }
        }
        PolicyCmd::Show {
            name: Some(name),
            json: as_json,
        } => {
            let pol = p
                .get(GetPolicyRequest {
                    sandbox: String::new(),
                    policy: name,
                })
                .await
                .map_err(status_error)?
                .into_inner();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&json(&pol))?);
            } else {
                print!("{}", table(&pol));
            }
        }
        PolicyCmd::Show {
            name: None,
            json: as_json,
        } => {
            let list = p
                .list_policies(ListPoliciesRequest {})
                .await
                .map_err(status_error)?
                .into_inner()
                .policies;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&policies_json(&list))?);
            } else {
                print!("{}", policies_table(&list));
            }
        }
        PolicyCmd::Check {
            kind: Kind::Network,
            target,
            sandbox,
        } => {
            let v = p
                .check(CheckPolicyRequest {
                    target,
                    sandbox: sandbox.unwrap_or_default(),
                })
                .await
                .map_err(status_error)?
                .into_inner();
            let what = format!("{}:{}", v.destination, v.port);
            let why = match &v.rule {
                Some(r) => format!("rule {}", describe(r)),
                None => v.reason.clone(),
            };
            if v.allowed {
                println!("Allowed: {what} ({why})");
            } else {
                println!("Denied: {what} ({why})");
                return Ok(1);
            }
        }
        PolicyCmd::Log {
            sandbox,
            limit,
            json: as_json,
            follow,
        } => {
            let req = LogRequest {
                sandbox: sandbox.unwrap_or_default(),
                limit,
            };
            if follow {
                let mut live = p.follow_log(req).await.map_err(status_error)?.into_inner();
                let mut out = std::io::stdout().lock();
                while let Some(e) = live.message().await.map_err(status_error)? {
                    if as_json {
                        writeln!(out, "{}", log_entry_json(&e))?;
                    } else {
                        writeln!(out, "{}", log_line(&e))?;
                    }
                    out.flush()?;
                }
            } else {
                let log = p.log(req).await.map_err(status_error)?.into_inner();
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&log_json(&log.entries))?);
                } else {
                    print!("{}", log_table(&log.entries, now_ms()));
                }
            }
        }
    }
    Ok(0)
}

/// Asks yes/no on the terminal; refuses to guess without one.
fn confirm(question: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        bail!("not a terminal; pass --force to confirm");
    }
    eprint!("{question} [y/N] ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

/// Before the first sandbox: make sure an egress policy exists. On a
/// terminal, offer the presets (Enter picks balanced); otherwise refuse
/// with the command to run, as Docker Sandboxes does.
pub async fn ensure_initialised(c: &mut Client) -> Result<()> {
    let pol = c
        .policies
        .get(GetPolicyRequest::default())
        .await
        .map_err(status_error)?
        .into_inner();
    if !pol.name.is_empty() {
        return Ok(());
    }
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        bail!(
            "no egress policy yet: choose one first with `sbx policy init balanced` \
             (or allow-all, deny-all)"
        );
    }
    let choices = [Preset::Balanced, Preset::AllowAll, Preset::DenyAll];
    eprintln!(
        "Choose what sandboxes may reach on the network (change it later with `sbx policy`):"
    );
    for (i, p) in choices.iter().enumerate() {
        eprintln!("  {}) {:<9}  {}", i + 1, p.to_string(), p.describe());
    }
    eprint!("Preset [1]: ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let preset = match line.trim() {
        "" | "1" => Preset::Balanced,
        "2" => Preset::AllowAll,
        "3" => Preset::DenyAll,
        other => other.parse::<Preset>()?,
    };
    c.policies
        .init(InitPolicyRequest {
            preset: preset.to_string(),
        })
        .await
        .map_err(status_error)?;
    eprintln!("Egress policy set up from {preset}.");
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn rule(id: &str, d: Decision, res: &str, sandbox: (&str, &str), origin: &str) -> PolicyRule {
        PolicyRule {
            id: id.into(),
            decision: d.into(),
            resource: res.into(),
            sandbox_id: sandbox.0.into(),
            sandbox_name: sandbox.1.into(),
            origin: origin.into(),
            policy: String::new(),
        }
    }

    #[test]
    fn table_shows_scope_and_origin() {
        let mut mine = rule("r1", Decision::Allow, "github.com", ("", ""), "default");
        mine.policy = "mine".into();
        let p = Policy {
            name: "mine".into(),
            from: "balanced".into(),
            default: "mine".into(),
            rules: vec![
                mine,
                rule(
                    "r2",
                    Decision::Deny,
                    "**.evil.com:22",
                    ("abc", "app-base"),
                    "added",
                ),
                rule("r3", Decision::Allow, "x.com", ("gone", ""), "added"),
            ],
            ..Default::default()
        };
        let t = table(&p);
        assert!(
            t.starts_with("Policy: mine (custom, from balanced), the default\n"),
            "{t}"
        );
        assert!(
            t.contains("r2     deny     **.evil.com:22 added    sandbox app-base"),
            "{t}"
        );
        assert!(t.contains("policy mine"), "{t}");
        assert!(t.contains("sandbox gone (removed)"), "{t}");
    }

    #[test]
    fn empty_states_explain_themselves() {
        assert!(table(&Policy::default()).contains("sbx policy init"));
        let none = Policy {
            name: "deny-all".into(),
            builtin: true,
            ..Default::default()
        };
        assert!(table(&none).contains("every destination is denied"));
        assert!(table(&none).starts_with("Policy: deny-all (built-in)\n"));
    }

    #[test]
    fn json_shape() {
        let p = Policy {
            name: "deny-all".into(),
            builtin: true,
            rules: vec![rule("r1", Decision::Allow, "a.com", ("", ""), "added")],
            ..Default::default()
        };
        let j = json(&p);
        assert_eq!(j["policy"], "deny-all");
        assert_eq!(j["builtin"], true);
        assert!(j["default"].is_null());
        assert_eq!(j["rules"][0]["decision"], "allow");
        assert!(j["rules"][0]["sandbox_id"].is_null());
        assert!(json(&Policy::default())["policy"].is_null());
    }

    #[test]
    fn policies_table_marks_the_default_and_users() {
        let list = [
            NamedPolicy {
                name: "balanced".into(),
                builtin: true,
                rule_count: 40,
                default: true,
                ..Default::default()
            },
            NamedPolicy {
                name: "mine".into(),
                from: "balanced".into(),
                rule_count: 41,
                sandboxes: vec!["web".into(), "api".into()],
                ..Default::default()
            },
        ];
        let t = policies_table(&list);
        assert!(
            t.starts_with("NAME        KIND      FROM      RULES  USED BY\n"),
            "{t}"
        );
        assert!(
            t.contains("balanced *  built-in  -         40     -\n"),
            "{t}"
        );
        assert!(
            t.contains("mine        custom    balanced  41     web, api\n"),
            "{t}"
        );
        assert!(t.contains("* the default"), "{t}");
        assert!(policies_table(&list[1..]).contains("No default"));
        let j = policies_json(&list);
        assert_eq!(j["policies"][1]["sandboxes"][1], "api");
        assert!(j["policies"][0]["from"].is_null());
    }

    fn entry(host: &str, port: u32, allowed: bool, rule: &str, last: i64) -> LogEntry {
        LogEntry {
            sandbox_id: "abc123".into(),
            sandbox_name: "web".into(),
            allowed,
            host: host.into(),
            port,
            rule: rule.into(),
            reason: if allowed {
                "allowed by rule"
            } else {
                "no matching allow rule (default deny)"
            }
            .into(),
            count: 3,
            last_seen_ms: last,
            first_seen_ms: last,
            ..Default::default()
        }
    }

    #[test]
    fn log_table_has_blocked_then_allowed() {
        let now = 1_000_000_000;
        let t = log_table(
            &[
                entry("example.com", 0, false, "", now - 5_000),
                entry("api.github.com", 443, true, "api.github.com", now - 120_000),
            ],
            now,
        );
        let blocked = t.find("BLOCKED").unwrap();
        let allowed = t.find("ALLOWED").unwrap();
        assert!(blocked < allowed, "{t}");
        assert!(t.contains("SANDBOX  HOST"), "{t}");
        assert!(t.contains("web      example.com (lookup)"), "{t}");
        assert!(t.contains("5s ago"), "{t}");
        assert!(t.contains("api.github.com:443"), "{t}");
        assert!(t.contains("2m ago"), "{t}");
        // A row with no rule shows a dash.
        let row = t
            .lines()
            .find(|l| l.contains("example.com (lookup)"))
            .unwrap();
        assert!(row.contains("  -  "), "{row}");
    }

    #[test]
    fn log_table_empty_states() {
        assert!(log_table(&[], 0).contains("Nothing recorded"));
        let t = log_table(&[entry("a.com", 443, true, "a.com", 0)], 0);
        assert!(t.starts_with("BLOCKED\n(none)\n\nALLOWED\n"), "{t}");
    }

    #[test]
    fn ago_rounds_down_to_the_largest_unit() {
        assert_eq!(ago(0, 59_999), "59s ago");
        assert_eq!(ago(0, 60_000), "1m ago");
        assert_eq!(ago(0, 7_200_000), "2h ago");
        assert_eq!(ago(0, 172_800_000), "2d ago");
        assert_eq!(ago(10, 0), "0s ago", "clock skew is not negative");
    }

    #[test]
    fn log_json_and_lines() {
        let mut up = entry("api.github.com", 443, true, "api.github.com", 3_723_000);
        up.sni = "api.github.com".into();
        up.bytes_up = 10;
        up.bytes_down = 20;
        up.duration_ms = 7;
        let j = log_json(&[entry("x.com", 0, false, "", 0), up.clone()]);
        assert_eq!(j["blocked"][0]["host"], "x.com");
        assert!(j["blocked"][0]["port"].is_null());
        assert_eq!(j["blocked"][0]["lookup"], true);
        assert!(j["blocked"][0]["rule"].is_null());
        assert_eq!(j["allowed"][0]["port"], 443);
        assert_eq!(j["allowed"][0]["verdict"], "allowed");
        assert_eq!(j["allowed"][0]["sni"], "api.github.com");
        assert_eq!(
            log_line(&up),
            "01:02:03Z ALLOWED web api.github.com:443 rule=api.github.com (allowed by rule) up=10 down=20 7ms"
        );
        let mut fronted = entry("cdn.example", 443, false, "", 0);
        fronted.sni = "evil.example".into();
        assert!(
            log_line(&fronted).contains(" sni=evil.example "),
            "{}",
            log_line(&fronted)
        );
    }
}
