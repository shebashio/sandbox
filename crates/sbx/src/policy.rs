//! `sbx policy`: the egress policy, as in Docker Sandboxes.

use std::io::{BufRead, IsTerminal, Write};

use anyhow::{Result, bail};
use clap::{Subcommand, ValueEnum};
use sbx_proto::v1::{
    AddRulesRequest, CheckPolicyRequest, Decision, GetPolicyRequest, InitPolicyRequest, Policy,
    PolicyRule, RemoveRulesRequest, ResetPolicyRequest, remove_rules_request,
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
    /// Start from a preset: allow-all, balanced (recommended) or deny-all.
    Init { preset: String },
    /// Delete the preset and every rule; sandboxes lose network access
    /// until `sbx policy init`.
    Reset {
        /// Do not ask for confirmation.
        #[arg(long)]
        force: bool,
    },
    /// Allow hosts, domains, IPs or CIDRs (comma-separated). Examples:
    /// `api.example.com`, `*.example.com` (one level), `**.example.com`
    /// (any depth), `example.com:443`, `10.1.2.3:22`, `**` (everything).
    Allow {
        kind: Kind,
        /// Limit the rule to one sandbox (name or id).
        #[arg(long)]
        sandbox: Option<String>,
        #[arg(required = true, value_name = "RESOURCES")]
        resources: Vec<String>,
    },
    /// Deny hosts, domains, IPs or CIDRs. Deny beats allow.
    Deny {
        kind: Kind,
        #[arg(long)]
        sandbox: Option<String>,
        #[arg(required = true, value_name = "RESOURCES")]
        resources: Vec<String>,
    },
    /// Remove rules by id, or every rule for a resource in a scope.
    Rm {
        kind: Kind,
        #[arg(long, conflicts_with = "id", required_unless_present = "id")]
        resource: Option<String>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        sandbox: Option<String>,
    },
    /// List rules: all of them, or those in force for one sandbox.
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
}

fn decision_name(d: i32) -> &'static str {
    match Decision::try_from(d) {
        Ok(Decision::Allow) => "allow",
        Ok(Decision::Deny) => "deny",
        _ => "?",
    }
}

fn scope(r: &PolicyRule) -> String {
    match (r.sandbox_id.as_str(), r.sandbox_name.as_str()) {
        ("", _) => "all sandboxes".into(),
        (id, "") => format!("sandbox {id} (removed)"),
        (_, name) => format!("sandbox {name}"),
    }
}

/// The `sbx policy ls` table.
pub fn table(p: &Policy) -> String {
    let mut out = String::new();
    if p.preset.is_empty() {
        out.push_str(
            "No egress policy: sandboxes have no network. Run `sbx policy init balanced`.\n",
        );
        return out;
    }
    out.push_str(&format!("Preset: {}\n", p.preset));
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
        "{:<6} {:<8} {:<width$} {:<8} SCOPE\n",
        "ID", "DECISION", "RESOURCE", "ORIGIN"
    ));
    for r in &p.rules {
        out.push_str(&format!(
            "{:<6} {:<8} {:<width$} {:<8} {}\n",
            r.id,
            decision_name(r.decision),
            r.resource,
            r.origin,
            scope(r)
        ));
    }
    out
}

/// The `sbx policy ls --json` document.
pub fn json(p: &Policy) -> serde_json::Value {
    serde_json::json!({
        "preset": if p.preset.is_empty() { serde_json::Value::Null } else { p.preset.clone().into() },
        "rules": p.rules.iter().map(|r| serde_json::json!({
            "id": r.id,
            "decision": decision_name(r.decision),
            "resource": r.resource,
            "origin": r.origin,
            "sandbox_id": if r.sandbox_id.is_empty() { serde_json::Value::Null } else { r.sandbox_id.clone().into() },
            "sandbox_name": if r.sandbox_name.is_empty() { serde_json::Value::Null } else { r.sandbox_name.clone().into() },
        })).collect::<Vec<_>>(),
    })
}

fn describe(r: &PolicyRule) -> String {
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
    resources: Vec<String>,
) -> Result<()> {
    let added = p
        .add_rules(AddRulesRequest {
            decision: decision.into(),
            resources,
            sandbox: sandbox.unwrap_or_default(),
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
    let p = &mut c.policies;
    match cmd {
        PolicyCmd::Init { preset } => {
            let pol = p
                .init(InitPolicyRequest { preset })
                .await
                .map_err(status_error)?
                .into_inner();
            println!(
                "Egress policy set up from {} ({} rules).",
                pol.preset,
                pol.rules.len()
            );
        }
        PolicyCmd::Reset { force } => {
            if !force
                && !confirm(
                    "Delete the egress policy? Sandboxes lose network access until `sbx policy init`.",
                )?
            {
                bail!("not reset");
            }
            p.reset(ResetPolicyRequest {}).await.map_err(status_error)?;
            println!("Egress policy deleted. Run `sbx policy init <preset>` to choose a new one.");
        }
        PolicyCmd::Allow {
            kind: Kind::Network,
            sandbox,
            resources,
        } => add(p, Decision::Allow, sandbox, resources).await?,
        PolicyCmd::Deny {
            kind: Kind::Network,
            sandbox,
            resources,
        } => add(p, Decision::Deny, sandbox, resources).await?,
        PolicyCmd::Rm {
            kind: Kind::Network,
            resource,
            id,
            sandbox,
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
    if !pol.preset.is_empty() {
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
        }
    }

    #[test]
    fn table_shows_scope_and_origin() {
        let p = Policy {
            preset: "balanced".into(),
            rules: vec![
                rule("r1", Decision::Allow, "github.com", ("", ""), "default"),
                rule(
                    "r2",
                    Decision::Deny,
                    "**.evil.com:22",
                    ("abc", "app-base"),
                    "added",
                ),
                rule("r3", Decision::Allow, "x.com", ("gone", ""), "added"),
            ],
        };
        let t = table(&p);
        assert!(t.starts_with("Preset: balanced\n"), "{t}");
        assert!(
            t.contains("r2     deny     **.evil.com:22 added    sandbox app-base"),
            "{t}"
        );
        assert!(t.contains("all sandboxes"), "{t}");
        assert!(t.contains("sandbox gone (removed)"), "{t}");
    }

    #[test]
    fn empty_states_explain_themselves() {
        assert!(table(&Policy::default()).contains("sbx policy init"));
        let none = Policy {
            preset: "deny-all".into(),
            rules: vec![],
        };
        assert!(table(&none).contains("every destination is denied"));
    }

    #[test]
    fn json_shape() {
        let p = Policy {
            preset: "deny-all".into(),
            rules: vec![rule("r1", Decision::Allow, "a.com", ("", ""), "added")],
        };
        let j = json(&p);
        assert_eq!(j["preset"], "deny-all");
        assert_eq!(j["rules"][0]["decision"], "allow");
        assert!(j["rules"][0]["sandbox_id"].is_null());
        assert!(json(&Policy::default())["preset"].is_null());
    }
}
