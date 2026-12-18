//! `sbx inspect`: how one sandbox was made and what can still change, as in
//! Docker Sandboxes. The dashboard's details view shows the same sections.

use anyhow::Result;
use sbx_proto::v1::{
    GetPolicyRequest, GetRequest, ListSecretsRequest, Policy, PolicyRule, Sandbox, StoredSecret,
};

use crate::policy::decision_name;
use crate::ports::{display as port_display, port_json};
use crate::tui::ui::{age, bytes};
use crate::{Client, state_name, status_error};

/// One sandbox with the policy and secrets that apply to it. Secret values
/// are never part of it: the daemon does not return them.
#[derive(Debug, Clone, PartialEq)]
pub struct Inspection {
    pub sandbox: Sandbox,
    /// The policy it uses; empty when there is none.
    pub policy: String,
    /// Whether that policy is a built-in (read-only).
    pub builtin: bool,
    /// For a custom policy: what it was copied from.
    pub from: String,
    /// Rules scoped to this sandbox, on top of its policy.
    pub own_rules: Vec<PolicyRule>,
    /// Its policy's rules.
    pub policy_rules: Vec<PolicyRule>,
    pub secrets: Vec<ScopedSecret>,
}

/// A secret this sandbox can use, or one it overrides.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopedSecret {
    pub secret: StoredSecret,
    /// A global secret for a service this sandbox has its own secret for.
    pub overridden: bool,
}

impl ScopedSecret {
    pub fn is_own(&self) -> bool {
        !self.secret.sandbox_id.is_empty()
    }

    pub fn scope(&self) -> &'static str {
        match (self.is_own(), self.overridden) {
            (true, _) => "this sandbox",
            (false, false) => "global",
            (false, true) => "global (overridden)",
        }
    }
}

impl Inspection {
    /// Splits the policy in force for the sandbox into its policy's rules
    /// and its own, and keeps only the secrets that apply to it.
    pub fn new(sandbox: Sandbox, policy: Policy, secrets: Vec<StoredSecret>) -> Self {
        let id = sandbox.id.clone();
        let (own_rules, policy_rules): (Vec<_>, Vec<_>) = policy
            .rules
            .into_iter()
            .partition(|r| !r.sandbox_id.is_empty());
        let own_rules = own_rules
            .into_iter()
            .filter(|r| r.sandbox_id == id)
            .collect();
        let mut scoped: Vec<ScopedSecret> = secrets
            .iter()
            .filter(|s| s.sandbox_id.is_empty() || s.sandbox_id == id)
            .map(|s| ScopedSecret {
                overridden: s.sandbox_id.is_empty()
                    && secrets
                        .iter()
                        .any(|o| o.sandbox_id == id && o.service == s.service),
                secret: s.clone(),
            })
            .collect();
        scoped.sort_by(|a, b| {
            (!a.is_own(), &a.secret.service).cmp(&(!b.is_own(), &b.secret.service))
        });
        Self {
            sandbox,
            policy: policy.name,
            builtin: policy.builtin,
            from: policy.from,
            own_rules,
            policy_rules,
            secrets: scoped,
        }
    }
}

/// The sandbox and the policy in force for it. Secrets are listed apart:
/// listing them reads the keychain, so the dashboard does it less often.
pub async fn fetch(c: &mut Client, sandbox: &str) -> Result<(Sandbox, Policy)> {
    let s = c
        .sandboxes
        .get(GetRequest {
            sandbox: sandbox.to_owned(),
        })
        .await
        .map_err(status_error)?
        .into_inner();
    let policy = c
        .policies
        .get(GetPolicyRequest {
            sandbox: s.id.clone(),
            policy: String::new(),
        })
        .await
        .map_err(status_error)?
        .into_inner();
    Ok((s, policy))
}

/// Asks the daemon for everything `sbx inspect` shows.
pub async fn gather(c: &mut Client, sandbox: &str) -> Result<Inspection> {
    let (s, policy) = fetch(c, sandbox).await?;
    let secrets = c
        .secrets
        .list(ListSecretsRequest::default())
        .await
        .map_err(status_error)?
        .into_inner()
        .secrets;
    Ok(Inspection::new(s, policy, secrets))
}

/// Whether a section can be changed after the sandbox is made, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Nothing to say: identity and state.
    None,
    /// Set when the sandbox was made; changing it means a new sandbox.
    Fixed,
    /// Changeable: with this command, and with this in the dashboard.
    With {
        cli: String,
        dashboard: &'static str,
    },
}

impl Change {
    /// The note the CLI prints under a section title.
    pub fn cli_note(&self) -> String {
        match self {
            Self::None => String::new(),
            Self::Fixed => "fixed when the sandbox was made".into(),
            Self::With { cli, .. } => format!("change with {cli}"),
        }
    }

    /// The note the dashboard shows beside a section title.
    pub fn dashboard_note(&self) -> String {
        match self {
            Self::None => String::new(),
            Self::Fixed => "fixed at creation".into(),
            Self::With { dashboard, .. } => format!("changeable: {dashboard}"),
        }
    }
}

/// One titled group of label/value rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub title: &'static str,
    pub change: Change,
    pub rows: Vec<(String, String)>,
}

fn dash(s: &str) -> String {
    if s.is_empty() {
        "—".into()
    } else {
        s.to_owned()
    }
}

/// `sha256:` and the first 12 hex digits, enough to tell images apart.
pub fn short_digest(d: &str) -> String {
    match d.split_once(':') {
        Some((alg, hex)) if hex.len() > 12 => format!("{alg}:{}", &hex[..12]),
        _ => dash(d),
    }
}

fn rule_text(r: &PolicyRule) -> String {
    format!("{} {}", decision_name(r.decision), r.resource)
}

/// The sections of an inspection, in the order both views show them.
/// `now` is Unix seconds.
pub fn sections(i: &Inspection, now: i64) -> Vec<Section> {
    let s = &i.sandbox;
    let row = |k: &str, v: String| (k.to_owned(), v);

    let mut state = state_name(s.state).to_owned();
    if !s.error.is_empty() {
        state = format!("{state}: {}", s.error);
    }
    let identity = Section {
        title: "Sandbox",
        change: Change::None,
        rows: vec![
            row("Name", s.name.clone()),
            row("ID", s.id.clone()),
            row("State", state),
            row("Template", dash(&s.template)),
            row("Image", short_digest(&s.image)),
            row("Driver", dash(&s.driver)),
            row("Monitor", monitor(s)),
            row(
                "Created",
                if s.created_at_unix > 0 {
                    format!("{} ago", age(s.created_at_unix, now))
                } else {
                    "—".into()
                },
            ),
            row("Idle stop", crate::idle::describe(s, now)),
        ],
    };

    let resources = Section {
        title: "Resources",
        change: Change::Fixed,
        rows: vec![
            row("CPUs", s.cpus.to_string()),
            row("Memory", bytes(s.memory_mib.saturating_mul(1 << 20))),
        ],
    };

    let mut ws = vec![
        row("Path", s.workspace.clone()),
        row(
            "Mode",
            if s.git_clone {
                format!("cloned; fetch with `git fetch sandbox-{}`", s.name)
            } else {
                "mounted read-write".into()
            },
        ),
    ];
    for m in &s.mounts {
        let target = if m.target.is_empty() || m.target == m.host_path {
            String::new()
        } else {
            format!(" → {}", m.target)
        };
        let mode = if m.read_only {
            "read-only"
        } else {
            "read-write"
        };
        ws.push(row("Mount", format!("{}{target} ({mode})", m.host_path)));
    }
    let workspace = Section {
        title: "Workspace",
        change: Change::Fixed,
        rows: ws,
    };

    let ports = Section {
        title: "Ports",
        change: Change::With {
            cli: format!("`sbx port publish|unpublish {}`", s.name),
            dashboard: "p publish · u unpublish",
        },
        rows: if s.ports.is_empty() {
            vec![row("Published", "none".into())]
        } else {
            s.ports
                .iter()
                .map(|p| {
                    let state = if p.state == "failed" && !p.error.is_empty() {
                        format!("failed: {}", p.error)
                    } else {
                        p.state.clone()
                    };
                    row("Published", format!("{}  {state}", port_display(p)))
                })
                .collect()
        },
    };

    let added = i
        .policy_rules
        .iter()
        .filter(|r| r.origin == "added")
        .count();
    let mut net = vec![row(
        "Policy",
        if i.policy.is_empty() {
            "none; no network until `sbx policy init`".into()
        } else {
            format!("{} ({})", i.policy, origin_of(i.builtin, &i.from))
        },
    )];
    if !i.policy.is_empty() {
        net.push(row(
            "Policy rules",
            if i.builtin {
                format!("{} (read-only)", i.policy_rules.len())
            } else {
                format!(
                    "{} ({} copied, {added} added)",
                    i.policy_rules.len(),
                    i.policy_rules.len() - added
                )
            },
        ));
    }
    if i.own_rules.is_empty() {
        net.push(row("Own rules", "none".into()));
    }
    for r in &i.own_rules {
        net.push(row("Own rule", rule_text(r)));
    }
    let network = Section {
        title: "Network",
        change: Change::With {
            cli: format!(
                "`sbx policy use NAME --sandbox {0}`; its own rules with `sbx policy allow|deny network --sandbox {0} HOST`",
                s.name
            ),
            dashboard: "P to swap the policy; Network tab (a / b)",
        },
        rows: net,
    };

    let secrets = Section {
        title: "Secrets",
        change: Change::With {
            cli: format!("`sbx secret set SERVICE --sandbox {}`", s.name),
            dashboard: "Secrets tab",
        },
        rows: if i.secrets.is_empty() {
            vec![row("Stored", "none".into())]
        } else {
            i.secrets
                .iter()
                .map(|x| {
                    let env = if x.secret.env.is_empty() {
                        String::new()
                    } else {
                        format!(", env {}", x.secret.env.join(" "))
                    };
                    (
                        x.secret.service.clone(),
                        format!(
                            "{}{env}, sent only to {}",
                            x.scope(),
                            x.secret.hosts.join(" ")
                        ),
                    )
                })
                .collect()
        },
    };

    vec![identity, resources, workspace, ports, network, secrets]
}

/// Where a sandbox's policy comes from, said so that it reads the same
/// whatever the policy is called (a custom policy may be named `custom`).
fn origin_of(builtin: bool, from: &str) -> String {
    if builtin {
        "built-in".into()
    } else if from.is_empty() {
        "your policy".into()
    } else {
        format!("your policy, copied from {from}")
    }
}

/// The `sbx inspect` text.
pub fn table(i: &Inspection, now: i64) -> String {
    let all = sections(i, now);
    let width = all
        .iter()
        .flat_map(|s| s.rows.iter().map(|(k, _)| k.chars().count()))
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for (n, sec) in all.iter().enumerate() {
        if n > 0 {
            out.push('\n');
        }
        out.push_str(sec.title);
        let note = sec.change.cli_note();
        if !note.is_empty() {
            out.push_str(&format!("  ({note})"));
        }
        out.push('\n');
        for (k, v) in &sec.rows {
            out.push_str(&format!("  {k:<width$}  {v}\n"));
        }
    }
    out
}

fn null_if_empty(s: &str) -> serde_json::Value {
    if s.is_empty() {
        serde_json::Value::Null
    } else {
        s.into()
    }
}

fn rule_json(r: &PolicyRule) -> serde_json::Value {
    serde_json::json!({
        "id": r.id,
        "decision": decision_name(r.decision),
        "resource": r.resource,
        "origin": r.origin,
    })
}

/// `sbx inspect --json`.
/// Whether the command monitor records it, and what to do when it cannot.
fn monitor(s: &Sandbox) -> String {
    match s.monitor.as_str() {
        "on" => format!("on (sbx activity {})", s.name),
        "unsupported" => format!(
            "off: its guest predates the monitor (sbx stop {0}; sbx upgrade {0})",
            s.name
        ),
        "unavailable" => "off: the guest could not start it (see sbxd's log)".into(),
        "" if s.state == i32::from(sbx_proto::v1::State::Running) => "starting".into(),
        "" => "when running".into(),
        other => other.to_owned(),
    }
}

pub fn json(i: &Inspection) -> serde_json::Value {
    let s = &i.sandbox;
    serde_json::json!({
        "id": s.id,
        "name": s.name,
        "state": state_name(s.state),
        "error": null_if_empty(&s.error),
        "template": s.template,
        "image": null_if_empty(&s.image),
        "driver": s.driver,
        "monitor": null_if_empty(&s.monitor),
        "created_at_unix": s.created_at_unix,
        "cpus": s.cpus,
        "memory_mib": s.memory_mib,
        "workspace": s.workspace,
        "git_clone": s.git_clone,
        "mounts": s.mounts.iter().map(|m| serde_json::json!({
            "host_path": m.host_path,
            "target": null_if_empty(&m.target),
            "read_only": m.read_only,
        })).collect::<Vec<_>>(),
        "ports": s.ports.iter().map(port_json).collect::<Vec<_>>(),
        "idle_stop": {
            "setting": null_if_empty(&s.idle_stop),
            "period_secs": s.idle_stop_secs,
            "stops_at_unix": (s.idle_stop_at_unix > 0).then_some(s.idle_stop_at_unix),
        },
        "network": {
            "policy": null_if_empty(&i.policy),
            "builtin": i.builtin,
            "from": null_if_empty(&i.from),
            "rules": i.own_rules.iter().map(rule_json).collect::<Vec<_>>(),
            "policy_rules": i.policy_rules.iter().map(rule_json).collect::<Vec<_>>(),
        },
        "secrets": i.secrets.iter().map(|x| serde_json::json!({
            "service": x.secret.service,
            "scope": if x.is_own() { "sandbox" } else { "global" },
            "overridden": x.overridden,
            "env": x.secret.env,
            "hosts": x.secret.hosts,
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use sbx_proto::v1::{Decision, Mount, PublishedPort, State};

    fn secret(sandbox_id: &str, service: &str) -> StoredSecret {
        StoredSecret {
            sandbox_id: sandbox_id.into(),
            sandbox_name: if sandbox_id.is_empty() { "" } else { "n" }.into(),
            service: service.into(),
            hosts: vec![format!("api.{service}.com")],
            env: vec![format!("{}_TOKEN", service.to_uppercase())],
            ..Default::default()
        }
    }

    fn rule(id: &str, sandbox_id: &str, resource: &str, origin: &str) -> PolicyRule {
        PolicyRule {
            id: id.into(),
            decision: Decision::Allow.into(),
            resource: resource.into(),
            sandbox_id: sandbox_id.into(),
            sandbox_name: String::new(),
            origin: origin.into(),
            policy: if sandbox_id.is_empty() { "mine" } else { "" }.into(),
        }
    }

    fn sandbox() -> Sandbox {
        Sandbox {
            id: "abc123def456".into(),
            name: "app-claude".into(),
            workspace: "/work/app".into(),
            template: "claude".into(),
            state: State::Running.into(),
            cpus: 4,
            memory_mib: 4096,
            driver: "vz".into(),
            created_at_unix: 1_000,
            mounts: vec![Mount {
                host_path: "/data".into(),
                target: "/mnt/data".into(),
                read_only: true,
            }],
            ports: vec![PublishedPort {
                host_ip: "127.0.0.1".into(),
                host_port: 8080,
                sandbox_port: 3000,
                protocol: "tcp4".into(),
                state: "active".into(),
                bound_port: 8080,
                error: String::new(),
            }],
            ..Default::default()
        }
    }

    fn inspection() -> Inspection {
        Inspection::new(
            sandbox(),
            Policy {
                name: "mine".into(),
                from: "balanced".into(),
                rules: vec![
                    rule("r1", "", "github.com", "default"),
                    rule("r2", "", "example.com", "added"),
                    rule("r3", "abc123def456", "internal.test", "added"),
                ],
                ..Default::default()
            },
            vec![
                secret("", "github"),
                secret("", "anthropic"),
                secret("abc123def456", "github"),
                secret("other0000000", "openai"),
            ],
        )
    }

    #[test]
    fn only_secrets_that_apply_and_own_ones_override_global() {
        let i = inspection();
        let got: Vec<(&str, &str)> = i
            .secrets
            .iter()
            .map(|x| (x.secret.service.as_str(), x.scope()))
            .collect();
        assert_eq!(
            got,
            [
                ("github", "this sandbox"),
                ("anthropic", "global"),
                ("github", "global (overridden)"),
            ]
        );
    }

    #[test]
    fn rules_split_into_own_and_the_policys() {
        let i = inspection();
        assert_eq!(i.own_rules.len(), 1);
        assert_eq!(i.own_rules[0].resource, "internal.test");
        assert_eq!(i.policy_rules.len(), 2);
        assert_eq!(i.policy, "mine");
    }

    #[test]
    fn each_section_says_whether_it_can_change() {
        let all = sections(&inspection(), 1_000 + 7_200);
        let changes: Vec<(&str, bool)> = all
            .iter()
            .map(|s| (s.title, matches!(s.change, Change::With { .. })))
            .collect();
        assert_eq!(
            changes,
            [
                ("Sandbox", false),
                ("Resources", false),
                ("Workspace", false),
                ("Ports", true),
                ("Network", true),
                ("Secrets", true),
            ]
        );
        assert_eq!(all[1].change, Change::Fixed);
        assert_eq!(all[2].change, Change::Fixed);
    }

    #[test]
    fn the_table_shows_what_the_sandbox_was_made_with() {
        let t = table(&inspection(), 1_000 + 7_200);
        for want in [
            "Resources  (fixed when the sandbox was made)",
            "CPUs ",
            "4.0G",
            "Created       2h ago",
            "Image         —",
            "/data → /mnt/data (read-only)",
            "127.0.0.1:8080->3000/tcp4  active",
            "Policy        mine (your policy, copied from balanced)",
            "2 (1 copied, 1 added)",
            "`sbx policy use NAME --sandbox app-claude`",
            "allow internal.test",
            "change with `sbx secret set SERVICE --sandbox app-claude`",
        ] {
            assert!(t.contains(want), "missing {want:?} in\n{t}");
        }
    }

    #[test]
    fn digests_are_shortened_and_missing_ones_dashed() {
        assert_eq!(
            short_digest("sha256:0123456789abcdef0123"),
            "sha256:0123456789ab"
        );
        assert_eq!(short_digest(""), "—");
    }

    #[test]
    fn json_carries_no_secret_value() {
        let v = json(&inspection());
        assert_eq!(v["network"]["policy"], "mine");
        assert_eq!(v["network"]["from"], "balanced");
        assert_eq!(v["network"]["policy_rules"].as_array().unwrap().len(), 2);
        assert_eq!(v["image"], serde_json::Value::Null);
        for s in v["secrets"].as_array().unwrap() {
            let keys: Vec<&str> = s.as_object().unwrap().keys().map(String::as_str).collect();
            assert!(!keys.iter().any(|k| k.contains("value")), "{keys:?}");
        }
    }
}
