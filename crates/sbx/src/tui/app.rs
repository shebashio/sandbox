//! Dashboard state and key handling. No I/O: keys go in, [`Action`]s come
//! out, and the event loop in `mod.rs` carries them out against the daemon.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use sbx_proto::v1::{
    Decision, GuestStats, ListSecretsResponse, LogEntry, NamedPolicy, Policy, PolicyRule,
    PublishedPort, Sandbox, ServiceInfo, State, StoredSecret,
};

use crate::inspect::Inspection;
use crate::ports::display as port_display;

/// Templates the create form offers, agents first.
pub const TEMPLATES: [&str; 4] = ["claude", "codex", "gemini", "base"];

/// Network log entries kept; the oldest go first.
pub const MAX_LOG: usize = 500;

/// Programs the Activity tab keeps; the oldest go first.
pub const MAX_ACTIVITY: usize = 2000;

/// Live CPU and memory rows the details view adds under Resources.
pub const LIVE_ROWS: usize = 2;

const INFO_FOR: Duration = Duration::from_secs(4);
const ERROR_FOR: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Panel {
    Sandboxes,
    Network,
    Activity,
    Policy,
    Secrets,
}

impl Panel {
    const ORDER: [Panel; 5] = [
        Panel::Sandboxes,
        Panel::Network,
        Panel::Activity,
        Panel::Policy,
        Panel::Secrets,
    ];

    fn index(self) -> usize {
        Self::ORDER.iter().position(|p| *p == self).unwrap_or(0)
    }

    fn next(self, forward: bool) -> Self {
        let n = Self::ORDER.len();
        let i = self.index();
        Self::ORDER[if forward {
            (i + 1) % n
        } else {
            (i + n - 1) % n
        }]
    }
}

/// Adding allow or deny rules to the custom policy opened on the Policy
/// tab, as `sbx policy allow|deny network --policy NAME` takes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleForm {
    pub allow: bool,
    /// One or more resources, separated by commas or spaces.
    pub resources: String,
    /// The policy they go into, fixed when the form opened.
    pub policy: String,
}

/// A new custom policy: its name, and the policy it copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyForm {
    pub name: String,
    /// Every policy there is to copy, built-ins first.
    pub froms: Vec<String>,
    pub from: usize,
}

impl PolicyForm {
    pub fn from(&self) -> &str {
        self.froms.get(self.from).map_or("", String::as_str)
    }
}

/// Swapping the policy of the sandbox the details view shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPick {
    /// What it uses now; empty for none.
    pub current: String,
    pub names: Vec<String>,
    pub at: usize,
}

impl PolicyPick {
    pub fn name(&self) -> &str {
        self.names.get(self.at).map_or("", String::as_str)
    }
}

/// Everything the Policy tab shows, as the daemon has it now.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PolicySnapshot {
    /// The default policy's rules and every sandbox's own.
    pub whole: Policy,
    /// Every policy, built-ins first.
    pub list: Vec<NamedPolicy>,
    /// Each policy's rules, by name.
    pub rules: BTreeMap<String, Vec<PolicyRule>>,
}

/// A secret's value while it is typed and sent. Its `Debug` never shows
/// it, so no log line or panic message can carry it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretValue(String);

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue(<redacted>)")
    }
}

impl SecretValue {
    /// The value itself, only to put in the request to the daemon.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// How many characters were typed, for the masked field.
    pub fn chars(&self) -> usize {
        self.0.chars().count()
    }
}

/// The secret form's fields, in tab order. Env, Hosts and Headers are
/// shown only for a custom secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretField {
    Service,
    Scope,
    Env,
    Hosts,
    Headers,
    Value,
}

impl SecretField {
    const BUILT_IN: [SecretField; 3] =
        [SecretField::Service, SecretField::Scope, SecretField::Value];
    const CUSTOM: [SecretField; 6] = [
        SecretField::Service,
        SecretField::Scope,
        SecretField::Env,
        SecretField::Hosts,
        SecretField::Headers,
        SecretField::Value,
    ];
}

/// The last choice on the form's service list: a custom secret for any
/// API (`sbx secret set-custom`), sent to the hosts and headers given.
pub const CUSTOM_SERVICE: &str = "custom";

/// A secret stored for every sandbox: what `sbx secret ls` shows as
/// "(global)".
pub const GLOBAL_SCOPE: &str = "global (all sandboxes)";

/// What `sbx secret ls` calls a custom secret: `custom:ENV`.
const CUSTOM_PREFIX: &str = "custom:";

/// Storing a secret: which service, for which sandbox (or all), and the
/// value, which is shown only as dots. A custom secret also names its
/// variable, the hosts it is sent to and, optionally, the headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretForm {
    pub services: Vec<String>,
    pub service: usize,
    /// (sandbox id, label); an empty id is every sandbox.
    pub scopes: Vec<(String, String)>,
    pub scope: usize,
    /// A custom secret's variable in the sandbox.
    pub env: String,
    /// A custom secret's hosts, separated by commas or spaces.
    pub hosts: String,
    /// A custom secret's headers, as for hosts; empty for the defaults.
    pub headers: String,
    pub value: SecretValue,
    pub field: SecretField,
    /// The (service, sandbox id) opened with enter to replace its value.
    /// Only that same pair is stored with replace; a new entry that turns
    /// out to exist is refused by the daemon instead of overwritten.
    pub editing: Option<(String, String)>,
}

/// "a, b c" -> ["a", "b", "c"].
fn split_list(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

impl SecretForm {
    pub fn service(&self) -> &str {
        self.services.get(self.service).map_or("", String::as_str)
    }

    /// Whether the custom choice is picked.
    pub fn is_custom(&self) -> bool {
        self.service() == CUSTOM_SERVICE
    }

    /// The fields shown, in tab order.
    pub fn fields(&self) -> &'static [SecretField] {
        if self.is_custom() {
            &SecretField::CUSTOM
        } else {
            &SecretField::BUILT_IN
        }
    }

    fn step(&mut self, forward: bool) {
        let order = self.fields();
        let n = order.len();
        let i = order.iter().position(|f| *f == self.field).unwrap_or(0);
        self.field = order[if forward {
            (i + 1) % n
        } else {
            (i + n - 1) % n
        }];
    }

    /// The text field being typed in, if the cursor is on one.
    fn text_mut(&mut self) -> Option<&mut String> {
        match self.field {
            SecretField::Env => Some(&mut self.env),
            SecretField::Hosts => Some(&mut self.hosts),
            SecretField::Headers => Some(&mut self.headers),
            SecretField::Service | SecretField::Scope | SecretField::Value => None,
        }
    }

    /// The name the stored secret goes by: the service, or `custom:ENV`.
    fn stored_name(&self) -> String {
        if self.is_custom() {
            format!("{CUSTOM_PREFIX}{}", self.env.trim())
        } else {
            self.service().to_owned()
        }
    }

    pub fn scope(&self) -> (&str, &str) {
        self.scopes
            .get(self.scope)
            .map_or(("", GLOBAL_SCOPE), |(id, label)| {
                (id.as_str(), label.as_str())
            })
    }
}

/// The create form's fields, in tab order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Template,
    Workspace,
    Name,
    Policy,
    Clone,
}

impl Field {
    const ORDER: [Field; 5] = [
        Field::Template,
        Field::Workspace,
        Field::Name,
        Field::Policy,
        Field::Clone,
    ];

    fn step(self, forward: bool) -> Self {
        let i = Self::ORDER.iter().position(|f| *f == self).unwrap_or(0);
        let n = Self::ORDER.len();
        Self::ORDER[if forward {
            (i + 1) % n
        } else {
            (i + n - 1) % n
        }]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateForm {
    pub template: usize,
    pub workspace: String,
    pub name: String,
    /// Policies to choose from; the first, empty, is the default.
    pub policies: Vec<String>,
    pub policy: usize,
    /// The default policy's name, to show the first choice by.
    pub default_policy: String,
    pub clone: bool,
    pub field: Field,
}

impl CreateForm {
    pub fn new(workspace: String) -> Self {
        Self {
            template: 0,
            workspace,
            name: String::new(),
            policies: vec![String::new()],
            policy: 0,
            default_policy: String::new(),
            clone: false,
            field: Field::Template,
        }
    }

    /// The policy chosen; empty for the default.
    pub fn policy(&self) -> &str {
        self.policies.get(self.policy).map_or("", String::as_str)
    }

    pub fn template(&self) -> &'static str {
        TEMPLATES[self.template % TEMPLATES.len()]
    }

    /// The `sbx run` arguments this form stands for.
    pub fn run_args(&self) -> Vec<String> {
        // Exactly as typed: trimming could name a different directory
        // (`/tmp/project ` and `/tmp/project` can both exist). Blank only
        // decides whether a value was given at all.
        let mut args = vec![
            "run".to_owned(),
            self.template().to_owned(),
            self.workspace.clone(),
        ];
        if !self.name.trim().is_empty() {
            args.push("--name".into());
            args.push(self.name.clone());
        }
        if !self.policy().is_empty() {
            args.push("--policy".into());
            args.push(self.policy().to_owned());
        }
        if self.clone {
            args.push("--clone".into());
        }
        args
    }
}

/// A published port's identity: host address, host port (0 when the OS
/// picks it) and sandbox port.
pub type PortKey = (String, u32, u32);

fn port_key(p: &PublishedPort) -> PortKey {
    (p.host_ip.clone(), p.host_port, p.sandbox_port)
}

/// What the details view is doing besides showing a sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetailsSub {
    None,
    /// Typing a port spec to publish.
    Publish(String),
    /// About to unpublish `spec`, which takes these ports away.
    ConfirmUnpublish {
        spec: String,
        ports: Vec<String>,
    },
    /// Choosing another policy for the sandbox.
    PickPolicy(PolicyPick),
    /// About to swap its policy from `from` to `to`.
    ConfirmPolicy {
        from: String,
        to: String,
    },
    /// Its logs, live (`L`).
    Logs(super::logs::LogsView),
}

/// One sandbox's settings, opened with `i`. Port actions go to `id`, the
/// sandbox opened, whatever is selected behind it since.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailsView {
    pub id: String,
    pub name: String,
    pub port_pick: Option<PortKey>,
    /// Lines scrolled past, for terminals too short to show it all.
    pub scroll: u16,
    pub sub: DetailsSub,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modal {
    None,
    Details(DetailsView),
    Help,
    ConfirmQuit,
    ConfirmRemove {
        id: String,
        name: String,
    },
    Create(CreateForm),
    Secret(SecretForm),
    ConfirmRemoveSecret {
        service: String,
        sandbox: String,
        label: String,
    },
    Rule(RuleForm),
    /// Removing one policy rule, shown in full first.
    ConfirmRemoveRule {
        id: String,
        summary: String,
    },
    /// An allow or deny rule for one literal destination seen on the
    /// Network tab, shown in full before it is saved: into the custom
    /// policy the sandbox uses, else as a rule for that sandbox only.
    ConfirmRule {
        allow: bool,
        resource: String,
        seen_from: String,
        sandbox_id: String,
        /// The custom policy it goes into; empty for the sandbox's own.
        policy: String,
    },
    NewPolicy(PolicyForm),
    ConfirmDefault {
        name: String,
        previous: String,
    },
    ConfirmDeletePolicy(String),
}

/// What the event loop is to do after a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    None,
    Start(String),
    Stop(String),
    /// Remove, stopping it first if it runs.
    Remove(String),
    /// Attach to the agent session (start it if needed).
    Attach(String),
    /// Open a login shell (start it if needed).
    Shell(String),
    /// `sbx run` with these arguments.
    Create(Vec<String>),
    /// Store a secret; `sandbox` empty for every sandbox. `replace` when
    /// one is already stored there.
    SetSecret {
        service: String,
        sandbox: String,
        value: SecretValue,
        replace: bool,
    },
    /// Store a custom secret (`sbx secret set-custom`): `env` in the
    /// sandbox, sent to `hosts` in `headers` (empty for the defaults).
    SetCustomSecret {
        env: String,
        hosts: Vec<String>,
        headers: Vec<String>,
        sandbox: String,
        value: SecretValue,
        replace: bool,
    },
    RemoveSecret {
        service: String,
        sandbox: String,
    },
    /// Add rules to a custom policy, or to one sandbox (by id) on top of
    /// its policy; exactly one is set.
    AddRules {
        decision: Decision,
        resources: Vec<String>,
        sandbox: String,
        policy: String,
    },
    RemoveRule(String),
    CreatePolicy {
        name: String,
        from: String,
    },
    DeletePolicy(String),
    /// Give the sandbox with this id a policy; an empty id makes it the
    /// default.
    UsePolicy {
        name: String,
        sandbox: String,
    },
    /// Publish one port spec on the sandbox with this id.
    PublishPort {
        id: String,
        spec: String,
    },
    /// Stop publishing what `spec` names on the sandbox with this id.
    UnpublishPort {
        id: String,
        spec: String,
    },
    Quit,
}

/// Live usage of one sandbox, from two samples of its guest counters.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Usage {
    /// Share of all its vCPUs, 0–100; `None` until a second sample.
    pub cpu_pct: Option<f64>,
    pub mem_used: u64,
    pub mem_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    pub text: String,
    pub error: bool,
    pub until: Instant,
}

/// One row of the network panel, grouped as the daemon groups them:
/// sandbox, verdict, host, port, rule id and reason.
pub type LogKey = (String, bool, String, u32, String, String);

fn log_key(e: &LogEntry) -> LogKey {
    (
        e.sandbox_id.clone(),
        e.allowed,
        e.host.clone(),
        e.port,
        e.rule_id.clone(),
        e.reason.clone(),
    )
}

/// A stored secret's identity: (service, sandbox id; empty for global).
pub type SecretKey = (String, String);

fn secret_key(s: &StoredSecret) -> SecretKey {
    (s.service.clone(), s.sandbox_id.clone())
}

#[derive(Debug)]
pub struct App {
    pub sandboxes: Vec<Sandbox>,
    pub usage: HashMap<String, Usage>,
    prev: HashMap<String, GuestStats>,
    pub selected: usize,
    pub panel: Panel,
    log: BTreeMap<LogKey, LogEntry>,
    /// The selected log row, by identity: live updates reorder the rows,
    /// and the selection must not slide onto another host.
    log_pick: Option<LogKey>,
    pub modal: Modal,
    pub toast: Option<Toast>,
    /// Sandboxes with an action under way, and what it is ("stopping").
    pub busy: HashMap<String, &'static str>,
    /// Why the last refresh failed, while it keeps failing.
    pub offline: Option<String>,
    /// The current tab shows its selected row in full rather than the
    /// list (k9s-style: enter drills in, esc comes back). The Sandboxes
    /// tab drills into [`Modal::Details`] instead.
    pub drilled: bool,
    /// Each tab's `/` filter, by [`Panel::index`]; empty shows every row.
    filters: [String; 5],
    /// Programs sandboxes ran (the command monitor), oldest first.
    activity: crate::activity::Fold,
    /// The selected program, by identity, for the same reason as `log_pick`.
    activity_pick: Option<ActivityKey>,
    /// The host user's uid: the agent user in every guest has it.
    host_uid: u32,
    /// The `/` prompt is open: keys type into the current tab's filter.
    pub filtering: bool,
    /// Lines the details view shows at once, as last drawn.
    pub details_height: u16,
    /// Stored secrets (never values), and the services one can be stored for.
    pub secrets: Vec<StoredSecret>,
    pub services: Vec<ServiceInfo>,
    /// The selected secret, by identity, for the same reason as `log_pick`.
    secret_pick: Option<SecretKey>,
    /// The egress policies, once fetched.
    pub policy: Option<PolicySnapshot>,
    /// The selected policy on the Policy tab's list, by name.
    policy_pick: Option<String>,
    /// The policy opened from that list: the tab lists its rules.
    pub policy_open: Option<String>,
    /// The selected rule, by id.
    rule_pick: Option<String>,
    /// The latest inspection of the sandbox the details view shows, by
    /// its id, or why it could not be had.
    pub details: Option<(String, Result<Inspection, String>)>,
    /// When the dashboard opened: the header's mark spins from here.
    pub started: Instant,
    cwd: String,
}

impl App {
    pub fn new(cwd: String) -> Self {
        Self {
            sandboxes: Vec::new(),
            usage: HashMap::new(),
            prev: HashMap::new(),
            selected: 0,
            panel: Panel::Sandboxes,
            log: BTreeMap::new(),
            log_pick: None,
            modal: Modal::None,
            toast: None,
            busy: HashMap::new(),
            offline: None,
            drilled: false,
            filters: Default::default(),
            activity: crate::activity::Fold::default(),
            activity_pick: None,
            host_uid: nix::unistd::getuid().as_raw(),
            filtering: false,
            details_height: u16::MAX,
            secrets: Vec::new(),
            services: Vec::new(),
            secret_pick: None,
            policy: None,
            policy_pick: None,
            policy_open: None,
            rule_pick: None,
            details: None,
            started: Instant::now(),
            cwd,
        }
    }

    /// The selected sandbox, if the filter shows it: keys never act on a
    /// row the user cannot see.
    pub fn selected(&self) -> Option<&Sandbox> {
        self.sandboxes
            .get(self.selected)
            .filter(|s| self.shows_sandbox(s))
    }

    /// The current tab's filter.
    pub fn filter(&self) -> &str {
        &self.filters[self.panel.index()]
    }

    fn shows(&self, panel: Panel, fields: &[&str]) -> bool {
        let f = self.filters[panel.index()].trim().to_lowercase();
        f.is_empty() || fields.iter().any(|v| v.to_lowercase().contains(&f))
    }

    fn shows_sandbox(&self, s: &Sandbox) -> bool {
        let ports: Vec<String> = s.ports.iter().map(port_display).collect();
        self.shows(
            Panel::Sandboxes,
            &[
                &s.name,
                crate::state_name(s.state),
                &s.template,
                &s.workspace,
                &ports.join(" "),
                &s.policy,
            ],
        )
    }

    /// The sandboxes the filter shows, with where each is in the full list.
    pub fn sandbox_rows(&self) -> Vec<(usize, &Sandbox)> {
        self.sandboxes
            .iter()
            .enumerate()
            .filter(|(_, s)| self.shows_sandbox(s))
            .collect()
    }

    /// Where the selected sandbox is among the rows shown.
    pub fn sandbox_row(&self) -> Option<usize> {
        self.sandbox_rows()
            .iter()
            .position(|(i, _)| *i == self.selected)
    }

    /// After the filter changed: a selection it hid moves to the first row
    /// it shows.
    fn refilter(&mut self) {
        if self.panel == Panel::Sandboxes
            && self.selected().is_none()
            && let Some((i, _)) = self.sandbox_rows().first()
        {
            self.selected = *i;
        }
    }

    /// Keys while the `/` prompt is open.
    fn on_filter_key(&mut self, k: KeyEvent, now: Instant) -> Action {
        let f = &mut self.filters[self.panel.index()];
        match k.code {
            KeyCode::Esc => {
                f.clear();
                self.filtering = false;
            }
            KeyCode::Enter => self.filtering = false,
            KeyCode::Backspace => {
                f.pop();
            }
            KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => f.clear(),
            KeyCode::Char(c) if !c.is_control() && !k.modifiers.contains(KeyModifiers::CONTROL) => {
                f.push(c);
            }
            // Arrows still move through what the filter shows.
            KeyCode::Up | KeyCode::Down => return self.on_panel_key(k.code, now),
            _ => {}
        }
        self.refilter();
        Action::None
    }

    fn on_panel_key(&mut self, code: KeyCode, now: Instant) -> Action {
        match self.panel {
            Panel::Sandboxes => self.on_sandbox_key(code, now),
            Panel::Network => self.on_network_key(code, now),
            Panel::Activity => self.on_activity_key(code),
            Panel::Policy => self.on_policy_key(code, now),
            Panel::Secrets => self.on_secrets_key(code, now),
        }
    }

    /// A new list from the daemon. Keeps the same sandbox selected when it
    /// is still there, and clamps the selection when the list shrank.
    pub fn set_sandboxes(&mut self, mut list: Vec<Sandbox>) {
        list.sort_by(|a, b| a.name.cmp(&b.name));
        let keep = self.sandboxes.get(self.selected).map(|s| s.id.clone());
        self.sandboxes = list;
        if let Some(id) = keep
            && let Some(i) = self.sandboxes.iter().position(|s| s.id == id)
        {
            self.selected = i;
        }
        self.selected = self.selected.min(self.sandboxes.len().saturating_sub(1));
        self.busy
            .retain(|id, _| self.sandboxes.iter().any(|s| &s.id == id));
        self.offline = None;
    }

    /// New guest counters. CPU is the busy share of the time between this
    /// sample and the last; a counter that went back (a reboot) starts over.
    pub fn set_stats(&mut self, stats: Vec<(String, GuestStats)>) {
        let mut usage = HashMap::new();
        let mut prev = HashMap::new();
        for (id, now) in stats {
            let cpu_pct = self.prev.get(&id).and_then(|before| cpu_pct(before, &now));
            usage.insert(
                id.clone(),
                Usage {
                    cpu_pct,
                    mem_used: now.mem_total_bytes.saturating_sub(now.mem_available_bytes),
                    mem_total: now.mem_total_bytes,
                },
            );
            prev.insert(id, now);
        }
        self.usage = usage;
        self.prev = prev;
    }

    /// The stored secrets, global ones first, then by sandbox and service.
    pub fn set_secrets(&mut self, r: ListSecretsResponse) {
        let mut list = r.secrets;
        list.sort_by(|a, b| {
            (!a.sandbox_id.is_empty(), &a.sandbox_name, &a.service).cmp(&(
                !b.sandbox_id.is_empty(),
                &b.sandbox_name,
                &b.service,
            ))
        });
        self.secrets = list;
        self.services = r.services;
        if let Some(pick) = &self.secret_pick
            && !self.secrets.iter().any(|s| &secret_key(s) == pick)
        {
            self.secret_pick = None;
        }
    }

    /// The policies, as the daemon has them now. A policy that went away
    /// takes its open view with it.
    pub fn set_policies(&mut self, p: PolicySnapshot) {
        if let Some(open) = &self.policy_open
            && !p.list.iter().any(|n| &n.name == open)
        {
            self.policy_open = None;
            self.drilled &= self.panel != Panel::Policy;
        }
        if let Some(pick) = &self.policy_pick
            && !p.list.iter().any(|n| &n.name == pick)
        {
            self.policy_pick = None;
        }
        self.policy = Some(p);
        if let Some(pick) = &self.rule_pick
            && !self.all_rules().iter().any(|r| &r.id == pick)
        {
            self.rule_pick = None;
        }
    }

    /// Every policy, as listed by the daemon.
    pub fn policies(&self) -> &[NamedPolicy] {
        self.policy.as_ref().map_or(&[], |p| p.list.as_slice())
    }

    /// The default policy, if there is one.
    pub fn default_policy(&self) -> Option<&NamedPolicy> {
        self.policies().iter().find(|p| p.default)
    }

    fn named(&self, name: &str) -> Option<&NamedPolicy> {
        self.policies().iter().find(|p| p.name == name)
    }

    /// The policies the Policy tab's filter shows (when none is open).
    pub fn policy_rows(&self) -> Vec<&NamedPolicy> {
        self.policies()
            .iter()
            .filter(|p| {
                self.shows(
                    Panel::Policy,
                    &[
                        &p.name,
                        if p.builtin { "built-in" } else { "custom" },
                        &p.from,
                        &p.sandboxes.join(" "),
                    ],
                )
            })
            .collect()
    }

    /// Where the selected policy is in the list, if one is selected.
    pub fn policy_selected(&self) -> Option<usize> {
        let pick = self.policy_pick.as_ref()?;
        self.policy_rows().iter().position(|p| &p.name == pick)
    }

    /// The selected policy, if the filter shows it.
    pub fn picked_policy(&self) -> Option<&NamedPolicy> {
        self.policy_selected()
            .and_then(|i| self.policy_rows().get(i).copied())
    }

    /// The policy opened on the Policy tab.
    pub fn opened_policy(&self) -> Option<&NamedPolicy> {
        self.named(self.policy_open.as_deref()?)
    }

    /// The open policy's rules, then the own rules of each sandbox that
    /// uses it: everything in force for those sandboxes.
    fn all_rules(&self) -> Vec<&PolicyRule> {
        let (Some(p), Some(open)) = (&self.policy, &self.policy_open) else {
            return Vec::new();
        };
        let users: Vec<&str> = self
            .sandboxes
            .iter()
            .filter(|s| &s.policy == open)
            .map(|s| s.id.as_str())
            .collect();
        p.rules
            .get(open)
            .into_iter()
            .flatten()
            .chain(
                p.whole
                    .rules
                    .iter()
                    .filter(|r| users.contains(&r.sandbox_id.as_str())),
            )
            .collect()
    }

    /// The rules the Policy tab's filter shows, for the open policy.
    pub fn rules(&self) -> Vec<&PolicyRule> {
        self.all_rules()
            .into_iter()
            .filter(|r| {
                let decision = if r.decision == i32::from(Decision::Deny) {
                    "deny"
                } else {
                    "allow"
                };
                self.shows(
                    Panel::Policy,
                    &[&r.id, decision, &r.resource, &r.origin, &rule_scope(r)],
                )
            })
            .collect()
    }

    /// How many rules the open policy has, filter or not.
    pub fn rule_total(&self) -> usize {
        self.all_rules().len()
    }

    /// The selected rule, if the filter shows it.
    pub fn picked_rule(&self) -> Option<&PolicyRule> {
        self.rule_selected()
            .and_then(|i| self.rules().get(i).copied())
    }

    /// Where the selected rule is in the list, if one is selected.
    pub fn rule_selected(&self) -> Option<usize> {
        let pick = self.rule_pick.as_ref()?;
        self.rules().iter().position(|r| &r.id == pick)
    }

    /// Where the selected secret is in the list, if one is selected.
    pub fn secret_selected(&self) -> Option<usize> {
        let pick = self.secret_pick.as_ref()?;
        self.secret_rows()
            .iter()
            .position(|s| &secret_key(s) == pick)
    }

    pub fn picked_secret(&self) -> Option<&StoredSecret> {
        self.secret_selected()
            .and_then(|i| self.secret_rows().get(i).copied())
    }

    /// The secrets the Secrets tab's filter shows.
    pub fn secret_rows(&self) -> Vec<&StoredSecret> {
        self.secrets
            .iter()
            .filter(|s| {
                self.shows(
                    Panel::Secrets,
                    &[
                        &s.service,
                        &scope_label(s),
                        &s.env.join(" "),
                        &s.hosts.join(" "),
                    ],
                )
            })
            .collect()
    }

    /// A form for a secret. A new one's scope starts at the sandbox
    /// selected on the Sandboxes panel, the narrowest choice; "all
    /// sandboxes" is last. Replacing one (`edit`) keeps its own service and
    /// scope even when the lists here have not caught up with it, so it
    /// can never fall back to another service or to every sandbox.
    fn secret_form(&self, edit: Option<&StoredSecret>) -> SecretForm {
        let mut services: Vec<String> = self.services.iter().map(|s| s.name.clone()).collect();
        let custom = edit.and_then(|e| e.service.strip_prefix(CUSTOM_PREFIX));
        let mut scopes: Vec<(String, String)> = self
            .sandboxes
            .iter()
            .map(|s| (s.id.clone(), s.name.clone()))
            .collect();
        if let Some(e) = edit {
            if custom.is_none() && !services.contains(&e.service) {
                services.push(e.service.clone());
            }
            if !e.sandbox_id.is_empty() && !scopes.iter().any(|(id, _)| *id == e.sandbox_id) {
                let label = if e.sandbox_name.is_empty() {
                    e.sandbox_id.clone()
                } else {
                    e.sandbox_name.clone()
                };
                scopes.push((e.sandbox_id.clone(), label));
            }
        }
        scopes.push((String::new(), GLOBAL_SCOPE.into()));
        services.push(CUSTOM_SERVICE.into());
        let (service, scope) = match edit {
            Some(e) => (
                if custom.is_some() {
                    services.len() - 1
                } else {
                    services.iter().position(|s| *s == e.service).unwrap_or(0)
                },
                scopes
                    .iter()
                    .position(|(id, _)| *id == e.sandbox_id)
                    .unwrap_or(scopes.len() - 1),
            ),
            None => (
                0,
                self.selected()
                    .and_then(|sel| scopes.iter().position(|(id, _)| *id == sel.id))
                    .unwrap_or(scopes.len() - 1),
            ),
        };
        let (hosts, headers) = match edit {
            Some(e) if custom.is_some() => (
                e.hosts.join(", "),
                if e.default_headers {
                    String::new()
                } else {
                    e.headers.join(", ")
                },
            ),
            _ => (String::new(), String::new()),
        };
        SecretForm {
            services,
            service,
            scopes,
            scope,
            env: custom.unwrap_or_default().to_owned(),
            hosts,
            headers,
            value: SecretValue::default(),
            field: if edit.is_some() {
                SecretField::Value
            } else {
                SecretField::Service
            },
            editing: edit.map(secret_key),
        }
    }

    /// The sandbox the details view shows, if it is open.
    pub fn details_id(&self) -> Option<&str> {
        match &self.modal {
            Modal::Details(v) => Some(&v.id),
            _ => None,
        }
    }

    /// The sandbox whose logs are open, if they are.
    pub fn logs_id(&self) -> Option<&str> {
        match &self.modal {
            Modal::Details(v) if matches!(v.sub, DetailsSub::Logs(_)) => Some(&v.id),
            _ => None,
        }
    }

    /// News for the logs view, if it is still open on sandbox `id`.
    pub fn on_sandbox_logs(&mut self, id: &str, u: super::logs::Update) {
        if let Modal::Details(v) = &mut self.modal
            && v.id == id
            && let DetailsSub::Logs(view) = &mut v.sub
        {
            view.apply(u);
        }
    }

    /// The open sandbox and its policy, fresh from the daemon; kept only
    /// while its details are open. Its secrets are the ones listed here.
    pub fn set_details(&mut self, id: String, r: Result<(Sandbox, Policy), String>) {
        if self.details_id() == Some(id.as_str()) {
            let r = r.map(|(s, p)| Inspection::new(s, p, self.secrets.clone()));
            self.details = Some((id, r));
        }
        let ports: Vec<PortKey> = self.details_ports().iter().map(port_key).collect();
        if let Modal::Details(v) = &mut self.modal
            && v.port_pick.as_ref().is_some_and(|k| !ports.contains(k))
        {
            v.port_pick = None;
        }
    }

    /// The inspection for the open details view, if one has arrived.
    pub fn inspection(&self) -> Option<&Inspection> {
        let id = self.details_id()?;
        match &self.details {
            Some((at, Ok(i))) if at == id => Some(i),
            _ => None,
        }
    }

    /// Why the open details view could not be refreshed, if it could not.
    pub fn details_error(&self) -> Option<&str> {
        let id = self.details_id()?;
        match &self.details {
            Some((at, Err(e))) if at == id => Some(e),
            _ => None,
        }
    }

    /// Lines the details view of `id` draws: each section's title and
    /// rows, a blank line between sections, and two live-usage rows.
    pub fn details_lines(&self, id: &str) -> u16 {
        let n = match &self.details {
            Some((at, Ok(i))) if at == id => {
                let all = crate::inspect::sections(i, crate::unix_now());
                all.iter().map(|s| s.rows.len() + 1).sum::<usize>() + all.len() - 1 + LIVE_ROWS
            }
            _ => 1,
        };
        u16::try_from(n).unwrap_or(u16::MAX)
    }

    /// The open sandbox's published ports.
    pub fn details_ports(&self) -> &[PublishedPort] {
        self.details_id().map_or(&[], |id| self.ports_of(id))
    }

    /// A sandbox's published ports: from its inspection, else from the
    /// sandbox list until the first inspection arrives. By id, because the
    /// details view is out of `modal` while one of its keys is handled.
    fn ports_of(&self, id: &str) -> &[PublishedPort] {
        match &self.details {
            Some((at, Ok(i))) if at == id => &i.sandbox.ports,
            _ => self
                .sandboxes
                .iter()
                .find(|s| s.id == id)
                .map_or(&[], |s| &s.ports),
        }
    }

    /// Where the selected port is in [`Self::details_ports`].
    pub fn port_selected(&self) -> Option<usize> {
        let Modal::Details(v) = &self.modal else {
            return None;
        };
        let pick = v.port_pick.as_ref()?;
        self.details_ports()
            .iter()
            .position(|p| &port_key(p) == pick)
    }

    /// The daemon's aggregated log, fetched on (re)connecting: it replaces
    /// what is shown, so nothing is counted twice across a reconnect.
    pub fn replace_log(&mut self, entries: Vec<LogEntry>) {
        self.log.clear();
        for e in entries {
            self.merge_log(e);
        }
        self.drop_lost_pick();
    }

    /// One live event (`count` 1) or aggregate: added to its row's totals.
    pub fn merge_log(&mut self, e: LogEntry) {
        match self.log.get_mut(&log_key(&e)) {
            Some(row) => accumulate(row, e),
            None => {
                self.log.insert(log_key(&e), e);
            }
        }
        self.trim_log();
    }

    fn drop_lost_pick(&mut self) {
        if let Some(pick) = &self.log_pick
            && !self.log.contains_key(pick)
        {
            self.log_pick = None;
        }
    }

    /// Drops the stalest rows past [`MAX_LOG`].
    fn trim_log(&mut self) {
        while self.log.len() > MAX_LOG {
            let stalest = self
                .log
                .iter()
                .min_by_key(|(_, e)| e.last_seen_ms)
                .map(|(k, _)| k.clone());
            match stalest {
                Some(k) => {
                    self.log.remove(&k);
                }
                None => break,
            }
        }
        self.drop_lost_pick();
    }

    /// The activity stream was (re)joined: what follows replaces what is
    /// shown, so nothing appears twice.
    pub fn reset_activity(&mut self) {
        self.activity = crate::activity::Fold::default();
    }

    /// One event from the command monitor.
    pub fn add_activity(&mut self, e: &sbx_proto::v1::ProcessEvent) {
        self.activity.push(e);
        self.activity.trim(MAX_ACTIVITY);
        if let Some(pick) = &self.activity_pick
            && !self
                .activity
                .items()
                .iter()
                .any(|i| &activity_key(i) == pick)
        {
            self.activity_pick = None;
        }
    }

    /// Programs before the filter.
    pub fn activity_total(&self) -> usize {
        self.activity.items().len()
    }

    /// A sandbox's name, or its id when it is gone.
    pub fn sandbox_name<'a>(&'a self, id: &'a str) -> &'a str {
        self.sandboxes
            .iter()
            .find(|s| s.id == id)
            .map_or(id, |s| s.name.as_str())
    }

    pub fn host_uid(&self) -> u32 {
        self.host_uid
    }

    /// Programs the filter shows, the most recent first.
    pub fn activity_rows(&self) -> Vec<&crate::activity::Item> {
        use crate::activity::{Item, session_label, user};
        self.activity
            .items()
            .iter()
            .rev()
            .filter(|i| match i {
                Item::Run(r) => {
                    let state = match r.ended {
                        None => "running".to_owned(),
                        Some(e) if r.failed() => format!("failed {}", e.status()),
                        Some(e) => e.status(),
                    };
                    self.shows(
                        Panel::Activity,
                        &[
                            self.sandbox_name(&r.sandbox),
                            &session_label(r),
                            &user(r.uid, self.host_uid),
                            &r.command(),
                            &r.cwd,
                            &state,
                        ],
                    )
                }
                Item::Lost { sandbox, .. } => {
                    self.shows(Panel::Activity, &[self.sandbox_name(sandbox), "lost"])
                }
            })
            .collect()
    }

    /// Where the selected program is among the rows shown.
    pub fn activity_selected(&self) -> Option<usize> {
        let pick = self.activity_pick.as_ref()?;
        self.activity_rows()
            .iter()
            .position(|i| &activity_key(i) == pick)
    }

    /// The program opened from the Activity tab.
    pub fn picked_activity(&self) -> Option<&crate::activity::Item> {
        self.activity_selected()
            .and_then(|i| self.activity_rows().get(i).copied())
    }

    fn on_activity_key(&mut self, code: KeyCode) -> Action {
        let rows = self.activity_rows();
        if let Some(i) = step(code, self.activity_selected(), rows.len()) {
            self.activity_pick = rows.get(i).map(|i| activity_key(i));
        }
        Action::None
    }

    /// Where the selected log row is, if one is selected.
    pub fn log_selected(&self) -> Option<usize> {
        let pick = self.log_pick.as_ref()?;
        self.log_rows().iter().position(|e| &log_key(e) == pick)
    }

    /// Log rows before the filter.
    pub fn log_total(&self) -> usize {
        self.log.len()
    }

    /// Log rows the filter shows, most recently seen first.
    pub fn log_rows(&self) -> Vec<&LogEntry> {
        let mut rows: Vec<&LogEntry> = self.log.values().collect();
        rows.sort_by(|a, b| {
            b.last_seen_ms
                .cmp(&a.last_seen_ms)
                .then_with(|| a.host.cmp(&b.host))
        });
        rows.retain(|e| {
            let verdict = if e.allowed { "allow" } else { "block" };
            self.shows(
                Panel::Network,
                &[&e.sandbox_name, &target(e), verdict, &e.rule, &e.reason],
            )
        });
        rows
    }

    pub fn notify(&mut self, text: impl Into<String>, now: Instant) {
        self.toast = Some(Toast {
            text: text.into(),
            error: false,
            until: now + INFO_FOR,
        });
    }

    pub fn fail(&mut self, text: impl Into<String>, now: Instant) {
        self.toast = Some(Toast {
            text: text.into(),
            error: true,
            until: now + ERROR_FOR,
        });
    }

    pub fn toast(&self, now: Instant) -> Option<&Toast> {
        self.toast.as_ref().filter(|t| now < t.until)
    }

    pub fn on_key(&mut self, k: KeyEvent, now: Instant) -> Action {
        if k.kind == KeyEventKind::Release {
            return Action::None;
        }
        let ctrl_c = k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL);
        match std::mem::replace(&mut self.modal, Modal::None) {
            Modal::None => {}
            Modal::Details(view) => return self.on_details_key(view, k, ctrl_c, now),
            Modal::Help => return Action::None,
            Modal::ConfirmQuit => {
                return if matches!(k.code, KeyCode::Char('y' | 'Y')) {
                    Action::Quit
                } else {
                    Action::None
                };
            }
            Modal::ConfirmRemove { id, name } => {
                if matches!(k.code, KeyCode::Char('y' | 'Y')) {
                    self.busy.insert(id.clone(), "removing");
                    self.notify(format!("Removing {name}…"), now);
                    return Action::Remove(id);
                }
                return Action::None;
            }
            Modal::Create(form) => return self.on_form_key(form, k, ctrl_c),
            Modal::Secret(form) => return self.on_secret_form_key(form, k, ctrl_c, now),
            Modal::ConfirmRule {
                allow,
                resource,
                seen_from,
                sandbox_id,
                policy,
            } => {
                if matches!(k.code, KeyCode::Char('y' | 'Y')) {
                    let into = if policy.is_empty() {
                        seen_from
                    } else {
                        policy.clone()
                    };
                    self.notify(format!("Saving a rule for {resource} in {into}…"), now);
                    return Action::AddRules {
                        decision: if allow {
                            Decision::Allow
                        } else {
                            Decision::Deny
                        },
                        resources: vec![resource],
                        sandbox: if policy.is_empty() {
                            sandbox_id
                        } else {
                            String::new()
                        },
                        policy,
                    };
                }
                return Action::None;
            }
            Modal::NewPolicy(form) => return self.on_policy_form_key(form, k, ctrl_c, now),
            Modal::ConfirmDefault { name, .. } => {
                if matches!(k.code, KeyCode::Char('y' | 'Y')) {
                    self.notify(format!("Making {name} the default…"), now);
                    return Action::UsePolicy {
                        name,
                        sandbox: String::new(),
                    };
                }
                return Action::None;
            }
            Modal::ConfirmDeletePolicy(name) => {
                if matches!(k.code, KeyCode::Char('y' | 'Y')) {
                    self.notify(format!("Deleting {name}…"), now);
                    return Action::DeletePolicy(name);
                }
                return Action::None;
            }
            Modal::ConfirmRemoveSecret {
                service,
                sandbox,
                label,
            } => {
                if matches!(k.code, KeyCode::Char('y' | 'Y')) {
                    self.notify(format!("Removing the {service} secret for {label}…"), now);
                    return Action::RemoveSecret { service, sandbox };
                }
                return Action::None;
            }
            Modal::Rule(form) => return self.on_rule_form_key(form, k, ctrl_c, now),
            Modal::ConfirmRemoveRule { id, summary } => {
                if matches!(k.code, KeyCode::Char('y' | 'Y')) {
                    self.notify(format!("Removing rule {summary}…"), now);
                    return Action::RemoveRule(id);
                }
                return Action::None;
            }
        }
        if self.filtering && !ctrl_c {
            return self.on_filter_key(k, now);
        }
        if ctrl_c || k.code == KeyCode::Char('q') {
            self.modal = Modal::ConfirmQuit;
            return Action::None;
        }
        // A row that went away (removed, aged out) takes its view with it.
        self.drilled &= self.has_selection();
        match k.code {
            KeyCode::Tab | KeyCode::BackTab => {
                self.panel = self.panel.next(k.code == KeyCode::Tab);
                self.drilled = false;
                self.filtering = false;
                self.refilter();
                Action::None
            }
            // Esc backs out one level: the open row, then the filter, then
            // the open policy.
            KeyCode::Esc => {
                if self.drilled {
                    self.drilled = false;
                } else if !self.filter().is_empty() {
                    self.filters[self.panel.index()].clear();
                    self.refilter();
                } else if self.panel == Panel::Policy
                    && let Some(open) = self.policy_open.take()
                {
                    self.policy_pick = Some(open);
                    self.rule_pick = None;
                }
                Action::None
            }
            KeyCode::Char('/') if !self.drilled => {
                self.filtering = true;
                Action::None
            }
            // Drilled in, the row stays put: moving would change what the
            // keys act on behind the user's back.
            KeyCode::Up
            | KeyCode::Down
            | KeyCode::Home
            | KeyCode::End
            | KeyCode::Char('j' | 'k')
                if self.drilled =>
            {
                Action::None
            }
            KeyCode::Enter
                if !self.drilled && self.panel == Panel::Policy && self.policy_open.is_none() =>
            {
                if let Some(p) = self.picked_policy() {
                    self.policy_open = Some(p.name.clone());
                    self.filters[self.panel.index()].clear();
                    self.rule_pick = None;
                }
                Action::None
            }
            KeyCode::Enter if !self.drilled && self.panel != Panel::Sandboxes => {
                self.drilled = self.has_selection();
                Action::None
            }
            KeyCode::Char('?') => {
                self.modal = Modal::Help;
                Action::None
            }
            _ => self.on_panel_key(k.code, now),
        }
    }

    fn on_sandbox_key(&mut self, code: KeyCode, now: Instant) -> Action {
        let rows = self.sandbox_rows();
        if let Some(i) = step(code, self.sandbox_row(), rows.len()) {
            self.selected = rows[i].0;
            return Action::None;
        }
        match code {
            KeyCode::Char('c') => {
                let mut form = CreateForm::new(self.cwd.clone());
                form.policies
                    .extend(self.policies().iter().map(|p| p.name.clone()));
                form.default_policy = self
                    .default_policy()
                    .map(|p| p.name.clone())
                    .unwrap_or_default();
                self.modal = Modal::Create(form);
            }
            KeyCode::Enter => {
                if let Some(s) = self.selected() {
                    self.modal = Modal::Details(DetailsView {
                        id: s.id.clone(),
                        name: s.name.clone(),
                        port_pick: None,
                        scroll: 0,
                        sub: DetailsSub::None,
                    });
                }
            }
            KeyCode::Char('a' | 'x' | 's' | 'r') => {
                if let Some(s) = self.selected().cloned() {
                    return self.on_sandbox_action(&s, code, now);
                }
            }
            _ => {}
        }
        Action::None
    }

    /// `a` attach, `x` shell, `s` start/stop, `r` remove: from the list
    /// or from inside the sandbox's details.
    fn on_sandbox_action(&mut self, s: &Sandbox, code: KeyCode, now: Instant) -> Action {
        if let Some(what) = self.busy.get(&s.id) {
            self.notify(format!("{} is {what}", s.name), now);
            return Action::None;
        }
        match code {
            KeyCode::Char('a') => Action::Attach(s.id.clone()),
            KeyCode::Char('x') => Action::Shell(s.id.clone()),
            KeyCode::Char('r') => {
                self.modal = Modal::ConfirmRemove {
                    id: s.id.clone(),
                    name: s.name.clone(),
                };
                Action::None
            }
            KeyCode::Char('s') => self.toggle(s, now),
            _ => Action::None,
        }
    }

    /// Whether the current tab has a row selected to drill into.
    fn has_selection(&self) -> bool {
        match self.panel {
            Panel::Sandboxes => self.selected().is_some(),
            Panel::Network => self.log_selected().is_some(),
            Panel::Activity => self.activity_selected().is_some(),
            Panel::Policy if self.policy_open.is_some() => self.rule_selected().is_some(),
            Panel::Policy => self.policy_selected().is_some(),
            Panel::Secrets => self.secret_selected().is_some(),
        }
    }

    /// Keys while the details view is open. It stays open after a port
    /// action; Esc (or `i`) closes it.
    fn on_details_key(
        &mut self,
        mut v: DetailsView,
        k: KeyEvent,
        ctrl_c: bool,
        now: Instant,
    ) -> Action {
        let mut action = Action::None;
        match std::mem::replace(&mut v.sub, DetailsSub::None) {
            DetailsSub::Publish(mut spec) => match k.code {
                _ if ctrl_c => {}
                KeyCode::Esc => {}
                KeyCode::Enter => {
                    let spec = spec.trim().to_owned();
                    if spec.is_empty() {
                        v.sub = DetailsSub::Publish(spec);
                    } else {
                        self.notify(format!("Publishing {spec} on {}…", v.name), now);
                        action = Action::PublishPort {
                            id: v.id.clone(),
                            spec,
                        };
                    }
                }
                KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    v.sub = DetailsSub::Publish(String::new());
                }
                KeyCode::Backspace => {
                    spec.pop();
                    v.sub = DetailsSub::Publish(spec);
                }
                KeyCode::Char(c) if !c.is_control() => {
                    spec.push(c);
                    v.sub = DetailsSub::Publish(spec);
                }
                _ => v.sub = DetailsSub::Publish(spec),
            },
            DetailsSub::ConfirmUnpublish { spec, .. } => {
                if matches!(k.code, KeyCode::Char('y' | 'Y')) {
                    self.notify(format!("Unpublishing {spec} on {}…", v.name), now);
                    action = Action::UnpublishPort {
                        id: v.id.clone(),
                        spec,
                    };
                }
            }
            DetailsSub::PickPolicy(mut pick) => {
                let n = pick.names.len().max(1);
                match k.code {
                    _ if ctrl_c => {}
                    KeyCode::Esc => {}
                    KeyCode::Enter if pick.name() == pick.current => {
                        self.notify(format!("{} already uses {}", v.name, pick.current), now);
                    }
                    KeyCode::Enter => {
                        v.sub = DetailsSub::ConfirmPolicy {
                            from: pick.current.clone(),
                            to: pick.name().to_owned(),
                        };
                    }
                    KeyCode::Up | KeyCode::Left | KeyCode::Char('k') => {
                        pick.at = (pick.at + n - 1) % n;
                        v.sub = DetailsSub::PickPolicy(pick);
                    }
                    KeyCode::Down | KeyCode::Right | KeyCode::Char('j') => {
                        pick.at = (pick.at + 1) % n;
                        v.sub = DetailsSub::PickPolicy(pick);
                    }
                    _ => v.sub = DetailsSub::PickPolicy(pick),
                }
            }
            DetailsSub::ConfirmPolicy { to, .. } => {
                if matches!(k.code, KeyCode::Char('y' | 'Y')) {
                    self.notify(format!("Giving {} the {to} policy…", v.name), now);
                    action = Action::UsePolicy {
                        name: to,
                        sandbox: v.id.clone(),
                    };
                }
            }
            // Esc (or ctrl-c) back to the details.
            DetailsSub::Logs(mut view) => {
                let page = usize::from(self.details_height);
                if !ctrl_c && view.on_key(k.code, page) {
                    v.sub = DetailsSub::Logs(view);
                }
            }
            DetailsSub::None => match k.code {
                _ if ctrl_c => {
                    self.modal = Modal::ConfirmQuit;
                    return Action::None;
                }
                KeyCode::Esc => {
                    self.details = None;
                    return Action::None;
                }
                KeyCode::Char(c @ ('a' | 'x' | 's' | 'r')) => {
                    // The sandbox opened, by id, never the list selection.
                    let Some(s) = self.sandboxes.iter().find(|s| s.id == v.id).cloned() else {
                        self.notify(format!("{} is gone", v.name), now);
                        return Action::None;
                    };
                    let action = self.on_sandbox_action(&s, KeyCode::Char(c), now);
                    if c == 'r' {
                        // The remove confirm replaces the details; after
                        // a removal there is nothing to come back to.
                        self.details = None;
                        return action;
                    }
                    self.modal = Modal::Details(v);
                    return action;
                }
                KeyCode::Char('q') => {
                    self.modal = Modal::ConfirmQuit;
                    return Action::None;
                }
                KeyCode::Char('p') => v.sub = DetailsSub::Publish(String::new()),
                KeyCode::Char('L') => v.sub = DetailsSub::Logs(Default::default()),
                // What it ran: the Activity tab, filtered to it.
                KeyCode::Char('A') => {
                    self.panel = Panel::Activity;
                    self.drilled = false;
                    self.filters[Panel::Activity.index()].clone_from(&v.name);
                    self.activity_pick = None;
                    return Action::None;
                }
                KeyCode::Char('P') => {
                    let names: Vec<String> =
                        self.policies().iter().map(|p| p.name.clone()).collect();
                    if names.is_empty() {
                        self.notify("Reading the policies…", now);
                    } else {
                        let current = self
                            .sandboxes
                            .iter()
                            .find(|s| s.id == v.id)
                            .map(|s| s.policy.clone())
                            .unwrap_or_default();
                        let at = names.iter().position(|n| *n == current).unwrap_or(0);
                        v.sub = DetailsSub::PickPolicy(PolicyPick { current, names, at });
                    }
                }
                KeyCode::PageDown => {
                    let most = self
                        .details_lines(&v.id)
                        .saturating_sub(self.details_height);
                    v.scroll = v.scroll.saturating_add(10).min(most);
                }
                KeyCode::PageUp => v.scroll = v.scroll.saturating_sub(10),
                KeyCode::Char('u') => {
                    let ports = self.ports_of(&v.id);
                    let picked = v
                        .port_pick
                        .as_ref()
                        .and_then(|k| ports.iter().find(|p| &port_key(p) == k));
                    match picked {
                        Some(p) => {
                            let (spec, gone) = unpublish_spec(ports, p);
                            v.sub = DetailsSub::ConfirmUnpublish { spec, ports: gone };
                        }
                        None => self.notify("Select a port first (↑↓)", now),
                    }
                }
                code => {
                    let ports = self.ports_of(&v.id);
                    let at = v
                        .port_pick
                        .as_ref()
                        .and_then(|k| ports.iter().position(|p| &port_key(p) == k));
                    if let Some(i) = step(code, at, ports.len()) {
                        v.port_pick = ports.get(i).map(port_key);
                    }
                }
            },
        }
        self.modal = Modal::Details(v);
        action
    }

    /// `s`: stop what runs, start what does not.
    fn toggle(&mut self, s: &Sandbox, now: Instant) -> Action {
        match State::try_from(s.state).unwrap_or(State::Unspecified) {
            State::Running => {
                self.busy.insert(s.id.clone(), "stopping");
                self.notify(format!("Stopping {}…", s.name), now);
                Action::Stop(s.id.clone())
            }
            State::Starting | State::Stopping => {
                self.notify(format!("{} is busy", s.name), now);
                Action::None
            }
            _ => {
                self.busy.insert(s.id.clone(), "starting");
                self.notify(format!("Starting {}…", s.name), now);
                Action::Start(s.id.clone())
            }
        }
    }

    fn on_network_key(&mut self, code: KeyCode, now: Instant) -> Action {
        let rows = self.log_rows();
        if let Some(i) = step(code, self.log_selected(), rows.len()) {
            self.log_pick = rows.get(i).map(|e| log_key(e));
            return Action::None;
        }
        let KeyCode::Char(c @ ('a' | 'b')) = code else {
            return Action::None;
        };
        let Some(e) = self.log_selected().and_then(|i| rows.get(i)) else {
            self.notify("Select a connection first (↑↓)", now);
            return Action::None;
        };
        // What is shown in the confirm is exactly what gets saved: the
        // target is fixed now, not looked up again when the user says yes.
        let Some(sandbox) = self.sandboxes.iter().find(|s| s.id == e.sandbox_id) else {
            self.fail(
                format!("{} is gone; no rule made", log_sandbox_label(e)),
                now,
            );
            return Action::None;
        };
        // Into its policy when that is custom; a built-in is read-only, so
        // the rule is the sandbox's own.
        let policy = self
            .named(&sandbox.policy)
            .filter(|p| !p.builtin)
            .map(|p| p.name.clone())
            .unwrap_or_default();
        match rule_target(e) {
            Some(resource) => {
                self.modal = Modal::ConfirmRule {
                    allow: c == 'a',
                    resource,
                    seen_from: sandbox.name.clone(),
                    sandbox_id: sandbox.id.clone(),
                    policy,
                };
            }
            None => self.fail(
                format!(
                    "{} is not a plain host name or address; no rule made",
                    target(e)
                ),
                now,
            ),
        }
        Action::None
    }

    fn on_policy_key(&mut self, code: KeyCode, now: Instant) -> Action {
        if self.policy_open.is_some() {
            return self.on_rules_key(code, now);
        }
        let rows = self.policy_rows();
        if let Some(i) = step(code, self.policy_selected(), rows.len()) {
            self.policy_pick = rows.get(i).map(|p| p.name.clone());
            return Action::None;
        }
        let picked = self.picked_policy().cloned();
        match (code, picked) {
            (KeyCode::Char('n'), p) => {
                if self.policy.is_none() {
                    self.fail("Reading the policies…", now);
                    return Action::None;
                }
                let froms: Vec<String> = self.policies().iter().map(|p| p.name.clone()).collect();
                // Copy what is selected, else the default, else the first.
                let from = p
                    .map(|p| p.name)
                    .or_else(|| self.default_policy().map(|d| d.name.clone()))
                    .and_then(|n| froms.iter().position(|f| *f == n))
                    .unwrap_or(0);
                self.modal = Modal::NewPolicy(PolicyForm {
                    name: String::new(),
                    froms,
                    from,
                });
            }
            (KeyCode::Char('d'), Some(p)) if p.default => {
                self.notify(format!("{} is already the default", p.name), now);
            }
            (KeyCode::Char('d'), Some(p)) => {
                self.modal = Modal::ConfirmDefault {
                    name: p.name,
                    previous: self
                        .default_policy()
                        .map(|d| d.name.clone())
                        .unwrap_or_default(),
                };
            }
            (KeyCode::Char('r'), Some(p)) => {
                if p.builtin {
                    self.fail(format!("{} is built-in; it cannot be deleted", p.name), now);
                } else if p.default {
                    self.fail(
                        format!(
                            "{} is the default; make another the default first (d)",
                            p.name
                        ),
                        now,
                    );
                } else if !p.sandboxes.is_empty() {
                    self.fail(
                        format!(
                            "{} is used by {}; give them another policy first (P in their details)",
                            p.name,
                            p.sandboxes.join(", ")
                        ),
                        now,
                    );
                } else {
                    self.modal = Modal::ConfirmDeletePolicy(p.name);
                }
            }
            (KeyCode::Char('d' | 'r'), None) => self.notify("Select a policy first (↑↓)", now),
            (KeyCode::Char('a' | 'b'), _) => {
                self.notify("Open a policy first (enter)", now);
            }
            _ => {}
        }
        Action::None
    }

    /// Keys on the open policy's rules, or on one rule opened from them.
    fn on_rules_key(&mut self, code: KeyCode, now: Instant) -> Action {
        if let Some(i) = step(code, self.rule_selected(), self.rules().len()) {
            self.rule_pick = self.rules().get(i).map(|r| r.id.clone());
            return Action::None;
        }
        let Some(open) = self.opened_policy().cloned() else {
            return Action::None;
        };
        let read_only = || {
            format!(
                "{} is built-in and read-only; esc, then n to copy it",
                open.name
            )
        };
        match code {
            KeyCode::Char(c @ ('a' | 'b')) => {
                if open.builtin {
                    self.fail(read_only(), now);
                } else {
                    self.modal = Modal::Rule(RuleForm {
                        allow: c == 'a',
                        resources: String::new(),
                        policy: open.name,
                    });
                }
            }
            KeyCode::Char('r') => match self.picked_rule() {
                // A sandbox's own rule can go even under a built-in.
                Some(r) if open.builtin && r.sandbox_id.is_empty() => self.fail(read_only(), now),
                Some(r) => {
                    self.modal = Modal::ConfirmRemoveRule {
                        id: r.id.clone(),
                        summary: rule_summary(r),
                    };
                }
                None => self.notify("Select a rule first (↑↓)", now),
            },
            _ => {}
        }
        Action::None
    }

    fn on_rule_form_key(
        &mut self,
        mut f: RuleForm,
        k: KeyEvent,
        ctrl_c: bool,
        now: Instant,
    ) -> Action {
        if ctrl_c || k.code == KeyCode::Esc {
            return Action::None;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match k.code {
            KeyCode::Enter => {
                let resources = split_list(&f.resources);
                if !resources.is_empty() {
                    let kind = if f.allow { "allow" } else { "deny" };
                    self.notify(
                        format!("Saving {kind} {} in {}…", resources.join(", "), f.policy),
                        now,
                    );
                    return Action::AddRules {
                        decision: if f.allow {
                            Decision::Allow
                        } else {
                            Decision::Deny
                        },
                        resources,
                        sandbox: String::new(),
                        policy: f.policy,
                    };
                }
            }
            KeyCode::Backspace => {
                f.resources.pop();
            }
            KeyCode::Char('u') if ctrl => f.resources.clear(),
            KeyCode::Char(c) if !ctrl && !c.is_control() => f.resources.push(c),
            _ => {}
        }
        self.modal = Modal::Rule(f);
        Action::None
    }

    fn on_policy_form_key(
        &mut self,
        mut f: PolicyForm,
        k: KeyEvent,
        ctrl_c: bool,
        now: Instant,
    ) -> Action {
        if ctrl_c || k.code == KeyCode::Esc {
            return Action::None;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let n = f.froms.len().max(1);
        match k.code {
            KeyCode::Enter => {
                let name = f.name.trim().to_owned();
                match sbx_policy::validate_name(&name) {
                    Ok(()) if !f.from().is_empty() => {
                        self.notify(format!("Creating {name} from {}…", f.from()), now);
                        // Selected on the list once the daemon has it.
                        self.policy_pick = Some(name.clone());
                        return Action::CreatePolicy {
                            name,
                            from: f.from().to_owned(),
                        };
                    }
                    Ok(()) => self.fail("Nothing to copy from", now),
                    Err(e) => self.fail(format!("{e}"), now),
                }
            }
            KeyCode::Left => f.from = (f.from + n - 1) % n,
            KeyCode::Right | KeyCode::Tab => f.from = (f.from + 1) % n,
            KeyCode::Backspace => {
                f.name.pop();
            }
            KeyCode::Char('u') if ctrl => f.name.clear(),
            KeyCode::Char(c) if !ctrl && !c.is_control() => f.name.push(c),
            _ => {}
        }
        self.modal = Modal::NewPolicy(f);
        Action::None
    }

    fn on_secrets_key(&mut self, code: KeyCode, now: Instant) -> Action {
        let rows = self.secret_rows();
        if let Some(i) = step(code, self.secret_selected(), rows.len()) {
            self.secret_pick = rows.get(i).map(|s| secret_key(s));
            return Action::None;
        }
        match code {
            KeyCode::Char('n') => {
                if self.services.is_empty() {
                    self.fail("No services known yet; is the daemon running?", now);
                } else {
                    self.modal = Modal::Secret(self.secret_form(None));
                }
            }
            // `e` (k9s: edit) replaces the selected secret's value.
            KeyCode::Char('e') => {
                if let Some(s) = self.picked_secret().cloned() {
                    self.modal = Modal::Secret(self.secret_form(Some(&s)));
                }
            }
            KeyCode::Char('r') => {
                if let Some(s) = self.picked_secret() {
                    self.modal = Modal::ConfirmRemoveSecret {
                        service: s.service.clone(),
                        sandbox: s.sandbox_id.clone(),
                        label: scope_label(s),
                    };
                }
            }
            _ => {}
        }
        Action::None
    }

    fn on_secret_form_key(
        &mut self,
        mut f: SecretForm,
        k: KeyEvent,
        ctrl_c: bool,
        now: Instant,
    ) -> Action {
        if ctrl_c || k.code == KeyCode::Esc {
            return Action::None;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let cycle = |i: usize, n: usize, forward: bool| {
            if n == 0 {
                0
            } else if forward {
                (i + 1) % n
            } else {
                (i + n - 1) % n
            }
        };
        match (k.code, f.field) {
            (KeyCode::Enter, _) => {
                let custom = f.is_custom();
                if custom && f.env.trim().is_empty() {
                    f.field = SecretField::Env;
                } else if custom && split_list(&f.hosts).is_empty() {
                    f.field = SecretField::Hosts;
                } else if f.value.is_empty() {
                    f.field = SecretField::Value;
                } else if f.service().is_empty() || f.scopes.get(f.scope).is_none() {
                    self.fail("Choose a service and who it is for", now);
                } else {
                    let service = f.stored_name();
                    let (sandbox, label) = f.scope();
                    let (sandbox, label) = (sandbox.to_owned(), label.to_owned());
                    let replace = f.editing.as_ref() == Some(&(service.clone(), sandbox.clone()));
                    self.notify(format!("Storing the {service} secret for {label}…"), now);
                    return if custom {
                        Action::SetCustomSecret {
                            env: f.env.trim().to_owned(),
                            hosts: split_list(&f.hosts),
                            headers: split_list(&f.headers),
                            sandbox,
                            value: f.value,
                            replace,
                        }
                    } else {
                        Action::SetSecret {
                            service,
                            sandbox,
                            value: f.value,
                            replace,
                        }
                    };
                }
            }
            (KeyCode::Tab | KeyCode::Down, _) => f.step(true),
            (KeyCode::BackTab | KeyCode::Up, _) => f.step(false),
            (KeyCode::Left | KeyCode::Right, SecretField::Service) => {
                f.service = cycle(f.service, f.services.len(), k.code == KeyCode::Right);
            }
            (KeyCode::Left | KeyCode::Right, SecretField::Scope) => {
                f.scope = cycle(f.scope, f.scopes.len(), k.code == KeyCode::Right);
            }
            (KeyCode::Backspace, SecretField::Value) => {
                f.value.0.pop();
            }
            (KeyCode::Char('u'), SecretField::Value) if ctrl => f.value = SecretValue::default(),
            (KeyCode::Char(c), SecretField::Value) if !ctrl && !c.is_control() => f.value.0.push(c),
            (KeyCode::Backspace, _) => {
                if let Some(t) = f.text_mut() {
                    t.pop();
                }
            }
            (KeyCode::Char('u'), _) if ctrl => {
                if let Some(t) = f.text_mut() {
                    t.clear();
                }
            }
            (KeyCode::Char(c), _) if !ctrl && !c.is_control() => {
                if let Some(t) = f.text_mut() {
                    t.push(c);
                }
            }
            _ => {}
        }
        self.modal = Modal::Secret(f);
        Action::None
    }

    fn on_form_key(&mut self, mut f: CreateForm, k: KeyEvent, ctrl_c: bool) -> Action {
        if ctrl_c || k.code == KeyCode::Esc {
            return Action::None;
        }
        match (k.code, f.field) {
            (KeyCode::Enter, _) => {
                if f.workspace.trim().is_empty() {
                    f.field = Field::Workspace;
                } else {
                    return Action::Create(f.run_args());
                }
            }
            (KeyCode::Tab | KeyCode::Down, _) => f.field = f.field.step(true),
            (KeyCode::BackTab | KeyCode::Up, _) => f.field = f.field.step(false),
            (KeyCode::Left, Field::Template) => {
                f.template = (f.template + TEMPLATES.len() - 1) % TEMPLATES.len();
            }
            (KeyCode::Right | KeyCode::Char(' '), Field::Template) => {
                f.template = (f.template + 1) % TEMPLATES.len();
            }
            (KeyCode::Left, Field::Policy) => {
                let n = f.policies.len().max(1);
                f.policy = (f.policy + n - 1) % n;
            }
            (KeyCode::Right | KeyCode::Char(' '), Field::Policy) => {
                f.policy = (f.policy + 1) % f.policies.len().max(1);
            }
            (KeyCode::Left | KeyCode::Right | KeyCode::Char(' '), Field::Clone) => {
                f.clone = !f.clone;
            }
            (KeyCode::Backspace, Field::Workspace) => {
                f.workspace.pop();
            }
            (KeyCode::Backspace, Field::Name) => {
                f.name.pop();
            }
            (KeyCode::Char(c), Field::Workspace) if !c.is_control() => f.workspace.push(c),
            (KeyCode::Char(c), Field::Name) if !c.is_control() => f.name.push(c),
            _ => {}
        }
        self.modal = Modal::Create(f);
        Action::None
    }
}

/// "r7: allow api.example.com for web": a rule as the confirm shows it.
pub fn rule_summary(r: &PolicyRule) -> String {
    let kind = if r.decision == i32::from(Decision::Deny) {
        "deny"
    } else {
        "allow"
    };
    format!("{}: {kind} {} for {}", r.id, r.resource, rule_scope(r))
}

/// The policy a rule belongs to, or the sandbox it is limited to.
pub fn rule_scope(r: &PolicyRule) -> String {
    if r.sandbox_id.is_empty() {
        if r.policy.is_empty() {
            GLOBAL_SCOPE.into()
        } else {
            format!("policy {}", r.policy)
        }
    } else if r.sandbox_name.is_empty() {
        r.sandbox_id.clone()
    } else {
        r.sandbox_name.clone()
    }
}

/// [`GLOBAL_SCOPE`], or the sandbox a secret is stored for.
pub fn scope_label(s: &StoredSecret) -> String {
    if s.sandbox_id.is_empty() {
        GLOBAL_SCOPE.into()
    } else {
        s.sandbox_name.clone()
    }
}

/// Adds a live event (or aggregate) for the same row to `row`'s totals.
fn accumulate(row: &mut LogEntry, e: LogEntry) {
    row.count = row.count.saturating_add(e.count);
    row.bytes_up = row.bytes_up.saturating_add(e.bytes_up);
    row.bytes_down = row.bytes_down.saturating_add(e.bytes_down);
    row.duration_ms = row.duration_ms.saturating_add(e.duration_ms);
    row.first_seen_ms = row.first_seen_ms.min(e.first_seen_ms);
    row.last_seen_ms = row.last_seen_ms.max(e.last_seen_ms);
    if !e.sni.is_empty() {
        row.sni = e.sni;
    }
    if !e.rule.is_empty() {
        row.rule = e.rule;
    }
    if !e.sandbox_name.is_empty() {
        row.sandbox_name = e.sandbox_name;
    }
    for s in e.secrets {
        if !row.secrets.contains(&s) {
            row.secrets.push(s);
        }
    }
}

/// The spec that unpublishes exactly `p`, and every port it takes away.
/// A fixed host port, or the one the OS gave, names `p` alone; an
/// OS-picked port that is not bound now can only be named by its address
/// and sandbox port, which takes the others published that way too.
pub fn unpublish_spec(ports: &[PublishedPort], p: &PublishedPort) -> (String, Vec<String>) {
    let host = if p.host_port != 0 {
        p.host_port
    } else {
        p.bound_port
    };
    if host != 0 {
        return (
            format!("{}:{host}:{}", p.host_ip, p.sandbox_port),
            vec![port_display(p)],
        );
    }
    let gone = ports
        .iter()
        .filter(|o| o.host_ip == p.host_ip && o.sandbox_port == p.sandbox_port)
        .map(port_display)
        .collect();
    (format!("{}::{}", p.host_ip, p.sandbox_port), gone)
}

/// ↑↓ / jk / Home / End over `n` rows from `at`: the row to select, or
/// `None` when `code` is not a move. Nothing selected yet starts at the top.
/// What identifies a row of the Activity tab across updates.
type ActivityKey = (String, String, u64, bool);

fn activity_key(i: &crate::activity::Item) -> ActivityKey {
    match i {
        crate::activity::Item::Run(r) => (r.sandbox.clone(), r.boot_id.clone(), r.seq, false),
        crate::activity::Item::Lost {
            sandbox,
            unix_nanos,
            ..
        } => (
            sandbox.clone(),
            String::new(),
            u64::try_from(*unix_nanos).unwrap_or_default(),
            true,
        ),
    }
}

fn step(code: KeyCode, at: Option<usize>, n: usize) -> Option<usize> {
    if n == 0 {
        return None;
    }
    let last = n - 1;
    Some(match (code, at) {
        (KeyCode::Up | KeyCode::Char('k') | KeyCode::Down | KeyCode::Char('j'), None)
        | (KeyCode::Home, _) => 0,
        (KeyCode::Up | KeyCode::Char('k'), Some(i)) => i.saturating_sub(1),
        (KeyCode::Down | KeyCode::Char('j'), Some(i)) => (i + 1).min(last),
        (KeyCode::End, _) => last,
        _ => return None,
    })
}

/// The one literal destination a dashboard rule may name: the TLS name if
/// the guest sent one, else the host or address it reached, normalised.
/// `None` for anything that is not a plain host name or IP address. These
/// strings come from the guest, and a rule resource can be a pattern
/// (`*.x`, `**`, a CIDR) or a list, so nothing else may pass.
/// The sandbox a log row came from, by name when it is known.
fn log_sandbox_label(e: &LogEntry) -> &str {
    if e.sandbox_name.is_empty() {
        &e.sandbox_id
    } else {
        &e.sandbox_name
    }
}

pub fn rule_target(e: &LogEntry) -> Option<String> {
    use sbx_policy::Destination;
    use std::net::IpAddr;
    let raw = if e.sni.is_empty() { &e.host } else { &e.sni };
    match Destination::parse(raw).ok()? {
        Destination::Host(h) => Some(h),
        Destination::Ip(IpAddr::V4(ip)) => Some(ip.to_string()),
        Destination::Ip(IpAddr::V6(ip)) => Some(format!("{ip}/128")),
    }
}

/// What a log row's allow/block applies to: the TLS name when the guest
/// sent one (it dialled an IP for it), else the host it looked up or dialled.
pub fn target(e: &LogEntry) -> String {
    if e.sni.is_empty() {
        e.host.clone()
    } else {
        e.sni.clone()
    }
}

/// Busy share between two samples, 0–100. `None` when no time passed or a
/// counter went back.
fn cpu_pct(before: &GuestStats, now: &GuestStats) -> Option<f64> {
    let total = now.cpu_total_ticks.checked_sub(before.cpu_total_ticks)?;
    let busy = now.cpu_busy_ticks.checked_sub(before.cpu_busy_ticks)?;
    if total == 0 {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    Some((busy as f64 / total as f64 * 100.0).clamp(0.0, 100.0))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn sb(id: &str, name: &str, state: State) -> Sandbox {
        Sandbox {
            id: id.into(),
            name: name.into(),
            state: state.into(),
            ..Default::default()
        }
    }

    fn app_with(list: Vec<Sandbox>) -> App {
        let mut a = App::new("/work".into());
        a.set_sandboxes(list);
        a
    }

    fn stats(busy: u64, total: u64) -> GuestStats {
        GuestStats {
            cpu_busy_ticks: busy,
            cpu_total_ticks: total,
            mem_total_bytes: 1000,
            mem_available_bytes: 400,
        }
    }

    #[test]
    fn s_starts_a_stopped_sandbox_and_stops_a_running_one() {
        let now = Instant::now();
        let mut a = app_with(vec![
            sb("1", "a", State::Stopped),
            sb("2", "b", State::Running),
        ]);
        assert_eq!(
            a.on_key(key(KeyCode::Char('s')), now),
            Action::Start("1".into())
        );
        assert_eq!(a.busy.get("1"), Some(&"starting"));
        // A second press while it starts does nothing.
        assert_eq!(a.on_key(key(KeyCode::Char('s')), now), Action::None);
        a.on_key(key(KeyCode::Down), now);
        assert_eq!(
            a.on_key(key(KeyCode::Char('s')), now),
            Action::Stop("2".into())
        );
    }

    #[test]
    fn remove_and_quit_need_a_yes() {
        let now = Instant::now();
        let mut a = app_with(vec![sb("1", "a", State::Running)]);
        assert_eq!(a.on_key(key(KeyCode::Char('r')), now), Action::None);
        assert!(matches!(a.modal, Modal::ConfirmRemove { .. }));
        assert_eq!(a.on_key(key(KeyCode::Char('n')), now), Action::None);
        assert_eq!(a.modal, Modal::None);
        a.on_key(key(KeyCode::Char('r')), now);
        assert_eq!(
            a.on_key(key(KeyCode::Char('y')), now),
            Action::Remove("1".into())
        );

        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(a.on_key(ctrl_c, now), Action::None);
        assert_eq!(a.modal, Modal::ConfirmQuit);
        assert_eq!(a.on_key(key(KeyCode::Esc), now), Action::None);
        a.on_key(key(KeyCode::Char('q')), now);
        assert_eq!(a.on_key(key(KeyCode::Char('y')), now), Action::Quit);
    }

    #[test]
    fn a_attaches_and_x_opens_a_shell() {
        let now = Instant::now();
        let mut a = app_with(vec![sb("1", "a", State::Stopped)]);
        assert_eq!(
            a.on_key(key(KeyCode::Char('a')), now),
            Action::Attach("1".into())
        );
        assert_eq!(
            a.on_key(key(KeyCode::Char('x')), now),
            Action::Shell("1".into())
        );
        let mut empty = app_with(vec![]);
        assert_eq!(empty.on_key(key(KeyCode::Char('a')), now), Action::None);
        assert_eq!(empty.on_key(key(KeyCode::Enter), now), Action::None);
        assert_eq!(empty.modal, Modal::None);
    }

    #[test]
    fn selection_moves_a_row_at_a_time_and_survives_a_shrinking_list() {
        let now = Instant::now();
        let list: Vec<_> = (0..5)
            .map(|i| sb(&i.to_string(), &format!("s{i}"), State::Stopped))
            .collect();
        let mut a = app_with(list.clone());
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Char('j')), now);
        assert_eq!(a.selected, 2);
        a.on_key(key(KeyCode::End), now);
        a.on_key(key(KeyCode::Down), now);
        assert_eq!(a.selected, 4, "no row below");
        a.on_key(key(KeyCode::Up), now);
        assert_eq!(a.selected, 3);
        a.on_key(key(KeyCode::Home), now);
        assert_eq!(a.selected, 0);
        a.selected = 2;

        // The selected sandbox stays selected when others come and go...
        a.set_sandboxes(list[2..].to_vec());
        assert_eq!(a.selected().unwrap().id, "2");
        // ...and the selection clamps when it is gone.
        a.selected = 2;
        a.set_sandboxes(list[..1].to_vec());
        assert_eq!(a.selected, 0);
        a.set_sandboxes(vec![]);
        assert_eq!(a.selected, 0);
        assert!(a.selected().is_none());
    }

    #[test]
    fn tab_switches_panel_and_help_closes_on_any_key() {
        let now = Instant::now();
        let mut a = app_with(vec![]);
        a.on_key(key(KeyCode::Tab), now);
        assert_eq!(a.panel, Panel::Network);
        a.on_key(key(KeyCode::Char('?')), now);
        assert_eq!(a.modal, Modal::Help);
        a.on_key(key(KeyCode::Char('z')), now);
        assert_eq!(a.modal, Modal::None);
        assert_eq!(a.panel, Panel::Network);
    }

    #[test]
    fn create_form_builds_run_arguments() {
        let now = Instant::now();
        let mut a = app_with(vec![]);
        a.set_policies(snapshot());
        a.on_key(key(KeyCode::Char('c')), now);
        let Modal::Create(f) = &a.modal else {
            panic!("{:?}", a.modal)
        };
        assert_eq!(f.default_policy, "balanced");
        assert_eq!(f.policy(), "", "the default unless one is chosen");
        a.on_key(key(KeyCode::Right), now); // codex
        a.on_key(key(KeyCode::Tab), now); // workspace
        for _ in 0.."/work".len() {
            a.on_key(key(KeyCode::Backspace), now);
        }
        assert_eq!(
            a.on_key(key(KeyCode::Enter), now),
            Action::None,
            "empty workspace"
        );
        for c in "/src/app".chars() {
            a.on_key(key(KeyCode::Char(c)), now);
        }
        a.on_key(key(KeyCode::Tab), now); // name
        for c in "web".chars() {
            a.on_key(key(KeyCode::Char(c)), now);
        }
        a.on_key(key(KeyCode::Tab), now); // policy
        a.on_key(key(KeyCode::Left), now); // mine, the last
        a.on_key(key(KeyCode::Tab), now); // clone
        a.on_key(key(KeyCode::Char(' ')), now);
        assert_eq!(
            a.on_key(key(KeyCode::Enter), now),
            Action::Create(
                [
                    "run", "codex", "/src/app", "--name", "web", "--policy", "mine", "--clone",
                ]
                .map(String::from)
                .to_vec()
            )
        );
        assert_eq!(a.modal, Modal::None);

        a.on_key(key(KeyCode::Char('c')), now);
        assert_eq!(a.on_key(key(KeyCode::Esc), now), Action::None);
        assert_eq!(a.modal, Modal::None);
    }

    #[test]
    fn cpu_share_comes_from_the_change_between_samples() {
        let mut a = app_with(vec![]);
        a.set_stats(vec![("1".into(), stats(100, 1000))]);
        assert_eq!(a.usage["1"].cpu_pct, None, "one sample is not enough");
        assert_eq!(a.usage["1"].mem_used, 600);
        a.set_stats(vec![("1".into(), stats(150, 1200))]);
        assert_eq!(a.usage["1"].cpu_pct, Some(25.0));
        // No time passed.
        a.set_stats(vec![("1".into(), stats(150, 1200))]);
        assert_eq!(a.usage["1"].cpu_pct, None);
        // The guest rebooted: counters went back.
        a.set_stats(vec![("1".into(), stats(10, 50))]);
        assert_eq!(a.usage["1"].cpu_pct, None);
        // A sandbox that stopped reporting is dropped.
        a.set_stats(vec![]);
        assert!(a.usage.is_empty());
    }

    fn entry(host: &str, sni: &str, seen: i64) -> LogEntry {
        LogEntry {
            sandbox_id: "1".into(),
            sandbox_name: "web".into(),
            host: host.into(),
            sni: sni.into(),
            port: 443,
            count: 1,
            first_seen_ms: seen,
            last_seen_ms: seen,
            ..Default::default()
        }
    }

    /// web (id 1) uses the built-in balanced; api (id 2) the custom mine.
    fn network_app() -> App {
        let mut a = app_with(vec![
            Sandbox {
                policy: "balanced".into(),
                ..sb("1", "web", State::Running)
            },
            Sandbox {
                policy: "mine".into(),
                ..sb("2", "api", State::Running)
            },
        ]);
        a.set_policies(snapshot());
        a.panel = Panel::Network;
        a
    }

    /// A rule of web's own for `host`, as the Network tab saves it.
    fn own_rule(allow: bool, host: &str) -> Action {
        Action::AddRules {
            decision: if allow {
                Decision::Allow
            } else {
                Decision::Deny
            },
            resources: vec![host.into()],
            sandbox: "1".into(),
            policy: String::new(),
        }
    }

    /// Presses `key`, then `y` on the confirm; returns the action and the
    /// confirm that was shown.
    fn confirm_rule(a: &mut App, k: char, now: Instant) -> (Modal, Action) {
        assert_eq!(
            a.on_key(key(KeyCode::Char(k)), now),
            Action::None,
            "asks first"
        );
        let shown = a.modal.clone();
        (shown, a.on_key(key(KeyCode::Char('y')), now))
    }

    #[test]
    fn allow_and_block_take_the_tls_name_and_confirm_first() {
        let now = Instant::now();
        let mut a = network_app();
        a.merge_log(entry("10.0.0.1", "api.example.com", 1));
        a.merge_log(entry("evil.test", "", 5));
        assert_eq!(
            a.on_key(key(KeyCode::Char('b')), now),
            Action::None,
            "nothing selected"
        );
        a.on_key(key(KeyCode::Down), now); // evil.test, the newest
        let (shown, action) = confirm_rule(&mut a, 'b', now);
        assert!(
            matches!(shown, Modal::ConfirmRule { allow: false, ref resource, .. } if resource == "evil.test")
        );
        assert_eq!(action, own_rule(false, "evil.test"));
        a.on_key(key(KeyCode::Down), now);
        let (_, action) = confirm_rule(&mut a, 'a', now);
        assert_eq!(action, own_rule(true, "api.example.com"));
        // No to the confirm saves nothing.
        a.on_key(key(KeyCode::Char('a')), now);
        assert_eq!(a.on_key(key(KeyCode::Char('n')), now), Action::None);
    }

    #[test]
    fn a_host_seen_from_a_custom_policy_goes_into_that_policy() {
        let now = Instant::now();
        let mut a = network_app();
        a.merge_log(LogEntry {
            sandbox_id: "2".into(),
            sandbox_name: "api".into(),
            ..entry("evil.test", "", 1)
        });
        a.on_key(key(KeyCode::Down), now);
        let (shown, action) = confirm_rule(&mut a, 'b', now);
        assert!(matches!(shown, Modal::ConfirmRule { ref policy, .. } if policy == "mine"));
        assert_eq!(
            action,
            Action::AddRules {
                decision: Decision::Deny,
                resources: vec!["evil.test".into()],
                sandbox: String::new(),
                policy: "mine".into(),
            }
        );
        // A sandbox that is gone gets no rule.
        a.set_sandboxes(vec![]);
        a.on_key(key(KeyCode::Char('a')), now);
        assert_eq!(a.modal, Modal::None);
        assert!(a.toast(now).unwrap().error);
    }

    #[test]
    fn rule_syntax_from_the_guest_never_becomes_a_rule() {
        let now = Instant::now();
        // Everything here is guest-supplied text that AddRules would read as
        // a pattern, a network or a list.
        for (host, sni) in [
            ("1.2.3.4", "*.com"),
            ("1.2.3.4", "**"),
            ("1.2.3.4", "**.example.com"),
            ("1.2.3.4", "a.com,b.com"),
            ("1.2.3.4", "a.com b.com"),
            ("1.2.3.4", "example.com:22"),
            ("1.2.3.4", "10.0.0.0/8"),
            ("**", ""),
            ("0.0.0.0/0", ""),
            ("evil.test,github.com", ""),
            ("", ""),
        ] {
            let mut a = network_app();
            a.merge_log(entry(host, sni, 1));
            a.on_key(key(KeyCode::Down), now);
            for k in ['a', 'b'] {
                assert_eq!(a.on_key(key(KeyCode::Char(k)), now), Action::None);
                assert_eq!(a.modal, Modal::None, "{host:?}/{sni:?} offered a rule");
                assert!(a.toast(now).unwrap().error);
            }
        }
    }

    #[test]
    fn rule_targets_are_one_literal_destination() {
        use sbx_policy::{HostPattern, Resource, Target};
        for (host, sni, want) in [
            ("1.2.3.4", "API.Example.com.", "api.example.com"),
            ("evil.test", "", "evil.test"),
            ("10.1.2.3", "", "10.1.2.3"),
            ("2001:db8::1", "", "2001:db8::1/128"),
            ("[2001:db8::1]", "", "2001:db8::1/128"),
        ] {
            let got = rule_target(&entry(host, sni, 1)).unwrap();
            assert_eq!(got, want);
            let r: Resource = got.parse().unwrap();
            assert_eq!(r.port, None);
            assert_eq!(
                r.to_string().trim_end_matches("/32"),
                got.trim_end_matches("/32")
            );
            match r.target {
                Target::Host(HostPattern::Exact(_)) => {}
                Target::Net(n) => assert!(
                    n.to_string().ends_with("/128")
                        || !n.to_string().contains('/')
                        || n.to_string().ends_with("/32"),
                    "{got} is a network: {n}"
                ),
                other => panic!("{got} is not literal: {other:?}"),
            }
        }
    }

    #[test]
    fn the_selection_stays_on_its_host_while_rows_arrive() {
        let now = Instant::now();
        let mut a = network_app();
        a.merge_log(entry("one.test", "", 1));
        a.on_key(key(KeyCode::Down), now);
        // A newer row sorts above the selected one.
        a.merge_log(entry("two.test", "", 2));
        assert_eq!(a.log_selected(), Some(1));
        let (_, action) = confirm_rule(&mut a, 'a', now);
        assert_eq!(action, own_rule(true, "one.test"));

        // The confirm keeps the target it showed, even if the row's TLS
        // name changes before the yes.
        a.on_key(key(KeyCode::Char('a')), now);
        a.merge_log(entry("one.test", "other.test", 3));
        assert_eq!(
            a.on_key(key(KeyCode::Char('y')), now),
            own_rule(true, "one.test")
        );

        // A row that disappears takes the selection with it.
        a.replace_log(vec![entry("two.test", "", 2)]);
        assert_eq!(a.log_selected(), None);
        assert_eq!(a.on_key(key(KeyCode::Char('a')), now), Action::None);
        assert_eq!(a.modal, Modal::None);
    }

    #[test]
    fn live_hits_add_to_the_snapshot_and_a_reconnect_does_not_double_them() {
        let mut a = network_app();
        let mut snap = entry("evil.test", "", 1);
        snap.count = 12;
        a.replace_log(vec![snap.clone()]);
        a.merge_log(entry("evil.test", "", 2));
        assert_eq!(a.log_rows()[0].count, 13);
        assert_eq!(a.log_rows()[0].last_seen_ms, 2);
        assert_eq!(a.log_rows()[0].first_seen_ms, 1);
        // Reconnecting brings the daemon's totals; they replace, not add.
        snap.count = 13;
        a.replace_log(vec![snap]);
        assert_eq!(a.log_rows()[0].count, 13);
        // A different rule or reason is a different row, as in the daemon.
        let mut other = entry("evil.test", "", 3);
        other.reason = "denied by rule".into();
        other.rule_id = "r9".into();
        a.merge_log(other);
        assert_eq!(a.log_rows().len(), 2);
    }

    #[test]
    fn the_log_keeps_the_freshest_rows() {
        let mut a = app_with(vec![]);
        for i in 0..(MAX_LOG + 10) {
            a.merge_log(LogEntry {
                host: format!("h{i}"),
                last_seen_ms: i64::try_from(i).unwrap(),
                ..Default::default()
            });
        }
        let rows = a.log_rows();
        assert_eq!(rows.len(), MAX_LOG);
        assert_eq!(rows[0].host, format!("h{}", MAX_LOG + 9));
        assert!(rows.iter().all(|e| e.host != "h0"));
    }

    fn secrets_app() -> App {
        let mut a = app_with(vec![
            sb("1", "web", State::Running),
            sb("2", "api", State::Stopped),
        ]);
        a.set_secrets(ListSecretsResponse {
            secrets: vec![StoredSecret {
                sandbox_id: "1".into(),
                sandbox_name: "web".into(),
                service: "github".into(),
                ..Default::default()
            }],
            services: ["anthropic", "github"]
                .map(|n| ServiceInfo {
                    name: n.into(),
                    ..Default::default()
                })
                .to_vec(),
        });
        a.panel = Panel::Secrets;
        a
    }

    fn type_str(a: &mut App, s: &str, now: Instant) {
        for c in s.chars() {
            a.on_key(key(KeyCode::Char(c)), now);
        }
    }

    #[test]
    fn tab_cycles_five_panels() {
        let now = Instant::now();
        let mut a = app_with(vec![]);
        for want in [
            Panel::Network,
            Panel::Activity,
            Panel::Policy,
            Panel::Secrets,
            Panel::Sandboxes,
        ] {
            a.on_key(key(KeyCode::Tab), now);
            assert_eq!(a.panel, want);
        }
        a.on_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT), now);
        assert_eq!(a.panel, Panel::Secrets);
    }

    fn proc_event(
        sandbox: &str,
        seq: u64,
        kind: sbx_proto::v1::process_event::Kind,
    ) -> sbx_proto::v1::ProcessEvent {
        sbx_proto::v1::ProcessEvent {
            seq,
            boot_id: "b".into(),
            unix_nanos: i64::try_from(seq).unwrap() * 1_000_000_000,
            kind: Some(kind),
            sandbox: sandbox.into(),
        }
    }

    fn ran(sandbox: &str, seq: u64, argv: &[&str]) -> sbx_proto::v1::ProcessEvent {
        proc_event(
            sandbox,
            seq,
            sbx_proto::v1::process_event::Kind::Exec(sbx_proto::v1::ProcessExec {
                pid: 100 + u32::try_from(seq).unwrap(),
                session: "agent".into(),
                session_pid: 7,
                exe: format!("/usr/bin/{}", argv[0]),
                argv: argv.iter().map(|a| (*a).to_owned()).collect(),
                ..Default::default()
            }),
        )
    }

    fn ended(sandbox: &str, seq: u64, exec_seq: u64, code: i32) -> sbx_proto::v1::ProcessEvent {
        proc_event(
            sandbox,
            seq,
            sbx_proto::v1::process_event::Kind::Exit(sbx_proto::v1::ProcessExit {
                exec_seq,
                code,
                ..Default::default()
            }),
        )
    }

    fn commands(a: &App) -> Vec<String> {
        a.activity_rows()
            .iter()
            .map(|i| match i {
                crate::activity::Item::Run(r) => r.command(),
                crate::activity::Item::Lost { .. } => "!".into(),
            })
            .collect()
    }

    #[test]
    fn activity_lists_the_latest_first_and_filters_on_what_ran() {
        let now = Instant::now();
        let mut a = app_with(vec![
            sb("i1", "web", State::Running),
            sb("i2", "api", State::Running),
        ]);
        a.add_activity(&ran("i1", 1, &["git", "status"]));
        a.add_activity(&ran("i2", 1, &["cargo", "test"]));
        a.add_activity(&ended("i2", 2, 1, 101));
        a.add_activity(&ran("i1", 2, &["ls"]));
        a.panel = Panel::Activity;
        assert_eq!(commands(&a), ["ls", "cargo test", "git status"]);

        // Filter on the sandbox's name, or on how a program ended.
        a.on_key(key(KeyCode::Char('/')), now);
        for c in "api".chars() {
            a.on_key(key(KeyCode::Char(c)), now);
        }
        a.on_key(key(KeyCode::Enter), now);
        assert_eq!(commands(&a), ["cargo test"]);
        a.filters[Panel::Activity.index()] = "failed".into();
        assert_eq!(commands(&a), ["cargo test"]);
        a.filters[Panel::Activity.index()] = "running".into();
        assert_eq!(commands(&a), ["ls", "git status"]);

        // Enter opens the selected program; esc comes back.
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Enter), now);
        assert!(a.drilled);
        let Some(crate::activity::Item::Run(r)) = a.picked_activity() else {
            panic!("nothing opened")
        };
        assert_eq!(r.command(), "ls");
        a.on_key(key(KeyCode::Esc), now);
        assert!(!a.drilled);

        // A rejoin replaces what is shown.
        a.reset_activity();
        assert_eq!(a.activity_total(), 0);
        assert_eq!(a.activity_selected(), None);
    }

    #[test]
    fn activity_selection_follows_its_program_as_rows_arrive() {
        let now = Instant::now();
        let mut a = app_with(vec![sb("i1", "web", State::Running)]);
        a.panel = Panel::Activity;
        a.add_activity(&ran("i1", 1, &["make"]));
        a.on_key(key(KeyCode::Down), now);
        assert_eq!(a.activity_selected(), Some(0));
        a.add_activity(&ran("i1", 2, &["cc"]));
        // `make` is now the second row, and still the one selected.
        assert_eq!(a.activity_selected(), Some(1));
    }

    #[test]
    fn details_a_jumps_to_that_sandboxs_activity() {
        let now = Instant::now();
        let mut a = app_with(vec![
            sb("i1", "web", State::Running),
            sb("i2", "api", State::Running),
        ]);
        a.add_activity(&ran("i1", 1, &["git", "status"]));
        a.add_activity(&ran("i2", 1, &["cargo", "test"]));
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Enter), now);
        assert!(matches!(a.modal, Modal::Details(_)));
        a.on_key(key(KeyCode::Char('A')), now);
        assert!(matches!(a.modal, Modal::None));
        assert_eq!(a.panel, Panel::Activity);
        assert_eq!(a.filter(), "web");
        assert_eq!(commands(&a), ["git status"]);
    }

    #[test]
    fn details_l_opens_that_sandboxs_logs_and_esc_comes_back() {
        use super::super::logs::Update;
        let now = Instant::now();
        let mut a = app_with(vec![sb("i1", "web", State::Running)]);
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Enter), now);
        assert_eq!(a.logs_id(), None);
        a.on_key(key(KeyCode::Char('L')), now);
        assert_eq!(a.logs_id(), Some("i1"));
        let line = |text: &str| {
            Update::Entry(Box::new(sbx_proto::v1::SandboxLogEntry {
                text: text.into(),
                source: sbx_proto::v1::SandboxLogSource::Console.into(),
                ..Default::default()
            }))
        };
        a.on_sandbox_logs("i1", Update::Reset);
        a.on_sandbox_logs("i1", line("booted"));
        a.on_sandbox_logs("other", line("not ours"));
        let Modal::Details(v) = &a.modal else {
            panic!("details closed");
        };
        let DetailsSub::Logs(view) = &v.sub else {
            panic!("logs closed");
        };
        assert_eq!(view.lines.len(), 1);
        assert_eq!(view.lines[0].body, "booted");
        // Keys that mean something in the details only scroll here.
        assert_eq!(a.on_key(key(KeyCode::Char('s')), now), Action::None);
        assert_eq!(a.logs_id(), Some("i1"));
        a.on_key(key(KeyCode::Esc), now);
        assert_eq!(a.logs_id(), None);
        assert_eq!(a.details_id(), Some("i1"), "back in the details");
    }

    fn rule(id: &str, decision: Decision, resource: &str, sandbox: &str) -> PolicyRule {
        PolicyRule {
            id: id.into(),
            decision: decision.into(),
            resource: resource.into(),
            sandbox_id: sandbox.into(),
            sandbox_name: if sandbox.is_empty() {
                String::new()
            } else {
                "web".into()
            },
            origin: "added".into(),
            policy: String::new(),
        }
    }

    fn in_policy(mut r: PolicyRule, policy: &str) -> PolicyRule {
        r.policy = policy.into();
        r
    }

    fn named(name: &str, builtin: bool, users: &[&str], default: bool) -> NamedPolicy {
        NamedPolicy {
            name: name.into(),
            builtin,
            from: if builtin { "" } else { "balanced" }.into(),
            rule_count: 1,
            sandboxes: users.iter().map(|u| (*u).to_owned()).collect(),
            default,
        }
    }

    /// The built-ins, balanced the default; mine, a copy, used by api.
    fn snapshot() -> PolicySnapshot {
        PolicySnapshot {
            whole: Policy {
                name: "balanced".into(),
                builtin: true,
                default: "balanced".into(),
                rules: vec![
                    in_policy(
                        rule("balanced:1", Decision::Allow, "api.anthropic.com", ""),
                        "balanced",
                    ),
                    rule("r2", Decision::Deny, "evil.test", "1"),
                ],
                ..Default::default()
            },
            list: vec![
                named("allow-all", true, &[], false),
                named("balanced", true, &["web"], true),
                named("deny-all", true, &[], false),
                named("mine", false, &["api"], false),
            ],
            rules: [
                (
                    "allow-all",
                    vec![in_policy(
                        rule("allow-all:1", Decision::Allow, "**", ""),
                        "allow-all",
                    )],
                ),
                (
                    "balanced",
                    vec![in_policy(
                        rule("balanced:1", Decision::Allow, "api.anthropic.com", ""),
                        "balanced",
                    )],
                ),
                ("deny-all", vec![]),
                (
                    "mine",
                    vec![in_policy(
                        rule("r1", Decision::Allow, "github.com", ""),
                        "mine",
                    )],
                ),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
        }
    }

    fn policy_app() -> App {
        let mut a = app_with(vec![
            Sandbox {
                policy: "balanced".into(),
                ..sb("1", "web", State::Running)
            },
            Sandbox {
                policy: "mine".into(),
                ..sb("2", "api", State::Stopped)
            },
        ]);
        a.set_policies(snapshot());
        a.panel = Panel::Policy;
        a
    }

    /// Selects the policy called `name` on the list and opens it.
    fn open_policy(a: &mut App, name: &str, now: Instant) {
        while a.picked_policy().is_none_or(|p| p.name != name) {
            a.on_key(key(KeyCode::Down), now);
        }
        a.on_key(key(KeyCode::Enter), now);
        assert_eq!(a.policy_open.as_deref(), Some(name));
    }

    #[test]
    fn the_policy_tab_drills_from_policies_to_rules_to_one_rule_and_back() {
        let now = Instant::now();
        let mut a = policy_app();
        let names: Vec<&str> = a.policy_rows().iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["allow-all", "balanced", "deny-all", "mine"]);
        a.on_key(key(KeyCode::Enter), now);
        assert_eq!(a.policy_open, None, "nothing selected, nothing to open");
        open_policy(&mut a, "balanced", now);
        // Its rules, then web's own: web uses balanced.
        let ids: Vec<&str> = a.rules().iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["balanced:1", "r2"]);
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Enter), now);
        assert!(a.drilled);
        assert_eq!(a.picked_rule().unwrap().id, "balanced:1");
        a.on_key(key(KeyCode::Esc), now);
        assert!(!a.drilled);
        assert_eq!(a.policy_open.as_deref(), Some("balanced"));
        a.on_key(key(KeyCode::Esc), now);
        assert_eq!(a.policy_open, None);
        assert_eq!(
            a.picked_policy().map(|p| p.name.as_str()),
            Some("balanced"),
            "back on the policy it came from"
        );
    }

    #[test]
    fn the_filter_works_on_policies_and_on_rules() {
        let now = Instant::now();
        let mut a = policy_app();
        a.on_key(key(KeyCode::Char('/')), now);
        type_str(&mut a, "custom", now);
        a.on_key(key(KeyCode::Enter), now);
        let names: Vec<&str> = a.policy_rows().iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["mine"]);
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Enter), now);
        assert_eq!(a.policy_open.as_deref(), Some("mine"));
        assert_eq!(a.filter(), "", "opening a policy starts unfiltered");
        a.on_key(key(KeyCode::Char('/')), now);
        type_str(&mut a, "nothing-matches", now);
        assert!(a.rules().is_empty());
        assert_eq!(a.rule_total(), 1);
        // esc clears the filter first, then leaves the policy.
        a.on_key(key(KeyCode::Enter), now);
        a.on_key(key(KeyCode::Esc), now);
        assert_eq!(a.policy_open.as_deref(), Some("mine"));
        assert_eq!(a.rules().len(), 1);
    }

    #[test]
    fn a_and_b_add_typed_hosts_to_the_open_custom_policy() {
        let now = Instant::now();
        let mut a = policy_app();
        a.on_key(key(KeyCode::Char('a')), now);
        assert_eq!(a.modal, Modal::None, "no policy open");
        open_policy(&mut a, "mine", now);
        a.on_key(key(KeyCode::Char('a')), now);
        let Modal::Rule(f) = &a.modal else {
            panic!("{:?}", a.modal)
        };
        assert!(f.allow);
        assert_eq!(f.policy, "mine");
        assert_eq!(a.on_key(key(KeyCode::Enter), now), Action::None, "no hosts");
        type_str(&mut a, "digin.shebash.dev, *.example.orgX", now);
        a.on_key(key(KeyCode::Backspace), now);
        assert_eq!(
            a.on_key(key(KeyCode::Enter), now),
            Action::AddRules {
                decision: Decision::Allow,
                resources: vec!["digin.shebash.dev".into(), "*.example.org".into()],
                sandbox: String::new(),
                policy: "mine".into(),
            }
        );
    }

    #[test]
    fn built_in_policies_refuse_edits_but_their_users_own_rules_can_go() {
        let now = Instant::now();
        let mut a = policy_app();
        open_policy(&mut a, "balanced", now);
        for k in ['a', 'b'] {
            a.on_key(key(KeyCode::Char(k)), now);
            assert_eq!(a.modal, Modal::None);
            assert!(a.toast(now).unwrap().text.contains("read-only"));
        }
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Char('r')), now);
        assert_eq!(a.modal, Modal::None, "a built-in's rule stays");
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Char('r')), now);
        assert_eq!(
            a.modal,
            Modal::ConfirmRemoveRule {
                id: "r2".into(),
                summary: "r2: deny evil.test for web".into(),
            }
        );
        assert_eq!(a.on_key(key(KeyCode::Char('n')), now), Action::None);
        a.on_key(key(KeyCode::Char('r')), now);
        assert_eq!(
            a.on_key(key(KeyCode::Char('y')), now),
            Action::RemoveRule("r2".into())
        );
        // A rule that goes away drops the selection.
        let mut snap = snapshot();
        snap.whole.rules.retain(|r| r.id != "r2");
        a.set_policies(snap);
        assert_eq!(a.rule_selected(), None);
    }

    #[test]
    fn n_copies_the_selected_policy_by_name() {
        let now = Instant::now();
        let mut a = policy_app();
        open_policy(&mut a, "balanced", now);
        a.on_key(key(KeyCode::Esc), now);
        a.on_key(key(KeyCode::Char('n')), now);
        let Modal::NewPolicy(f) = &a.modal else {
            panic!("{:?}", a.modal)
        };
        assert_eq!(f.from(), "balanced");
        // A bad name is refused here, before the daemon.
        type_str(&mut a, "Bad Name", now);
        assert_eq!(a.on_key(key(KeyCode::Enter), now), Action::None);
        assert!(matches!(a.modal, Modal::NewPolicy(_)));
        a.on_key(
            KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL),
            now,
        );
        type_str(&mut a, "work", now);
        a.on_key(key(KeyCode::Right), now); // deny-all
        assert_eq!(
            a.on_key(key(KeyCode::Enter), now),
            Action::CreatePolicy {
                name: "work".into(),
                from: "deny-all".into(),
            }
        );
    }

    #[test]
    fn d_makes_the_default_and_r_deletes_only_unused_custom_policies() {
        let now = Instant::now();
        let mut a = policy_app();
        open_policy(&mut a, "deny-all", now);
        a.on_key(key(KeyCode::Esc), now);
        a.on_key(key(KeyCode::Char('d')), now);
        assert_eq!(
            a.modal,
            Modal::ConfirmDefault {
                name: "deny-all".into(),
                previous: "balanced".into(),
            }
        );
        assert_eq!(
            a.on_key(key(KeyCode::Char('y')), now),
            Action::UsePolicy {
                name: "deny-all".into(),
                sandbox: String::new(),
            }
        );
        // Built-in, default, in use: each refused with why.
        for (name, why) in [("deny-all", "built-in"), ("mine", "used by api")] {
            open_policy(&mut a, name, now);
            a.on_key(key(KeyCode::Esc), now);
            a.on_key(key(KeyCode::Char('r')), now);
            assert_eq!(a.modal, Modal::None);
            assert!(a.toast(now).unwrap().text.contains(why), "{name}");
        }
        let mut snap = snapshot();
        snap.list[3].sandboxes.clear();
        a.set_policies(snap);
        a.on_key(key(KeyCode::Char('r')), now);
        assert_eq!(a.modal, Modal::ConfirmDeletePolicy("mine".into()));
        assert_eq!(
            a.on_key(key(KeyCode::Char('y')), now),
            Action::DeletePolicy("mine".into())
        );
    }

    #[test]
    fn a_policy_that_goes_away_closes_its_view() {
        let now = Instant::now();
        let mut a = policy_app();
        open_policy(&mut a, "mine", now);
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Enter), now);
        assert!(a.drilled);
        let mut snap = snapshot();
        snap.list.pop();
        a.set_policies(snap);
        assert_eq!(a.policy_open, None);
        assert!(!a.drilled);
    }

    #[test]
    fn a_new_secret_defaults_to_the_selected_sandbox() {
        let now = Instant::now();
        let mut a = secrets_app();
        // "api" sorts first, so it is the selected sandbox.
        a.on_key(key(KeyCode::Char('n')), now);
        let Modal::Secret(f) = &a.modal else {
            panic!("{:?}", a.modal)
        };
        assert_eq!(f.scope(), ("2", "api"));
        assert_eq!(f.service(), "anthropic");
        // Letters on the service field do not leak into the value.
        type_str(&mut a, "q", now);
        a.on_key(key(KeyCode::Tab), now);
        a.on_key(key(KeyCode::Right), now); // web
        a.on_key(key(KeyCode::Right), now); // all sandboxes
        a.on_key(key(KeyCode::Tab), now);
        assert_eq!(
            a.on_key(key(KeyCode::Enter), now),
            Action::None,
            "empty value"
        );
        type_str(&mut a, "sk-1x", now);
        a.on_key(key(KeyCode::Backspace), now);
        let action = a.on_key(key(KeyCode::Enter), now);
        assert_eq!(
            action,
            Action::SetSecret {
                service: "anthropic".into(),
                sandbox: String::new(),
                value: SecretValue("sk-1".into()),
                replace: false,
            }
        );
        assert!(!format!("{action:?}").contains("sk-1"), "value in Debug");
        assert_eq!(a.modal, Modal::None);
    }

    #[test]
    fn e_on_a_secret_replaces_it_and_r_removes_it_after_a_yes() {
        let now = Instant::now();
        let mut a = secrets_app();
        assert_eq!(a.on_key(key(KeyCode::Char('e')), now), Action::None);
        assert_eq!(a.modal, Modal::None, "nothing selected yet");
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Char('e')), now);
        let Modal::Secret(f) = &a.modal else {
            panic!("{:?}", a.modal)
        };
        assert_eq!((f.service(), f.scope()), ("github", ("1", "web")));
        assert_eq!(f.field, SecretField::Value);
        type_str(&mut a, "ghp_new", now);
        assert!(matches!(
            a.on_key(key(KeyCode::Enter), now),
            Action::SetSecret { replace: true, .. }
        ));

        a.on_key(key(KeyCode::Char('r')), now);
        assert_eq!(a.on_key(key(KeyCode::Char('n')), now), Action::None);
        a.on_key(key(KeyCode::Char('r')), now);
        assert_eq!(
            a.on_key(key(KeyCode::Char('y')), now),
            Action::RemoveSecret {
                service: "github".into(),
                sandbox: "1".into()
            }
        );
    }

    #[test]
    fn a_custom_secret_names_its_variable_hosts_and_headers() {
        let now = Instant::now();
        let mut a = secrets_app();
        a.on_key(key(KeyCode::Char('n')), now);
        // The custom choice is last; ← wraps to it.
        a.on_key(key(KeyCode::Left), now);
        let Modal::Secret(f) = &a.modal else {
            panic!("{:?}", a.modal)
        };
        assert!(f.is_custom());
        assert_eq!(f.fields().len(), 6);
        // Enter with nothing filled in goes to the first missing field.
        a.on_key(key(KeyCode::Enter), now);
        let Modal::Secret(f) = &a.modal else { panic!() };
        assert_eq!(f.field, SecretField::Env);
        type_str(&mut a, "EXAMPLE_KEYX", now);
        a.on_key(key(KeyCode::Backspace), now);
        a.on_key(key(KeyCode::Enter), now);
        let Modal::Secret(f) = &a.modal else { panic!() };
        assert_eq!(
            (f.env.as_str(), f.field),
            ("EXAMPLE_KEY", SecretField::Hosts)
        );
        type_str(&mut a, "api.example.com, *.example.org", now);
        a.on_key(key(KeyCode::Tab), now);
        type_str(&mut a, "x-api-key", now);
        a.on_key(key(KeyCode::Tab), now);
        type_str(&mut a, "value-1234", now);
        let action = a.on_key(key(KeyCode::Enter), now);
        assert_eq!(
            action,
            Action::SetCustomSecret {
                env: "EXAMPLE_KEY".into(),
                hosts: vec!["api.example.com".into(), "*.example.org".into()],
                headers: vec!["x-api-key".into()],
                sandbox: "2".into(),
                value: SecretValue("value-1234".into()),
                replace: false,
            }
        );
        assert!(
            !format!("{action:?}").contains("value-1234"),
            "value in Debug"
        );
    }

    #[test]
    fn a_built_in_service_skips_the_custom_fields() {
        let now = Instant::now();
        let mut a = secrets_app();
        a.on_key(key(KeyCode::Char('n')), now);
        a.on_key(key(KeyCode::Left), now); // custom
        a.on_key(key(KeyCode::Right), now); // back to anthropic
        let Modal::Secret(f) = &a.modal else { panic!() };
        assert_eq!(f.service(), "anthropic");
        a.on_key(key(KeyCode::Tab), now);
        a.on_key(key(KeyCode::Tab), now);
        let Modal::Secret(f) = &a.modal else { panic!() };
        assert_eq!(f.field, SecretField::Value);
    }

    #[test]
    fn e_on_a_custom_secret_reopens_it_and_r_removes_it() {
        let now = Instant::now();
        let mut a = secrets_app();
        a.set_secrets(ListSecretsResponse {
            secrets: vec![StoredSecret {
                service: "custom:EXAMPLE_KEY".into(),
                env: vec!["EXAMPLE_KEY".into()],
                hosts: vec!["api.example.com".into()],
                headers: vec!["x-api-key".into()],
                custom: true,
                ..Default::default()
            }],
            services: a.services.clone(),
        });
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Char('e')), now);
        let Modal::Secret(f) = &a.modal else {
            panic!("{:?}", a.modal)
        };
        assert!(f.is_custom());
        assert_eq!(
            (f.env.as_str(), f.hosts.as_str(), f.headers.as_str()),
            ("EXAMPLE_KEY", "api.example.com", "x-api-key")
        );
        assert_eq!((f.scope().0, f.field), ("", SecretField::Value));
        type_str(&mut a, "value-5678", now);
        assert!(matches!(
            a.on_key(key(KeyCode::Enter), now),
            Action::SetCustomSecret { replace: true, ref sandbox, .. } if sandbox.is_empty()
        ));

        a.on_key(key(KeyCode::Char('r')), now);
        assert_eq!(
            a.on_key(key(KeyCode::Char('y')), now),
            Action::RemoveSecret {
                service: "custom:EXAMPLE_KEY".into(),
                sandbox: String::new()
            }
        );
    }

    #[test]
    fn a_custom_secret_with_the_default_headers_reopens_with_them_blank() {
        let now = Instant::now();
        let mut a = secrets_app();
        a.set_secrets(ListSecretsResponse {
            secrets: vec![StoredSecret {
                service: "custom:EXAMPLE_KEY".into(),
                hosts: vec!["api.example.com".into()],
                headers: vec!["authorization".into(), "x-api-key".into()],
                custom: true,
                default_headers: true,
                ..Default::default()
            }],
            services: a.services.clone(),
        });
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Char('e')), now);
        let Modal::Secret(f) = &a.modal else { panic!() };
        assert!(f.headers.is_empty(), "{:?}", f.headers);
    }

    #[test]
    fn esc_drops_a_typed_secret() {
        let now = Instant::now();
        let mut a = secrets_app();
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Char('e')), now);
        type_str(&mut a, "secret", now);
        assert_eq!(a.on_key(key(KeyCode::Esc), now), Action::None);
        assert_eq!(a.modal, Modal::None);
        a.on_key(key(KeyCode::Char('e')), now);
        let Modal::Secret(f) = &a.modal else { panic!() };
        assert!(f.value.is_empty());
    }

    #[test]
    fn editing_a_secret_before_its_sandbox_is_listed_keeps_its_scope() {
        let now = Instant::now();
        // Secrets can arrive before the sandbox list does.
        let mut a = app_with(vec![]);
        a.panel = Panel::Secrets;
        a.set_secrets(ListSecretsResponse {
            secrets: vec![StoredSecret {
                sandbox_id: "abc123".into(),
                sandbox_name: "web".into(),
                service: "xai".into(),
                ..Default::default()
            }],
            services: vec![],
        });
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Char('e')), now);
        type_str(&mut a, "dummy", now);
        assert_eq!(
            a.on_key(key(KeyCode::Enter), now),
            Action::SetSecret {
                service: "xai".into(),
                sandbox: "abc123".into(),
                value: SecretValue("dummy".into()),
                replace: true,
            }
        );
    }

    #[test]
    fn a_new_secret_never_replaces_one_without_being_asked() {
        let now = Instant::now();
        let mut a = secrets_app();
        a.set_sandboxes(vec![sb("1", "web", State::Running)]); // web selected
        a.on_key(key(KeyCode::Char('n')), now);
        a.on_key(key(KeyCode::Right), now); // github: already stored for web
        a.on_key(key(KeyCode::Tab), now);
        a.on_key(key(KeyCode::Tab), now);
        type_str(&mut a, "dummy", now);
        assert!(matches!(
            a.on_key(key(KeyCode::Enter), now),
            Action::SetSecret { ref service, ref sandbox, replace: false, .. }
                if service == "github" && sandbox == "1"
        ));

        // Opened to replace, then moved to another scope: that one is new.
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Char('e')), now);
        a.on_key(key(KeyCode::Up), now); // scope field
        a.on_key(key(KeyCode::Right), now); // all sandboxes
        a.on_key(key(KeyCode::Tab), now);
        type_str(&mut a, "dummy", now);
        assert!(matches!(
            a.on_key(key(KeyCode::Enter), now),
            Action::SetSecret { ref sandbox, replace: false, .. } if sandbox.is_empty()
        ));
    }

    #[test]
    fn the_secret_selection_stays_put_when_the_list_changes() {
        let now = Instant::now();
        let mut a = secrets_app();
        a.on_key(key(KeyCode::Down), now); // web / github
        let mut r = ListSecretsResponse {
            secrets: a.secrets.clone(),
            services: a.services.clone(),
        };
        // A global secret sorts first.
        r.secrets.push(StoredSecret {
            service: "anthropic".into(),
            ..Default::default()
        });
        a.set_secrets(r);
        a.on_key(key(KeyCode::Char('r')), now);
        assert_eq!(
            a.on_key(key(KeyCode::Char('y')), now),
            Action::RemoveSecret {
                service: "github".into(),
                sandbox: "1".into()
            }
        );
    }

    #[test]
    fn the_workspace_goes_to_sbx_run_exactly_as_typed() {
        let now = Instant::now();
        let mut a = App::new("/tmp/project ".into());
        a.on_key(key(KeyCode::Char('c')), now);
        a.on_key(key(KeyCode::Tab), now);
        a.on_key(key(KeyCode::Tab), now); // name
        type_str(&mut a, " web", now);
        assert_eq!(
            a.on_key(key(KeyCode::Enter), now),
            Action::Create(
                ["run", "claude", "/tmp/project ", "--name", " web"]
                    .map(String::from)
                    .to_vec()
            )
        );
        let mut blank = App::new("   ".into());
        blank.on_key(key(KeyCode::Char('c')), now);
        assert_eq!(blank.on_key(key(KeyCode::Enter), now), Action::None);
    }

    #[test]
    fn toasts_expire() {
        let now = Instant::now();
        let mut a = app_with(vec![]);
        a.fail("boom", now);
        assert!(a.toast(now).unwrap().error);
        assert!(a.toast(now + ERROR_FOR).is_none());
    }

    fn port(host_port: u32, sandbox_port: u32, bound_port: u32) -> PublishedPort {
        PublishedPort {
            host_ip: "127.0.0.1".into(),
            host_port,
            sandbox_port,
            protocol: "tcp4".into(),
            state: if bound_port == 0 {
                "inactive"
            } else {
                "active"
            }
            .into(),
            bound_port,
            error: String::new(),
        }
    }

    fn with_ports(id: &str, name: &str, ports: Vec<PublishedPort>) -> Sandbox {
        Sandbox {
            ports,
            ..sb(id, name, State::Running)
        }
    }

    fn policy() -> Policy {
        Policy {
            name: "balanced".into(),
            builtin: true,
            ..Default::default()
        }
    }

    #[test]
    fn enter_opens_the_selected_sandboxs_details_and_esc_closes_them() {
        let now = Instant::now();
        let mut a = app_with(vec![
            sb("1", "a", State::Running),
            sb("2", "b", State::Running),
        ]);
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Enter), now);
        assert_eq!(a.details_id(), Some("2"));
        a.set_details("2".into(), Ok((sb("2", "b", State::Running), policy())));
        assert!(a.inspection().is_some());
        // Another sandbox's late answer is not kept.
        a.set_details("1".into(), Ok((sb("1", "a", State::Running), policy())));
        assert_eq!(a.inspection().unwrap().sandbox.id, "2");
        a.on_key(key(KeyCode::Esc), now);
        assert_eq!(a.modal, Modal::None);
        assert!(a.details.is_none());
    }

    #[test]
    fn p_in_details_swaps_the_policy_of_the_sandbox_opened() {
        let now = Instant::now();
        let mut a = app_with(vec![
            Sandbox {
                policy: "balanced".into(),
                ..sb("1", "web", State::Running)
            },
            sb("2", "api", State::Running),
        ]);
        a.set_policies(snapshot());
        a.on_key(key(KeyCode::Down), now); // web; api sorts first
        a.on_key(key(KeyCode::Enter), now);
        a.selected = 0; // the list moves behind the view
        a.on_key(key(KeyCode::Char('P')), now);
        let Modal::Details(v) = &a.modal else {
            panic!("{:?}", a.modal)
        };
        let DetailsSub::PickPolicy(pick) = &v.sub else {
            panic!("{:?}", v.sub)
        };
        assert_eq!(pick.name(), "balanced", "starts on what it uses");
        // The same policy again is not a swap.
        a.on_key(key(KeyCode::Enter), now);
        assert!(matches!(&a.modal, Modal::Details(v) if v.sub == DetailsSub::None));
        a.on_key(key(KeyCode::Char('P')), now);
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Down), now); // mine
        a.on_key(key(KeyCode::Enter), now);
        assert!(matches!(
            &a.modal,
            Modal::Details(v) if v.sub == DetailsSub::ConfirmPolicy {
                from: "balanced".into(),
                to: "mine".into(),
            }
        ));
        assert_eq!(
            a.on_key(key(KeyCode::Char('y')), now),
            Action::UsePolicy {
                name: "mine".into(),
                sandbox: "1".into(),
            }
        );
        assert_eq!(a.details_id(), Some("1"), "the view stays open");
    }

    #[test]
    fn port_actions_go_to_the_sandbox_opened_not_the_one_selected_since() {
        let now = Instant::now();
        let mut a = app_with(vec![
            with_ports("1", "a", vec![port(8080, 3000, 8080)]),
            sb("2", "b", State::Running),
        ]);
        a.on_key(key(KeyCode::Enter), now);
        // The list changes under the view: the card selection moves.
        a.set_sandboxes(vec![
            sb("0", "0-new", State::Running),
            with_ports("1", "a", vec![port(8080, 3000, 8080)]),
            sb("2", "b", State::Running),
        ]);
        a.selected = 2;
        a.on_key(key(KeyCode::Char('p')), now);
        for c in "9000:9000".chars() {
            a.on_key(key(KeyCode::Char(c)), now);
        }
        assert_eq!(
            a.on_key(key(KeyCode::Enter), now),
            Action::PublishPort {
                id: "1".into(),
                spec: "9000:9000".into()
            }
        );
        assert_eq!(a.details_id(), Some("1"), "the view stays open");
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Char('u')), now);
        assert_eq!(
            a.on_key(key(KeyCode::Char('y')), now),
            Action::UnpublishPort {
                id: "1".into(),
                spec: "127.0.0.1:8080:3000".into()
            }
        );
    }

    #[test]
    fn unpublishing_needs_a_selected_port_and_a_yes() {
        let now = Instant::now();
        let mut a = app_with(vec![with_ports("1", "a", vec![port(8080, 3000, 8080)])]);
        a.on_key(key(KeyCode::Enter), now);
        assert_eq!(a.on_key(key(KeyCode::Char('u')), now), Action::None);
        assert!(a.toast(now).unwrap().text.contains("Select a port"));
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Char('u')), now);
        assert_eq!(a.on_key(key(KeyCode::Char('n')), now), Action::None);
        assert!(matches!(
            &a.modal,
            Modal::Details(v) if v.sub == DetailsSub::None
        ));
    }

    #[test]
    fn an_empty_publish_spec_does_nothing_and_esc_cancels() {
        let now = Instant::now();
        let mut a = app_with(vec![sb("1", "a", State::Running)]);
        a.on_key(key(KeyCode::Enter), now);
        a.on_key(key(KeyCode::Char('p')), now);
        a.on_key(key(KeyCode::Char(' ')), now);
        assert_eq!(a.on_key(key(KeyCode::Enter), now), Action::None);
        a.on_key(key(KeyCode::Esc), now);
        assert!(matches!(
            &a.modal,
            Modal::Details(v) if v.sub == DetailsSub::None
        ));
    }

    #[test]
    fn unpublish_names_one_port_unless_only_its_sandbox_port_can() {
        let fixed = port(8080, 3000, 8080);
        let picked = port(0, 3000, 53123);
        let unbound = port(0, 3000, 0);
        let all = [fixed.clone(), picked.clone(), unbound.clone()];
        assert_eq!(unpublish_spec(&all, &fixed).0, "127.0.0.1:8080:3000");
        assert_eq!(unpublish_spec(&all, &picked).0, "127.0.0.1:53123:3000");
        let (spec, gone) = unpublish_spec(&all, &unbound);
        assert_eq!(spec, "127.0.0.1::3000");
        assert_eq!(gone.len(), 3, "the confirm lists every port it takes");
    }

    #[test]
    fn enter_drills_into_a_row_and_esc_comes_back_on_every_tab() {
        let now = Instant::now();
        let mut a = secrets_app();
        a.on_key(key(KeyCode::Enter), now);
        assert!(!a.drilled, "nothing selected, nothing to open");
        a.on_key(key(KeyCode::Down), now);
        let picked = a.secret_selected();
        a.on_key(key(KeyCode::Enter), now);
        assert!(a.drilled);
        // Drilled in, the selection stays on the row being shown...
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Char('j')), now);
        assert_eq!(a.secret_selected(), picked);
        // ...and the row's keys still work on it.
        a.on_key(key(KeyCode::Char('e')), now);
        assert!(matches!(a.modal, Modal::Secret(_)));
        a.on_key(key(KeyCode::Esc), now);
        assert!(a.drilled, "esc closes the form, not the view");
        a.on_key(key(KeyCode::Esc), now);
        assert!(!a.drilled);
        // Tab leaves the view too.
        a.on_key(key(KeyCode::Enter), now);
        a.on_key(key(KeyCode::Tab), now);
        assert!(!a.drilled);
        assert_eq!(a.panel, Panel::Sandboxes);
    }

    #[test]
    fn a_row_that_goes_away_closes_its_view() {
        let now = Instant::now();
        let mut a = secrets_app();
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Enter), now);
        assert!(a.drilled);
        a.set_secrets(ListSecretsResponse::default());
        a.on_key(key(KeyCode::Down), now);
        assert!(!a.drilled);
    }

    #[test]
    fn sandbox_keys_in_details_act_on_the_sandbox_opened() {
        let now = Instant::now();
        let mut a = app_with(vec![
            sb("1", "a", State::Stopped),
            sb("2", "b", State::Running),
        ]);
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Enter), now);
        a.selected = 0; // the list moves behind the view
        assert_eq!(
            a.on_key(key(KeyCode::Char('a')), now),
            Action::Attach("2".into())
        );
        assert!(
            matches!(a.modal, Modal::Details(_)),
            "attach comes back to it"
        );
        assert_eq!(
            a.on_key(key(KeyCode::Char('x')), now),
            Action::Shell("2".into())
        );
        assert_eq!(
            a.on_key(key(KeyCode::Char('s')), now),
            Action::Stop("2".into())
        );
        a.busy.clear();
        a.on_key(key(KeyCode::Char('r')), now);
        assert!(matches!(&a.modal, Modal::ConfirmRemove { id, .. } if id == "2"));
        assert!(a.details.is_none());
    }

    #[test]
    fn keys_never_act_on_a_row_the_filter_hides() {
        let now = Instant::now();
        let mut a = app_with(vec![
            sb("1", "web", State::Stopped),
            sb("2", "api", State::Stopped),
        ]);
        a.on_key(key(KeyCode::Char('/')), now);
        for c in "nothing".chars() {
            a.on_key(key(KeyCode::Char(c)), now);
        }
        // While typing, letters are text, not keys.
        assert!(a.filtering);
        assert_eq!(a.filter(), "nothing");
        a.on_key(key(KeyCode::Enter), now);
        assert!(!a.filtering);
        assert!(a.selected().is_none());
        assert_eq!(a.on_key(key(KeyCode::Char('s')), now), Action::None);
        assert_eq!(a.on_key(key(KeyCode::Char('a')), now), Action::None);
        a.on_key(key(KeyCode::Enter), now);
        assert_eq!(a.modal, Modal::None);
        // Esc clears it; each tab keeps its own.
        a.on_key(key(KeyCode::Tab), now);
        assert_eq!(a.filter(), "");
        a.on_key(key(KeyCode::BackTab), now);
        assert_eq!(a.filter(), "nothing");
        a.on_key(key(KeyCode::Esc), now);
        assert_eq!(a.filter(), "");
        assert!(a.selected().is_some());
    }

    #[test]
    fn the_sandbox_filter_matches_the_policy() {
        let now = Instant::now();
        let mut strict = sb("1", "web", State::Stopped);
        strict.policy = "strict".into();
        let mut open = sb("2", "api", State::Stopped);
        open.policy = "balanced".into();
        let mut a = app_with(vec![strict, open]);
        a.on_key(key(KeyCode::Char('/')), now);
        for c in "strict".chars() {
            a.on_key(key(KeyCode::Char(c)), now);
        }
        a.on_key(key(KeyCode::Enter), now);
        let shown: Vec<&str> = a
            .sandbox_rows()
            .iter()
            .map(|(_, s)| s.name.as_str())
            .collect();
        assert_eq!(shown, ["web"]);
    }

    #[test]
    fn a_filter_narrows_rules_and_secrets_too() {
        let now = Instant::now();
        let mut a = secrets_app();
        let mut both = a.secrets.clone();
        both.push(StoredSecret {
            service: "anthropic".into(),
            ..Default::default()
        });
        a.set_secrets(ListSecretsResponse {
            secrets: both,
            services: a.services.clone(),
        });
        let all = a.secret_rows().len();
        a.on_key(key(KeyCode::Char('/')), now);
        for c in "github".chars() {
            a.on_key(key(KeyCode::Char(c)), now);
        }
        let shown = a.secret_rows();
        assert!(!shown.is_empty() && shown.len() < all);
        assert!(shown.iter().all(|s| s.service.contains("github")));
        // Arrows still move while typing.
        a.on_key(key(KeyCode::Down), now);
        assert!(
            a.picked_secret()
                .is_some_and(|s| s.service.contains("github"))
        );
    }
}
