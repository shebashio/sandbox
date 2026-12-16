//! Dashboard state and key handling. No I/O: keys go in, [`Action`]s come
//! out, and the event loop in `mod.rs` carries them out against the daemon.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use sbx_proto::v1::{
    GuestStats, ListSecretsResponse, LogEntry, Sandbox, ServiceInfo, State, StoredSecret,
};

/// Templates the create form offers, agents first.
pub const TEMPLATES: [&str; 4] = ["claude", "codex", "gemini", "base"];

/// Network log entries kept; the oldest go first.
pub const MAX_LOG: usize = 500;

const INFO_FOR: Duration = Duration::from_secs(4);
const ERROR_FOR: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Panel {
    Sandboxes,
    Network,
    Secrets,
}

impl Panel {
    fn next(self, forward: bool) -> Self {
        const ORDER: [Panel; 3] = [Panel::Sandboxes, Panel::Network, Panel::Secrets];
        let i = ORDER.iter().position(|p| *p == self).unwrap_or(0);
        ORDER[if forward { (i + 1) % 3 } else { (i + 2) % 3 }]
    }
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

/// The secret form's fields, in tab order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretField {
    Service,
    Scope,
    Value,
}

impl SecretField {
    fn step(self, forward: bool) -> Self {
        const ORDER: [SecretField; 3] =
            [SecretField::Service, SecretField::Scope, SecretField::Value];
        let i = ORDER.iter().position(|f| *f == self).unwrap_or(0);
        ORDER[if forward { (i + 1) % 3 } else { (i + 2) % 3 }]
    }
}

/// Storing a secret: which service, for which sandbox (or all), and the
/// value, which is shown only as dots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretForm {
    pub services: Vec<String>,
    pub service: usize,
    /// (sandbox id, label); an empty id is every sandbox.
    pub scopes: Vec<(String, String)>,
    pub scope: usize,
    pub value: SecretValue,
    pub field: SecretField,
}

impl SecretForm {
    pub fn service(&self) -> &str {
        self.services.get(self.service).map_or("", String::as_str)
    }

    pub fn scope(&self) -> (&str, &str) {
        self.scopes
            .get(self.scope)
            .map_or(("", "all sandboxes"), |(id, label)| {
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
    Clone,
}

impl Field {
    const ORDER: [Field; 4] = [Field::Template, Field::Workspace, Field::Name, Field::Clone];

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
    pub clone: bool,
    pub field: Field,
}

impl CreateForm {
    pub fn new(workspace: String) -> Self {
        Self {
            template: 0,
            workspace,
            name: String::new(),
            clone: false,
            field: Field::Template,
        }
    }

    pub fn template(&self) -> &'static str {
        TEMPLATES[self.template % TEMPLATES.len()]
    }

    /// The `sbx run` arguments this form stands for.
    pub fn run_args(&self) -> Vec<String> {
        let mut args = vec![
            "run".to_owned(),
            self.template().to_owned(),
            self.workspace.trim().to_owned(),
        ];
        if !self.name.trim().is_empty() {
            args.push("--name".into());
            args.push(self.name.trim().to_owned());
        }
        if self.clone {
            args.push("--clone".into());
        }
        args
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modal {
    None,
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
    Allow(String),
    Deny(String),
    /// Store a secret; `sandbox` empty for every sandbox. `replace` when
    /// one is already stored there.
    SetSecret {
        service: String,
        sandbox: String,
        value: SecretValue,
        replace: bool,
    },
    RemoveSecret {
        service: String,
        sandbox: String,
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

/// One row of the network panel: every connection with the same sandbox,
/// destination and verdict, merged as the daemon reports them.
pub type LogKey = (String, String, u32, bool);

#[derive(Debug)]
pub struct App {
    pub sandboxes: Vec<Sandbox>,
    pub usage: HashMap<String, Usage>,
    prev: HashMap<String, GuestStats>,
    pub selected: usize,
    pub panel: Panel,
    log: BTreeMap<LogKey, LogEntry>,
    pub log_selected: usize,
    pub modal: Modal,
    pub toast: Option<Toast>,
    /// Sandboxes with an action under way, and what it is ("stopping").
    pub busy: HashMap<String, &'static str>,
    /// Why the last refresh failed, while it keeps failing.
    pub offline: Option<String>,
    /// Cards per row, as last drawn; ↑↓ move by this much.
    pub columns: usize,
    /// Stored secrets (never values), and the services one can be stored for.
    pub secrets: Vec<StoredSecret>,
    pub services: Vec<ServiceInfo>,
    pub secret_selected: usize,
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
            log_selected: 0,
            modal: Modal::None,
            toast: None,
            busy: HashMap::new(),
            offline: None,
            columns: 1,
            secrets: Vec::new(),
            services: Vec::new(),
            secret_selected: 0,
            cwd,
        }
    }

    pub fn selected(&self) -> Option<&Sandbox> {
        self.sandboxes.get(self.selected)
    }

    /// A new list from the daemon. Keeps the same sandbox selected when it
    /// is still there, and clamps the selection when the list shrank.
    pub fn set_sandboxes(&mut self, mut list: Vec<Sandbox>) {
        list.sort_by(|a, b| a.name.cmp(&b.name));
        let keep = self.selected().map(|s| s.id.clone());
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
        self.secret_selected = self
            .secret_selected
            .min(self.secrets.len().saturating_sub(1));
    }

    /// A form for a new secret. Its scope starts at the sandbox selected on
    /// the Sandboxes panel, the narrowest choice; "all sandboxes" is last.
    fn secret_form(&self, service: Option<&str>, sandbox: Option<&str>) -> SecretForm {
        let services: Vec<String> = self.services.iter().map(|s| s.name.clone()).collect();
        let mut scopes: Vec<(String, String)> = self
            .sandboxes
            .iter()
            .map(|s| (s.id.clone(), s.name.clone()))
            .collect();
        scopes.push((String::new(), "all sandboxes".into()));
        let want = sandbox.or_else(|| self.selected().map(|s| s.id.as_str()));
        let scope = want
            .and_then(|id| scopes.iter().position(|(i, _)| i == id))
            .unwrap_or(scopes.len() - 1);
        let service = service
            .and_then(|name| services.iter().position(|s| s == name))
            .unwrap_or(0);
        SecretForm {
            services,
            service,
            scopes,
            scope,
            value: SecretValue::default(),
            field: if sandbox.is_some() {
                SecretField::Value
            } else {
                SecretField::Service
            },
        }
    }

    /// Adds or updates one network log row; drops the stalest past
    /// [`MAX_LOG`].
    pub fn push_log(&mut self, e: LogEntry) {
        let key = (e.sandbox_id.clone(), e.host.clone(), e.port, e.allowed);
        self.log.insert(key, e);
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
        self.log_selected = self.log_selected.min(self.log.len().saturating_sub(1));
    }

    /// Log rows, most recently seen first.
    pub fn log_rows(&self) -> Vec<&LogEntry> {
        let mut rows: Vec<&LogEntry> = self.log.values().collect();
        rows.sort_by(|a, b| {
            b.last_seen_ms
                .cmp(&a.last_seen_ms)
                .then_with(|| a.host.cmp(&b.host))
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
        }
        if ctrl_c || k.code == KeyCode::Char('q') {
            self.modal = Modal::ConfirmQuit;
            return Action::None;
        }
        match k.code {
            KeyCode::Tab | KeyCode::BackTab => {
                self.panel = self.panel.next(k.code == KeyCode::Tab);
                Action::None
            }
            KeyCode::Char('?') => {
                self.modal = Modal::Help;
                Action::None
            }
            _ => match self.panel {
                Panel::Sandboxes => self.on_sandbox_key(k.code, now),
                Panel::Network => self.on_network_key(k.code, now),
                Panel::Secrets => self.on_secrets_key(k.code, now),
            },
        }
    }

    fn on_sandbox_key(&mut self, code: KeyCode, now: Instant) -> Action {
        let n = self.sandboxes.len();
        let cols = self.columns.max(1);
        match code {
            KeyCode::Left | KeyCode::Char('h') => self.selected = self.selected.saturating_sub(1),
            KeyCode::Right | KeyCode::Char('l') => {
                self.selected = (self.selected + 1).min(n.saturating_sub(1));
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected = self.selected.saturating_sub(cols);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.selected + cols < n {
                    self.selected += cols;
                }
            }
            KeyCode::Home => self.selected = 0,
            KeyCode::End => self.selected = n.saturating_sub(1),
            KeyCode::Char('c') => {
                self.modal = Modal::Create(CreateForm::new(self.cwd.clone()));
            }
            KeyCode::Enter | KeyCode::Char('x' | 's' | 'r') => {
                let Some(s) = self.selected().cloned() else {
                    return Action::None;
                };
                if let Some(what) = self.busy.get(&s.id) {
                    self.notify(format!("{} is {what}", s.name), now);
                    return Action::None;
                }
                return match code {
                    KeyCode::Enter => Action::Attach(s.id),
                    KeyCode::Char('x') => Action::Shell(s.id),
                    KeyCode::Char('r') => {
                        self.modal = Modal::ConfirmRemove {
                            id: s.id,
                            name: s.name,
                        };
                        Action::None
                    }
                    _ => self.toggle(&s, now),
                };
            }
            _ => {}
        }
        Action::None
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
        let n = self.log.len();
        match code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.log_selected = self.log_selected.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.log_selected = (self.log_selected + 1).min(n.saturating_sub(1));
            }
            KeyCode::Home => self.log_selected = 0,
            KeyCode::End => self.log_selected = n.saturating_sub(1),
            KeyCode::Char(c @ ('a' | 'b')) => {
                let Some(host) = self.log_rows().get(self.log_selected).map(|e| target(e)) else {
                    return Action::None;
                };
                if host.is_empty() {
                    return Action::None;
                }
                let verb = if c == 'a' { "Allowing" } else { "Blocking" };
                self.notify(format!("{verb} {host}…"), now);
                return if c == 'a' {
                    Action::Allow(host)
                } else {
                    Action::Deny(host)
                };
            }
            _ => {}
        }
        Action::None
    }

    fn on_secrets_key(&mut self, code: KeyCode, now: Instant) -> Action {
        let n = self.secrets.len();
        match code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.secret_selected = self.secret_selected.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.secret_selected = (self.secret_selected + 1).min(n.saturating_sub(1));
            }
            KeyCode::Char('n') => {
                if self.services.is_empty() {
                    self.fail("No services known yet; is the daemon running?", now);
                } else {
                    self.modal = Modal::Secret(self.secret_form(None, None));
                }
            }
            // Enter replaces the selected secret's value.
            KeyCode::Enter => {
                if let Some(s) = self.secrets.get(self.secret_selected).cloned() {
                    self.modal =
                        Modal::Secret(self.secret_form(Some(&s.service), Some(&s.sandbox_id)));
                }
            }
            KeyCode::Char('r') => {
                if let Some(s) = self.secrets.get(self.secret_selected) {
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
                if f.value.is_empty() {
                    f.field = SecretField::Value;
                } else {
                    let service = f.service().to_owned();
                    let (sandbox, label) = f.scope();
                    let (sandbox, label) = (sandbox.to_owned(), label.to_owned());
                    let replace = self
                        .secrets
                        .iter()
                        .any(|s| s.service == service && s.sandbox_id == sandbox);
                    self.notify(format!("Storing the {service} secret for {label}…"), now);
                    return Action::SetSecret {
                        service,
                        sandbox,
                        value: f.value,
                        replace,
                    };
                }
            }
            (KeyCode::Tab | KeyCode::Down, _) => f.field = f.field.step(true),
            (KeyCode::BackTab | KeyCode::Up, _) => f.field = f.field.step(false),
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

/// "all sandboxes", or the sandbox a secret is stored for.
pub fn scope_label(s: &StoredSecret) -> String {
    if s.sandbox_id.is_empty() {
        "all sandboxes".into()
    } else {
        s.sandbox_name.clone()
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
        a.on_key(key(KeyCode::Right), now);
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
    fn enter_attaches_and_x_opens_a_shell() {
        let now = Instant::now();
        let mut a = app_with(vec![sb("1", "a", State::Stopped)]);
        assert_eq!(
            a.on_key(key(KeyCode::Enter), now),
            Action::Attach("1".into())
        );
        assert_eq!(
            a.on_key(key(KeyCode::Char('x')), now),
            Action::Shell("1".into())
        );
        let mut empty = app_with(vec![]);
        assert_eq!(empty.on_key(key(KeyCode::Enter), now), Action::None);
    }

    #[test]
    fn selection_moves_by_rows_and_survives_a_shrinking_list() {
        let now = Instant::now();
        let list: Vec<_> = (0..5)
            .map(|i| sb(&i.to_string(), &format!("s{i}"), State::Stopped))
            .collect();
        let mut a = app_with(list.clone());
        a.columns = 2;
        a.on_key(key(KeyCode::Down), now);
        a.on_key(key(KeyCode::Down), now);
        assert_eq!(a.selected, 4);
        a.on_key(key(KeyCode::Down), now);
        assert_eq!(a.selected, 4, "no row below");
        a.on_key(key(KeyCode::Up), now);
        assert_eq!(a.selected, 2);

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
        a.on_key(key(KeyCode::Char('c')), now);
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
        a.on_key(key(KeyCode::Tab), now); // clone
        a.on_key(key(KeyCode::Char(' ')), now);
        assert_eq!(
            a.on_key(key(KeyCode::Enter), now),
            Action::Create(
                ["run", "codex", "/src/app", "--name", "web", "--clone"]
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

    #[test]
    fn network_rows_merge_and_allow_takes_the_tls_name() {
        let now = Instant::now();
        let mut a = app_with(vec![]);
        a.panel = Panel::Network;
        let entry = |host: &str, sni: &str, seen: i64| LogEntry {
            sandbox_id: "1".into(),
            host: host.into(),
            sni: sni.into(),
            port: 443,
            last_seen_ms: seen,
            ..Default::default()
        };
        a.push_log(entry("10.0.0.1", "api.example.com", 1));
        a.push_log(entry("evil.test", "", 5));
        a.push_log(entry("evil.test", "", 9)); // same row, seen again
        assert_eq!(a.log_rows().len(), 2);
        assert_eq!(
            a.on_key(key(KeyCode::Char('b')), now),
            Action::Deny("evil.test".into())
        );
        a.on_key(key(KeyCode::Down), now);
        assert_eq!(
            a.on_key(key(KeyCode::Char('a')), now),
            Action::Allow("api.example.com".into())
        );
    }

    #[test]
    fn the_log_keeps_the_freshest_rows() {
        let mut a = app_with(vec![]);
        for i in 0..(MAX_LOG + 10) {
            a.push_log(LogEntry {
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
    fn tab_cycles_three_panels() {
        let now = Instant::now();
        let mut a = app_with(vec![]);
        for want in [Panel::Network, Panel::Secrets, Panel::Sandboxes] {
            a.on_key(key(KeyCode::Tab), now);
            assert_eq!(a.panel, want);
        }
        a.on_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT), now);
        assert_eq!(a.panel, Panel::Secrets);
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
    fn enter_on_a_secret_replaces_it_and_r_removes_it_after_a_yes() {
        let now = Instant::now();
        let mut a = secrets_app();
        a.on_key(key(KeyCode::Enter), now);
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
    fn esc_drops_a_typed_secret() {
        let now = Instant::now();
        let mut a = secrets_app();
        a.on_key(key(KeyCode::Enter), now);
        type_str(&mut a, "secret", now);
        assert_eq!(a.on_key(key(KeyCode::Esc), now), Action::None);
        assert_eq!(a.modal, Modal::None);
        a.on_key(key(KeyCode::Enter), now);
        let Modal::Secret(f) = &a.modal else { panic!() };
        assert!(f.value.is_empty());
    }

    #[test]
    fn toasts_expire() {
        let now = Instant::now();
        let mut a = app_with(vec![]);
        a.fail("boom", now);
        assert!(a.toast(now).unwrap().error);
        assert!(a.toast(now + ERROR_FOR).is_none());
    }
}
