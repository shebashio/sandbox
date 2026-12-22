//! `sbx tui`, or `sbx` alone in a terminal: a live dashboard of every
//! sandbox, with the network log beside it.
//!
//! Background tasks poll the daemon (sandboxes and their usage, every
//! second) and follow the policy log; they post to one channel the event
//! loop reads next to the keyboard. Daemon calls a key asks for run as
//! tasks too, so a slow stop never freezes the screen. Attaching, a shell
//! and creating hand the whole terminal to a child `sbx` (`attach`,
//! `shell`, `run`), exactly as if typed, and take it back when it exits.

mod app;
mod logo;
mod logs;
pub(crate) mod ui;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use crossterm::event::{Event, EventStream};
use futures::StreamExt;
use ratatui::DefaultTerminal;
use sbx_proto::v1::{
    AddRulesRequest, CreatePolicyRequest, DeletePolicyRequest, GetPolicyRequest, GetRequest,
    GuestStats, ListPoliciesRequest, ListRequest, ListSecretsRequest, ListSecretsResponse,
    LogEntry, LogRequest, Policy, PortsRequest, RemoveRequest, RemoveRulesRequest,
    RemoveSecretRequest, Sandbox, SandboxStatsRequest, SetCustomSecretRequest, SetSecretRequest,
    StartRequest, State, StopRequest, UsePolicyRequest, remove_rules_request, use_policy_request,
};
use tokio::sync::{Notify, mpsc, watch};

use crate::Client;
use app::{Action, App};

const REFRESH: Duration = Duration::from_secs(1);
const SECRETS_EVERY: u32 = 5;
const LOG_RETRY: Duration = Duration::from_secs(2);
/// Redraws this often anyway, so ages tick and toasts expire.
const REDRAW: Duration = Duration::from_millis(80);

enum Msg {
    Snapshot(Vec<Sandbox>, Vec<(String, GuestStats)>),
    Secrets(ListSecretsResponse),
    Policies(app::PolicySnapshot),
    Offline(String),
    /// The aggregated log, on (re)connecting.
    LogSnapshot(Vec<LogEntry>),
    /// One live event.
    Log(LogEntry),
    /// The activity stream was (re)joined; its events follow.
    ActivityReset,
    /// One command-monitor event.
    Activity(Box<sbx_proto::v1::ProcessEvent>),
    /// A fresh inspection of the sandbox whose details are open.
    Details(String, Result<Box<(Sandbox, Policy)>, String>),
    /// News for the logs view open on this sandbox.
    SandboxLogs(String, logs::Update),
    Done {
        id: Option<String>,
        result: Result<String, String>,
    },
}

/// Runs the dashboard until the user quits. Sandboxes keep running.
pub async fn run(client: Client, home: Option<PathBuf>) -> Result<i32> {
    // In the terminal's cooked moments (a child's prompt), Ctrl-C signals
    // the whole foreground group: the child should get it, not the
    // dashboard. In raw mode it arrives as a key instead.
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    tokio::spawn(async move { while sigint.recv().await.is_some() {} });

    let (tx, rx) = mpsc::channel::<Msg>(256);
    let refresh = Arc::new(Notify::new());
    let (details_tx, details_rx) = watch::channel(None);
    let poller = tokio::spawn(poll(
        client.clone(),
        tx.clone(),
        refresh.clone(),
        details_rx,
    ));
    let follower = tokio::spawn(follow(client.clone(), tx.clone()));
    let watcher = tokio::spawn(follow_activity(client.clone(), tx.clone()));
    let (logs_tx, logs_rx) = watch::channel(None);
    let reader = tokio::spawn(logs::follow(client.clone(), tx.clone(), logs_rx));

    // The create form's default workspace, only if it can be written down
    // exactly: a lossy conversion could name a different directory.
    let cwd = std::env::current_dir()
        .ok()
        .and_then(|p| p.to_str().map(str::to_owned))
        .unwrap_or_default();
    let mut app = App::new(cwd);
    let mut terminal = ratatui::try_init().context("cannot take over the terminal")?;
    let mut links = Links {
        tx,
        rx,
        refresh,
        details: details_tx,
        logs: logs_tx,
    };
    let result = event_loop(
        &mut terminal,
        &mut app,
        &client,
        home.as_deref(),
        &mut links,
    )
    .await;
    ratatui::try_restore().ok();
    poller.abort();
    follower.abort();
    watcher.abort();
    reader.abort();
    result
}

/// The event loop's ends of what joins it to the background tasks.
struct Links {
    tx: mpsc::Sender<Msg>,
    rx: mpsc::Receiver<Msg>,
    /// Wakes the poller for a refresh now.
    refresh: Arc<Notify>,
    /// The sandbox whose details are open, for the poller to inspect.
    details: watch::Sender<Option<String>>,
    /// The sandbox whose logs are open, for their follower.
    logs: watch::Sender<Option<String>>,
}

async fn event_loop(
    terminal: &mut DefaultTerminal,
    app: &mut App,
    client: &Client,
    home: Option<&Path>,
    links: &mut Links,
) -> Result<i32> {
    // One stream for the dashboard's whole life. Dropping one leaves a
    // wake-up pending in crossterm's shared reader, which makes the next
    // read (or cursor query) give up at once. While a child has the
    // terminal nothing polls this stream, so nothing here reads its keys.
    let mut events = EventStream::new();
    let mut redraw = tokio::time::interval(REDRAW);
    loop {
        let size = terminal.size()?;
        app.details_height = ui::details_height(size.height);
        terminal.draw(|f| ui::draw(f, app, Instant::now()))?;
        tokio::select! {
            ev = events.next() => match ev {
                Some(Ok(Event::Key(k))) => {
                    let action = app.on_key(k, Instant::now());
                    // Tell the poller which sandbox to inspect, and fetch it
                    // now rather than on the next tick when one just opened.
                    let want = app.details_id().map(str::to_owned);
                    if links.details.send_if_modified(|cur| {
                        let changed = *cur != want;
                        cur.clone_from(&want);
                        changed
                    }) && want.is_some()
                    {
                        links.refresh.notify_one();
                    }
                    let logs = app.logs_id().map(str::to_owned);
                    links.logs.send_if_modified(|cur| {
                        let changed = *cur != logs;
                        cur.clone_from(&logs);
                        changed
                    });
                    match action {
                        Action::None => {}
                        Action::Quit => return Ok(0),
                        Action::Attach(id) => {
                            hand_over(terminal, app, home, &["attach".into(), id]).await?;
                            links.refresh.notify_one();
                        }
                        Action::Shell(id) => {
                            if let Err(e) = started(terminal, app, client, &id).await {
                                app.fail(e, Instant::now());
                                continue;
                            }
                            hand_over(terminal, app, home, &["shell".into(), id]).await?;
                            links.refresh.notify_one();
                        }
                        Action::Create(args) => {
                            hand_over(terminal, app, home, &args).await?;
                            links.refresh.notify_one();
                        }
                        other => {
                            tokio::spawn(perform(client.clone(), other, links.tx.clone()));
                        }
                    }
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e).context("reading the terminal"),
                None => return Ok(0),
            },
            Some(m) = links.rx.recv() => match m {
                Msg::Snapshot(list, stats) => {
                    app.set_sandboxes(list);
                    app.set_stats(stats);
                }
                Msg::Secrets(r) => app.set_secrets(r),
                Msg::Policies(p) => app.set_policies(p),
                Msg::Offline(why) => app.offline = Some(why),
                Msg::LogSnapshot(entries) => app.replace_log(entries),
                Msg::Log(e) => app.merge_log(e),
                Msg::ActivityReset => app.reset_activity(),
                Msg::Activity(e) => app.add_activity(&e),
                Msg::Details(id, r) => app.set_details(id, r.map(|b| *b)),
                Msg::SandboxLogs(id, u) => app.on_sandbox_logs(&id, u),
                Msg::Done { id, result } => {
                    if let Some(id) = id {
                        app.busy.remove(&id);
                    }
                    match result {
                        Ok(text) => app.notify(text, Instant::now()),
                        Err(text) => app.fail(text, Instant::now()),
                    }
                    links.refresh.notify_one();
                }
            },
            _ = redraw.tick() => {}
        }
    }
}

/// Starts `id` if it is not running, saying so on screen while it boots.
async fn started(
    terminal: &mut DefaultTerminal,
    app: &mut App,
    client: &Client,
    id: &str,
) -> Result<(), String> {
    let mut c = client.sandboxes.clone();
    let s = c
        .get(GetRequest { sandbox: id.into() })
        .await
        .map_err(|e| e.message().to_owned())?
        .into_inner();
    if s.state == i32::from(State::Running) {
        return Ok(());
    }
    app.busy.insert(s.id.clone(), "starting");
    app.notify(format!("Starting {}…", s.name), Instant::now());
    terminal
        .draw(|f| ui::draw(f, app, Instant::now()))
        .map_err(|e| e.to_string())?;
    let r = c
        .start(StartRequest {
            sandbox: s.id.clone(),
        })
        .await;
    app.busy.remove(&s.id);
    r.map(drop).map_err(|e| e.message().to_owned())
}

/// Gives the terminal to `sbx <args>` until it exits, then takes it back.
async fn hand_over(
    terminal: &mut DefaultTerminal,
    app: &mut App,
    home: Option<&Path>,
    args: &[String],
) -> Result<()> {
    ratatui::try_restore()?;
    let status = async {
        let exe = std::env::current_exe().context("cannot find the sbx executable")?;
        let mut cmd = tokio::process::Command::new(exe);
        cmd.arg("--local");
        if let Some(h) = home {
            cmd.arg("--home").arg(h);
        }
        cmd.args(args).status().await.context("cannot run sbx")
    }
    .await;
    // A fresh full-screen terminal redraws everything on its next frame.
    // (`Terminal::clear` would ask the terminal where its cursor is, and
    // that answer can arrive late after a child has had the terminal.)
    crossterm::terminal::enable_raw_mode()?;
    crossterm::execute!(
        std::io::stdout(),
        crossterm::terminal::EnterAlternateScreen,
        crossterm::terminal::Clear(crossterm::terminal::ClearType::All)
    )?;
    *terminal = ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(std::io::stdout()))?;
    match status {
        Ok(s) if s.success() => {}
        Ok(s) => app.fail(
            format!(
                "sbx {} exited with {}",
                args.first().map_or("", String::as_str),
                s.code()
                    .map_or_else(|| "a signal".to_owned(), |c| c.to_string())
            ),
            Instant::now(),
        ),
        Err(e) => app.fail(format!("{e:#}"), Instant::now()),
    }
    Ok(())
}

/// Carries out a daemon call a key asked for, and reports how it went.
async fn perform(client: Client, action: Action, tx: mpsc::Sender<Msg>) {
    let (id, result) = match action {
        Action::Start(id) => {
            let r = client
                .sandboxes
                .clone()
                .start(StartRequest {
                    sandbox: id.clone(),
                })
                .await;
            (
                Some(id),
                r.map(|s| format!("{} running", s.into_inner().name)),
            )
        }
        Action::Stop(id) => {
            let r = client
                .sandboxes
                .clone()
                .stop(StopRequest {
                    sandbox: id.clone(),
                    force: false,
                })
                .await;
            (
                Some(id),
                r.map(|s| format!("{} stopped", s.into_inner().name)),
            )
        }
        Action::Remove(id) => {
            let result = remove(&client, &id).await;
            let _ = tx
                .send(Msg::Done {
                    id: Some(id),
                    result,
                })
                .await;
            return;
        }
        Action::SetSecret {
            service,
            sandbox,
            value,
            replace,
        } => {
            let r = client
                .secrets
                .clone()
                .set(SetSecretRequest {
                    service: service.clone(),
                    sandbox: sandbox.clone(),
                    value: value.expose().to_owned(),
                    force: replace,
                })
                .await;
            drop(value);
            if let Err(e) = &r
                && e.code() == tonic::Code::FailedPrecondition
                && !replace
            {
                let _ = tx
                    .send(Msg::Done {
                        id: None,
                        result: Err(format!(
                            "A {service} secret is already stored there; nothing changed. \
                             Select it and press enter to replace it."
                        )),
                    })
                    .await;
                return;
            }
            let scope = if sandbox.is_empty() {
                app::GLOBAL_SCOPE.to_owned()
            } else {
                "its sandbox".to_owned()
            };
            (
                None,
                r.map(|r| {
                    let verb = if r.into_inner().replaced {
                        "Replaced"
                    } else {
                        "Stored"
                    };
                    format!("{verb} the {service} secret for {scope}")
                }),
            )
        }
        Action::SetCustomSecret {
            env,
            hosts,
            headers,
            sandbox,
            value,
            replace,
        } => {
            let r = client
                .secrets
                .clone()
                .set_custom(SetCustomSecretRequest {
                    hosts,
                    env: env.clone(),
                    headers,
                    sandbox: sandbox.clone(),
                    value: value.expose().to_owned(),
                    force: replace,
                })
                .await;
            drop(value);
            if let Err(e) = &r
                && e.code() == tonic::Code::FailedPrecondition
                && !replace
            {
                let _ = tx
                    .send(Msg::Done {
                        id: None,
                        result: Err(format!(
                            "A custom secret for {env} is already stored there; nothing \
                             changed. Select it and press enter to replace it."
                        )),
                    })
                    .await;
                return;
            }
            let r = match r {
                Ok(r) => r.into_inner(),
                Err(e) => {
                    let _ = tx
                        .send(Msg::Done {
                            id: None,
                            result: Err(e.message().to_owned()),
                        })
                        .await;
                    return;
                }
            };
            let verb = if r.replaced { "Replaced" } else { "Stored" };
            // Blocked hosts come back as a warning, which stays up longer:
            // a secret never opens a host, so it is not used there.
            let result = if r.blocked.is_empty() {
                Ok(format!(
                    "{verb} {}: sandboxes see a placeholder in {env}, sent as the value only to {}",
                    r.name,
                    r.hosts.join(", ")
                ))
            } else {
                Err(format!(
                    "{verb} {}, but the network policy blocks {}, so it is not used there. \
                     Allow it with: sbx policy allow network {}{}",
                    r.name,
                    r.blocked.join(", "),
                    r.blocked.join(","),
                    if sandbox.is_empty() {
                        String::new()
                    } else {
                        format!(" --sandbox {sandbox}")
                    }
                ))
            };
            let _ = tx.send(Msg::Done { id: None, result }).await;
            return;
        }
        Action::AddRules {
            decision,
            resources,
            sandbox,
            policy,
        } => {
            let r = client
                .policies
                .clone()
                .add_rules(AddRulesRequest {
                    decision: decision.into(),
                    resources,
                    sandbox,
                    policy,
                })
                .await;
            (
                None,
                r.map(|r| {
                    let rules = r.into_inner().rules;
                    let ids: Vec<String> = rules.iter().map(|r| r.id.clone()).collect();
                    match rules.first() {
                        Some(first) => {
                            format!("Saved {} for {}", ids.join(", "), app::rule_scope(first))
                        }
                        None => "Saved".into(),
                    }
                }),
            )
        }
        Action::RemoveRule(id) => {
            let r = client
                .policies
                .clone()
                .remove_rules(RemoveRulesRequest {
                    by: Some(remove_rules_request::By::Id(id.clone())),
                    sandbox: String::new(),
                    policy: String::new(),
                })
                .await;
            (None, r.map(|_| format!("Removed rule {id}")))
        }
        Action::CreatePolicy { name, from } => {
            let r = client
                .policies
                .clone()
                .create_policy(CreatePolicyRequest {
                    name,
                    from: from.clone(),
                })
                .await;
            (
                None,
                r.map(|p| {
                    let p = p.into_inner();
                    format!("Created {} from {from} ({} rules)", p.name, p.rule_count)
                }),
            )
        }
        Action::DeletePolicy(name) => {
            let r = client
                .policies
                .clone()
                .delete_policy(DeletePolicyRequest { name: name.clone() })
                .await;
            (None, r.map(|_| format!("Deleted {name}")))
        }
        Action::UsePolicy { name, sandbox } => {
            let target = if sandbox.is_empty() {
                use_policy_request::Target::Default(true)
            } else {
                use_policy_request::Target::Sandbox(sandbox.clone())
            };
            let r = client
                .policies
                .clone()
                .use_policy(UsePolicyRequest {
                    name: name.clone(),
                    target: Some(target),
                })
                .await;
            (
                None,
                r.map(|_| {
                    if sandbox.is_empty() {
                        format!("{name} is the default")
                    } else {
                        format!("Swapped to {name}; new connections follow it")
                    }
                }),
            )
        }
        Action::PublishPort { id, spec } => (None, ports(&client, &id, spec, true).await),
        Action::UnpublishPort { id, spec } => (None, ports(&client, &id, spec, false).await),
        Action::RemoveSecret { service, sandbox } => {
            let r = client
                .secrets
                .clone()
                .remove(RemoveSecretRequest {
                    service: service.clone(),
                    sandbox,
                })
                .await;
            (None, r.map(|_| format!("Removed the {service} secret")))
        }
        Action::None | Action::Quit | Action::Attach(_) | Action::Shell(_) | Action::Create(_) => {
            return;
        }
    };
    let result = result.map_err(|s| s.message().to_owned());
    let _ = tx.send(Msg::Done { id, result }).await;
}

async fn remove(client: &Client, id: &str) -> Result<String, String> {
    let mut c = client.sandboxes.clone();
    let s = c
        .get(GetRequest { sandbox: id.into() })
        .await
        .map_err(|e| e.message().to_owned())?
        .into_inner();
    c.remove(RemoveRequest {
        sandbox: s.id.clone(),
        force: true,
    })
    .await
    .map_err(|e| e.message().to_owned())?;
    // Fail closed: the record found must be the one the user confirmed.
    if s.id != id {
        return Err(format!(
            "{} no longer names the sandbox you chose; nothing removed",
            id
        ));
    }
    if s.git_clone {
        let remote = sbx_proto::workspace::remote_name(&s.name);
        if let Err(e) = crate::git::remove_remote(Path::new(&s.workspace), &s.name) {
            return Err(format!(
                "removed {}, but not git remote {remote}: {e:#}",
                s.name
            ));
        }
    }
    Ok(format!("Removed {}", s.name))
}

/// Publishes or unpublishes `spec` on the sandbox with exactly this id.
async fn ports(
    client: &Client,
    id: &str,
    spec: String,
    publish: bool,
) -> Result<String, tonic::Status> {
    let mut c = client.sandboxes.clone();
    let s = c.get(GetRequest { sandbox: id.into() }).await?.into_inner();
    // Fail closed, as for removal: only the sandbox the view was opened on.
    if s.id != id {
        return Err(tonic::Status::failed_precondition(format!(
            "{id} no longer names the sandbox you opened; no port changed"
        )));
    }
    let req = PortsRequest {
        sandbox: s.id,
        specs: vec![spec.clone()],
    };
    let shown = |r: tonic::Response<sbx_proto::v1::PortsResponse>| {
        r.into_inner()
            .ports
            .iter()
            .map(crate::ports::display)
            .collect::<Vec<_>>()
            .join(", ")
    };
    if publish {
        let got = shown(c.publish_ports(req).await?);
        Ok(format!("Published {got} on {}", s.name))
    } else {
        let gone = shown(c.unpublish_ports(req).await?);
        Ok(if gone.is_empty() {
            format!("Nothing on {} matched {spec}", s.name)
        } else {
            format!("Unpublished {gone} on {}", s.name)
        })
    }
}

/// Posts the sandbox list and their usage every [`REFRESH`], and the
/// stored secrets every [`SECRETS_EVERY`] refreshes (listing them reads
/// the keychain); both at once when `now` is notified.
async fn poll(
    client: Client,
    tx: mpsc::Sender<Msg>,
    now: Arc<Notify>,
    details: watch::Receiver<Option<String>>,
) {
    let mut inspector = client.clone();
    let mut sandboxes = client.sandboxes.clone();
    let mut secrets = client.secrets.clone();
    let mut policies = client.policies.clone();
    let mut tick: u32 = 0;
    let mut woken = true;
    loop {
        let msg = match sandboxes.list(ListRequest::default()).await {
            Ok(list) => {
                // An older daemon has no Stats: show no usage, not an error.
                let stats = sandboxes
                    .stats(SandboxStatsRequest {})
                    .await
                    .map(|r| {
                        r.into_inner()
                            .sandboxes
                            .into_iter()
                            .filter_map(|s| Some((s.sandbox_id, s.stats?)))
                            .collect()
                    })
                    .unwrap_or_default();
                Msg::Snapshot(list.into_inner().sandboxes, stats)
            }
            Err(e) => Msg::Offline(e.message().to_owned()),
        };
        if tx.send(msg).await.is_err() {
            return;
        }
        // After the sandboxes, so a sandbox's secret never arrives before
        // the sandbox it belongs to.
        if (woken || tick.is_multiple_of(SECRETS_EVERY))
            && let Ok(r) = secrets.list(ListSecretsRequest::default()).await
            && tx.send(Msg::Secrets(r.into_inner())).await.is_err()
        {
            return;
        }
        if let Some(p) = policy_snapshot(&mut policies).await
            && tx.send(Msg::Policies(p)).await.is_err()
        {
            return;
        }
        // The open details view, every refresh: it shows live ports and state.
        let open = details.borrow().clone();
        if let Some(id) = open {
            let r = crate::inspect::fetch(&mut inspector, &id)
                .await
                .map(Box::new)
                .map_err(|e| format!("{e:#}"));
            if tx.send(Msg::Details(id, r)).await.is_err() {
                return;
            }
        }
        tick = tick.wrapping_add(1);
        woken = tokio::select! {
            () = tokio::time::sleep(REFRESH) => false,
            () = now.notified() => true,
        };
    }
}

/// Every policy and its rules, and the rules in force overall; `None`
/// when the daemon could not say.
async fn policy_snapshot(
    policies: &mut sbx_proto::v1::policies_client::PoliciesClient<tonic::transport::Channel>,
) -> Option<app::PolicySnapshot> {
    let whole = policies
        .get(GetPolicyRequest::default())
        .await
        .ok()?
        .into_inner();
    let list = policies
        .list_policies(ListPoliciesRequest {})
        .await
        .ok()?
        .into_inner()
        .policies;
    let mut rules = std::collections::BTreeMap::new();
    for p in &list {
        // One that went away between the calls is left out.
        if let Ok(got) = policies
            .get(GetPolicyRequest {
                sandbox: String::new(),
                policy: p.name.clone(),
            })
            .await
        {
            rules.insert(p.name.clone(), got.into_inner().rules);
        }
    }
    Some(app::PolicySnapshot { whole, list, rules })
}

/// Posts what sandboxes ran (the most recent held), then each program as it
/// starts or ends; rejoins if the daemon goes away.
async fn follow_activity(client: Client, tx: mpsc::Sender<Msg>) {
    let mut sandboxes = client.sandboxes;
    loop {
        let joined = sandboxes
            .activity(sbx_proto::v1::SandboxActivityRequest {
                sandbox: String::new(),
                limit: u32::try_from(app::MAX_ACTIVITY).unwrap_or(u32::MAX),
                follow: true,
            })
            .await;
        if let Ok(live) = joined {
            if tx.send(Msg::ActivityReset).await.is_err() {
                return;
            }
            let mut live = live.into_inner();
            while let Ok(Some(e)) = live.message().await {
                if tx.send(Msg::Activity(Box::new(e))).await.is_err() {
                    return;
                }
            }
        }
        tokio::time::sleep(LOG_RETRY).await;
    }
}

/// Posts the recent network log, then every update to it as it happens;
/// reconnects if the daemon goes away.
async fn follow(client: Client, tx: mpsc::Sender<Msg>) {
    let mut policies = client.policies;
    loop {
        if let Ok(log) = policies
            .log(LogRequest {
                sandbox: String::new(),
                limit: 200,
            })
            .await
            && tx
                .send(Msg::LogSnapshot(log.into_inner().entries))
                .await
                .is_err()
        {
            return;
        }
        if let Ok(live) = policies.follow_log(LogRequest::default()).await {
            let mut live = live.into_inner();
            while let Ok(Some(e)) = live.message().await {
                if tx.send(Msg::Log(e)).await.is_err() {
                    return;
                }
            }
        }
        tokio::time::sleep(LOG_RETRY).await;
    }
}
