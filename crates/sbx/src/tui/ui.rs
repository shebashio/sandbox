//! Drawing the dashboard. SHE BASH palette: black ground, greys for
//! structure, and green spent on one thing at a time: what is selected
//! or running.

use std::time::Instant;

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, Paragraph, Row, Table, TableState, Wrap,
};
use sbx_proto::v1::{Decision, LogEntry, PolicyRule, Sandbox, State, StoredSecret};

use super::app::{
    App, CreateForm, DetailsSub, DetailsView, Field, Modal, Panel, PolicyForm, PolicyPick,
    RuleForm, SecretField, SecretForm, TEMPLATES, Usage, rule_scope, scope_label, target,
};
use super::logo;
use super::logs::LogsView;
use crate::inspect::{Change, sections};

const GREEN: Color = Color::Rgb(0x73, 0xef, 0x4b);
const DARK_GREY: Color = Color::Rgb(0x35, 0x35, 0x34);
const GREY: Color = Color::Rgb(0xd1, 0xd1, 0xd1);
const MUTED: Color = Color::Rgb(0x8a, 0x8a, 0x88);
const RED: Color = Color::Rgb(0xff, 0x5f, 0x56);

/// Rows the banner (facts and the spinning mark) takes above the tabs.
const BANNER: u16 = 6;
/// Below this many rows the banner gives its room to the panels.
const BANNER_MIN_ROWS: u16 = 26;

pub fn draw(f: &mut Frame, app: &App, now: Instant) {
    let area = f.area();
    f.render_widget(
        Block::new().style(Style::new().bg(Color::Black).fg(GREY)),
        area,
    );
    let banner_rows = banner_rows(area.height);
    let [banner_area, top, body, toast, footer] = Layout::vertical([
        Constraint::Length(banner_rows),
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(area);
    if banner_rows > 0 {
        banner(f, app, banner_area, now);
    }
    header(f, app, top, banner_rows == 0);
    if let Modal::Details(v) = &app.modal {
        details(f, app, body, v);
    } else {
        panel(f, app, body);
    }
    if let Some(t) = app.toast(now) {
        let style = if t.error {
            Style::new().fg(RED).add_modifier(Modifier::BOLD)
        } else {
            Style::new().fg(Color::White)
        };
        let mark = if t.error { "✗ " } else { "› " };
        f.render_widget(
            Paragraph::new(format!(" {mark}{}", t.text)).style(style),
            toast,
        );
    } else if let Some(why) = &app.offline {
        f.render_widget(
            Paragraph::new(format!(" ✗ daemon: {why}")).style(Style::new().fg(RED)),
            toast,
        );
    }
    keys(f, app, footer);
    match &app.modal {
        Modal::None => {}
        Modal::Details(_) => {}
        Modal::Help => help(f, area),
        Modal::ConfirmQuit => confirm(
            f,
            area,
            "Quit?",
            "Sandboxes keep running.  y to quit, any other key to stay.",
        ),
        Modal::ConfirmRemove { name, .. } => confirm(
            f,
            area,
            "Remove sandbox",
            &format!("Remove {name} and its disks? It is stopped first if it runs.  y / n"),
        ),
        Modal::Create(form) => create(f, area, form),
        Modal::Secret(form) => secret_form(f, area, form),
        Modal::ConfirmRule {
            allow,
            resource,
            seen_from,
            policy,
            ..
        } => {
            let kind = if *allow { "allow" } else { "deny" };
            let text = if policy.is_empty() {
                format!(
                    "Save a {kind} rule for exactly {resource}, for {seen_from} only? Its policy is built-in, so the rule is the sandbox's own.  y / n"
                )
            } else {
                format!(
                    "Save a {kind} rule for exactly {resource} in the {policy} policy? It applies to every sandbox that uses {policy} (seen from {seen_from}).  y / n"
                )
            };
            confirm(
                f,
                area,
                if *allow { "Allow rule" } else { "Deny rule" },
                &text,
            );
        }
        Modal::NewPolicy(form) => policy_form(f, area, form),
        Modal::ConfirmDefault { name, previous } => confirm(
            f,
            area,
            "Default policy",
            &format!(
                "Make {name} the default{}? Sandboxes never given a policy switch to it on their next connection, and new ones start with it.  y / n",
                if previous.is_empty() {
                    String::new()
                } else {
                    format!(" instead of {previous}")
                }
            ),
        ),
        Modal::ConfirmDeletePolicy(name) => confirm(
            f,
            area,
            "Delete policy",
            &format!("Delete the {name} policy and its rules? No sandbox uses it.  y / n"),
        ),
        Modal::Rule(form) => rule_form(f, area, form),
        Modal::ConfirmRemoveRule { summary, .. } => confirm(
            f,
            area,
            "Remove rule",
            &format!(
                "Remove {summary}? Sandboxes it covered fall back to the other rules at once.  y / n"
            ),
        ),
        Modal::ConfirmRemoveSecret { service, label, .. } => confirm(
            f,
            area,
            "Remove secret",
            &format!(
                "Remove the {service} secret for {label}? Its sandboxes lose it on their next request.  y / n"
            ),
        ),
    }
}

/// The current tab: its list, or the row opened from it.
fn panel(f: &mut Frame, app: &App, body: Rect) {
    match (app.panel, app.drilled) {
        (Panel::Network, true) => match app
            .log_selected()
            .and_then(|i| app.log_rows().get(i).copied())
        {
            Some(e) => connection(f, body, e),
            None => network(f, app, body),
        },
        (Panel::Activity, true) => match app.picked_activity() {
            Some(i) => program(f, app, body, i),
            None => activity(f, app, body),
        },
        (Panel::Policy, true) => match app.picked_rule() {
            Some(r) => rule_item(f, body, r),
            None => policy_rules(f, app, body),
        },
        (Panel::Secrets, true) => match app.picked_secret() {
            Some(s) => secret_item(f, body, s),
            None => secrets(f, app, body),
        },
        (Panel::Sandboxes, _) => sandboxes(f, app, body),
        (Panel::Network, _) => network(f, app, body),
        (Panel::Activity, _) => activity(f, app, body),
        (Panel::Policy, _) if app.policy_open.is_some() => policy_rules(f, app, body),
        (Panel::Policy, _) => policies(f, app, body),
        (Panel::Secrets, _) => secrets(f, app, body),
    }
}

/// Keep the spinning SBX mark on the left and the aligned facts on the right.
fn banner(f: &mut Frame, app: &App, area: Rect, now: Instant) {
    let running: Vec<&Sandbox> = app
        .sandboxes
        .iter()
        .filter(|s| s.state == i32::from(State::Running))
        .collect();
    let usage: Vec<&Usage> = running
        .iter()
        .filter_map(|s| app.usage.get(&s.id))
        .collect();
    let cpu: Vec<f64> = usage.iter().filter_map(|u| u.cpu_pct).collect();
    let cpu = if cpu.is_empty() {
        "—".to_owned()
    } else {
        format!("{:.0}% avg", cpu.iter().sum::<f64>() / cpu.len() as f64)
    };
    let mem = if usage.is_empty() {
        "—".to_owned()
    } else {
        format!(
            "{} / {}",
            bytes(usage.iter().map(|u| u.mem_used).sum()),
            bytes(usage.iter().map(|u| u.mem_total).sum())
        )
    };
    let custom = app.policies().iter().filter(|p| !p.builtin).count();
    let policy = match (&app.policy, app.default_policy()) {
        (None, _) => "—".to_owned(),
        (Some(_), Some(d)) => format!("default {} · {custom} custom", d.name),
        (Some(_), None) => format!("no default · {custom} custom"),
    };
    let fact = |key: &'static str, value: String| {
        Line::from(vec![
            Span::styled(format!(" {key:<10}"), Style::new().fg(MUTED)),
            Span::styled(value, Style::new().fg(Color::White)),
        ])
    };
    let facts = vec![
        Line::from(Span::styled(
            " SHE BASH Sandbox",
            Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
        )),
        fact(
            "Sandboxes",
            format!("{} · {} running", app.sandboxes.len(), running.len()),
        ),
        fact("CPU", cpu),
        fact("Memory", mem),
        fact("Policy", policy),
        fact("Version", env!("CARGO_PKG_VERSION").to_owned()),
    ];
    // Let long policies use the gap without shifting the logo or clipping the stats.
    let mark_width = logo::width(area.width);
    let available = area.width - mark_width;
    let facts_width = if mark_width == 0 {
        available
    } else {
        let longest = facts.iter().map(Line::width).max().unwrap_or_default();
        longest.clamp(usize::from(logo::FACTS_WIDTH), usize::from(available)) as u16
    };
    let [mark_area, _, facts_area] = Layout::horizontal([
        Constraint::Length(mark_width),
        Constraint::Min(0),
        Constraint::Length(facts_width),
    ])
    .areas(area);
    f.render_widget(Paragraph::new(facts), facts_area);
    f.render_widget(
        logo::Logo(now.saturating_duration_since(app.started)),
        mark_area,
    );
}

/// The tabs; with `brief` (no banner above) also the title and counts.
fn header(f: &mut Frame, app: &App, area: Rect, brief: bool) {
    let tab = |label: &'static str, on: bool| {
        if on {
            Span::styled(
                format!(" {label} "),
                Style::new()
                    .fg(Color::Black)
                    .bg(GREEN)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(format!(" {label} "), Style::new().fg(MUTED))
        }
    };
    let running = app
        .sandboxes
        .iter()
        .filter(|s| s.state == i32::from(State::Running))
        .count();
    let title = if brief { " SHE BASH Sandbox  " } else { " " };
    let left = Line::from(vec![
        Span::styled(
            title,
            Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
        ),
        tab("Sandboxes", app.panel == Panel::Sandboxes),
        Span::raw(" "),
        tab("Network", app.panel == Panel::Network),
        Span::raw(" "),
        tab("Activity", app.panel == Panel::Activity),
        Span::raw(" "),
        tab("Policy", app.panel == Panel::Policy),
        Span::raw(" "),
        tab("Secrets", app.panel == Panel::Secrets),
    ]);
    let right = Line::from(format!(
        "{running} running · {} total ",
        app.sandboxes.len()
    ))
    .alignment(Alignment::Right)
    .style(Style::new().fg(MUTED));
    f.render_widget(Paragraph::new(left), area);
    if brief {
        f.render_widget(Paragraph::new(right), area);
    } else if let Some(crumb) = crumb(app) {
        f.render_widget(
            Paragraph::new(
                Line::from(vec![
                    Span::styled("‹ ", Style::new().fg(MUTED)),
                    Span::styled(crumb, Style::new().fg(Color::White)),
                    Span::styled(" ›  esc back ", Style::new().fg(MUTED)),
                ])
                .alignment(Alignment::Right),
            ),
            area,
        );
    }
}

/// What the current tab has drilled into, if anything.
fn crumb(app: &App) -> Option<String> {
    match (&app.modal, app.panel, app.drilled) {
        (Modal::Details(v), ..) => Some(v.name.clone()),
        (_, Panel::Network, true) => app
            .log_selected()
            .and_then(|i| app.log_rows().get(i).map(|e| target(e))),
        (_, Panel::Policy, true) => app.picked_rule().map(|r| {
            format!(
                "{} › rule {}",
                app.policy_open.as_deref().unwrap_or_default(),
                r.id
            )
        }),
        (_, Panel::Activity, true) => app.picked_activity().map(|i| match i {
            crate::activity::Item::Run(r) => r.exe.clone(),
            crate::activity::Item::Lost { .. } => "events lost".to_owned(),
        }),
        (_, Panel::Policy, false) => app.policy_open.clone(),
        (_, Panel::Secrets, true) => app.picked_secret().map(|s| s.service.clone()),
        _ => None,
    }
}

fn sandboxes(f: &mut Frame, app: &App, area: Rect) {
    if app.sandboxes.is_empty() {
        let text = vec![
            Line::from(""),
            Line::from("No sandboxes yet.").style(Style::new().fg(Color::White)),
            Line::from(""),
            Line::from("Press c to create one, or run `sbx run claude .` in a project."),
        ];
        f.render_widget(
            Paragraph::new(text)
                .alignment(Alignment::Center)
                .style(Style::new().fg(MUTED)),
            area,
        );
        return;
    }
    let now = crate::unix_now();
    let shown = app.sandbox_rows();
    let count = shown.len();
    let rows = shown.into_iter().map(|(_, s)| {
        let state = State::try_from(s.state).unwrap_or(State::Unspecified);
        let running = state == State::Running;
        let label = app
            .busy
            .get(&s.id)
            .copied()
            .unwrap_or_else(|| state_label(state));
        let state_cell = if state == State::Error {
            Span::styled(label.to_owned(), Style::new().fg(RED))
        } else {
            Span::styled(
                format!("● {label}"),
                Style::new().fg(if running { GREEN } else { MUTED }),
            )
        };
        let usage = app.usage.get(&s.id).filter(|_| running);
        let cpu = usage
            .and_then(|u| u.cpu_pct)
            .map_or_else(|| "—".to_owned(), |p| format!("{p:.0}%"));
        let limit = bytes(s.memory_mib.saturating_mul(1 << 20));
        let mem = match usage {
            Some(u) if u.mem_total > 0 => format!("{} / {}", bytes(u.mem_used), bytes(u.mem_total)),
            _ => format!("— / {limit}"),
        };
        Row::new(vec![
            Line::from(Span::styled(
                s.name.clone(),
                Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
            )),
            Line::from(state_cell),
            Line::from(s.template.clone()),
            Line::from(s.cpus.to_string()),
            Line::from(cpu),
            Line::from(mem),
            Line::from(ports(s)).style(Style::new().fg(MUTED)),
            Line::from(if s.policy.is_empty() {
                Span::styled("none", Style::new().fg(RED))
            } else {
                Span::raw(s.policy.clone())
            }),
            Line::from(home_relative(&s.workspace)),
            Line::from(age(s.created_at_unix, now)).style(Style::new().fg(MUTED)),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(24),
            Constraint::Length(11),
            Constraint::Length(8),
            Constraint::Length(4),
            Constraint::Length(5),
            Constraint::Length(13),
            Constraint::Min(16),
            Constraint::Length(12),
            Constraint::Min(16),
            Constraint::Length(5),
        ],
    )
    .header(
        Row::new([
            "NAME",
            "STATE",
            "AGENT",
            "CPUS",
            "CPU",
            "MEMORY",
            "PORTS",
            "POLICY",
            "WORKSPACE",
            "AGE",
        ])
        .style(Style::new().fg(MUTED).add_modifier(Modifier::BOLD)),
    );
    let mut state = TableState::new().with_selected(app.sandbox_row());
    f.render_stateful_widget(
        list(table, app, count, app.sandboxes.len()),
        area,
        &mut state,
    );
}

/// The look every tab's list shares: a highlighted row with a green bar,
/// and k9s-style, the `/` filter on the top border with how many rows it
/// shows of how many.
fn list<'a>(table: Table<'a>, app: &App, shown: usize, total: usize) -> Table<'a> {
    let mut block = Block::new()
        .borders(Borders::TOP)
        .border_style(Style::new().fg(DARK_GREY));
    if app.filtering || !app.filter().is_empty() {
        block = block.title(Line::from(vec![
            Span::styled(" /", Style::new().fg(GREEN)),
            Span::styled(
                app.filter().to_owned(),
                Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
            ),
            Span::styled(if app.filtering { "▏" } else { "" }, Style::new().fg(GREEN)),
            Span::styled(format!("  {shown} of {total} "), Style::new().fg(MUTED)),
        ]));
    }
    table
        .row_highlight_style(Style::new().bg(DARK_GREY).fg(Color::White))
        .highlight_symbol(Span::styled("▌", Style::new().fg(GREEN)))
        .block(block)
}

/// One row of a tab in full, k9s describe-style: labelled fields.
fn item(f: &mut Frame, area: Rect, title: &str, fields: Vec<(&'static str, String)>) {
    let block = Block::new()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(GREEN))
        .title(Span::styled(
            format!(" {title} "),
            Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
        ))
        .padding(ratatui::widgets::Padding::new(2, 2, 1, 1));
    let lines: Vec<Line> = fields
        .into_iter()
        .map(|(k, v)| {
            Line::from(vec![
                Span::styled(format!("{k:<16}"), Style::new().fg(MUTED)),
                Span::styled(v, Style::new().fg(Color::White)),
            ])
        })
        .collect();
    f.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn or_dash(s: &str) -> String {
    if s.is_empty() {
        "—".to_owned()
    } else {
        s.to_owned()
    }
}

fn connection(f: &mut Frame, area: Rect, e: &LogEntry) {
    let now_ms = crate::unix_now().saturating_mul(1000);
    let dest = if e.port == 0 {
        format!("{} (dns)", target(e))
    } else {
        format!("{}:{}", target(e), e.port)
    };
    item(
        f,
        area,
        &dest,
        vec![
            (
                "Verdict",
                if e.allowed { "allowed" } else { "blocked" }.to_owned(),
            ),
            ("Sandbox", e.sandbox_name.clone()),
            ("Host", or_dash(&e.host)),
            ("TLS name (SNI)", or_dash(&e.sni)),
            (
                "Port",
                if e.port == 0 {
                    "— (dns)".to_owned()
                } else {
                    e.port.to_string()
                },
            ),
            (
                "Rule",
                if e.rule.is_empty() {
                    "—".to_owned()
                } else {
                    format!("{} ({})", e.rule, e.rule_id)
                },
            ),
            ("Reason", or_dash(&e.reason)),
            ("Hits", e.count.to_string()),
            (
                "First seen",
                format!("{} ago", age(e.first_seen_ms / 1000, now_ms / 1000)),
            ),
            (
                "Last seen",
                format!("{} ago", age(e.last_seen_ms / 1000, now_ms / 1000)),
            ),
            (
                "Sent / received",
                format!("{} / {}", bytes(e.bytes_up), bytes(e.bytes_down)),
            ),
        ],
    );
}

fn rule_item(f: &mut Frame, area: Rect, r: &PolicyRule) {
    let deny = r.decision == i32::from(Decision::Deny);
    item(
        f,
        area,
        &format!("Rule {}", r.id),
        vec![
            ("Decision", if deny { "deny" } else { "allow" }.to_owned()),
            ("Resource", r.resource.clone()),
            ("Origin", r.origin.clone()),
            ("Scope", rule_scope(r)),
            ("", String::new()),
            (
                "",
                if deny {
                    "A deny rule wins over every allow rule that covers the same host.".to_owned()
                } else {
                    "Sandboxes may connect here, unless a deny rule covers it.".to_owned()
                },
            ),
        ],
    );
}

fn secret_item(f: &mut Frame, area: Rect, s: &StoredSecret) {
    let mut fields = vec![
        ("Service", s.service.clone()),
        ("Scope", scope_label(s)),
        ("Value", "•••••• stored (never shown)".to_owned()),
        ("Env in sandbox", s.env.join(", ")),
        ("Sent only to", s.hosts.join(", ")),
    ];
    if s.custom {
        let headers = if s.default_headers || s.headers.is_empty() {
            "the defaults".to_owned()
        } else {
            s.headers.join(", ")
        };
        fields.push(("Headers", headers));
    }
    fields.push(("", String::new()));
    fields.push((
        "",
        "Sandboxes see a placeholder; the gateway on this Mac sends the value.".to_owned(),
    ));
    item(f, area, &s.service, fields);
}

fn network(f: &mut Frame, app: &App, area: Rect) {
    let rows = app.log_rows();
    let shown = rows.len();
    if app.log_total() == 0 {
        f.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from("No network activity yet."),
                Line::from(""),
                Line::from(
                    "Connections that sandboxes make, allowed or blocked, show up here live.",
                ),
            ])
            .alignment(Alignment::Center)
            .style(Style::new().fg(MUTED)),
            area,
        );
        return;
    }
    let now_ms = crate::unix_now().saturating_mul(1000);
    let table_rows = rows.iter().map(|e| {
        let verdict = if e.allowed {
            Span::styled("ALLOW", Style::new().fg(GREY))
        } else {
            Span::styled("BLOCK", Style::new().fg(RED).add_modifier(Modifier::BOLD))
        };
        let dest = if e.port == 0 {
            format!("{} (dns)", target(e))
        } else {
            format!("{}:{}", target(e), e.port)
        };
        Row::new(vec![
            Line::from(age(e.last_seen_ms / 1000, now_ms / 1000)),
            Line::from(e.sandbox_name.clone()),
            Line::from(verdict),
            Line::from(dest),
            Line::from(e.count.to_string()),
            Line::from(if e.rule.is_empty() {
                e.reason.clone()
            } else {
                e.rule.clone()
            }),
        ])
    });
    let table = Table::new(
        table_rows,
        [
            Constraint::Length(6),
            Constraint::Length(24),
            Constraint::Length(6),
            Constraint::Min(30),
            Constraint::Length(6),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(["SEEN", "SANDBOX", "", "DESTINATION", "HITS", "RULE"])
            .style(Style::new().fg(MUTED).add_modifier(Modifier::BOLD)),
    );
    let mut state = TableState::new().with_selected(app.log_selected());
    f.render_stateful_widget(list(table, app, shown, app.log_total()), area, &mut state);
}

/// The Activity tab: every program sandboxes started, the latest first.
fn activity(f: &mut Frame, app: &App, area: Rect) {
    use crate::activity::{Item, clock, duration, session_label, user};
    let rows = app.activity_rows();
    let shown = rows.len();
    if app.activity_total() == 0 {
        f.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from("Nothing has run yet."),
                Line::from(""),
                Line::from(
                    "Every program a running sandbox starts shows up here live: the agent's \
                     commands, sbx exec, and the system's own.",
                ),
                Line::from(
                    "A sandbox made before the command monitor needs `sbx upgrade` (stopped) first.",
                ),
            ])
            .alignment(Alignment::Center)
            .style(Style::new().fg(MUTED)),
            area,
        );
        return;
    }
    let table_rows = rows.iter().map(|i| match i {
        Item::Run(r) => {
            let exit = match r.ended {
                None => Span::styled("…", Style::new().fg(MUTED)),
                Some(e) if r.failed() => Span::styled(
                    e.status(),
                    Style::new().fg(RED).add_modifier(Modifier::BOLD),
                ),
                Some(e) => Span::styled(e.status(), Style::new().fg(GREY)),
            };
            Row::new(vec![
                Line::from(clock(r.unix_nanos)),
                Line::from(app.sandbox_name(&r.sandbox).to_owned()),
                Line::from(session_label(r)),
                Line::from(user(r.uid, app.host_uid())),
                Line::from(exit),
                Line::from(
                    r.ended
                        .map_or_else(String::new, |e| duration(e.duration_ms)),
                ),
                Line::from(r.command()),
            ])
        }
        Item::Lost {
            sandbox,
            unix_nanos,
            count,
            reason,
        } => Row::new(vec![
            Line::from(clock(*unix_nanos)),
            Line::from(app.sandbox_name(sandbox).to_owned()),
            Line::from(""),
            Line::from(""),
            Line::from(Span::styled("!", Style::new().fg(RED))),
            Line::from(""),
            Line::from(Span::styled(
                format!("{count} events lost ({reason})"),
                Style::new().fg(RED),
            )),
        ]),
    });
    let table = Table::new(
        table_rows,
        [
            Constraint::Length(9),
            Constraint::Length(20),
            Constraint::Length(12),
            Constraint::Length(6),
            Constraint::Length(7),
            Constraint::Length(7),
            Constraint::Min(30),
        ],
    )
    .header(
        Row::new([
            "TIME", "SANDBOX", "SESSION", "USER", "EXIT", "TOOK", "COMMAND",
        ])
        .style(Style::new().fg(MUTED).add_modifier(Modifier::BOLD)),
    );
    let mut state = TableState::new().with_selected(app.activity_selected());
    f.render_stateful_widget(
        list(table, app, shown, app.activity_total()),
        area,
        &mut state,
    );
}

/// One program from the Activity tab, every field.
fn program(f: &mut Frame, app: &App, area: Rect, i: &crate::activity::Item) {
    use crate::activity::{Item, clock, duration, session_label, user};
    match i {
        Item::Run(r) => {
            let ended = match r.ended {
                None => "still running".to_owned(),
                Some(e) if e.replaced => {
                    format!("exec'd the next program after {}", duration(e.duration_ms))
                }
                Some(e) if e.signal != 0 => {
                    format!("killed by {} after {}", e.status(), duration(e.duration_ms))
                }
                Some(e) => format!("exit {} after {}", e.code, duration(e.duration_ms)),
            };
            let mut fields = vec![
                ("Sandbox", app.sandbox_name(&r.sandbox).to_owned()),
                ("Started", clock(r.unix_nanos)),
                ("Ended", ended),
                ("Session", session_label(r)),
                ("User", user(r.uid, app.host_uid())),
                ("Program", r.exe.clone()),
                ("Directory", or_dash(&r.cwd)),
                ("PID / parent", format!("{} / {}", r.pid, r.ppid)),
                ("", String::new()),
            ];
            fields.extend(
                r.argv
                    .iter()
                    .enumerate()
                    .map(|(n, a)| (if n == 0 { "Arguments" } else { "" }, format!("[{n}] {a}"))),
            );
            if r.omitted_args > 0 {
                fields.push(("", format!("… {} more left out", r.omitted_args)));
            }
            fields.push(("", String::new()));
            fields.push((
                "",
                "Values that look like passwords or tokens are redacted in the guest.".to_owned(),
            ));
            item(f, area, &r.exe, fields);
        }
        Item::Lost {
            sandbox,
            unix_nanos,
            count,
            reason,
        } => item(
            f,
            area,
            "Events lost",
            vec![
                ("Sandbox", app.sandbox_name(sandbox).to_owned()),
                ("When", clock(*unix_nanos)),
                ("Lost", count.to_string()),
                (
                    "Why",
                    if reason == "kernel" {
                        "the guest kernel's audit backlog overflowed".to_owned()
                    } else {
                        "the guest's buffer filled before sbxd read it".to_owned()
                    },
                ),
                ("", String::new()),
                (
                    "",
                    "sbxd's log and the audit log record the loss as guest.activity_lost."
                        .to_owned(),
                ),
            ],
        ),
    }
}

/// The Policy tab's first level: every policy, built-ins first.
fn policies(f: &mut Frame, app: &App, area: Rect) {
    if app.policy.is_none() {
        f.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from("Reading the egress policies…").style(Style::new().fg(Color::White)),
            ])
            .alignment(Alignment::Center)
            .style(Style::new().fg(MUTED)),
            area,
        );
        return;
    }
    let shown = app.policy_rows();
    let [top, table_area] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(area);
    let note = if app.default_policy().is_some() {
        Span::styled(
            " Each sandbox uses one policy; new ones get the default (*). Built-ins are read-only: n copies one.",
            Style::new().fg(MUTED),
        )
    } else {
        Span::styled(
            " No default: sandboxes never given a policy have no network. Select one and press d.",
            Style::new().fg(RED),
        )
    };
    f.render_widget(Paragraph::new(Line::from(note)), top);
    let rows = shown.iter().map(|p| {
        Row::new(vec![
            Line::from(Span::styled(
                p.name.clone(),
                Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
            )),
            Line::from(if p.builtin { "built-in" } else { "custom" }).style(Style::new().fg(MUTED)),
            Line::from(if p.from.is_empty() {
                "—".to_owned()
            } else {
                p.from.clone()
            })
            .style(Style::new().fg(MUTED)),
            Line::from(p.rule_count.to_string()),
            Line::from(if p.sandboxes.is_empty() {
                "—".to_owned()
            } else {
                p.sandboxes.join(", ")
            }),
            Line::from(Span::styled(
                if p.default { "*" } else { "" },
                Style::new().fg(GREEN),
            )),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(24),
            Constraint::Length(9),
            Constraint::Length(14),
            Constraint::Length(6),
            Constraint::Min(20),
            Constraint::Length(8),
        ],
    )
    .header(
        Row::new(["NAME", "KIND", "FROM", "RULES", "USED BY", "DEFAULT"])
            .style(Style::new().fg(MUTED).add_modifier(Modifier::BOLD)),
    );
    let mut state = TableState::new().with_selected(app.policy_selected());
    f.render_stateful_widget(
        list(table, app, shown.len(), app.policies().len()),
        table_area,
        &mut state,
    );
}

/// The Policy tab's second level: the open policy's rules, then the own
/// rules of the sandboxes that use it.
fn policy_rules(f: &mut Frame, app: &App, area: Rect) {
    let Some(open) = app.opened_policy() else {
        return policies(f, app, area);
    };
    let rules = app.rules();
    let [top, table_area] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(area);
    let what = if open.builtin {
        "built-in, read-only (esc, then n to copy it)".to_owned()
    } else {
        crate::policy::kind_of(false, &open.from)
    };
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" Policy ", Style::new().fg(MUTED)),
            Span::styled(
                open.name.clone(),
                Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "  {what}{}.  Deny wins over allow; anything no rule allows is blocked.",
                    if open.default { ", the default" } else { "" }
                ),
                Style::new().fg(MUTED),
            ),
        ])),
        top,
    );
    let rows = rules.iter().map(|r| {
        let deny = r.decision == i32::from(Decision::Deny);
        Row::new(vec![
            Line::from(r.id.clone()).style(Style::new().fg(MUTED)),
            Line::from(Span::styled(
                if deny { "deny" } else { "allow" },
                Style::new().fg(if deny { RED } else { GREEN }),
            )),
            Line::from(Span::styled(
                r.resource.clone(),
                Style::new().fg(Color::White),
            )),
            Line::from(r.origin.clone()).style(Style::new().fg(MUTED)),
            Line::from(rule_scope(r)),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(12),
            Constraint::Length(7),
            Constraint::Min(30),
            Constraint::Length(9),
            Constraint::Length(24),
        ],
    )
    .header(
        Row::new(["ID", "RULE", "RESOURCE", "ORIGIN", "SCOPE"])
            .style(Style::new().fg(MUTED).add_modifier(Modifier::BOLD)),
    );
    let mut state = TableState::new().with_selected(app.rule_selected());
    f.render_stateful_widget(
        list(table, app, rules.len(), app.rule_total()),
        table_area,
        &mut state,
    );
}

/// A small form row: a marker when the cursor is on it, then the label.
fn form_label(on: bool, text: &str) -> Vec<Span<'static>> {
    vec![
        if on {
            Span::styled("› ", Style::new().fg(GREEN))
        } else {
            Span::raw("  ")
        },
        Span::styled(
            format!("{text:<9}"),
            Style::new().fg(if on { Color::White } else { MUTED }),
        ),
    ]
}

/// `‹ value ›`, the way every ←→ choice is drawn.
fn choice(value: &str) -> [Span<'static>; 3] {
    [
        Span::styled("‹ ", Style::new().fg(MUTED)),
        Span::styled(
            format!(" {value} "),
            Style::new().fg(Color::Black).bg(Color::White),
        ),
        Span::styled(" ›", Style::new().fg(MUTED)),
    ]
}

fn policy_form(f: &mut Frame, area: Rect, form: &PolicyForm) {
    let inner = popup(f, area, 72, 10, "New policy");
    let mut name = form_label(true, "Name");
    name.push(Span::raw(format!("{}▏", form.name)));
    let mut from = form_label(false, "Copy of");
    from.extend(choice(form.from()));
    let lines = vec![
        Line::from(name),
        Line::from(from),
        Line::from(""),
        Line::from(Span::styled(
            "Lowercase letters, digits and dashes. It starts with every rule the",
            Style::new().fg(MUTED),
        )),
        Line::from(Span::styled(
            "policy it copies has now; later changes to either stay apart.",
            Style::new().fg(MUTED),
        )),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

/// The details view's policy picker.
fn policy_picker(f: &mut Frame, area: Rect, pick: &PolicyPick) {
    let height = u16::try_from(pick.names.len()).unwrap_or(10).min(12) + 5;
    let inner = popup(f, area, 56, height, "Swap policy");
    let mut lines: Vec<Line> = pick
        .names
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let now = if *n == pick.current { "  (now)" } else { "" };
            if i == pick.at {
                Line::from(vec![
                    Span::styled("› ", Style::new().fg(GREEN)),
                    Span::styled(
                        format!("{n}{now}"),
                        Style::new().fg(Color::Black).bg(Color::White),
                    ),
                ])
            } else {
                Line::from(format!("  {n}{now}"))
            }
        })
        .collect();
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "New connections follow it at once; open ones are not re-checked.",
        Style::new().fg(MUTED),
    )));
    f.render_widget(Paragraph::new(lines), inner);
}

fn rule_form(f: &mut Frame, area: Rect, form: &RuleForm) {
    let title = if form.allow {
        "Allow network"
    } else {
        "Block network"
    };
    let inner = popup(f, area, 72, 11, title);
    let mut resource = form_label(true, "Hosts");
    resource.push(Span::raw(format!("{}▏", form.resources)));
    let mut into = form_label(false, "Into");
    into.push(Span::styled(
        form.policy.clone(),
        Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
    ));
    let note = if form.allow {
        "Sandboxes using it may then connect there, unless a deny rule covers it."
    } else {
        "A deny rule wins over every allow rule that covers the same host."
    };
    let lines = vec![
        Line::from(resource),
        Line::from(into),
        Line::from(""),
        Line::from(Span::styled(
            "Same syntax as `sbx policy allow network`: host, *.host (one label),",
            Style::new().fg(MUTED),
        )),
        Line::from(Span::styled(
            "**.host (any depth), CIDR, optional :port; commas or spaces between.",
            Style::new().fg(MUTED),
        )),
        Line::from(Span::styled(note, Style::new().fg(MUTED))),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

fn secrets(f: &mut Frame, app: &App, area: Rect) {
    if app.secrets.is_empty() {
        f.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from("No secrets stored.").style(Style::new().fg(Color::White)),
                Line::from(""),
                Line::from("Press n to store an API key for one sandbox or for all of them,"),
                Line::from("for a known service or for any other API (custom)."),
                Line::from("Sandboxes only ever see a placeholder; the gateway on this Mac sends the value."),
            ])
            .alignment(Alignment::Center)
            .style(Style::new().fg(MUTED)),
            area,
        );
        return;
    }
    // Wide enough for `custom:SOME_LONG_NAME`, never narrower than before.
    let service_width = app
        .secrets
        .iter()
        .map(|s| s.service.chars().count())
        .max()
        .unwrap_or(0)
        .clamp(12, 32) as u16;
    let shown = app.secret_rows();
    let count = shown.len();
    let rows = shown.into_iter().map(|s| {
        Row::new(vec![
            Line::from(scope_label(s)),
            Line::from(Span::styled(
                s.service.clone(),
                Style::new().fg(Color::White),
            )),
            Line::from("•••••• stored"),
            Line::from(s.env.join(", ")),
            Line::from(sent_to(s)).style(Style::new().fg(MUTED)),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(24),
            Constraint::Length(service_width + 1),
            Constraint::Length(14),
            Constraint::Length(28),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new([
            "SCOPE",
            "SERVICE",
            "VALUE",
            "ENV IN SANDBOX",
            "SENT ONLY TO",
        ])
        .style(Style::new().fg(MUTED).add_modifier(Modifier::BOLD)),
    );
    let mut state = TableState::new().with_selected(app.secret_selected());
    f.render_stateful_widget(list(table, app, count, app.secrets.len()), area, &mut state);
}

/// Where a secret's value goes: its hosts and, for a custom secret whose
/// headers are not the defaults, the headers it is sent in.
fn sent_to(s: &StoredSecret) -> String {
    let hosts = s.hosts.join(", ");
    if s.custom && !s.default_headers && !s.headers.is_empty() {
        format!("{hosts}  (in {})", s.headers.join(", "))
    } else {
        hosts
    }
}

fn secret_form(f: &mut Frame, area: Rect, form: &SecretForm) {
    let custom = form.is_custom();
    let inner = popup(f, area, 72, if custom { 15 } else { 12 }, "Store a secret");
    let row = |which: SecretField, label: &str, value: Vec<Span<'static>>| {
        let on = form.field == which;
        let mut spans = vec![
            if on {
                Span::styled("› ", Style::new().fg(GREEN))
            } else {
                Span::raw("  ")
            },
            Span::styled(
                format!("{label:<9}"),
                Style::new().fg(if on { Color::White } else { MUTED }),
            ),
        ];
        spans.extend(value);
        Line::from(spans)
    };
    let choice = |text: String| {
        vec![
            Span::styled("‹ ", Style::new().fg(MUTED)),
            Span::styled(text, Style::new().fg(Color::Black).bg(Color::White)),
            Span::styled(" ›", Style::new().fg(MUTED)),
        ]
    };
    let dots = "•".repeat(form.value.chars().min(40));
    let value = if form.value.is_empty() && form.field != SecretField::Value {
        vec![Span::styled(
            "(paste or type; never shown)",
            Style::new().fg(MUTED),
        )]
    } else {
        let cursor = if form.field == SecretField::Value {
            "▏"
        } else {
            ""
        };
        vec![Span::raw(format!("{dots}{cursor}"))]
    };
    let text = |which: SecretField, typed: &str, hint: &'static str| {
        let on = form.field == which;
        if typed.is_empty() && !on {
            vec![Span::styled(hint, Style::new().fg(MUTED))]
        } else {
            vec![Span::raw(format!("{typed}{}", if on { "▏" } else { "" }))]
        }
    };
    let service = if custom {
        "other API (custom)".to_owned()
    } else {
        form.service().to_owned()
    };
    let mut lines = vec![
        row(
            SecretField::Service,
            "Service",
            choice(format!(" {service} ")),
        ),
        row(
            SecretField::Scope,
            "For",
            choice(format!(" {} ", form.scope().1)),
        ),
    ];
    if custom {
        lines.extend([
            row(
                SecretField::Env,
                "Env",
                text(
                    SecretField::Env,
                    &form.env,
                    "(variable in the sandbox, e.g. MY_API_KEY)",
                ),
            ),
            row(
                SecretField::Hosts,
                "Hosts",
                text(
                    SecretField::Hosts,
                    &form.hosts,
                    "(api.example.com, *.example.org)",
                ),
            ),
            row(
                SecretField::Headers,
                "Headers",
                text(
                    SecretField::Headers,
                    &form.headers,
                    "(blank: authorization, x-api-key and the usual key headers)",
                ),
            ),
        ]);
    }
    lines.extend([
        row(SecretField::Value, "Value", value),
        Line::from(""),
        Line::from(Span::styled(
            "The value stays on this Mac. The sandbox gets a placeholder,",
            Style::new().fg(MUTED),
        )),
        Line::from(Span::styled(
            if custom {
                "swapped for the value only in those headers, over HTTPS to those hosts."
            } else {
                "swapped for the value only on requests to the service's hosts."
            },
            Style::new().fg(MUTED),
        )),
    ]);
    f.render_widget(Paragraph::new(lines), inner);
}

/// Lines the details view shows at once in a terminal `rows` high: the
/// popup leaves a line above and below, then border and padding take two
/// more on each side.
pub fn details_height(rows: u16) -> u16 {
    // Tabs, toast and footer take three rows; the frame two more.
    rows.saturating_sub(banner_rows(rows) + 5)
}

/// Rows the banner takes on a terminal `rows` tall.
fn banner_rows(rows: u16) -> u16 {
    if rows >= BANNER_MIN_ROWS { BANNER } else { 0 }
}

/// One sandbox's settings: what it was made with, what it uses now, and
/// which parts can still change.
fn details(f: &mut Frame, app: &App, area: Rect, v: &DetailsView) {
    let block = Block::new()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(GREEN))
        .title(Span::styled(
            format!(" {} ", v.name),
            Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
        ))
        .padding(ratatui::widgets::Padding::horizontal(2));
    let inner = block.inner(area);
    f.render_widget(block, area);
    let mut lines: Vec<Line> = Vec::new();
    match (app.inspection(), app.details_error()) {
        (Some(i), _) => {
            let all = sections(i, crate::unix_now());
            // Wide enough for the longest label (a secret's service name
            // can be long) and two spaces before its value.
            let label_w = all
                .iter()
                .flat_map(|s| s.rows.iter().map(|(k, _)| k.chars().count()))
                .max()
                .unwrap_or(0)
                .max(12)
                + 2;
            let picked = app.port_selected();
            for (n, sec) in all.into_iter().enumerate() {
                if n > 0 {
                    lines.push(Line::raw(""));
                }
                let note = sec.change.dashboard_note();
                let note_style = match sec.change {
                    Change::With { .. } => Style::new().fg(GREY),
                    _ => Style::new().fg(MUTED),
                };
                lines.push(Line::from(vec![
                    Span::styled(
                        sec.title,
                        Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        if note.is_empty() {
                            String::new()
                        } else {
                            format!("   {note}")
                        },
                        note_style,
                    ),
                ]));
                let is_ports = sec.title == "Ports" && !i.sandbox.ports.is_empty();
                for (row, (k, val)) in sec.rows.iter().enumerate() {
                    let on = is_ports && picked == Some(row);
                    let style = if on {
                        Style::new().fg(GREEN).add_modifier(Modifier::BOLD)
                    } else {
                        Style::new().fg(GREY)
                    };
                    let mark = if on { "› " } else { "  " };
                    lines.push(Line::from(vec![
                        Span::styled(format!("{mark}{k:<label_w$}"), Style::new().fg(MUTED)),
                        Span::styled(val.clone(), style),
                    ]));
                }
                if sec.title == "Resources" {
                    let u = app.usage.get(&i.sandbox.id);
                    let (cpu, mem) = match u {
                        Some(u) => (
                            u.cpu_pct
                                .map_or_else(|| "—".to_owned(), |c| format!("{c:.0}%")),
                            format!("{} of {}", bytes(u.mem_used), bytes(u.mem_total)),
                        ),
                        None => ("—".to_owned(), "—".to_owned()),
                    };
                    for (k, val) in [("CPU now", cpu), ("Memory now", mem)] {
                        lines.push(Line::from(vec![
                            Span::styled(format!("  {k:<label_w$}"), Style::new().fg(MUTED)),
                            Span::styled(val, Style::new().fg(GREY)),
                        ]));
                    }
                }
            }
        }
        (None, Some(e)) => lines.push(Line::styled(format!("✗ {e}"), Style::new().fg(RED))),
        (None, None) => lines.push(Line::styled("Loading…", Style::new().fg(MUTED))),
    }
    debug_assert!(
        app.inspection().is_none() || usize::from(app.details_lines(&v.id)) == lines.len(),
        "details_lines must count what is drawn"
    );
    // Scroll no further than the last line, even before a resize is seen.
    let most = u16::try_from(lines.len())
        .unwrap_or(u16::MAX)
        .saturating_sub(inner.height);
    f.render_widget(Paragraph::new(lines).scroll((v.scroll.min(most), 0)), inner);
    match &v.sub {
        DetailsSub::None => {}
        DetailsSub::Publish(spec) => {
            let inner = popup(f, area, 64, 9, "Publish a port");
            f.render_widget(
                Paragraph::new(vec![
                    Line::from(vec![
                        Span::styled(
                            spec.clone(),
                            Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled("▏", Style::new().fg(GREEN)),
                    ]),
                    Line::raw(""),
                    Line::styled(
                        "[[HOST_IP:]HOST_PORT:]SANDBOX_PORT, e.g. 8080:3000 or 3000",
                        Style::new().fg(MUTED),
                    ),
                    Line::styled(
                        "Host side is 127.0.0.1 unless HOST_IP says otherwise; the",
                        Style::new().fg(MUTED),
                    ),
                    Line::styled(
                        "service in the sandbox must listen on 0.0.0.0.",
                        Style::new().fg(MUTED),
                    ),
                ]),
                inner,
            );
        }
        DetailsSub::ConfirmUnpublish { spec, ports } => confirm(
            f,
            area,
            "Unpublish",
            &format!(
                "Stop publishing {} ({spec})?  y / n",
                if ports.is_empty() {
                    "nothing published now".to_owned()
                } else {
                    ports.join(", ")
                }
            ),
        ),
        DetailsSub::PickPolicy(pick) => policy_picker(f, area, pick),
        DetailsSub::ConfirmPolicy { from, to } => confirm(
            f,
            area,
            "Swap policy",
            &format!(
                "Give {} the {to} policy{}? Its new connections follow {to} at once; open ones are not re-checked.  y / n",
                v.name,
                if from.is_empty() {
                    String::new()
                } else {
                    format!(" instead of {from}")
                }
            ),
        ),
        DetailsSub::Logs(view) => sandbox_logs(f, area, view, &v.name),
    }
}

/// A sandbox's logs over its details: console lines in grey, sbxd's events
/// muted, its warnings and errors red; the newest at the bottom.
fn sandbox_logs(f: &mut Frame, area: Rect, view: &LogsView, name: &str) {
    let state = if view.back > 0 {
        format!("{} newer below", view.back.min(view.lines.len()))
    } else {
        "live".to_owned()
    };
    let block = Block::new()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(GREEN))
        .title(Span::styled(
            format!(" {name} · logs · {state} "),
            Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
        ))
        .padding(ratatui::widgets::Padding::horizontal(1));
    let inner = block.inner(area);
    f.render_widget(Clear, area);
    f.render_widget(block, area);
    let height = usize::from(inner.height);
    let mut lines: Vec<Line> = view
        .window(height)
        .map(|l| {
            let style = if l.alert {
                Style::new().fg(RED)
            } else if l.console {
                Style::new().fg(GREY)
            } else {
                Style::new().fg(MUTED)
            };
            Line::from(vec![
                Span::styled(format!("{} ", l.head), Style::new().fg(MUTED)),
                Span::styled(l.body.clone(), style),
            ])
        })
        .collect();
    if let Some(e) = &view.error {
        lines.push(Line::styled(format!("✗ {e}"), Style::new().fg(RED)));
    } else if lines.is_empty() {
        let note = if view.joined {
            "Nothing logged yet."
        } else {
            "Loading…"
        };
        lines.push(Line::styled(note, Style::new().fg(MUTED)));
    }
    // An error line can push one more than fits: keep the newest.
    let skip = lines.len().saturating_sub(height);
    f.render_widget(Paragraph::new(lines.split_off(skip)), inner);
}

fn keys(f: &mut Frame, app: &App, area: Rect) {
    let pairs: &[(&str, &str)] = match (&app.modal, app.panel) {
        (Modal::None, _) if app.filtering => &[
            ("type", "to filter"),
            ("↑↓", "select"),
            ("enter", "keep filter"),
            ("esc", "clear"),
        ],
        (Modal::Details(v), _) => match v.sub {
            DetailsSub::Publish(_) => {
                &[("enter", "publish"), ("ctrl-u", "clear"), ("esc", "cancel")]
            }
            DetailsSub::ConfirmUnpublish { .. } => &[("y", "unpublish"), ("any key", "keep")],
            DetailsSub::PickPolicy(_) => &[("↑↓", "choose"), ("enter", "swap"), ("esc", "cancel")],
            DetailsSub::ConfirmPolicy { .. } => &[("y", "swap"), ("any key", "keep")],
            DetailsSub::Logs(_) => &[
                ("↑↓/pgup/pgdn", "scroll"),
                ("home", "oldest"),
                ("end", "newest, live"),
                ("esc", "back"),
            ],
            DetailsSub::None => &[
                ("a", "attach"),
                ("x", "shell"),
                ("s", "start/stop"),
                ("↑↓", "select port"),
                ("p", "publish"),
                ("u", "unpublish"),
                ("P", "policy"),
                ("A", "activity"),
                ("L", "logs"),
                ("pgup/pgdn", "scroll"),
                ("esc", "back"),
            ],
        },
        (Modal::Secret(_), _) => &[
            ("tab", "next"),
            ("←→", "change"),
            ("ctrl-u", "clear field"),
            ("enter", "store"),
            ("esc", "cancel"),
        ],
        (Modal::Rule(_), _) => &[("ctrl-u", "clear"), ("enter", "save"), ("esc", "cancel")],
        (Modal::NewPolicy(_), _) => &[
            ("←→", "copy of"),
            ("ctrl-u", "clear"),
            ("enter", "create"),
            ("esc", "cancel"),
        ],
        (Modal::Create(_), _) => &[
            ("tab", "next"),
            ("←→", "change"),
            ("enter", "create & attach"),
            ("esc", "cancel"),
        ],
        (_, Panel::Sandboxes) => &[
            ("enter", "open"),
            ("/", "filter"),
            ("a", "attach"),
            ("x", "shell"),
            ("s", "start/stop"),
            ("c", "create"),
            ("r", "remove"),
            ("tab", "network"),
            ("?", "help"),
            ("q", "quit"),
        ],
        (_, Panel::Policy) if app.drilled => &[
            ("a", "allow"),
            ("b", "block"),
            ("r", "remove rule"),
            ("esc", "back"),
            ("tab", "secrets"),
            ("q", "quit"),
        ],
        (_, Panel::Policy) if app.policy_open.is_some() => &[
            ("↑↓", "select"),
            ("enter", "open"),
            ("/", "filter"),
            ("a", "allow"),
            ("b", "block"),
            ("r", "remove rule"),
            ("esc", "policies"),
            ("?", "help"),
            ("q", "quit"),
        ],
        (_, Panel::Secrets) if app.drilled => &[
            ("e", "replace value"),
            ("r", "remove"),
            ("esc", "back"),
            ("tab", "sandboxes"),
            ("q", "quit"),
        ],
        (_, Panel::Network) if app.drilled => &[
            ("a", "allow host"),
            ("b", "block host"),
            ("esc", "back"),
            ("tab", "activity"),
            ("q", "quit"),
        ],
        (_, Panel::Activity) if app.drilled => &[("esc", "back"), ("tab", "policy"), ("q", "quit")],
        (_, Panel::Activity) => &[
            ("↑↓", "select"),
            ("enter", "open"),
            ("/", "filter"),
            ("tab", "policy"),
            ("?", "help"),
            ("q", "quit"),
        ],
        (_, Panel::Policy) => &[
            ("↑↓", "select"),
            ("enter", "rules"),
            ("/", "filter"),
            ("n", "new"),
            ("d", "make default"),
            ("r", "delete"),
            ("tab", "secrets"),
            ("?", "help"),
            ("q", "quit"),
        ],
        (_, Panel::Secrets) => &[
            ("↑↓", "select"),
            ("enter", "open"),
            ("/", "filter"),
            ("n", "new secret"),
            ("e", "replace value"),
            ("r", "remove"),
            ("tab", "sandboxes"),
            ("?", "help"),
            ("q", "quit"),
        ],
        (_, Panel::Network) => &[
            ("↑↓", "select"),
            ("enter", "open"),
            ("/", "filter"),
            ("a", "allow host"),
            ("b", "block host"),
            ("tab", "activity"),
            ("?", "help"),
            ("q", "quit"),
        ],
    };
    let mut spans = vec![Span::raw(" ")];
    for (k, what) in pairs {
        spans.push(Span::styled(
            *k,
            Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(format!(" {what}   "), Style::new().fg(MUTED)));
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn popup(f: &mut Frame, area: Rect, width: u16, height: u16, title: &str) -> Rect {
    let w = width.min(area.width.saturating_sub(2));
    let h = height.min(area.height.saturating_sub(2));
    let r = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let block = Block::new()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(GREEN))
        .style(Style::new().fg(GREY))
        .title(Span::styled(
            format!(" {title} "),
            Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
        ))
        .padding(ratatui::widgets::Padding::uniform(1));
    let inner = block.inner(r);
    f.render_widget(block, r);
    inner
}

fn confirm(f: &mut Frame, area: Rect, title: &str, text: &str) {
    let inner = popup(f, area, 60, 8, title);
    f.render_widget(
        Paragraph::new(text.to_owned()).wrap(Wrap { trim: true }),
        inner,
    );
}

fn help(f: &mut Frame, area: Rect) {
    let rows: &[(&str, &str)] = &[
        ("Every tab", ""),
        ("  ↑↓ / jk", "select a row"),
        ("  enter", "open it: every field, and its keys"),
        ("  /", "filter the list; enter keeps it, esc clears it"),
        (
            "  esc",
            "back: out of a row, off the filter, out of a policy",
        ),
        (
            "  tab",
            "next: Sandboxes, Network, Activity, Policy, Secrets",
        ),
        ("Sandboxes", ""),
        ("  a", "attach to its agent (starts it if needed)"),
        ("  x", "open a shell in it"),
        ("    p / u", "opened: publish or unpublish a port"),
        ("    P", "opened: swap its egress policy"),
        ("    A", "opened: what it ran (the Activity tab)"),
        ("    L", "opened: its logs (console and sbxd), live"),
        ("  s", "start or stop it"),
        ("  c", "create a sandbox and attach"),
        ("  r", "remove it"),
        ("Network", ""),
        ("  a / b", "allow or block its host: in the sandbox's"),
        ("  ", "  custom policy, else for that sandbox only"),
        ("Activity", ""),
        ("  /", "e.g. a sandbox, agent, failed, running, git"),
        ("Policy", ""),
        ("  enter", "a policy's rules; again for one rule"),
        ("  n", "new policy, a copy of the selected one"),
        ("  d", "make the selected policy the default"),
        ("  r", "delete a policy; on a rule, remove it"),
        ("  a / b", "in a custom policy: allow or block hosts"),
        ("Secrets", ""),
        ("  n", "store a key for one sandbox or all"),
        ("  ", "  a known service, or any API (custom)"),
        ("  e", "replace the selected secret's value"),
        ("  r", "remove the selected secret"),
        ("Anywhere", ""),
        ("  ?", "this help"),
        ("  q, ctrl-c", "quit (sandboxes keep running)"),
    ];
    let inner = popup(
        f,
        area,
        64,
        u16::try_from(rows.len()).unwrap_or(20) + 4,
        "Keys",
    );
    let lines: Vec<Line> = rows
        .iter()
        .map(|(k, v)| {
            if v.is_empty() {
                Line::from(Span::styled(
                    *k,
                    Style::new().fg(MUTED).add_modifier(Modifier::BOLD),
                ))
            } else {
                Line::from(vec![
                    Span::styled(format!("{k:<16}"), Style::new().fg(Color::White)),
                    Span::raw(*v),
                ])
            }
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}

fn create(f: &mut Frame, area: Rect, form: &CreateForm) {
    let inner = popup(f, area, 64, 13, "New sandbox");
    let field = |which: Field, label: &str, value: Line<'static>| {
        let on = form.field == which;
        let marker = if on {
            Span::styled("› ", Style::new().fg(GREEN))
        } else {
            Span::raw("  ")
        };
        let mut spans = vec![
            marker,
            Span::styled(
                format!("{label:<11}"),
                Style::new().fg(if on { Color::White } else { MUTED }),
            ),
        ];
        spans.extend(value.spans);
        Line::from(spans)
    };
    let templates: Vec<Span> = TEMPLATES
        .iter()
        .enumerate()
        .flat_map(|(i, t)| {
            let style = if i == form.template {
                Style::new().fg(Color::Black).bg(Color::White)
            } else {
                Style::new().fg(MUTED)
            };
            [Span::styled(format!(" {t} "), style), Span::raw(" ")]
        })
        .collect();
    let cursor = |on: bool| if on { "▏" } else { "" };
    let lines = vec![
        field(Field::Template, "Agent", Line::from(templates)),
        Line::from(""),
        field(
            Field::Workspace,
            "Workspace",
            Line::from(format!(
                "{}{}",
                form.workspace,
                cursor(form.field == Field::Workspace)
            )),
        ),
        field(
            Field::Name,
            "Name",
            Line::from(if form.name.is_empty() && form.field != Field::Name {
                Span::styled("(folder-agent)", Style::new().fg(MUTED))
            } else {
                Span::raw(format!(
                    "{}{}",
                    form.name,
                    cursor(form.field == Field::Name)
                ))
            }),
        ),
        field(
            Field::Policy,
            "Policy",
            Line::from(Vec::from(choice(&if form.policy().is_empty() {
                if form.default_policy.is_empty() {
                    "default".to_owned()
                } else {
                    format!("default ({})", form.default_policy)
                }
            } else {
                form.policy().to_owned()
            }))),
        ),
        field(
            Field::Clone,
            "Clone repo",
            Line::from(if form.clone {
                "[x] clone instead of mounting"
            } else {
                "[ ] clone instead of mounting"
            }),
        ),
        Line::from(""),
        Line::from(Span::styled(
            "enter creates it and attaches; detach to come back here",
            Style::new().fg(MUTED),
        )),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

fn state_label(s: State) -> &'static str {
    match s {
        State::Unspecified => "unknown",
        State::Created => "created",
        State::Starting => "starting",
        State::Running => "running",
        State::Stopping => "stopping",
        State::Stopped => "stopped",
        State::Error => "error",
    }
}

/// Published ports for a list cell: `host→sandbox`, the address only when
/// it is not loopback, the port the OS picked when the host port was 0.
fn ports(s: &Sandbox) -> String {
    if s.ports.is_empty() {
        return "—".into();
    }
    let list: Vec<String> = s
        .ports
        .iter()
        .map(|p| {
            let host = if p.host_port == 0 {
                p.bound_port
            } else {
                p.host_port
            };
            let ip = if p.host_ip.is_empty() || p.host_ip == "127.0.0.1" {
                String::new()
            } else {
                format!("{}:", p.host_ip)
            };
            format!("{ip}{host}→{}", p.sandbox_port)
        })
        .collect();
    list.join(", ")
}

/// `then` to `now`, both Unix seconds, as "5s", "3m", "2h", "4d".
pub(crate) fn age(then: i64, now: i64) -> String {
    let s = now.saturating_sub(then).max(0);
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m", s / 60),
        3600..86_400 => format!("{}h", s / 3600),
        _ => format!("{}d", s / 86_400),
    }
}

/// Binary units, one decimal from a GiB up: "512M", "1.5G".
pub(crate) fn bytes(n: u64) -> String {
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    if n >= GIB {
        #[allow(clippy::cast_precision_loss)]
        let g = n as f64 / GIB as f64;
        format!("{g:.1}G")
    } else {
        format!("{}M", n / MIB)
    }
}

fn home_relative(path: &str) -> String {
    match std::env::var("HOME") {
        Ok(home) if !home.is_empty() => match path.strip_prefix(home.as_str()) {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("~{rest}"),
            _ => path.to_owned(),
        },
        _ => path.to_owned(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use sbx_proto::v1::{GuestStats, LogEntry};

    fn render(app: &App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, app, Instant::now())).unwrap();
        let buf = t.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn sandbox(id: &str, name: &str, state: State) -> Sandbox {
        Sandbox {
            id: id.into(),
            name: name.into(),
            state: state.into(),
            template: "claude".into(),
            cpus: 2,
            memory_mib: 2048,
            workspace: "/src/app".into(),
            ..Default::default()
        }
    }

    #[test]
    fn banner_keeps_the_mark_left_and_the_info_in_one_right_column() {
        let app = App::new("/".into());
        let labels = [
            "SHE BASH Sandbox",
            "Sandboxes",
            "CPU",
            "Memory",
            "Policy",
            "Version",
        ];
        for (width, mark_width) in [(120, 28), (66, 28), (60, 10), (48, 10), (40, 0)] {
            let screen = render(&app, width, 32);
            let info = if mark_width == 0 {
                1
            } else {
                usize::from(width - logo::FACTS_WIDTH) + 1
            };
            let mut occupied = 0;
            for (row, label) in screen.lines().zip(labels) {
                let (left, _) = row.split_once(label).unwrap();
                assert_eq!(left.chars().count(), info, "{row}");
                occupied = occupied.max(left.trim_end().chars().count());
            }
            assert_eq!(occupied, mark_width);
        }
    }

    #[test]
    fn empty_dashboard_says_how_to_start() {
        let app = App::new("/".into());
        let out = render(&app, 100, 20);
        assert!(out.contains("No sandboxes yet."), "{out}");
        assert!(out.contains("0 running · 0 total"), "{out}");
    }

    #[test]
    fn the_sandbox_list_shows_state_usage_and_a_dash_without_stats() {
        let mut app = App::new("/".into());
        let mut with_policy = sandbox("1", "app-claude", State::Running);
        with_policy.policy = "balanced".into();
        app.set_sandboxes(vec![with_policy, sandbox("2", "old-codex", State::Stopped)]);
        let g = |busy, total| GuestStats {
            cpu_busy_ticks: busy,
            cpu_total_ticks: total,
            mem_total_bytes: 2 << 30,
            mem_available_bytes: 1 << 30,
        };
        app.set_stats(vec![("1".into(), g(0, 100))]);
        app.set_stats(vec![("1".into(), g(50, 200))]);
        let out = render(&app, 140, 24);
        assert!(out.contains("app-claude"), "{out}");
        assert!(out.contains("running"), "{out}");
        assert!(out.contains(" 50%"), "{out}");
        assert!(out.contains("1.0G / 2.0G"), "{out}");
        assert!(out.contains("old-codex"), "{out}");
        assert!(out.contains("stopped"), "{out}");
        assert!(out.contains("— / 2.0G"), "{out}");
        assert!(out.contains("NAME") && out.contains("WORKSPACE"), "{out}");
        assert!(out.contains("POLICY"), "{out}");
        let row = |name: &str| out.lines().find(|l| l.contains(name)).unwrap().to_owned();
        assert!(row("app-claude").contains("balanced"), "{out}");
        assert!(
            row("old-codex").contains("none"),
            "no policy, no network: {out}"
        );
        assert!(out.contains("1 running · 2 total"), "{out}");
    }

    #[test]
    fn network_panel_lists_blocked_hosts() {
        let mut app = App::new("/".into());
        app.panel = Panel::Network;
        app.merge_log(LogEntry {
            sandbox_name: "app-claude".into(),
            host: "evil.test".into(),
            port: 443,
            allowed: false,
            count: 3,
            reason: "no rule allows it".into(),
            ..Default::default()
        });
        let out = render(&app, 120, 12);
        assert!(out.contains("BLOCK"), "{out}");
        assert!(out.contains("evil.test:443"), "{out}");
        assert!(out.contains("no rule allows it"), "{out}");
    }

    fn proc(seq: u64, kind: sbx_proto::v1::process_event::Kind) -> sbx_proto::v1::ProcessEvent {
        sbx_proto::v1::ProcessEvent {
            seq,
            boot_id: "b".into(),
            unix_nanos: 1_765_900_000_000_000_000 + i64::try_from(seq).unwrap() * 1_000_000,
            kind: Some(kind),
            sandbox: "1".into(),
        }
    }

    fn activity_app() -> App {
        use sbx_proto::v1::process_event::Kind;
        use sbx_proto::v1::{ActivityLost, ProcessExec, ProcessExit};
        let mut app = App::new("/".into());
        app.set_sandboxes(vec![sandbox("1", "app-claude", State::Running)]);
        let exec = |pid, argv: &[&str]| {
            Kind::Exec(ProcessExec {
                pid,
                ppid: 40,
                uid: 0,
                session: "agent".into(),
                session_pid: 40,
                exe: format!("/usr/bin/{}", argv[0]),
                argv: argv.iter().map(|a| (*a).to_owned()).collect(),
                cwd: "/src/app".into(),
                omitted_args: 0,
            })
        };
        for e in [
            proc(1, exec(41, &["npm", "test"])),
            proc(
                2,
                Kind::Exit(ProcessExit {
                    pid: 41,
                    exec_seq: 1,
                    code: 1,
                    signal: 0,
                    duration_ms: 2_100,
                }),
            ),
            proc(
                3,
                exec(
                    42,
                    &[
                        "curl",
                        "-H",
                        "Authorization: Bearer [redacted]",
                        "https://api.example.com",
                    ],
                ),
            ),
            proc(
                4,
                Kind::Lost(ActivityLost {
                    count: 3,
                    reason: "kernel".into(),
                }),
            ),
        ] {
            app.add_activity(&e);
        }
        app.panel = Panel::Activity;
        app
    }

    #[test]
    fn activity_panel_lists_programs_latest_first() {
        let app = activity_app();
        let out = render(&app, 140, 16);
        assert!(out.contains("Activity"), "{out}");
        for want in [
            "SESSION",
            "COMMAND",
            "agent:40",
            "root",
            "npm test",
            "2.1s",
            "3 events lost (kernel)",
        ] {
            assert!(out.contains(want), "{want}: {out}");
        }
        let (curl, npm) = (out.find("curl -H").unwrap(), out.find("npm test").unwrap());
        assert!(curl < npm, "latest first: {out}");
    }

    #[test]
    fn an_opened_program_shows_every_argument() {
        let mut app = activity_app();
        app.on_key(
            crossterm::event::KeyEvent::from(crossterm::event::KeyCode::Down),
            Instant::now(),
        );
        app.on_key(
            crossterm::event::KeyEvent::from(crossterm::event::KeyCode::Down),
            Instant::now(),
        );
        app.on_key(
            crossterm::event::KeyEvent::from(crossterm::event::KeyCode::Enter),
            Instant::now(),
        );
        let out = render(&app, 120, 24);
        for want in [
            "/usr/bin/curl",
            "Authorization: Bearer [redacted]",
            "https://api.example.com",
            "/src/app",
            "still running",
        ] {
            assert!(out.contains(want), "{want}: {out}");
        }
    }

    #[test]
    fn secrets_panel_never_shows_a_value() {
        use super::super::app::SecretForm;
        use sbx_proto::v1::{ListSecretsResponse, ServiceInfo, StoredSecret};
        let mut app = App::new("/".into());
        app.set_sandboxes(vec![sandbox("1", "web", State::Running)]);
        app.panel = Panel::Secrets;
        let out = render(&app, 120, 12);
        assert!(out.contains("No secrets stored."), "{out}");
        app.set_secrets(ListSecretsResponse {
            secrets: vec![StoredSecret {
                sandbox_id: "1".into(),
                sandbox_name: "web".into(),
                service: "github".into(),
                env: vec!["GH_TOKEN".into()],
                hosts: vec!["api.github.com".into()],
                ..Default::default()
            }],
            services: vec![ServiceInfo {
                name: "github".into(),
                ..Default::default()
            }],
        });
        let out = render(&app, 140, 12);
        assert!(out.contains("web"), "{out}");
        assert!(out.contains("GH_TOKEN"), "{out}");
        assert!(out.contains("api.github.com"), "{out}");

        app.modal = Modal::Secret(SecretForm {
            services: vec!["github".into()],
            service: 0,
            scopes: vec![("1".into(), "web".into())],
            scope: 0,
            env: String::new(),
            hosts: String::new(),
            headers: String::new(),
            value: Default::default(),
            field: super::super::app::SecretField::Value,
            editing: None,
        });
        for c in "ghp_TOPSECRET".chars() {
            app.on_key(
                crossterm::event::KeyEvent::new(
                    crossterm::event::KeyCode::Char(c),
                    crossterm::event::KeyModifiers::NONE,
                ),
                Instant::now(),
            );
        }
        let out = render(&app, 140, 30);
        assert!(!out.contains("TOPSECRET"), "{out}");
        assert!(out.contains("•••••••••••••"), "{out}");
    }

    #[test]
    fn custom_secrets_show_their_hosts_headers_and_fields_never_the_value() {
        use super::super::app::{CUSTOM_SERVICE, SecretField, SecretForm};
        use sbx_proto::v1::{ListSecretsResponse, StoredSecret};
        let mut app = App::new("/".into());
        app.panel = Panel::Secrets;
        let custom = |env: &str, headers: &[&str], default_headers: bool| StoredSecret {
            service: format!("custom:{env}"),
            env: vec![env.into()],
            hosts: vec!["api.example.com".into(), "*.example.org".into()],
            headers: headers.iter().map(|h| (*h).into()).collect(),
            custom: true,
            default_headers,
            ..Default::default()
        };
        app.set_secrets(ListSecretsResponse {
            secrets: vec![
                custom("EXAMPLE_API_TOKEN", &["x-api-key"], false),
                custom("PLAIN", &["authorization", "x-api-key"], true),
            ],
            services: vec![],
        });
        let out = render(&app, 160, 12);
        assert!(out.contains("custom:EXAMPLE_API_TOKEN"), "{out}");
        assert!(out.contains("global (all sandboxes)"), "{out}");
        assert!(
            out.contains("api.example.com, *.example.org  (in x-api-key)"),
            "{out}"
        );
        // The default headers are not spelled out on every row.
        let plain = out.lines().find(|l| l.contains("custom:PLAIN")).unwrap();
        assert!(!plain.contains("(in "), "{plain}");

        app.modal = Modal::Secret(SecretForm {
            services: vec![CUSTOM_SERVICE.into()],
            service: 0,
            scopes: vec![(String::new(), super::super::app::GLOBAL_SCOPE.into())],
            scope: 0,
            env: "EXAMPLE_API_TOKEN".into(),
            hosts: "api.example.com".into(),
            headers: String::new(),
            value: Default::default(),
            field: SecretField::Value,
            editing: None,
        });
        for c in "TOPSECRET-123".chars() {
            app.on_key(
                crossterm::event::KeyEvent::new(
                    crossterm::event::KeyCode::Char(c),
                    crossterm::event::KeyModifiers::NONE,
                ),
                Instant::now(),
            );
        }
        let out = render(&app, 140, 30);
        assert!(!out.contains("TOPSECRET"), "{out}");
        for want in [
            "other API (custom)",
            "Env",
            "EXAMPLE_API_TOKEN",
            "api.example.com",
            "(blank: authorization",
            "•••••••••••••",
        ] {
            assert!(out.contains(want), "{want}: {out}");
        }
    }

    #[test]
    fn policy_tab_lists_policies_then_the_open_ones_rules() {
        use super::super::app::PolicySnapshot;
        use sbx_proto::v1::{Decision, NamedPolicy, Policy, PolicyRule};
        let mut app = App::new("/".into());
        app.panel = Panel::Policy;
        let out = render(&app, 140, 12);
        assert!(out.contains("Reading the egress policies"), "{out}");
        let builtin = |name: &str| NamedPolicy {
            name: name.into(),
            builtin: true,
            rule_count: 1,
            ..Default::default()
        };
        let mut snap = PolicySnapshot {
            list: vec![
                builtin("balanced"),
                NamedPolicy {
                    name: "mine".into(),
                    from: "balanced".into(),
                    rule_count: 2,
                    sandboxes: vec!["web".into()],
                    ..Default::default()
                },
            ],
            whole: Policy {
                rules: vec![PolicyRule {
                    id: "r50".into(),
                    decision: Decision::Deny.into(),
                    resource: "**.evil.test".into(),
                    sandbox_id: "1".into(),
                    sandbox_name: "web".into(),
                    origin: "added".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        snap.rules.insert(
            "mine".into(),
            vec![PolicyRule {
                id: "r1".into(),
                decision: Decision::Allow.into(),
                resource: "api.anthropic.com".into(),
                origin: "default".into(),
                policy: "mine".into(),
                ..Default::default()
            }],
        );
        app.set_policies(snap.clone());
        let out = render(&app, 140, 12);
        assert!(out.contains("No default"), "{out}");
        snap.list[0].default = true;
        app.set_policies(snap);
        app.set_sandboxes(vec![Sandbox {
            policy: "mine".into(),
            ..sandbox("1", "web", State::Running)
        }]);
        let out = render(&app, 140, 12);
        for want in [
            "NAME", "KIND", "USED BY", "balanced", "built-in", "mine", "custom", "web", "*",
        ] {
            assert!(out.contains(want), "{want}: {out}");
        }
        app.policy_open = Some("mine".into());
        let out = render(&app, 140, 12);
        for want in [
            "Policy mine",
            "custom, from balanced",
            "r1",
            "allow",
            "api.anthropic.com",
            "policy mine",
            "r50",
            "deny",
            "**.evil.test",
        ] {
            assert!(out.contains(want), "{want}: {out}");
        }
    }

    #[test]
    fn modals_draw_over_a_tiny_terminal_without_panicking() {
        let mut app = App::new("/work".into());
        for m in [
            Modal::Help,
            Modal::ConfirmQuit,
            Modal::Create(CreateForm::new("/work".into())),
            Modal::NewPolicy(PolicyForm {
                name: "work".into(),
                froms: vec!["balanced".into()],
                from: 0,
            }),
            Modal::ConfirmDefault {
                name: "deny-all".into(),
                previous: "balanced".into(),
            },
            Modal::ConfirmDeletePolicy("work".into()),
            Modal::Rule(RuleForm {
                allow: true,
                resources: "a.test".into(),
                policy: "work".into(),
            }),
        ] {
            app.modal = m;
            render(&app, 20, 5);
            render(&app, 120, 40);
        }
    }

    #[test]
    fn formatting() {
        assert_eq!(age(100, 105), "5s");
        assert_eq!(age(0, 7200), "2h");
        assert_eq!(age(10, 0), "0s");
        assert_eq!(bytes(512 << 20), "512M");
        assert_eq!(bytes(3 << 29), "1.5G");
    }

    #[test]
    fn the_logs_view_shows_the_newest_lines_and_says_when_scrolled_back() {
        use super::super::app::{DetailsSub, DetailsView};
        use super::super::logs::Update;
        use sbx_proto::v1::{SandboxLogEntry, SandboxLogSource};
        let mut app = App::new("/".into());
        app.set_sandboxes(vec![sandbox("1", "app-claude", State::Running)]);
        let mut view = LogsView::default();
        let loading = |view: &LogsView| {
            let mut app = App::new("/".into());
            app.modal = Modal::Details(DetailsView {
                id: "1".into(),
                name: "app-claude".into(),
                port_pick: None,
                scroll: 0,
                sub: DetailsSub::Logs(view.clone()),
            });
            render(&app, 100, 30)
        };
        assert!(loading(&view).contains("Loading…"));
        view.apply(Update::Reset);
        assert!(loading(&view).contains("Nothing logged yet."));
        for i in 0..100 {
            view.apply(Update::Entry(Box::new(SandboxLogEntry {
                time_unix_ms: 1_797_330_692_000 + i,
                source: SandboxLogSource::Console.into(),
                text: format!("line {i}"),
                ..Default::default()
            })));
        }
        view.apply(Update::Entry(Box::new(SandboxLogEntry {
            time_unix_ms: 1_797_330_693_000,
            source: SandboxLogSource::Daemon.into(),
            kind: "gateway.stop".into(),
            level: "WARN".into(),
            text: "gateway failed".into(),
            ..Default::default()
        })));
        let out = loading(&view);
        assert!(out.contains("app-claude · logs · live"), "{out}");
        assert!(out.contains("10:31:32.099 console line 99"), "{out}");
        assert!(
            out.contains("10:31:33.000 sbxd    gateway.stop WARN gateway failed"),
            "{out}"
        );
        assert!(!out.contains("line 0 "), "the oldest scrolled away: {out}");
        assert!(out.contains("L logs") || out.contains("esc back"), "{out}");
        view.on_key(crossterm::event::KeyCode::Home, 10);
        let out = loading(&view);
        assert!(out.contains("newer below"), "{out}");
        assert!(out.contains("console line 0"), "{out}");
        // A tiny terminal does not panic.
        let mut app = App::new("/".into());
        app.modal = Modal::Details(DetailsView {
            id: "1".into(),
            name: "app-claude".into(),
            port_pick: None,
            scroll: 0,
            sub: DetailsSub::Logs(view),
        });
        render(&app, 20, 5);
    }

    #[test]
    fn details_say_what_is_fixed_and_what_can_change_and_never_a_secret() {
        use super::super::app::{DetailsSub, DetailsView};
        use sbx_proto::v1::{Policy, StoredSecret};
        let mut app = App::new("/".into());
        app.set_sandboxes(vec![sandbox("1", "app-claude", State::Running)]);
        app.set_secrets(sbx_proto::v1::ListSecretsResponse {
            secrets: vec![
                StoredSecret {
                    sandbox_id: "1".into(),
                    sandbox_name: "app-claude".into(),
                    service: "github".into(),
                    hosts: vec!["api.github.com".into()],
                    env: vec!["GH_TOKEN".into()],
                    ..Default::default()
                },
                StoredSecret {
                    sandbox_id: "1".into(),
                    sandbox_name: "app-claude".into(),
                    service: "custom:DIGIN_API_TOKEN".into(),
                    hosts: vec!["digin.test".into()],
                    env: vec!["DIGIN_API_TOKEN".into()],
                    ..Default::default()
                },
            ],
            services: Vec::new(),
        });
        app.modal = Modal::Details(DetailsView {
            id: "1".into(),
            name: "app-claude".into(),
            port_pick: None,
            scroll: 0,
            sub: DetailsSub::None,
        });
        let loading = render(&app, 110, 50);
        assert!(loading.contains("Loading…"), "{loading}");
        app.set_details(
            "1".into(),
            Ok((
                sandbox("1", "app-claude", State::Running),
                Policy {
                    name: "balanced".into(),
                    builtin: true,
                    ..Default::default()
                },
            )),
        );
        let out = render(&app, 110, 50);
        for want in [
            "╭ app-claude ─",
            "Resources   fixed at creation",
            "Workspace   fixed at creation",
            "Ports   changeable: p publish · u unpublish",
            "Network   changeable: P to swap the policy",
            "Secrets   changeable: Secrets tab",
            "balanced (built-in)",
            "this sandbox, env GH_TOKEN",
            // A long service name keeps a gap before its value.
            "custom:DIGIN_API_TOKEN  this sandbox, env DIGIN_API_TOKEN",
            "CPU now",
            "p publish",
        ] {
            assert!(out.contains(want), "missing {want:?} in\n{out}");
        }
        assert!(!out.contains("gho_"), "{out}");
    }

    #[test]
    fn a_short_terminal_scrolls_the_details_and_stops_at_the_end() {
        use super::super::app::{DetailsSub, DetailsView};
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        use sbx_proto::v1::Policy;
        let now = Instant::now();
        let mut app = App::new("/".into());
        app.set_sandboxes(vec![sandbox("1", "app-claude", State::Running)]);
        app.modal = Modal::Details(DetailsView {
            id: "1".into(),
            name: "app-claude".into(),
            port_pick: None,
            scroll: 0,
            sub: DetailsSub::None,
        });
        app.set_details(
            "1".into(),
            Ok((
                sandbox("1", "app-claude", State::Running),
                Policy::default(),
            )),
        );
        app.details_height = details_height(24);
        let top = render(&app, 110, 24);
        assert!(!top.contains("Secrets   changeable"), "{top}");
        for _ in 0..5 {
            app.on_key(KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE), now);
        }
        let end = render(&app, 110, 24);
        assert!(end.contains("Secrets   changeable"), "{end}");
        // However far PgDn went, one PgUp moves back up at once.
        app.on_key(KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE), now);
        assert_ne!(render(&app, 110, 24), end);
    }

    #[test]
    fn a_filter_shows_matching_rows_and_says_how_many() {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        let now = std::time::Instant::now();
        let mut app = App::new("/".into());
        app.set_sandboxes(vec![
            sandbox("1", "app-claude", State::Running),
            sandbox("2", "old-codex", State::Stopped),
        ]);
        for c in ['/', 'C', 'O', 'D'] {
            app.on_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE), now);
        }
        let out = render(&app, 140, 24);
        assert!(out.contains("/COD▏  1 of 2"), "{out}");
        assert!(
            out.contains("old-codex") && !out.contains("app-claude"),
            "{out}"
        );
        assert_eq!(
            app.selected().unwrap().id,
            "2",
            "selection moves onto a shown row"
        );
        app.on_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), now);
        let out = render(&app, 140, 24);
        assert!(
            out.contains("app-claude") && !out.contains(" of 2"),
            "{out}"
        );
    }
}
