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
use sbx_proto::v1::{Decision, Sandbox, State, StoredSecret};

use super::app::{
    App, CreateForm, DetailsSub, DetailsView, Field, Modal, Panel, RuleField, RuleForm,
    SecretField, SecretForm, TEMPLATES, Usage, rule_scope, scope_label, target,
};
use crate::inspect::{Change, sections};

const GREEN: Color = Color::Rgb(0x73, 0xef, 0x4b);
const DARK_GREY: Color = Color::Rgb(0x35, 0x35, 0x34);
const GREY: Color = Color::Rgb(0xd1, 0xd1, 0xd1);
const MUTED: Color = Color::Rgb(0x8a, 0x8a, 0x88);
const RED: Color = Color::Rgb(0xff, 0x5f, 0x56);

const CARD_WIDTH: u16 = 40;
const CARD_HEIGHT: u16 = 9;
const BAR: usize = 14;

/// Cards that fit side by side in `width` columns.
pub fn columns(width: u16) -> usize {
    usize::from((width / CARD_WIDTH).max(1))
}

pub fn draw(f: &mut Frame, app: &App, now: Instant) {
    let area = f.area();
    f.render_widget(
        Block::new().style(Style::new().bg(Color::Black).fg(GREY)),
        area,
    );
    let [top, body, toast, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(area);
    header(f, app, top);
    match app.panel {
        Panel::Sandboxes => sandboxes(f, app, body),
        Panel::Network => network(f, app, body),
        Panel::Policy => policy(f, app, body),
        Panel::Secrets => secrets(f, app, body),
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
        Modal::Details(v) => details(f, app, area, v),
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
        } => confirm(
            f,
            area,
            if *allow {
                "Global allow rule"
            } else {
                "Global deny rule"
            },
            &format!(
                "Save a global {} rule for exactly {resource}? It applies to every sandbox (seen from {seen_from}); a sandbox's own rules can still override it.  y / n",
                if *allow { "allow" } else { "deny" }
            ),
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

fn header(f: &mut Frame, app: &App, area: Rect) {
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
    let left = Line::from(vec![
        Span::styled(
            " SHE BASH Sandbox  ",
            Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
        ),
        tab("Sandboxes", app.panel == Panel::Sandboxes),
        Span::raw(" "),
        tab("Network", app.panel == Panel::Network),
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
    f.render_widget(Paragraph::new(right), area);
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
    let cols = columns(area.width);
    let visible_rows = usize::from((area.height / CARD_HEIGHT).max(1));
    let selected_row = app.selected / cols;
    let first_row = selected_row.saturating_sub(visible_rows - 1);
    let rows = Layout::vertical(vec![Constraint::Length(CARD_HEIGHT); visible_rows]).split(area);
    for (r, row_area) in rows.iter().enumerate() {
        let cells = Layout::horizontal(vec![Constraint::Length(CARD_WIDTH); cols]).split(*row_area);
        for (c, cell) in cells.iter().enumerate() {
            let i = (first_row + r) * cols + c;
            if let Some(s) = app.sandboxes.get(i) {
                card(f, app, s, i == app.selected, *cell);
            }
        }
    }
}

fn card(f: &mut Frame, app: &App, s: &Sandbox, selected: bool, area: Rect) {
    let state = State::try_from(s.state).unwrap_or(State::Unspecified);
    let running = state == State::Running;
    let border = if selected {
        Style::new().fg(GREEN)
    } else {
        Style::new().fg(DARK_GREY)
    };
    let block = Block::new()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border)
        .title(Span::styled(
            format!(" {} ", s.name),
            Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
        ));
    let inner_width = usize::from(area.width.saturating_sub(4));

    let label = app
        .busy
        .get(&s.id)
        .copied()
        .unwrap_or_else(|| state_label(state));
    let dot = Span::styled("● ", Style::new().fg(if running { GREEN } else { MUTED }));
    let mut status = vec![
        dot,
        Span::styled(label.to_owned(), Style::new().fg(Color::White)),
        Span::styled(
            format!("   {} · {} vCPU", s.template, s.cpus),
            Style::new().fg(MUTED),
        ),
    ];
    if state == State::Error && !s.error.is_empty() {
        status = vec![Span::styled(format!("✗ {}", s.error), Style::new().fg(RED))];
    }
    let usage = app.usage.get(&s.id).filter(|_| running);
    let lines = vec![
        Line::from(status),
        cpu_line(usage),
        mem_line(usage, s.memory_mib),
        Line::from(""),
        Line::from(shorten(&home_relative(&s.workspace), inner_width)).style(Style::new().fg(GREY)),
        Line::from(ports(s)).style(Style::new().fg(MUTED)),
        Line::from(format!(
            "created {} ago",
            age(s.created_at_unix, crate::unix_now())
        ))
        .style(Style::new().fg(MUTED)),
    ];
    f.render_widget(
        Paragraph::new(lines).block(block.padding(ratatui::widgets::Padding::horizontal(1))),
        area,
    );
}

fn cpu_line(u: Option<&Usage>) -> Line<'static> {
    match u.and_then(|u| u.cpu_pct) {
        Some(pct) => meter("CPU ", pct / 100.0, format!("{pct:>3.0}%")),
        None => Line::from(Span::styled("CPU  —", Style::new().fg(MUTED))),
    }
}

fn mem_line(u: Option<&Usage>, limit_mib: u64) -> Line<'static> {
    match u {
        Some(u) if u.mem_total > 0 => {
            #[allow(clippy::cast_precision_loss)]
            let share = u.mem_used as f64 / u.mem_total as f64;
            meter(
                "MEM ",
                share,
                format!("{} / {}", bytes(u.mem_used), bytes(u.mem_total)),
            )
        }
        _ => Line::from(Span::styled(
            format!("MEM  —  of {}", bytes(limit_mib.saturating_mul(1 << 20))),
            Style::new().fg(MUTED),
        )),
    }
}

fn meter(label: &'static str, share: f64, value: String) -> Line<'static> {
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let filled = ((share.clamp(0.0, 1.0) * BAR as f64).round() as usize).min(BAR);
    Line::from(vec![
        Span::styled(label, Style::new().fg(MUTED)),
        Span::styled("▮".repeat(filled), Style::new().fg(Color::White)),
        Span::styled("▯".repeat(BAR - filled), Style::new().fg(DARK_GREY)),
        Span::styled(format!(" {value}"), Style::new().fg(Color::White)),
    ])
}

fn network(f: &mut Frame, app: &App, area: Rect) {
    let rows = app.log_rows();
    if rows.is_empty() {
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
    )
    .row_highlight_style(Style::new().bg(DARK_GREY).fg(Color::White))
    .highlight_symbol(Span::styled("▌", Style::new().fg(GREEN)))
    .block(
        Block::new()
            .borders(Borders::TOP)
            .border_style(Style::new().fg(DARK_GREY)),
    );
    let mut state = TableState::new().with_selected(app.log_selected());
    f.render_stateful_widget(table, area, &mut state);
}

fn policy(f: &mut Frame, app: &App, area: Rect) {
    let preset = app.policy.as_ref().map(|p| p.preset.as_str());
    if preset.is_none_or(str::is_empty) {
        let first = if preset.is_none() {
            "Reading the egress policy…"
        } else {
            "No egress policy: sandboxes have no network."
        };
        f.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from(first).style(Style::new().fg(Color::White)),
                Line::from(""),
                Line::from("Start one with `sbx policy init balanced` (or allow-all, deny-all)."),
            ])
            .alignment(Alignment::Center)
            .style(Style::new().fg(MUTED)),
            area,
        );
        return;
    }
    let rules = app.rules();
    let [top, table_area] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(area);
    let added = rules.iter().filter(|r| r.origin != "default").count();
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" Preset ", Style::new().fg(MUTED)),
            Span::styled(
                preset.unwrap_or_default().to_owned(),
                Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "   {} rules, {added} added.  Deny wins over allow; anything no rule allows is blocked.",
                    rules.len()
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
            Constraint::Length(6),
            Constraint::Length(7),
            Constraint::Min(30),
            Constraint::Length(9),
            Constraint::Length(24),
        ],
    )
    .header(
        Row::new(["ID", "RULE", "RESOURCE", "ORIGIN", "SCOPE"])
            .style(Style::new().fg(MUTED).add_modifier(Modifier::BOLD)),
    )
    .row_highlight_style(Style::new().bg(DARK_GREY).fg(Color::White))
    .highlight_symbol(Span::styled("▌", Style::new().fg(GREEN)))
    .block(
        Block::new()
            .borders(Borders::TOP)
            .border_style(Style::new().fg(DARK_GREY)),
    );
    let mut state = TableState::new().with_selected(app.rule_selected());
    f.render_stateful_widget(table, table_area, &mut state);
}

fn rule_form(f: &mut Frame, area: Rect, form: &RuleForm) {
    let title = if form.allow {
        "Allow network"
    } else {
        "Block network"
    };
    let inner = popup(f, area, 72, 11, title);
    let label = |on: bool, text: &str| {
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
    };
    let on_resource = form.field == RuleField::Resource;
    let mut resource = label(on_resource, "Hosts");
    resource.push(if form.resources.is_empty() && !on_resource {
        Span::styled(
            "(api.example.com, *.example.org, 10.0.0.0/8:443)",
            Style::new().fg(MUTED),
        )
    } else {
        Span::raw(format!(
            "{}{}",
            form.resources,
            if on_resource { "▏" } else { "" }
        ))
    });
    let mut scope = label(form.field == RuleField::Scope, "For");
    scope.extend([
        Span::styled("‹ ", Style::new().fg(MUTED)),
        Span::styled(
            format!(" {} ", form.scope().1),
            Style::new().fg(Color::Black).bg(Color::White),
        ),
        Span::styled(" ›", Style::new().fg(MUTED)),
    ]);
    let note = if form.allow {
        "Sandboxes may then connect there, unless a deny rule covers it."
    } else {
        "A deny rule wins over every allow rule that covers the same host."
    };
    let lines = vec![
        Line::from(resource),
        Line::from(scope),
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
    let rows = app.secrets.iter().map(|s| {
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
    )
    .row_highlight_style(Style::new().bg(DARK_GREY).fg(Color::White))
    .highlight_symbol(Span::styled("▌", Style::new().fg(GREEN)))
    .block(
        Block::new()
            .borders(Borders::TOP)
            .border_style(Style::new().fg(DARK_GREY)),
    );
    let mut state = TableState::new().with_selected(app.secret_selected());
    f.render_stateful_widget(table, area, &mut state);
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
    rows.saturating_sub(6)
}

/// One sandbox's settings: what it was made with, what it uses now, and
/// which parts can still change.
fn details(f: &mut Frame, app: &App, area: Rect, v: &DetailsView) {
    let inner = popup(
        f,
        area,
        100,
        area.height.saturating_sub(2),
        &format!("{} · details", v.name),
    );
    let mut lines: Vec<Line> = Vec::new();
    match (app.inspection(), app.details_error()) {
        (Some(i), _) => {
            let label_w = 14;
            let picked = app.port_selected();
            for (n, sec) in sections(i, crate::unix_now()).into_iter().enumerate() {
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
    }
}

fn keys(f: &mut Frame, app: &App, area: Rect) {
    let pairs: &[(&str, &str)] = match (&app.modal, app.panel) {
        (Modal::Details(v), _) => match v.sub {
            DetailsSub::Publish(_) => {
                &[("enter", "publish"), ("ctrl-u", "clear"), ("esc", "cancel")]
            }
            DetailsSub::ConfirmUnpublish { .. } => &[("y", "unpublish"), ("any key", "keep")],
            DetailsSub::None => &[
                ("↑↓", "select port"),
                ("pgup/pgdn", "scroll"),
                ("p", "publish port"),
                ("u", "unpublish"),
                ("esc", "close"),
                ("q", "quit"),
            ],
        },
        (Modal::Secret(_), _) => &[
            ("tab", "next"),
            ("←→", "change"),
            ("ctrl-u", "clear field"),
            ("enter", "store"),
            ("esc", "cancel"),
        ],
        (Modal::Rule(_), _) => &[
            ("tab", "next"),
            ("←→", "change"),
            ("ctrl-u", "clear"),
            ("enter", "save"),
            ("esc", "cancel"),
        ],
        (Modal::Create(_), _) => &[
            ("tab", "next"),
            ("←→", "change"),
            ("enter", "create & attach"),
            ("esc", "cancel"),
        ],
        (_, Panel::Sandboxes) => &[
            ("enter", "attach"),
            ("x", "shell"),
            ("i", "details"),
            ("s", "start/stop"),
            ("c", "create"),
            ("r", "remove"),
            ("tab", "network"),
            ("?", "help"),
            ("q", "quit"),
        ],
        (_, Panel::Policy) => &[
            ("↑↓", "select"),
            ("a", "allow"),
            ("b", "block"),
            ("r", "remove rule"),
            ("tab", "secrets"),
            ("?", "help"),
            ("q", "quit"),
        ],
        (_, Panel::Secrets) => &[
            ("↑↓", "select"),
            ("n", "new secret"),
            ("enter", "replace value"),
            ("r", "remove"),
            ("tab", "sandboxes"),
            ("?", "help"),
            ("q", "quit"),
        ],
        (_, Panel::Network) => &[
            ("↑↓", "select"),
            ("a", "allow host"),
            ("b", "block host"),
            ("tab", "policy"),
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
        ("Sandboxes", ""),
        ("  ←↑↓→ / hjkl", "select a sandbox"),
        ("  enter", "attach to its agent (starts it if needed)"),
        ("  x", "open a shell in it"),
        ("  i", "details: how it was made, what can change"),
        ("    p / u", "in details: publish or unpublish a port"),
        ("  s", "start or stop it"),
        ("  c", "create a sandbox and attach"),
        ("  r", "remove it"),
        ("Network", ""),
        ("  ↑↓ / jk", "select a connection"),
        ("  a / b", "allow or block its host for every sandbox"),
        ("Policy", ""),
        ("  ↑↓ / jk", "select a rule"),
        ("  a / b", "allow or block hosts you type"),
        ("  r", "remove the selected rule"),
        ("Secrets", ""),
        ("  n", "store a key for one sandbox or all"),
        ("  ", "  a known service, or any API (custom)"),
        ("  enter", "replace the selected secret's value"),
        ("  r", "remove the selected secret"),
        ("Anywhere", ""),
        ("  tab", "next: Sandboxes, Network, Policy, Secrets"),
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
    let inner = popup(f, area, 64, 12, "New sandbox");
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

fn ports(s: &Sandbox) -> String {
    if s.ports.is_empty() {
        return "no published ports".into();
    }
    let list: Vec<String> = s.ports.iter().map(crate::ports::display).collect();
    format!("ports {}", list.join(", "))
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

/// Keeps the end of `s` (the interesting part of a path) within `width`.
pub fn shorten(s: &str, width: usize) -> String {
    let n = s.chars().count();
    if n <= width || width < 2 {
        return s.to_owned();
    }
    let tail: String = s.chars().skip(n - (width - 1)).collect();
    format!("…{tail}")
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
    fn empty_dashboard_says_how_to_start() {
        let app = App::new("/".into());
        let out = render(&app, 100, 20);
        assert!(out.contains("No sandboxes yet."), "{out}");
        assert!(out.contains("0 running · 0 total"), "{out}");
    }

    #[test]
    fn cards_show_state_usage_and_a_dash_without_stats() {
        let mut app = App::new("/".into());
        app.set_sandboxes(vec![
            sandbox("1", "app-claude", State::Running),
            sandbox("2", "old-codex", State::Stopped),
        ]);
        let g = |busy, total| GuestStats {
            cpu_busy_ticks: busy,
            cpu_total_ticks: total,
            mem_total_bytes: 2 << 30,
            mem_available_bytes: 1 << 30,
        };
        app.set_stats(vec![("1".into(), g(0, 100))]);
        app.set_stats(vec![("1".into(), g(50, 200))]);
        let out = render(&app, 100, 24);
        assert!(out.contains("app-claude"), "{out}");
        assert!(out.contains("running"), "{out}");
        assert!(out.contains(" 50%"), "{out}");
        assert!(out.contains("1.0G / 2.0G"), "{out}");
        assert!(out.contains("old-codex"), "{out}");
        assert!(out.contains("stopped"), "{out}");
        assert!(out.contains("CPU  —"), "{out}");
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
    fn policy_panel_lists_the_preset_and_every_rule() {
        use sbx_proto::v1::{Decision, Policy, PolicyRule};
        let mut app = App::new("/".into());
        app.panel = Panel::Policy;
        let out = render(&app, 140, 12);
        assert!(out.contains("Reading the egress policy"), "{out}");
        app.set_policy(Policy::default());
        let out = render(&app, 140, 12);
        assert!(out.contains("No egress policy"), "{out}");
        app.set_policy(Policy {
            preset: "balanced".into(),
            rules: vec![
                PolicyRule {
                    id: "r1".into(),
                    decision: Decision::Allow.into(),
                    resource: "api.anthropic.com".into(),
                    origin: "default".into(),
                    ..Default::default()
                },
                PolicyRule {
                    id: "r50".into(),
                    decision: Decision::Deny.into(),
                    resource: "**.evil.test".into(),
                    sandbox_id: "1".into(),
                    sandbox_name: "web".into(),
                    origin: "added".into(),
                },
            ],
        });
        let out = render(&app, 140, 12);
        for want in [
            "Policy",
            "balanced",
            "2 rules, 1 added",
            "r1",
            "allow",
            "api.anthropic.com",
            "global (all sandboxes)",
            "r50",
            "deny",
            "**.evil.test",
            "web",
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
        assert_eq!(shorten("/a/very/long/path", 8), "…ng/path");
        assert_eq!(shorten("/short", 8), "/short");
    }

    #[test]
    fn details_say_what_is_fixed_and_what_can_change_and_never_a_secret() {
        use super::super::app::{DetailsSub, DetailsView};
        use sbx_proto::v1::{Policy, StoredSecret};
        let mut app = App::new("/".into());
        app.set_sandboxes(vec![sandbox("1", "app-claude", State::Running)]);
        app.set_secrets(sbx_proto::v1::ListSecretsResponse {
            secrets: vec![StoredSecret {
                sandbox_id: "1".into(),
                sandbox_name: "app-claude".into(),
                service: "github".into(),
                hosts: vec!["api.github.com".into()],
                env: vec!["GH_TOKEN".into()],
                ..Default::default()
            }],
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
                    preset: "balanced".into(),
                    rules: Vec::new(),
                },
            )),
        );
        let out = render(&app, 110, 50);
        for want in [
            "app-claude · details",
            "Resources   fixed at creation",
            "Workspace   fixed at creation",
            "Ports   changeable: p publish · u unpublish",
            "Network   changeable: Network tab",
            "Secrets   changeable: Secrets tab",
            "balanced (global, every sandbox)",
            "this sandbox, env GH_TOKEN",
            "CPU now",
            "p publish port",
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
}
