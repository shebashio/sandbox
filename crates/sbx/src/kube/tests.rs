use super::*;
use clap::Parser;

const ID: &str = "0123456789abcdef0123456789abcdef";
const OP: &str = "abcdef0123456789abcdef0123456789";
const REQUEST: &str = "abcdef0123456789abcdef0123456780";

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: KubeArgs,
}

fn args(tokens: &[&str]) -> KubeArgs {
    Cli::parse_from(
        ["kube", "--cluster", "workbench"]
            .into_iter()
            .chain(tokens.iter().copied()),
    )
    .args
}

fn operation(state: &str) -> Value {
    json!({"id":OP,"sandboxId":ID,"action":"create","state":state,"message":"current","createdAt":42})
}

#[test]
fn exact_request_shapes_and_idempotency_keys() -> Result<()> {
    assert_eq!(
        args(&["list"]).command.request()?,
        (json!({"action":"list"}), false)
    );
    for action in ["events", "operation"] {
        assert_eq!(
            args(&[action, ID]).command.request()?,
            (json!({"action":action,"id":ID}), false)
        );
    }
    for action in ["start", "stop", "save", "resume", "remove", "restore"] {
        let cmd = args(&[action, ID, "--wait", "--request-id", REQUEST]).command;
        let expected = (json!({"action":action,"id":ID,"requestId":REQUEST}), true);
        assert_eq!(cmd.request()?, expected);
        assert_eq!(cmd.request()?, expected);
    }
    let create = args(&["create", "a-1", "--request-id", REQUEST]);
    assert_eq!(
        create.command.request()?,
        (
            json!({"action":"create","name":"a-1","requestId":REQUEST}),
            false
        )
    );
    let auto = args(&["create", "project"]);
    for template in ["base", "ubuntu-24.04", "claude", "codex", "gemini"] {
        let create = args(&[
            "create",
            "box",
            "--template",
            template,
            "--request-id",
            REQUEST,
        ]);
        assert_eq!(
            create.command.request()?.0,
            json!({"action":"create","name":"box","requestId":REQUEST,"template":template})
        );
    }
    assert!(
        args(&["create", "box", "--template", "claude;id"])
            .command
            .request()
            .is_err()
    );
    let (one, _) = auto.command.request()?;
    let (two, _) = auto.command.request()?;
    assert!(valid_id(field(&one, "requestId")?));
    assert_ne!(one["requestId"], two["requestId"]);
    Ok(())
}

#[test]
fn exec_preserves_arguments_and_exit_code_without_terminal_injection() -> Result<()> {
    let mut cli = args(&[
        "exec",
        ID,
        "--",
        "sh",
        "-lc",
        "printf '%s' \"$1\"",
        "",
        "--json",
    ]);
    assert!(!cli.json);
    assert_eq!(
        cli.command.request()?.0,
        json!({
            "action":"exec","id":ID,"argv":["sh","-lc","printf '%s' \"$1\"","","--json"]
        })
    );
    let data = json!({"output":"a\tβ\n\r\u{1b}[2J\u{009b}x\u{202e}z\u{7}","exitCode":37});
    let (out, code) = render(&cli, &data)?;
    assert_eq!(code, 37);
    assert_eq!(out, "a\tβ\n\\u000d\\u001b[2J\\u009bx\\u202ez\\u0007");
    cli.json = true;
    let (raw, code) = render(&cli, &data)?;
    assert_eq!(code, 37);
    assert!(!raw.contains(['\u{1b}', '\u{009b}', '\u{202e}']));
    assert_eq!(serde_json::from_str::<Value>(&raw)?, data);
    for code in [-1, 256] {
        let data = json!({"output":"failure","exitCode":code});
        let (raw, exit) = render(&cli, &data)?;
        assert_eq!(exit, 1);
        assert_eq!(serde_json::from_str::<Value>(&raw)?, data);
    }
    Ok(())
}

#[test]
fn rejects_bad_identifiers_and_unsupported_options() {
    for name in ["", "Bad", "0test", "a/b", "é", &"x".repeat(33)] {
        assert!(args(&["create", name]).command.request().is_err());
    }
    for id in [
        "",
        "1234",
        &"A".repeat(32),
        &"g".repeat(32),
        &"f".repeat(33),
    ] {
        assert!(args(&["stop", id]).command.request().is_err());
        assert!(args(&["operation", id]).command.request().is_err());
        assert!(
            args(&["create", "test", "--request-id", id])
                .command
                .request()
                .is_err()
        );
    }
    for tokens in [
        vec!["purge", ID],
        vec!["exec", ID],
        vec!["exec", ID, "ls"],
        vec!["list", "--wait"],
        vec!["remove", ID, "--force"],
        vec!["events", ID, "--request-id", REQUEST],
        vec!["create", "test", "--mount", "/tmp"],
        vec!["create", "test", "--network"],
    ] {
        assert!(Cli::try_parse_from(std::iter::once("kube").chain(tokens)).is_err());
    }
}

#[tokio::test]
async fn submits_once_and_polls_only_the_durable_operation() -> Result<()> {
    for (terminal, code) in [("succeeded", 0), ("failed", 1)] {
        let cli = args(&["create", "box", "--wait", "--json", "--request-id", REQUEST]);
        let mut calls = Vec::new();
        let data = submit(
            &cli,
            async |cluster, body| {
                assert_eq!(cluster, "workbench");
                calls.push(body);
                Ok(operation(["queued", "running", terminal][calls.len() - 1]))
            },
            Duration::ZERO,
        )
        .await?;
        assert_eq!(
            calls,
            [
                json!({"action":"create","name":"box","requestId":REQUEST}),
                json!({"action":"operation","id":OP}),
                json!({"action":"operation","id":OP})
            ]
        );
        assert_eq!(data, operation(terminal));
        let (raw, exit) = render(&cli, &data)?;
        assert_eq!(exit, code);
        assert_eq!(serde_json::from_str::<Value>(&raw)?, data);
    }
    Ok(())
}

#[tokio::test]
async fn wait_recovers_from_controller_restarts_without_repeating_the_write() -> Result<()> {
    let cli = args(&["create", "box", "--wait", "--request-id", REQUEST]);
    let mut calls = 0;
    let result = submit(
        &cli,
        async |cluster, body| {
            calls += 1;
            assert_eq!(cluster, "workbench");
            if calls == 1 {
                assert_eq!(
                    body,
                    json!({"action":"create","name":"box","requestId":REQUEST})
                );
                return Ok(operation("queued"));
            }
            assert_eq!(body, json!({"action":"operation","id":OP}));
            match calls {
                2..=4 | 6 => Err(ApiError::unavailable("controller restarting")),
                5 => Ok(operation("running")),
                7 => Ok(operation("succeeded")),
                _ => panic!("unexpected extra poll"),
            }
        },
        Duration::ZERO,
    )
    .await?;
    assert_eq!(result, operation("succeeded"));
    assert_eq!(calls, 7);
    Ok(())
}

#[tokio::test]
async fn wait_retries_only_unavailable_and_stops_after_three_retries() -> Result<()> {
    let cli = args(&["create", "box", "--wait"]);
    for (error, expected_polls) in [
        (ApiError::unavailable("offline"), 4),
        (ApiError::forbidden("denied"), 1),
        (ApiError::unauthenticated("expired"), 1),
        (ApiError::internal("internal"), 1),
        (
            ApiError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                "DATA_LOSS",
                "invalid reply",
            ),
            1,
        ),
    ] {
        let mut polls = 0;
        let result = submit(
            &cli,
            async |_, body| {
                if body["action"] == "create" {
                    return Ok(operation("running"));
                }
                polls += 1;
                assert!(polls <= expected_polls);
                Err(error.clone())
            },
            Duration::ZERO,
        )
        .await;
        let failure = result.err().context("expected polling failure")?;
        let message = format!("{failure:#}");
        assert!(message.contains(OP) && message.contains(error.code));
        assert_eq!(polls, expected_polls);
    }
    Ok(())
}

#[tokio::test]
async fn unavailable_never_retries_submission_or_explicit_operation_lookup() {
    for cli in [args(&["stop", ID, "--wait"]), args(&["operation", OP])] {
        let mut calls = 0;
        let result = submit(
            &cli,
            async |_, _| {
                calls += 1;
                assert_eq!(calls, 1);
                Err(ApiError::unavailable("offline"))
            },
            Duration::ZERO,
        )
        .await;
        assert!(result.is_err());
        assert_eq!(calls, 1);
    }
}

#[tokio::test]
async fn no_wait_and_finished_replays_return_without_polling() -> Result<()> {
    for (cli, state) in [
        (args(&["create", "box"]), "queued"),
        (args(&["create", "box", "--wait"]), "succeeded"),
    ] {
        let mut calls = 0;
        let result = submit(
            &cli,
            async |_, _| {
                calls += 1;
                assert_eq!(calls, 1);
                Ok(operation(state))
            },
            Duration::ZERO,
        )
        .await?;
        let (out, code) = render(&cli, &result)?;
        assert_eq!(code, 0);
        assert!(out.contains(OP) && out.contains(ID) && out.contains(state));
    }
    Ok(())
}

#[tokio::test]
async fn safely_reports_denial_and_interrupted_or_mismatched_polls() -> Result<()> {
    let cli = args(&["create", "box", "--wait", "--request-id", REQUEST]);
    let denied = submit(
        &cli,
        async |_, _| Err(ApiError::forbidden("operator required\n\u{1b}[31m")),
        Duration::ZERO,
    )
    .await;
    let message = format!("{:#}", denied.err().context("expected denial")?);
    assert!(message.contains("PERMISSION_DENIED") && message.contains(REQUEST));
    assert!(!message.contains(char::is_control));
    for fail in [true, false] {
        let error = submit(
            &cli,
            async |_, body| {
                if body["action"] == "create" {
                    return Ok(operation("queued"));
                }
                if fail {
                    return Err(ApiError::internal("private transport detail"));
                }
                let mut other = operation("succeeded");
                other["id"] = json!(ID);
                Ok(other)
            },
            Duration::ZERO,
        )
        .await
        .err()
        .context("expected polling error")?;
        let message = format!("{error:#}");
        assert!(!message.contains("private"));
        if fail {
            assert!(message.contains(OP));
        } else {
            assert!(message.contains(INVALID));
        }
    }
    Ok(())
}

#[test]
fn an_oversize_event_kind_does_not_pad_every_row_to_its_length() -> Result<()> {
    let mut rows = vec![json!({"at":2,"kind":"status","message":"ok"}); 100];
    rows[0]["kind"] = json!("a".repeat(4096));
    let (text, _) = render(&args(&["events", ID]), &json!({"events":rows}))?;
    assert!(text.contains(&"a".repeat(4096)));
    assert!(text.len() < 16_384);
    Ok(())
}

#[test]
fn human_inventory_and_events_keep_untrusted_values_in_one_cell() -> Result<()> {
    let data = json!({"capacity":2, "policy":"deny-all", "retention":"workspace", "template":"ubuntu-24.04",
        "sandboxes":[{"name":"box","id":ID,"state":"retained","createdAt":1}],
        "operations":[operation("running")]});
    let (text, _) = render(&args(&["list"]), &data)?;
    for field in ["deny-all", "workspace", "ubuntu-24.04", ID, OP, "retained"] {
        assert!(text.contains(field));
    }
    let events = json!({"events":[{"at":2,"kind":"status","message":"first\nsecond\t\u{1b}[0m"}]});
    let (text, _) = render(&args(&["events", ID]), &events)?;
    assert_eq!(text.lines().count(), 2);
    assert!(text.contains("first\\u000asecond\\u0009\\u001b[0m"));
    Ok(())
}

async fn no_terminal(_: &str, _: &str, _: Option<&str>) -> Result<i32> {
    panic!("unexpected terminal")
}

fn inventory(state: &str) -> Value {
    json!({
        "template":"ubuntu-24.04", "policy":"deny-all", "retention":"workspace", "capacity":2,
        "sandboxes":[{"name":"box","id":ID,"state":state,"createdAt":42}],
        "operations":[]
    })
}

#[tokio::test]
async fn standard_lifecycle_resolves_then_waits_for_the_exact_operation() -> Result<()> {
    for (command, action, before, after) in [
        (Standard::Start("box".into()), "start", "stopped", "running"),
        (Standard::Start("box".into()), "resume", "saved", "running"),
        (Standard::Resume("box".into()), "resume", "saved", "running"),
        (Standard::Save("box".into()), "save", "running", "saved"),
        (Standard::Stop(ID.into()), "stop", "running", "stopped"),
        (
            Standard::Remove("box".into()),
            "remove",
            "stopped",
            "retained",
        ),
        (
            Standard::Stop(format!("kube:lab:{ID}")),
            "stop",
            "failed",
            "stopped",
        ),
    ] {
        let mut calls = 0;
        let (text, code) = command
            .execute(
                "lab",
                async |cluster, body| {
                    assert_eq!(cluster, "lab");
                    calls += 1;
                    let mut op = operation("queued");
                    op["action"] = json!(action);
                    match calls {
                        1 => {
                            assert_eq!(body, json!({"action":"list"}));
                            Ok(inventory(before))
                        }
                        2 => {
                            assert_eq!(body["action"], action);
                            assert_eq!(body["id"], ID);
                            assert!(body["requestId"].as_str().is_some_and(valid_id));
                            Ok(op)
                        }
                        3 | 4 => {
                            assert_eq!(body, json!({"action":"operation","id":OP}));
                            if calls == 3 {
                                return Err(ApiError::unavailable("restarting"));
                            }
                            op["state"] = json!("succeeded");
                            Ok(op)
                        }
                        _ => panic!("unexpected extra request"),
                    }
                },
                Duration::ZERO,
                false,
                no_terminal,
            )
            .await?;
        assert_eq!(calls, 4);
        assert_eq!(code, 0);
        assert_eq!(text, format!("box {after} (kube:lab:{ID})\n"));
    }
    Ok(())
}

#[tokio::test]
async fn exec_waits_for_the_matching_boot_and_never_runs_after_failure() -> Result<()> {
    for (state, action, terminal) in [
        ("creating", "create", "succeeded"),
        ("starting", "start", "succeeded"),
        ("starting", "start", "failed"),
        ("resuming", "resume", "succeeded"),
        ("resuming", "start", "failed"),
    ] {
        let command = Standard::Exec {
            sandbox: "box".into(),
            command: vec!["sh".into(), "-lc".into(), "echo ready".into()],
        };
        let mut calls = 0;
        let (out, code) = command
            .execute(
                "lab",
                async |_, body| {
                    calls += 1;
                    let mut op = operation("running");
                    op["action"] = json!(action);
                    match calls {
                        1 => {
                            assert_eq!(body, json!({"action":"list"}));
                            let mut data = inventory(state);
                            let mut other = op.clone();
                            other["sandboxId"] = json!(REQUEST);
                            other["id"] = json!(ID);
                            data["operations"] = json!([other, op]);
                            Ok(data)
                        }
                        2 => {
                            assert_eq!(body, json!({"action":"operation","id":OP}));
                            op["state"] = json!(terminal);
                            Ok(op)
                        }
                        3 if terminal == "succeeded" => {
                            assert_eq!(
                                body,
                                json!({"action":"exec","id":ID,"argv":["sh","-lc","echo ready"]})
                            );
                            Ok(json!({"exitCode":39,"output":"ready\u{1b}"}))
                        }
                        _ => panic!("unexpected request after boot"),
                    }
                },
                Duration::ZERO,
                false,
                no_terminal,
            )
            .await?;
        if terminal == "failed" {
            assert_eq!(code, 1);
            assert!(out.contains(OP) && out.contains("failed"));
        } else {
            assert_eq!(code, 39);
            assert_eq!(out, "ready\\u001b");
        }
    }
    Ok(())
}

#[tokio::test]
async fn run_uses_only_the_newly_allocated_id_after_boot() -> Result<()> {
    for denied in [true, false] {
        let mut calls = 0;
        let result = Standard::Create {
            name: "box".into(),
            template: Some("claude".into()),
            json: false,
            command: vec!["id".into()],
        }
        .execute(
            "lab",
            async |_, body| {
                calls += 1;
                match calls {
                    1 => {
                        assert_eq!(body["action"], "create");
                        assert_eq!(body["name"], "box");
                        assert_eq!(body["template"], "claude");
                        assert!(body["requestId"].as_str().is_some_and(valid_id));
                        if denied {
                            return Err(ApiError::forbidden("operator required"));
                        }
                        Ok(operation("queued"))
                    }
                    2 if !denied => {
                        assert_eq!(body, json!({"action":"operation","id":OP}));
                        Ok(operation("succeeded"))
                    }
                    3 if !denied => {
                        assert_eq!(body, json!({"action":"exec","id":ID,"argv":["id"]}));
                        Ok(json!({"exitCode":0,"output":"ok"}))
                    }
                    _ => panic!("unexpected lookup, retry or exec"),
                }
            },
            Duration::ZERO,
            true,
            no_terminal,
        )
        .await;
        if denied {
            assert!(result.is_err());
            assert_eq!(calls, 1);
        } else {
            assert_eq!(result?, ("ok".into(), 0));
        }
    }
    Ok(())
}

#[tokio::test]
async fn invalid_selectors_and_unsafe_states_do_not_issue_commands() {
    let mut ambiguous = inventory("running");
    ambiguous["sandboxes"] = json!([
        {"name":"box","state":"running","id":ID},
        {"name":"box","state":"running","id":OP}
    ]);
    let mut stale = inventory("running");
    stale["sandboxes"][0]["name"] = json!(OP);
    for (selector, data) in [
        ("box", ambiguous),
        (OP, stale),
        (&ID[..12], inventory("running")),
        (&format!("kube:other:{ID}"), inventory("running")),
        ("kube:lab:box", inventory("running")),
        ("box", inventory("starting")),
        ("box", inventory("retained")),
        ("box", inventory("stopped")),
    ] {
        let result = Standard::Exec {
            sandbox: selector.into(),
            command: vec!["id".into()],
        }
        .execute(
            "lab",
            async |_, body| {
                assert_eq!(body, json!({"action":"list"}));
                Ok(data.clone())
            },
            Duration::ZERO,
            false,
            no_terminal,
        )
        .await;
        assert!(result.is_err());
    }
}

#[tokio::test]
async fn inspect_uses_cluster_identity_and_read_only_metadata() -> Result<()> {
    let (out, code) = Standard::Inspect {
        sandbox: "box".into(),
        json: true,
    }
    .execute(
        "lab",
        async |_, body| {
            assert_eq!(body, json!({"action":"list"}));
            let mut data = inventory("retained");
            data["sandboxes"][0]["template"] = json!("gemini");
            Ok(data)
        },
        Duration::ZERO,
        false,
        no_terminal,
    )
    .await?;
    let row: Value = serde_json::from_str(&out)?;
    assert_eq!(code, 0);
    assert_eq!(row["qualifiedId"], format!("kube:lab:{ID}"));
    assert_eq!(row["state"], "retained");
    assert_eq!(row["template"], "gemini");
    assert_eq!(row["retention"], "workspace");
    Ok(())
}

#[test]
fn inventory_reports_available_and_selected_templates_without_changing_json() -> Result<()> {
    let mut data = inventory("saved");
    data["templates"] = json!(["base", "claude", "codex", "gemini"]);
    data["sandboxes"][0]["template"] = json!("codex");
    let (text, _) = render(&args(&["list"]), &data)?;
    assert!(text.contains("Templates base, claude, codex, gemini"));
    let row = text.lines().find(|line| line.contains(ID)).context("row")?;
    assert!(row.contains("saved") && row.contains("codex"));
    let (text, _) = render(&args(&["list", "--json"]), &data)?;
    assert_eq!(serde_json::from_str::<Value>(&text)?, data);
    Ok(())
}

#[tokio::test]
async fn disk_cluster_reports_admission_and_effective_guest_settings() -> Result<()> {
    let data = json!({
        "capacity":3,"available":0,"policy":"agent-https","saveMode":"disk",
        "template":"ubuntu-24.04","templates":["base","claude","gemini"],
        "retention":"workspace","operations":[],
        "sandboxes":[
            {"id":ID,"name":"box","state":"saved","template":"gemini","createdAt":42,
             "policy":"deny-all","saveMode":"ram"},
            {"id":OP,"name":"agent","state":"running","template":"claude","createdAt":43,
             "policy":"agent-https","saveMode":"disk"}
        ]
    });
    let (text, _) = render(&args(&["list"]), &data)?;
    assert!(text.contains("Capacity 3 allocations") && text.contains("Available 0"));
    for (id, policy, mode) in [(ID, "deny-all", "ram"), (OP, "agent-https", "disk")] {
        let row = text
            .lines()
            .find(|line| line.starts_with(id))
            .context("row")?;
        assert!(row.contains(policy) && row.contains(mode));
    }
    let (text, _) = render(&args(&["list", "--json"]), &data)?;
    assert_eq!(serde_json::from_str::<Value>(&text)?, data);

    for json in [false, true] {
        let (text, code) = Standard::Inspect {
            sandbox: "box".into(),
            json,
        }
        .execute(
            "lab",
            async |_, body| {
                assert_eq!(body, json!({"action":"list"}));
                Ok(data.clone())
            },
            Duration::ZERO,
            false,
            no_terminal,
        )
        .await?;
        assert_eq!(code, 0);
        if json {
            let row: Value = serde_json::from_str(&text)?;
            assert_eq!(row["policy"], "deny-all");
            assert_eq!(row["saveMode"], "ram");
        } else {
            assert!(text.contains("deny-all") && text.contains("ram"));
            assert!(!text.contains("agent-https") && !text.contains("disk"));
        }
    }
    Ok(())
}

#[test]
fn allowed_network_events_keep_the_broker_messages() -> Result<()> {
    let messages = ["Allowed DNS lookup", "Allowed connection to port 443"];
    let events = messages.map(|message| json!({"kind":"network","message":message,"at":42}));
    let (text, _) = render(&args(&["events", ID]), &json!({"events":events}))?;
    for message in messages {
        assert!(text.contains(message));
    }
    Ok(())
}

#[tokio::test]
async fn interactive_run_attaches_to_created_id_and_only_launches_selected_agents() -> Result<()> {
    for template in [
        None,
        Some("base"),
        Some("ubuntu-24.04"),
        Some("claude"),
        Some("codex"),
        Some("gemini"),
    ] {
        let (text, code) = Standard::Create {
            name: "demo".into(),
            template: template.map(str::to_owned),
            command: vec![],
            json: false,
        }
        .execute(
            "workbench",
            async |_, body| {
                assert_eq!(body["action"], "create");
                assert_eq!(body.get("template").and_then(Value::as_str), template);
                Ok(operation("succeeded"))
            },
            Duration::ZERO,
            true,
            async |cluster, id, agent| {
                assert_eq!((cluster, id), ("workbench", ID));
                assert_eq!(
                    agent,
                    template.filter(|t| !matches!(*t, "base" | "ubuntu-24.04"))
                );
                Ok(37)
            },
        )
        .await?;
        assert!(text.is_empty());
        assert_eq!(code, 37);
    }
    Ok(())
}

#[tokio::test]
async fn json_noninteractive_and_failed_creates_never_attach() -> Result<()> {
    for (interactive, json, state) in [
        (true, true, "succeeded"),
        (false, false, "succeeded"),
        (true, false, "failed"),
    ] {
        let (text, code) = Standard::Create {
            name: "demo".into(),
            template: Some("claude".into()),
            command: vec![],
            json,
        }
        .execute(
            "lab",
            async |_, body| {
                assert_eq!(body["action"], "create");
                Ok(operation(state))
            },
            Duration::ZERO,
            interactive,
            no_terminal,
        )
        .await?;
        assert_eq!(code, i32::from(state == "failed"));
        if json {
            assert_eq!(serde_json::from_str::<Value>(&text)?, operation(state));
        } else {
            assert!(text.contains(ID));
        }
    }
    Ok(())
}

#[tokio::test]
async fn shell_waits_for_resume_and_never_autoruns_the_template() -> Result<()> {
    for state in ["succeeded", "failed"] {
        let mut op = operation("running");
        op["action"] = json!("resume");
        let mut data = inventory("resuming");
        data["sandboxes"][0]["template"] = json!("claude");
        data["operations"] = json!([op]);
        let mut calls = 0;
        let (_, code) = Standard::Shell("box".into())
            .execute(
                "lab",
                async |_, body| {
                    calls += 1;
                    if calls == 1 {
                        assert_eq!(body, json!({"action":"list"}));
                        return Ok(data.clone());
                    }
                    assert_eq!(body, json!({"action":"operation","id":OP}));
                    op["state"] = json!(state);
                    Ok(op.clone())
                },
                Duration::ZERO,
                true,
                async |cluster, id, agent| {
                    assert_eq!(state, "succeeded");
                    assert_eq!((cluster, id, agent), ("lab", ID, None));
                    Ok(42)
                },
            )
            .await?;
        assert_eq!(calls, 2);
        assert_eq!(code, if state == "succeeded" { 42 } else { 1 });
    }
    Ok(())
}

#[tokio::test]
async fn unsafe_lifecycle_and_shell_requests_stop_after_list() {
    for (cmd, state) in [
        (Standard::Stop("box".into()), "saved"),
        (Standard::Stop("box".into()), "saving"),
        (Standard::Stop("box".into()), "resuming"),
        (Standard::Remove("box".into()), "running"),
        (Standard::Remove("box".into()), "saved"),
        (Standard::Remove("box".into()), "retained"),
        (Standard::Save("box".into()), "stopped"),
        (Standard::Resume("box".into()), "running"),
        (Standard::Shell("box".into()), "saved"),
        (Standard::Shell("box".into()), "resuming"),
    ] {
        let result = cmd
            .execute(
                "lab",
                async |_, body| {
                    assert_eq!(body, json!({"action":"list"}));
                    Ok(inventory(state))
                },
                Duration::ZERO,
                true,
                no_terminal,
            )
            .await;
        assert!(result.is_err());
    }
}

#[tokio::test]
async fn save_joins_only_the_matching_pending_operation_and_reports_failure() -> Result<()> {
    for state in ["succeeded", "failed"] {
        let mut op = operation("queued");
        op["action"] = json!("save");
        let mut data = inventory("saving");
        data["operations"] = json!([op]);
        let mut calls = 0;
        let (out, code) = Standard::Save("box".into())
            .execute(
                "lab",
                async |_, body| {
                    calls += 1;
                    if calls == 1 {
                        assert_eq!(body, json!({"action":"list"}));
                        return Ok(data.clone());
                    }
                    assert_eq!(body, json!({"action":"operation","id":OP}));
                    op["state"] = json!(state);
                    Ok(op.clone())
                },
                Duration::ZERO,
                false,
                no_terminal,
            )
            .await?;
        assert_eq!(calls, 2);
        assert_eq!(code, i32::from(state == "failed"));
        assert!(out.contains(if state == "failed" { "failed" } else { "saved" }));
    }
    Ok(())
}
