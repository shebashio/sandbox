use super::*;
use clap::Parser;

const ID: &str = "0123456789abcdef0123456789abcdef";
const GEN: &str = "abcdef0123456789abcdef0123456789";

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: ListArgs,
}

fn args(tokens: &[&str]) -> ListArgs {
    Cli::parse_from(std::iter::once("ls").chain(tokens.iter().copied())).args
}

fn cluster() -> Value {
    json!({
        "sandboxes":[{"id":ID,"name":"box","state":"retained","createdAt":42}],
        "policy":"deny-all","template":"ubuntu-24.04","retention":"workspace"
    })
}

fn hosts() -> Value {
    let sandbox = json!({"id":"0123456789ab","name":"box","state":"STATE_RUNNING",
        "policy":"default","template":"base"});
    json!({"hosts":[
        {"name":"local","generation":null,"sandboxes":[sandbox]},
        {"name":"lab","generation":GEN,"sandboxes":[sandbox]},
        {"name":"offline","generation":ID,"sandboxes":[],"error":"cannot connect"}
    ]})
}

#[test]
fn qualified_ids_keep_repeated_names_and_ids_distinct_even_with_partial_failures() -> Result<()> {
    let mut list = args(&["--all", "--quiet"]);
    let reports = || {
        Ok(vec![
            ("kube:lab".into(), list.cluster_rows("lab", &cluster())),
            ("kube:offline".into(), Err(anyhow::anyhow!("unavailable"))),
            ("kube:test".into(), list.cluster_rows("test", &cluster())),
        ])
    };
    let (text, code) = list.combine(Ok(hosts()), reports())?;
    assert_eq!(code, 0);
    assert_eq!(
        text,
        format!("local:0123456789ab\nssh:lab:{GEN}:0123456789ab\nkube:lab:{ID}\nkube:test:{ID}\n")
    );
    let reports = reports();
    list.quiet = false;
    list.json = true;
    let (json, code) = list.combine(Ok(hosts()), reports)?;
    assert_eq!(code, 0);
    let rows: Vec<Value> = serde_json::from_str(&json)?;
    assert_eq!(rows.len(), 4);
    for (row, qualified) in rows.iter().zip(text.lines()) {
        assert_eq!(row["name"], "box");
        assert_eq!(row["qualifiedId"], qualified);
    }
    assert_eq!(rows[0]["state"], "running");
    assert_eq!(rows[1]["target"], "ssh:lab");
    assert_eq!(rows[1]["generation"], GEN);
    assert_eq!(rows[2]["target"], "kube:lab");
    assert_eq!(rows[2]["id"], ID);
    let mut replaced = hosts();
    replaced["hosts"][1]["generation"] = json!(ID);
    assert_ne!(
        list.host_rows(&replaced["hosts"][1])?[0]["qualifiedId"],
        rows[1]["qualifiedId"]
    );
    Ok(())
}

#[test]
fn filters_apply_to_each_source_and_scoped_ids_stay_raw() -> Result<()> {
    let list = args(&[
        "--all",
        "--state",
        "retained",
        "--template",
        "ubuntu-24.04",
        "--policy",
        "deny-all",
        "--search",
        " BOX ",
    ]);
    let request = list.daemon_request()?;
    assert_eq!(request.state, i32::from(State::Unspecified));
    assert_eq!(request.search, " BOX ");
    assert_eq!(request.template, "ubuntu-24.04");
    assert_eq!(request.policy, "deny-all");
    assert!(list.host_rows(&hosts()["hosts"][0])?.is_empty());
    assert_eq!(list.cluster_rows("lab", &cluster())?.len(), 1);
    for filters in [
        ["--state", "running"],
        ["--template", "ubuntu"],
        ["--policy", "deny"],
        ["--search", "missing"],
    ] {
        assert!(args(&filters).cluster_rows("lab", &cluster())?.is_empty());
    }
    let scoped = args(&["-q", "--search", "UBUNTU"]);
    assert_eq!(
        scoped.output(&scoped.cluster_rows("lab", &cluster())?)?,
        format!("{ID}\n")
    );
    assert!(args(&["--state", "retained"]).daemon_request().is_err());
    assert_eq!(
        args(&["--state", "running"]).daemon_request()?.state,
        i32::from(State::Running)
    );
    Ok(())
}

#[test]
fn no_available_source_is_distinct_from_an_empty_inventory() -> Result<()> {
    let list = args(&["--all", "--json"]);
    let failed = json!({"hosts":[{"name":"local","error":"offline","sandboxes":[]}]});
    assert_eq!(
        list.combine(Ok(failed.clone()), Ok(vec![]))?,
        ("[]\n".into(), 1)
    );
    let empty = vec![("kube:lab".into(), Ok(vec![]))];
    assert_eq!(list.combine(Ok(failed), Ok(empty))?, ("[]\n".into(), 0));
    Ok(())
}

#[test]
fn host_text_cannot_add_rows_or_terminal_commands() -> Result<()> {
    let list = args(&["--all"]);
    let mut data = hosts();
    data["hosts"][0]["sandboxes"][0]["name"] = json!("box\n\u{1b}[2J\u{202e}");
    data["hosts"][1]["sandboxes"][0]["id"] = json!("malformed\nid");
    let (out, _) = list.combine(Ok(data), Ok(vec![]))?;
    assert_eq!(out.lines().count(), 2);
    assert!(out.contains("box\\u000a\\u001b[2J\\u202e"));
    Ok(())
}

#[test]
fn qualified_daemon_ids_constrain_scope_and_pin_ssh_generation() -> Result<()> {
    let mut pin = None;
    let selector = format!("ssh:lab:{GEN}:0123456789ab");
    assert_eq!(daemon_selector("box", Some("lab"), &mut pin)?, None);
    assert_eq!(
        daemon_selector("local:0123456789ab", None, &mut pin)?.as_deref(),
        Some("0123456789ab")
    );
    assert!(daemon_selector("local:0123456789ab", Some("lab"), &mut pin).is_err());
    assert!(daemon_selector(&selector, None, &mut pin).is_err());
    assert!(daemon_selector(&selector, Some("other"), &mut pin).is_err());
    assert!(daemon_selector("ssh:lab::0123456789ab", Some("lab"), &mut pin).is_err());
    assert!(pin.is_none());
    assert_eq!(
        daemon_selector(&selector, Some("lab"), &mut pin)?.as_deref(),
        Some("0123456789ab")
    );
    assert_eq!(pin.as_deref(), Some(GEN));
    let replacement = format!("ssh:lab:{ID}:0123456789ab");
    assert!(daemon_selector(&replacement, Some("lab"), &mut pin).is_err());
    assert_eq!(pin.as_deref(), Some(GEN));
    Ok(())
}

#[test]
fn cluster_filters_use_the_sandbox_template_and_pause_states() -> Result<()> {
    for state in ["saving", "saved", "resuming"] {
        let mut data = cluster();
        data["sandboxes"][0]["template"] = json!("claude");
        data["sandboxes"][0]["state"] = json!(state);
        let list = args(&[
            "--all",
            "--state",
            state,
            "--template",
            "claude",
            "--search",
            "CLAUDE",
        ]);
        let rows = list.cluster_rows("lab", &data)?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["template"], "claude");
        assert!(list.host_rows(&hosts()["hosts"][0])?.is_empty());
        assert!(
            args(&["--template", "ubuntu-24.04"])
                .cluster_rows("lab", &data)?
                .is_empty()
        );
    }
    Ok(())
}

#[test]
fn unified_inventory_filters_on_effective_policy_and_save_mode() -> Result<()> {
    let mut data = cluster();
    data["policy"] = json!("agent-https");
    data["saveMode"] = json!("disk");
    data["sandboxes"] = json!([
        {"id":ID,"name":"box","state":"saved","createdAt":1,
         "template":"claude","policy":"deny-all","saveMode":"ram"},
        {"id":GEN,"name":"agent","state":"running","createdAt":2,
         "template":"codex","policy":"agent-https","saveMode":"disk"}
    ]);
    for (filters, id) in [
        (["--policy", "deny-all"], ID),
        (["--search", "RAM"], ID),
        (["--policy", "agent-https"], GEN),
        (["--search", "agent-https"], GEN),
    ] {
        let rows = args(&filters).cluster_rows("lab", &data)?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], id);
    }
    let list = args(&["--all"]);
    let reports = || {
        Ok(vec![
            ("kube:lab".into(), list.cluster_rows("lab", &data)),
            ("kube:old".into(), list.cluster_rows("old", &cluster())),
        ])
    };
    let (text, _) = list.combine(Ok(hosts()), reports())?;
    assert!(text.contains("SAVE MODE"));
    for (prefix, mode) in [
        ("local:", "-"),
        ("ssh:", "-"),
        ("kube:old:", "-"),
        ("kube:lab:0123", "ram"),
        ("kube:lab:abcd", "disk"),
    ] {
        let row = text
            .lines()
            .find(|s| s.starts_with(prefix))
            .context("row")?;
        assert!(row.ends_with(mode), "{row}");
    }
    let (text, _) = args(&["--all", "--json"]).combine(Ok(hosts()), reports())?;
    let rows: Vec<Value> = serde_json::from_str(&text)?;
    assert_eq!(rows[2]["saveMode"], "ram");
    assert_eq!(rows[2]["policy"], "deny-all");
    assert_eq!(rows[3]["saveMode"], "disk");
    assert_eq!(rows[3]["policy"], "agent-https");
    assert_eq!(rows[4]["policy"], "deny-all");
    for index in [0, 1, 4] {
        assert!(rows[index].get("saveMode").is_none());
    }
    Ok(())
}
