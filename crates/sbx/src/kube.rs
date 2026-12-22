//! Use local profiles until the first login, then HTTPS unless --local is explicit.
use std::{io::Write, time::Duration};

use anyhow::{Context, Result, anyhow, ensure};
use clap::{Args, Subcommand};
use sbx_web::{ApiError, Principal};
use serde_json::{Value, json};

pub mod oauth;
mod policy;
mod standard;
mod terminal;
pub use standard::Standard;

const POLL_INTERVAL: Duration = Duration::from_secs(2);

pub const AGENT_HELP: &str = "On Kubernetes, base and ubuntu-24.04 start offline. For agent templates, \
agent-https starts with approved provider hosts. Operators can override individual HTTPS hosts in Network. SBX supplies no \
provider credentials. Sign in using the vendor CLI inside the guest.";

pub const SAVE_HELP: &str = "Disk save closes terminals first, saves process state, and keeps both the system \
disk and /workspace encrypted. It releases compute but keeps the allocation.\n\
For a legacy RAM pause, close terminals first. The VM still occupies compute and its state depends on the node.";

pub const STOP_HELP: &str = "A Kubernetes cold stop ends processes. Disk guests keep their system disk and \
/workspace across stop and start.\n\
Legacy RAM guests keep only /workspace and stay offline. On an upgraded cluster, \
cold stop and start them to switch to disk mode.";

#[derive(Debug)]
pub enum Backend {
    Local,
    OAuth(oauth::Session),
}

impl Backend {
    pub fn select(&self, requested: Option<String>) -> Result<String> {
        match self {
            Self::Local => requested.context("select a cluster with --cluster NAME"),
            Self::OAuth(session) => {
                ensure!(
                    requested
                        .as_deref()
                        .is_none_or(|name| name == session.cluster()),
                    "--cluster differs from the login target. Run `sbx login` to change clusters"
                );
                Ok(session.cluster().to_owned())
            }
        }
    }

    pub(crate) async fn invoke(&self, cluster: &str, body: Value) -> Result<Value, ApiError> {
        match self {
            Self::Local => sbx_web::kubernetes::invoke(&Principal::local(), cluster, body).await,
            Self::OAuth(session) => session.invoke(cluster, body).await,
        }
    }

    async fn open(&self, cluster: &str, id: &str, agent: Option<&str>) -> Result<i32> {
        match self {
            Self::Local => terminal::open(cluster, id, agent).await,
            Self::OAuth(session) => terminal::remote(session, cluster, id, agent).await,
        }
    }
}

#[derive(Debug, Args)]
pub struct KubeArgs {
    /// Must match the login target. Required in local mode except for clusters.
    #[arg(long, global = true)]
    cluster: Option<String>,
    /// Print the raw JSON response. Diagnostics go to stderr.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Args)]
struct Mutation {
    /// Poll the submitted operation until it succeeds or fails.
    #[arg(long)]
    wait: bool,
    /// Reuse this 32-character lowercase hex ID when retrying the same request.
    #[arg(long)]
    request_id: Option<String>,
}

#[derive(Debug, Args)]
struct Target {
    /// Full sandbox ID from list.
    id: String,
    #[command(flatten)]
    options: Mutation,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show approved clusters and your role on each.
    Clusters,
    /// Show sandboxes, cluster limits, retention and recent operations.
    ///
    /// Capacity counts all allocations. Available counts free compute slots
    /// for new guests, capped by the remaining allocations.
    List,
    /// Create and boot a sandbox with an encrypted /workspace.
    #[command(after_help = AGENT_HELP)]
    Create {
        /// Up to 32 lowercase letters, digits or hyphens, starting with a letter.
        name: String,
        /// Select base, ubuntu-24.04, claude, codex or gemini.
        #[arg(long)]
        template: Option<String>,
        #[command(flatten)]
        options: Mutation,
    },
    /// Boot a stopped sandbox or resume a saved one.
    Start(Target),
    /// Save to disk and release compute, or pause a legacy guest in RAM.
    #[command(after_help = SAVE_HELP)]
    Save(Target),
    /// Resume saved processes from disk or a legacy RAM pause.
    Resume(Target),
    /// Cold stop a running or failed sandbox. Disk guests keep their system disk.
    #[command(after_help = STOP_HELP)]
    Stop(Target),
    /// Open an unprivileged shell in /workspace using a full sandbox ID.
    #[command(visible_alias = "terminal")]
    Shell { id: String },
    /// Remove a stopped sandbox, retaining its encrypted /workspace.
    Remove(Target),
    /// Restore a retained workspace to a stopped sandbox. Use start to boot it.
    Restore(Target),
    /// Run a noninteractive command (15 seconds, bounded combined output).
    Exec {
        /// Full sandbox ID from list.
        id: String,
        /// Executable and arguments, passed directly to the guest.
        #[arg(last = true, required = true, value_name = "COMMAND")]
        argv: Vec<String>,
    },
    /// Show sandbox events, including allowed DNS lookups and connections to port 443.
    Events { id: String },
    /// Look up a durable operation ID.
    Operation { id: String },
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn checked_id(id: &str) -> Result<&str> {
    ensure!(
        valid_id(id),
        "expected a full 32-character lowercase hex ID"
    );
    Ok(id)
}

fn valid_name(name: &str) -> bool {
    name.len() <= 32
        && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Command {
    fn request(&self) -> Result<(Value, bool)> {
        let (mut body, options) = match self {
            Self::Clusters => anyhow::bail!("clusters does not take a cluster name"),
            Self::Shell { .. } => anyhow::bail!("shell requires a streaming terminal"),
            Self::List => return Ok((json!({"action":"list"}), false)),
            Self::Events { id } => {
                return Ok((json!({"action":"events","id":checked_id(id)?}), false));
            }
            Self::Operation { id } => {
                return Ok((json!({"action":"operation","id":checked_id(id)?}), false));
            }
            Self::Exec { id, argv } => {
                ensure!(
                    argv.first().is_some_and(|cmd| !cmd.is_empty()),
                    "expected a command after --"
                );
                return Ok((
                    json!({"action":"exec","id":checked_id(id)?,"argv":argv}),
                    false,
                ));
            }
            Self::Create {
                name,
                template,
                options,
            } => {
                ensure!(
                    valid_name(name),
                    "use 1 to 32 lowercase letters, digits or hyphens, starting with a letter"
                );
                let mut body = json!({"action":"create","name":name});
                if let Some(template) = template {
                    ensure!(
                        matches!(
                            template.as_str(),
                            "base" | "ubuntu-24.04" | "claude" | "codex" | "gemini"
                        ),
                        "Kubernetes template must be base, ubuntu-24.04, claude, codex or gemini"
                    );
                    body["template"] = json!(template);
                }
                (body, options)
            }
            Self::Start(t) => (
                json!({"action":"start","id":checked_id(&t.id)?}),
                &t.options,
            ),
            Self::Stop(t) => (json!({"action":"stop","id":checked_id(&t.id)?}), &t.options),
            Self::Save(t) => (json!({"action":"save","id":checked_id(&t.id)?}), &t.options),
            Self::Resume(t) => (
                json!({"action":"resume","id":checked_id(&t.id)?}),
                &t.options,
            ),
            Self::Remove(t) => (
                json!({"action":"remove","id":checked_id(&t.id)?}),
                &t.options,
            ),
            Self::Restore(t) => (
                json!({"action":"restore","id":checked_id(&t.id)?}),
                &t.options,
            ),
        };
        let request_id = match &options.request_id {
            Some(id) => checked_id(id).context("invalid --request-id")?.to_owned(),
            None => sbx_web::auth::random_hex(16)
                .map_err(|_| anyhow!("could not generate a request ID"))?,
        };
        body["requestId"] = Value::String(request_id);
        Ok((body, options.wait))
    }
}

// Escape terminal controls, including C1 and directional overrides. JSON
// escapes preserve the original string for callers parsing --json output.
pub(crate) fn safe(text: &str, multiline: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if multiline && matches!(c, '\n' | '\t') {
            out.push(c);
        } else if c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

pub(crate) fn api_error(error: ApiError) -> anyhow::Error {
    let message = if error.status.is_server_error() {
        "Kubernetes service unavailable. Check the controller and try again.".to_owned()
    } else {
        safe(&error.message, false)
    };
    anyhow!("{}: {message}", safe(error.code, false))
}

const INVALID: &str = "invalid response from the Kubernetes service";
const MAX_POLL_RETRIES: u8 = 3;

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key].as_str().context(INVALID)
}

fn operation_state(value: &Value) -> Result<&str> {
    let state = field(value, "state")?;
    ensure!(
        valid_id(field(value, "id")?)
            && valid_id(field(value, "sandboxId")?)
            && matches!(state, "queued" | "running" | "succeeded" | "failed"),
        INVALID
    );
    Ok(state)
}

pub(crate) fn check_cluster(cluster: &str) -> Result<()> {
    ensure!(
        cluster.len() <= 63
            && cluster
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && cluster
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "invalid cluster name"
    );
    Ok(())
}

impl KubeArgs {
    fn selected_cluster(&self) -> Result<&str> {
        let cluster = self
            .cluster
            .as_deref()
            .context("select a cluster with --cluster NAME (see sbx kube clusters)")?;
        check_cluster(cluster)?;
        Ok(cluster)
    }
}

async fn submit(
    args: &KubeArgs,
    mut invoke: impl AsyncFnMut(&str, Value) -> Result<Value, ApiError>,
    interval: Duration,
) -> Result<Value> {
    let cluster = args.selected_cluster()?;
    let (body, wait) = args.command.request()?;
    let request_id = body["requestId"].as_str().map(str::to_owned);
    let result = invoke(cluster, body)
        .await
        .map_err(api_error)
        .with_context(|| match &request_id {
            Some(id) => format!(
                "if retrying the same lifecycle request, use `sbx kube --cluster {cluster}` with --request-id {id}"
            ),
            None => "Kubernetes request failed".to_owned(),
        })?;
    if let Command::Operation { id } = &args.command {
        ensure!(result["id"] == *id, INVALID);
    }
    if !wait {
        return Ok(result);
    }
    wait_for_operation(cluster, result, invoke, interval).await
}

async fn wait_for_operation(
    cluster: &str,
    mut result: Value,
    mut invoke: impl AsyncFnMut(&str, Value) -> Result<Value, ApiError>,
    interval: Duration,
) -> Result<Value> {
    let id = field(&result, "id")?.to_owned();
    let mut state = operation_state(&result)?;
    if matches!(state, "queued" | "running") {
        eprintln!(
            "Waiting for operation {id}. Check with `sbx kube --cluster {cluster} operation {id}`."
        );
    }
    // A controller restart can interrupt a lookup. Retry only that read,
    // at the normal polling interval, never the original submission.
    let mut retries = 0;
    while matches!(state, "queued" | "running") {
        tokio::time::sleep(interval).await;
        let next = match invoke(cluster, json!({"action":"operation","id":id})).await {
            Ok(next) => next,
            Err(error) if error.code == "UNAVAILABLE" && retries < MAX_POLL_RETRIES => {
                retries += 1;
                continue;
            }
            Err(error) => {
                return Err(api_error(error))
                    .with_context(|| format!("could not check operation {id}"));
            }
        };
        ensure!(
            next["id"] == id
                && next["sandboxId"] == result["sandboxId"]
                && next["action"] == result["action"],
            INVALID
        );
        result = next;
        state = operation_state(&result)?;
        retries = 0;
    }
    Ok(result)
}

pub(crate) fn table(out: &mut String, rows: &[Value], fields: &[&str]) -> Result<()> {
    let header: Vec<_> = fields
        .iter()
        .map(|key| match *key {
            "id" if fields.contains(&"sandboxId") => "OPERATION ID".to_owned(),
            "sandboxId" => "SANDBOX ID".to_owned(),
            "qualifiedId" => "QUALIFIED ID".to_owned(),
            "saveMode" => "SAVE MODE".to_owned(),
            "createdAt" | "createdAtUnix" => "CREATED (UNIX)".to_owned(),
            "at" => "AT (UNIX)".to_owned(),
            key => key.to_ascii_uppercase(),
        })
        .collect();
    let mut widths: Vec<_> = header.iter().map(String::len).collect();
    let mut lines = vec![header];
    for row in rows {
        let mut line = Vec::with_capacity(fields.len());
        for (i, key) in fields.iter().enumerate() {
            let cell = match &row[key] {
                Value::String(s) => safe(s, false),
                Value::Number(n) => n.to_string(),
                Value::Null if *key == "saveMode" => "-".to_owned(),
                _ => anyhow::bail!(INVALID),
            };
            // A long event kind must not amplify the response through padding.
            widths[i] = widths[i].max(cell.chars().take(64).count());
            line.push(cell);
        }
        lines.push(line);
    }
    for line in lines {
        for (i, cell) in line.iter().enumerate() {
            out.push_str(cell);
            if i + 1 < fields.len() {
                out.extend(std::iter::repeat_n(
                    ' ',
                    widths[i].saturating_sub(cell.chars().count()) + 2,
                ));
            }
        }
        out.push('\n');
    }
    Ok(())
}

fn render(args: &KubeArgs, data: &Value) -> Result<(String, i32)> {
    let code = match args.command {
        Command::Clusters | Command::Events { .. } | Command::List => 0,
        Command::Exec { .. } => {
            // Preserve the original result in JSON, but never let an out-of-range
            // guest status wrap to a successful process exit.
            let status = data["exitCode"].as_i64().context(INVALID)?;
            i32::from(u8::try_from(status).unwrap_or(1))
        }
        _ => i32::from(operation_state(data)? == "failed"),
    };
    if args.json {
        let mut out = safe(&data.to_string(), false);
        out.push('\n');
        return Ok((out, code));
    }
    let mut out = String::new();
    let columns = ["id", "sandboxId", "action", "state", "createdAt", "message"];
    match args.command {
        Command::Clusters => {
            let rows = data["clusters"].as_array().context(INVALID)?;
            if rows.is_empty() {
                out.push_str("No Kubernetes clusters available.\n");
            } else {
                table(&mut out, rows, &["name", "role"])?;
            }
        }
        Command::List => {
            let templates = match data["templates"].as_array() {
                Some(names) => names
                    .iter()
                    .map(|name| name.as_str().context(INVALID))
                    .collect::<Result<Vec<_>>>()?
                    .join(", "),
                None => field(data, "template")?.to_owned(),
            };
            let capacity = data["capacity"].as_u64().context(INVALID)?;
            let templates = safe(&templates, false);
            let policy = safe(field(data, "policy")?, false);
            let retention = safe(field(data, "retention")?, false);
            let mut fields = vec!["id", "name", "state", "template"];
            if let Some(available) = data["available"].as_u64() {
                let mode = safe(field(data, "saveMode")?, false);
                out.push_str(&format!(
                    "Capacity {capacity} allocations    Available {available} compute slots for creation    Retention {retention} on removal\n\
                     Templates {templates}    Policy {policy} (agents only)    Save mode {mode} for new guests\n"
                ));
                fields.extend(["policy", "saveMode"]);
            } else {
                out.push_str(&format!(
                    "Capacity {capacity}    Templates {templates}    Policy {policy}    Retention {retention}\n"
                ));
            }
            fields.push("createdAtUnix");
            let cluster = args.selected_cluster()?;
            let rows = data["sandboxes"]
                .as_array()
                .context(INVALID)?
                .iter()
                .map(|row| crate::list::cluster_row(cluster, data, row))
                .collect::<Result<Vec<_>>>()?;
            table(&mut out, &rows, &fields)?;
            let ops = data["operations"].as_array().context(INVALID)?;
            if !ops.is_empty() {
                out.push_str("\nOperations\n");
                table(&mut out, ops, &columns)?;
            }
        }
        Command::Events { .. } => table(
            &mut out,
            data["events"].as_array().context(INVALID)?,
            &["at", "kind", "message"],
        )?,
        Command::Exec { .. } => out = safe(field(data, "output")?, true),
        _ => table(&mut out, std::slice::from_ref(data), &columns)?,
    }
    Ok((out, code))
}

pub async fn run(mut args: KubeArgs, backend: &Backend) -> Result<i32> {
    let data = if matches!(args.command, Command::Clusters) {
        ensure!(
            args.cluster.is_none(),
            "omit --cluster when listing clusters"
        );
        match backend {
            Backend::Local => sbx_web::kubernetes::clusters(&Principal::local()).await,
            Backend::OAuth(session) => session.clusters().await,
        }
        .map_err(api_error)?
    } else {
        args.cluster = Some(backend.select(args.cluster)?);
        if let Command::Shell { id } = &args.command {
            ensure!(!args.json, "Kubernetes shell does not support --json");
            return backend
                .open(args.selected_cluster()?, checked_id(id)?, None)
                .await;
        }
        submit(
            &args,
            async |name, body| backend.invoke(name, body).await,
            POLL_INTERVAL,
        )
        .await?
    };
    let (output, code) = render(&args, &data)?;
    write_output(&output, code)
}

fn write_output(output: &str, code: i32) -> Result<i32> {
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(output.as_bytes())?;
    stdout.flush()?;
    Ok(code)
}

#[cfg(test)]
mod tests;
