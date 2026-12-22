//! Adapt the ordinary CLI to the cluster's fixed capabilities. Resolve a
//! selector once, then use only the immutable ID across waits and execution.
use super::*;

#[derive(Debug)]
pub enum Standard {
    Start(String),
    Save(String),
    Resume(String),
    Stop(String),
    Remove(String),
    Shell(String),
    Inspect {
        sandbox: String,
        json: bool,
    },
    Exec {
        sandbox: String,
        command: Vec<String>,
    },
    Create {
        name: String,
        template: Option<String>,
        json: bool,
        command: Vec<String>,
    },
}

pub(super) fn resolve<'a>(
    inventory: &'a Value,
    cluster: &str,
    selector: &str,
) -> Result<&'a Value> {
    let rows = inventory["sandboxes"].as_array().context(INVALID)?;
    let qualified = selector.strip_prefix(&format!("kube:{cluster}:"));
    if selector.contains(':') {
        checked_id(qualified.context("qualified ID does not match --cluster")?)?;
    }
    // Treat a full ID as immutable, even if a different sandbox has since
    // been given that ID as its name. Never retarget a stale selector.
    let mut matches = rows.iter().filter(|row| {
        row["id"] == qualified.unwrap_or(selector)
            || (!valid_id(selector) && row["name"] == selector)
    });
    let row = matches
        .next()
        .context("no matching sandbox in the selected cluster")?;
    ensure!(
        matches.next().is_none(),
        "ambiguous sandbox selector. Use the qualified ID from sbx ls --all"
    );
    checked_id(field(row, "id")?)?;
    Ok(row)
}

fn pending(inventory: &Value, id: &str, actions: &[&str]) -> Result<Value> {
    let mut operations = inventory["operations"]
        .as_array()
        .context(INVALID)?
        .iter()
        .filter(|op| {
            op["sandboxId"] == id
                && op["action"]
                    .as_str()
                    .is_some_and(|action| actions.contains(&action))
                && matches!(op["state"].as_str(), Some("queued" | "running"))
        });
    let op = operations
        .next()
        .context("no matching active operation. Check the cluster operation history")?;
    ensure!(operations.next().is_none(), INVALID);
    Ok(op.clone())
}

fn inspect(cluster: &str, inventory: &Value, row: &Value, json: bool) -> Result<(String, i32)> {
    let item = crate::list::cluster_row(cluster, inventory, row)?;
    if json {
        return Ok((format!("{}\n", safe(&item.to_string(), false)), 0));
    }
    let mut text = String::new();
    let mut fields = vec!["qualifiedId", "name", "state", "template", "policy"];
    if item.get("saveMode").is_some() {
        fields.push("saveMode");
    }
    fields.extend(["retention", "createdAtUnix"]);
    table(&mut text, &[item], &fields)?;
    Ok((text, 0))
}

enum Transition {
    Ready,
    Submit(Command),
    Wait(&'static [&'static str]),
}

impl Standard {
    // Only explicit lifecycle commands mutate an existing sandbox. Shell and
    // exec may join a boot or resume already in progress, pinned to its ID.
    fn transition(&self, state: &str, target: Target) -> Result<(&'static str, Transition)> {
        use Transition::{Ready, Submit, Wait};
        let needs_guest = matches!(self, Self::Start(_) | Self::Exec { .. } | Self::Shell(_));
        Ok(match (self, state) {
            (_, "running") if needs_guest => ("running", Ready),
            (_, "creating") if needs_guest => ("running", Wait(&["create"])),
            (_, "starting") if needs_guest => ("running", Wait(&["start"])),
            (_, "resuming") if needs_guest || matches!(self, Self::Resume(_)) => {
                ("running", Wait(&["resume", "start"]))
            }
            (Self::Start(_), "stopped") => ("running", Submit(Command::Start(target))),
            (Self::Start(_) | Self::Resume(_), "saved") => {
                ("running", Submit(Command::Resume(target)))
            }
            (Self::Save(_), "running") => ("saved", Submit(Command::Save(target))),
            (Self::Save(_), "saving") => ("saved", Wait(&["save"])),
            (Self::Stop(_), "running" | "failed") => ("stopped", Submit(Command::Stop(target))),
            (Self::Stop(_), "stopping") => ("stopped", Wait(&["stop"])),
            (Self::Remove(_), "stopped") => ("retained", Submit(Command::Remove(target))),
            (Self::Remove(_), "removing") => ("retained", Wait(&["remove"])),
            _ => anyhow::bail!(
                "cannot perform this command while the sandbox is {}",
                safe(state, false)
            ),
        })
    }

    pub async fn run(self, cluster: String, backend: &Backend) -> Result<i32> {
        let (output, code) = self
            .execute(
                &cluster,
                async |name, body| backend.invoke(name, body).await,
                POLL_INTERVAL,
                terminal::interactive(),
                async |name, id, agent| backend.open(name, id, agent).await,
            )
            .await?;
        write_output(&output, code)
    }

    pub(super) async fn execute(
        self,
        cluster: &str,
        mut call: impl AsyncFnMut(&str, Value) -> Result<Value, ApiError>,
        interval: Duration,
        interactive: bool,
        attach: impl AsyncFnOnce(&str, &str, Option<&str>) -> Result<i32>,
    ) -> Result<(String, i32)> {
        check_cluster(cluster)?;
        let json = matches!(self, Self::Create { json: true, .. });
        let args = |command| KubeArgs {
            cluster: Some(cluster.to_owned()),
            json,
            command,
        };
        let options = Mutation {
            wait: true,
            request_id: None,
        };
        let (name, id, state, argv) = if let Self::Create {
            name,
            template,
            command,
            ..
        } = self
        {
            // Run creates a new allocation. A name conflict must never cause a
            // command to execute in a pre-existing workspace.
            if !command.is_empty() {
                // Check the broker's exec limits before allocating a workspace.
                ensure!(
                    !command[0].is_empty()
                        && command.len() <= 256
                        && !command.iter().any(|arg| arg.contains('\0'))
                        && serde_json::to_vec(&command)?.len() <= 8192,
                    "expected a nonempty command with at most 256 arguments and 8192 encoded bytes"
                );
            }
            let create = args(Command::Create {
                name: name.clone(),
                template: template.clone(),
                options,
            });
            let op = submit(&create, &mut call, interval).await?;
            ensure!(op["action"] == "create", INVALID);
            if op["state"] == "failed" || (json && command.is_empty()) {
                return render(&create, &op);
            }
            if interactive && command.is_empty() {
                let agent = template
                    .as_deref()
                    .filter(|t| matches!(*t, "claude" | "codex" | "gemini"));
                let code = attach(cluster, field(&op, "sandboxId")?, agent).await?;
                return Ok((String::new(), code));
            }
            (
                name,
                field(&op, "sandboxId")?.to_owned(),
                "running",
                command,
            )
        } else {
            let selector = match &self {
                Self::Start(s)
                | Self::Save(s)
                | Self::Resume(s)
                | Self::Stop(s)
                | Self::Remove(s)
                | Self::Shell(s)
                | Self::Exec { sandbox: s, .. }
                | Self::Inspect { sandbox: s, .. } => s,
                Self::Create { .. } => unreachable!(),
            };
            let inventory = call(cluster, json!({"action":"list"}))
                .await
                .map_err(api_error)?;
            let row = resolve(&inventory, cluster, selector)?;
            let id = field(row, "id")?.to_owned();
            let name = field(row, "name")?.to_owned();
            let current = field(row, "state")?;
            if let Self::Inspect { json, .. } = self {
                return inspect(cluster, &inventory, row, json);
            }
            let target = Target {
                id: id.clone(),
                options,
            };
            let (expected, transition) = self.transition(current, target)?;
            let op = match transition {
                Transition::Ready => None,
                Transition::Submit(command) => {
                    Some(submit(&args(command), &mut call, interval).await?)
                }
                Transition::Wait(actions) => {
                    let op = pending(&inventory, &id, actions)?;
                    Some(wait_for_operation(cluster, op, &mut call, interval).await?)
                }
            };
            if let Some(op) = op {
                ensure!(op["sandboxId"] == id, INVALID);
                if op["state"] == "failed" {
                    return render(
                        &args(Command::Operation {
                            id: field(&op, "id")?.to_owned(),
                        }),
                        &op,
                    );
                }
            }
            let argv = match self {
                Self::Exec { command, .. } => command,
                Self::Shell(_) => return Ok((String::new(), attach(cluster, &id, None).await?)),
                _ => Vec::new(),
            };
            (name, id, expected, argv)
        };

        if !argv.is_empty() {
            let exec = args(Command::Exec { id, argv });
            let data = submit(&exec, call, interval).await?;
            return render(&exec, &data);
        }
        Ok((
            format!("{} {state} (kube:{cluster}:{id})\n", safe(&name, false)),
            0,
        ))
    }
}
