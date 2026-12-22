//! Cross-target CLI inventory. The daemon-only list keeps its protobuf output.
use std::path::Path;

use anyhow::{Context, Result, ensure};
use futures::{StreamExt, stream};
use sbx_proto::v1::{ListRequest, State};
use sbx_web::{Principal, kubernetes};
use serde_json::{Value, json};

use crate::{inventory, kube, registry::Registry};

type ClusterReports = Vec<(String, Result<Vec<Value>>)>;

#[derive(Debug, clap::Args)]
pub struct ListArgs {
    /// Show qualified IDs. In local mode, include registered SSH hosts and local cluster profiles.
    /// For lifecycle commands, shell, exec and inspect, pair a qualified ID with its matching
    /// --host or --cluster. Local IDs need no target flag.
    #[arg(long)]
    pub all: bool,
    /// Match names, IDs, templates, policies and states, plus Kubernetes save modes
    /// or daemon workspaces and ports.
    #[arg(long, default_value = "")]
    search: String,
    /// Match a lifecycle state.
    #[arg(long, value_parser = [
        "created", "starting", "running", "stopping", "stopped", "error",
        "creating", "removing", "retained", "restoring", "failed", "saving", "saved", "resuming",
    ])]
    state: Option<String>,
    /// Exact agent template or image reference.
    #[arg(long, default_value = "")]
    template: String,
    /// Exact policy name. Kubernetes uses the guest's effective policy.
    #[arg(long, default_value = "")]
    policy: String,
    /// Print a JSON array. With --all, each row includes target and qualifiedId.
    #[arg(long, conflicts_with = "quiet")]
    pub json: bool,
    /// IDs only. With --all, include target and SSH registration generation.
    #[arg(short, long)]
    pub quiet: bool,
}

const INVALID: &str = "invalid sandbox inventory";

fn daemon_id(id: &str) -> bool {
    id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A copied ID can constrain an explicit target, never select a remote host.
/// Carry the registration generation through to the existing SSH checks.
pub fn daemon_selector(
    selector: &str,
    host: Option<&str>,
    generation: &mut Option<String>,
) -> Result<Option<String>> {
    if !selector.contains(':') {
        return Ok(None);
    }
    let parts = selector.split(':').collect::<Vec<_>>();
    match parts.as_slice() {
        ["local", id] if daemon_id(id) => {
            ensure!(host.is_none(), "local ID cannot be combined with --host");
            Ok(Some((*id).into()))
        }
        ["ssh", name, pin, id] if daemon_id(id) => {
            ensure!(
                host == Some(*name),
                "select the matching SSH host with --host NAME"
            );
            ensure!(
                pin.len() == 32
                    && pin.bytes().all(|b| b.is_ascii_hexdigit())
                    && generation.as_deref().is_none_or(|g| g == *pin),
                "invalid or conflicting host generation"
            );
            *generation = Some((*pin).into());
            Ok(Some((*id).into()))
        }
        ["kube", ..] => anyhow::bail!("select the matching Kubernetes cluster with --cluster NAME"),
        _ => anyhow::bail!("invalid qualified sandbox ID"),
    }
}

pub(crate) fn cluster_row(cluster: &str, inventory: &Value, row: &Value) -> Result<Value> {
    let id = row["id"].as_str().context(INVALID)?;
    let mut item = json!({
        "target": format!("kube:{cluster}"), "qualifiedId": format!("kube:{cluster}:{id}"),
        "id":id, "name":row["name"], "state":row["state"],
        "createdAtUnix":row["createdAt"].as_u64().context(INVALID)?.to_string(),
        "template":row["template"].as_str().or_else(|| inventory["template"].as_str()).context(INVALID)?,
        "policy":row.get("policy").unwrap_or(&inventory["policy"]), "retention":inventory["retention"],
    });
    // Older servers do not advertise save support. Never infer a guest's
    // save mode from the default for new allocations.
    if let Some(mode) = row.get("saveMode") {
        item["saveMode"] = mode.clone();
    }
    Ok(item)
}

impl ListArgs {
    pub fn daemon_request(&self) -> Result<ListRequest> {
        let state = match &self.state {
            Some(name) => State::from_str_name(&format!("STATE_{}", name.to_ascii_uppercase())),
            None => Some(State::Unspecified),
        };
        ensure!(
            self.all || state.is_some(),
            "this state requires --all or --cluster"
        );
        Ok(ListRequest {
            search: self.search.clone(),
            state: state.unwrap_or_default() as i32,
            template: self.template.clone(),
            policy: self.policy.clone(),
        })
    }

    fn cluster_rows(&self, cluster: &str, inventory: &Value) -> Result<Vec<Value>> {
        let query = self.search.trim().to_lowercase();
        let mut rows = Vec::new();
        for sandbox in inventory["sandboxes"].as_array().context(INVALID)? {
            let row = cluster_row(cluster, inventory, sandbox)?;
            if self
                .state
                .as_ref()
                .is_some_and(|state| row["state"] != *state)
                || (!self.template.is_empty() && row["template"] != self.template)
                || (!self.policy.is_empty() && row["policy"] != self.policy)
            {
                continue;
            }
            if query.is_empty()
                || ["id", "name", "state", "template", "policy", "saveMode"]
                    .iter()
                    .any(|k| {
                        row[k]
                            .as_str()
                            .is_some_and(|s| s.to_lowercase().contains(&query))
                    })
            {
                rows.push(row);
            }
        }
        Ok(rows)
    }

    fn output(&self, rows: &[Value]) -> Result<String> {
        if self.json {
            return Ok(format!(
                "{}\n",
                kube::safe(&serde_json::to_string(rows)?, false)
            ));
        }
        let key = if self.all { "qualifiedId" } else { "id" };
        let mut text = String::new();
        if self.quiet {
            for row in rows {
                text.push_str(&kube::safe(row[key].as_str().context(INVALID)?, false));
                text.push('\n');
            }
        } else {
            let mut fields = vec![key, "name", "state", "template", "policy"];
            if rows.iter().any(|row| row.get("saveMode").is_some()) {
                fields.push("saveMode");
            }
            kube::table(&mut text, rows, &fields)?;
        }
        Ok(text)
    }

    pub async fn cluster(&self, cluster: &str, backend: &kube::Backend) -> Result<i32> {
        ensure!(
            !self.all || matches!(backend, kube::Backend::OAuth(_)),
            "--all cannot be combined with --cluster"
        );
        kube::check_cluster(cluster)?;
        let data = backend
            .invoke(cluster, json!({"action":"list"}))
            .await
            .map_err(kube::api_error)?;
        let rows = self.cluster_rows(cluster, &data)?;
        print!("{}", self.output(&rows)?);
        Ok(0)
    }

    async fn hosts(&self, home: Option<&Path>) -> Result<Value> {
        let socket = crate::socket_for(home)?;
        let query = self.daemon_request()?;
        if let Ok(registry) = Registry::new(home)
            && let Ok(data) = inventory::collect_matching(&registry, &socket, query.clone()).await
        {
            return Ok(data);
        }
        // A damaged SSH registry should not hide the local daemon.
        eprintln!("sbx: cannot read SSH registry");
        Ok(json!({"hosts":[inventory::local_report(&socket, query).await]}))
    }

    fn host_rows(&self, host: &Value) -> Result<Vec<Value>> {
        let name = host["name"].as_str().context(INVALID)?;
        let (target, prefix) = if name == "local" {
            ("local".to_owned(), "local".to_owned())
        } else {
            let generation = host["generation"].as_str().context(INVALID)?;
            (format!("ssh:{name}"), format!("ssh:{name}:{generation}"))
        };
        let mut rows = Vec::new();
        for sandbox in host["sandboxes"].as_array().context(INVALID)? {
            let mut row = sandbox.clone();
            let id = row["id"].as_str().context(INVALID)?;
            ensure!(daemon_id(id), INVALID);
            let state = row["state"]
                .as_str()
                .context(INVALID)?
                .trim_start_matches("STATE_")
                .to_ascii_lowercase();
            if self.state.as_ref().is_some_and(|filter| *filter != state) {
                continue;
            }
            row["qualifiedId"] = json!(format!("{prefix}:{id}"));
            row["target"] = json!(target);
            row["generation"] = host["generation"].clone();
            row["state"] = json!(state);
            rows.push(row);
        }
        Ok(rows)
    }

    async fn clusters(&self) -> Result<ClusterReports> {
        let data = kubernetes::clusters(&Principal::local())
            .await
            .map_err(kube::api_error)?;
        let clusters = data["clusters"].as_array().context(INVALID)?;
        Ok(stream::iter(clusters)
            .map(|item| async {
                let name = item["name"].as_str().unwrap_or_default();
                let rows = kube::Backend::Local
                    .invoke(name, json!({"action":"list"}))
                    .await
                    .map_err(kube::api_error)
                    .and_then(|data| self.cluster_rows(name, &data));
                (format!("kube:{name}"), rows)
            })
            .buffered(4)
            .collect()
            .await)
    }

    pub async fn unified(&self, home: Option<&Path>) -> Result<i32> {
        let (hosts, clusters) = tokio::join!(self.hosts(home), self.clusters());
        let (text, code) = self.combine(hosts, clusters)?;
        print!("{text}");
        Ok(code)
    }

    fn combine(
        &self,
        hosts: Result<Value>,
        clusters: Result<ClusterReports>,
    ) -> Result<(String, i32)> {
        let mut rows = Vec::new();
        let mut reporting = false;
        match hosts {
            Ok(data) => {
                for host in data["hosts"].as_array().context(INVALID)? {
                    let name = host["name"].as_str().context(INVALID)?;
                    if let Some(error) = host["error"].as_str() {
                        eprintln!("sbx: {name}: {}", kube::safe(error, false));
                    } else if let Ok(batch) = self.host_rows(host) {
                        reporting = true;
                        rows.extend(batch);
                    } else {
                        eprintln!("sbx: {name}: {INVALID}");
                    }
                }
            }
            Err(_) => eprintln!("sbx: cannot load local and SSH inventory"),
        }
        match clusters {
            Ok(items) => {
                for (target, result) in items {
                    match result {
                        Ok(batch) => {
                            reporting = true;
                            rows.extend(batch);
                        }
                        Err(error) => eprintln!("sbx: {target}: {error}"),
                    }
                }
            }
            Err(error) => eprintln!("sbx: Kubernetes discovery failed: {error}"),
        }
        Ok((self.output(&rows)?, i32::from(!reporting)))
    }
}

#[cfg(test)]
mod tests;
