//! Read-only inventory shared by the local controller and `sbx host sandboxes`.
use std::{path::Path, time::Duration};

use anyhow::{Result, anyhow};
use futures::{StreamExt, stream};
use sbx_proto::v1::{ListRequest, Sandbox};
use serde_json::{Value, json};
use tokio::{sync::Semaphore, task::spawn_blocking, time::timeout};

use crate::{
    registry::{Host, Registry, Target},
    tunnel,
};

const FANOUT: usize = 8;
const HOST_TIMEOUT: Duration = Duration::from_secs(15);
// Multiple browser tabs must not multiply the number of concurrent SSH processes.
static SSH_SLOTS: Semaphore = Semaphore::const_new(FANOUT);
const STALE: &str = "Host registration changed or unavailable. Check Hosts and refresh.";
const TIMED_OUT: &str = "Host timed out. Check the connection and refresh.";
type Rows = Result<Vec<Value>, String>;

// Allowlist fields. In particular, never forward daemon errors, mount paths,
// port diagnostics, or the contents of a remote connection profile.
fn summary(s: Sandbox) -> Value {
    json!({
        "id": s.id,
        "name": s.name,
        "state": s.state().as_str_name(),
        "template": s.template,
        "policy": s.policy,
        "cpus": s.cpus,
        "memoryMib": s.memory_mib.to_string(),
        "createdAtUnix": s.created_at_unix.to_string(),
    })
}

async fn list(socket: &Path, request: ListRequest) -> Rows {
    let mut client = crate::connect(socket)
        .await
        .map_err(|_| "Cannot reach sbxd. Check that the daemon is running.")?;
    let response = client
        .sandboxes
        .filtered_list(request)
        .await
        .map_err(|_| "Cannot list sandboxes. Check the daemon and refresh.")?;
    Ok(response
        .into_inner()
        .sandboxes
        .into_iter()
        .map(summary)
        .collect())
}

// Registry reads take a blocking file lock. Keep them off the async workers
// and never hold a lock while waiting on SSH or the daemon.
async fn registrations(registry: &Registry) -> Result<Vec<Host>> {
    let registry = registry.clone();
    match timeout(HOST_TIMEOUT, spawn_blocking(move || registry.list())).await {
        Ok(Ok(Ok(hosts))) => Ok(hosts),
        _ => Err(anyhow!("Cannot read fleet registry")),
    }
}

async fn resolve(registry: &Registry, host: &Host) -> Result<Target, &'static str> {
    let registry = registry.clone();
    let name = host.name.clone();
    match spawn_blocking(move || registry.resolve(&name)).await {
        Ok(Ok(target)) if target.host.generation == host.generation => Ok(target),
        _ => Err(STALE),
    }
}

async fn remote(registry: &Registry, host: &Host, request: ListRequest) -> Rows {
    let _permit = SSH_SLOTS.acquire().await.map_err(|_| TIMED_OUT)?;
    let target = resolve(registry, host).await?;
    let session = tunnel::open(&target).await.map_err(
        |_| "Cannot open SSH connection. Check the approved profile with sbx host probe.",
    )?;
    // The alias could have been removed and reused during authentication.
    resolve(registry, host).await?;
    list(session.socket(), request).await
}

fn report(name: &str, generation: Option<&str>, rows: Rows) -> Value {
    let (sandboxes, error) = match rows {
        Ok(rows) => (rows, None),
        Err(error) => (Vec::new(), Some(error)),
    };
    json!({ "name": name, "generation": generation, "error": error, "sandboxes": sandboxes })
}

fn remote_report(host: &Host, current: &[Host], rows: Rows) -> Value {
    // Recheck even the fastest hosts after the slowest RPC finishes.
    let valid = current
        .iter()
        .any(|h| h.name == host.name && h.generation == host.generation);
    report(
        &host.name,
        Some(&host.generation),
        if valid { rows } else { Err(STALE.into()) },
    )
}

/// Local first, then registered aliases in name order, including failed and empty hosts.
pub async fn collect(registry: &Registry, local_socket: &Path) -> Result<Value> {
    collect_matching(registry, local_socket, ListRequest::default()).await
}

pub(crate) async fn local_report(socket: &Path, request: ListRequest) -> Value {
    let rows = timeout(HOST_TIMEOUT, list(socket, request))
        .await
        .unwrap_or_else(|_| Err(TIMED_OUT.into()));
    report("local", None, rows)
}

/// Apply daemon filters before dropping private fields from fleet summaries.
pub(crate) async fn collect_matching(
    registry: &Registry,
    local_socket: &Path,
    request: ListRequest,
) -> Result<Value> {
    let hosts = registrations(registry).await?;
    let remotes = stream::iter(hosts)
        .map(|host| {
            let query = request.clone();
            async move {
                let rows = timeout(HOST_TIMEOUT, remote(registry, &host, query))
                    .await
                    .unwrap_or_else(|_| Err(TIMED_OUT.into()));
                (host, rows)
            }
        })
        .buffer_unordered(FANOUT)
        .collect::<Vec<_>>();
    let (local, mut results) = tokio::join!(local_report(local_socket, request.clone()), remotes);
    let mut reports = vec![local];
    if !results.is_empty() {
        let current = registrations(registry).await.unwrap_or_default();
        results.sort_unstable_by(|(a, _), (b, _)| a.name.cmp(&b.name));
        reports.extend(
            results
                .into_iter()
                .map(|(host, rows)| remote_report(&host, &current, rows)),
        );
    }
    let mut data = json!({});
    data["hosts"] = Value::Array(reports);
    Ok(data)
}

fn cell(value: &Value) -> String {
    value
        .as_str()
        .unwrap_or_default()
        .replace(char::is_control, " ")
}

/// Keep the tabular output machine-readable and diagnostics on stderr.
pub fn print_table(data: &Value) {
    println!("HOST\tID\tNAME\tSTATE\tTEMPLATE\tPOLICY");
    for host in data["hosts"].as_array().into_iter().flatten() {
        let name = cell(&host["name"]);
        if !host["error"].is_null() {
            eprintln!("{name}: {}", cell(&host["error"]));
        }
        for row in host["sandboxes"].as_array().into_iter().flatten() {
            println!(
                "{name}\t{}\t{}\t{}\t{}\t{}",
                cell(&row["id"]),
                cell(&row["name"]),
                cell(&row["state"])
                    .trim_start_matches("STATE_")
                    .to_ascii_lowercase(),
                cell(&row["template"]),
                cell(&row["policy"]),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbx_proto::v1::State;

    #[test]
    fn only_inventory_fields_cross_the_boundary() {
        let row = summary(Sandbox {
            id: "012345abcdef".into(),
            name: "work".into(),
            state: State::Running.into(),
            template: "base".into(),
            cpus: 2,
            memory_mib: 2048,
            created_at_unix: 123,
            workspace: "/private/path".into(),
            error: "private error".into(),
            ..Default::default()
        });
        assert_eq!(
            row,
            json!({
                "id":"012345abcdef", "name":"work", "state":"STATE_RUNNING",
                "template":"base", "policy":"", "cpus":2, "memoryMib":"2048", "createdAtUnix":"123"
            })
        );
        assert_eq!(cell(&json!("x\t\n\u{1b}[2J")), "x   [2J");
    }

    #[test]
    fn removed_or_reassigned_alias_discards_results_without_retargeting() {
        let old = Host {
            name: "lab".into(),
            generation: "a".repeat(32),
            profile: "private".into(),
        };
        let new = Host {
            generation: "b".repeat(32),
            ..old.clone()
        };
        let rows = || Ok(vec![json!({"id":"012345abcdef"})]);
        let ok = remote_report(&old, std::slice::from_ref(&old), rows());
        assert!(ok["error"].is_null());
        assert_eq!(ok["sandboxes"][0]["id"], "012345abcdef");
        for current in [vec![], vec![new]] {
            let stale = remote_report(&old, &current, rows());
            assert_eq!(
                stale,
                json!({
                    "name":"lab", "generation":old.generation, "error":STALE, "sandboxes":[]
                })
            );
        }
    }

    #[tokio::test]
    async fn offline_local_is_a_host_failure_without_socket_details() -> Result<()> {
        let home = tunnel::private_dir()?;
        let registry = Registry::new(Some(home.path()))?;
        let data = collect(&registry, &home.path().join("private.sock")).await?;
        let local = &data["hosts"][0];
        assert_eq!(local["name"], "local");
        assert!(local["generation"].is_null());
        assert!(local["error"].is_string());
        assert_eq!(local["sandboxes"], json!([]));
        assert!(!data.to_string().contains("private"));
        Ok(())
    }

    #[tokio::test]
    async fn keeps_failed_registrations_in_order_across_batches() -> Result<()> {
        use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};

        let home = tunnel::private_dir()?;
        let registry = Registry::new(Some(home.path()))?;
        // A legacy approval has no endpoint pin. Resolution must fail before
        // starting SSH, even when there are more hosts than available slots.
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(home.path().join("fleet/registry.json"))?;
        serde_json::to_writer(
            file,
            &json!({
                "profiles":[{"name":"private", "destination":"private", "socket":"/private/s.sock"}],
                "hosts":[]
            }),
        )?;
        for i in (0..=FANOUT).rev() {
            registry.register(&format!("lab-{i:03}"), "private")?;
        }
        let socket = home.path().join("missing.sock");
        let data = tokio::spawn(async move { collect(&registry, &socket).await }).await??;
        let hosts = data["hosts"]
            .as_array()
            .ok_or_else(|| anyhow!("missing hosts"))?;
        assert_eq!(hosts.len(), FANOUT + 2);
        assert_eq!(hosts[0]["name"], "local");
        for (i, host) in hosts[1..].iter().enumerate() {
            assert_eq!(host["name"], format!("lab-{i:03}"));
            assert_eq!(host["error"], STALE);
            assert_eq!(host["sandboxes"], json!([]));
        }
        assert!(!data.to_string().contains("private"));
        Ok(())
    }
}
