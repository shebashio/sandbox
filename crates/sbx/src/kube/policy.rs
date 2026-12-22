//! Kubernetes uses the standard Policies RPCs with a required sandbox ID.
//! Resolve a name once, then send exactly one request, including for edits.
use anyhow::{Context, Result, bail, ensure};
use sbx_policy::Destination;
use sbx_proto::v1::{
    AddRulesRequest, AddRulesResponse, Decision, GetPolicyRequest, Policy, PolicyRule,
    RemoveRulesRequest, RemoveRulesResponse, remove_rules_request::By,
};
use sbx_web::Principal;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;

use super::{
    Backend, INVALID, api_error, check_cluster, checked_id, field, standard, valid_id, valid_name,
    write_output,
};
use crate::policy::{self, PolicyCmd};

const HOST: &str = "Kubernetes requires one exact public HTTPS host, e.g. example.com";

fn host(resource: &str) -> Result<&str> {
    // Inherited rules include the port. Overrides always use the bare host.
    let name = resource.strip_suffix(":443").unwrap_or(resource);
    ensure!(
        name.len() <= 128
            && name.contains('.')
            && !name.contains('_')
            && matches!(Destination::parse(name), Ok(Destination::Host(h)) if h == name),
        HOST
    );
    Ok(name)
}

impl Backend {
    async fn policy_target(
        &self,
        cluster: &str,
        selector: Option<&str>,
    ) -> Result<(String, String)> {
        let selector = selector
            .filter(|s| !s.is_empty())
            .context("Kubernetes policy ls requires SANDBOX and changes require --sandbox NAME")?;
        let inventory = self
            .invoke(cluster, json!({"action":"list"}))
            .await
            .map_err(api_error)?;
        let row = standard::resolve(&inventory, cluster, selector)?;
        let name = field(row, "name")?;
        ensure!(valid_name(name), INVALID);
        Ok((field(row, "id")?.to_owned(), name.to_owned()))
    }

    async fn policy_rpc<R: DeserializeOwned>(
        &self,
        cluster: &str,
        method: &str,
        request: impl Serialize,
        replace_id: Option<&str>,
    ) -> Result<R> {
        let body = serde_json::to_value(request)?;
        let value = match self {
            Self::Local => {
                sbx_web::kubernetes::policy(&Principal::local(), cluster, method, body, replace_id)
                    .await
            }
            Self::OAuth(session) => session.policy(cluster, method, body, replace_id).await,
        }
        .map_err(|err| {
            if method != "Get" && err.status.is_server_error() {
                return anyhow::anyhow!("Could not confirm the policy change. Check the gateway and run `sbx policy ls SANDBOX` before retrying.");
            }
            api_error(err)
        })?;
        ensure!(method != "Get" || value["rules"].is_array(), INVALID);
        serde_json::from_value(value).map_err(|_| anyhow::anyhow!(INVALID))
    }
}

fn is_override(rule: &PolicyRule, id: &str, name: &str) -> bool {
    valid_id(&rule.id)
        && rule.origin == "added"
        && rule.policy.is_empty()
        && rule.sandbox_id == id
        && rule.sandbox_name == name
        && matches!(rule.decision(), Decision::Allow | Decision::Deny)
        && host(&rule.resource).is_ok_and(|h| h == rule.resource)
}

fn list(p: &Policy, id: &str, name: &str, json: bool) -> Result<String> {
    ensure!(
        p.builtin
            && matches!(p.name.as_str(), "agent-https" | "deny-all")
            && p.from.is_empty()
            && p.default.is_empty(),
        INVALID
    );
    let mut overrides = std::collections::HashSet::new();
    for rule in &p.rules {
        if is_override(rule, id, name) {
            ensure!(overrides.insert(rule.resource.as_str()), INVALID);
        } else {
            ensure!(
                valid_id(&rule.id)
                    && rule.origin == "default"
                    && rule.sandbox_id.is_empty()
                    && rule.sandbox_name.is_empty()
                    && rule.policy == p.name
                    && p.name == "agent-https"
                    && rule.decision() == Decision::Allow
                    && rule.resource.ends_with(":443")
                    && host(&rule.resource).is_ok(),
                INVALID
            );
        }
    }
    if json {
        return Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&policy::json(p))?
        ));
    }
    Ok(policy::rules_table(p, 32, |rule| {
        if rule.origin == "added" {
            " (HTTPS only)"
        } else if rule
            .resource
            .strip_suffix(":443")
            .is_some_and(|h| overrides.contains(h))
        {
            " (overridden)"
        } else {
            " (read-only)"
        }
    }))
}

impl PolicyCmd {
    pub async fn cluster(&self, cluster: &str, backend: &Backend) -> Result<i32> {
        write_output(&self.cluster_output(cluster, backend).await?, 0)
    }

    pub(super) async fn cluster_output(&self, cluster: &str, backend: &Backend) -> Result<String> {
        check_cluster(cluster)?;
        match self {
            Self::Ls { sandbox, json } => {
                let (id, name) = backend.policy_target(cluster, sandbox.as_deref()).await?;
                let request = GetPolicyRequest {
                    sandbox: id.clone(),
                    ..Default::default()
                };
                let p = backend.policy_rpc(cluster, "Get", request, None).await?;
                list(&p, &id, &name, *json)
            }
            Self::Allow {
                sandbox,
                policy,
                resources,
                replace_id,
                ..
            }
            | Self::Deny {
                sandbox,
                policy,
                resources,
                replace_id,
                ..
            } => {
                ensure!(policy.is_none(), "Kubernetes does not support --policy");
                let [resource] = resources.as_slice() else {
                    bail!(HOST)
                };
                let host = host(resource)?;
                let replace = replace_id.as_deref().map(checked_id).transpose()?;
                let decision = if matches!(self, Self::Allow { .. }) {
                    Decision::Allow
                } else {
                    Decision::Deny
                };
                let (id, name) = backend.policy_target(cluster, sandbox.as_deref()).await?;
                let request = AddRulesRequest {
                    sandbox: id.clone(),
                    decision: decision.into(),
                    resources: vec![host.to_owned()],
                    ..Default::default()
                };
                let response: AddRulesResponse = backend
                    .policy_rpc(cluster, "AddRules", request, replace)
                    .await?;
                let [rule] = response.rules.as_slice() else {
                    bail!(INVALID)
                };
                ensure!(
                    is_override(rule, &id, &name)
                        && rule.decision() == decision
                        && rule.resource == host,
                    INVALID
                );
                Ok(format!("{}\n", policy::describe(rule)))
            }
            Self::Rm {
                sandbox,
                policy,
                resource,
                id,
                ..
            } => {
                ensure!(policy.is_none(), "Kubernetes does not support --policy");
                let by = match (id, resource) {
                    (Some(id), None) => By::Id(checked_id(id)?.to_owned()),
                    (None, Some(resource)) => By::Resource(host(resource)?.to_owned()),
                    _ => bail!("give --id or --resource"),
                };
                let (id, name) = backend.policy_target(cluster, sandbox.as_deref()).await?;
                let request = RemoveRulesRequest {
                    sandbox: id.clone(),
                    by: Some(by.clone()),
                    ..Default::default()
                };
                let response: RemoveRulesResponse = backend
                    .policy_rpc(cluster, "RemoveRules", request, None)
                    .await?;
                let [rule] = response.removed.as_slice() else {
                    bail!(INVALID)
                };
                ensure!(
                    is_override(rule, &id, &name)
                        && match by {
                            By::Id(expected) => rule.id == expected,
                            By::Resource(expected) => rule.resource == expected,
                        },
                    INVALID
                );
                Ok(format!("removed {}\n", policy::describe(rule)))
            }
            _ => bail!("Kubernetes policy supports ls, allow, deny and rm for one sandbox"),
        }
    }
}
