//! Cluster-scoped Policies RPCs. The public Kubernetes action endpoint never
//! accepts these private broker actions.
use std::{collections::HashSet, sync::Arc};

use axum::{
    Extension, Json,
    extract::{RawQuery, State},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use sbx_proto::v1::{AddRulesResponse, Decision, PolicyRule, RemoveRulesResponse};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{authorize, check_http, network, profiles, transport, wire};
use crate::{ApiError, AppState, Call, Params, Principal, rpc};

const GET: Call = Call {
    service: "Kubernetes",
    method: "getPolicy",
    mutates: false,
};
const ADD_RULES: Call = Call {
    service: "Kubernetes",
    method: "addRules",
    mutates: true,
};
const REMOVE_RULES: Call = Call {
    service: "Kubernetes",
    method: "removeRules",
    mutates: true,
};

// Match network_rules.valid_host. Only the broker checks public resolution.
fn rule_host(name: &str) -> bool {
    const RESERVED: &[&str] = &[
        "arpa",
        "internal",
        "invalid",
        "localhost",
        "local",
        "lan",
        "onion",
        "home",
        "corp",
        "test",
        "example",
        "svc",
        "private",
        "cluster",
        "alt",
    ];
    let Some((_, suffix)) = name.rsplit_once('.') else {
        return false;
    };
    name.len() <= 128
        && !suffix.bytes().all(|b| b.is_ascii_digit())
        && !suffix.strip_prefix("0x").is_some_and(|digits| {
            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit())
        })
        && !RESERVED.contains(&suffix)
        && name.split('.').all(|label| {
            label != "metadata"
                && (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

// Deserialize the original JSON bytes, including duplicate field checks. These
// are narrower than the daemon types, which accept names, policies and batches.
#[derive(Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
enum Body {
    Get {
        sandbox: String,
    },
    Add {
        sandbox: String,
        decision: String,
        resources: [String; 1],
    },
    RemoveId {
        sandbox: String,
        id: String,
    },
    RemoveHost {
        sandbox: String,
        resource: String,
    },
}

struct Request<'a> {
    call: Call,
    body: Body,
    replace_id: Option<&'a str>,
}

impl<'a> Request<'a> {
    fn parse(method: &str, bytes: &[u8], replace_id: Option<&'a str>) -> Result<Self, ApiError> {
        let bad = || ApiError::bad_request("Invalid Kubernetes sandbox policy request");
        if bytes.len() > wire::MAX_REQUEST
            || !bytes.trim_ascii_start().starts_with(b"{")
            || replace_id.is_some_and(|id| method != "AddRules" || !wire::valid_id(id))
        {
            return Err(bad());
        }
        let body = serde_json::from_slice(bytes).map_err(|_| bad())?;
        let call = match (method, &body) {
            ("Get", Body::Get { sandbox }) if wire::valid_id(sandbox) => GET,
            (
                "AddRules",
                Body::Add {
                    sandbox,
                    decision,
                    resources,
                },
            ) if wire::valid_id(sandbox)
                && matches!(decision.as_str(), "DECISION_ALLOW" | "DECISION_DENY")
                && rule_host(&resources[0]) =>
            {
                ADD_RULES
            }
            ("RemoveRules", Body::RemoveId { sandbox, id })
                if wire::valid_id(sandbox) && wire::valid_id(id) =>
            {
                REMOVE_RULES
            }
            ("RemoveRules", Body::RemoveHost { sandbox, resource })
                if wire::valid_id(sandbox) && rule_host(resource) =>
            {
                REMOVE_RULES
            }
            _ => return Err(bad()),
        };
        Ok(Self {
            call,
            body,
            replace_id,
        })
    }

    fn line(&self) -> Result<Vec<u8>, ApiError> {
        let mut body = serde_json::to_value(&self.body).map_err(|_| super::invalid())?;
        body["action"] = self.call.method.into();
        if let Some(id) = self.replace_id {
            body["replaceId"] = id.into();
        }
        let mut line = serde_json::to_vec(&body).map_err(|_| super::invalid())?;
        line.push(b'\n');
        Ok(line)
    }

    fn response(&self, bytes: &[u8]) -> Result<Value, ApiError> {
        match &self.body {
            Body::Get { sandbox } => wire::decode(bytes, |policy: &Snapshot| policy.valid(sandbox)),
            Body::Add {
                sandbox,
                decision,
                resources,
            } => wire::decode(bytes, |reply: &AddRulesResponse| {
                matches!(reply.rules.as_slice(), [rule]
                        if valid_override(rule, sandbox)
                            && rule.decision().as_str_name() == decision
                            && rule.resource == resources[0])
            }),
            Body::RemoveId { sandbox, id } => removed(bytes, sandbox, |rule| rule.id == *id),
            Body::RemoveHost { sandbox, resource } => {
                removed(bytes, sandbox, |rule| rule.resource == *resource)
            }
        }
    }

    async fn send(&self, p: &Principal, cluster: &str) -> Result<Value, ApiError> {
        if !profiles::valid_cluster(cluster) {
            return Err(super::invalid());
        }
        let visible = profiles::load(p).await?;
        let profile = authorize(&visible, cluster, self.call)?;
        let reply = transport::send(profile, self.line()?).await?;
        self.response(&reply)
    }
}

fn valid_override(rule: &PolicyRule, sandbox: &str) -> bool {
    wire::valid_id(&rule.id)
        && rule.sandbox_id == sandbox
        && wire::valid_name(&rule.sandbox_name)
        && rule.origin == "added"
        && rule.policy.is_empty()
        && matches!(rule.decision(), Decision::Allow | Decision::Deny)
        && rule_host(&rule.resource)
}

fn removed(
    bytes: &[u8],
    sandbox: &str,
    target: impl Fn(&PolicyRule) -> bool,
) -> Result<Value, ApiError> {
    wire::decode(
        bytes,
        |reply: &RemoveRulesResponse| matches!(reply.removed.as_slice(), [rule] if valid_override(rule, sandbox) && target(rule)),
    )
}

// Policy's generated JSON encoder omits an empty repeated field. The broker
// must explicitly return rules: [] even for a fresh deny-all sandbox.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    name: String,
    builtin: bool,
    rules: Vec<PolicyRule>,
}

impl Snapshot {
    fn valid(&self, sandbox: &str) -> bool {
        if !self.builtin || !matches!(self.name.as_str(), "agent-https" | "deny-all") {
            return false;
        }
        let mut ids = HashSet::new();
        let mut resources = HashSet::new();
        let mut sandbox_name = None;
        for rule in &self.rules {
            if !ids.insert(&rule.id) || !resources.insert(&rule.resource) {
                return false;
            }
            if rule.origin == "default" {
                if sandbox_name.is_some()
                    || self.name != "agent-https"
                    || rule.policy != self.name
                    || rule.decision() != Decision::Allow
                    || !rule.sandbox_id.is_empty()
                    || !rule.sandbox_name.is_empty()
                    || !wire::valid_id(&rule.id)
                    || !rule.resource.strip_suffix(":443").is_some_and(rule_host)
                {
                    return false;
                }
            } else {
                if !valid_override(rule, sandbox)
                    || sandbox_name.is_some_and(|n| n != &rule.sandbox_name)
                {
                    return false;
                }
                sandbox_name = Some(&rule.sandbox_name);
            }
        }
        true
    }
}

/// Invoke Get, AddRules or RemoveRules through an authenticated CLI profile.
/// Only AddRules can replace an existing sandbox override, in one broker call.
pub async fn policy(
    p: &Principal,
    cluster: &str,
    method: &str,
    body: Value,
    replace_id: Option<&str>,
) -> Result<Value, ApiError> {
    let bytes = serde_json::to_vec(&body).map_err(|_| super::invalid())?;
    Request::parse(method, &bytes, replace_id)?
        .send(p, cluster)
        .await
}

pub(crate) async fn handle<const STANDALONE: bool>(
    State(app): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    Extension(method): Extension<&'static str>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, ApiError> {
    // Require the canonical cluster selector first. Never route replaceId
    // alone or a malformed cluster query to the daemon.
    let (selector, replace_id) = match query.as_deref() {
        Some(q) if let Some((selector, id)) = q.split_once("&replaceId=") => {
            (Some(selector), Some(id))
        }
        q => (q, None),
    };
    let Some(cluster) = network::policy_cluster::<STANDALONE>(selector)? else {
        return network::daemon_policy(&app, &p, method, &body).await;
    };
    check_http(&app, &p, None)?;
    let request = Request::parse(method, &body, replace_id)?;
    let call = request.call;
    let result = async {
        let _hold = app
            .backend
            .prepare(&p, call, &Params::new(), &mut ())
            .await?;
        request.send(&p, cluster).await
    }
    .await;
    rpc::audit(&app, &p, call, cluster, result.as_ref().map(|_| ()));
    Ok(Json(result?).into_response())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use http::StatusCode;
    use serde_json::json;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn change(decision: &str) -> Value {
        json!({"sandbox":ID, "decision":decision, "resources":["example.com"]})
    }

    #[test]
    fn viewer_can_only_read_policy() {
        for role in ["viewer", "operator"] {
            let profile: profiles::Profile = serde_json::from_value(json!({
                "name":"workbench","tenant":"t1","role":role,
                "alias":"lab","sshConfig":"/config"
            }))
            .unwrap();
            let profiles = [profile];
            assert!(authorize(&profiles, "workbench", GET).is_ok());
            for call in [ADD_RULES, REMOVE_RULES] {
                let result = authorize(&profiles, "workbench", call);
                if role == "viewer" {
                    assert!(matches!(result, Err(e) if e.status == StatusCode::FORBIDDEN));
                } else {
                    assert!(result.is_ok());
                }
            }
        }
    }

    const RULE_ID: &str = "fedcba9876543210fedcba9876543210";

    fn inherited() -> Value {
        json!({"id":"a".repeat(32),"origin":"default","policy":"agent-https",
               "decision":"DECISION_ALLOW","resource":"example.com:443"})
    }

    fn added() -> Value {
        json!({"id":RULE_ID,"origin":"added","sandboxId":ID,"sandboxName":"guest",
               "decision":"DECISION_DENY","resource":"example.com"})
    }

    fn reply(result: Value) -> Vec<u8> {
        format!("{}\n", json!({"result":result})).into_bytes()
    }

    #[test]
    fn policy_requests_are_closed_and_private() {
        use sbx_proto::v1::{AddRulesRequest, GetPolicyRequest, RemoveRulesRequest};

        // The local profile CLI sends generated protobuf JSON. The private
        // replacement selector must survive separately from the public body.
        fn round_trip<T: serde::de::DeserializeOwned + Serialize>(body: &Value) -> Value {
            serde_json::to_value(serde_json::from_value::<T>(body.clone()).unwrap()).unwrap()
        }
        for (method, mut body, replace_id, action) in [
            ("Get", json!({"sandbox":ID}), None, "getPolicy"),
            (
                "RemoveRules",
                json!({"sandbox":ID,"id":RULE_ID}),
                None,
                "removeRules",
            ),
            (
                "RemoveRules",
                json!({"sandbox":ID,"resource":"example.com"}),
                None,
                "removeRules",
            ),
            (
                "AddRules",
                change("DECISION_DENY"),
                Some(RULE_ID),
                "addRules",
            ),
        ] {
            let cli = match method {
                "Get" => round_trip::<GetPolicyRequest>(&body),
                "AddRules" => round_trip::<AddRulesRequest>(&body),
                _ => round_trip::<RemoveRulesRequest>(&body),
            };
            assert_eq!(cli, body);
            let request = Request::parse(method, cli.to_string().as_bytes(), replace_id).unwrap();
            body["action"] = json!(action);
            if let Some(id) = replace_id {
                body["replaceId"] = json!(id);
            }
            let line = request.line().unwrap();
            assert_eq!(line.last(), Some(&b'\n'));
            assert_eq!(serde_json::from_slice::<Value>(&line).unwrap(), body);
            assert!(serde_json::from_slice::<wire::Request>(&line).is_err());
            assert!(Request::parse(method, &line, replace_id).is_err());
        }
        for (method, body, replace_id) in [
            ("Get", json!({"sandbox":ID}), Some(RULE_ID)),
            ("Get", json!({"sandbox":"guest"}), None),
            ("Get", json!({"sandbox":ID,"policy":""}), None),
            ("Get", json!({"sandbox":ID,"id":RULE_ID}), None),
            ("Get", json!([ID]), None),
            (
                "RemoveRules",
                json!({"sandbox":ID,"id":RULE_ID}),
                Some(RULE_ID),
            ),
            (
                "RemoveRules",
                json!({"sandbox":ID,"id":RULE_ID,"resource":"example.com"}),
                None,
            ),
            (
                "RemoveRules",
                json!({"sandbox":ID,"id":null,"resource":"example.com"}),
                None,
            ),
            (
                "RemoveRules",
                json!({"sandbox":ID,"id":RULE_ID.to_uppercase()}),
                None,
            ),
            ("RemoveRules", json!({"sandbox":"guest","id":RULE_ID}), None),
            (
                "RemoveRules",
                json!({"sandbox":ID,"resource":"example.com:443"}),
                None,
            ),
            (
                "RemoveRules",
                json!({"sandbox":ID,"resource":"*.example.com"}),
                None,
            ),
            ("RemoveRules", json!({"sandbox":ID}), None),
            ("RemoveRules", json!({"id":RULE_ID}), None),
            ("AddRules", change("DECISION_DENY"), Some("")),
            ("AddRules", change("DECISION_DENY"), Some("bad")),
            (
                "AddRules",
                json!({"sandbox":ID,"replaceId":RULE_ID,"resources":["example.com"],"decision":"DECISION_ALLOW"}),
                None,
            ),
            ("getPolicy", json!({"sandbox":ID}), None),
        ] {
            assert!(
                Request::parse(method, body.to_string().as_bytes(), replace_id).is_err(),
                "{method} {body}"
            );
        }
        let duplicate = format!(r#"{{"sandbox":"{ID}","id":"{ID}","id":"{RULE_ID}"}}"#);
        assert!(Request::parse("RemoveRules", duplicate.as_bytes(), None).is_err());
    }

    #[test]
    fn get_preserves_defaults_and_overrides_including_empty_lists() {
        let req =
            Request::parse("Get", json!({"sandbox":ID}).to_string().as_bytes(), None).unwrap();
        let snapshot = json!({"name":"agent-https","builtin":true,"rules":[inherited(), added()]});
        for policy in [
            snapshot.clone(),
            json!({"name":"deny-all","builtin":true,"rules":[]}),
            json!({"name":"deny-all","builtin":true,"rules":[added()]}),
        ] {
            let result = req.response(&reply(policy.clone())).unwrap();
            assert_eq!(result, policy);
            let _: sbx_proto::v1::Policy = serde_json::from_value(result).unwrap();
        }
        let reject = |bad| {
            assert_eq!(
                req.response(&reply(bad)).unwrap_err().status,
                StatusCode::BAD_GATEWAY
            )
        };
        for (key, v) in [
            ("name", json!("shared")),
            ("name", json!("deny-all")),
            ("builtin", json!(false)),
            ("from", json!("")),
            ("default", json!("agent-https")),
            ("rules", json!([added(), inherited()])),
            ("rules", json!([added(), added()])),
        ] {
            let mut bad = snapshot.clone();
            bad[key] = v;
            reject(bad);
        }
        for (index, key, v) in [
            (0, "decision", json!("DECISION_DENY")),
            (0, "policy", json!("deny-all")),
            (0, "sandboxId", json!(ID)),
            (0, "resource", json!("example.com:80")),
            (0, "resource", json!("*.example.com:443")),
            (0, "id", json!(RULE_ID)),
            (1, "origin", json!("default")),
            (1, "policy", json!("agent-https")),
            (1, "sandboxId", json!(RULE_ID)),
            (1, "sandboxName", json!("../guest")),
            (1, "resource", json!("example.com:443")),
            (1, "decision", json!(2)),
            (1, "extra", json!(false)),
        ] {
            let mut bad = snapshot.clone();
            bad["rules"][index][key] = v;
            reject(bad);
        }
        reject(json!({"name":"deny-all","builtin":true}));
        let mut other = added();
        other["id"] = json!(ID);
        other["resource"] = json!("example.org");
        other["sandboxName"] = json!("other");
        reject(json!({"name":"deny-all","builtin":true,"rules":[added(),other]}));
    }

    #[test]
    fn remove_returns_exactly_the_requested_override() {
        for (by, wrong_key, wrong_value) in [
            (json!({"sandbox":ID,"id":RULE_ID}), "id", json!(ID)),
            (
                json!({"sandbox":ID,"resource":"example.com"}),
                "resource",
                json!("example.org"),
            ),
        ] {
            let req = Request::parse("RemoveRules", by.to_string().as_bytes(), None).unwrap();
            let expected = json!({"removed":[added()]});
            let result = req.response(&reply(expected.clone())).unwrap();
            assert_eq!(result, expected);
            let _: RemoveRulesResponse = serde_json::from_value(result).unwrap();
            let mut wrong = added();
            wrong[wrong_key] = wrong_value;
            let mut foreign = added();
            foreign["sandboxId"] = json!(RULE_ID);
            for rows in [
                json!([]),
                json!([added(), added()]),
                json!([inherited()]),
                json!([foreign]),
                json!([wrong]),
            ] {
                let err = req.response(&reply(json!({"removed":rows}))).unwrap_err();
                assert_eq!(err.status, StatusCode::BAD_GATEWAY);
            }
        }
    }

    #[tokio::test]
    async fn profile_cli_checks_scope_before_transport() {
        let body = json!({"sandbox":ID});
        let p = Principal::local();
        for (cluster, method, id) in [
            ("", "Get", None),
            ("lab", "getPolicy", None),
            ("lab", "Get", Some(RULE_ID)),
        ] {
            assert_eq!(
                policy(&p, cluster, method, body.clone(), id)
                    .await
                    .unwrap_err()
                    .status,
                StatusCode::BAD_REQUEST
            );
        }
        let mut suspended = p;
        suspended.suspended = true;
        assert_eq!(
            policy(&suspended, "lab", "Get", body, None)
                .await
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn add_rules_private_write_and_proto_reply() {
        for (decision, opposite) in [
            ("DECISION_ALLOW", "DECISION_DENY"),
            ("DECISION_DENY", "DECISION_ALLOW"),
        ] {
            let mut body = change(decision);
            let req = Request::parse("AddRules", body.to_string().as_bytes(), None).unwrap();
            body["action"] = json!("addRules");
            let line = req.line().unwrap();
            assert_eq!(line.last(), Some(&b'\n'));
            assert_eq!(serde_json::from_slice::<Value>(&line).unwrap(), body);
            assert!(serde_json::from_slice::<wire::Request>(&line).is_err());
            let rule = json!({
                "id":"a".repeat(32), "sandboxId":ID, "sandboxName":"guest",
                "origin":"added", "decision":decision, "resource":"example.com"
            });
            let reply = |rules| format!("{}\n", json!({"result":{"rules":rules}}));
            let response = req.response(reply(json!([rule])).as_bytes()).unwrap();
            assert_eq!(response, json!({"rules":[rule]}));
            for rules in [json!([]), json!([rule, rule])] {
                assert_eq!(
                    req.response(reply(rules).as_bytes()).unwrap_err().status,
                    StatusCode::BAD_GATEWAY
                );
            }
            for (key, value) in [
                ("id", json!("bad")),
                ("sandboxId", json!("b".repeat(32))),
                ("sandboxName", json!("../bad")),
                ("origin", json!("default")),
                ("decision", json!(opposite)),
                ("decision", json!(1)),
                ("resource", json!("other.example")),
                ("policy", json!("shared")),
                ("extra", json!("ignored")),
            ] {
                let mut bad = rule.clone();
                bad[key] = value;
                let e = req.response(reply(json!([bad])).as_bytes()).unwrap_err();
                assert_eq!(e.status, StatusCode::BAD_GATEWAY, "{key}");
            }
        }
    }

    #[test]
    fn edit_maps_broker_failures() {
        let req = Request::parse(
            "AddRules",
            change("DECISION_ALLOW").to_string().as_bytes(),
            Some(RULE_ID),
        )
        .unwrap();
        for (code, status) in [
            ("FAILED_PRECONDITION", StatusCode::PRECONDITION_FAILED),
            ("PERMISSION_DENIED", StatusCode::FORBIDDEN),
            ("INVALID_ARGUMENT", StatusCode::BAD_REQUEST),
            ("NOT_FOUND", StatusCode::NOT_FOUND),
            ("ABORTED", StatusCode::CONFLICT),
            ("ALREADY_EXISTS", StatusCode::CONFLICT),
            ("UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE),
            ("DEADLINE_EXCEEDED", StatusCode::GATEWAY_TIMEOUT),
        ] {
            let raw = format!("{}\n", json!({"error":{"code":code,"message":"Rejected"}}));
            let error = req.response(raw.as_bytes()).unwrap_err();
            assert_eq!(
                (error.status, error.code, error.message.as_str()),
                (status, code, "Rejected")
            );
        }
    }

    #[test]
    fn add_rules_only_one_exact_host_and_sandbox() {
        let valid = format!("{}.{}.a", "a".repeat(63), "b".repeat(62));
        assert!(rule_host(&valid));
        assert!(rule_host("3-a.1.example.org"));
        for host in [
            "",
            "host",
            ".com",
            "host.",
            "a.b.",
            "a..b",
            "a.123",
            "cluster.local",
            "api.private",
            "api.alt",
            "api.cluster",
            "metadata.google.com",
            "test.0xabc",
            "api.internal",
            "service.test",
            "localhost.localhost",
            "127.0.0.1",
            "::1",
            "[::1]",
            "*.example.com",
            "**",
            "a.example:443",
            "a.b/c",
            "a.b,c.d",
            "example.org ",
            "-a.b",
            "a-.b",
            "A.b",
            "a_b.c",
            "é.b",
            &format!("{valid}b"),
            &format!("{}.com", "a".repeat(64)),
        ] {
            assert!(!rule_host(host), "{host}");
        }
        let good = change("DECISION_ALLOW");
        for (field, value) in [
            ("policy", json!("")),
            ("policy", json!("default")),
            ("sandbox", json!("guest")),
            ("sandbox", json!(ID.to_uppercase())),
            ("decision", json!(1)),
            ("decision", json!("DECISION_UNSPECIFIED")),
            ("resources", json!([])),
            ("resources", json!(["a.b", "a.b"])),
            ("resources", json!(["*.example.com"])),
            ("action", json!("addRules")),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            assert!(
                Request::parse("AddRules", bad.to_string().as_bytes(), None).is_err(),
                "{field}"
            );
        }
        for body in [
            format!(
                r#"{{"sandbox":"{ID}","sandbox":"{ID}","decision":"DECISION_DENY","resources":["a.b"]}}"#
            ),
            json!([ID, "DECISION_ALLOW", ["a.b"]]).to_string(),
            format!("{}{good}", " ".repeat(wire::MAX_REQUEST)),
        ] {
            assert!(Request::parse("AddRules", body.as_bytes(), None).is_err());
        }
    }
}
