//! `POST /api/v1/rpc/{Service}/{Method}`: one unary gRPC call, its request
//! and response in proto3 JSON. Only the methods in the table below are
//! reachable; streaming methods have endpoints of their own.

use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path, Query};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use sbx_proto::local::Client;
use sbx_proto::v1::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tracing::info;

use crate::AppState;
use crate::auth::Principal;
use crate::backend::{Call, Mode, Params};
use crate::error::ApiError;

/// Decodes a request body: empty means the message's defaults.
pub(crate) fn decode<T: DeserializeOwned + Default>(body: &[u8]) -> Result<T, ApiError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    // The decoder's message names the field and position, never the value
    // of a string, so a mistyped secret is not echoed back.
    serde_json::from_slice(body).map_err(|e| ApiError::bad_request(format!("bad request: {e}")))
}

fn encode<T: Serialize>(m: &T) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(m).map_err(|e| ApiError::internal(format!("encoding the answer: {e}")))
}

/// What a request names, for the audit record: the first of these fields
/// it has. Never a secret's value.
fn target(body: &[u8]) -> String {
    let Ok(serde_json::Value::Object(m)) = serde_json::from_slice::<serde_json::Value>(body) else {
        return String::new();
    };
    ["sandbox", "name", "policy", "service", "env"]
        .iter()
        .find_map(|k| m.get(*k).and_then(|v| v.as_str()).map(str::to_owned))
        .unwrap_or_default()
}

macro_rules! table {
    ($( $svc:literal $m:literal $client:ident . $call:ident ( $req:ty ) $mutates:literal ; )*) => {
        /// Every method the web API serves, and whether it changes anything.
        pub const METHODS: &[(&str, &str, bool)] = &[$(($svc, $m, $mutates)),*];

        async fn dispatch(
            backend: &dyn crate::backend::Backend,
            p: &Principal,
            mut c: Client,
            call: Call,
            params: &Params,
            body: &[u8],
        ) -> Result<Vec<u8>, ApiError> {
            match (call.service, call.method) {
                $(($svc, $m) => {
                    let mut req: $req = decode(body)?;
                    let hold = backend.prepare(p, call, params, &mut req).await?;
                    let resp = c.$client.$call(req).await?.into_inner();
                    drop(hold);
                    backend.complete(p, call, params, &resp).await;
                    encode(&resp)
                })*
                _ => Err(ApiError::not_found(format!("no method {call}"))),
            }
        }
    };
}

table! {
    "Sandboxes" "Create"            sandboxes.create(CreateRequest) true;
    "Sandboxes" "Get"               sandboxes.get(GetRequest) false;
    "Sandboxes" "List"              sandboxes.filtered_list(ListRequest) false;
    "Sandboxes" "Start"             sandboxes.start(StartRequest) true;
    "Sandboxes" "Stop"              sandboxes.stop(StopRequest) true;
    "Sandboxes" "Remove"            sandboxes.remove(RemoveRequest) true;
    "Sandboxes" "PublishPorts"      sandboxes.publish_ports(PortsRequest) true;
    "Sandboxes" "UnpublishPorts"    sandboxes.unpublish_ports(PortsRequest) true;
    "Sandboxes" "ListPorts"         sandboxes.list_ports(GetRequest) false;
    "Sandboxes" "Stats"             sandboxes.stats(SandboxStatsRequest) false;
    "Sandboxes" "Upgrade"           sandboxes.upgrade(UpgradeRequest) true;
    "Sandboxes" "SetIdleStop"       sandboxes.set_idle_stop(SetIdleStopRequest) true;
    "Sandboxes" "CreateCheckpoint"  sandboxes.create_checkpoint(CreateCheckpointRequest) true;
    "Sandboxes" "ListCheckpoints"   sandboxes.list_checkpoints(GetRequest) false;
    "Sandboxes" "RestoreCheckpoint" sandboxes.restore_checkpoint(CheckpointRequest) true;
    "Sandboxes" "RemoveCheckpoint"  sandboxes.remove_checkpoint(CheckpointRequest) true;
    "System"    "Info"              system.info(InfoRequest) false;
    "Policies"  "Get"               policies.get(GetPolicyRequest) false;
    "Policies"  "Init"              policies.init(InitPolicyRequest) true;
    "Policies"  "Reset"             policies.reset(ResetPolicyRequest) true;
    "Policies"  "ListPolicies"      policies.list_policies(ListPoliciesRequest) false;
    "Policies"  "CreatePolicy"      policies.create_policy(CreatePolicyRequest) true;
    "Policies"  "DeletePolicy"      policies.delete_policy(DeletePolicyRequest) true;
    "Policies"  "UsePolicy"         policies.use_policy(UsePolicyRequest) true;
    "Policies"  "AddRules"          policies.add_rules(AddRulesRequest) true;
    "Policies"  "RemoveRules"       policies.remove_rules(RemoveRulesRequest) true;
    "Policies"  "Check"             policies.check(CheckPolicyRequest) false;
    "Policies"  "Log"               policies.log(LogRequest) false;
    "Secrets"   "Set"               secrets.set(SetSecretRequest) true;
    "Secrets"   "SetCustom"         secrets.set_custom(SetCustomSecretRequest) true;
    "Secrets"   "List"              secrets.list(ListSecretsRequest) false;
    "Secrets"   "Remove"            secrets.remove(RemoveSecretRequest) true;
}

/// The web allowlist, annotated with proto3 JSON request types. Never
/// advertise private daemon methods merely because a descriptor exists.
#[derive(Debug, Serialize)]
pub struct Method {
    pub service: &'static str,
    pub method: &'static str,
    pub mutates: bool,
    pub schema: sbx_proto::catalog::Schema,
}

pub fn catalog() -> Vec<Method> {
    // Bulk is an HTTP composite, not a daemon RPC.
    let bulk = Method {
        service: "Sandboxes",
        method: "Bulk",
        mutates: true,
        schema: sbx_proto::catalog::Schema {
            input: "BulkRequest",
            output: "BulkResponse",
            fields: &[
                ("action", "start | stop | checkpoint", false),
                ("ids", "string", true),
            ],
        },
    };
    METHODS
        .iter()
        .filter_map(|&(service, method, mutates)| {
            let schema = sbx_proto::catalog::schema(service, method)?;
            Some(Method {
                service,
                method,
                mutates,
                schema,
            })
        })
        .chain([bulk])
        .collect()
}

/// Run a read-only query as the local CLI user through the same typed
/// dispatch path as the web client. Authorization is the local socket's.
pub async fn query_local(
    socket: std::path::PathBuf,
    service: &str,
    method: &str,
    body: &[u8],
) -> Result<Vec<u8>, ApiError> {
    use crate::{Backend, LocalBackend};
    let (call, writes) =
        lookup(service, method).ok_or_else(|| ApiError::not_found("Unknown RPC"))?;
    if writes {
        return Err(ApiError::forbidden(
            "Use the dedicated CLI command for writes",
        ));
    }
    let backend = LocalBackend::new(socket);
    let principal = Principal::local();
    let client = backend.client(&principal).await?;
    dispatch(&backend, &principal, client, call, &Params::new(), body).await
}

/// The table's entry for `service`/`method`, with `'static` names.
fn lookup(service: &str, method: &str) -> Option<(Call, bool)> {
    METHODS
        .iter()
        .find(|(s, m, _)| *s == service && *m == method)
        .map(|&(service, method, mutates)| {
            (
                Call {
                    service,
                    method,
                    mutates,
                },
                mutates,
            )
        })
}

#[derive(serde::Deserialize)]
pub(crate) struct RpcPath {
    service: String,
    method: String,
}

pub(crate) async fn handle(
    Extension(app): Extension<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    Path(RpcPath { service, method }): Path<RpcPath>,
    Query(params): Query<Params>,
    body: Bytes,
) -> Response {
    if service == "Sandboxes" && method == "Bulk" {
        return crate::bulk::handle(app, p, params, &body).await;
    }
    let result = invoke(&app, &p, &service, &method, &params, &body, None).await;
    match result {
        Ok(json) => ([(CONTENT_TYPE, "application/json")], json).into_response(),
        Err(e) => e.into_response(),
    }
}

pub(crate) async fn invoke(
    app: &AppState,
    p: &Principal,
    service: &str,
    method: &str,
    params: &Params,
    body: &[u8],
    exact_id: Option<&str>,
) -> Result<Vec<u8>, ApiError> {
    let (call, mutates) = lookup(service, method)
        .ok_or_else(|| ApiError::not_found(format!("no method {service}.{method}")))?;
    if app.host.is_some() && call.service == "Secrets" && mutates {
        return Err(ApiError::forbidden(
            "cannot change secrets through a host route",
        ));
    }
    check_params(app.backend.mode(), call, params)?;
    let result = async {
        if let Some(id) = exact_id {
            let (get, _) = lookup("Sandboxes", "Get")
                .ok_or_else(|| ApiError::internal("missing Get method"))?;
            let client = app.backend.client(p).await?;
            let bytes = dispatch(app.backend.as_ref(), p, client, get, params, body).await?;
            if decode::<Sandbox>(&bytes)?.id != id {
                return Err(ApiError::not_found("sandbox ID not found"));
            }
        }
        let c = app.backend.client(p).await?;
        dispatch(app.backend.as_ref(), p, c, call, params, body).await
    }
    .await;
    if mutates {
        audit(app, p, call, &target(body), result.as_ref().map(|_| ()));
    }
    result
}

pub(crate) fn audit(
    app: &AppState,
    p: &Principal,
    call: Call,
    target: &str,
    outcome: Result<(), &ApiError>,
) {
    app.backend.audit(p, call, target, outcome);
    info!(event = "web.call", principal = %p.id, call = %call, target = %target, ok = outcome.is_ok());
}

/// Query parameters are refused except `repository` on a hosted
/// `Sandboxes.Create`; the backend checks its value.
pub(crate) fn check_params(mode: Mode, call: Call, params: &Params) -> Result<(), ApiError> {
    let allowed = |k: &str| {
        mode == Mode::Hosted
            && call.service == "Sandboxes"
            && call.method == "Create"
            && k == "repository"
    };
    match params.keys().find(|k| !allowed(k)) {
        Some(k) => Err(ApiError::bad_request(format!(
            "{call} takes no {k:?} parameter here"
        ))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn exec_and_streams_are_not_reachable_as_unary_calls() {
        for (s, m) in [
            ("Sandboxes", "Exec"),
            ("Sandboxes", "Activity"),
            ("Sandboxes", "Logs"),
            ("Policies", "FollowLog"),
            ("Guest", "Exec"),
            ("sandboxes", "List"),
        ] {
            assert!(lookup(s, m).is_none(), "{s}.{m}");
        }
        assert!(lookup("Sandboxes", "List").is_some());
    }

    #[test]
    fn reads_do_not_count_as_changes() {
        for (s, m, mutates) in METHODS {
            let read = [
                "Get",
                "List",
                "ListPorts",
                "Stats",
                "ListCheckpoints",
                "Info",
                "ListPolicies",
                "Check",
                "Log",
            ]
            .contains(m);
            assert_eq!(*mutates, !read, "{s}.{m}");
        }
    }

    #[test]
    fn an_empty_body_is_the_default_message() {
        let r: ListRequest = decode(b"").unwrap();
        assert_eq!(r, ListRequest::default());
        let r: GetRequest = decode(br#"{"sandbox":"demo"}"#).unwrap();
        assert_eq!(r.sandbox, "demo");
    }

    #[test]
    fn unknown_fields_and_wrong_types_are_refused() {
        assert!(decode::<GetRequest>(br#"{"sandbox":"demo","evil":1}"#).is_err());
        assert!(decode::<GetRequest>(br#"{"sandbox":5}"#).is_err());
        assert!(decode::<GetRequest>(b"[").is_err());
    }

    #[test]
    fn the_audit_target_never_includes_a_secret_value() {
        let body = br#"{"service":"anthropic","value":"sk-ant-secret"}"#;
        assert_eq!(target(body), "anthropic");
        assert!(!target(br#"{"value":"sk-ant-secret"}"#).contains("sk-"));
    }

    #[test]
    fn query_parameters_only_for_a_hosted_create() {
        let (create, _) = lookup("Sandboxes", "Create").unwrap();
        let (list, _) = lookup("Sandboxes", "List").unwrap();
        let repo: Params = [("repository".to_owned(), "https://x/y.git".to_owned())].into();
        let other: Params = [("debug".to_owned(), "1".to_owned())].into();
        assert!(check_params(Mode::Hosted, create, &repo).is_ok());
        assert!(check_params(Mode::Local, create, &repo).is_err());
        assert!(check_params(Mode::Hosted, list, &repo).is_err());
        assert!(check_params(Mode::Hosted, create, &other).is_err());
        assert!(check_params(Mode::Local, list, &Params::new()).is_ok());
    }
}
