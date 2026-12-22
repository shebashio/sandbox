//! Kubernetes. The CLI and authenticated web routes share a closed request
//! schema. Only the operator's profile selects an SSH account. The remote
//! forced command owns durable request IDs, transitions and atomic admission.
//!
//! Set `SBX_KUBE_PROFILES` to an absolute JSON file to enable discovery.
//! The CLI can also supply a private default manifest for local use.
//! Both it and each absolute `sshConfig` must be private regular files
//! (0600, user or root owned) in trusted directories. Keep SSH identities,
//! jump hosts and pinned host keys in the operator-managed SSH configuration.
//! On ambiguous transport failure, retry a lifecycle request with its original
//! `requestId`. Exec has no replay protection and is never retried here.
pub(crate) mod network;
mod profiles;
pub(crate) mod rules;
mod terminal;
#[cfg(test)]
mod tests;
mod transport;
mod wire;

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, RawQuery, State, rejection::BytesRejection},
};
use bytes::Bytes;
use serde_json::{Value, json};

use crate::{ApiError, AppState, Call, Mode, Params, Principal, rpc};
pub use profiles::set_local_profile_default;
use profiles::{Profile, Role};
pub use rules::policy;
pub(crate) use terminal::open;
pub use terminal::terminal;
use wire::Request;

/// Return only names and roles visible to this authenticated principal.
pub async fn clusters(p: &Principal) -> Result<Value, ApiError> {
    let visible = profiles::load(p).await?;
    Ok(discovery(&visible))
}

fn discovery(visible: &[Profile]) -> Value {
    let clusters: Vec<_> = visible
        .iter()
        .map(|v| json!({"name": v.name, "role": v.role}))
        .collect();
    json!({"clusters": clusters})
}

/// Invoke one fixed Kubernetes operation. The caller must supply an authenticated
/// principal, never one deserialized from a client request.
pub async fn invoke(p: &Principal, cluster: &str, body: Value) -> Result<Value, ApiError> {
    let request = serde_json::from_value(body).map_err(|_| invalid())?;
    dispatch(p, cluster, request).await
}

fn invalid() -> ApiError {
    ApiError::bad_request("Invalid Kubernetes request")
}

fn authorize<'a>(
    profiles: &'a [Profile],
    cluster: &str,
    call: Call,
) -> Result<&'a Profile, ApiError> {
    let profile = profiles
        .iter()
        .find(|p| p.name == cluster)
        .ok_or_else(|| ApiError::not_found("Unknown Kubernetes cluster"))?;
    if call.mutates && profile.role != Role::Operator {
        return Err(ApiError::forbidden("Kubernetes operator access required"));
    }
    Ok(profile)
}

async fn dispatch(p: &Principal, cluster: &str, request: Request) -> Result<Value, ApiError> {
    if !profiles::valid_cluster(cluster) {
        return Err(invalid());
    }
    let line = request.line()?;
    let profiles = profiles::load(p).await?;
    let profile = authorize(&profiles, cluster, request.call())?;
    // Never preflight with List or retry a write here. A replay can be valid
    // even at capacity or after the original action changed the VM's state.
    let reply = transport::send(profile, line).await?;
    request.response(&reply)
}

// Authenticated root routes only. Do not fall back to a local identity for
// a hosted session, including an administrator without a tenant.
fn check_http(app: &AppState, p: &Principal, query: Option<&str>) -> Result<(), ApiError> {
    if app.host.is_some() || (app.backend.mode() == Mode::Local) != (*p == Principal::local()) {
        return Err(ApiError::forbidden("Invalid Kubernetes principal"));
    }
    profiles::tenant(p)?;
    if query.is_some() {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) async fn index(
    State(app): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    RawQuery(query): RawQuery,
) -> Result<Json<Value>, ApiError> {
    check_http(&app, &p, query.as_deref())?;
    clusters(&p).await.map(Json)
}

pub(crate) async fn post(
    State(app): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    Path(cluster): Path<String>,
    RawQuery(query): RawQuery,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Value>, ApiError> {
    check_http(&app, &p, query.as_deref())?;
    let bytes = body.map_err(|_| invalid())?;
    if bytes.len() > wire::MAX_REQUEST || !profiles::valid_cluster(&cluster) {
        return Err(invalid());
    }
    // Deserialize directly so duplicate JSON fields cannot collapse into one.
    let request: Request = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    let call = request.call();
    let result = async {
        // Apply hosted admission/rate limits without giving hooks any argv.
        let _hold = app
            .backend
            .prepare(&p, call, &Params::new(), &mut ())
            .await?;
        dispatch(&p, &cluster, request).await
    }
    .await;
    rpc::audit(&app, &p, call, &cluster, result.as_ref().map(|_| ()));
    result.map(Json)
}
