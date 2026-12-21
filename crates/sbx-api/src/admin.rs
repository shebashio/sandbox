//! The admin API (docs/web-api.md, "Admin"): tenants with their quotas,
//! what they run now and what they used; quota changes; suspend and
//! resume. Admins are the emails in sbx-api's configuration. Creating and
//! removing tenants needs root on the host (a Linux user, a service), so
//! that is the `sbx-api tenant` command's job, not the server's.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use sbx_proto::v1::{ListRequest, StopRequest};
use sbx_web::{ApiError, Principal};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{info, warn};

use crate::audit::Audit;
use crate::backend::Tenants;
use crate::meter::{Meter, unix_now};
use crate::quota::{self, Current};
use crate::store::{self, Quota, Store, Tenant, TenantState, Usage, str_i64, tenant_n};

const DAY: i64 = 86_400;

#[derive(Debug, Clone)]
pub struct Admin {
    pub store: Arc<Store>,
    pub meter: Arc<Meter>,
    pub tenants: Arc<Tenants>,
    pub audit: Option<Arc<Audit>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TenantView {
    #[serde(flatten)]
    tenant: Tenant,
    #[serde(skip_serializing_if = "Option::is_none")]
    now: Option<Current>,
    usage30d: Usage,
}

#[derive(Serialize)]
struct TenantList {
    tenants: Vec<TenantView>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UsageQuery {
    days: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UsageRow {
    tenant: String,
    email: String,
    #[serde(flatten)]
    usage: Usage,
}

#[derive(Serialize)]
struct UsageReport {
    #[serde(with = "str_i64")]
    from: i64,
    #[serde(with = "str_i64")]
    to: i64,
    usage: Vec<UsageRow>,
}

/// The admin routes, authenticated by the web server's `require_principal`
/// (`auth_state`) and then refused to anybody not an admin.
pub fn routes(admin: Admin, auth_state: Arc<sbx_web::AppState>) -> Router {
    Router::new()
        .route("/api/v1/admin/tenants", get(list))
        .route("/api/v1/admin/tenants/{id}/quota", put(set_quota))
        .route("/api/v1/admin/tenants/{id}/suspend", post(suspend))
        .route("/api/v1/admin/tenants/{id}/resume", post(resume))
        .route("/api/v1/admin/usage", get(usage))
        .route_layer(middleware::from_fn(require_admin))
        .route_layer(middleware::from_fn_with_state(
            auth_state,
            sbx_web::require_principal,
        ))
        .with_state(admin)
}

async fn require_admin(
    Extension(p): Extension<Principal>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    if p.admin {
        next.run(req).await
    } else {
        ApiError::forbidden("this is for admins").into_response()
    }
}

fn store_err(e: store::StoreError) -> ApiError {
    match e {
        store::StoreError::Invalid(m) => ApiError::bad_request(m),
        e => {
            warn!(event = "admin.store_failed", error = %e);
            ApiError::internal("the tenant store failed")
        }
    }
}

impl Admin {
    async fn views(&self, only: Option<i64>) -> Result<Vec<TenantView>, ApiError> {
        let now = unix_now();
        let (list, used) = store::blocking(&self.store, move |s| {
            Ok((s.list()?, s.usage(now - 30 * DAY, now + 1)?))
        })
        .await
        .map_err(store_err)?;
        let latest = self.meter.latest();
        Ok(list
            .into_iter()
            .filter(|t| only.is_none_or(|n| n == t.n))
            .map(|t| TenantView {
                now: latest.get(&t.n).copied(),
                usage30d: used
                    .iter()
                    .find(|(n, _)| *n == t.n)
                    .map(|(_, u)| *u)
                    .unwrap_or_default(),
                tenant: t,
            })
            .collect())
    }

    async fn view(&self, n: i64) -> Result<TenantView, ApiError> {
        self.views(Some(n))
            .await?
            .pop()
            .ok_or_else(|| ApiError::not_found(format!("no tenant t{n}")))
    }

    fn record(&self, p: &Principal, action: &str, n: i64, detail: serde_json::Value) {
        info!(event = "admin.change", by = %p.id, action, tenant = n);
        if let Some(a) = &self.audit {
            a.admin(&p.id, action, &store::tenant_id(n), detail);
        }
    }
}

fn parse_id(id: &str) -> Result<i64, ApiError> {
    tenant_n(id).ok_or_else(|| ApiError::not_found(format!("no tenant {id:?}")))
}

async fn list(State(a): State<Admin>) -> Result<Json<TenantList>, ApiError> {
    Ok(Json(TenantList {
        tenants: a.views(None).await?,
    }))
}

async fn set_quota(
    State(a): State<Admin>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(q): Json<Quota>,
) -> Result<Json<TenantView>, ApiError> {
    let n = parse_id(&id)?;
    store::blocking(&a.store, move |s| s.set_quota(n, q))
        .await
        .map_err(store_err)?;
    a.record(&p, "quota", n, json!(q));
    Ok(Json(a.view(n).await?))
}

async fn suspend(
    State(a): State<Admin>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<TenantView>, ApiError> {
    let n = parse_id(&id)?;
    store::blocking(&a.store, move |s| s.set_state(n, TenantState::Suspended))
        .await
        .map_err(store_err)?;
    // Calls are refused from now on. Under the tenant's lock, so a Start
    // already past its checks finishes first and is stopped with the rest;
    // stop (and save) what runs.
    let held = a.tenants.lock(n).await;
    let stopped = stop_all(&a.tenants, n).await;
    drop(held);
    a.record(&p, "suspend", n, json!({"stopped": stopped}));
    Ok(Json(a.view(n).await?))
}

async fn resume(
    State(a): State<Admin>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<TenantView>, ApiError> {
    let n = parse_id(&id)?;
    store::blocking(&a.store, move |s| s.set_state(n, TenantState::Active))
        .await
        .map_err(store_err)?;
    a.record(&p, "resume", n, json!({}));
    Ok(Json(a.view(n).await?))
}

/// Stops every sandbox of tenant `n` that holds host resources; returns
/// how many stopped. Failures are logged: the tenant is suspended anyway.
pub async fn stop_all(tenants: &Tenants, n: i64) -> usize {
    let Ok(mut c) = tenants.client_for(n).await else {
        return 0;
    };
    let Ok(list) = c.sandboxes.list(ListRequest::default()).await else {
        return 0;
    };
    let mut stopped = 0;
    for s in list
        .into_inner()
        .sandboxes
        .into_iter()
        .filter(|s| quota::holds_host(s.state()))
    {
        match c
            .sandboxes
            .stop(StopRequest {
                sandbox: s.id.clone(),
                force: false,
            })
            .await
        {
            Ok(_) => stopped += 1,
            Err(e) => {
                warn!(event = "admin.stop_failed", tenant = n, sandbox = %s.id, error = %e.message())
            }
        }
    }
    stopped
}

async fn usage(
    State(a): State<Admin>,
    Query(q): Query<UsageQuery>,
) -> Result<Json<UsageReport>, ApiError> {
    let days = q.days.unwrap_or(30);
    if !(1..=366).contains(&days) {
        return Err(ApiError::bad_request("days must be 1-366"));
    }
    let to = unix_now() + 1;
    let from = to - days * DAY;
    let (list, used) = store::blocking(&a.store, move |s| Ok((s.list()?, s.usage(from, to)?)))
        .await
        .map_err(store_err)?;
    let usage = used
        .into_iter()
        .map(|(n, usage)| UsageRow {
            tenant: store::tenant_id(n),
            email: list
                .iter()
                .find(|t| t.n == n)
                .map(|t| t.email.clone())
                .unwrap_or_default(),
            usage,
        })
        .collect();
    Ok(Json(UsageReport { from, to, usage }))
}
