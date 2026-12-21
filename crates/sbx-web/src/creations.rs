//! The HTTP request only admits work. A controller-owned task keeps the
//! selected backend (including its SSH lease) alive through Create and Start.
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Extension, Json,
    extract::{Path, Query},
};
use bytes::Bytes;
use http::StatusCode;
use sbx_proto::v1::{CreateRequest, ListResponse, Sandbox, State};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::timeout;

use crate::{ApiError, AppState, Call, Params, Principal, auth::random_hex, rpc};

const CREATE: Call = Call {
    service: "Sandboxes",
    method: "Create",
    mutates: true,
};
const RETENTION: Duration = Duration::from_secs(30 * 60);
const MAX_JOBS: usize = 256;
const MAX_ACTIVE: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
enum Stage {
    List,
    Create,
    Start,
    Done,
    Failed,
}

#[derive(Clone, Debug, Serialize)]
struct ResultVm {
    id: String,
    name: String,
    state: &'static str,
    reused: bool,
}

impl From<&Sandbox> for ResultVm {
    fn from(s: &Sandbox) -> Self {
        Self {
            id: s.id.clone(),
            name: s.name.clone(),
            state: s.state().as_str_name(),
            reused: s.reused,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Snapshot {
    id: String,
    template: String,
    started_at_ms: u64,
    stage: Stage,
    progress_unavailable: bool,
    downloaded_bytes: u64,
    total_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox: Option<ResultVm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    clone_queued: bool,
    #[serde(skip)]
    finished: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
struct Owner {
    user: String,
    tenant: Option<String>,
    host: Option<(String, String)>,
}

impl Owner {
    fn new(app: &AppState, p: &Principal) -> Result<Self, ApiError> {
        // Status reads use controller memory and never call backend.client.
        if p.suspended || (app.backend.mode() == crate::Mode::Hosted && p.tenant.is_none()) {
            return Err(ApiError::forbidden("An active workspace is required."));
        }
        Ok(Self {
            user: p.id.clone(),
            tenant: p.tenant.clone(),
            host: app.host.clone(),
        })
    }
}

#[derive(Debug)]
struct Job {
    owner: Owner,
    status: Mutex<Snapshot>,
}

impl Job {
    fn status(&self) -> MutexGuard<'_, Snapshot> {
        self.status.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn finish(&self, result: Result<(), ApiError>) {
        let mut s = self.status();
        if let Err(e) = result {
            s.stage = Stage::Failed;
            s.error = Some(e.message.chars().take(2048).collect());
        } else {
            s.stage = Stage::Done;
        }
        s.finished = Some(Instant::now());
        tracing::info!(event="creation.finished", job=%s.id, stage=?s.stage);
    }
}

// Retain bounded status and errors, never the full request or repository query.
#[derive(Default, Debug)]
pub(crate) struct Jobs(Mutex<VecDeque<Arc<Job>>>);

impl Jobs {
    fn recent(&self) -> MutexGuard<'_, VecDeque<Arc<Job>>> {
        let mut jobs = self.0.lock().unwrap_or_else(|e| e.into_inner());
        jobs.retain(|j| j.status().finished.is_none_or(|t| t.elapsed() < RETENTION));
        jobs
    }

    fn find(&self, owner: &Owner, id: Option<&str>) -> Option<Snapshot> {
        self.recent().iter().rev().find_map(|j| {
            if j.owner != *owner {
                return None;
            }
            let s = j.status();
            id.is_none_or(|id| id == s.id).then(|| s.clone())
        })
    }

    fn admit(&self, owner: Owner, template: String) -> Result<Arc<Job>, ApiError> {
        let mut jobs = self.recent();
        let mut active = 0;
        for j in jobs.iter() {
            if j.status().finished.is_none() {
                if j.owner == owner {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "ALREADY_EXISTS",
                        "A sandbox is already being created on this host.",
                    ));
                }
                active += 1;
            }
        }
        if active >= MAX_ACTIVE {
            return Err(ApiError::exhausted(
                "Too many sandbox creations in progress.",
            ));
        }
        if jobs.len() >= MAX_JOBS
            && let Some(i) = jobs.iter().position(|j| j.status().finished.is_some())
        {
            jobs.remove(i);
        }
        let job = Arc::new(Job {
            owner,
            status: Mutex::new(Snapshot {
                id: random_hex(16).map_err(|_| ApiError::internal("Cannot generate job ID"))?,
                template,
                started_at_ms: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64,
                stage: Stage::List,
                progress_unavailable: false,
                downloaded_bytes: 0,
                total_bytes: 0,
                sandbox: None,
                error: None,
                clone_queued: false,
                finished: None,
            }),
        });
        jobs.push_back(job.clone());
        Ok(job)
    }
}

#[derive(Deserialize)]
pub(crate) struct JobPath {
    job: String,
}

pub(crate) async fn latest(
    Extension(app): Extension<Arc<AppState>>,
    Extension(p): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    let owner = Owner::new(&app, &p)?;
    Ok(Json(json!({"job": app.creations.find(&owner, None)})))
}

pub(crate) async fn status(
    Extension(app): Extension<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    Path(path): Path<JobPath>,
) -> Result<Json<Snapshot>, ApiError> {
    app.creations
        .find(&Owner::new(&app, &p)?, Some(&path.job))
        .map(Json)
        .ok_or_else(|| ApiError::not_found("Creation not found or expired. Check Sandboxes."))
}

pub(crate) async fn submit(
    Extension(app): Extension<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    Query(params): Query<Params>,
    body: Bytes,
) -> Result<(StatusCode, Json<Snapshot>), ApiError> {
    rpc::check_params(app.backend.mode(), CREATE, &params)?;
    let req = rpc::decode::<CreateRequest>(&body)?;
    let template = if req.template.is_empty() {
        "base".to_owned()
    } else {
        req.template.chars().take(256).collect()
    };
    let job = app.creations.admit(Owner::new(&app, &p)?, template)?;
    let initial = job.status().clone();
    tracing::info!(event="creation.accepted",job=%initial.id);
    tokio::spawn(async move {
        use futures::FutureExt;
        let work = run(&app, &p, req, &params, &job);
        let result = std::panic::AssertUnwindSafe(work)
            .catch_unwind()
            .await
            .unwrap_or_else(|_| {
                Err(ApiError::internal(
                    "Creation interrupted. Check Sandboxes before retrying.",
                ))
            });
        job.finish(result);
    });
    Ok((StatusCode::ACCEPTED, Json(initial)))
}

fn valid_id(id: &str) -> bool {
    id.len() == 12 && id.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}

async fn run(
    app: &AppState,
    p: &Principal,
    req: CreateRequest,
    params: &Params,
    job: &Job,
) -> Result<(), ApiError> {
    let empty = Params::new();
    let bytes = timeout(
        Duration::from_secs(30),
        rpc::invoke(app, p, "Sandboxes", "List", &empty, b"{}", None),
    )
    .await
    .map_err(|_| ApiError::unavailable("Host did not answer. Check the connection."))??;
    let before = rpc::decode::<ListResponse>(&bytes)?.sandboxes;
    if before.iter().any(|s| !valid_id(&s.id)) {
        return Err(ApiError::internal("Cannot verify existing sandbox IDs."));
    }
    let clone = params.contains_key("repository");
    let name = req.name.clone();
    if clone && !name.is_empty() && before.iter().any(|s| s.name == name) {
        return Err(ApiError::bad_request(
            "Choose a new sandbox name to clone a repository.",
        ));
    }
    job.status().stage = Stage::Create;
    let result = timeout(
        Duration::from_secs(30 * 60),
        create(app, p, req, params, job),
    )
    .await
    .unwrap_or_else(|_| {
        Err(ApiError::unavailable(
            "Creation timed out. Check Sandboxes before retrying.",
        ))
    });
    rpc::audit(app, p, CREATE, &name, result.as_ref().map(|_| ()));
    let mut vm = result?;
    if !valid_id(&vm.id) {
        return Err(ApiError::internal(
            "Invalid sandbox ID. Check Sandboxes before retrying.",
        ));
    }
    vm.reused |= before.iter().any(|s| s.id == vm.id) || (!name.is_empty() && vm.name != name);
    {
        let mut s = job.status();
        s.sandbox = Some((&vm).into());
        if vm.reused {
            return Ok(());
        }
        if clone {
            // The hosted backend already queued the clone and its own Start.
            s.clone_queued = true;
            return Ok(());
        }
        match vm.state() {
            State::Starting | State::Running => return Ok(()),
            State::Created | State::Stopped => s.stage = Stage::Start,
            _ => {
                return Err(ApiError::internal(
                    "Check the created sandbox before starting it.",
                ));
            }
        }
    }
    let body = json!({"sandbox":vm.id}).to_string();
    let bytes = timeout(
        Duration::from_secs(120),
        rpc::invoke(
            app,
            p,
            "Sandboxes",
            "Start",
            &empty,
            body.as_bytes(),
            Some(&vm.id),
        ),
    )
    .await
    .map_err(|_| {
        ApiError::unavailable("Startup timed out. Check the sandbox before retrying Start.")
    })??;
    let started = rpc::decode::<Sandbox>(&bytes)?;
    if started.id != vm.id {
        return Err(ApiError::internal(
            "Start returned an unexpected sandbox ID.",
        ));
    }
    job.status().sandbox = Some((&started).into());
    if started.state() != State::Running {
        return Err(ApiError::unavailable(
            "Startup was not confirmed. Check the sandbox and retry Start if needed.",
        ));
    }
    Ok(())
}

// Use the very same Create quota lock, validation, audit and post-create hooks
// as unary dispatch. Only a missing RPC permits fallback, never a stream
// failure after the daemon may have started work.
async fn create(
    app: &AppState,
    p: &Principal,
    mut req: CreateRequest,
    params: &Params,
    job: &Job,
) -> Result<Sandbox, ApiError> {
    let mut client = app.backend.client(p).await?;
    let hold = app.backend.prepare(p, CREATE, params, &mut req).await?;
    let vm = match client.sandboxes.create_with_progress(req.clone()).await {
        Err(e) if e.code() == tonic::Code::Unimplemented => {
            job.status().progress_unavailable = true;
            client.sandboxes.create(req).await?.into_inner()
        }
        Err(e) => return Err(e.into()),
        Ok(response) => {
            let mut stream = response.into_inner();
            loop {
                let msg = stream.message().await?.ok_or_else(|| {
                    ApiError::unavailable("Creation stream ended. Check Sandboxes before retrying.")
                })?;
                if msg.total_bytes > 0 && msg.downloaded_bytes <= msg.total_bytes {
                    let mut s = job.status();
                    s.downloaded_bytes = msg.downloaded_bytes;
                    s.total_bytes = msg.total_bytes;
                }
                if let Some(vm) = msg.sandbox {
                    break vm;
                }
            }
        }
    };
    drop(hold);
    app.backend.complete(p, CREATE, params, &vm).await;
    Ok(vm)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(user: &str, tenant: &str, generation: &str) -> Owner {
        Owner {
            user: user.into(),
            tenant: Some(tenant.into()),
            host: Some(("lab".into(), generation.into())),
        }
    }

    #[test]
    fn jobs_are_exclusive_and_visible_only_within_one_scope() -> Result<(), ApiError> {
        let jobs = Jobs::default();
        let scope = || owner("a", "t", "g");
        let job = jobs.admit(scope(), "base".into())?;
        let id = job.status().id.clone();
        assert!(
            matches!(jobs.admit(scope(), "base".into()), Err(e) if e.status == StatusCode::CONFLICT)
        );
        for other in [
            owner("b", "t", "g"),
            owner("a", "other", "g"),
            owner("a", "t", "new"),
        ] {
            assert!(jobs.find(&other, Some(&id)).is_none());
            assert!(jobs.find(&other, None).is_none());
            jobs.admit(other, "base".into())?;
        }
        job.finish(Ok(()));
        jobs.admit(scope(), "base".into())?;
        assert_eq!(
            jobs.find(&scope(), Some(&id)).map(|s| s.stage),
            Some(Stage::Done)
        );
        job.status().finished = Instant::now().checked_sub(RETENTION);
        assert!(jobs.find(&scope(), Some(&id)).is_none());
        Ok(())
    }
}
