//! Only the loopback controller may resolve locally approved SSH targets.
use crate::{
    registry::{Host, Inventory, Registry},
    tunnel::{self, Tunnel},
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    middleware,
    routing::{delete, get, post},
};
use sbx_web::{ApiError, Backend, Fleet, Hold, LocalBackend, Mode, Principal, Server};
use serde::Deserialize;
use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::Mutex;

type Shared = Arc<Controller>;
#[derive(Debug, Default)]
struct Slot {
    tunnel: Arc<Mutex<Option<Tunnel>>>,
    users: Arc<()>,
}

// Hold a lease for each RPC and the entire lifetime of each stream. Unlike
// eviction, explicit removal always closes the tunnel, even with live leases.
#[derive(Debug)]
struct Remote {
    backend: LocalBackend,
    lease: Arc<()>,
}

#[async_trait::async_trait]
impl Backend for Remote {
    fn mode(&self) -> Mode {
        Mode::Local
    }
    async fn client(&self, p: &Principal) -> Result<crate::Client, ApiError> {
        self.backend.client(p).await
    }
    async fn ready(&self) -> bool {
        self.backend.ready().await
    }
    fn terminal_permit(&self, _: &Principal) -> Result<Hold, ApiError> {
        Ok(Box::new(self.lease.clone()))
    }
    fn stream_permit(&self, _: &Principal) -> Result<Hold, ApiError> {
        Ok(Box::new(self.lease.clone()))
    }
}

#[derive(Debug)]
struct Controller {
    registry: Registry,
    connections: Mutex<HashMap<String, Slot>>,
}

fn stale() -> ApiError {
    ApiError::not_found("Host unavailable or registration changed. Reload Hosts.")
}
fn offline() -> ApiError {
    ApiError::unavailable(
        "Cannot reach remote sbxd. Check the SSH profile and daemon with sbx host probe.",
    )
}

impl Controller {
    async fn socket(&self, name: &str, generation: &str) -> Result<(PathBuf, Arc<()>), ApiError> {
        let target = self.registry.resolve(name).map_err(|_| stale())?;
        if target.host.generation != generation {
            return Err(stale());
        }
        let (slot, lease) = {
            let mut pool = self.connections.lock().await;
            if pool.len() >= 16 && !pool.contains_key(generation) {
                let idle = pool
                    .iter()
                    .find(|(_, s)| Arc::strong_count(&s.users) == 1)
                    .map(|(id, _)| id.clone())
                    .ok_or_else(|| ApiError::exhausted("Too many active hosts"))?;
                pool.remove(&idle);
            }
            let entry = pool.entry(generation.into()).or_default();
            (entry.tunnel.clone(), entry.users.clone())
        };
        let mut current = slot.lock().await;
        // A queued caller may have waited for another SSH handshake while
        // the alias was removed or reassigned. Never reconnect a stale target.
        let still_registered = || {
            self.registry
                .resolve(name)
                .is_ok_and(|t| t.host.generation == generation)
        };
        if !still_registered() {
            *current = None;
            return Err(stale());
        }
        if !current.as_mut().is_some_and(Tunnel::alive) {
            *current = None;
            let opened = tunnel::open(&target).await.map_err(|_| offline())?;
            if !still_registered() {
                return Err(stale());
            }
            *current = Some(opened);
        }
        Ok((
            current.as_ref().ok_or_else(offline)?.socket().to_owned(),
            lease,
        ))
    }

    // CLI removals also have to end existing streams in this process.
    async fn reap(&self) {
        let hosts = self.registry.list().unwrap_or_default();
        self.connections.lock().await.retain(|id, slot| {
            hosts.iter().any(|h| h.generation == *id)
                && (Arc::strong_count(&slot.tunnel) > 1
                    || slot.tunnel.try_lock().map_or(true, |mut session| {
                        session.as_mut().is_some_and(Tunnel::alive)
                    }))
        });
    }
}

#[async_trait::async_trait]
impl Fleet for Controller {
    async fn backend(&self, name: &str, generation: &str) -> Result<Arc<dyn Backend>, ApiError> {
        let (socket, lease) = self.socket(name, generation).await?;
        Ok(Arc::new(Remote {
            backend: LocalBackend::new(socket),
            lease,
        }))
    }
}

async fn list(State(c): State<Shared>) -> Result<Json<Inventory>, ApiError> {
    c.registry
        .inventory()
        .map(Json)
        .map_err(|_| ApiError::internal("Cannot read fleet registry"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    name: String,
    profile: String,
}

async fn register(
    State(c): State<Shared>,
    Json(r): Json<Registration>,
) -> Result<Json<Host>, ApiError> {
    c.registry
        .register(&r.name, &r.profile)
        .map(Json)
        .map_err(|_| ApiError::bad_request("Use a unique host name and an approved profile."))
}

async fn remove(
    State(c): State<Shared>,
    Path((name, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    c.registry
        .remove_if_generation(&name, &id)
        .map_err(|_| stale())?;
    c.connections.lock().await.remove(&id);
    Ok(StatusCode::NO_CONTENT)
}

async fn probe(
    State(c): State<Shared>,
    Path((name, id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (socket, _lease) = c.socket(&name, &id).await?;
    let info = tokio::time::timeout(Duration::from_secs(10), async {
        let mut client = crate::connect(&socket).await.map_err(|_| offline())?;
        client
            .system
            .info(sbx_proto::v1::InfoRequest {})
            .await
            .map(|r| r.into_inner())
            .map_err(|_| offline())
    })
    .await
    .map_err(|_| offline())??;
    Ok(Json(
        serde_json::json!({"ok":true,"version":info.version,"driver":info.driver}),
    ))
}

pub(crate) fn mount(server: Server, registry: Registry) -> Server {
    let c = Arc::new(Controller {
        registry,
        connections: Mutex::default(),
    });
    let weak = Arc::downgrade(&c);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let Some(pool) = weak.upgrade() else { break };
            pool.reap().await;
        }
    });
    let routes = Router::new()
        .route("/api/v1/hosts", get(list).post(register))
        .route("/api/v1/hosts/{host}/{generation}", delete(remove))
        .route("/api/v1/hosts/{host}/{generation}/probe", post(probe))
        .route_layer(middleware::from_fn_with_state(
            server.state().clone(),
            sbx_web::require_principal,
        ))
        .with_state(c.clone());
    server.with_routes(routes).with_fleet(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::private_dir as private_home;

    #[tokio::test]
    async fn web_registration_does_not_grant_ssh_authority() -> anyhow::Result<()> {
        let home = private_home()?;
        let registry = Registry::new(Some(home.path()))?;
        let controller = Arc::new(Controller {
            registry,
            connections: Mutex::default(),
        });
        assert!(
            serde_json::from_str::<Registration>(
                r#"{"name":"lab","profile":"dev","destination":"example.org"}"#
            )
            .is_err()
        );
        let add = || {
            register(
                State(controller.clone()),
                Json(Registration {
                    name: "lab".into(),
                    profile: "dev".into(),
                }),
            )
        };
        assert!(add().await.is_err());
        controller
            .registry
            .approve("dev", "private-alias", "/private/sbxd.sock", None)?;
        let Json(first) = add().await.map_err(|e| anyhow::anyhow!(e.message))?;
        let inventory = list(State(controller.clone()))
            .await
            .map_err(|e| anyhow::anyhow!(e.message))?;
        assert!(!serde_json::to_string(&inventory.0)?.contains("private"));
        let delete = || {
            remove(
                State(controller.clone()),
                Path((first.name.clone(), first.generation.clone())),
            )
        };
        assert_eq!(delete().await, Ok(StatusCode::NO_CONTENT));
        assert!(add().await.is_ok());
        assert_eq!(delete().await, Err(stale()));
        assert_eq!(
            controller.socket(&first.name, &first.generation).await,
            Err(stale())
        );
        assert!(controller.connections.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn queued_request_cannot_reopen_removed_registration() -> anyhow::Result<()> {
        let home = private_home()?;
        let registry = Registry::new(Some(home.path()))?;
        registry.approve("dev", "private-alias", "/private/sbxd.sock", None)?;
        let host = registry.register("lab", "dev")?;
        let slot = Slot::default();
        let tunnel = slot.tunnel.clone();
        let guard = tunnel.lock().await;
        let c = Controller {
            registry,
            connections: Mutex::new(HashMap::from([(host.generation.clone(), slot)])),
        };
        let pending = c.socket("lab", &host.generation);
        tokio::pin!(pending);
        tokio::select! {
            biased;
            _ = &mut pending => anyhow::bail!("request did not wait for the tunnel"),
            () = tokio::task::yield_now()=>{}
        }
        c.registry.remove("lab")?;
        c.registry.register("lab", "dev")?;
        c.reap().await;
        drop(guard);
        assert_eq!(pending.await, Err(stale()));
        assert!(c.connections.lock().await.is_empty());
        Ok(())
    }

    // Use a copy of an existing approval in a disposable registry. Never
    // change the source registration or stop any remote workload.
    #[tokio::test]
    #[ignore = "requires SBX_TEST_HOME and SBX_TEST_HOST pointing to a trusted SSH target"]
    async fn live_ssh_reconnect_and_revoke() -> anyhow::Result<()> {
        let source = Registry::new(Some(std::path::Path::new(&std::env::var("SBX_TEST_HOME")?)))?;
        let target = source.resolve(&std::env::var("SBX_TEST_HOST")?)?;
        let home = private_home()?;
        let registry = Registry::new(Some(home.path()))?;
        registry.approve(
            "dev",
            &target.destination,
            &target.socket,
            target.config.as_deref(),
        )?;
        let id = registry.register("lab", "dev")?.generation;
        let c = Arc::new(Controller {
            registry,
            connections: Mutex::default(),
        });
        let check = || probe(State(c.clone()), Path(("lab".to_owned(), id.clone())));
        let first = check().await.map_err(|e| anyhow::anyhow!(e.message))?;
        let (before, _lease) = c
            .socket("lab", &id)
            .await
            .map_err(|e| anyhow::anyhow!(e.message))?;
        {
            let pool = c.connections.lock().await;
            let mut tunnel = pool[&id].tunnel.lock().await;
            tunnel
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("missing tunnel"))?
                .disconnect()
                .await?;
        }
        let second = check().await.map_err(|e| anyhow::anyhow!(e.message))?;
        assert_eq!(first.0, second.0);
        let (after, _lease) = c
            .socket("lab", &id)
            .await
            .map_err(|e| anyhow::anyhow!(e.message))?;
        assert_ne!(before, after);
        assert!(!before.exists() && after.exists());
        c.registry.remove("lab")?;
        c.reap().await;
        assert!(!after.exists());
        assert_eq!(check().await.err(), Some(stale()));
        Ok(())
    }
}
