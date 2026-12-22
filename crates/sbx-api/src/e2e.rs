//! Hosted end to end: HTTP with an Access JWT -> sbx-api -> two tenants'
//! own sbxds (real API on unix sockets, fake driver). The security tests
//! of the hosted service: one tenant never sees another's sandboxes or
//! secrets; hosted rules, quotas, suspension and the admin API hold.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use sbx_driver::fake::FakeDriver;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tower::ServiceExt;

use crate::access::testing::{MemKeys, Signer, app};
use crate::access::{CfAccess, HEADER};
use crate::backend::Tenants;
use crate::meter::Meter;
use crate::store::{Quota, Store};

const HOST: &str = "sbx.example.com";

#[derive(Debug)]
struct OneDisk(PathBuf);

#[async_trait::async_trait]
impl sbxd::templates::Templates for OneDisk {
    fn validate(&self, template: &str) -> sbxd::daemon::Result<()> {
        if template == "base" {
            Ok(())
        } else {
            Err(sbxd::daemon::Error::Invalid(format!(
                "unknown template {template:?}"
            )))
        }
    }

    async fn disk(&self, _: &str) -> sbxd::daemon::Result<sbxd::templates::TemplateDisk> {
        Ok(sbxd::templates::TemplateDisk {
            path: self.0.clone(),
            image: "sha256:test".into(),
        })
    }

    async fn state_disk(&self) -> sbxd::daemon::Result<PathBuf> {
        let state = self.0.with_file_name("state.img");
        std::fs::write(&state, b"state").unwrap();
        Ok(state)
    }
}

/// Tenant `n`'s sbxd, hosted, on `<runtime>/<n>/sbxd.sock`.
async fn tenant_sbxd(
    dir: &Path,
    runtime: &Path,
    n: i64,
) -> (
    oneshot::Sender<()>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let home = dir.join(format!("home{n}"));
    let mut paths = sbxd::paths::Paths::new(home.join("h"), Some(home.join("guest")));
    paths.ensure().unwrap();
    std::fs::create_dir_all(&paths.guest).unwrap();
    for asset in [paths.kernel(), paths.builder_disk(), paths.guest_init()] {
        std::fs::write(asset, b"asset").unwrap();
    }
    let disk = paths.guest.join("base.img");
    std::fs::write(&disk, b"disk").unwrap();
    let sock_dir = runtime.join(n.to_string());
    std::fs::create_dir_all(&sock_dir).unwrap();
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    paths.socket = sock_dir.join("sbxd.sock");
    let secrets = Arc::new(sbxd::secrets::FileStore::new(paths.secrets_file.clone()));
    let daemon = Arc::new(
        sbxd::daemon::Daemon::new(
            paths.clone(),
            Arc::new(FakeDriver::new()),
            Arc::new(OneDisk(disk)),
        )
        .unwrap()
        .with_secret_store(secrets)
        .with_workspace_root(home.join("workspaces")),
    );
    daemon.restore().await.unwrap();
    let listener = sbxd::bind_shared_socket(&paths.socket).await.unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let server = tokio::spawn(sbxd::serve_with(
        daemon,
        listener,
        sbxd::api::Access::owner_only(),
        async {
            let _ = rx.await;
        },
    ));
    (tx, server)
}

struct H {
    router: axum::Router,
    runtime: PathBuf,
    signer: Signer,
    store: Arc<Store>,
    tenants: Arc<Tenants>,
    meter: Arc<Meter>,
    sbxds: Vec<(
        oneshot::Sender<()>,
        tokio::task::JoinHandle<anyhow::Result<()>>,
    )>,
    _dir: tempfile::TempDir,
}

async fn harness() -> H {
    let mut h = hosted_router();
    for n in [1, 2] {
        h.sbxds
            .push(tenant_sbxd(h._dir.path(), &h.runtime, n).await);
    }
    h
}

// Kubernetes routes must work without any tenant daemon or listening socket.
fn hosted_router() -> H {
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("run");
    let store = Arc::new(Store::memory().unwrap());
    let quota = Quota {
        max_sandboxes: 2,
        max_running: 1,
        max_cpus: 8,
        max_memory_mib: 16384,
    };
    // The test's sbxds run as this test, so that is each tenant's uid.
    let me = nix::unistd::geteuid().as_raw();
    store.add(1, "pat@example.com", me, quota, 0).unwrap();
    store.add(2, "sam@example.com", me, quota, 0).unwrap();
    let signer = Signer::new("k1");
    let keys = MemKeys::new(signer.jwks.clone());
    let access = Arc::new(CfAccess::new(
        app(),
        Box::new(keys),
        store.clone(),
        ["admin@example.com".to_owned()],
    ));
    let audit = Arc::new(crate::audit::Audit::open(&dir.path().join("audit")).unwrap());
    let tenants = Tenants::new(store.clone(), runtime.clone(), Some(audit.clone()));
    let server = sbx_web::Server::new(
        access,
        tenants.clone(),
        sbx_web::Guard::new([HOST.to_owned()], true),
        "test",
    );
    let meter = Arc::new(Meter::default());
    let admin = crate::admin::Admin {
        store: store.clone(),
        meter: meter.clone(),
        tenants: tenants.clone(),
        audit: Some(audit),
    };
    let state = server.state().clone();
    let server = server.with_routes(crate::admin::routes(admin, state));
    H {
        router: server.router(),
        runtime,
        signer,
        store,
        tenants,
        meter,
        sbxds: Vec::new(),
        _dir: dir,
    }
}

impl H {
    async fn call(
        &self,
        who: Option<&str>,
        method: &str,
        path: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, HOST)
            .header(header::ORIGIN, format!("https://{HOST}"))
            .header("x-sbx-request", "1")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(email) = who {
            req = req.header(HEADER, self.signer.token(email));
        }
        let body = if body.is_null() {
            Body::empty()
        } else {
            Body::from(body.to_string())
        };
        let resp = self
            .router
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn rpc(&self, who: &str, call: &str, body: Value) -> (StatusCode, Value) {
        self.call(Some(who), "POST", &format!("/api/v1/rpc/{call}"), body)
            .await
    }

    async fn shutdown(self) {
        for (stop, server) in self.sbxds {
            let _ = stop.send(());
            server.await.unwrap().unwrap();
        }
    }
}

const PAT: &str = "pat@example.com";
const SAM: &str = "sam@example.com";
const ADMIN: &str = "admin@example.com";

#[tokio::test]
async fn tenants_never_see_each_other() {
    let h = harness().await;
    let (s, me) = h.call(Some(PAT), "GET", "/api/v1/me", Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["mode"], "hosted");
    assert_eq!(me["tenant"], "t1");

    let (s, sb) = h
        .rpc(
            PAT,
            "Sandboxes/Create",
            json!({"template": "base", "name": "demo"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{sb}");
    assert!(sb["workspace"].as_str().unwrap().contains("home1"), "{sb}");
    let (s, _) = h
        .rpc(
            PAT,
            "Secrets/Set",
            json!({"service": "anthropic", "value": "sk-ant-pat-only"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);

    // Sam's own sbxd knows nothing of them.
    let (_, list) = h.rpc(SAM, "Sandboxes/List", json!({})).await;
    assert_eq!(list, json!({}), "sam sees no sandboxes");
    let (s, e) = h
        .rpc(SAM, "Sandboxes/Get", json!({"sandbox": "demo"}))
        .await;
    assert_eq!(
        (s, e["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("NOT_FOUND"))
    );
    let (_, secrets) = h.rpc(SAM, "Secrets/List", json!({})).await;
    assert!(
        secrets.get("secrets").is_none(),
        "sam has no secrets: {secrets}"
    );
    let (s, _) = h
        .rpc(SAM, "Sandboxes/Remove", json!({"sandbox": "demo"}))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Pat's are still there, and the value never comes back.
    let (_, list) = h.rpc(PAT, "Sandboxes/List", json!({})).await;
    assert_eq!(list["sandboxes"].as_array().unwrap().len(), 1);
    let (_, secrets) = h.rpc(PAT, "Secrets/List", json!({})).await;
    assert_eq!(secrets["secrets"].as_array().unwrap().len(), 1, "{secrets}");
    assert!(!secrets.to_string().contains("sk-ant-pat-only"));
    h.shutdown().await;
}

#[tokio::test]
async fn nothing_names_the_host() {
    let h = harness().await;
    for (why, body) in [
        (
            "workspace",
            json!({"template": "base", "name": "a", "workspace": "/etc"}),
        ),
        (
            "mounts",
            json!({"template": "base", "name": "a", "mounts": [{"hostPath": "/etc"}]}),
        ),
        (
            "clone",
            json!({"template": "base", "name": "a", "gitClone": true}),
        ),
        (
            "publish",
            json!({"template": "base", "name": "a", "publish": ["8080"]}),
        ),
    ] {
        let (s, e) = h.rpc(PAT, "Sandboxes/Create", body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{why}: {e}");
    }
    let (s, _) = h
        .rpc(
            PAT,
            "Sandboxes/PublishPorts",
            json!({"sandbox": "x", "specs": ["8080"]}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // A name is made up when none is given.
    let (s, sb) = h
        .rpc(PAT, "Sandboxes/Create", json!({"template": "base"}))
        .await;
    assert_eq!(s, StatusCode::OK, "{sb}");
    assert!(sb["name"].as_str().unwrap().starts_with("base-"));
    // Repositories: https only, checked before anything is made.
    let (s, _) = h
        .call(
            Some(PAT),
            "POST",
            "/api/v1/rpc/Sandboxes/Create?repository=git%40github.com%3Aa%2Fb.git",
            json!({"template": "base", "name": "r"}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    h.shutdown().await;
}

#[tokio::test]
async fn quotas_hold() {
    let h = harness().await;
    for name in ["a", "b"] {
        let (s, e) = h
            .rpc(
                PAT,
                "Sandboxes/Create",
                json!({"template": "base", "name": name}),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{e}");
    }
    let (s, e) = h
        .rpc(
            PAT,
            "Sandboxes/Create",
            json!({"template": "base", "name": "c"}),
        )
        .await;
    assert_eq!(
        (s, e["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("QUOTA"))
    );
    assert!(
        e["message"].as_str().unwrap().contains("2 sandboxes"),
        "{e}"
    );
    // Asking again for one that exists is not a new one.
    let (s, _) = h
        .rpc(
            PAT,
            "Sandboxes/Create",
            json!({"template": "base", "name": "a"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);

    let (s, e) = h.rpc(PAT, "Sandboxes/Start", json!({"sandbox": "a"})).await;
    assert_eq!(s, StatusCode::OK, "{e}");
    let (s, e) = h.rpc(PAT, "Sandboxes/Start", json!({"sandbox": "b"})).await;
    assert_eq!(
        (s, e["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("QUOTA"))
    );
    // Starting one that runs is fine.
    let (s, _) = h.rpc(PAT, "Sandboxes/Start", json!({"sandbox": "a"})).await;
    assert_eq!(s, StatusCode::OK);
    // Sam's quota is Sam's own.
    let (s, _) = h
        .rpc(
            SAM,
            "Sandboxes/Create",
            json!({"template": "base", "name": "a"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);

    // The meter counts what runs, once per slot.
    let now = crate::meter::unix_now();
    assert_eq!(h.meter.tick(&h.store, &h.tenants, now).await, 1);
    assert_eq!(h.meter.tick(&h.store, &h.tenants, now).await, 0);
    let used = h.store.usage(0, now + 1).unwrap();
    assert_eq!(used.len(), 1);
    assert_eq!((used[0].0, used[0].1.running_seconds), (1, 15));
    assert_eq!(h.meter.latest()[&1].running, 1);
    h.shutdown().await;
}

#[tokio::test]
async fn sign_in_and_provisioning() {
    let h = harness().await;
    let (s, _) = h.call(None, "GET", "/api/v1/me", Value::Null).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, e) = h
        .call(Some("nobody@example.com"), "GET", "/api/v1/me", Value::Null)
        .await;
    assert_eq!(
        (s, e["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("NOT_PROVISIONED"))
    );

    let (s, me) = h.call(Some(ADMIN), "GET", "/api/v1/me", Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["admin"], true);
    assert!(me.get("tenant").is_none());
    let (s, e) = h.rpc(ADMIN, "Sandboxes/List", json!({})).await;
    assert_eq!(
        (s, e["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("NOT_PROVISIONED"))
    );
    // Not an admin: no admin API.
    let (s, _) = h
        .call(Some(PAT), "GET", "/api/v1/admin/tenants", Value::Null)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    h.shutdown().await;
}

#[tokio::test]
async fn kubernetes_requires_an_active_hosted_tenant() {
    const INDEX: &str = "/api/v1/kubernetes";
    const CLUSTER: &str = "/api/v1/kubernetes/workbench";
    const GET: &str = "/api/v1/rpc/Policies/Get?cluster=workbench";
    const ADD: &str = "/api/v1/rpc/Policies/AddRules?cluster=workbench";
    const EDIT: &str = "/api/v1/rpc/Policies/AddRules?cluster=workbench&replaceId=abcdef0123456789abcdef0123456789";
    const REMOVE: &str = "/api/v1/rpc/Policies/RemoveRules?cluster=workbench";
    let sandbox = json!({"sandbox":"0123456789abcdef0123456789abcdef"});
    let removal = json!({"sandbox":"0123456789abcdef0123456789abcdef","resource":"example.com"});
    let rule = json!({
        "sandbox":"0123456789abcdef0123456789abcdef",
        "decision":"DECISION_DENY", "resources":["example.com"]
    });
    let h = hosted_router();
    let invalid = json!({"action": "list", "tenant": "t2"});

    // Only exercise discovery and a dispatchable POST when profiles are
    // disabled. Never use an operator's SSH configuration in this test.
    if std::env::var_os("SBX_KUBE_PROFILES").is_none() {
        assert_eq!(
            h.call(Some(PAT), "GET", INDEX, Value::Null).await,
            (StatusCode::OK, json!({"clusters": []}))
        );
        let (s, e) = h
            .call(Some(PAT), "POST", CLUSTER, json!({"action": "list"}))
            .await;
        assert_eq!(
            (s, e["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("NOT_FOUND"))
        );
        for (path, body) in [
            (GET, &sandbox),
            (ADD, &rule),
            (EDIT, &rule),
            (REMOVE, &removal),
        ] {
            let (s, e) = h.call(Some(PAT), "POST", path, body.clone()).await;
            assert_eq!(
                (s, e["message"].as_str()),
                (StatusCode::NOT_FOUND, Some("Unknown Kubernetes cluster"))
            );
        }
    }
    let (s, e) = h.call(Some(PAT), "POST", CLUSTER, invalid.clone()).await;
    assert_eq!(
        (s, e["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("INVALID_ARGUMENT"))
    );

    // The same signed-in tenant loses access before body validation.
    h.store
        .set_state(1, crate::store::TenantState::Suspended)
        .unwrap();
    for (who, status, code) in [
        (None, StatusCode::UNAUTHORIZED, "UNAUTHENTICATED"),
        (
            Some("nobody@example.com"),
            StatusCode::FORBIDDEN,
            "NOT_PROVISIONED",
        ),
        // Access admits the administrator, but it has no tenant mapping.
        (Some(ADMIN), StatusCode::FORBIDDEN, "PERMISSION_DENIED"),
        (Some(PAT), StatusCode::FORBIDDEN, "PERMISSION_DENIED"),
    ] {
        for (method, path, body) in [
            ("GET", INDEX, Value::Null),
            (
                "GET",
                "/api/v1/kubernetes/workbench/terminal/0123456789abcdef0123456789abcdef",
                Value::Null,
            ),
            ("POST", CLUSTER, invalid.clone()),
            ("POST", GET, sandbox.clone()),
            ("POST", ADD, rule.clone()),
            ("POST", EDIT, rule.clone()),
            ("POST", REMOVE, removal.clone()),
        ] {
            let (s, e) = h.call(who, method, path, body).await;
            assert_eq!(
                (s, e["code"].as_str()),
                (status, Some(code)),
                "{who:?} {method} {path}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires an explicit t1-only lab profile and a running disposable guest"]
async fn kubernetes_live_lab() {
    const CLUSTER: &str = "/api/v1/kubernetes/workbench";
    let id = std::env::var("SBX_KUBE_LIVE_ID").expect("set the disposable guest ID");
    let name = std::env::var("SBX_KUBE_LIVE_NAME").expect("set the disposable guest name");
    let h = hosted_router();
    let list = json!({"action":"list"});
    let (status, inventory) = h.call(Some(PAT), "POST", CLUSTER, list).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        inventory["sandboxes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == id && s["state"] == "running" && s["name"] == name)
    );
    let command = json!({"action":"exec","id":id,"argv":["id","-u"]});
    assert_eq!(
        h.call(Some(SAM), "POST", CLUSTER, command.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, reply) = h.call(Some(PAT), "POST", CLUSTER, command.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reply["exitCode"], 0);
    assert_eq!(reply["output"], "2001\n");
    h.store
        .set_state(1, crate::store::TenantState::Suspended)
        .unwrap();
    assert_eq!(
        h.call(Some(PAT), "POST", CLUSTER, command).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn admins_change_quotas_and_suspend() {
    let h = harness().await;
    let (s, _) = h
        .rpc(
            PAT,
            "Sandboxes/Create",
            json!({"template": "base", "name": "a"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = h.rpc(PAT, "Sandboxes/Start", json!({"sandbox": "a"})).await;
    assert_eq!(s, StatusCode::OK);

    let (s, list) = h
        .call(Some(ADMIN), "GET", "/api/v1/admin/tenants", Value::Null)
        .await;
    assert_eq!(s, StatusCode::OK);
    let ts = list["tenants"].as_array().unwrap();
    assert_eq!(ts.len(), 2);
    assert_eq!(ts[0]["id"], "t1");
    assert_eq!(ts[0]["quota"]["maxMemoryMib"], "16384");
    assert!(ts[0].get("uid").is_none() && ts[0].get("n").is_none());

    let q = json!({"maxSandboxes": 9, "maxRunning": 3, "maxCpus": 8, "maxMemoryMib": "16384"});
    let (s, t) = h
        .call(
            Some(ADMIN),
            "PUT",
            "/api/v1/admin/tenants/t1/quota",
            q.clone(),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert_eq!(t["quota"]["maxRunning"], 3);
    let mut bad = q.clone();
    bad["extra"] = json!(1);
    let (s, _) = h
        .call(Some(ADMIN), "PUT", "/api/v1/admin/tenants/t1/quota", bad)
        .await;
    assert!(s.is_client_error());
    let (s, _) = h
        .call(Some(ADMIN), "PUT", "/api/v1/admin/tenants/t9/quota", q)
        .await;
    assert!(s.is_client_error());

    // Suspend: calls refused, what ran is stopped.
    let (s, t) = h
        .call(
            Some(ADMIN),
            "POST",
            "/api/v1/admin/tenants/t1/suspend",
            json!({}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert_eq!(t["state"], "suspended");
    let (s, me) = h.call(Some(PAT), "GET", "/api/v1/me", Value::Null).await;
    assert_eq!((s, me["suspended"].as_bool()), (StatusCode::OK, Some(true)));
    let (s, e) = h.rpc(PAT, "Sandboxes/List", json!({})).await;
    assert_eq!(
        (s, e["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("SUSPENDED"))
    );
    let mut c = h.tenants.client_for(1).await.unwrap();
    let list = c
        .sandboxes
        .list(sbx_proto::v1::ListRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(
        list.sandboxes
            .iter()
            .all(|s| !crate::quota::holds_host(s.state()))
    );

    let (s, _) = h
        .call(
            Some(ADMIN),
            "POST",
            "/api/v1/admin/tenants/t1/resume",
            json!({}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = h.rpc(PAT, "Sandboxes/List", json!({})).await;
    assert_eq!(s, StatusCode::OK);

    let (s, u) = h
        .call(
            Some(ADMIN),
            "GET",
            "/api/v1/admin/usage?days=7",
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{u}");
    let (s, _) = h
        .call(
            Some(ADMIN),
            "GET",
            "/api/v1/admin/usage?days=0",
            Value::Null,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    h.shutdown().await;
}

#[tokio::test]
async fn a_socket_served_by_another_user_is_not_used() {
    let h = harness().await;
    // Tenant 3's socket directory leads to tenant 1's sbxd, which runs as
    // another uid than tenant 3's: nothing is sent to it.
    let me = nix::unistd::geteuid().as_raw();
    h.store
        .add(3, "kim@example.com", me + 1, Quota::default(), 0)
        .unwrap();
    std::os::unix::fs::symlink(h.runtime.join("1"), h.runtime.join("3")).unwrap();
    let (s, e) = h.rpc("kim@example.com", "Sandboxes/List", json!({})).await;
    assert_eq!(
        (s, e["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("UNAVAILABLE")),
        "{e}"
    );
    h.shutdown().await;
}

#[tokio::test]
async fn calls_at_once_cannot_share_one_slot_of_quota() {
    let h = harness().await;
    let creates = (0..6).map(|i| {
        let h = &h;
        async move {
            h.rpc(
                PAT,
                "Sandboxes/Create",
                json!({"template": "base", "name": format!("s{i}")}),
            )
            .await
            .0
        }
    });
    let got = futures::future::join_all(creates).await;
    let made = got.iter().filter(|s| **s == StatusCode::OK).count();
    let refused = got
        .iter()
        .filter(|s| **s == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!((made, refused), (2, 4), "{got:?}");

    let (_, list) = h.rpc(PAT, "Sandboxes/List", json!({})).await;
    let names: Vec<String> = list["sandboxes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap().to_owned())
        .collect();
    let started = futures::future::join_all(names.iter().map(|n| {
        let h = &h;
        async move { h.rpc(PAT, "Sandboxes/Start", json!({"sandbox": n})).await.0 }
    }))
    .await;
    assert_eq!(
        started.iter().filter(|s| **s == StatusCode::OK).count(),
        1,
        "max_running is 1: {started:?}"
    );
    h.shutdown().await;
}

#[tokio::test]
async fn live_views_are_capped_per_tenant() {
    let h = harness().await;
    let open = |who: &'static str| {
        let req = Request::builder()
            .uri("/api/v1/stream/activity")
            .header(header::HOST, HOST)
            .header(HEADER, h.signer.token(who))
            .body(Body::empty())
            .unwrap();
        h.router.clone().oneshot(req)
    };
    let mut held = Vec::new();
    for _ in 0..crate::backend::STREAMS_PER_TENANT {
        let r = open(PAT).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        held.push(r);
    }
    assert_eq!(
        open(PAT).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    // Another tenant's views are its own.
    assert_eq!(open(SAM).await.unwrap().status(), StatusCode::OK);
    // Closing one frees its slot.
    held.pop();
    assert_eq!(open(PAT).await.unwrap().status(), StatusCode::OK);
    drop(held);
    h.shutdown().await;
}

#[tokio::test]
async fn kubernetes_upgrade_shares_the_tenant_terminal_limit() {
    use hyper_util::{rt::TokioIo, service::TowerToHyperService};
    use sbx_web::{Backend, Principal};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    let h = hosted_router();
    let pat = Principal {
        id: PAT.to_owned(),
        email: Some(PAT.to_owned()),
        tenant: Some("t1".into()),
        admin: false,
        suspended: false,
    };
    let _held: Vec<_> = (0..crate::backend::TERMINALS_PER_TENANT)
        .map(|_| h.tenants.terminal_permit(&pat).unwrap())
        .collect();
    let (a, mut b) = duplex(16384);
    let task = tokio::spawn(
        hyper::server::conn::http1::Builder::new()
            .keep_alive(false)
            .serve_connection(TokioIo::new(a), TowerToHyperService::new(h.router.clone()))
            .with_upgrades(),
    );
    const WS_NONCE: &str = "dGhlIHNhbXBsZSBub25jZQ=="; // RFC 6455 handshake example
    let request = format!(
        "GET /api/v1/kubernetes/workbench/terminal/0123456789abcdef0123456789abcdef HTTP/1.1\r\n\
         Host: {HOST}\r\nOrigin: https://{HOST}\r\n{HEADER}: {}\r\n\
         Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: {WS_NONCE}\r\n\r\n",
        h.signer.token(PAT)
    );
    b.write_all(request.as_bytes()).await.unwrap();
    let mut reply = String::new();
    b.read_to_string(&mut reply).await.unwrap();
    task.await.unwrap().unwrap();
    assert!(reply.starts_with("HTTP/1.1 429 "));
    assert!(reply.contains("terminals are open"));
}
