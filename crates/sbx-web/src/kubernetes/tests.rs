//! Offline. HTTP requests use Router::oneshot. SSH is inspected but never run.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::{Authenticator, Backend, Call, Guard, Hold, Server};
use axum::body::Body;
use http::{HeaderMap, StatusCode, header};
use http_body_util::BodyExt;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path as FsPath;
use std::sync::Mutex;
use std::time::Duration;
use tokio::process::Command;
use tower::ServiceExt;

const ID: &str = "0123456789abcdef0123456789abcdef";
const KEY: &str = "fedcba9876543210fedcba9876543210";

fn request(body: Value) -> Request {
    serde_json::from_value(body).unwrap()
}

fn reply(value: Value) -> Vec<u8> {
    format!("{}\n", json!({"result":value})).into_bytes()
}

fn profile(tenant: &str, role: &str, path: &FsPath) -> Value {
    json!({"name":"workbench","tenant":tenant,"role":role,"sshConfig":path,"alias":"p1-workbench"})
}

fn file(path: &FsPath, content: Value) {
    fs::write(path, content.to_string()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn strict_requests_and_exact_argv_budget() {
    for value in [
        json!({"action":"purge","id":ID}),
        json!({"action":"list","alias":"other"}),
        json!({"action":"list","tenant":"local"}),
        json!({"action":"create","name":"a","requestId":KEY,"mounts":[]}),
        json!({"action":"create","name":"a","requestId":KEY,"network":true}),
        json!({"action":"create","name":"a","requestId":KEY,"policy":"agent-https"}),
        json!({"action":"create","name":"a","requestId":KEY,"saveMode":"disk"}),
        json!({"action":"create","name":"a","requestId":KEY,"auth":{}}),
        json!({"action":"create","name":"X","requestId":KEY}),
        json!({"action":"create","name":"a".repeat(33),"requestId":KEY}),
        json!({"action":"start","id":ID}),
        json!({"action":"remove","id":ID,"requestId":KEY,"purge":true}),
        json!({"action":"stop","id":ID,"requestId":KEY.to_uppercase()}),
        json!({"action":"events","id":"0"}),
        json!({"action":"operation","id":ID,"sshConfig":"/tmp/other"}),
        json!({"action":"exec","id":ID,"argv":[]}),
        json!({"action":"exec","id":ID,"argv":[""]}),
        json!({"action":"exec","id":ID,"argv":["a\0b"]}),
        json!({"action":"exec","id":ID,"argv":["\"".repeat(4095)]}),
    ] {
        assert!(serde_json::from_value::<Request>(value).map_or(true, |r| r.line().is_err()));
    }
    let exec = |s: String| request(json!({"action":"exec","id":ID,"argv":[s]})).line();
    assert!(exec("a".repeat(8188)).is_ok());
    assert!(exec("a".repeat(8189)).is_err());
    assert!(exec("é".repeat(4094)).is_ok());
    assert!(exec("é".repeat(4095)).is_err());
    let two = |n| request(json!({"action":"exec","id":ID,"argv":["a","b".repeat(n)]})).line();
    assert!(two(8184).is_ok());
    assert!(two(8185).is_err());
    assert!(
        request(json!({"action":"exec","id":ID,"argv":vec!["x";257]}))
            .line()
            .is_err()
    );
    let body = json!({"action":"exec","id":ID,"argv":["sh","-lc","ls\npwd"]});
    let line = request(body.clone()).line().unwrap();
    assert_eq!(line.last(), Some(&b'\n'));
    assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1);
    assert_eq!(serde_json::from_slice::<Value>(&line).unwrap(), body);
}

#[test]
fn roles_and_stable_request_ids() {
    let viewer: Profile =
        serde_json::from_value(profile("t1", "viewer", FsPath::new("/config"))).unwrap();
    let operator: Profile =
        serde_json::from_value(profile("local", "operator", FsPath::new("/config"))).unwrap();
    let check = |req: &Request, read: bool| {
        assert_eq!(
            authorize(std::slice::from_ref(&viewer), "workbench", req.call()).is_ok(),
            read
        );
        assert!(authorize(std::slice::from_ref(&operator), "workbench", req.call()).is_ok());
        assert!(authorize(std::slice::from_ref(&operator), "other", req.call()).is_err());
    };
    check(&request(json!({"action":"list"})), true);
    for action in ["operation", "events"] {
        check(&request(json!({"action":action,"id":ID})), true);
    }
    check(
        &request(json!({"action":"exec","id":ID,"argv":["ls"]})),
        false,
    );
    for action in [
        "create", "start", "stop", "save", "resume", "remove", "restore",
    ] {
        let body = if action == "create" {
            json!({"action":action,"name":"a-9","requestId":KEY})
        } else {
            json!({"action":action,"id":ID,"requestId":KEY})
        };
        let req = request(body.clone());
        check(&req, false);
        let line = req.line().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&line).unwrap(), body);
        assert_eq!(request(body).line().unwrap(), line);
        let mut op = json!({"id":KEY,"sandboxId":ID,"action":action,"state":"queued","message":"","createdAt":1});
        let raw = reply(op.clone());
        assert_eq!(req.response(&raw).unwrap(), op);
        assert_eq!(
            request(json!({"action":"operation","id":KEY}))
                .response(&raw)
                .unwrap(),
            op
        );
        assert!(
            request(json!({"action":"operation","id":ID}))
                .response(&raw)
                .is_err()
        );
        op["sandboxId"] = json!(KEY);
        if action != "create" {
            assert!(req.response(&reply(op.clone())).is_err());
        }
        op["state"] = json!("pending");
        assert!(req.response(&reply(op)).is_err());
    }
}

#[test]
fn raw_inventory_and_strict_remote_schema() {
    let list = request(json!({"action":"list"}));
    let sandbox = json!({"id":ID,"name":"abc","state":"retained","createdAt":42});
    let inventory = json!({"sandboxes":[sandbox],"operations":[],"capacity":2,
        "template":"ubuntu-24.04","policy":"deny-all","retention":"workspace"});
    assert_eq!(list.response(&reply(inventory.clone())).unwrap(), inventory);
    for (field, bad) in [
        ("capacity", json!(3)),
        ("policy", json!("allow-all")),
        ("retention", json!("root")),
        ("template", json!("custom")),
        ("extra", json!(true)),
        ("sandboxes", json!([sandbox, sandbox])),
        ("sandboxes", json!([sandbox, sandbox, sandbox])),
    ] {
        let mut invalid = inventory.clone();
        invalid[field] = bad;
        assert!(list.response(&reply(invalid)).is_err());
    }
    for (field, bad) in [
        ("name", json!("../bad")),
        ("state", json!("gone")),
        ("createdAt", json!(-1)),
        ("id", json!(ID.to_uppercase())),
        ("token", json!("hidden")),
    ] {
        let mut invalid = inventory.clone();
        invalid["sandboxes"][0][field] = bad;
        assert!(list.response(&reply(invalid)).is_err());
    }
    let events = request(json!({"action":"events","id":ID}));
    let event = json!({"events":[
        {"at":2,"kind":"started","message":"boot"},
        {"at":3,"kind":"network","message":"Allowed DNS lookup"},
        {"at":4,"kind":"network","message":"Allowed connection to port 443"}
    ]});
    assert_eq!(events.response(&reply(event.clone())).unwrap(), event);
    assert!(
        events
            .response(&reply(json!({"events":[{"at":2}]})))
            .is_err()
    );
}

fn disk_inventory() -> Value {
    json!({
        "capacity":3, "available":0, "policy":"agent-https", "saveMode":"disk",
        "template":"ubuntu-24.04", "templates":["base","claude","codex"],
        "retention":"workspace", "operations":[],
        "sandboxes":[
            {"id":ID,"name":"agent","state":"running","createdAt":1,
             "template":"claude","policy":"agent-https","saveMode":"disk"},
            {"id":KEY,"name":"base","state":"saved","createdAt":2,
             "template":"base","policy":"deny-all","saveMode":"disk"},
            {"id":"a".repeat(32),"name":"legacy","state":"saved","createdAt":3,
             "template":"codex","policy":"deny-all","saveMode":"ram"}
        ]
    })
}

#[test]
fn disk_inventory_preserves_reported_slots_and_mixed_guests() {
    let list = request(json!({"action":"list"}));
    let mut data = disk_inventory();
    for (count, max) in [(3, 0), (2, 1), (1, 2), (0, 2)] {
        data["sandboxes"].as_array_mut().unwrap().truncate(count);
        if count == 1 {
            data["sandboxes"][0]["state"] = json!("saved");
        }
        for free in 0..=max {
            data["available"] = json!(free);
            assert_eq!(list.response(&reply(data.clone())).unwrap(), data);
        }
        data["available"] = json!(max + 1);
        assert!(list.response(&reply(data.clone())).is_err());
    }
}

#[test]
fn reject_partial_or_inconsistent_inventory_capabilities() {
    let list = request(json!({"action":"list"}));
    let reject = |data: Value| {
        let err = list.response(&reply(data)).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_GATEWAY);
        assert_eq!(err.code, "DATA_LOSS");
    };
    for (field, value) in [
        ("available", json!(-1)),
        ("available", json!(null)),
        ("available", json!("0")),
        ("capacity", json!(4)),
        ("policy", json!("deny-all")),
        ("saveMode", json!("ram")),
        ("retention", json!("system")),
    ] {
        let mut data = disk_inventory();
        data[field] = value;
        reject(data);
    }
    for field in ["available", "saveMode"] {
        let mut data = disk_inventory();
        data.as_object_mut().unwrap().remove(field);
        reject(data);
    }
    for field in ["policy", "saveMode"] {
        let mut data = disk_inventory();
        data["sandboxes"][1].as_object_mut().unwrap().remove(field);
        reject(data);
    }
    for (field, value) in [
        ("template", "base"),
        ("template", "ubuntu-24.04"),
        ("policy", "allow-all"),
        ("saveMode", "ram"),
        ("saveMode", "unknown"),
    ] {
        let mut data = disk_inventory();
        data["sandboxes"][0][field] = json!(value);
        reject(data);
    }
    let mut data = disk_inventory();
    let mut extra = data["sandboxes"][1].clone();
    extra["name"] = json!("extra");
    extra["id"] = json!("b".repeat(32));
    data["sandboxes"].as_array_mut().unwrap().push(extra);
    reject(data);
    let mut data = disk_inventory();
    data["sandboxes"][0]
        .as_object_mut()
        .unwrap()
        .remove("template");
    reject(data);
    let mut legacy = json!({"sandboxes":[],"operations":[],"capacity":2,
        "template":"ubuntu-24.04","policy":"deny-all","retention":"workspace"});
    legacy["available"] = json!(0);
    reject(legacy.clone());
    legacy.as_object_mut().unwrap().remove("available");
    legacy["sandboxes"] = json!([disk_inventory()["sandboxes"][2]]);
    reject(legacy);
}

#[test]
fn single_line_exec_and_safe_errors() {
    let exec = request(json!({"action":"exec","id":ID,"argv":["ls"]}));
    let output = json!({"exitCode":3,"output":"line 1\nline 2\n"});
    let line = reply(output.clone());
    assert_eq!(exec.response(&line).unwrap(), output);
    for bad in [
        reply(json!({"exitCode":0,"output":"\u{1b}[4m"})),
        reply(json!({"exitCode":0,"output":"x".repeat(262144)})),
        reply(json!([0, "positional"])),
        [line.clone(), line.clone()].concat(),
        b"{\"result\":{\"exitCode\":0,\"output\":\"private\"},\"error\":{}}\n".to_vec(),
        b"{\"error\":{\"code\":\"MADE_UP\",\"message\":\"private\"}}\n".to_vec(),
        b"{\"error\":{\"code\":\"NOT_FOUND\",\"message\":\"private\\n\"}}\n".to_vec(),
        b"private\n".to_vec(),
    ] {
        let error = exec.response(&bad).unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_GATEWAY);
        assert!(!error.message.contains("private"));
    }
    let error = exec
        .response(b"{\"error\":{\"code\":\"NOT_FOUND\",\"message\":\"No sandbox\"}}\n")
        .unwrap_err();
    assert_eq!(error, ApiError::not_found("No sandbox"));
}

#[test]
fn local_profile_default_is_private_optional_and_never_used_for_hosted_access() {
    let dir = tempfile::tempdir().unwrap();
    let uid = dir.path().metadata().unwrap().uid();
    let config = dir.path().join("profiles.json");
    let ssh = dir.path().join("ssh");
    let load = |path, account| profiles::configured(path, Some(&config), uid, account);
    assert!(load(None, "local").unwrap().is_empty());
    file(&ssh, json!({}));
    let local = profile("local", "operator", &ssh);
    let mut hosted = profile("t1", "viewer", &ssh);
    hosted["alias"] = json!("other");
    file(&config, json!({"profiles":[local, hosted]}));
    assert_eq!(load(None, "local").unwrap()[0].name, "workbench");
    assert!(load(None, "t1").unwrap().is_empty());
    let explicit = dir.path().join("selected.json");
    assert!(load(Some(explicit.clone()), "local").is_err());
    file(&explicit, json!({"profiles":[]}));
    assert!(load(Some(explicit), "local").unwrap().is_empty());
    fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load(None, "local").is_err());
    fs::remove_file(&config).unwrap();
    std::os::unix::fs::symlink(dir.path().join("absent"), &config).unwrap();
    assert!(load(None, "local").is_err());
}

#[tokio::test]
async fn profiles_are_private_and_exact() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("profiles");
    let ssh = dir.path().join("ssh");
    let uid = dir.path().metadata().unwrap().uid();
    let (peer, _other) = tokio::net::UnixStream::pair().unwrap();
    assert_eq!(peer.peer_cred().unwrap().uid(), uid);
    let local = profile("local", "operator", &ssh);
    let mut hosted = profile("t1", "viewer", &ssh);
    file(&ssh, json!({}));
    let load = |account: &str| profiles::read(&config, uid, account);
    hosted["alias"] = json!("P1-WORKBENCH");
    file(&config, json!({"profiles":[local,hosted]}));
    assert!(load("t1").is_err());
    hosted["alias"] = json!("p1-t1");
    file(&config, json!({"profiles":[local,hosted]}));
    let visible = load("local").unwrap();
    assert_eq!(discovery(&[]), json!({"clusters":[]}));
    assert_eq!(
        discovery(&visible),
        json!({"clusters":[{"name":"workbench","role":"operator"}]})
    );
    assert_eq!(
        discovery(&load("t1").unwrap()),
        json!({"clusters":[{"name":"workbench","role":"viewer"}]})
    );
    assert!(matches!(load("t2"),Err(e) if e.status == StatusCode::FORBIDDEN));
    let command = transport::ssh(&visible[0]);
    let cmd = command.as_std();
    assert_eq!(cmd.get_program(), "/usr/bin/ssh");
    let args: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
    assert_eq!(
        args,
        [
            "-F",
            ssh.canonicalize().unwrap().to_str().unwrap(),
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=6",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "ControlPath=none",
            "-o",
            "IdentitiesOnly=yes",
            "p1-workbench",
            "sbx-kubernetes-v1"
        ]
    );
    let socket = std::env::var_os("SSH_AUTH_SOCK");
    assert_eq!(cmd.get_envs().count(), usize::from(socket.is_some()));
    assert!(
        cmd.get_envs()
            .all(|(k, v)| k == "SSH_AUTH_SOCK" && v == socket.as_deref())
    );
    for path in [&config, &ssh] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load("local").is_err());
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let link = dir.path().join("link");
    symlink(&ssh, &link).unwrap();
    for (k, v) in [
        ("sshConfig", json!(link)),
        ("alias", json!("-Fother")),
        ("key", json!("extra")),
        ("sshConfig", json!("relative")),
        ("role", json!("admin")),
        ("tenant", json!("t01")),
    ] {
        let mut bad = local.clone();
        bad[k] = v;
        file(&config, json!({"profiles":[bad]}));
        assert!(load("local").is_err());
    }
    file(&config, json!({"profiles":[local,local]}));
    assert!(load("local").is_err());
}

#[tokio::test]
async fn bounded_subprocess_and_eof() {
    async fn run(script: &str, deadline: Duration) -> Result<Vec<u8>, ApiError> {
        let mut cmd = Command::new("/bin/sh");
        cmd.env_clear().args(["-c", script]);
        transport::exchange(cmd, b"one\n".to_vec(), deadline).await
    }
    let ordinary = Duration::from_secs(3);
    assert_eq!(
        run("read -r a && ! read -r b && printf '%s' \"$a\"", ordinary)
            .await
            .unwrap(),
        b"one"
    );
    let e = run("echo private >&2; echo private; exit 1", ordinary)
        .await
        .unwrap_err();
    assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!e.message.contains("private"));
    assert!(
        run("exec /bin/dd if=/dev/zero bs=262145 count=1", ordinary)
            .await
            .is_err()
    );
    assert_eq!(
        run("exec /bin/sleep 3", Duration::from_millis(50))
            .await
            .unwrap_err()
            .status,
        StatusCode::GATEWAY_TIMEOUT
    );
}

#[derive(Debug)]
struct Fixture {
    principal: Principal,
    mode: Mode,
    audit: Mutex<Vec<(Call, String, bool)>>,
}

#[async_trait::async_trait]
impl Authenticator for Fixture {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Principal, ApiError> {
        if headers.contains_key(header::COOKIE) {
            Ok(self.principal.clone())
        } else {
            Err(ApiError::unauthenticated("missing session"))
        }
    }
}

#[async_trait::async_trait]
impl Backend for Fixture {
    fn mode(&self) -> Mode {
        self.mode
    }

    async fn client(&self, _: &Principal) -> Result<sbx_proto::local::Client, ApiError> {
        panic!("Kubernetes must never route to sbxd")
    }

    async fn prepare(
        &self,
        _: &Principal,
        _: Call,
        _: &Params,
        req: &mut (dyn std::any::Any + Send),
    ) -> Result<Hold, ApiError> {
        assert!(req.is::<()>());
        Err(ApiError::exhausted("rate limited"))
    }

    fn audit(&self, _: &Principal, call: Call, target: &str, result: Result<(), &ApiError>) {
        self.audit
            .lock()
            .unwrap()
            .push((call, target.into(), result.is_ok()));
    }

    async fn ready(&self) -> bool {
        true
    }
}

impl Fixture {
    fn new(mode: Mode, principal: Principal) -> Arc<Self> {
        Arc::new(Self {
            principal,
            mode,
            audit: Mutex::default(),
        })
    }

    async fn send(
        self: &Arc<Self>,
        method: &str,
        path: &str,
        body: &str,
        cookie: bool,
        csrf: bool,
    ) -> (StatusCode, Vec<u8>) {
        let server = Server::new(self.clone(), self.clone(), Guard::loopback(8080), "tests");
        let mut request = http::Request::builder()
            .uri(path)
            .method(method)
            .header(header::HOST, "localhost:8080")
            .header(header::CONTENT_TYPE, "application/json");
        if cookie {
            request = request.header(header::COOKIE, "test");
        }
        if csrf {
            request = request.header("x-sbx-request", "1");
        }
        let response = server
            .router()
            .oneshot(request.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        (
            response.status(),
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
    }
}

const INDEX: &str = "/api/v1/kubernetes";
const CLUSTER: &str = "/api/v1/kubernetes/workbench";

#[tokio::test]
async fn policy_mixed_guard_admission_and_redacted_audit() {
    let rule = json!({"sandbox":ID,"decision":"DECISION_DENY","resources":["example.com"]});
    for (method, action, body, replace, mutates) in [
        ("Get", "getPolicy", json!({"sandbox":ID}), false, false),
        ("AddRules", "addRules", rule.clone(), false, true),
        ("AddRules", "addRules", rule, true, true),
        (
            "RemoveRules",
            "removeRules",
            json!({"sandbox":ID,"id":KEY}),
            false,
            true,
        ),
        (
            "RemoveRules",
            "removeRules",
            json!({"sandbox":ID,"resource":"example.com"}),
            false,
            true,
        ),
    ] {
        let fixture = Fixture::new(Mode::Local, Principal::local());
        let base = format!("/api/v1/rpc/Policies/{method}");
        let mut path = format!("{base}?cluster=workbench");
        if replace {
            path.push_str(&format!("&replaceId={KEY}"));
        }
        let request = body.to_string();
        for (cookie, csrf, status) in [
            (false, true, StatusCode::UNAUTHORIZED),
            (true, false, StatusCode::FORBIDDEN),
        ] {
            assert_eq!(
                fixture.send("POST", &path, &request, cookie, csrf).await.0,
                status
            );
        }
        for query in [
            "",
            "cluster=",
            "cluster=../lab",
            "cluster=w&cluster=b",
            "tenant=t1",
            "cluster=%77",
            "cluster=w&replaceId=",
            "cluster=w&replaceId=x",
            &format!("replaceId={KEY}"),
            &format!("cluster=w&replaceId={KEY}&replaceId={KEY}"),
        ] {
            let bad = format!("{base}?{query}");
            assert_eq!(
                fixture.send("POST", &bad, &request, true, true).await.0,
                StatusCode::BAD_REQUEST
            );
        }
        let mut direct = body;
        direct["action"] = json!(action);
        for url in [path.as_str(), CLUSTER] {
            assert_eq!(
                fixture
                    .send("POST", url, &direct.to_string(), true, true)
                    .await
                    .0,
                StatusCode::BAD_REQUEST
            );
        }
        assert!(fixture.audit.lock().unwrap().is_empty());
        let (status, response) = fixture.send("POST", &path, &request, true, true).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(!String::from_utf8_lossy(&response).contains("example.com"));
        assert_eq!(
            fixture.audit.lock().unwrap().as_slice(),
            &[(
                Call {
                    service: "Kubernetes",
                    method: action,
                    mutates
                },
                "workbench".into(),
                false
            )]
        );
    }
}

#[tokio::test]
async fn router_guard_and_redacted_admission_audit() {
    let fixture = Fixture::new(Mode::Local, Principal::local());
    let body = json!({"action":"exec","id":ID,"argv":["private-command"]}).to_string();
    assert_eq!(
        fixture.send("GET", INDEX, "", false, false).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        fixture.send("POST", CLUSTER, &body, true, false).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture.send("POST", CLUSTER, &body, false, true).await.0,
        StatusCode::UNAUTHORIZED
    );
    for bad in [
        r#"{"action":"list","action":"exec"}"#,
        r#"{"action":"list","cluster":"other"}"#,
    ] {
        assert_eq!(
            fixture.send("POST", CLUSTER, bad, true, true).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        fixture
            .send(
                "POST",
                "/api/v1/kubernetes/workbench?alias=x",
                &body,
                true,
                true
            )
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        fixture.send("DELETE", CLUSTER, "", true, true).await.0,
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert!(
        !fixture
            .send(
                "POST",
                "/api/v1/hosts/x/gen/kubernetes/workbench",
                &body,
                true,
                true
            )
            .await
            .0
            .is_success()
    );
    assert!(fixture.audit.lock().unwrap().is_empty());
    let (status, reply) = fixture.send("POST", CLUSTER, &body, true, true).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        !String::from_utf8(reply)
            .unwrap()
            .contains("private-command")
    );
    let calls = fixture.audit.lock().unwrap();
    assert_eq!(
        calls.as_slice(),
        &[(
            Call {
                service: "Kubernetes",
                method: "exec",
                mutates: true
            },
            "workbench".into(),
            false
        )]
    );
}

#[tokio::test]
async fn reject_suspended_unmapped_and_mode_confusion() {
    let active = Principal {
        id: "account".into(),
        tenant: Some("t1".into()),
        admin: true,
        ..Principal::local()
    };
    assert_eq!(profiles::tenant(&active).unwrap(), "t1");
    for p in [
        Principal {
            suspended: true,
            ..active.clone()
        },
        Principal {
            tenant: None,
            ..active.clone()
        },
        Principal {
            tenant: Some("local".into()),
            ..active.clone()
        },
        Principal {
            tenant: Some("t01".into()),
            ..active.clone()
        },
        Principal {
            tenant: Some("t0".into()),
            ..active.clone()
        },
    ] {
        assert_eq!(
            clusters(&p).await.unwrap_err().status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            invoke(&p, "workbench", json!({"action":"list"}))
                .await
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );
        let fixture = Fixture::new(Mode::Hosted, p);
        assert_eq!(
            fixture.send("GET", INDEX, "", true, false).await.0,
            StatusCode::FORBIDDEN
        );
    }
    for (mode, p) in [
        (Mode::Hosted, Principal::local()),
        (Mode::Local, active.clone()),
    ] {
        let fixture = Fixture::new(mode, p);
        assert_eq!(
            fixture.send("GET", INDEX, "", true, false).await.0,
            StatusCode::FORBIDDEN
        );
    }
    let fixture = Fixture::new(Mode::Hosted, active);
    assert_eq!(
        fixture
            .send("POST", CLUSTER, r#"{"action":"list"}"#, true, true)
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[test]
fn ordered_capabilities_and_legacy_wire_round_trip() {
    let list = request(json!({"action":"list"}));
    let mut inventory = json!({"sandboxes":[{"id":ID,"name":"test","state":"running","createdAt":1}],
        "capacity":2,"policy":"deny-all","template":"ubuntu-24.04","retention":"workspace","operations":[]});
    // A P1/P2 response must not acquire capabilities during reserialization.
    assert_eq!(list.response(&reply(inventory.clone())).unwrap(), inventory);
    let create = json!({"action":"create","name":"test","requestId":KEY});
    assert_eq!(
        serde_json::from_slice::<Value>(&request(create.clone()).line().unwrap()).unwrap(),
        create
    );

    for available in [
        json!(["base"]),
        json!(["base", "codex"]),
        json!(["base", "claude", "gemini"]),
        json!(["base", "claude", "codex", "gemini"]),
    ] {
        inventory["templates"] = available;
        for name in ["base", "claude", "codex", "gemini", "ubuntu-24.04"] {
            let mut body = create.clone();
            body["template"] = json!(name);
            assert_eq!(
                serde_json::from_slice::<Value>(&request(body.clone()).line().unwrap()).unwrap(),
                body
            );
            inventory["sandboxes"][0]["template"] = json!(name);
            for state in ["saving", "saved", "resuming"] {
                inventory["sandboxes"][0]["state"] = json!(state);
                assert_eq!(list.response(&reply(inventory.clone())).unwrap(), inventory);
            }
        }
    }
    for invalid in [Value::Null, json!("agent"), json!(["base"]), json!("")] {
        let mut body = create.clone();
        body["template"] = invalid.clone();
        assert!(serde_json::from_value::<Request>(body).map_or(true, |r| r.line().is_err()));
        let mut bad = inventory.clone();
        bad["sandboxes"][0]["template"] = invalid;
        assert!(list.response(&reply(bad)).is_err());
    }
    for bad in [
        Value::Null,
        json!([]),
        json!(["codex"]),
        json!(["base", "codex", "claude"]),
        json!(["base", "base"]),
        json!(["base", "ubuntu-24.04"]),
        json!(["base", "unknown"]),
    ] {
        inventory["templates"] = bad;
        assert!(list.response(&reply(inventory.clone())).is_err());
    }
    for bad in [
        json!({"action":"terminal","id":ID}),
        json!({"action":"save","id":ID}),
        json!({"action":"resume","id":ID,"requestId":KEY,"template":"base"}),
    ] {
        assert!(serde_json::from_value::<Request>(bad).is_err());
    }
}

#[tokio::test]
async fn terminal_requires_exact_origin_session_and_root_route() {
    let fixture = Fixture::new(Mode::Local, Principal::local());
    let server = Server::new(
        fixture.clone(),
        fixture.clone(),
        Guard::loopback(8080),
        "test",
    );
    let path = format!("{CLUSTER}/terminal/{ID}");
    const WS_NONCE: &str = "dGhlIHNhbXBsZSBub25jZQ=="; // RFC 6455 handshake example
    let ws = |path: &str| {
        http::Request::get(path)
            .header(header::HOST, "localhost:8080")
            .header(header::UPGRADE, "websocket")
            .header(header::CONNECTION, "Upgrade")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_KEY, WS_NONCE)
    };
    let origin = "http://localhost:8080";
    let authenticated = |path: &str| ws(path).header(header::COOKIE, "session");
    for (request, status) in [
        (
            ws(&path).header(header::ORIGIN, origin),
            StatusCode::UNAUTHORIZED,
        ),
        (authenticated(&path), StatusCode::FORBIDDEN),
        (
            authenticated(&path).header(header::ORIGIN, "http://127.0.0.1:8080"),
            StatusCode::FORBIDDEN,
        ),
        (
            authenticated(&path).header(header::ORIGIN, "https://localhost:8080"),
            StatusCode::FORBIDDEN,
        ),
        (
            authenticated(&path)
                .header(header::ORIGIN, origin)
                .header(header::ORIGIN, origin),
            StatusCode::FORBIDDEN,
        ),
        (
            authenticated(&path)
                .header(header::ORIGIN, origin)
                .header(header::HOST, "localhost:8080"),
            StatusCode::FORBIDDEN,
        ),
        (
            authenticated(&format!("{path}?")).header(header::ORIGIN, origin),
            StatusCode::BAD_REQUEST,
        ),
        (
            authenticated(&format!("{path}?token=x")).header(header::ORIGIN, origin),
            StatusCode::BAD_REQUEST,
        ),
        (
            authenticated(&format!("{CLUSTER}/terminal/bad")).header(header::ORIGIN, origin),
            StatusCode::BAD_REQUEST,
        ),
        (
            authenticated(&format!(
                "/api/v1/hosts/a/b/kubernetes/workbench/terminal/{ID}"
            ))
            .header(header::ORIGIN, origin),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = server
            .router()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), status);
    }
    assert_eq!(server.state().terminals_open(), 0);
    assert!(fixture.audit.lock().unwrap().is_empty());
    let suspended = Principal {
        suspended: true,
        ..Principal::local()
    };
    for (p, cluster, id, expected) in [
        (&suspended, "workbench", ID, StatusCode::FORBIDDEN),
        (&Principal::local(), "-F", ID, StatusCode::BAD_REQUEST),
        (
            &Principal::local(),
            "workbench",
            "x\n",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert!(matches!(terminal(p, cluster, id).await, Err(e) if e.status == expected));
    }
}

#[tokio::test]
async fn network_query_denials_never_open_a_daemon() {
    let local = Fixture::new(Mode::Local, Principal::local());
    let stream = "/api/v1/stream/network";
    let log = "/api/v1/rpc/Policies/Log?cluster=workbench";
    assert_eq!(
        local.send("GET", stream, "", false, false).await.0,
        StatusCode::UNAUTHORIZED
    );
    for query in [
        "cluster=",
        "cluster=../lab",
        "cluster=x&cluster=y",
        "cluster=x&tenant=t2",
        "cluster=x&sandbox=demo",
        "cluster=x&sandbox=",
        "cluster=x&sandbox=0123456789ABCDEF0123456789ABCDEF",
        "sandbox=../bad",
        "sandbox=x&sandbox=y",
        "cluster=x&limit=0",
        "limit=-1",
        "cluster=x&limit=5001",
        "limit=1&limit=2",
        "limit=1&&cluster=x",
        "limit=2&",
        "limit=%32",
        "limit=+1",
        "junk=x",
    ] {
        let path = format!("{stream}?{query}");
        assert_eq!(
            local.send("GET", &path, "", true, false).await.0,
            StatusCode::BAD_REQUEST,
            "{query}"
        );
    }
    for body in [
        r#"{"sandbox":"demo"}"#,
        r#"{"limit":5001}"#,
        r#"{"tenant":"t1"}"#,
        r#"{"sandbox":"","sandbox":""}"#,
        r#"{"limit":1,"limit":2}"#,
    ] {
        assert_eq!(
            local.send("POST", log, body, true, true).await.0,
            StatusCode::BAD_REQUEST,
            "{body}"
        );
    }
    let path = format!("{stream}?limit=200&sandbox={ID}&cluster=workbench");
    for user in [
        Principal::local(),
        Principal {
            id: "unmapped".into(),
            admin: true,
            ..Principal::local()
        },
        Principal {
            id: "user".into(),
            tenant: Some("t1".into()),
            suspended: true,
            ..Principal::local()
        },
    ] {
        let hosted = Fixture::new(Mode::Hosted, user);
        assert_eq!(
            hosted.send("GET", &path, "", true, false).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            hosted.send("POST", log, "{}", true, true).await.0,
            StatusCode::FORBIDDEN
        );
    }
    if std::env::var_os("SBX_KUBE_PROFILES").is_none() {
        assert_eq!(
            local.send("GET", &path, "", true, false).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            local
                .send("POST", log, r#"{"limit":0}"#, true, true)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
    }
}
