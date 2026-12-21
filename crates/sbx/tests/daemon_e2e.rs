//! End to end over a real unix socket: CLI client -> sbxd API -> fake driver
//! -> fake guest. Exercises everything except a hypervisor.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

use sbx_driver::fake::FakeDriver;

use sbx_proto::v1::{
    CreateRequest, ExecInput, ExecStart, GetRequest, InfoRequest, ListRequest, Mount,
    RemoveRequest, SandboxStatsRequest, StartRequest, State, StopRequest, exec_input::Input,
    exec_output::Output,
};
use tokio::sync::oneshot;
use tonic::Code;

/// Templates for tests: `base` is one prebuilt disk file; nothing is pulled.
#[derive(Debug)]
struct OneDisk(std::path::PathBuf);

#[async_trait::async_trait]
impl sbxd::templates::Templates for OneDisk {
    fn validate(&self, template: &str) -> sbxd::daemon::Result<()> {
        if template == "base" || template == "claude" {
            Ok(())
        } else {
            Err(sbxd::daemon::Error::Invalid(format!(
                "unknown template {template:?}"
            )))
        }
    }

    async fn disk(&self, _template: &str) -> sbxd::daemon::Result<sbxd::templates::TemplateDisk> {
        Ok(sbxd::templates::TemplateDisk {
            path: self.0.clone(),
            image: "sha256:test".into(),
        })
    }

    async fn state_disk(&self) -> sbxd::daemon::Result<std::path::PathBuf> {
        let state = self.0.with_file_name("state.img");
        std::fs::write(&state, b"state").unwrap();
        Ok(state)
    }
}

fn daemon(paths: &sbxd::paths::Paths) -> sbxd::daemon::Daemon {
    daemon_with(paths, Arc::new(FakeDriver::new()))
}

fn daemon_with(paths: &sbxd::paths::Paths, driver: Arc<FakeDriver>) -> sbxd::daemon::Daemon {
    let disk = paths.guest.join("base.img");
    std::fs::write(&disk, b"disk").unwrap();
    // Secrets in a file in the test's home, never the login keychain.
    let secrets = Arc::new(sbxd::secrets::FileStore::new(paths.secrets_file.clone()));
    sbxd::daemon::Daemon::new(paths.clone(), driver, Arc::new(OneDisk(disk)))
        .unwrap()
        .with_secret_store(secrets)
}

struct Harness {
    client: sbx::Client,
    daemon: Arc<sbxd::daemon::Daemon>,
    driver: Arc<FakeDriver>,
    paths: sbxd::paths::Paths,
    workspace: tempfile::TempDir,
    _home: tempfile::TempDir,
    stop: Option<oneshot::Sender<()>>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
}

async fn harness() -> Harness {
    harness_with(FakeDriver::new()).await
}

/// A daemon home in `dir`, with stand-in guest assets.
fn paths_in(dir: &std::path::Path) -> sbxd::paths::Paths {
    let paths = sbxd::paths::Paths::new(dir.join("h"), Some(dir.join("guest")));
    paths.ensure().unwrap();
    std::fs::create_dir_all(&paths.guest).unwrap();
    for asset in [paths.kernel(), paths.builder_disk(), paths.guest_init()] {
        std::fs::write(asset, b"asset").unwrap();
    }
    paths
}

async fn harness_with(driver: FakeDriver) -> Harness {
    let home = tempfile::tempdir().unwrap();
    let paths = paths_in(home.path());

    let driver = Arc::new(driver);
    let daemon = Arc::new(daemon_with(&paths, driver.clone()));
    daemon.restore().await.unwrap();
    let listener = sbxd::bind_socket(&paths.socket).await.unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let server = tokio::spawn(sbxd::serve(daemon.clone(), listener, async {
        let _ = rx.await;
    }));
    let client = sbx::connect(&paths.socket).await.unwrap();
    Harness {
        client,
        daemon,
        driver,
        paths,
        workspace: tempfile::tempdir().unwrap(),
        _home: home,
        stop: Some(tx),
        server,
    }
}

impl Harness {
    async fn shutdown(mut self) {
        let _ = self.stop.take().unwrap().send(());
        self.server.await.unwrap().unwrap();
    }

    fn create_req(&self) -> CreateRequest {
        CreateRequest {
            workspace: self.workspace.path().to_string_lossy().into_owned(),
            template: "base".into(),
            ..Default::default()
        }
    }
}

#[tokio::test]
async fn lifecycle_and_exec() {
    let mut h = harness().await;
    let req = h.create_req();
    let c = &mut h.client.sandboxes;

    let s = c.create(req.clone()).await.unwrap().into_inner();
    assert_eq!(s.state, i32::from(State::Stopped));
    assert_eq!(s.driver, "fake");
    assert_eq!(s.cpus, 2);

    // Same workspace + template is the same sandbox.
    let again = c.create(req).await.unwrap().into_inner();
    assert_eq!(again.id, s.id);
    assert!(!s.reused);
    assert!(again.reused);

    let list = c.list(ListRequest::default()).await.unwrap().into_inner();
    assert_eq!(list.sandboxes.len(), 1);

    let running = c
        .list(ListRequest {
            state: State::Running.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(running.sandboxes.is_empty());
    let invalid = c
        .list(ListRequest {
            state: 999,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(invalid.code(), tonic::Code::InvalidArgument);

    // Exec on a stopped sandbox is refused with a hint.
    let start_msg = ExecInput {
        input: Some(Input::Start(ExecStart {
            sandbox: s.name.clone(),
            argv: vec!["echo".into(), "hi".into()],
            ..Default::default()
        })),
    };
    let err = c
        .exec(tokio_stream::iter(vec![start_msg.clone()]))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(err.message().contains("sbx start"), "{}", err.message());

    let running = c
        .start(StartRequest {
            sandbox: s.id[..6].into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(running.state, i32::from(State::Running));

    // Exec streams through the daemon to the guest and back.
    let inputs = vec![
        start_msg,
        ExecInput {
            input: Some(Input::Stdin(b"ping".to_vec())),
        },
        ExecInput {
            input: Some(Input::StdinEof(true)),
        },
    ];
    let mut out = c
        .exec(tokio_stream::iter(inputs))
        .await
        .unwrap()
        .into_inner();
    let mut stdout = Vec::new();
    let mut exit = None;
    while let Some(m) = out.message().await.unwrap() {
        match m.output {
            Some(Output::Stdout(b)) => stdout.extend(b),
            Some(Output::Exited(e)) => exit = Some(e.code),
            _ => {}
        }
    }
    // By default commands run as the agent in the primary workspace.
    assert_eq!(
        String::from_utf8(stdout).unwrap(),
        format!("fake-exec[agent@{}]: echo hi\nping", s.workspace)
    );
    assert_eq!(exit, Some(0));

    // Remove refuses a running sandbox unless forced.
    let err = c
        .remove(RemoveRequest {
            sandbox: s.name.clone(),
            force: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);

    let stopped = c
        .stop(StopRequest {
            sandbox: s.name.clone(),
            force: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(stopped.state, i32::from(State::Stopped));

    c.remove(RemoveRequest {
        sandbox: s.name.clone(),
        force: false,
    })
    .await
    .unwrap();
    let err = c.get(GetRequest { sandbox: s.id }).await.unwrap_err();
    assert_eq!(err.code(), Code::NotFound);

    h.shutdown().await;
}

/// Runs `start` to completion; returns its stdout and exit code.
#[tokio::test]
async fn stats_come_only_from_running_guests() {
    let mut h = harness().await;
    let req = h.create_req();
    let c = &mut h.client.sandboxes;
    let s = c.create(req).await.unwrap().into_inner();

    let stopped = c.stats(SandboxStatsRequest {}).await.unwrap().into_inner();
    assert!(stopped.sandboxes.is_empty(), "{stopped:?}");

    c.start(StartRequest {
        sandbox: s.id.clone(),
    })
    .await
    .unwrap();
    let running = c.stats(SandboxStatsRequest {}).await.unwrap().into_inner();
    assert_eq!(running.sandboxes.len(), 1);
    assert_eq!(running.sandboxes[0].sandbox_id, s.id);
    let g = running.sandboxes[0].stats.unwrap();
    assert_eq!(g.mem_total_bytes, 1 << 30);
    assert_eq!(g.cpu_total_ticks, 1000);
    h.shutdown().await;
}

#[tokio::test]
async fn inspect_shows_how_a_sandbox_was_made_and_what_applies_to_it() {
    use sbx_proto::v1::{
        AddRulesRequest, Decision, GetRequest, InitPolicyRequest, SetSecretRequest,
    };
    let mut h = harness().await;
    let req = h.create_req();
    let s = h.client.sandboxes.create(req).await.unwrap().into_inner();
    let got = h
        .client
        .sandboxes
        .get(GetRequest {
            sandbox: s.id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        got.image, "sha256:test",
        "the record's image reaches the client"
    );

    h.client
        .policies
        .init(InitPolicyRequest {
            preset: "balanced".into(),
        })
        .await
        .unwrap();
    h.client
        .policies
        .add_rules(AddRulesRequest {
            decision: Decision::Allow.into(),
            resources: vec!["internal.example".into()],
            sandbox: s.id.clone(),
            policy: String::new(),
        })
        .await
        .unwrap();
    for sandbox in ["", s.id.as_str()] {
        h.client
            .secrets
            .set(SetSecretRequest {
                service: "github".into(),
                sandbox: sandbox.into(),
                value: "gho_never_shown_0001".into(),
                force: false,
            })
            .await
            .unwrap();
    }

    let i = sbx::inspect::gather(&mut h.client, &s.name).await.unwrap();
    assert_eq!(i.sandbox.id, s.id);
    assert_eq!((i.policy.as_str(), i.builtin), ("balanced", true));
    assert_eq!(i.own_rules.len(), 1);
    assert_eq!(i.own_rules[0].resource, "internal.example");
    assert!(!i.policy_rules.is_empty());
    assert!(
        i.policy_rules
            .iter()
            .all(|r| r.sandbox_id.is_empty() && r.policy == "balanced")
    );
    let scopes: Vec<&str> = i.secrets.iter().map(|x| x.scope()).collect();
    assert_eq!(scopes, ["this sandbox", "global (overridden)"]);

    let text = sbx::inspect::table(&i, sbx::unix_now());
    let json = sbx::inspect::json(&i).to_string();
    for out in [&text, &json] {
        assert!(!out.contains("gho_never_shown"), "{out}");
    }
    assert!(text.contains("internal.example"), "{text}");
    h.shutdown().await;
}

async fn exec_once(
    c: &mut sbx_proto::v1::sandboxes_client::SandboxesClient<tonic::transport::Channel>,
    start: ExecStart,
) -> Result<(String, i32), tonic::Status> {
    let inputs = vec![
        ExecInput {
            input: Some(Input::Start(start)),
        },
        ExecInput {
            input: Some(Input::StdinEof(true)),
        },
    ];
    let mut out = c.exec(tokio_stream::iter(inputs)).await?.into_inner();
    let (mut stdout, mut code) = (Vec::new(), -1);
    while let Some(m) = out.message().await? {
        match m.output {
            Some(Output::Stdout(b)) => stdout.extend(b),
            Some(Output::Exited(e)) => code = e.code,
            _ => {}
        }
    }
    Ok((String::from_utf8(stdout).unwrap(), code))
}

#[tokio::test]
async fn workspaces_reach_the_vm_and_the_guest() {
    let mut h = harness().await;
    let extra = tempfile::tempdir().unwrap();
    let extra_path = extra.path().canonicalize().unwrap();
    let mut req = h.create_req();
    req.mounts = vec![Mount {
        host_path: extra_path.to_string_lossy().into_owned(),
        target: "/opt/data".into(),
        read_only: true,
    }];
    let c = &mut h.client.sandboxes;
    let s = c.create(req.clone()).await.unwrap().into_inner();
    let primary = std::path::PathBuf::from(&s.workspace);
    assert_eq!(s.mounts.len(), 1);
    assert_eq!(s.mounts[0].target, "/opt/data");

    // The VM gets one virtio-fs share per workspace; the extra is read-only.
    let spec = h.driver.spec(&s.id).unwrap();
    let shares: Vec<_> = spec
        .shares
        .iter()
        .map(|sh| (sh.tag.as_str(), sh.host_path.clone(), sh.read_only))
        .collect();
    assert_eq!(
        shares,
        vec![
            ("ws0", primary.clone(), false),
            ("ws1", extra_path.clone(), true)
        ]
    );

    // Starting tells the guest where to mount them and whose files they are.
    c.start(StartRequest {
        sandbox: s.id.clone(),
    })
    .await
    .unwrap();
    let prepared = h.driver.prepared(&s.id).unwrap();
    let me = std::fs::metadata(&primary).unwrap();
    assert_eq!((prepared.uid, prepared.gid), (me.uid(), me.gid()));
    let mounts: Vec<_> = prepared
        .mounts
        .iter()
        .map(|m| (m.tag.as_str(), m.target.as_str(), m.read_only))
        .collect();
    assert_eq!(
        mounts,
        vec![
            ("ws0", s.workspace.as_str(), false),
            ("ws1", "/opt/data", true)
        ]
    );

    // -u root -w /opt/data reaches the guest.
    let (out, code) = exec_once(
        c,
        ExecStart {
            sandbox: s.id.clone(),
            argv: vec!["pwd".into()],
            user: "root".into(),
            cwd: "/opt/data".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        (out.as_str(), code),
        ("fake-exec[root@/opt/data]: pwd\n", 0)
    );

    // Only agent and root exist.
    let err = exec_once(
        c,
        ExecStart {
            sandbox: s.id.clone(),
            argv: vec!["id".into()],
            user: "bob".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    // Mounts are fixed at creation: a different set for the same sandbox is
    // refused rather than silently ignored.
    let mut changed = req.clone();
    changed.mounts[0].read_only = false;
    let err = c.create(changed).await.unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition, "{}", err.message());
    assert!(err.message().contains("sbx rm"), "{}", err.message());
    // The same set, or none, resumes it.
    assert_eq!(c.create(req).await.unwrap().into_inner().id, s.id);
    let plain = h.create_req();
    let c = &mut h.client.sandboxes;
    assert_eq!(c.create(plain).await.unwrap().into_inner().id, s.id);

    h.shutdown().await;
}

#[tokio::test]
async fn clone_shares_the_repository_read_only() {
    let mut h = harness().await;
    let plain = h.create_req();
    let req = CreateRequest {
        git_clone: true,
        ..plain.clone()
    };
    let c = &mut h.client.sandboxes;

    // --clone needs a repository's main checkout.
    let err = c.create(req.clone()).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert!(
        err.message().contains("not a git repository"),
        "{}",
        err.message()
    );

    std::fs::create_dir(h.workspace.path().join(".git")).unwrap();
    let s = c.create(req.clone()).await.unwrap().into_inner();
    assert!(s.git_clone);
    let spec = h.driver.spec(&s.id).unwrap();
    assert!(
        spec.shares[0].read_only,
        "the host repository must be read-only"
    );

    c.start(StartRequest {
        sandbox: s.id.clone(),
    })
    .await
    .unwrap();
    let prepared = h.driver.prepared(&s.id).unwrap();
    assert!(prepared.git_clone);
    assert_eq!(prepared.mounts[0].target, s.workspace);
    assert!(prepared.mounts[0].read_only);

    // Leaving --clone out resumes it as a clone.
    let again = c.create(plain.clone()).await.unwrap().into_inner();
    assert_eq!((again.id.as_str(), again.git_clone), (s.id.as_str(), true));

    // Asking for --clone on a sandbox that mounts its workspace is refused.
    c.remove(RemoveRequest {
        sandbox: s.id.clone(),
        force: true,
    })
    .await
    .unwrap();
    let mounted = c.create(plain).await.unwrap().into_inner();
    assert!(!mounted.git_clone);
    let err = c.create(req).await.unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(err.message().contains("--clone"), "{}", err.message());

    h.shutdown().await;
}

#[tokio::test]
async fn egress_policy_lifecycle() {
    use sbx_proto::v1::{
        AddRulesRequest, CheckPolicyRequest, CreatePolicyRequest, Decision, GetPolicyRequest,
        InitPolicyRequest, RemoveRulesRequest, ResetPolicyRequest, UsePolicyRequest,
        remove_rules_request::By, use_policy_request::Target,
    };
    let mut h = harness().await;
    let req = h.create_req();
    let s = h.client.sandboxes.create(req).await.unwrap().into_inner();
    let p = &mut h.client.policies;

    // No policy: nothing is allowed, and rules cannot be added yet.
    let pol = p
        .get(GetPolicyRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(pol.name.is_empty());
    let check = |target: &str, sandbox: &str| CheckPolicyRequest {
        target: target.into(),
        sandbox: sandbox.into(),
    };
    assert!(
        !p.check(check("github.com", ""))
            .await
            .unwrap()
            .into_inner()
            .allowed
    );
    let add = |d: Decision, res: &[&str], sandbox: &str| AddRulesRequest {
        decision: d.into(),
        resources: res.iter().map(|r| (*r).to_owned()).collect(),
        sandbox: sandbox.into(),
        policy: String::new(),
    };
    let err = p
        .add_rules(add(Decision::Allow, &["a.com"], ""))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    // Presets.
    let err = p
        .init(InitPolicyRequest {
            preset: "open".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    let pol = p
        .init(InitPolicyRequest {
            preset: "balanced".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!((pol.name.as_str(), pol.builtin), ("balanced", true));
    assert_eq!(pol.default, "balanced");
    assert!(pol.rules.iter().all(|r| r.origin == "default"));
    // A built-in default is read-only: copy it to edit.
    let err = p
        .add_rules(add(Decision::Allow, &["a.com"], ""))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert!(err.message().contains("built-in"), "{}", err.message());
    let err = p
        .init(InitPolicyRequest {
            preset: "deny-all".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    let v = p.check(check("github.com", "")).await.unwrap().into_inner();
    assert!(v.allowed, "{}", v.reason);
    assert_eq!((v.destination.as_str(), v.port), ("github.com", 443));
    let v = p
        .check(check("169.254.169.254:80", ""))
        .await
        .unwrap()
        .into_inner();
    assert!(!v.allowed);
    assert!(v.reason.contains("always blocked"), "{}", v.reason);

    // A sandbox-scoped rule, named by sandbox name, shown with that name.
    let added = p
        .add_rules(add(
            Decision::Allow,
            &["example.com, *.example.org:8443"],
            &s.name,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(added.rules.len(), 2);
    assert_eq!(added.rules[1].resource, "*.example.org:8443");
    assert_eq!(
        (
            added.rules[0].sandbox_id.as_str(),
            added.rules[0].sandbox_name.as_str()
        ),
        (s.id.as_str(), s.name.as_str())
    );
    assert!(
        p.check(check("example.com", &s.name))
            .await
            .unwrap()
            .into_inner()
            .allowed
    );
    assert!(
        !p.check(check("example.com", ""))
            .await
            .unwrap()
            .into_inner()
            .allowed
    );
    let scoped = p
        .get(GetPolicyRequest {
            sandbox: s.name.clone(),
            policy: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(scoped.name, "balanced");
    assert_eq!(scoped.rules.len(), pol.rules.len() + 2);

    // An editable copy, made the default: plain `allow` edits it.
    let mine = p
        .create_policy(CreatePolicyRequest {
            name: "mine".into(),
            from: "balanced".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(mine.rule_count as usize, pol.rules.len());
    let was = p
        .use_policy(UsePolicyRequest {
            name: "mine".into(),
            target: Some(Target::Default(true)),
        })
        .await
        .unwrap()
        .into_inner()
        .previous;
    assert_eq!(was, "balanced");

    // Mask an inherited exact allow in the editable copy. Removing only
    // the deny restores the original rule, without touching the built-in.
    let deny = p
        .add_rules(add(Decision::Deny, &["github.com"], ""))
        .await
        .unwrap()
        .into_inner()
        .rules
        .remove(0);
    assert!(
        !p.check(check("github.com", ""))
            .await
            .unwrap()
            .into_inner()
            .allowed
    );
    p.remove_rules(RemoveRulesRequest {
        by: Some(By::Id(deny.id)),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(
        p.check(check("github.com", ""))
            .await
            .unwrap()
            .into_inner()
            .allowed
    );

    // An allow cannot override an explicit deny.
    p.add_rules(add(Decision::Deny, &["github.com:22"], ""))
        .await
        .unwrap();
    assert!(
        !p.check(check("github.com:22", ""))
            .await
            .unwrap()
            .into_inner()
            .allowed
    );
    let err = p
        .add_rules(add(Decision::Allow, &["github.com:22"], ""))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    let err = p
        .add_rules(add(Decision::Allow, &["*"], ""))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    let err = p
        .add_rules(add(Decision::Allow, &["x.com"], "no-such-sandbox"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);

    // Removal by resource and id.
    let gone = p
        .remove_rules(RemoveRulesRequest {
            by: Some(By::Resource("github.com:22".into())),
            sandbox: String::new(),
            policy: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(gone.removed.len(), 1);
    let gone = p
        .remove_rules(RemoveRulesRequest {
            by: Some(By::Id(added.rules[1].id.clone())),
            sandbox: String::new(),
            policy: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(gone.removed[0].resource, "*.example.org:8443");

    // Removing the sandbox removes its own rules.
    h.client
        .sandboxes
        .remove(RemoveRequest {
            sandbox: s.id.clone(),
            force: true,
        })
        .await
        .unwrap();
    let p = &mut h.client.policies;
    let all = p
        .get(GetPolicyRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(
        all.rules.iter().all(|r| r.sandbox_id.is_empty()),
        "{:?}",
        all.rules
    );

    // Reset: back to no network.
    p.reset(ResetPolicyRequest {}).await.unwrap();
    assert!(
        !p.check(check("github.com", ""))
            .await
            .unwrap()
            .into_inner()
            .allowed
    );

    h.shutdown().await;
}

#[tokio::test]
async fn named_policies_per_sandbox() {
    use sbx_proto::v1::{
        AddRulesRequest, CheckPolicyRequest, CreatePolicyRequest, Decision, DeletePolicyRequest,
        GetPolicyRequest, InitPolicyRequest, ListPoliciesRequest, UsePolicyRequest,
        use_policy_request::Target,
    };
    let mut h = harness().await;
    h.client
        .policies
        .init(InitPolicyRequest {
            preset: "balanced".into(),
        })
        .await
        .unwrap();

    // An unknown policy is refused before anything is made.
    let err = h
        .client
        .sandboxes
        .create(CreateRequest {
            policy: "nope".into(),
            ..h.create_req()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert!(err.message().contains("nope"), "{}", err.message());
    let none = h
        .client
        .sandboxes
        .list(ListRequest::default())
        .await
        .unwrap();
    assert!(none.into_inner().sandboxes.is_empty());

    // Given a policy at create; the list shows it.
    let s = h
        .client
        .sandboxes
        .create(CreateRequest {
            policy: "deny-all".into(),
            ..h.create_req()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(s.policy, "deny-all");
    let listed = h
        .client
        .sandboxes
        .list(ListRequest::default())
        .await
        .unwrap();
    assert_eq!(listed.into_inner().sandboxes[0].policy, "deny-all");

    let p = &mut h.client.policies;
    let check = |target: &str, sandbox: &str| CheckPolicyRequest {
        target: target.into(),
        sandbox: sandbox.into(),
    };
    assert!(
        !p.check(check("github.com", &s.name))
            .await
            .unwrap()
            .into_inner()
            .allowed
    );
    // The default still allows it, by a built-in rule with a stable id.
    let v = p.check(check("github.com", "")).await.unwrap().into_inner();
    assert!(v.allowed, "{}", v.reason);
    let builtin_id = v.rule.unwrap().id;
    assert!(builtin_id.starts_with("balanced:"), "{builtin_id}");

    // A copy, swapped in live, with a rule of its own.
    p.create_policy(CreatePolicyRequest {
        name: "mine".into(),
        from: "balanced".into(),
    })
    .await
    .unwrap();
    let was = p
        .use_policy(UsePolicyRequest {
            name: "mine".into(),
            target: Some(Target::Sandbox(s.name.clone())),
        })
        .await
        .unwrap()
        .into_inner()
        .previous;
    assert_eq!(was, "deny-all");
    assert!(
        p.check(check("github.com", &s.name))
            .await
            .unwrap()
            .into_inner()
            .allowed
    );
    let added = p
        .add_rules(AddRulesRequest {
            decision: Decision::Allow.into(),
            resources: vec!["example.org".into()],
            sandbox: String::new(),
            policy: "mine".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(added.rules[0].policy, "mine");
    let v = p
        .check(check("example.org", &s.name))
        .await
        .unwrap()
        .into_inner();
    assert!(v.allowed, "{}", v.reason);
    assert_eq!(v.rule.unwrap().id, added.rules[0].id);
    assert!(
        !p.check(check("example.org", ""))
            .await
            .unwrap()
            .into_inner()
            .allowed,
        "only for sandboxes using mine"
    );
    let rules = p
        .get(GetPolicyRequest {
            sandbox: String::new(),
            policy: "mine".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (rules.name.as_str(), rules.from.as_str()),
        ("mine", "balanced")
    );
    assert!(rules.rules.iter().any(|r| r.resource == "example.org"));

    // Built-ins cannot be written to by name either.
    let err = p
        .add_rules(AddRulesRequest {
            decision: Decision::Allow.into(),
            resources: vec!["x.org".into()],
            sandbox: String::new(),
            policy: "balanced".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    // Listed with its user; not deleted while used.
    let list = p
        .list_policies(ListPoliciesRequest {})
        .await
        .unwrap()
        .into_inner()
        .policies;
    let names: Vec<&str> = list.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["allow-all", "balanced", "deny-all", "mine"]);
    let mine = &list[3];
    assert_eq!(mine.sandboxes, std::slice::from_ref(&s.name));
    assert!(!mine.builtin && !mine.default);
    assert!(list[1].default);
    let err = p
        .delete_policy(DeletePolicyRequest {
            name: "mine".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(err.message().contains(&s.name), "{}", err.message());

    // Inspect names it.
    let i = sbx::inspect::gather(&mut h.client, &s.name).await.unwrap();
    assert_eq!((i.policy.as_str(), i.from.as_str()), ("mine", "balanced"));

    // Removing the sandbox frees the policy.
    h.client
        .sandboxes
        .remove(RemoveRequest {
            sandbox: s.id.clone(),
            force: true,
        })
        .await
        .unwrap();
    let p = &mut h.client.policies;
    p.delete_policy(DeletePolicyRequest {
        name: "mine".into(),
    })
    .await
    .unwrap();
    h.shutdown().await;
}

/// Plays the guest on a VM's network device: an ARP request for the
/// gateway, which a live gateway answers with its own MAC address.
async fn gateway_answers(driver: &FakeDriver, id: &str) -> bool {
    use sbx_gateway::{GATEWAY_IP, GATEWAY_MAC, GUEST_IP};
    let fd = driver
        .take_guest_network(id)
        .expect("the VM has a network device");
    let std = std::os::unix::net::UnixDatagram::from(fd);
    std.set_nonblocking(true).unwrap();
    let guest = tokio::net::UnixDatagram::from_std(std).unwrap();
    let mac = [0x02, 0, 0, 0, 0, 0x15];
    let mut arp = vec![0xff; 6];
    arp.extend(mac);
    arp.extend([0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 1]);
    arp.extend(mac);
    arp.extend(GUEST_IP.octets());
    arp.extend([0; 6]);
    arp.extend(GATEWAY_IP.octets());
    guest.send(&arp).await.unwrap();
    let mut buf = [0u8; 2048];
    let Ok(Ok(n)) =
        tokio::time::timeout(std::time::Duration::from_secs(2), guest.recv(&mut buf)).await
    else {
        return false;
    };
    let reply = &buf[..n];
    n >= 42
        && reply[12..14] == [0x08, 0x06]
        && reply[20..22] == [0, 2]
        && reply[22..28] == GATEWAY_MAC
}

#[tokio::test]
async fn each_boot_gets_a_gateway() {
    let mut h = harness().await;
    let req = h.create_req();
    let c = &mut h.client.sandboxes;
    let s = c.create(req).await.unwrap().into_inner();
    let spec = h.driver.spec(&s.id).unwrap();
    assert!(spec.network);
    assert!(
        spec.cmdline.contains(&sbx_gateway::guest_cmdline()),
        "{}",
        spec.cmdline
    );

    for _boot in 0..2 {
        c.start(StartRequest {
            sandbox: s.name.clone(),
        })
        .await
        .unwrap();
        assert!(
            gateway_answers(&h.driver, &s.id).await,
            "no gateway on the VM's network"
        );
        c.stop(StopRequest {
            sandbox: s.name.clone(),
            force: true,
        })
        .await
        .unwrap();
    }
    h.shutdown().await;
}

/// A guest's DNS query for `name`, as one Ethernet frame to the gateway.
fn dns_query_frame(name: &str, id: u16) -> Vec<u8> {
    use sbx_gateway::{GATEWAY_IP, GATEWAY_MAC, GUEST_IP};
    let fold = |mut sum: u32| {
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    };
    let words = |b: &[u8]| {
        b.chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
            .sum::<u32>()
    };
    let mut dns = id.to_be_bytes().to_vec();
    dns.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        dns.push(u8::try_from(label.len()).unwrap());
        dns.extend(label.as_bytes());
    }
    dns.extend([0, 0, 1, 0, 1]);
    let udp_len = u16::try_from(8 + dns.len()).unwrap();
    let mut udp = [
        40000u16.to_be_bytes(),
        53u16.to_be_bytes(),
        udp_len.to_be_bytes(),
        [0, 0],
    ]
    .concat();
    udp.extend(&dns);
    let pseudo = words(&GUEST_IP.octets()) + words(&GATEWAY_IP.octets()) + 17 + u32::from(udp_len);
    let csum = fold(pseudo + words(&udp));
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    let mut ip = vec![0x45, 0];
    ip.extend((20 + udp_len).to_be_bytes());
    ip.extend([0, 0, 0x40, 0, 64, 17, 0, 0]);
    ip.extend(GUEST_IP.octets());
    ip.extend(GATEWAY_IP.octets());
    let csum = fold(words(&ip));
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    let mut frame = GATEWAY_MAC.to_vec();
    frame.extend([0x02, 0, 0, 0, 0, 0x15, 0x08, 0x00]);
    frame.extend(ip);
    frame.extend(udp);
    frame
}

#[tokio::test]
async fn policy_log_records_what_the_gateway_decides() {
    use sbx_proto::v1::{InitPolicyRequest, LogRequest};
    let mut h = harness().await;
    let req = h.create_req();
    let s = h.client.sandboxes.create(req).await.unwrap().into_inner();
    h.client
        .sandboxes
        .start(StartRequest {
            sandbox: s.name.clone(),
        })
        .await
        .unwrap();
    let fd = h.driver.take_guest_network(&s.id).unwrap();
    let std = std::os::unix::net::UnixDatagram::from(fd);
    std.set_nonblocking(true).unwrap();
    let guest = tokio::net::UnixDatagram::from_std(std).unwrap();
    let p = &mut h.client.policies;
    p.init(InitPolicyRequest {
        preset: "balanced".into(),
    })
    .await
    .unwrap();
    let log_req = |sandbox: &str| LogRequest {
        sandbox: sandbox.into(),
        limit: 0,
    };
    assert!(
        p.log(log_req(""))
            .await
            .unwrap()
            .into_inner()
            .entries
            .is_empty()
    );

    // A lookup the policy refuses shows up, with why.
    guest
        .send(&dns_query_frame("blocked.example", 1))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let entries = loop {
        let entries = p.log(log_req(&s.name)).await.unwrap().into_inner().entries;
        if !entries.is_empty() || tokio::time::Instant::now() > deadline {
            break entries;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(entries.len(), 1, "{entries:?}");
    let e = &entries[0];
    assert_eq!(
        (e.host.as_str(), e.port, e.allowed),
        ("blocked.example", 0, false)
    );
    assert_eq!(
        (e.sandbox_id.as_str(), e.sandbox_name.as_str()),
        (s.id.as_str(), s.name.as_str())
    );
    assert!(e.reason.contains("default deny"), "{}", e.reason);
    assert_eq!(e.count, 1);
    let table = sbx::policy::log_table(&entries, e.last_seen_ms);
    assert!(table.starts_with("BLOCKED\nSANDBOX"), "{table}");
    assert!(table.contains("blocked.example (lookup)"), "{table}");

    // Followers see each decision as it happens.
    let mut live = p.follow_log(log_req(&s.name)).await.unwrap().into_inner();
    guest
        .send(&dns_query_frame("blocked.example", 2))
        .await
        .unwrap();
    let next = tokio::time::timeout(std::time::Duration::from_secs(5), live.message())
        .await
        .expect("no live event")
        .unwrap()
        .unwrap();
    assert_eq!((next.host.as_str(), next.count), ("blocked.example", 1));
    let entries = p.log(log_req("")).await.unwrap().into_inner().entries;
    assert_eq!(entries[0].count, 2, "repeats fold into one entry");

    let err = p.log(log_req("no-such-sandbox")).await.unwrap_err();
    assert_eq!(err.code(), Code::NotFound);

    // Removing the sandbox forgets what it did.
    h.client
        .sandboxes
        .remove(RemoveRequest {
            sandbox: s.id.clone(),
            force: true,
        })
        .await
        .unwrap();
    let p = &mut h.client.policies;
    assert!(
        p.log(log_req(""))
            .await
            .unwrap()
            .into_inner()
            .entries
            .is_empty()
    );
    h.shutdown().await;
}

/// A host port nothing listens on (right now).
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Plays the guest's NIC until the gateway sends a SYN to `port`: answers
/// its ARP for the guest's address first.
async fn guest_sees_syn(guest: &tokio::net::UnixDatagram, port: u16) -> bool {
    use sbx_gateway::{GATEWAY_IP, GATEWAY_MAC, GUEST_IP};
    let mac = [0x02, 0, 0, 0, 0, 0x15];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut buf = [0u8; 2048];
    loop {
        let Ok(Ok(n)) = tokio::time::timeout_at(deadline, guest.recv(&mut buf)).await else {
            return false;
        };
        let f = &buf[..n];
        if f.len() >= 42
            && f[12..14] == [0x08, 0x06]
            && f[20..22] == [0, 1]
            && f[38..42] == GUEST_IP.octets()
        {
            let mut reply = GATEWAY_MAC.to_vec();
            reply.extend(mac);
            reply.extend([0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 2]);
            reply.extend(mac);
            reply.extend(GUEST_IP.octets());
            reply.extend(GATEWAY_MAC);
            reply.extend(GATEWAY_IP.octets());
            guest.send(&reply).await.unwrap();
        } else if f.len() >= 54
            && f[12..14] == [0x08, 0x00]
            && f[23] == 6
            && f[30..34] == GUEST_IP.octets()
            && u16::from_be_bytes([f[36], f[37]]) == port
            && f[47] & 0x12 == 0x02
        {
            return true;
        }
    }
}

#[tokio::test]
async fn published_ports_follow_the_sandbox() {
    use sbx_proto::v1::PortsRequest;
    let mut h = harness().await;
    let fixed = free_port();
    let mut req = h.create_req();
    req.publish = vec![format!("{fixed}:8080"), "3000".into()];
    let s = h.client.sandboxes.create(req).await.unwrap().into_inner();
    assert_eq!(s.ports.len(), 2);
    assert!(
        s.ports.iter().all(|p| p.state == "inactive"),
        "{:?}",
        s.ports
    );
    let spec = |sandbox: &str, specs: &[&str]| PortsRequest {
        sandbox: sandbox.into(),
        specs: specs.iter().map(|s| (*s).to_owned()).collect(),
    };
    let ports = |c: &mut sbx::Client, name: &str| {
        let name = name.to_owned();
        let mut c = c.sandboxes.clone();
        async move {
            c.list_ports(GetRequest { sandbox: name })
                .await
                .unwrap()
                .into_inner()
                .ports
        }
    };

    // Running: both listen, the OS-picked one on some port, on loopback.
    h.client
        .sandboxes
        .start(StartRequest {
            sandbox: s.name.clone(),
        })
        .await
        .unwrap();
    let fd = h.driver.take_guest_network(&s.id).unwrap();
    let std = std::os::unix::net::UnixDatagram::from(fd);
    std.set_nonblocking(true).unwrap();
    let guest = tokio::net::UnixDatagram::from_std(std).unwrap();
    let live = ports(&mut h.client, &s.name).await;
    assert!(live.iter().all(|p| p.state == "active"), "{live:?}");
    let picked = live
        .iter()
        .find(|p| p.sandbox_port == 3000)
        .unwrap()
        .bound_port;
    assert!(picked != 0);
    assert_eq!(
        live.iter()
            .find(|p| p.sandbox_port == 8080)
            .unwrap()
            .bound_port,
        u32::from(fixed)
    );

    // A host connection becomes the gateway connecting to the guest's port.
    let _conn = tokio::net::TcpStream::connect(("127.0.0.1", fixed))
        .await
        .unwrap();
    assert!(
        guest_sees_syn(&guest, 8080).await,
        "no SYN to the guest's port 8080"
    );

    // Refused, changing nothing: a bad spec, a duplicate, a host port
    // another process holds, a port another sandbox publishes.
    let sb = &mut h.client.sandboxes;
    for (bad, code) in [
        ("9090/udp", Code::InvalidArgument),
        ("[::1]:9090:80", Code::InvalidArgument),
        (&*format!("{fixed}:8080"), Code::InvalidArgument),
        (&*format!("{fixed}:9999"), Code::InvalidArgument),
    ] {
        let e = sb.publish_ports(spec(&s.name, &[bad])).await.unwrap_err();
        assert_eq!(e.code(), code, "{bad}: {e:?}");
    }
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let held_port = held.local_addr().unwrap().port();
    let e = sb
        .publish_ports(spec(&s.name, &["4000", &format!("{held_port}:5000")]))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e:?}");
    drop(held);
    assert_eq!(ports(&mut h.client, &s.name).await.len(), 2, "all or none");
    let other_dir = tempfile::tempdir().unwrap();
    let other = h
        .client
        .sandboxes
        .create(CreateRequest {
            workspace: other_dir.path().to_string_lossy().into_owned(),
            template: "base".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let e = h
        .client
        .sandboxes
        .publish_ports(spec(&other.name, &[&format!("0.0.0.0:{fixed}:80")]))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e:?}");
    assert!(e.message().contains(&s.name), "{}", e.message());

    // Publishing while running listens at once; unpublishing stops it.
    let sb = &mut h.client.sandboxes;
    let after = sb
        .publish_ports(spec(&s.name, &["4000"]))
        .await
        .unwrap()
        .into_inner();
    let extra = after
        .ports
        .iter()
        .find(|p| p.sandbox_port == 4000)
        .unwrap()
        .bound_port;
    tokio::net::TcpStream::connect(("127.0.0.1", u16::try_from(extra).unwrap()))
        .await
        .expect("a port published while running listens");
    let gone = sb
        .unpublish_ports(spec(&s.name, &["4000", "3000"]))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(gone.ports.len(), 2);
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", u16::try_from(extra).unwrap()))
            .await
            .is_err(),
        "an unpublished port still listens"
    );
    let e = sb
        .unpublish_ports(spec(&s.name, &["4000"]))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument);

    // Stopped: kept, inactive, released; started again: back on the same port.
    sb.stop(StopRequest {
        sandbox: s.name.clone(),
        force: true,
    })
    .await
    .unwrap();
    let stopped = ports(&mut h.client, &s.name).await;
    assert_eq!(stopped.len(), 1);
    assert_eq!(stopped[0].state, "inactive");
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", fixed))
            .await
            .is_err()
    );
    let sb = &mut h.client.sandboxes;
    let started = sb
        .start(StartRequest {
            sandbox: s.name.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(started.ports[0].state, "active");
    assert_eq!(started.ports[0].bound_port, u32::from(fixed));
    let listed = sb.list(ListRequest::default()).await.unwrap().into_inner();
    let mine = listed.sandboxes.iter().find(|x| x.id == s.id).unwrap();
    assert_eq!(
        sbx::ports::display(&mine.ports[0]),
        format!("127.0.0.1:{fixed}->8080/tcp4")
    );

    // Removing the sandbox releases its ports.
    sb.remove(RemoveRequest {
        sandbox: s.id.clone(),
        force: true,
    })
    .await
    .unwrap();
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", fixed))
            .await
            .is_err()
    );
    h.shutdown().await;
}

#[tokio::test]
async fn rejects_bad_mounts() {
    let mut h = harness().await;
    let extra = tempfile::tempdir().unwrap();
    let extra_path = extra.path().canonicalize().unwrap();
    let file = extra_path.join("file");
    std::fs::write(&file, b"").unwrap();
    let home = std::env::var("HOME").unwrap();
    let cases = [
        (home.clone(), String::new()),
        (format!("{home}/.ssh"), String::new()),
        (file.to_string_lossy().into_owned(), String::new()),
        ("relative".into(), String::new()),
        (extra_path.to_string_lossy().into_owned(), "/etc".into()),
        (extra_path.to_string_lossy().into_owned(), "relative".into()),
        (
            extra_path.to_string_lossy().into_owned(),
            "/opt/a/../b".into(),
        ),
        // Overlapping the primary workspace.
        (
            extra_path.to_string_lossy().into_owned(),
            h.workspace
                .path()
                .canonicalize()
                .unwrap()
                .join("sub")
                .to_string_lossy()
                .into_owned(),
        ),
    ];
    for (host_path, target) in cases {
        let mut req = h.create_req();
        req.mounts = vec![Mount {
            host_path: host_path.clone(),
            target: target.clone(),
            read_only: false,
        }];
        let err = h.client.sandboxes.create(req).await.unwrap_err();
        assert_eq!(
            err.code(),
            Code::InvalidArgument,
            "{host_path} -> {target:?}: {}",
            err.message()
        );
    }
    h.shutdown().await;
}

#[tokio::test]
async fn rejects_bad_requests() {
    let mut h = harness().await;
    let mut req = h.create_req();
    req.template = "nope".into();
    let err = h.client.sandboxes.create(req).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let mut req = h.create_req();
    req.workspace = "/".into();
    let err = h.client.sandboxes.create(req).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let mut req = h.create_req();
    req.memory_mib = 1;
    let err = h.client.sandboxes.create(req).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let mut req = h.create_req();
    req.name = "bad name!".into();
    let err = h.client.sandboxes.create(req).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    h.shutdown().await;
}

#[tokio::test]
async fn second_daemon_refuses_a_live_socket() {
    let h = harness().await;
    let mut c = h.client.clone();
    let info = c.system.info(InfoRequest {}).await.unwrap().into_inner();
    assert_eq!(info.driver, "fake");
    assert!(info.checks.iter().all(|c| c.ok), "{:?}", info.checks);

    let home = h._home.path().join("h");
    let socket = sbx_proto::local::socket_path(&home);
    assert!(sbxd::bind_socket(&socket).await.is_err());
    h.shutdown().await;
}

#[tokio::test]
async fn state_survives_daemon_restart() {
    let home = tempfile::tempdir().unwrap();
    let ws = tempfile::tempdir().unwrap();
    let paths = sbxd::paths::Paths::new(home.path().join("h"), Some(home.path().join("guest")));
    paths.ensure().unwrap();
    std::fs::create_dir_all(&paths.guest).unwrap();
    std::fs::write(paths.kernel(), b"k").unwrap();

    let id = {
        let d = daemon(&paths);
        let v = d
            .create(sbxd::daemon::CreateSpec {
                workspace: ws.path().to_string_lossy().into_owned(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(paths.sandbox_dir(&v.record.id).join("root.img").is_file());
        assert!(paths.sandbox_dir(&v.record.id).join("state.img").is_file());
        v.record.id
    };
    let d = daemon(&paths);
    d.restore().await.unwrap();
    assert_eq!(d.get(&id).await.unwrap().record.image, "sha256:test");
    let v = d.get(&id).await.unwrap();
    assert_eq!(v.status, sbx_driver::VmStatus::Stopped);
}

#[tokio::test]
async fn secrets_stay_on_the_host() {
    use sbx_proto::v1::{ListSecretsRequest, RemoveSecretRequest, SetSecretRequest};
    let mut h = harness().await;
    let req = h.create_req();
    let set = |service: &str, sandbox: &str, value: &str, force: bool| SetSecretRequest {
        service: service.into(),
        sandbox: sandbox.into(),
        value: value.into(),
        force,
    };

    let empty = h
        .client
        .secrets
        .list(ListSecretsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(empty.secrets.is_empty());
    assert!(empty.services.iter().any(|s| s.name == "anthropic"));

    // Stored once; replaced only when asked; bad input refused.
    let sec = &mut h.client.secrets;
    let r = sec
        .set(set("anthropic", "", "sk-ant-real-0001", false))
        .await
        .unwrap();
    assert!(!r.into_inner().replaced);
    let err = sec
        .set(set("anthropic", "", "sk-ant-real-0002", false))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(err.message().contains("--force"), "{}", err.message());
    let r = sec
        .set(set("anthropic", "", "sk-ant-real-0002", true))
        .await
        .unwrap();
    assert!(r.into_inner().replaced);
    let err = sec
        .set(set("nope", "", "value-1234", false))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert!(err.message().contains("anthropic"), "{}", err.message());
    let err = sec
        .set(set("openai", "", "has a space", false))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    let err = sec
        .set(set("github", "no-such-sandbox", "gho_x1234567", false))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);

    // A running sandbox's processes get the placeholder and the CA, never
    // the value.
    let s = h.client.sandboxes.create(req).await.unwrap().into_inner();
    h.client
        .sandboxes
        .start(StartRequest {
            sandbox: s.id.clone(),
        })
        .await
        .unwrap();
    let (out, code) = exec_once(
        &mut h.client.sandboxes,
        ExecStart {
            sandbox: s.name.clone(),
            argv: vec!["env".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(code, 0);
    assert!(
        out.contains("ANTHROPIC_API_KEY=sk-ant-api03-sbx-proxy-managed\n"),
        "{out}"
    );
    assert!(
        out.contains("NODE_EXTRA_CA_CERTS=/etc/sbx/ca.pem\n"),
        "{out}"
    );
    assert!(!out.contains("sk-ant-real"), "{out}");
    assert!(!out.contains("GH_TOKEN"), "{out}");
    let prepared = h.driver.prepared(&s.id).unwrap();
    assert!(
        prepared.ca_pem.starts_with("-----BEGIN CERTIFICATE-----"),
        "{}",
        prepared.ca_pem
    );
    use std::os::unix::fs::PermissionsExt as _;
    let key = h.paths.sandbox_dir(&s.id).join("ca.key");
    assert_eq!(
        std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // A secret for this sandbox alone; set while it runs, it applies to
    // the next process at once.
    let sec = &mut h.client.secrets;
    sec.set(set("github", &s.name, "gho_mine_0001", false))
        .await
        .unwrap();
    let all = sec
        .list(ListSecretsRequest::default())
        .await
        .unwrap()
        .into_inner()
        .secrets;
    let scoped: Vec<(String, String)> = all
        .iter()
        .map(|x| (x.sandbox_name.clone(), x.service.clone()))
        .collect();
    assert_eq!(
        scoped,
        vec![
            (String::new(), "anthropic".to_owned()),
            (s.name.clone(), "github".to_owned())
        ]
    );
    let (out, _) = exec_once(
        &mut h.client.sandboxes,
        ExecStart {
            sandbox: s.name.clone(),
            argv: vec!["env".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        out.contains("GH_TOKEN=gho_sbxproxymanaged000000000000000000000\n"),
        "{out}"
    );
    let stored = std::fs::read_to_string(&h.paths.secrets_file).unwrap();
    assert!(stored.contains("gho_mine_0001"));

    // Removing the sandbox removes its own secrets, not the global ones.
    h.client
        .sandboxes
        .remove(RemoveRequest {
            sandbox: s.id.clone(),
            force: true,
        })
        .await
        .unwrap();
    let stored = std::fs::read_to_string(&h.paths.secrets_file).unwrap();
    assert!(!stored.contains("gho_mine_0001"), "{stored}");
    assert!(stored.contains("sk-ant-real-0002"));

    let sec = &mut h.client.secrets;
    sec.remove(RemoveSecretRequest {
        service: "anthropic".into(),
        sandbox: String::new(),
    })
    .await
    .unwrap();
    let err = sec
        .remove(RemoveSecretRequest {
            service: "anthropic".into(),
            sandbox: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    assert_eq!(err.message(), "no anthropic secret is stored globally");

    h.shutdown().await;
}

/// Every file under `dir`, read as bytes.
fn files_under(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(files_under(&p));
        } else {
            out.push((p.clone(), std::fs::read(&p).unwrap()));
        }
    }
    out
}

/// What the gateway would send upstream for one request from `sandbox` to
/// `host`, with the daemon's own credentials: the headers after the swap,
/// or why the request was refused.
fn through_gateway(
    d: &sbxd::daemon::Daemon,
    sandbox: &str,
    host: &str,
    uri: &str,
    headers: &[(&str, &str)],
) -> Result<Vec<(String, String)>, String> {
    use tonic::codegen::http;
    let bindings = d.credentials().bindings(sandbox, host);
    let mut b = http::Request::builder().uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut parts = b.body(()).unwrap().into_parts().0;
    sbx_gateway::swap(&mut parts, &bindings)?;
    Ok(parts
        .headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
        .collect())
}

#[tokio::test]
async fn custom_secrets_go_only_to_their_hosts_and_headers() {
    use sbx_proto::v1::{
        ListSecretsRequest, RemoveSecretRequest, SetCustomSecretRequest, SetSecretRequest,
    };
    const VALUE: &str = "real-custom-value-0001";
    const MINE: &str = "real-sandbox-value-0002";
    let mut h = harness().await;
    let custom = |hosts: &[&str], env: &str, headers: &[&str], sandbox: &str, value: &str| {
        SetCustomSecretRequest {
            hosts: hosts.iter().map(|s| (*s).to_owned()).collect(),
            env: env.into(),
            headers: headers.iter().map(|s| (*s).to_owned()).collect(),
            sandbox: sandbox.into(),
            value: value.into(),
            force: false,
        }
    };
    let sec = &mut h.client.secrets;

    // Bad requests are refused before anything is stored.
    for (req, want) in [
        (custom(&["**"], "API_KEY", &[], "", VALUE), "every host"),
        (custom(&["**.com"], "API_KEY", &[], "", VALUE), "top-level"),
        (
            custom(&["10.0.0.0/8"], "API_KEY", &[], "", VALUE),
            "address",
        ),
        (
            custom(&["api.example.com:80"], "API_KEY", &[], "", VALUE),
            "HTTPS",
        ),
        (custom(&[], "API_KEY", &[], "", VALUE), "--host"),
        (
            custom(&["api.example.com"], "GH_TOKEN", &[], "", VALUE),
            "github",
        ),
        (
            custom(&["api.example.com"], "NODE_EXTRA_CA_CERTS", &[], "", VALUE),
            "CA",
        ),
        (
            custom(&["api.example.com"], "1BAD", &[], "", VALUE),
            "variable name",
        ),
        (
            custom(&["api.example.com"], "API_KEY", &["Host"], "", VALUE),
            "controls",
        ),
        (
            custom(&["api.example.com"], "API_KEY", &[], "", "short"),
            "at least 8",
        ),
    ] {
        let err = sec.set_custom(req).await.unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument, "{}", err.message());
        assert!(err.message().contains(want), "{want}: {}", err.message());
    }
    let err = sec
        .set(SetSecretRequest {
            service: "custom:API_KEY".into(),
            value: VALUE.into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(err.message().contains("set-custom"), "{}", err.message());
    assert!(
        sec.list(ListSecretsRequest::default())
            .await
            .unwrap()
            .into_inner()
            .secrets
            .is_empty()
    );

    // Stored once; replaced only with force, keeping the placeholder.
    let r = sec
        .set_custom(custom(
            &["API.example.com", "**.svc.example.org"],
            "EXAMPLE_KEY",
            &["X-Api-Key"],
            "",
            VALUE,
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(!r.replaced);
    assert_eq!(r.name, "custom:EXAMPLE_KEY");
    assert_eq!(r.hosts, ["api.example.com", "**.svc.example.org"]);
    // No policy yet: a secret never opens a host, so both are reported.
    assert_eq!(r.blocked, ["api.example.com", "**.svc.example.org"]);
    assert_eq!(r.headers, ["x-api-key"]);
    let placeholder = r.placeholder.clone();
    assert!(placeholder.starts_with("sbx-cs-"), "{placeholder}");
    let again = custom(
        &["api.example.com", "**.svc.example.org"],
        "EXAMPLE_KEY",
        &["X-Api-Key"],
        "",
        VALUE,
    );
    let err = sec.set_custom(again.clone()).await.unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(err.message().contains("--force"), "{}", err.message());
    let r = sec
        .set_custom(SetCustomSecretRequest {
            force: true,
            ..again.clone()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r.replaced);
    assert_eq!(r.placeholder, placeholder);

    // Allowing one host takes it off the blocked list; the wildcard is
    // still blocked under `balanced`.
    {
        use sbx_proto::v1::{
            AddRulesRequest, CreatePolicyRequest, Decision, InitPolicyRequest, UsePolicyRequest,
            use_policy_request::Target,
        };
        let p = &mut h.client.policies;
        p.init(InitPolicyRequest {
            preset: "balanced".into(),
        })
        .await
        .unwrap();
        p.create_policy(CreatePolicyRequest {
            name: "mine".into(),
            from: "balanced".into(),
        })
        .await
        .unwrap();
        p.use_policy(UsePolicyRequest {
            name: "mine".into(),
            target: Some(Target::Default(true)),
        })
        .await
        .unwrap();
        p.add_rules(AddRulesRequest {
            decision: Decision::Allow.into(),
            resources: vec!["api.example.com".into()],
            sandbox: String::new(),
            policy: String::new(),
        })
        .await
        .unwrap();
    }
    let sec = &mut h.client.secrets;
    let r = sec
        .set_custom(SetCustomSecretRequest {
            force: true,
            ..again.clone()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.blocked, ["**.svc.example.org"]);

    // The sandbox sees the placeholder in the variable, never the value.
    let s = h
        .client
        .sandboxes
        .create(h.create_req())
        .await
        .unwrap()
        .into_inner();
    h.client
        .sandboxes
        .start(StartRequest {
            sandbox: s.id.clone(),
        })
        .await
        .unwrap();
    let (out, code) = exec_once(
        &mut h.client.sandboxes,
        ExecStart {
            sandbox: s.name.clone(),
            argv: vec!["env".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(code, 0);
    assert!(
        out.contains(&format!("EXAMPLE_KEY={placeholder}\n")),
        "{out}"
    );
    assert!(!out.contains(VALUE), "{out}");
    let prepared = h.driver.prepared(&s.id).unwrap();
    assert!(!format!("{prepared:?}").contains(VALUE));
    for (path, bytes) in files_under(&h.paths.sandbox_dir(&s.id)) {
        assert!(
            !String::from_utf8_lossy(&bytes).contains(VALUE),
            "{}",
            path.display()
        );
    }
    // The record file holds no value; the host's store does.
    let records = std::fs::read_to_string(&h.paths.custom_secrets_file).unwrap();
    assert!(records.contains(&placeholder) && !records.contains(VALUE));
    assert!(
        std::fs::read_to_string(&h.paths.secrets_file)
            .unwrap()
            .contains(VALUE)
    );

    // The gateway sends it to the bound hosts, in the bound header only.
    let d = h.daemon.clone();
    for host in ["api.example.com", "a.b.svc.example.org"] {
        let sent = through_gateway(
            &d,
            &s.id,
            host,
            "/v1/things",
            &[("x-api-key", &placeholder), ("user-agent", "test")],
        )
        .unwrap();
        assert!(
            sent.contains(&("x-api-key".to_owned(), VALUE.to_owned())),
            "{host}: {sent:?}"
        );
        assert!(sent.contains(&("user-agent".to_owned(), "test".to_owned())));
    }
    for host in ["example.com", "svc.example.org", "api.example.com.evil.net"] {
        let sent = through_gateway(&d, &s.id, host, "/", &[("x-api-key", &placeholder)]).unwrap();
        assert!(
            sent.contains(&("x-api-key".to_owned(), placeholder.clone())),
            "{host}: {sent:?}"
        );
        assert!(d.credentials().bindings(&s.id, host).is_empty(), "{host}");
    }
    let bearer = format!("Bearer {placeholder}");
    let err = through_gateway(
        &d,
        &s.id,
        "api.example.com",
        "/",
        &[("authorization", &bearer)],
    )
    .unwrap_err();
    assert!(err.contains("custom:EXAMPLE_KEY"), "{err}");
    assert!(err.contains("authorization header"), "{err}");
    let err = through_gateway(
        &d,
        &s.id,
        "api.example.com",
        &format!("/?key={placeholder}"),
        &[],
    )
    .unwrap_err();
    assert!(err.contains("URL"), "{err}");

    // One for this sandbox alone, with the default headers.
    let sec = &mut h.client.secrets;
    sec.set_custom(custom(
        &["other.example.net"],
        "OTHER_TOKEN",
        &[],
        &s.name,
        MINE,
    ))
    .await
    .unwrap();
    let mine = sec
        .list(ListSecretsRequest {
            sandbox: s.name.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .secrets;
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].service, "custom:OTHER_TOKEN");
    assert_eq!(mine[0].sandbox_name, s.name);
    assert!(mine[0].custom && mine[0].default_headers);
    assert!(mine[0].headers.contains(&"authorization".to_owned()));
    let other = mine[0].placeholder.clone();
    let sent = through_gateway(
        &d,
        &s.id,
        "other.example.net",
        "/",
        &[("authorization", &format!("Bearer {other}"))],
    )
    .unwrap();
    assert!(
        sent.contains(&("authorization".to_owned(), format!("Bearer {MINE}"))),
        "{sent:?}"
    );

    // ls shows both, never a value; --host and --env-name filter.
    let list = |host: &str, env_name: &str| ListSecretsRequest {
        host: host.into(),
        env_name: env_name.into(),
        ..Default::default()
    };
    let all = sec.list(list("", "")).await.unwrap().into_inner().secrets;
    let names: Vec<(&str, &str)> = all
        .iter()
        .map(|x| (x.sandbox_name.as_str(), x.service.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("", "custom:EXAMPLE_KEY"),
            (s.name.as_str(), "custom:OTHER_TOKEN")
        ]
    );
    assert!(!format!("{all:?}").contains(VALUE) && !format!("{all:?}").contains(MINE));
    assert_eq!(all[0].hosts, ["api.example.com", "**.svc.example.org"]);
    assert_eq!(all[0].headers, ["x-api-key"]);
    assert_eq!(all[0].placeholder, placeholder);
    let by_host = sec
        .list(list("deep.svc.example.org", ""))
        .await
        .unwrap()
        .into_inner()
        .secrets;
    assert_eq!(by_host.len(), 1);
    assert_eq!(by_host[0].service, "custom:EXAMPLE_KEY");
    let by_env = sec
        .list(list("", "OTHER_TOKEN"))
        .await
        .unwrap()
        .into_inner()
        .secrets;
    assert_eq!(by_env.len(), 1);
    assert_eq!(by_env[0].service, "custom:OTHER_TOKEN");
    assert!(
        sec.list(list("api.github.com", ""))
            .await
            .unwrap()
            .into_inner()
            .secrets
            .is_empty()
    );

    // Removing the sandbox removes its own, not the global one.
    h.client
        .sandboxes
        .remove(RemoveRequest {
            sandbox: s.id.clone(),
            force: true,
        })
        .await
        .unwrap();
    let stored = std::fs::read_to_string(&h.paths.secrets_file).unwrap();
    assert!(!stored.contains(MINE) && stored.contains(VALUE), "{stored}");
    let records = std::fs::read_to_string(&h.paths.custom_secrets_file).unwrap();
    assert!(!records.contains("OTHER_TOKEN") && records.contains("EXAMPLE_KEY"));

    // Removed by the name ls shows.
    let sec = &mut h.client.secrets;
    let rm = || RemoveSecretRequest {
        service: "custom:EXAMPLE_KEY".into(),
        sandbox: String::new(),
    };
    sec.remove(rm()).await.unwrap();
    let err = sec.remove(rm()).await.unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    assert_eq!(
        err.message(),
        "no custom:EXAMPLE_KEY secret is stored globally"
    );
    assert!(
        !std::fs::read_to_string(&h.paths.secrets_file)
            .unwrap()
            .contains(VALUE)
    );
    assert!(
        sec.list(ListSecretsRequest::default())
            .await
            .unwrap()
            .into_inner()
            .secrets
            .is_empty()
    );

    h.shutdown().await;
}

#[tokio::test]
async fn run_starts_the_agent_of_an_agent_template_only() {
    let mut h = harness().await;
    let base = h.create_req();
    let claude = CreateRequest {
        template: "claude".into(),
        ..h.create_req()
    };
    let c = &mut h.client.sandboxes;
    let b = c.create(base).await.unwrap().into_inner();
    let a = c.create(claude).await.unwrap().into_inner();
    assert_eq!(a.template, "claude");
    for id in [&a.id, &b.id] {
        c.start(StartRequest {
            sandbox: id.clone(),
        })
        .await
        .unwrap();
    }

    // `sbx run claude . -- --continue`: the launcher, then the agent's own
    // flags, then the user's.
    let (out, code) = exec_once(
        c,
        ExecStart {
            sandbox: a.id.clone(),
            argv: vec!["--continue".into()],
            agent: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(code, 0);
    assert!(out.contains("/bin/sh -c "), "{out}");
    assert!(
        out.trim_end().ends_with(
            "sbx-agent @anthropic-ai/claude-code claude Claude Code --dangerously-skip-permissions --continue"
        ),
        "{out}"
    );

    // `sbx exec` on the same sandbox, and `sbx run` on base, run argv as is.
    for (id, agent) in [(&a.id, false), (&b.id, true)] {
        let (out, _) = exec_once(
            c,
            ExecStart {
                sandbox: id.clone(),
                argv: vec!["pwd".into()],
                agent,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(out.ends_with("]: pwd\n"), "{out}");
    }
}

#[tokio::test]
async fn stop_saves_the_vm_and_start_resumes_it_once() {
    let mut h = harness_with(FakeDriver::new().with_save_state()).await;
    let req = h.create_req();
    let c = &mut h.client.sandboxes;
    let s = c.create(req).await.unwrap().into_inner();
    let dir = h.paths.sandbox_dir(&s.id);
    let start = |id: &str| StartRequest {
        sandbox: id.to_owned(),
    };
    let stop = |id: &str, force: bool| StopRequest {
        sandbox: id.to_owned(),
        force,
    };

    // The first start boots and prepares the guest.
    c.start(start(&s.id)).await.unwrap();
    assert!(h.driver.prepared(&s.id).is_some());

    // A plain stop saves the VM, private to the user.
    c.stop(stop(&s.id, false)).await.unwrap();
    let state = dir.join("vm.state");
    assert!(state.is_file(), "no saved state");
    use std::os::unix::fs::PermissionsExt as _;
    assert_eq!(
        std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Start resumes from it (no second workspace setup) and uses it up.
    let before = h.driver.prepared(&s.id);
    h.driver.forget_prepared(&s.id);
    let v = c.start(start(&s.id)).await.unwrap().into_inner();
    assert_eq!(v.state, i32::from(State::Running));
    assert!(
        h.driver.prepared(&s.id).is_none(),
        "resume re-prepared the guest"
    );
    assert!(before.is_some());
    assert!(!state.exists() && !dir.join("vm.state.spec").exists());

    // A saved state that does not match the VM is not restored: it boots.
    c.stop(stop(&s.id, false)).await.unwrap();
    std::fs::write(dir.join("vm.state.spec"), "something else").unwrap();
    c.start(start(&s.id)).await.unwrap();
    assert!(
        h.driver.prepared(&s.id).is_some(),
        "a stale state was restored"
    );
    assert!(!state.exists());

    // --force pulls the plug and saves nothing.
    c.stop(stop(&s.id, true)).await.unwrap();
    assert!(!state.exists());
    h.shutdown().await;
}

/// `sbx daemon install` returns only once sbxd answers: the socket is bound
/// before the daemon serves, and a client must wait through that gap.
#[tokio::test]
async fn wait_ready_waits_for_a_daemon_that_binds_before_it_serves() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths_in(home.path());
    let daemon = Arc::new(daemon(&paths));
    let listener = sbxd::bind_socket(&paths.socket).await.unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        // As sbxd does while it registers its sandboxes.
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        sbxd::serve(daemon, listener, async {
            let _ = rx.await;
        })
        .await
    });
    let info = sbx::service::wait_ready(&paths.socket, std::time::Duration::from_secs(20))
        .await
        .unwrap();
    assert!(!info.version.is_empty());
    let _ = tx.send(());
    server.await.unwrap().unwrap();
}

/// Waits until sbxd reports `monitor` for a running sandbox.
async fn monitor_becomes(
    c: &mut sbx_proto::v1::sandboxes_client::SandboxesClient<tonic::transport::Channel>,
    id: &str,
    want: &str,
) {
    for _ in 0..100 {
        let s = c
            .get(GetRequest {
                sandbox: id.to_owned(),
            })
            .await
            .unwrap()
            .into_inner();
        if s.monitor == want {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("monitor of {id} never became {want:?}");
}

fn activity_req(sandbox: &str, follow: bool) -> sbx_proto::v1::SandboxActivityRequest {
    sbx_proto::v1::SandboxActivityRequest {
        sandbox: sandbox.to_owned(),
        limit: 0,
        follow,
    }
}

#[tokio::test]
async fn activity_records_what_runs_with_its_session() {
    use sbx_proto::v1::process_event::Kind;
    let mut h = harness().await;
    let req = h.create_req();
    let c = &mut h.client.sandboxes;
    let s = c.create(req).await.unwrap().into_inner();
    assert_eq!(s.monitor, "", "a stopped sandbox is not monitored");
    c.start(StartRequest {
        sandbox: s.id.clone(),
    })
    .await
    .unwrap();
    monitor_becomes(c, &s.id, "on").await;

    // Follow from before the command runs.
    let mut live = c
        .activity(activity_req(&s.name, true))
        .await
        .unwrap()
        .into_inner();
    // A client cannot choose the session label.
    let (_, code) = exec_once(
        c,
        ExecStart {
            sandbox: s.id.clone(),
            argv: vec!["make".into(), "test".into()],
            session: "agent".into(),
            ..ExecStart::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(code, 0);
    let started = live.message().await.unwrap().unwrap();
    assert_eq!(started.sandbox, s.id);
    let Some(Kind::Exec(e)) = &started.kind else {
        panic!("{started:?}")
    };
    assert_eq!(e.argv, ["make", "test"]);
    assert_eq!(e.session, "exec");
    let ended = live.message().await.unwrap().unwrap();
    let Some(Kind::Exit(x)) = &ended.kind else {
        panic!("{ended:?}")
    };
    assert_eq!((x.exec_seq, x.code), (started.seq, 0));

    // A shell is its own kind of session; history comes back oldest first.
    exec_once(
        c,
        ExecStart {
            sandbox: s.id.clone(),
            ..ExecStart::default()
        },
    )
    .await
    .unwrap();
    let mut held = c
        .activity(activity_req(&s.id, false))
        .await
        .unwrap()
        .into_inner();
    let mut sessions = Vec::new();
    while let Some(ev) = held.message().await.unwrap() {
        if let Some(Kind::Exec(e)) = ev.kind {
            sessions.push(e.session);
        }
    }
    assert_eq!(sessions, ["exec", "shell"]);

    // Stopping ends monitoring; removing forgets the sandbox's activity.
    c.stop(StopRequest {
        sandbox: s.id.clone(),
        force: true,
    })
    .await
    .unwrap();
    let got = c
        .get(GetRequest {
            sandbox: s.id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(got.monitor, "");
    c.remove(RemoveRequest {
        sandbox: s.id.clone(),
        force: false,
    })
    .await
    .unwrap();
    let mut after = c
        .activity(activity_req("", false))
        .await
        .unwrap()
        .into_inner();
    assert!(after.message().await.unwrap().is_none());
    h.shutdown().await;
}

#[tokio::test]
async fn a_guest_without_the_monitor_says_to_upgrade() {
    let mut h = harness_with(FakeDriver::new().without_monitor()).await;
    let req = h.create_req();
    let c = &mut h.client.sandboxes;
    let s = c.create(req).await.unwrap().into_inner();
    c.start(StartRequest {
        sandbox: s.id.clone(),
    })
    .await
    .unwrap();
    monitor_becomes(c, &s.id, "unsupported").await;
    h.shutdown().await;
}

#[tokio::test]
async fn upgrade_replaces_only_the_root_disk_of_a_stopped_sandbox() {
    let mut h = harness_with(FakeDriver::new().with_save_state()).await;
    let req = h.create_req();
    let c = &mut h.client.sandboxes;
    let s = c.create(req).await.unwrap().into_inner();
    let dir = h.paths.sandbox_dir(&s.id);
    c.start(StartRequest {
        sandbox: s.id.clone(),
    })
    .await
    .unwrap();
    let err = c
        .upgrade(sbx_proto::v1::UpgradeRequest {
            sandbox: s.name.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(err.message().contains("stop it first"), "{}", err.message());

    // Stopped (and saved): the root disk is replaced, the rest kept.
    c.stop(StopRequest {
        sandbox: s.id.clone(),
        force: false,
    })
    .await
    .unwrap();
    assert!(dir.join("vm.state").is_file());
    std::fs::write(dir.join("root.img"), b"changed by the guest").unwrap();
    std::fs::write(dir.join("state.img"), b"the user's /home").unwrap();
    let up = c
        .upgrade(sbx_proto::v1::UpgradeRequest {
            sandbox: s.name.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(up.id, s.id);
    assert_eq!(std::fs::read(dir.join("root.img")).unwrap(), b"disk");
    assert_eq!(
        std::fs::read(dir.join("state.img")).unwrap(),
        b"the user's /home"
    );
    assert!(!dir.join("vm.state").exists(), "saved VM must not resume");
    assert!(!dir.join("root.img.upgrade").exists());
    // It still starts.
    c.start(StartRequest {
        sandbox: s.id.clone(),
    })
    .await
    .unwrap();
    h.shutdown().await;
}

#[tokio::test]
async fn a_saved_vm_is_dropped_when_the_driver_cannot_restore_it() {
    // Saved by an earlier daemon whose driver could restore it (here as Cloud
    // Hypervisor saves one: a directory). This driver cannot, and the boot
    // that follows changes the disks, so the memory must never be resumed
    // after it, even by a daemon that could.
    let mut h = harness_with(FakeDriver::new()).await;
    let req = h.create_req();
    let c = &mut h.client.sandboxes;
    let s = c.create(req).await.unwrap().into_inner();
    let dir = h.paths.sandbox_dir(&s.id);
    std::fs::create_dir(dir.join("vm.state")).unwrap();
    std::fs::write(dir.join("vm.state").join("memory-ranges"), b"old memory").unwrap();
    std::fs::write(dir.join("vm.state.spec"), b"fp").unwrap();
    c.start(StartRequest {
        sandbox: s.id.clone(),
    })
    .await
    .unwrap();
    assert!(!dir.join("vm.state").exists(), "stale saved VM kept");
    assert!(!dir.join("vm.state.spec").exists());
    h.shutdown().await;
}

const MINUTE: std::time::Duration = std::time::Duration::from_secs(60);
const YEAR: std::time::Duration = std::time::Duration::from_secs(365 * 86_400);

#[tokio::test]
async fn an_idle_sandbox_is_saved_and_stopped_and_resumes() {
    use std::time::Instant;
    let mut h = harness_with(FakeDriver::new().with_save_state()).await;
    let mut req = h.create_req();
    req.idle_stop = "30m".into();
    let c = &mut h.client.sandboxes;
    let s = c.create(req).await.unwrap().into_inner();
    assert_eq!(
        (s.idle_stop.as_str(), s.idle_stop_secs, s.idle_stop_at_unix),
        ("30m", 1800, 0),
        "no countdown while stopped"
    );
    let started = Instant::now();
    let v = c
        .start(StartRequest {
            sandbox: s.id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    let left = v.idle_stop_at_unix - sbx::unix_now();
    assert!((1790..=1800).contains(&left), "{left}");
    let i = sbx::inspect::gather(&mut h.client, &s.name).await.unwrap();
    let text = sbx::inspect::table(&i, sbx::unix_now());
    assert!(
        text.lines()
            .any(|l| l.trim_start().starts_with("Idle stop") && l.contains("after 30m; stops in ")),
        "{text}"
    );
    assert_eq!(sbx::inspect::json(&i)["idle_stop"]["period_secs"], 1800);

    // Idle, but not for the whole period yet.
    assert!(h.daemon.check_idle(started + 29 * MINUTE).await.is_empty());
    let c = &mut h.client.sandboxes;
    let get = |id: &str| GetRequest {
        sandbox: id.to_owned(),
    };
    let v = c.get(get(&s.id)).await.unwrap().into_inner();
    assert_eq!(v.state, i32::from(State::Running));

    // Idle for the whole period: saved and stopped, as `sbx stop` would.
    assert_eq!(
        h.daemon.check_idle(Instant::now() + 31 * MINUTE).await,
        std::slice::from_ref(&s.id)
    );
    let v = c.get(get(&s.id)).await.unwrap().into_inner();
    assert_eq!(v.state, i32::from(State::Stopped));
    assert!(h.paths.sandbox_dir(&s.id).join("vm.state").is_file());
    assert!(
        h.daemon.check_idle(Instant::now() + YEAR).await.is_empty(),
        "a stopped sandbox is left alone"
    );

    // The next start resumes it.
    h.driver.forget_prepared(&s.id);
    let v = c
        .start(StartRequest {
            sandbox: s.id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(v.state, i32::from(State::Running));
    assert!(h.driver.prepared(&s.id).is_none(), "booted, not resumed");
    h.shutdown().await;
}

#[tokio::test]
async fn a_sandbox_in_use_is_not_stopped() {
    use sbx_proto::v1::SetIdleStopRequest;
    use std::time::Instant;
    let mut h = harness().await;
    let req = h.create_req();
    let c = &mut h.client.sandboxes;
    let s = c.create(req).await.unwrap().into_inner();
    assert_eq!((s.idle_stop.as_str(), s.idle_stop_secs), ("", 0));
    c.start(StartRequest {
        sandbox: s.id.clone(),
    })
    .await
    .unwrap();
    assert!(
        h.daemon.check_idle(Instant::now() + YEAR).await.is_empty(),
        "off unless asked for"
    );

    let v = c
        .set_idle_stop(SetIdleStopRequest {
            sandbox: s.name.clone(),
            idle_stop: "30m".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!((v.idle_stop.as_str(), v.idle_stop_secs), ("30m", 1800));
    let err = c
        .set_idle_stop(SetIdleStopRequest {
            sandbox: s.name.clone(),
            idle_stop: "soon".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    // An attached session: the exec stream stays open until its input ends.
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(ExecInput {
        input: Some(Input::Start(ExecStart {
            sandbox: s.id.clone(),
            argv: vec!["sleep".into(), "infinity".into()],
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let mut out = c
        .exec(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        out.message().await.unwrap().unwrap().output,
        Some(Output::Started(_))
    ));
    let later = Instant::now() + 120 * MINUTE;
    assert!(
        h.daemon.check_idle(later).await.is_empty(),
        "stopped with a session open"
    );
    let v = c
        .get(GetRequest {
            sandbox: s.id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(v.state, i32::from(State::Running));
    assert_eq!(v.idle_stop_at_unix, 0);
    assert!(
        sbx::idle::describe(&v, sbx::unix_now()).ends_with("in use (a session is open)"),
        "{v:?}"
    );

    // The session ends. It was in use at the last check, so the period
    // counts from there.
    tx.send(ExecInput {
        input: Some(Input::StdinEof(true)),
    })
    .await
    .unwrap();
    while out.message().await.unwrap().is_some() {}
    drop((out, tx));
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while h.daemon.idle.activity.in_session(&s.id) {
        assert!(Instant::now() < deadline, "the session never ended");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(h.daemon.check_idle(later + 29 * MINUTE).await.is_empty());
    assert_eq!(
        h.daemon.check_idle(later + 31 * MINUTE).await,
        std::slice::from_ref(&s.id)
    );
    h.shutdown().await;
}

#[tokio::test]
async fn off_never_stops_and_overrides_the_daemon_default() {
    use sbxd::daemon::CreateSpec;
    use std::time::Instant;
    let home = tempfile::tempdir().unwrap();
    let paths = sbxd::paths::Paths::new(home.path().join("h"), Some(home.path().join("guest")));
    paths.ensure().unwrap();
    std::fs::create_dir_all(&paths.guest).unwrap();
    std::fs::write(paths.kernel(), b"k").unwrap();
    let d = daemon(&paths).with_idle_stop_default(Some(10 * MINUTE));
    let (ws_default, ws_off) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let spec = |ws: &tempfile::TempDir, idle_stop: &str| CreateSpec {
        workspace: ws.path().to_string_lossy().into_owned(),
        idle_stop: idle_stop.into(),
        ..Default::default()
    };
    let bad = d.create(spec(&ws_default, "5s")).await.unwrap_err();
    assert!(matches!(bad, sbxd::daemon::Error::Invalid(_)), "{bad}");
    let follows = d.create(spec(&ws_default, "")).await.unwrap().record.id;
    let off = d.create(spec(&ws_off, "off")).await.unwrap().record.id;
    for id in [&follows, &off] {
        d.start(id).await.unwrap();
    }

    let stopped = d.check_idle(Instant::now() + 11 * MINUTE).await;
    assert_eq!(
        stopped,
        std::slice::from_ref(&follows),
        "the default applies"
    );
    assert_eq!(
        d.get(&off).await.unwrap().status,
        sbx_driver::VmStatus::Running
    );
    assert!(
        d.check_idle(Instant::now() + YEAR).await.is_empty(),
        "off never stops"
    );

    // Turned off later, the other is not stopped either, and the setting
    // is kept in its record.
    d.start(&follows).await.unwrap();
    d.set_idle_stop(&follows, "off").await.unwrap();
    assert!(d.check_idle(Instant::now() + YEAR).await.is_empty());
    let json = std::fs::read_to_string(&paths.state_file).unwrap();
    assert_eq!(json.matches("\"idle_stop\": \"off\"").count(), 2, "{json}");
    assert!(d.set_idle_stop(&follows, "").await.is_err());
    d.stop_all().await;
}

fn logs_req(sandbox: &str, follow: bool) -> sbx_proto::v1::SandboxLogsRequest {
    sbx_proto::v1::SandboxLogsRequest {
        sandbox: sandbox.to_owned(),
        follow,
        ..Default::default()
    }
}

/// An audit event about `sandbox`, as sbxd's audit layer would write it.
fn audit_event(kind: &str, level: &str, sandbox: &str, extra: &[(&str, &str)]) -> sbx_audit::Event {
    let mut fields = serde_json::Map::new();
    fields.insert("sandbox".into(), sandbox.into());
    for (k, v) in extra {
        fields.insert((*k).into(), (*v).into());
    }
    sbx_audit::Event {
        kind: kind.into(),
        level: level.into(),
        target: "sbxd::daemon".into(),
        fields,
    }
}

/// A sandbox's logs so far, as `sbx logs` prints them.
async fn log_lines(
    c: &mut sbx_proto::v1::sandboxes_client::SandboxesClient<tonic::transport::Channel>,
    req: sbx_proto::v1::SandboxLogsRequest,
) -> Vec<String> {
    let mut stream = c.logs(req).await.unwrap().into_inner();
    let mut lines = Vec::new();
    while let Some(e) = stream.message().await.unwrap() {
        lines.push(sbx::logs::entry_line(&e));
    }
    lines
}

/// Waits until the logs have a line containing `want` (the console pump
/// runs every 200 ms).
async fn logs_show(
    c: &mut sbx_proto::v1::sandboxes_client::SandboxesClient<tonic::transport::Channel>,
    sandbox: &str,
    want: &str,
) -> Vec<String> {
    for _ in 0..250 {
        let lines = log_lines(c, logs_req(sandbox, false)).await;
        if lines.iter().any(|l| l.contains(want)) {
            return lines;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("the logs of {sandbox} never showed {want:?}");
}

/// Reads a follower until a line containing `want` arrives.
async fn follow_until(live: &mut tonic::Streaming<sbx_proto::v1::SandboxLogEntry>, want: &str) {
    let found = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(e) = live.message().await.unwrap() {
            if sbx::logs::entry_line(&e).contains(want) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(found, "the follower never got {want:?}");
}

fn append_console(path: &std::path::Path, text: &str) {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}

#[tokio::test]
async fn logs_merge_the_console_with_sbxds_events_and_follow_them() {
    let mut h = harness().await;
    let req = h.create_req();
    let audit = sbx_audit::AuditLog::open(&h.paths.audit).unwrap();
    let c = &mut h.client.sandboxes;
    let s = c.create(req).await.unwrap().into_inner();
    audit
        .append(audit_event("sandbox.create", "INFO", &s.id, &[]))
        .unwrap();
    c.start(StartRequest {
        sandbox: s.id.clone(),
    })
    .await
    .unwrap();
    // Play the guest: it writes to its console.
    let console = h.driver.spec(&s.id).unwrap().console_log;
    append_console(
        &console,
        "[    0.000000] Booting Linux\n\x1b[31msbx-init ready\x1b[0m\r\n",
    );
    let lines = logs_show(c, &s.name, "sbx-init ready").await;
    audit
        .append(audit_event(
            "sandbox.start",
            "INFO",
            &s.id,
            &[("mode", "boot")],
        ))
        .unwrap();
    audit
        .append(audit_event("sandbox.start", "INFO", "ffffffffffff", &[]))
        .unwrap();
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[0].ends_with(" sbxd    sandbox.create"), "{lines:?}");
    assert!(lines[1].ends_with(" console [    0.000000] Booting Linux"));
    assert!(
        lines[2].ends_with(" console sbx-init ready"),
        "escapes dropped"
    );

    let lines = log_lines(c, logs_req(&s.id, false)).await;
    assert_eq!(
        lines.len(),
        4,
        "another sandbox's events stay out: {lines:?}"
    );
    assert!(lines[3].ends_with(" sbxd    sandbox.start mode=boot"));
    let mut last = logs_req(&s.id, false);
    last.tail = 1;
    assert_eq!(log_lines(c, last).await, lines[3..]);
    let mut later = logs_req(&s.id, false);
    later.since_unix_ms = i64::MAX;
    assert!(log_lines(c, later).await.is_empty());

    // The CLI prints the same, and JSON lines with --json.
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_sbx"))
        .arg("--home")
        .arg(&h.paths.home)
        .args(["logs", &s.name, "-n", "2", "--json"])
        .output()
        .await
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let json: Vec<serde_json::Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(json.len(), 2);
    assert_eq!(json[0]["source"], "console");
    assert_eq!(json[1]["kind"], "sandbox.start");
    assert_eq!(json[1]["fields"]["mode"], "boot");

    // Following: what is logged next arrives as it is logged.
    let mut live = c.logs(logs_req(&s.name, true)).await.unwrap().into_inner();
    follow_until(&mut live, "sandbox.start mode=boot").await;
    append_console(&console, "hello from the guest\n");
    follow_until(&mut live, "console hello from the guest").await;
    audit
        .append(audit_event(
            "gateway.stop",
            "WARN",
            &s.id,
            &[("message", "gateway failed")],
        ))
        .unwrap();
    follow_until(&mut live, "sbxd    gateway.stop WARN gateway failed").await;

    // A last line the guest never finished is kept when it stops.
    append_console(&console, "powering off");
    c.stop(StopRequest {
        sandbox: s.id.clone(),
        force: false,
    })
    .await
    .unwrap();
    let lines = log_lines(c, logs_req(&s.id, false)).await;
    assert!(
        lines.last().unwrap().ends_with(" console powering off"),
        "{lines:?}"
    );

    // Removing the sandbox ends its followers.
    c.remove(RemoveRequest {
        sandbox: s.id.clone(),
        force: false,
    })
    .await
    .unwrap();
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while live.message().await.unwrap().is_some() {}
    })
    .await;
    assert!(ended.is_ok(), "the follower outlived its sandbox");
    let err = c.logs(logs_req(&s.name, false)).await.unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    h.shutdown().await;
}

#[tokio::test]
async fn stopping_sbxd_ends_log_followers() {
    let mut h = harness().await;
    let req = h.create_req();
    let c = &mut h.client.sandboxes;
    let s = c.create(req).await.unwrap().into_inner();
    let mut live = c.logs(logs_req(&s.id, true)).await.unwrap().into_inner();
    tokio::time::timeout(std::time::Duration::from_secs(10), h.shutdown())
        .await
        .expect("sbxd waited on a log follower");
    assert!(matches!(live.message().await, Ok(None) | Err(_)));
}

/// Hosted sbxd: it picks workspaces itself and refuses anything that names
/// the host. A control-plane uid is admitted; any other uid is not.
mod hosted {
    use super::*;
    use sbx_proto::v1::PortsRequest;
    use std::os::unix::fs::PermissionsExt;

    /// A hosted daemon on a shared socket, serving `access`.
    async fn serve(
        dir: &std::path::Path,
        access: sbxd::api::Access,
    ) -> (
        sbxd::paths::Paths,
        std::path::PathBuf,
        oneshot::Sender<()>,
        tokio::task::JoinHandle<anyhow::Result<()>>,
    ) {
        let mut paths = paths_in(dir);
        let run = dir.join("run");
        std::fs::create_dir(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o750)).unwrap();
        paths.socket = run.join("sbxd.sock");
        let root = dir.join("workspaces");
        let daemon = Arc::new(
            daemon_with(&paths, Arc::new(FakeDriver::new())).with_workspace_root(root.clone()),
        );
        daemon.restore().await.unwrap();
        let listener = sbxd::bind_shared_socket(&paths.socket).await.unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let server = tokio::spawn(sbxd::serve_with(daemon, listener, access, async {
            let _ = rx.await;
        }));
        (paths, root, tx, server)
    }

    /// The test's own uid, from a file it just made.
    fn me() -> u32 {
        let f = tempfile::NamedTempFile::new().unwrap();
        f.as_file().metadata().unwrap().uid()
    }

    #[tokio::test]
    async fn workspaces_are_made_by_the_daemon_and_host_paths_refused() {
        let dir = tempfile::tempdir().unwrap();
        let access = sbxd::api::Access {
            owner: me(),
            control: None,
        };
        let (paths, root, stop, server) = serve(dir.path(), access).await;
        let mut c = sbx::connect(&paths.socket).await.unwrap();
        let mode = std::fs::metadata(&paths.socket)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o666);

        let s = c
            .sandboxes
            .create(CreateRequest {
                name: "demo".into(),
                template: "base".into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        // sbxd records the resolved path (/var is /private/var on macOS).
        let ws = root.join("demo").canonicalize().unwrap();
        assert_eq!(s.workspace, ws.to_string_lossy());
        assert_eq!(
            std::fs::metadata(&ws).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let host = tempfile::tempdir().unwrap();
        for (why, req) in [
            (
                "host workspace",
                CreateRequest {
                    name: "a".into(),
                    workspace: host.path().to_string_lossy().into_owned(),
                    ..Default::default()
                },
            ),
            (
                "mounts",
                CreateRequest {
                    name: "b".into(),
                    mounts: vec![Mount {
                        host_path: host.path().to_string_lossy().into_owned(),
                        target: String::new(),
                        read_only: true,
                    }],
                    ..Default::default()
                },
            ),
            (
                "git clone",
                CreateRequest {
                    name: "c".into(),
                    git_clone: true,
                    ..Default::default()
                },
            ),
            (
                "publish",
                CreateRequest {
                    name: "d".into(),
                    publish: vec!["8080".into()],
                    ..Default::default()
                },
            ),
            ("no name", CreateRequest::default()),
            (
                "path in the name",
                CreateRequest {
                    name: "../escape".into(),
                    ..Default::default()
                },
            ),
        ] {
            let e = c.sandboxes.create(req).await.unwrap_err();
            assert_eq!(e.code(), Code::InvalidArgument, "{why}: {e:?}");
        }
        assert!(!dir.path().join("escape").exists());

        let e = c
            .sandboxes
            .publish_ports(PortsRequest {
                sandbox: "demo".into(),
                specs: vec!["8080".into()],
            })
            .await
            .unwrap_err();
        assert_eq!(e.code(), Code::InvalidArgument);

        let _ = stop.send(());
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn only_the_owner_and_the_control_uid_are_served() {
        // Another uid owns this daemon; the test is its control plane.
        let dir = tempfile::tempdir().unwrap();
        let other = me().wrapping_add(1);
        let (paths, _, stop, server) = serve(
            dir.path(),
            sbxd::api::Access {
                owner: other,
                control: Some(me()),
            },
        )
        .await;
        let mut c = sbx::connect(&paths.socket).await.unwrap();
        c.sandboxes.list(ListRequest::default()).await.unwrap();
        let _ = stop.send(());
        server.await.unwrap().unwrap();

        // Neither its owner nor its control plane: refused.
        let dir = tempfile::tempdir().unwrap();
        let (paths, _, stop, server) = serve(
            dir.path(),
            sbxd::api::Access {
                owner: other,
                control: Some(other.wrapping_add(1)),
            },
        )
        .await;
        let mut c = sbx::connect(&paths.socket).await.unwrap();
        let e = c.sandboxes.list(ListRequest::default()).await.unwrap_err();
        assert_eq!(e.code(), Code::PermissionDenied);
        let _ = stop.send(());
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_shared_socket_needs_a_private_directory() {
        let dir = tempfile::tempdir().unwrap();
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = sbxd::bind_shared_socket(&open.join("sbxd.sock"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("reachable by other users"), "{e}");

        // Group-writable: the control plane's group could swap the socket.
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o770)).unwrap();
        let e = sbxd::bind_shared_socket(&open.join("sbxd.sock"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("reachable by other users"), "{e}");

        // A link to a private directory is not the directory.
        let private = dir.path().join("private");
        std::fs::create_dir(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o750)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&private, &link).unwrap();
        let e = sbxd::bind_shared_socket(&link.join("sbxd.sock"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("not a link"), "{e}");
        assert!(
            sbxd::bind_shared_socket(&private.join("sbxd.sock"))
                .await
                .is_ok()
        );
    }
}

#[tokio::test]
async fn history_cli_samples_running_guest() {
    let mut h = harness().await;
    let req = h.create_req();
    let c = &mut h.client.sandboxes;
    let s = c.create(req).await.unwrap().into_inner();
    c.start(StartRequest {
        sandbox: s.id.clone(),
    })
    .await
    .unwrap();
    for count in ["0", "121", "2"] {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_sbx"))
            .arg("--home")
            .arg(h.paths.socket.parent().unwrap())
            .args(["history", &s.name, "--samples", count, "--json"])
            .output()
            .await
            .unwrap();
        if count != "2" {
            assert_eq!(output.status.code(), Some(2));
            continue;
        }
        assert!(output.status.success(), "{output:?}");
        let history: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(history["sandboxId"], s.id);
        assert_eq!(history["samples"].as_array().unwrap().len(), 2);
        assert_eq!(history["samples"][0]["memoryTotalBytes"], 1 << 30);
        assert_eq!(history["samples"][1]["network"]["events"], 0);
    }
    h.shutdown().await;
}
