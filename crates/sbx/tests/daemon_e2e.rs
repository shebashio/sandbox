//! End to end over a real unix socket: CLI client -> sbxd API -> fake driver
//! -> fake guest. Exercises everything except a hypervisor.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use sbx_proto::v1::{
    CreateRequest, ExecInput, ExecStart, GetRequest, InfoRequest, ListRequest, RemoveRequest,
    StartRequest, State, StopRequest, exec_input::Input, exec_output::Output,
};
use tokio::sync::oneshot;
use tonic::Code;

/// Templates for tests: `base` is one prebuilt disk file; nothing is pulled.
#[derive(Debug)]
struct OneDisk(std::path::PathBuf);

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
    let disk = paths.guest.join("base.img");
    std::fs::write(&disk, b"disk").unwrap();
    sbxd::daemon::Daemon::new(
        paths.clone(),
        Arc::new(sbx_driver::fake::FakeDriver::new()),
        Arc::new(OneDisk(disk)),
    )
    .unwrap()
}

struct Harness {
    client: sbx::Client,
    workspace: tempfile::TempDir,
    _home: tempfile::TempDir,
    stop: Option<oneshot::Sender<()>>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
}

async fn harness() -> Harness {
    let home = tempfile::tempdir().unwrap();
    let paths = sbxd::paths::Paths::new(home.path().join("h"), Some(home.path().join("guest")));
    paths.ensure().unwrap();
    std::fs::create_dir_all(&paths.guest).unwrap();
    for asset in [paths.kernel(), paths.builder_disk(), paths.guest_init()] {
        std::fs::write(asset, b"asset").unwrap();
    }

    let daemon = Arc::new(daemon(&paths));
    daemon.restore().await.unwrap();
    let listener = sbxd::bind_socket(&paths.socket).await.unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let server = tokio::spawn(sbxd::serve(daemon, listener, async {
        let _ = rx.await;
    }));
    let client = sbx::connect(&paths.socket).await.unwrap();
    Harness {
        client,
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

    let list = c.list(ListRequest {}).await.unwrap().into_inner();
    assert_eq!(list.sandboxes.len(), 1);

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
    assert_eq!(
        String::from_utf8(stdout).unwrap(),
        "fake-exec: echo hi\nping"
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
