//! Checkpoints end to end over a real unix socket: CLI client -> sbxd API ->
//! fake driver, with the sandbox's disks as real files.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sbx_driver::fake::FakeDriver;
use sbx_proto::v1::{
    CheckpointRequest, CreateCheckpointRequest, CreateRequest, GetRequest, RemoveRequest, Sandbox,
    StartRequest, State, StopRequest,
};
use tokio::sync::oneshot;
use tonic::Code;

/// Templates for tests: `base` is one prebuilt disk file; nothing is pulled.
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

    async fn disk(&self, _template: &str) -> sbxd::daemon::Result<sbxd::templates::TemplateDisk> {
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

struct Harness {
    client: sbx::Client,
    driver: Arc<FakeDriver>,
    paths: sbxd::paths::Paths,
    workspace: tempfile::TempDir,
    _home: tempfile::TempDir,
    stop: Option<oneshot::Sender<()>>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
}

async fn harness(driver: FakeDriver) -> Harness {
    let home = tempfile::tempdir().unwrap();
    let paths = sbxd::paths::Paths::new(home.path().join("h"), Some(home.path().join("guest")));
    paths.ensure().unwrap();
    std::fs::create_dir_all(&paths.guest).unwrap();
    for asset in [paths.kernel(), paths.builder_disk(), paths.guest_init()] {
        std::fs::write(asset, b"asset").unwrap();
    }
    let disk = paths.guest.join("base.img");
    std::fs::write(&disk, b"disk").unwrap();
    let driver = Arc::new(driver);
    // Secrets in a file in the test's home, never the login keychain.
    let secrets = Arc::new(sbxd::secrets::FileStore::new(paths.secrets_file.clone()));
    let daemon = Arc::new(
        sbxd::daemon::Daemon::new(paths.clone(), driver.clone(), Arc::new(OneDisk(disk)))
            .unwrap()
            .with_secret_store(secrets),
    );
    daemon.restore().await.unwrap();
    let listener = sbxd::bind_socket(&paths.socket).await.unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let server = tokio::spawn(sbxd::serve(daemon, listener, async {
        let _ = rx.await;
    }));
    let client = sbx::connect(&paths.socket).await.unwrap();
    Harness {
        client,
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

    async fn create(&mut self) -> Sandbox {
        let req = CreateRequest {
            workspace: self.workspace.path().to_string_lossy().into_owned(),
            template: "base".into(),
            ..Default::default()
        };
        self.client
            .sandboxes
            .create(req)
            .await
            .unwrap()
            .into_inner()
    }
}

fn read(dir: &Path, f: &str) -> String {
    std::fs::read_to_string(dir.join(f)).unwrap()
}

fn mk(sandbox: &str, label: &str) -> CreateCheckpointRequest {
    CreateCheckpointRequest {
        sandbox: sandbox.into(),
        label: label.into(),
    }
}

fn pick(sandbox: &str, checkpoint: &str) -> CheckpointRequest {
    CheckpointRequest {
        sandbox: sandbox.into(),
        checkpoint: checkpoint.into(),
    }
}

fn start(sandbox: &str) -> StartRequest {
    StartRequest {
        sandbox: sandbox.into(),
    }
}

fn stop(sandbox: &str, force: bool) -> StopRequest {
    StopRequest {
        sandbox: sandbox.into(),
        force,
    }
}

#[tokio::test]
async fn restore_rolls_the_disks_back() {
    let mut h = harness(FakeDriver::new()).await;
    let s = h.create().await;
    let dir = h.paths.sandbox_dir(&s.id);
    std::fs::write(dir.join("root.img"), "root v1").unwrap();
    std::fs::write(dir.join("state.img"), "state v1").unwrap();
    let c = &mut h.client.sandboxes;

    let cp = c
        .create_checkpoint(mk(&s.name, " clean install "))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(cp.label, "clean install");
    assert_eq!(cp.id.len(), 8);
    assert_eq!(
        (cp.sandbox_id.as_str(), cp.sandbox_name.as_str()),
        (s.id.as_str(), s.name.as_str())
    );
    assert!(!cp.vm_state);
    assert!(cp.size_bytes > 0);
    assert!(cp.created_at_unix > 0);

    // The agent wrecks things...
    std::fs::write(dir.join("root.img"), "root v2").unwrap();
    std::fs::write(dir.join("state.img"), "state v2").unwrap();
    let second = c
        .create_checkpoint(mk(&s.id, ""))
        .await
        .unwrap()
        .into_inner();

    let list = c
        .list_checkpoints(GetRequest {
            sandbox: s.name.clone(),
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoints;
    assert_eq!(
        list.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
        [cp.id.as_str(), second.id.as_str()]
    );

    // ...and is rolled back, by label.
    let back = c
        .restore_checkpoint(pick(&s.name, "clean install"))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(back.id, cp.id);
    assert_eq!(read(&dir, "root.img"), "root v1");
    assert_eq!(read(&dir, "state.img"), "state v1");

    // Forward again, by id prefix; the checkpoints are all still there.
    c.restore_checkpoint(pick(&s.name, &second.id[..5]))
        .await
        .unwrap();
    assert_eq!(read(&dir, "root.img"), "root v2");
    // It still starts from the restored disks.
    let v = c.start(start(&s.id)).await.unwrap().into_inner();
    assert_eq!(v.state, i32::from(State::Running));
    c.stop(stop(&s.id, false)).await.unwrap();

    // Removing one leaves the other.
    let gone = c
        .remove_checkpoint(pick(&s.name, &cp.id))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(gone.id, cp.id);
    let left = c
        .list_checkpoints(GetRequest {
            sandbox: s.name.clone(),
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoints;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, second.id);
    h.shutdown().await;
}

#[tokio::test]
async fn bad_requests_are_refused_at_the_boundary() {
    let mut h = harness(FakeDriver::new()).await;
    let s = h.create().await;
    let dir = h.paths.sandbox_dir(&s.id);
    let c = &mut h.client.sandboxes;
    c.create_checkpoint(mk(&s.name, "ok")).await.unwrap();

    for label in ["two\nlines", "\u{1b}[2Jclear", &"x".repeat(201)] {
        let err = c.create_checkpoint(mk(&s.name, label)).await.unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument, "{label:?}");
    }
    // A label is never a path.
    let cp = c
        .create_checkpoint(mk(&s.name, "../../../escape"))
        .await
        .unwrap()
        .into_inner();
    assert!(dir.join("checkpoints").join(&cp.id).is_dir());
    assert!(!h.paths.home.join("escape").exists());

    // Checkpoints are named only by what sbxd made.
    for bad in ["../..", "../../sandboxes.json", "/etc/passwd", "nope"] {
        let err = c.restore_checkpoint(pick(&s.name, bad)).await.unwrap_err();
        assert_eq!(err.code(), Code::NotFound, "{bad}");
        let err = c.remove_checkpoint(pick(&s.name, bad)).await.unwrap_err();
        assert_eq!(err.code(), Code::NotFound, "{bad}");
    }
    let err = c.restore_checkpoint(pick(&s.name, "")).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    let err = c.create_checkpoint(mk("no-such", "")).await.unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    assert!(h.paths.home.join("sandboxes.json").is_file());
    h.shutdown().await;
}

#[tokio::test]
async fn running_sandboxes_are_refused() {
    let mut h = harness(FakeDriver::new()).await;
    let s = h.create().await;
    let dir = h.paths.sandbox_dir(&s.id);
    let c = &mut h.client.sandboxes;
    let cp = c
        .create_checkpoint(mk(&s.name, "cold"))
        .await
        .unwrap()
        .into_inner();
    c.start(start(&s.id)).await.unwrap();
    let before = read(&dir, "root.img");

    let err = c.create_checkpoint(mk(&s.name, "")).await.unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(
        err.message(),
        format!(
            "sandbox {} is running; stop it first (`sbx stop {}`)",
            s.name, s.name
        )
    );
    let err = c
        .restore_checkpoint(pick(&s.name, "cold"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(err.message().contains("sbx stop"), "{}", err.message());
    assert_eq!(read(&dir, "root.img"), before);

    // Listing and removing do not touch the running disks.
    let list = c
        .list_checkpoints(GetRequest {
            sandbox: s.name.clone(),
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoints;
    assert_eq!(list.len(), 1);
    c.remove_checkpoint(pick(&s.name, &cp.id)).await.unwrap();

    // Once stopped, it can be checkpointed.
    c.stop(stop(&s.id, false)).await.unwrap();
    c.create_checkpoint(mk(&s.name, "")).await.unwrap();
    h.shutdown().await;
}

#[tokio::test]
async fn checkpoints_go_with_the_sandbox() {
    let mut h = harness(FakeDriver::new()).await;
    let s = h.create().await;
    let dir = h.paths.sandbox_dir(&s.id);
    let c = &mut h.client.sandboxes;
    c.create_checkpoint(mk(&s.name, "a")).await.unwrap();
    c.create_checkpoint(mk(&s.name, "b")).await.unwrap();
    assert!(dir.join("checkpoints").is_dir());

    c.remove(RemoveRequest {
        sandbox: s.name.clone(),
        force: false,
    })
    .await
    .unwrap();
    assert!(!dir.exists(), "checkpoints outlived the sandbox");

    // The same workspace makes the same sandbox again, with none.
    let again = h.create().await;
    assert_eq!(again.id, s.id);
    let list = h
        .client
        .sandboxes
        .list_checkpoints(GetRequest { sandbox: again.id })
        .await
        .unwrap()
        .into_inner()
        .checkpoints;
    assert!(list.is_empty());
    h.shutdown().await;
}

#[tokio::test]
async fn the_saved_vm_goes_with_its_disks() {
    let mut h = harness(FakeDriver::new().with_save_state()).await;
    let s = h.create().await;
    let dir = h.paths.sandbox_dir(&s.id);
    let (state, spec) = (dir.join("vm.state"), dir.join("vm.state.spec"));
    let driver = h.driver.clone();
    let c = &mut h.client.sandboxes;
    // Whether the last start resumed (rather than booting and preparing
    // the guest's workspaces again).
    let resumed = |driver: &FakeDriver| driver.prepared(&s.id).is_none();

    // Stopped with a saved VM: the checkpoint takes it, and leaves the
    // sandbox's own in place.
    c.start(start(&s.id)).await.unwrap();
    c.stop(stop(&s.id, false)).await.unwrap();
    assert!(state.is_file());
    std::fs::write(dir.join("root.img"), "warm disk").unwrap();
    let warm = c
        .create_checkpoint(mk(&s.name, "warm"))
        .await
        .unwrap()
        .into_inner();
    assert!(warm.vm_state);
    assert!(state.is_file() && spec.is_file());
    use std::os::unix::fs::PermissionsExt as _;
    let kept = dir.join("checkpoints").join(&warm.id).join("vm.state");
    assert_eq!(
        std::fs::metadata(&kept).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Restoring it brings the saved VM back with its disks: the next
    // start resumes.
    driver.forget_prepared(&s.id);
    c.start(start(&s.id)).await.unwrap();
    assert!(resumed(&driver));
    c.stop(stop(&s.id, true)).await.unwrap();
    std::fs::write(dir.join("root.img"), "changed").unwrap();
    assert!(!state.exists());
    let back = c
        .restore_checkpoint(pick(&s.name, "warm"))
        .await
        .unwrap()
        .into_inner();
    assert!(back.vm_state);
    assert_eq!(read(&dir, "root.img"), "warm disk");
    assert!(state.is_file() && spec.is_file());
    driver.forget_prepared(&s.id);
    c.start(start(&s.id)).await.unwrap();
    assert!(resumed(&driver), "a restored saved VM was not resumed");

    // A checkpoint without one discards the sandbox's saved VM, which
    // belongs to other disks: the next start boots.
    c.stop(stop(&s.id, true)).await.unwrap();
    let cold = c
        .create_checkpoint(mk(&s.name, "cold"))
        .await
        .unwrap()
        .into_inner();
    assert!(!cold.vm_state);
    c.start(start(&s.id)).await.unwrap();
    c.stop(stop(&s.id, false)).await.unwrap();
    assert!(state.is_file());
    c.restore_checkpoint(pick(&s.name, "cold")).await.unwrap();
    assert!(!state.exists() && !spec.exists());
    driver.forget_prepared(&s.id);
    c.start(start(&s.id)).await.unwrap();
    assert!(!resumed(&driver), "resumed a saved VM over other disks");

    // A restored saved VM must still match the VM: after a kernel update
    // it is discarded and the sandbox boots.
    c.stop(stop(&s.id, true)).await.unwrap();
    c.restore_checkpoint(pick(&s.name, "warm")).await.unwrap();
    assert!(state.is_file());
    std::fs::write(h.paths.kernel(), b"a newer kernel").unwrap();
    driver.forget_prepared(&s.id);
    c.start(start(&s.id)).await.unwrap();
    assert!(!resumed(&driver), "resumed a saved VM from another kernel");
    assert!(!state.exists());
    h.shutdown().await;
}
