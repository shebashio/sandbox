//! Private Create RPC over a disposable Unix socket, without a registry or VM.
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use hyper_util::rt::TokioIo;
use sbx_driver::fake::FakeDriver;
use sbx_proto::v1::{CreateProgress, CreateRequest, sandboxes_client::SandboxesClient};
use sbxd::{
    daemon::{self, Daemon, Error},
    paths::Paths,
    secrets::FileStore,
    templates::{TemplateDisk, Templates},
};
use tokio::{net::UnixStream, sync::Notify, time::timeout};
use tonic::{
    Code,
    transport::{Channel, Endpoint},
};

#[derive(Debug)]
struct Disks {
    path: PathBuf,
    resume: Notify,
}

#[async_trait::async_trait]
impl Templates for Disks {
    fn validate(&self, _: &str) -> daemon::Result<()> {
        Ok(())
    }

    async fn disk(&self, template: &str) -> daemon::Result<TemplateDisk> {
        if template == "broken" {
            return Err(Error::Unavailable("verification failed".into()));
        }
        Ok(TemplateDisk {
            path: self.path.clone(),
            image: template.into(),
        })
    }

    async fn disk_with_progress(
        &self,
        template: &str,
        progress: Option<sbx_image::Progress>,
    ) -> daemon::Result<TemplateDisk> {
        if let Some(report) = progress.filter(|_| template != "cached") {
            // One synchronous burst on the single-threaded runtime. Wait for
            // the client to observe it before allowing creation to finish.
            for n in 1..=4096 {
                report(n, 8192);
            }
            timeout(Duration::from_secs(5), self.resume.notified())
                .await
                .map_err(|_| Error::Unavailable("client did not see progress".into()))?;
            report(8192, 8192);
        }
        self.disk(template).await
    }

    async fn state_disk(&self) -> daemon::Result<PathBuf> {
        Ok(self.path.clone())
    }
}

struct Fixture {
    client: SandboxesClient<Channel>,
    disks: Arc<Disks>,
    request: CreateRequest,
    server: tokio::task::JoinHandle<Result<()>>,
    _home: tempfile::TempDir,
}

impl Fixture {
    async fn stream(&mut self) -> Result<tonic::Streaming<CreateProgress>> {
        Ok(self
            .client
            .create_with_progress(self.request.clone())
            .await?
            .into_inner())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn fixture() -> Result<Fixture> {
    let home = tempfile::tempdir_in("/tmp")?;
    let paths = Paths::new(home.path().join("h"), Some(home.path().join("guest")));
    paths.ensure()?;
    fs::create_dir(&paths.guest)?;
    fs::write(paths.kernel(), b"kernel")?;
    let workspace = home.path().join("project");
    fs::create_dir(&workspace)?;
    let disks = Arc::new(Disks {
        path: paths.guest.join("disk.img"),
        resume: Notify::new(),
    });
    fs::write(&disks.path, b"disk")?;
    let daemon = Daemon::new(paths.clone(), Arc::new(FakeDriver::new()), disks.clone())?
        .with_secret_store(Arc::new(FileStore::new(paths.secrets_file)));
    let listener = sbxd::bind_socket(&paths.socket).await?;
    let server = tokio::spawn(sbxd::serve(
        Arc::new(daemon),
        listener,
        std::future::pending(),
    ));
    let channel = Endpoint::from_static("http://sbxd.local.invalid")
        .connect_with_connector(tower::service_fn(move |_| {
            let socket = paths.socket.clone();
            async move { UnixStream::connect(socket).await.map(TokioIo::new) }
        }))
        .await?;
    let request = CreateRequest {
        workspace: workspace.to_string_lossy().into_owned(),
        cpus: 3,
        memory_mib: 1024,
        idle_stop: "30m".into(),
        ..Default::default()
    };
    Ok(Fixture {
        client: SandboxesClient::new(channel),
        disks,
        request,
        server,
        _home: home,
    })
}

#[tokio::test]
async fn coalesces_a_burst_then_emits_one_result_and_preserves_reuse() -> Result<()> {
    let mut f = fixture().await?;
    let mut stream = f.stream().await?;
    let first = stream.message().await?.context("missing progress")?;
    assert_eq!((first.downloaded_bytes, first.total_bytes), (4096, 8192));
    assert!(first.sandbox.is_none());
    // A competing create queues behind the same identity lock. It must
    // return the first sandbox as reused without starting another pull.
    let mut reuse = f.stream().await?;
    f.disks.resume.notify_one();
    let last = stream.message().await?.context("missing last sample")?;
    assert_eq!((last.downloaded_bytes, last.total_bytes), (8192, 8192));
    assert!(last.sandbox.is_none());
    let result = stream.message().await?.context("missing result")?;
    assert_eq!((result.downloaded_bytes, result.total_bytes), (8192, 8192));
    let mut created = result.sandbox.context("missing sandbox")?;
    assert!(!created.reused);
    assert_eq!(
        (created.cpus, created.memory_mib, created.idle_stop_secs),
        (3, 1024, 1800)
    );
    assert!(stream.message().await?.is_none());

    created.reused = true;
    let unary = f.client.create(f.request.clone()).await?.into_inner();
    assert_eq!(unary, created);
    let only = reuse.message().await?.context("missing reuse")?;
    assert_eq!((only.downloaded_bytes, only.total_bytes), (0, 0));
    assert_eq!(only.sandbox, Some(unary));
    assert!(reuse.message().await?.is_none());
    Ok(())
}

#[tokio::test]
async fn cached_disk_emits_only_the_new_sandbox() -> Result<()> {
    let mut f = fixture().await?;
    f.request.template = "cached".into();
    let mut stream = f.stream().await?;
    let result = stream.message().await?.context("missing result")?;
    assert_eq!((result.downloaded_bytes, result.total_bytes), (0, 0));
    assert!(!result.sandbox.context("missing sandbox")?.reused);
    assert!(stream.message().await?.is_none());
    Ok(())
}

#[tokio::test]
async fn validation_and_post_download_errors_match_unary_create() -> Result<()> {
    let mut f = fixture().await?;
    for (template, cpus, code) in [
        ("base", 999, Code::InvalidArgument),
        ("broken", 1, Code::Unavailable),
    ] {
        f.request.template = template.into();
        f.request.cpus = cpus;
        let unary = f
            .client
            .create(f.request.clone())
            .await
            .err()
            .context("unexpected success")?;
        assert_eq!(unary.code(), code);
        let mut stream = f.stream().await?;
        if template == "broken" {
            let first = stream.message().await?.context("missing progress")?;
            assert!(first.sandbox.is_none());
            f.disks.resume.notify_one();
        }
        let status = loop {
            match stream.message().await {
                Ok(Some(update)) => assert!(update.sandbox.is_none()),
                Ok(None) => anyhow::bail!("missing terminal error"),
                Err(status) => break status,
            }
        };
        assert_eq!(status.code(), code);
        assert_eq!(status.message(), unary.message());
    }
    Ok(())
}
