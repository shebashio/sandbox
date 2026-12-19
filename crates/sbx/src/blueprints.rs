//! Local, portable sandbox settings. Never serialize a sandbox or create request.
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{Path as Param, State, rejection::JsonRejection},
    http::StatusCode,
    middleware,
    routing::get,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Debug, Serialize, Deserialize, clap::Args)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Blueprint {
    pub name: String,
    #[arg(long, default_value = "base")]
    pub template: String,
    #[serde(default)]
    #[arg(long, default_value_t = 0)]
    pub cpus: u32,
    #[serde(default)]
    #[arg(long = "memory", default_value_t = 0)]
    pub memory_mib: u64,
    #[serde(default)]
    #[arg(long, default_value = "")]
    pub policy: String,
    #[serde(default)]
    #[arg(long, default_value = "")]
    pub idle_stop: String,
    #[serde(default)]
    #[arg(long = "clone")]
    pub git_clone: bool,
}

fn check_name(s: &str) -> Result<()> {
    ensure!(
        (1..=32).contains(&s.len())
            && !s.starts_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "use 1–32 lowercase letters, digits or dashes, starting with a letter or digit"
    );
    Ok(())
}

impl Blueprint {
    fn validate(&self) -> Result<()> {
        check_name(&self.name)?;
        ensure!(
            matches!(
                self.template.as_str(),
                "base" | "claude" | "codex" | "gemini"
            ),
            "choose a built-in template"
        );
        ensure!(self.cpus <= 64, "choose 0–64 CPUs");
        ensure!(
            matches!(self.memory_mib, 0 | 2048 | 4096 | 8192 | 16384),
            "memory must be 0, 2048, 4096, 8192 or 16384 MiB"
        );
        if !self.policy.is_empty() {
            check_name(&self.policy).context("invalid policy name")?;
        }
        let idle = &self.idle_stop;
        if !idle.is_empty() && idle != "off" {
            let mut units = "dhms".chars();
            ensure!(
                idle.len() <= 32
                    && idle
                        .chars()
                        .filter(|c| !c.is_ascii_digit())
                        .all(|c| units.any(|u| u == c))
                    && idle.ends_with(['d', 'h', 'm', 's'])
                    && crate::logs::parse_duration(idle)
                        .is_ok_and(|d| (60..=2592000).contains(&d.as_secs())),
                "use off or a duration from 1m to 30d, largest units first"
            );
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Store(PathBuf);
impl Store {
    fn new(home: Option<&Path>) -> Result<Self> {
        Ok(Self(
            home.map(Path::to_owned)
                .or_else(sbx_proto::local::default_home)
                .context("set SBX_HOME")?
                .join("blueprints"),
        ))
    }
    fn directory(&self) -> Result<&Path> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.0)?;
        let meta = self.0.symlink_metadata()?;
        ensure!(
            meta.is_dir()
                && meta.uid() == nix::unistd::geteuid().as_raw()
                && meta.mode() & 0o077 == 0,
            "blueprints needs a private directory (0700)"
        );
        Ok(&self.0)
    }
    fn path(&self, name: &str) -> Result<PathBuf> {
        check_name(name)?;
        Ok(self.directory()?.join(format!("{name}.json")))
    }
    fn save(&self, b: &Blueprint) -> Result<()> {
        b.validate()?;
        let path = self.path(&b.name)?;
        let mut tmp = tempfile::NamedTempFile::new_in(&self.0)?;
        tmp.write_all(&serde_json::to_vec_pretty(b)?)?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(path).map_err(|e| e.error)?;
        self.sync()
    }
    fn sync(&self) -> Result<()> {
        Ok(File::open(&self.0)?.sync_all()?)
    }
    fn read(&self, name: &str) -> Result<Blueprint> {
        let path = self.path(name)?;
        ensure!(path.symlink_metadata()?.is_file(), "expected regular file");
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)?;
        let m = f.metadata()?;
        ensure!(
            m.is_file() && m.uid() == nix::unistd::geteuid().as_raw() && m.mode() & 0o077 == 0,
            "expected private blueprint (0600)"
        );
        let b = decode(f)?;
        ensure!(b.name == name, "blueprint name differs from filename");
        Ok(b)
    }
    fn list(&self) -> Result<Vec<Blueprint>> {
        let mut items = vec![];
        for entry in fs::read_dir(self.directory()?)? {
            let path = entry?.path();
            if path.extension().is_some_and(|s| s == "json") {
                items.push(
                    self.read(
                        path.file_stem()
                            .and_then(|s| s.to_str())
                            .context("invalid filename")?,
                    )?,
                );
            }
        }
        items.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(items)
    }
    fn remove(&self, name: &str) -> Result<()> {
        fs::remove_file(self.path(name)?)?;
        self.sync()
    }
}

fn decode(input: impl Read) -> Result<Blueprint> {
    let mut bytes = vec![];
    input.take(4097).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 4096, "blueprint exceeds 4096 bytes");
    let b: Blueprint = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("invalid blueprint JSON or unsupported field"))?;
    b.validate()?;
    Ok(b)
}

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Save settings under a new name.
    Save(Blueprint),
    /// Print all local blueprints as JSON.
    #[command(alias = "ls")]
    List,
    /// Print one portable blueprint as JSON.
    #[command(alias = "show")]
    Export { name: String },
    /// Save a portable JSON file under its embedded name.
    Import { file: PathBuf },
    /// Delete a blueprint without changing any sandbox.
    #[command(alias = "rm")]
    Delete { name: String },
    /// Create or resume a sandbox with an explicit workspace.
    Run {
        blueprint: String,
        workspace: String,
        #[arg(long)]
        name: Option<String>,
    },
}
impl Command {
    pub fn execute(
        self,
        home: Option<&Path>,
    ) -> Result<Option<(Blueprint, String, Option<String>)>> {
        let store = Store::new(home)?;
        match self {
            Self::Save(b) => store.save(&b)?,
            Self::Import { file } => store.save(&decode(File::open(file)?)?)?,
            Self::List => println!("{}", serde_json::to_string_pretty(&store.list()?)?),
            Self::Export { name } => {
                println!("{}", serde_json::to_string_pretty(&store.read(&name)?)?)
            }
            Self::Delete { name } => store.remove(&name)?,
            Self::Run {
                blueprint,
                workspace,
                name,
            } => {
                ensure!(!workspace.trim().is_empty(), "workspace is required");
                return Ok(Some((store.read(&blueprint)?, workspace, name)));
            }
        }
        Ok(None)
    }
}

type Error = (StatusCode, Json<serde_json::Value>);
fn error(status: StatusCode, message: &str) -> Error {
    (status, Json(serde_json::json!({"message":message})))
}
async fn disk<T: Send + 'static>(
    op: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<Json<T>, Error> {
    let failed = || {
        error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Check blueprint files and permissions in SBX home.",
        )
    };
    tokio::task::spawn_blocking(op)
        .await
        .map_err(|_| failed())?
        .map(Json)
        .map_err(
            |e| match e.downcast_ref::<std::io::Error>().map(|e| e.kind()) {
                Some(std::io::ErrorKind::AlreadyExists) => {
                    error(StatusCode::CONFLICT, "Blueprint already exists.")
                }
                Some(std::io::ErrorKind::NotFound) => {
                    error(StatusCode::NOT_FOUND, "Blueprint not found.")
                }
                _ => failed(),
            },
        )
}
async fn save(
    State(store): State<Store>,
    body: Result<Json<Blueprint>, JsonRejection>,
) -> Result<Json<Blueprint>, Error> {
    let Json(b) = body.map_err(|_| {
        error(
            StatusCode::BAD_REQUEST,
            "Invalid blueprint JSON or unsupported field.",
        )
    })?;
    b.validate()
        .map_err(|e| error(StatusCode::BAD_REQUEST, &e.to_string()))?;
    disk(move || {
        store.save(&b)?;
        Ok(b)
    })
    .await
}
pub fn routes(home: Option<&Path>, state: Arc<sbx_web::AppState>) -> Result<Router> {
    Ok(Router::new()
        .route(
            "/api/v1/blueprints",
            get(|State(s): State<Store>| disk(move || s.list())).post(save),
        )
        .route(
            "/api/v1/blueprints/{name}",
            get(
                |State(s): State<Store>, Param(name): Param<String>| async move {
                    check_name(&name)
                        .map_err(|e| error(StatusCode::BAD_REQUEST, &e.to_string()))?;
                    disk(move || s.read(&name)).await
                },
            )
            .delete(
                |State(s): State<Store>, Param(name): Param<String>| async move {
                    check_name(&name)
                        .map_err(|e| error(StatusCode::BAD_REQUEST, &e.to_string()))?;
                    disk(move || s.remove(&name)).await
                },
            ),
        )
        .route_layer(middleware::from_fn_with_state(
            state,
            sbx_web::require_principal,
        ))
        .with_state(Store::new(home)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn private_round_trip_and_no_clobber() -> Result<()> {
        let home = tempfile::tempdir()?;
        let store = Store::new(Some(home.path()))?;
        let mut b =
            decode(br#"{"name":"dev","template":"base","cpus":4,"idleStop":"1h30m"}"#.as_slice())?;
        store.save(&b)?;
        assert_eq!(store.directory()?.metadata()?.mode() & 0o777, 0o700);
        let path = store.path("dev")?;
        assert_eq!(path.metadata()?.mode() & 0o777, 0o600);
        b.cpus = 8;
        assert!(store.save(&b).is_err());
        assert_eq!(Store::new(Some(home.path()))?.list()?[0].cpus, 4);
        store.remove("dev")?;
        assert!(store.list()?.is_empty());
        symlink(home.path().join("missing"), path)?;
        assert!(store.read("dev").is_err());
        assert!(store.save(&b).is_err());
        Ok(())
    }

    #[test]
    fn rejects_nonportable_and_invalid_settings() {
        for field in [
            r#""workspace":"/tmp""#,
            r#""secrets":[] "#,
            r#""repository":"https://example.org""#,
            r#""cpus":65"#,
            r#""memoryMib":1"#,
            r#""policy":"../x""#,
            r#""idleStop":"30m1h""#,
            r#""idleStop":"59s""#,
        ] {
            let json = format!(r#"{{"name":"dev","template":"base",{field}}}"#);
            assert!(decode(json.as_bytes()).is_err(), "{field}");
        }
        assert!(check_name("../escape").is_err());
        assert!(decode(br#"{"name":"dev","template":"other"}"#.as_slice()).is_err());
    }
}
