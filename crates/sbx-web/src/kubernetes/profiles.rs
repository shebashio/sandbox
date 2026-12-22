//! Configuration is read per request so revoking a mapping takes effect on
//! the next call. Neither file path nor the SSH alias is part of the API.
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use tokio::net::UnixStream;

use crate::{ApiError, Principal};

const MAX_CONFIG: u64 = 256 * 1024;

// Only the CLI opts into account-local discovery. Hosted servers always
// require an explicit operator-supplied SBX_KUBE_PROFILES.
static LOCAL_DEFAULT: OnceLock<PathBuf> = OnceLock::new();

/// Set the standard CLI's fallback manifest once at startup. The file is
/// still checked and reread on every request, including in `sbx web`.
pub fn set_local_profile_default(home: &Path) -> Result<(), ApiError> {
    LOCAL_DEFAULT
        .set(home.join(".config/sbx-kubernetes/profiles.json"))
        .map_err(|_| config_error())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    profiles: Vec<Profile>,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Profile {
    pub name: String,
    tenant: String,
    pub role: Role,
    pub ssh_config: PathBuf,
    pub alias: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Role {
    Viewer,
    Operator,
}

fn config_error() -> ApiError {
    ApiError::unavailable("Invalid or inaccessible Kubernetes configuration")
}

fn denied() -> ApiError {
    ApiError::forbidden("An active, mapped Kubernetes tenant is required")
}

fn hosted(id: &str) -> bool {
    id.strip_prefix('t').is_some_and(|n| {
        !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit()) && n.parse::<i64>().is_ok()
    })
}

pub(super) fn tenant(p: &Principal) -> Result<&str, ApiError> {
    if p.suspended {
        return Err(denied());
    }
    if *p == Principal::local() {
        return Ok("local");
    }
    p.tenant
        .as_deref()
        .filter(|id| hosted(id))
        .ok_or_else(denied)
}

pub(super) fn valid_cluster(value: &str) -> bool {
    value.len() <= 63 && identifier(value)
}

fn identifier(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn checked_file(path: &Path, uid: u32) -> Result<(File, PathBuf), ApiError> {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err(config_error());
    }
    // SSH reopens -F by name. Require trusted ancestors so another local
    // account cannot replace a checked config between validation and exec.
    let parent = path.parent().ok_or_else(config_error)?;
    let parent = parent.canonicalize().map_err(|_| config_error())?;
    for dir in parent.ancestors() {
        let meta = dir.metadata().map_err(|_| config_error())?;
        if (meta.uid() != uid && meta.uid() != 0)
            || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
        {
            return Err(config_error());
        }
    }
    let valid = |m: &fs::Metadata| {
        m.is_file()
            && m.nlink() == 1
            && m.mode() & 0o7777 == 0o600
            && (m.uid() == uid || m.uid() == 0)
    };
    let path = parent.join(path.file_name().ok_or_else(config_error)?);
    let before = fs::symlink_metadata(&path).map_err(|_| config_error())?;
    if !valid(&before) {
        return Err(config_error());
    }
    let file = File::open(&path).map_err(|_| config_error())?;
    let after = file.metadata().map_err(|_| config_error())?;
    if !valid(&after) || before.dev() != after.dev() || before.ino() != after.ino() {
        return Err(config_error());
    }
    Ok((file, path))
}

pub(super) fn read(path: &Path, uid: u32, account: &str) -> Result<Vec<Profile>, ApiError> {
    let mut data = Vec::new();
    checked_file(path, uid)?
        .0
        .take(MAX_CONFIG + 1)
        .read_to_end(&mut data)
        .map_err(|_| config_error())?;
    if data.len() as u64 > MAX_CONFIG {
        return Err(config_error());
    }
    let config: Config = serde_json::from_slice(&data).map_err(|_| config_error())?;
    let mut seen = HashSet::new();
    let mut destinations = HashSet::new();
    let mut visible = Vec::new();
    for mut profile in config.profiles {
        if !valid_cluster(&profile.name)
            || !identifier(&profile.alias)
            || profile.alias.len() > 255
            || !profile.ssh_config.is_absolute()
            || !(profile.tenant == "local" || hosted(&profile.tenant))
            || !seen.insert((profile.tenant.clone(), profile.name.clone()))
        {
            return Err(config_error());
        }
        profile.ssh_config = checked_file(&profile.ssh_config, uid)?.1;
        // SSH Host patterns are case-insensitive. An exact destination must
        // never be shared between two tenants, even with different names.
        if !destinations.insert((
            profile.ssh_config.clone(),
            profile.alias.to_ascii_lowercase(),
        )) {
            return Err(config_error());
        }
        if profile.tenant == account {
            visible.push(profile);
        }
    }
    if account != "local" && visible.is_empty() {
        return Err(denied());
    }
    Ok(visible)
}

pub(super) fn configured(
    explicit: Option<PathBuf>,
    default: Option<&Path>,
    uid: u32,
    account: &str,
) -> Result<Vec<Profile>, ApiError> {
    if let Some(path) = explicit {
        return read(&path, uid, account);
    }
    let Some(path) = default.filter(|_| account == "local") else {
        return Ok(Vec::new());
    };
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(config_error()),
        Ok(_) => read(path, uid, account),
    }
}

pub(super) async fn load(p: &Principal) -> Result<Vec<Profile>, ApiError> {
    let account = tenant(p)?;
    let explicit = std::env::var_os("SBX_KUBE_PROFILES").map(PathBuf::from);
    let default = LOCAL_DEFAULT.get().map(PathBuf::as_path);
    if explicit.is_none() && default.is_none() {
        return Ok(Vec::new());
    }
    // An anonymous socket pair gives the kernel's effective UID without
    // unsafe code, external programs, or trusting USER/HOME.
    let (peer, _other) = UnixStream::pair().map_err(|_| config_error())?;
    let uid = peer.peer_cred().map_err(|_| config_error())?.uid();
    let account = account.to_owned();
    tokio::task::spawn_blocking(move || configured(explicit, default, uid, &account))
        .await
        .map_err(|_| config_error())?
}
