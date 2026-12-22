//! One restricted SSH process per call. The remote command
//! is constant. Neither input nor stderr belongs in diagnostics.
use std::{process::Stdio, time::Duration};

use http::StatusCode;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
    sync::Semaphore,
    time::timeout,
};

use super::profiles::Profile;
use crate::ApiError;

pub(super) const MAX_RESPONSE: usize = 256 * 1024;
// Exec has a separate 15s guest limit. Allow for SSH and signed channel setup.
const DEADLINE: Duration = Duration::from_secs(35);
static SLOTS: Semaphore = Semaphore::const_new(16);

fn unavailable() -> ApiError {
    ApiError::unavailable("Kubernetes transport unavailable")
}

pub(super) fn invalid_reply() -> ApiError {
    ApiError::new(
        StatusCode::BAD_GATEWAY,
        "DATA_LOSS",
        "Invalid Kubernetes response",
    )
}

pub(super) fn ssh(profile: &Profile) -> Command {
    let mut command = Command::new("/usr/bin/ssh");
    command.env_clear();
    if let Some(socket) = std::env::var_os("SSH_AUTH_SOCK") {
        command.env("SSH_AUTH_SOCK", socket);
    }
    command
        .arg("-F")
        .arg(&profile.ssh_config)
        .args([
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
        ])
        .arg(&profile.alias)
        .arg("sbx-kubernetes-v1");
    command
}

pub(super) async fn send(profile: &Profile, line: Vec<u8>) -> Result<Vec<u8>, ApiError> {
    let _permit = SLOTS
        .try_acquire()
        .map_err(|_| ApiError::exhausted("Too many Kubernetes requests"))?;
    exchange(ssh(profile), line, DEADLINE).await
}

pub(super) async fn start(mut command: Command, line: &[u8]) -> Result<Child, ApiError> {
    let mut child = command
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| unavailable())?;
    let stdin = child.stdin.as_mut().ok_or_else(unavailable)?;
    timeout(Duration::from_secs(5), stdin.write_all(line))
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
    Ok(child)
}

pub(super) async fn exchange(
    command: Command,
    line: Vec<u8>,
    deadline: Duration,
) -> Result<Vec<u8>, ApiError> {
    let work = async {
        let mut child = start(command, &line).await?;
        drop(child.stdin.take());
        let stdout = child.stdout.take().ok_or_else(unavailable)?;
        let mut out = Vec::new();
        stdout
            .take(MAX_RESPONSE as u64 + 1)
            .read_to_end(&mut out)
            .await
            .map_err(|_| unavailable())?;
        if out.len() > MAX_RESPONSE {
            return Err(invalid_reply());
        }
        if !child.wait().await.map_err(|_| unavailable())?.success() {
            return Err(unavailable());
        }
        Ok(out)
    };
    timeout(deadline, work).await.map_err(|_| {
        ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "DEADLINE_EXCEEDED",
            "Kubernetes request timed out",
        )
    })?
}
