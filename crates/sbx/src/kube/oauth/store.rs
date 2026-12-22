//! Separate from daemon secrets, which may use a file backend or be injected
//! into a sandbox. Never fall back to a file when the keyring is unavailable.
use anyhow::{Context, Result};

const SERVICE: &str = "dev.shebash.sbx.oauth";
const ACCOUNT: &str = "active";

#[cfg(target_os = "macos")]
use security_framework::passwords;

#[cfg(target_os = "macos")]
pub(super) fn load() -> Result<Vec<u8>> {
    passwords::get_generic_password(SERVICE, ACCOUNT).context("no accessible SBX login in Keychain")
}

#[cfg(target_os = "macos")]
pub(super) fn save(credential: &[u8]) -> Result<()> {
    passwords::set_generic_password(SERVICE, ACCOUNT, credential)
        .context("could not store SBX login in Keychain")
}

#[cfg(target_os = "macos")]
pub(super) fn clear() -> Result<()> {
    const ITEM_NOT_FOUND: i32 = -25300;
    match passwords::delete_generic_password(SERVICE, ACCOUNT) {
        Err(error) if error.code() == ITEM_NOT_FOUND => Ok(()),
        result => result.context("could not remove SBX login from Keychain"),
    }
}

#[cfg(not(target_os = "macos"))]
fn secret_tool(action: &str, input: Option<&[u8]>) -> Result<Vec<u8>> {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    let mut command = Command::new("/usr/bin/secret-tool");
    command.arg(action);
    if input.is_some() {
        command.arg("--label=SBX OAuth login");
    }
    let mut child = command
        .args(["service", SERVICE, "account", ACCOUNT])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("SBX login requires Secret Service and /usr/bin/secret-tool")?;
    // Pipe the credential directly, never through argv, the environment or a shell.
    let written = child
        .stdin
        .take()
        .context("missing secret-tool stdin")?
        .write_all(input.unwrap_or_default());
    let output = child.wait_with_output()?;
    written.context("could not write to Secret Service")?;
    anyhow::ensure!(
        output.status.success(),
        "SBX credential unavailable or Secret Service locked"
    );
    Ok(output.stdout)
}

#[cfg(not(target_os = "macos"))]
pub(super) fn load() -> Result<Vec<u8>> {
    secret_tool("lookup", None)
}

#[cfg(not(target_os = "macos"))]
pub(super) fn save(credential: &[u8]) -> Result<()> {
    secret_tool("store", Some(credential)).map(drop)
}

#[cfg(not(target_os = "macos"))]
pub(super) fn clear() -> Result<()> {
    secret_tool("clear", None).map(drop)
}
