//! `git-remote-sbx`: lets the host repository fetch from a `--clone`
//! sandbox. `sbx run --clone` adds a remote `sandbox-<name>` with URL
//! `sbx::<name>`; for such a URL git runs `git-remote-sbx <remote> <name>`
//! and speaks the remote-helper protocol on its stdin/stdout.
//!
//! The helper offers only the `connect` capability: once git asks for
//! `git-upload-pack`, stdin and stdout become a raw pipe to
//! `git upload-pack <workspace>` running as the agent in the sandbox, over the
//! ordinary exec stream. Fetching is all it does; pushing into a sandbox is
//! refused, so the host never writes to the agent's checkout.

use std::io::{BufRead, Write};

use anyhow::{Context, Result, anyhow, bail};
use sbx_proto::v1::GetRequest;

use crate::{connect, ensure_running, exec, socket_for, status_error};

/// The git service the helper was asked to connect to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    UploadPack,
}

/// Answers git's commands on `input` until it asks to connect, and returns
/// what it asked for, or `None` if git ended the session first. The caller
/// confirms the connection with [`accept`] once it can serve it.
pub fn handshake(input: &mut impl BufRead, output: &mut impl Write) -> Result<Option<Service>> {
    let mut line = String::new();
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        match line.trim_end_matches('\n') {
            "capabilities" => {
                output.write_all(b"connect\n\n")?;
                output.flush()?;
            }
            "connect git-upload-pack" => return Ok(Some(Service::UploadPack)),
            "connect git-receive-pack" => bail!(
                "pushing into a sandbox is not supported; commit in the sandbox and `git fetch` from it"
            ),
            "" => return Ok(None),
            other => bail!("unsupported remote-helper command {other:?}"),
        }
    }
}

/// Tells git the connection is up: from here on stdin/stdout are the pipe.
pub fn accept(output: &mut impl Write) -> Result<()> {
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

/// The sandbox an `sbx::<name>` URL names. git passes the part after `sbx::`.
pub fn sandbox_of(url: &str) -> Result<&str> {
    let name = url.strip_prefix("sbx::").unwrap_or(url);
    if name.is_empty() || name.contains(['/', ':']) {
        bail!("{url:?} is not a sandbox URL; expected sbx::<sandbox name>");
    }
    Ok(name)
}

/// Runs the helper for `args` (`git-remote-sbx <remote> <url>`). Returns
/// the process exit code.
pub async fn run(args: &[String]) -> Result<i32> {
    let url = args.get(2).or_else(|| args.get(1)).ok_or_else(|| {
        anyhow!("usage: git-remote-sbx <remote> <url> (git runs this; you do not)")
    })?;
    let sandbox = sandbox_of(url)?;

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    // The lock is released before the session starts reading stdin; bytes
    // read ahead stay in stdin's shared buffer, so none are lost.
    let service = handshake(&mut stdin.lock(), &mut stdout)?;
    let Some(Service::UploadPack) = service else {
        return Ok(0);
    };

    let mut c = connect(&socket_for(None)?).await?;
    let s = c
        .sandboxes
        .get(GetRequest {
            sandbox: sandbox.to_owned(),
        })
        .await
        .map_err(status_error)
        .with_context(|| format!("sandbox {sandbox}"))?
        .into_inner();
    if !s.git_clone {
        bail!(
            "sandbox {} mounts {} directly; there is nothing to fetch",
            s.name,
            s.workspace
        );
    }
    let s = ensure_running(&mut c, s).await?;
    accept(&mut stdout)?;
    let session = exec::Session {
        argv: vec!["git".into(), "upload-pack".into(), s.workspace.clone()],
        tty: false,
        user: String::new(),
        cwd: String::new(),
        agent: false,
    };
    Ok(exec::run(&mut c.sandboxes, &s.id, session).await?.code)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn talk(input: &str) -> (Result<Option<Service>>, String) {
        let mut out = Vec::new();
        let r = handshake(&mut input.as_bytes(), &mut out);
        (r, String::from_utf8(out).unwrap())
    }

    #[test]
    fn advertises_connect_and_connects_upload_pack() {
        let (r, out) = talk("capabilities\nconnect git-upload-pack\n");
        assert_eq!(r.unwrap(), Some(Service::UploadPack));
        assert_eq!(out, "connect\n\n");
    }

    #[test]
    fn refuses_push_and_unknown_commands() {
        let (r, _) = talk("capabilities\nconnect git-receive-pack\n");
        assert!(r.unwrap_err().to_string().contains("git fetch"));
        let (r, _) = talk("list\n");
        assert!(r.is_err());
    }

    #[test]
    fn ends_quietly_when_git_does() {
        assert_eq!(talk("").0.unwrap(), None);
        assert_eq!(talk("capabilities\n\n").0.unwrap(), None);
    }

    #[test]
    fn accept_is_a_blank_line() {
        let mut out = Vec::new();
        accept(&mut out).unwrap();
        assert_eq!(out, b"\n");
    }

    #[test]
    fn parses_sandbox_urls() {
        assert_eq!(sandbox_of("app-base").unwrap(), "app-base");
        assert_eq!(sandbox_of("sbx::app-base").unwrap(), "app-base");
        for bad in ["", "sbx::", "a/b", "x:y"] {
            assert!(sandbox_of(bad).is_err(), "{bad:?}");
        }
    }
}
