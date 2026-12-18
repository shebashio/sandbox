//! Privilege separation for the `tenant` and `usage` commands.
//!
//! They are run as root, because making a tenant makes a Linux user and
//! enables a service. But the tenant store and the audit log live in
//! directories the service user owns, and that user is the one that faces
//! the internet: had root opened files there, whoever took over the server
//! could plant a symlink (the SQLite journal, the audit file) and have root
//! write wherever it pointed.
//!
//! So root never touches them. Run as root, the command starts itself
//! again as the service user, with one end of a socket pair on fd 3, and
//! does nothing but answer that child's [`Host`] requests: create a user,
//! enable, start, stop or disable a service, delete a user, move a home
//! aside. Each names a tenant by number only; root builds every name and
//! path itself. Everything else (the store, the audit log, printing) is
//! the child's, as the service user.

#![allow(unsafe_code)] // pre_exec (dup2) and adopting fd 3; each block has a SAFETY note.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::provision::Host;

/// Set in the child's environment: the fd its requests go to.
pub const ENV: &str = "SBX_API_PRIVSEP_FD";
/// The fd the child gets its end on.
const FD: i32 = 3;
/// No request is longer.
const MAX_LINE: u64 = 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    CreateUser { n: i64 },
    Enable { n: i64 },
    Start { n: i64 },
    Stop { n: i64 },
    Disable { n: i64 },
    DeleteUser { n: i64 },
    ArchiveHome { n: i64, now: i64 },
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn answer(host: &dyn Host, req: Request) -> Result<Reply> {
    let tenant = |n: i64| {
        if n < 1 {
            bail!("tenant number {n} is out of range");
        }
        Ok(n)
    };
    let mut reply = Reply::default();
    match req {
        Request::CreateUser { n } => reply.uid = Some(host.create_user(tenant(n)?)?),
        Request::Enable { n } => host.enable(tenant(n)?)?,
        Request::Start { n } => host.start(tenant(n)?)?,
        Request::Stop { n } => host.stop(tenant(n)?)?,
        Request::Disable { n } => host.disable(tenant(n)?)?,
        Request::DeleteUser { n } => host.delete_user(tenant(n)?)?,
        Request::ArchiveHome { n, now } => reply.path = Some(host.archive_home(tenant(n)?, now)?),
    }
    Ok(reply)
}

/// Root's side: answers `stream`'s requests with `host` until it closes.
/// Every request and its outcome is logged.
pub fn serve(stream: UnixStream, host: &dyn Host) -> Result<()> {
    let mut out = stream.try_clone()?;
    let mut lines = BufReader::new(stream);
    loop {
        let mut line = String::new();
        let read = (&mut lines).take(MAX_LINE).read_line(&mut line)?;
        if read == 0 {
            return Ok(());
        }
        if !line.ends_with('\n') {
            bail!("the unprivileged side sent an overlong request");
        }
        let reply = match serde_json::from_str::<Request>(&line) {
            Ok(req) => {
                tracing::debug!(event = "privsep.request", request = ?req);
                answer(host, req).unwrap_or_else(|e| Reply {
                    error: Some(format!("{e:#}")),
                    ..Reply::default()
                })
            }
            Err(e) => Reply {
                error: Some(format!("unreadable request: {e}")),
                ..Reply::default()
            },
        };
        if let Some(e) = &reply.error {
            tracing::warn!(event = "privsep.failed", error = %e);
        }
        serde_json::to_writer(&mut out, &reply)?;
        out.write_all(b"\n")?;
    }
}

/// Runs this same command again as `user`, answering its host requests
/// with `host`; returns the child's exit code. Root only.
pub fn run_as(user: &str, host: &dyn Host) -> Result<i32> {
    let u = nix::unistd::User::from_name(user)?.with_context(|| {
        format!("no user {user:?}: install the server package, or pass --service-user")
    })?;
    anyhow::ensure!(!u.uid.is_root(), "the service user must not be root");
    let (ours, theirs) = UnixStream::pair()?;
    let fd = theirs.as_raw_fd();
    let mut cmd = std::process::Command::new(std::env::current_exe()?);
    cmd.args(std::env::args_os().skip(1))
        .env(ENV, FD.to_string())
        // std drops the supplementary groups too, when root sets a uid.
        .uid(u.uid.as_raw())
        .gid(u.gid.as_raw());
    // SAFETY: the closure runs in the forked child before exec and calls
    // only dup2 and fcntl, which are async-signal-safe; it allocates
    // nothing and takes no lock.
    unsafe {
        cmd.pre_exec(move || {
            if fd == FD {
                // Already on fd 3: dup2 would be a no-op, so clear
                // close-on-exec by hand.
                if libc::fcntl(FD, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if libc::dup2(fd, FD) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("starting the unprivileged half")?;
    drop(theirs);
    let served = serve(ours, host);
    let status = child.wait()?;
    served?;
    Ok(status.code().unwrap_or(1))
}

/// The child's side: a [`Host`] that asks root.
#[derive(Debug)]
pub struct HelperHost {
    stream: Mutex<BufReader<UnixStream>>,
}

impl HelperHost {
    pub fn new(stream: UnixStream) -> Self {
        Self {
            stream: Mutex::new(BufReader::new(stream)),
        }
    }

    /// The host root offers on fd 3, when this process was started by
    /// [`run_as`]. Call once.
    pub fn inherited() -> Result<Option<Self>> {
        if std::env::var_os(ENV).is_none() {
            return Ok(None);
        }
        anyhow::ensure!(
            !nix::unistd::geteuid().is_root(),
            "{ENV} is set, but this is root"
        );
        anyhow::ensure!(
            std::env::var(ENV).ok().as_deref() == Some("3"),
            "{ENV} must be 3"
        );
        // SAFETY: F_GETFD only reads fd 3's flags; it fails if 3 is not open.
        anyhow::ensure!(
            unsafe { libc::fcntl(FD, libc::F_GETFD) } != -1,
            "fd 3 is not open"
        );
        // SAFETY: fd 3 is open, was put there for us by `run_as`, and
        // nothing else in this process owns it.
        let stream = unsafe { UnixStream::from_raw_fd(FD) };
        let st = nix::sys::stat::fstat(&stream)?;
        anyhow::ensure!(
            nix::sys::stat::SFlag::from_bits_truncate(st.st_mode) & nix::sys::stat::SFlag::S_IFMT
                == nix::sys::stat::SFlag::S_IFSOCK,
            "fd 3 is not a socket"
        );
        Ok(Some(Self::new(stream)))
    }

    fn ask(&self, req: &Request) -> Result<Reply> {
        let mut s = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        let mut line = serde_json::to_vec(req)?;
        line.push(b'\n');
        s.get_mut().write_all(&line)?;
        let mut answer = String::new();
        if s.read_line(&mut answer)? == 0 {
            bail!("the privileged half went away");
        }
        let reply: Reply = serde_json::from_str(&answer)?;
        if let Some(e) = reply.error {
            bail!("{e}");
        }
        Ok(reply)
    }

    fn done(&self, req: &Request) -> Result<()> {
        self.ask(req).map(|_| ())
    }
}

impl Host for HelperHost {
    fn create_user(&self, n: i64) -> Result<u32> {
        self.ask(&Request::CreateUser { n })?
            .uid
            .context("no uid in the answer")
    }
    fn enable(&self, n: i64) -> Result<()> {
        self.done(&Request::Enable { n })
    }
    fn start(&self, n: i64) -> Result<()> {
        self.done(&Request::Start { n })
    }
    fn stop(&self, n: i64) -> Result<()> {
        self.done(&Request::Stop { n })
    }
    fn disable(&self, n: i64) -> Result<()> {
        self.done(&Request::Disable { n })
    }
    fn delete_user(&self, n: i64) -> Result<()> {
        self.done(&Request::DeleteUser { n })
    }
    fn archive_home(&self, n: i64, now: i64) -> Result<PathBuf> {
        self.ask(&Request::ArchiveHome { n, now })?
            .path
            .context("no path in the answer")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::provision::tests::FakeHost;

    fn pair(host: FakeHost) -> (HelperHost, std::thread::JoinHandle<(FakeHost, Result<()>)>) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let root = std::thread::spawn(move || {
            let r = serve(theirs, &host);
            (host, r)
        });
        (HelperHost::new(ours), root)
    }

    #[test]
    fn requests_cross_and_errors_come_back() {
        let dir = tempfile::tempdir().unwrap();
        let (h, root) = pair(FakeHost::new(dir.path()));
        assert_eq!(h.create_user(4).unwrap(), 1204);
        h.enable(4).unwrap();
        h.stop(4).unwrap();
        let kept = h.archive_home(4, 99).unwrap();
        assert!(kept.ends_with("4.removed-99"));
        // Root checks the number itself.
        let e = h.enable(0).unwrap_err().to_string();
        assert!(e.contains("out of range"), "{e}");
        drop(h);
        let (host, r) = root.join().unwrap();
        r.unwrap();
        assert_eq!(
            *host.log.borrow(),
            ["user 4", "enable 4", "stop 4", "archive 4"]
        );
    }

    #[test]
    fn root_refuses_what_is_not_a_request() {
        let dir = tempfile::tempdir().unwrap();
        let (ours, theirs) = UnixStream::pair().unwrap();
        let host = FakeHost::new(dir.path());
        let root = std::thread::spawn(move || serve(theirs, &host).map(|()| host));
        let mut w = ours.try_clone().unwrap();
        let mut r = BufReader::new(ours);
        for bad in [
            r#"{"op":"create_user","n":1,"home":"/etc"}"#,
            r#"{"op":"run","argv":["sh"]}"#,
            "not json",
        ] {
            writeln!(w, "{bad}").unwrap();
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let reply: Reply = serde_json::from_str(&line).unwrap();
            assert!(reply.error.is_some(), "{bad}");
        }
        // An overlong line ends the conversation.
        w.write_all(&vec![b'x'; 4096]).unwrap();
        drop(w);
        drop(r);
        let result = root.join().unwrap();
        assert!(result.is_err());
        assert!(result.err().unwrap().to_string().contains("overlong"));
    }
}
