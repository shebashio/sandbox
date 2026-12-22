//! The operator replaces a private, complete policy file on tmpfs. The
//! gateway never resolves a name or merges in additional template defaults.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sbx_gateway::{Config, Conn, HOST_ALIAS, HTTPS_PORT, HostNetwork, PolicySource, Upstream};
use sbx_policy::{Decision, Destination, Policy, Scope};
use tokio::sync::watch;

use super::{Audit, Result, agent, deny_by_default};

const MAX_DIRECTIVES: usize = 384;

struct Snapshot {
    revision: String,
    rules: Arc<Policy>,
    pins: BTreeMap<String, Vec<SocketAddr>>,
}

fn exact(host: &str) -> bool {
    host.len() <= 128
        && host.contains('.')
        && !host.contains('_')
        && matches!(Destination::parse(host), Ok(Destination::Host(name)) if name == host)
}

impl Snapshot {
    fn parse(text: &str) -> Result<Self> {
        if text.len() as u64 > agent::MAX_FILE {
            return Err("oversized policy".into());
        }
        let mut lines = text.split_terminator('\n');
        let revision = lines.next().ok_or("missing revision")?;
        if revision.len() != 32
            || !revision
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("invalid revision".into());
        }
        let mut rules = deny_by_default()?;
        // An empty address list marks a deny while checking conflicts.
        let mut pins: BTreeMap<String, Vec<SocketAddr>> = BTreeMap::new();
        for (i, line) in lines.enumerate() {
            if i >= MAX_DIRECTIVES {
                return Err("too many policy directives".into());
            }
            if let Some(host) = line.strip_prefix("deny ") {
                if !exact(host) || pins.insert(host.into(), Vec::new()).is_some() {
                    return Err("invalid deny".into());
                }
                // A portless deny also produces a rule match at DNS time.
                rules.add(Decision::Deny, host.parse()?, &Scope::Default)?;
                continue;
            }
            let (host, ip) = line
                .strip_prefix("allow ")
                .and_then(|s| s.split_once(' '))
                .ok_or("invalid directive")?;
            let ip: Ipv4Addr = ip.parse()?;
            if !exact(host)
                || host == HOST_ALIAS
                || host.ends_with(".localhost")
                || !agent::public(ip)
            {
                return Err("invalid pin".into());
            }
            let dest = SocketAddr::from((ip, HTTPS_PORT));
            if let Some(addresses) = pins.get_mut(host) {
                if addresses.is_empty() || addresses.contains(&dest) {
                    return Err("conflicting or duplicate pin".into());
                }
                addresses.push(dest);
            } else {
                pins.insert(host.into(), vec![dest]);
                rules.add(
                    Decision::Allow,
                    format!("{host}:{HTTPS_PORT}").parse()?,
                    &Scope::Default,
                )?;
            }
        }
        pins.retain(|_, addresses| !addresses.is_empty());
        Ok(Self {
            revision: revision.into(),
            rules: Arc::new(rules),
            pins,
        })
    }

    fn read(file: &File) -> Result<Self> {
        let mut text = String::new();
        file.take(agent::MAX_FILE + 1).read_to_string(&mut text)?;
        Self::parse(&text)
    }
}

// PolicySource and Upstream share a single publication point. Never derive
// Debug for the snapshot or include staged input in diagnostics.
struct Live(watch::Receiver<Snapshot>);

impl std::fmt::Debug for Live {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativePolicy")
    }
}

impl PolicySource for Live {
    fn current(&self) -> Arc<Policy> {
        self.0.borrow().rules.clone()
    }
}

impl Live {
    fn permits(&self, dest: SocketAddr, host: &str) -> bool {
        self.0
            .borrow()
            .pins
            .get(host)
            .is_some_and(|ips| ips.contains(&dest))
    }

    fn https(&self, dest: SocketAddr, conn: Box<dyn Conn>) -> agent::Https {
        let live = Self(self.0.clone());
        agent::Https::new(conn, move |sni| live.permits(dest, sni))
    }
}

#[async_trait::async_trait]
impl Upstream for Live {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if port == HTTPS_PORT
            && let Some(pins) = self.0.borrow().pins.get(host)
        {
            return Ok(pins.clone());
        }
        Err(io::ErrorKind::PermissionDenied.into())
    }

    async fn connect(&self, dest: SocketAddr) -> io::Result<Box<dyn Conn>> {
        // Check the full socket independently of resolve. Do not admit a
        // pending dial across a policy change, even on a shared CDN address.
        let mut view = self.0.clone();
        if !view
            .borrow_and_update()
            .pins
            .values()
            .any(|ips| ips.contains(&dest))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let conn = HostNetwork.connect(dest).await?;
        if !matches!(view.has_changed(), Ok(false)) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Box::new(self.https(dest, conn)))
    }
}

fn open(dir: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("policy"))?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

fn acknowledge(dir: &Path, revision: &str) -> io::Result<()> {
    let tmp = dir.join(".applied.tmp");
    let mut out = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = out
        .write_all(revision.as_bytes())
        .and_then(|()| fs::rename(&tmp, dir.join("applied")));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

pub(super) struct Changes {
    tx: watch::Sender<Snapshot>,
    // Keep the previous inode alive so an atomic replacement is detectable
    // even for equal sizes and timestamps, without reparsing on every tick.
    last: File,
}

pub(super) fn start(dir: &Path, slot: &str, template: &str) -> Result<(Config, Changes)> {
    if !matches!(slot, "a" | "b") || (template != "base" && agent::hosts(template).is_err()) {
        return Err("invalid allocation or template".into());
    }
    let last = open(dir)?;
    let snapshot = Snapshot::read(&last).map_err(|_| "invalid initial policy")?;
    let (tx, rx) = watch::channel(snapshot);
    let live = Arc::new(Live(rx));
    let cfg = Config {
        sandbox: slot.into(),
        policy: live.clone(),
        upstream: live,
        events: Arc::new(Audit),
        interception: None,
    };
    acknowledge(dir, &tx.borrow().revision)?;
    Ok((cfg, Changes { tx, last }))
}

impl Changes {
    fn poll(&mut self, dir: &Path) -> io::Result<()> {
        let Ok(next) = open(dir) else {
            return Ok(());
        };
        let old = self.last.metadata()?;
        let new = next.metadata()?;
        if (new.dev(), new.ino()) == (old.dev(), old.ino()) {
            return Ok(());
        }
        self.last = next;
        let Ok(snapshot) = Snapshot::read(&self.last) else {
            return Ok(());
        };
        if snapshot.revision == self.tx.borrow().revision {
            return Ok(());
        }
        self.tx.send_replace(snapshot);
        acknowledge(dir, &self.tx.borrow().revision)
    }

    pub(super) async fn watch(mut self, dir: &Path) -> Result<()> {
        loop {
            tokio::time::sleep(Duration::from_millis(200)).await;
            self.poll(dir)?;
        }
    }
}

#[cfg(test)]
mod tests;
