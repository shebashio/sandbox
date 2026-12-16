//! The VM driver contract for SHE BASH Sandbox.
//!
//! Every backend (`vz` on macOS, `kvm` on Linux, `cloud` for hosted) implements
//! [`Driver`]. Everything above it (the daemon, the API, templates, audit) is
//! shared and never touches a hypervisor directly.

#![forbid(unsafe_code)]

pub mod fake;

use std::fmt::Debug;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;

use tokio::io::{AsyncRead, AsyncWrite};

/// A byte stream to a port inside a guest (vsock on real backends).
pub trait Conn: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Conn for T {}

/// Boxed [`Conn`], what [`Driver::connect`] returns.
pub type BoxConn = Box<dyn Conn>;

/// Everything a driver needs to boot one sandbox VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSpec {
    /// Sandbox id; also the driver's key for this VM.
    pub id: String,
    pub cpus: u32,
    pub memory_mib: u64,
    /// Uncompressed kernel image.
    pub kernel: PathBuf,
    pub cmdline: String,
    /// Block devices in order: the first is the root (`/dev/vda`), the rest
    /// appear as `/dev/vdb`, `/dev/vdc`, ….
    pub disks: Vec<Disk>,
    /// Host directories shared with the guest over virtio-fs.
    pub shares: Vec<Share>,
    /// File the guest console is written to.
    pub console_log: PathBuf,
    /// Attach one virtio-net device whose other end is a datagram socket the
    /// host takes with [`Driver::take_network`]. Nothing else is wired to it:
    /// with no gateway reading it, the guest has no network at all.
    pub network: bool,
    /// File holding the VM's platform identity, made on its first boot and
    /// reused after: a saved VM only restores into the same identity.
    /// `None` for throwaway VMs (a new identity each boot).
    pub machine_id: Option<PathBuf>,
}

/// A host directory the guest can mount (virtio-fs) under `tag`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    /// Mount tag the guest uses (`mount -t virtiofs <tag> <dir>`).
    pub tag: String,
    /// Host directory; must exist.
    pub host_path: PathBuf,
    /// The guest cannot change anything in it.
    pub read_only: bool,
}

/// A raw disk image attached as a virtio block device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    pub path: PathBuf,
    /// Attached read-only: the guest cannot change the file.
    pub read_only: bool,
}

impl Disk {
    pub fn read_write(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            read_only: false,
        }
    }

    pub fn read_only(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            read_only: true,
        }
    }
}

/// Longest virtio-fs tag the device accepts (the tag field is 36 bytes).
pub const MAX_SHARE_TAG: usize = 36;

/// Checks a VM's shares before a backend sees them: tags are short, unique
/// `[a-z0-9-]` names, and every host path is an absolute directory.
pub fn check_shares(shares: &[Share]) -> Result<()> {
    let mut tags = std::collections::HashSet::new();
    for s in shares {
        let ok_tag = !s.tag.is_empty()
            && s.tag.len() <= MAX_SHARE_TAG
            && s.tag
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok_tag {
            return Err(DriverError::Invalid(format!(
                "share tag {:?} must be 1-{MAX_SHARE_TAG} of a-z, 0-9, '-'",
                s.tag
            )));
        }
        if !tags.insert(s.tag.as_str()) {
            return Err(DriverError::Invalid(format!(
                "share tag {:?} is used twice",
                s.tag
            )));
        }
        if !s.host_path.is_absolute() || !s.host_path.is_dir() {
            return Err(DriverError::Invalid(format!(
                "share {}: {} is not an absolute path to a directory",
                s.tag,
                s.host_path.display()
            )));
        }
    }
    Ok(())
}

/// What a driver reports about one VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmStatus {
    Stopped,
    Starting,
    Running,
    Stopping,
    Error(String),
}

/// How [`Driver::stop`] stops a VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopMode {
    /// Ask the guest to power off (virtual power button). May be ignored.
    Request,
    /// Stop the VM immediately, like pulling the plug.
    Force,
}

/// What a backend can do, for `sbx doctor` and feature gating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caps {
    pub vsock: bool,
    pub save_state: bool,
    pub shared_dirs: bool,
    /// Can attach a network device wired to the host ([`VmSpec::network`]).
    pub network: bool,
}

/// Largest Ethernet frame on a VM's network socket: a 1500-byte MTU plus the
/// 14-byte header (no FCS, no VLAN tag).
pub const MAX_FRAME: usize = 1514;

/// Send buffer of each end of [`frame_socketpair`]. Virtualization.framework
/// wants the receive buffer at least twice this, and suggests four times.
const FRAME_SNDBUF: usize = 1024 * 1024;
const FRAME_RCVBUF: usize = 4 * FRAME_SNDBUF;

/// A connected pair of datagram sockets that carry one Ethernet frame per
/// message: `(host, vm)`. The VM end goes to the hypervisor's network device,
/// the host end to the gateway. Both are close-on-exec.
pub fn frame_socketpair() -> std::io::Result<(OwnedFd, OwnedFd)> {
    use nix::sys::socket::{setsockopt, sockopt};
    let (host, vm) = UnixDatagram::pair()?;
    for s in [&host, &vm] {
        setsockopt(s, sockopt::SndBuf, &FRAME_SNDBUF).map_err(std::io::Error::from)?;
        setsockopt(s, sockopt::RcvBuf, &FRAME_RCVBUF).map_err(std::io::Error::from)?;
    }
    Ok((host.into(), vm.into()))
}

/// One host readiness check (e.g. "virtualization supported").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// Driver failures. Messages are shown to users, so they say what to do.
#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    #[error("no VM with id {0}")]
    NotFound(String),
    #[error("VM {id} is {state}; {action} needs it {needed}")]
    InvalidState {
        id: String,
        state: String,
        action: &'static str,
        needed: &'static str,
    },
    #[error("VM {0} already exists")]
    AlreadyExists(String),
    #[error("invalid VM spec: {0}")]
    Invalid(String),
    #[error("not supported by this driver: {0}")]
    Unsupported(String),
    #[error("hypervisor error: {0}")]
    Backend(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T, E = DriverError> = std::result::Result<T, E>;

/// A VM backend.
///
/// Lifecycle: `create` registers a spec, `start`/`stop` may repeat, `delete`
/// forgets the VM (the daemon owns and removes the disks).
#[async_trait::async_trait]
pub trait Driver: Send + Sync + Debug {
    /// Short backend name, e.g. `vz`.
    fn name(&self) -> &'static str;
    fn capabilities(&self) -> Caps;
    /// Checks that this host can run VMs with this driver.
    async fn host_checks(&self) -> Vec<HostCheck>;
    async fn create(&self, spec: &VmSpec) -> Result<()>;
    async fn start(&self, id: &str) -> Result<()>;
    async fn stop(&self, id: &str, mode: StopMode) -> Result<()>;
    async fn status(&self, id: &str) -> Result<VmStatus>;
    async fn delete(&self, id: &str) -> Result<()>;
    /// Opens a stream to `port` inside the running guest.
    async fn connect(&self, id: &str, port: u32) -> Result<BoxConn>;
    /// Saves a running VM's memory and device state to `path`, then stops
    /// it, so [`Driver::restore`] can resume it where it was instead of
    /// booting. Only when [`Caps::save_state`]; on error the VM is left as
    /// it was (still running unless the error says otherwise).
    async fn save(&self, id: &str, path: &std::path::Path) -> Result<()> {
        let _ = path;
        Err(DriverError::Unsupported(format!("saving VM {id}'s state")))
    }
    /// Starts a stopped VM from a file [`Driver::save`] wrote for the same
    /// spec. On error the VM is left stopped; [`Driver::start`] boots it.
    async fn restore(&self, id: &str, path: &std::path::Path) -> Result<()> {
        let _ = path;
        Err(DriverError::Unsupported(format!("restoring VM {id}")))
    }
    /// The host end of a running VM's network device (see
    /// [`VmSpec::network`] and [`frame_socketpair`]). Each boot makes a new
    /// pair, and its host end is handed out once: a second call before the
    /// next start is [`DriverError::InvalidState`].
    async fn take_network(&self, id: &str) -> Result<OwnedFd>;
}

/// The error for [`Driver::take_network`] when there is nothing to take.
pub fn no_network(id: &str, network: bool) -> DriverError {
    if network {
        DriverError::InvalidState {
            id: id.to_owned(),
            state: "running with its network already taken".into(),
            action: "take_network",
            needed: "just started",
        }
    } else {
        DriverError::Invalid(format!("VM {id} was created without a network device"))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    #[test]
    fn frame_socketpair_carries_whole_frames() {
        let (host, vm) = super::frame_socketpair().unwrap();
        let host = std::os::unix::net::UnixDatagram::from(host);
        let vm = std::os::unix::net::UnixDatagram::from(vm);
        let frame = vec![0xab; super::MAX_FRAME];
        vm.send(&frame).unwrap();
        vm.send(b"short").unwrap();
        let mut buf = [0u8; 4096];
        assert_eq!(host.recv(&mut buf).unwrap(), super::MAX_FRAME);
        assert_eq!(host.recv(&mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"short");
    }
}
