//! SHE BASH Sandbox driver for Linux hosts with KVM, on Cloud Hypervisor.
//!
//! Each sandbox is one `cloud-hypervisor` process, which sbxd starts and
//! owns. The VM gets the same devices as on macOS, through Cloud
//! Hypervisor's own mechanisms:
//!
//! - virtio-blk disks in [`VmSpec::disks`](sbx_driver::VmSpec) order;
//! - a virtio console that Cloud Hypervisor serves on a unix socket, which
//!   the driver copies into the console log (opened for appending, so sbxd
//!   may truncate it);
//! - virtio-vsock in Cloud Hypervisor's "hybrid" form: the host side is a
//!   unix socket, and a connection to guest port `P` starts with
//!   `CONNECT P\n` ([`vsock`]);
//! - one `virtiofsd` per shared folder ([`virtiofs`] on Linux);
//! - for the network, a vhost-user-net device whose backend is in this
//!   crate ([`net`] on Linux): it moves frames between the guest's queues
//!   and the VM end of [`sbx_driver::frame_socketpair`], exactly the pipe
//!   the macOS driver gives the gateway. No tap, bridge or NAT, no
//!   privileges.
//!
//! Cloud Hypervisor runs with its seccomp filters and Landlock rules that
//! limit it to the VM's own files. `virtiofsd` runs in its namespace
//! sandbox where the host allows unprivileged user namespaces, and
//! otherwise under a Landlock ruleset that sbxd applies before it starts
//! ([`confine`]), limited to the shared folder.

pub mod args;
pub mod helpers;
pub mod vsock;

#[cfg(unix)]
pub mod api;

#[cfg(target_os = "linux")]
pub mod confine;
#[cfg(target_os = "linux")]
mod driver;
#[cfg(target_os = "linux")]
pub mod net;
#[cfg(target_os = "linux")]
pub mod virtiofs;

#[cfg(target_os = "linux")]
pub use driver::{Config, KvmDriver};
