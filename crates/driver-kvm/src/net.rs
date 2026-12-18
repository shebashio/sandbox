//! The VM's network device: a vhost-user-net backend that moves Ethernet
//! frames between the guest's virtqueues and a datagram socket.
//!
//! Cloud Hypervisor's own network devices need a tap interface, which
//! needs privileges and puts the VM on a host network. Here the VM end of
//! [`sbx_driver::frame_socketpair`] is the device's only other side: each
//! frame the guest sends becomes one datagram to the gateway, and each
//! datagram from the gateway becomes one received frame. The host never
//! routes, bridges or NATs anything for the VM.
//!
//! One thread per VM serves the vhost-user socket; Cloud Hypervisor
//! connects to it as the frontend. Queue 0 is receive, queue 1 transmit.
//! Only `VIRTIO_F_VERSION_1` (a 12-byte header, `num_buffers` 1) and the
//! MAC from Cloud Hypervisor's configuration are offered: no offloads, so
//! every frame is a plain Ethernet frame of at most
//! [`sbx_driver::MAX_FRAME`] bytes, as on macOS.

use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use tracing::{debug, warn};
use vhost::vhost_user::message::{VhostUserProtocolFeatures, VhostUserVirtioFeatures};
use vhost_user_backend::{VhostUserBackendMut, VhostUserDaemon, VringRwLock, VringT as _};
use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_bindings::virtio_net::VIRTIO_NET_F_MAC;
use virtio_queue::{QueueT as _, Reader, Writer};
use vm_memory::{GuestAddressSpace as _, GuestMemoryAtomic, GuestMemoryMmap};
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::event::{
    EventConsumer, EventFlag, EventNotifier, new_event_consumer_and_notifier,
};

/// Size of `virtio_net_hdr_v1`, which precedes every frame.
const HDR_LEN: usize = 12;
const RX: u16 = 0;
const TX: u16 = 1;
const QUEUES: usize = 2;
const QUEUE_SIZE: usize = 256;
/// Epoll token of the frame socket (above the queues and exit event).
const SOCKET_EVENT: u16 = QUEUES as u16 + 1;
/// Largest datagram read: a frame plus room to notice an oversized one.
const RECV_BUF: usize = sbx_driver::MAX_FRAME + 64;

type Mem = GuestMemoryAtomic<GuestMemoryMmap>;

#[derive(Debug)]
struct Backend {
    frames: UnixDatagram,
    mem: Option<Mem>,
    /// A frame read from the socket while the guest had no receive buffer.
    pending: Option<Vec<u8>>,
    /// Frames dropped (no room, or the socket full), for the log.
    dropped: u64,
    /// Ends the worker thread when the frontend goes: without it the
    /// worker waits forever and so does the thread that serves the socket.
    exit: (EventConsumer, EventNotifier),
}

impl Backend {
    fn new(frames: UnixDatagram) -> io::Result<Self> {
        Ok(Self {
            frames,
            mem: None,
            pending: None,
            dropped: 0,
            exit: new_event_consumer_and_notifier(EventFlag::NONBLOCK)?,
        })
    }

    fn drop_frame(&mut self, why: &str) {
        self.dropped += 1;
        if self.dropped.is_power_of_two() {
            debug!(dropped = self.dropped, why, "network frame dropped");
        }
    }

    /// Guest to gateway: every frame the guest has queued.
    fn transmit(&mut self, vring: &VringRwLock) -> io::Result<()> {
        let Some(mem) = self.mem.as_ref().map(|m| m.memory()) else {
            return Ok(());
        };
        let mut used = false;
        loop {
            let chain = vring
                .get_mut()
                .get_queue_mut()
                .pop_descriptor_chain(mem.clone());
            let Some(chain) = chain else { break };
            let head = chain.head_index();
            let frame = Reader::new(&*mem, chain)
                .map_err(io::Error::other)
                .and_then(|mut r| {
                    let mut buf = Vec::with_capacity(r.available_bytes());
                    r.read_to_end(&mut buf)?;
                    Ok(buf)
                });
            match frame {
                Ok(buf) if buf.len() > HDR_LEN && buf.len() - HDR_LEN <= sbx_driver::MAX_FRAME => {
                    if let Err(e) = self.frames.send(&buf[HDR_LEN..]) {
                        if e.kind() == io::ErrorKind::WouldBlock {
                            self.drop_frame("gateway socket full");
                        } else {
                            return Err(e);
                        }
                    }
                }
                Ok(_) => self.drop_frame("malformed transmit buffer"),
                Err(e) => {
                    warn!(error = %e, "bad transmit descriptor chain");
                }
            }
            vring
                .get_mut()
                .add_used(head, 0)
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            used = true;
        }
        if used {
            vring.signal_used_queue()?;
        }
        Ok(())
    }

    /// The next frame from the gateway, if one is waiting.
    fn next_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
        if let Some(f) = self.pending.take() {
            return Ok(Some(f));
        }
        let mut buf = vec![0u8; RECV_BUF];
        match self.frames.recv(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                Ok(Some(buf))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Gateway to guest: frames into the guest's receive buffers, until
    /// either runs out. The socket is edge-triggered, so this drains it.
    fn receive(&mut self, vring: &VringRwLock) -> io::Result<()> {
        let Some(mem) = self.mem.as_ref().map(|m| m.memory()) else {
            return Ok(());
        };
        let mut used = false;
        while let Some(frame) = self.next_frame()? {
            if frame.is_empty() || frame.len() > sbx_driver::MAX_FRAME {
                self.drop_frame("frame of a bad size from the gateway");
                continue;
            }
            let chain = vring
                .get_mut()
                .get_queue_mut()
                .pop_descriptor_chain(mem.clone());
            let Some(chain) = chain else {
                // No buffer: keep it for the guest's next refill.
                self.pending = Some(frame);
                break;
            };
            let head = chain.head_index();
            let written = Writer::new(&*mem, chain)
                .map_err(io::Error::other)
                .and_then(|mut w| {
                    if w.available_bytes() < HDR_LEN + frame.len() {
                        return Ok(0);
                    }
                    let mut hdr = [0u8; HDR_LEN];
                    // num_buffers: the frame fits in this one buffer.
                    hdr[10..12].copy_from_slice(&1u16.to_le_bytes());
                    w.write_all(&hdr)?;
                    w.write_all(&frame)?;
                    Ok(HDR_LEN + frame.len())
                });
            let len = match written {
                Ok(0) => {
                    self.drop_frame("receive buffer too small");
                    0
                }
                Ok(n) => n,
                Err(e) => {
                    warn!(error = %e, "bad receive descriptor chain");
                    0
                }
            };
            vring
                .get_mut()
                .add_used(head, u32::try_from(len).unwrap_or(0))
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            used = true;
        }
        if used {
            vring.signal_used_queue()?;
        }
        Ok(())
    }
}

impl VhostUserBackendMut for Backend {
    type Bitmap = ();
    type Vring = VringRwLock;

    fn num_queues(&self) -> usize {
        QUEUES
    }

    fn max_queue_size(&self) -> usize {
        QUEUE_SIZE
    }

    fn features(&self) -> u64 {
        (1 << VIRTIO_F_VERSION_1)
            | (1 << VIRTIO_NET_F_MAC)
            | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits()
    }

    fn protocol_features(&self) -> VhostUserProtocolFeatures {
        VhostUserProtocolFeatures::MQ
            | VhostUserProtocolFeatures::REPLY_ACK
            | VhostUserProtocolFeatures::CONFIGURE_MEM_SLOTS
    }

    fn set_event_idx(&mut self, _enabled: bool) {}

    fn update_memory(&mut self, mem: Mem) -> io::Result<()> {
        self.mem = Some(mem);
        Ok(())
    }

    fn reset_device(&mut self) {
        self.pending = None;
    }

    fn exit_event(&self, _thread_index: usize) -> Option<(EventConsumer, EventNotifier)> {
        let (consumer, notifier) = &self.exit;
        Some((consumer.try_clone().ok()?, notifier.try_clone().ok()?))
    }

    fn handle_event(
        &mut self,
        device_event: u16,
        evset: EventSet,
        vrings: &[VringRwLock],
        _thread_id: usize,
    ) -> io::Result<()> {
        if !evset.contains(EventSet::IN) {
            return Ok(());
        }
        for vring in vrings {
            resync(vring);
        }
        match device_event {
            RX | SOCKET_EVENT => self.receive(&vrings[usize::from(RX)]),
            TX => {
                self.transmit(&vrings[usize::from(TX)])?;
                // Replies often arrive while the guest is sending.
                self.receive(&vrings[usize::from(RX)])
            }
            _ => Ok(()),
        }
    }
}

/// Puts `vring`'s position back on the guest's used index where it is
/// elsewhere.
///
/// This device hands every buffer back as soon as it takes one, so between
/// events the next buffer to take, the next used slot and the used index in
/// guest memory are one number. A restored VM breaks that: Cloud Hypervisor
/// sets each queue's base from the guest's *available* index, which on the
/// receive queue skips every buffer the guest had posted and not yet had
/// back. The backend would then see no room for any frame, ever. The used
/// index the guest last saw is the truth; this goes back to it.
fn resync(vring: &VringRwLock) {
    let Ok(used) = vring.queue_used_idx() else {
        // Not set up yet: nothing to line up.
        return;
    };
    let (next_avail, next_used) = {
        let state = vring.get_ref();
        let q = state.get_queue();
        (q.next_avail(), q.next_used())
    };
    if next_avail != used || next_used != used {
        debug!(
            next_avail,
            next_used, used, "network queue position realigned"
        );
        vring.set_queue_next_avail(used);
        vring.set_queue_next_used(used);
    }
}

/// A running backend. Dropping it ends the thread once Cloud Hypervisor has
/// gone (or wakes it if Cloud Hypervisor never came).
#[derive(Debug)]
pub struct NetHandle {
    socket: PathBuf,
    thread: Option<JoinHandle<()>>,
}

/// Starts the backend for one VM on `socket`, with `frames` (the VM end of
/// the frame socket pair) as the other side, and returns once it listens.
pub fn spawn(socket: &Path, frames: OwnedFd, id: &str) -> io::Result<NetHandle> {
    let frames = UnixDatagram::from(frames);
    frames.set_nonblocking(true)?;
    let fd = frames.as_raw_fd();
    let backend = Arc::new(RwLock::new(Backend::new(frames)?));
    let mut daemon = VhostUserDaemon::new(
        format!("sbx-net-{id}"),
        backend.clone(),
        GuestMemoryAtomic::new(GuestMemoryMmap::new()),
    )
    .map_err(|e| io::Error::other(format!("vhost-user-net backend: {e}")))?;
    let handlers = daemon.get_epoll_handlers();
    let handler = handlers
        .first()
        .ok_or_else(|| io::Error::other("vhost-user-net backend has no worker"))?;
    handler.register_listener(
        fd,
        EventSet::IN | EventSet::EDGE_TRIGGERED,
        u64::from(SOCKET_EVENT),
    )?;
    let path = socket.to_owned();
    let sandbox = id.to_owned();
    let thread = std::thread::Builder::new()
        .name(format!("sbx-net-{id}"))
        .spawn(move || {
            // `backend` (and the frame socket) lives as long as this thread.
            let _keep = backend;
            match daemon.serve(&path) {
                Ok(()) => debug!(sandbox, "network backend done"),
                Err(e) => debug!(sandbox, error = %e, "network backend ended"),
            }
        })?;
    // serve() binds the socket from its thread: wait until it is there, so
    // Cloud Hypervisor finds it.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !socket.exists() {
        if thread.is_finished() || std::time::Instant::now() >= deadline {
            return Err(io::Error::other(
                "the vhost-user-net backend did not listen",
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(NetHandle {
        socket: socket.to_owned(),
        thread: Some(thread),
    })
}

impl Drop for NetHandle {
    fn drop(&mut self) {
        let Some(thread) = self.thread.take() else {
            return;
        };
        if !thread.is_finished() {
            // Still waiting for a frontend that never came: a connection
            // that closes at once ends serve().
            if let Ok(s) = UnixStream::connect(&self.socket) {
                drop(s);
            }
        }
        // Not joined: a frontend that is still connected ends the thread
        // when it exits, and the daemon must not wait for that.
        drop(thread);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn offers_version_1_and_mac_and_nothing_else_of_net() {
        let (a, _b) = UnixDatagram::pair().unwrap();
        let be = Backend::new(a).unwrap();
        let f = be.features();
        assert_ne!(f & (1 << VIRTIO_F_VERSION_1), 0);
        assert_ne!(f & (1 << VIRTIO_NET_F_MAC), 0);
        // No checksum or segmentation offloads: frames stay plain.
        for bit in [0u64, 1, 7, 8, 10, 11, 15] {
            assert_eq!(f & (1 << bit), 0, "feature bit {bit}");
        }
        assert_eq!(be.num_queues(), 2);
    }

    #[test]
    fn a_restored_queue_goes_back_to_the_guests_used_index() {
        use vm_memory::{Bytes as _, GuestAddress};
        let mem = GuestMemoryAtomic::new(
            GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap(),
        );
        let vring = VringRwLock::new(mem.clone(), 256).unwrap();
        vring.set_queue_size(256);
        let (desc, avail, used) = (0x1000u64, 0x2000u64, 0x3000u64);
        vring.set_queue_info(desc, avail, used).unwrap();
        vring.set_queue_ready(true);
        // The guest posted 256 receive buffers and had 19 back.
        let m = mem.memory();
        m.write_obj(256u16, GuestAddress(avail + 2)).unwrap();
        m.write_obj(19u16, GuestAddress(used + 2)).unwrap();
        // What Cloud Hypervisor sets on restore: the available index.
        vring.set_queue_next_avail(256);
        vring.set_queue_next_used(256);
        resync(&vring);
        assert_eq!(vring.queue_next_avail(), 19);
        assert_eq!(vring.get_ref().get_queue().next_used(), 19);
        // In step already: left alone.
        resync(&vring);
        assert_eq!(vring.queue_next_avail(), 19);
    }

    #[test]
    fn the_backend_thread_ends_when_its_frontend_goes() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("net.sock");
        let (_host, vm) = sbx_driver::frame_socketpair().unwrap();
        let h = spawn(&sock, vm, "t").unwrap();
        // A frontend that connects and leaves, as Cloud Hypervisor does
        // when the VM stops.
        drop(UnixStream::connect(&sock).unwrap());
        let thread = h.thread.as_ref().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !thread.is_finished() {
            assert!(
                std::time::Instant::now() < deadline,
                "the backend thread outlived its frontend"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_backend_with_no_frontend_ends_when_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("net.sock");
        let (_host, vm) = sbx_driver::frame_socketpair().unwrap();
        let h = spawn(&sock, vm, "t").unwrap();
        assert!(sock.exists());
        drop(h);
    }
}
