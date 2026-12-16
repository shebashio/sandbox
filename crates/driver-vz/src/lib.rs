//! SHE BASH Sandbox driver for Apple's Virtualization.framework.
//!
//! Each sandbox is a Linux microVM booted directly from a kernel image with
//! one virtio block root disk, a virtio console written to a log file, a
//! virtio-vsock device for the host<->guest control channel, entropy and a
//! memory balloon. A spec with `network` also gets one virtio-net device on
//! a file-handle attachment: a datagram socket whose host end the daemon's
//! userspace gateway reads. The VM is never bridged or NATed by the host.
//!
//! Threading: Virtualization.framework requires every call on a
//! `VZVirtualMachine` to happen on the serial dispatch queue it was created
//! with. All VM objects are created, used and released on [`VzDriver`]'s one
//! queue; completion handlers run there too and hand results to async code
//! over oneshot channels.

#![cfg(target_os = "macos")]
// This crate is the FFI boundary to Objective-C: every framework call is an
// `unsafe fn` in objc2. Each `unsafe` block states why it is sound.
#![allow(unsafe_code)]

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;
use std::time::Duration;

use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchQueueAttr, DispatchRetained};
use objc2::AnyThread;
use objc2::rc::Retained;
use objc2_foundation::{NSArray, NSData, NSError, NSFileHandle, NSString, NSURL};
use objc2_virtualization::{
    VZDiskImageStorageDeviceAttachment, VZFileHandleNetworkDeviceAttachment,
    VZFileHandleSerialPortAttachment, VZGenericMachineIdentifier, VZGenericPlatformConfiguration,
    VZLinuxBootLoader, VZMACAddress, VZSharedDirectory, VZSingleDirectoryShare,
    VZVirtioBlockDeviceConfiguration, VZVirtioConsoleDeviceSerialPortConfiguration,
    VZVirtioEntropyDeviceConfiguration, VZVirtioFileSystemDeviceConfiguration,
    VZVirtioNetworkDeviceConfiguration, VZVirtioSocketConnection, VZVirtioSocketDevice,
    VZVirtioSocketDeviceConfiguration, VZVirtioTraditionalMemoryBalloonDeviceConfiguration,
    VZVirtualMachine, VZVirtualMachineConfiguration, VZVirtualMachineState,
};
use sbx_driver::{
    BoxConn, Caps, Driver, DriverError, HostCheck, Result, StopMode, VmSpec, VmStatus,
};
use tokio::sync::oneshot;
use tracing::{debug, warn};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const START_TIMEOUT: Duration = Duration::from_secs(20);
const STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// Saving and restoring move the guest's whole memory through a file.
const SAVE_TIMEOUT: Duration = Duration::from_secs(120);

/// A value that may be moved across threads but is only ever *used* on the
/// driver's serial queue.
struct QueueBound<T>(T);

// SAFETY: Objective-C retain/release are thread-safe, so moving a
// `Retained<VZVirtualMachine>` between threads is sound. Every method call
// on the wrapped object happens inside a closure submitted to the driver's
// serial queue, which is the threading rule Virtualization.framework sets.
unsafe impl<T> Send for QueueBound<T> {}

impl<T> std::fmt::Debug for QueueBound<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QueueBound(..)")
    }
}

type Vm = Retained<VZVirtualMachine>;

#[derive(Debug)]
struct Entry {
    spec: VmSpec,
    vm: Option<QueueBound<Vm>>,
    /// Host end of the current boot's network socket, until taken.
    network: Option<OwnedFd>,
}

/// The `vz` driver. See the crate docs.
pub struct VzDriver {
    queue: DispatchRetained<DispatchQueue>,
    vms: Mutex<HashMap<String, Entry>>,
}

impl std::fmt::Debug for VzDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VzDriver").finish_non_exhaustive()
    }
}

fn ns_error_text(err: &NSError) -> String {
    err.localizedDescription().to_string()
}

/// Text of a possibly-null `NSError*` handed to a completion block.
fn error_ptr_text(err: *mut NSError) -> Option<String> {
    // SAFETY: the framework passes either null or a valid NSError that lives
    // for the duration of the completion block, which is where this runs.
    unsafe { err.as_ref() }.map(ns_error_text)
}

fn backend(msg: impl Into<String>) -> DriverError {
    DriverError::Backend(msg.into())
}

fn path_str(p: &std::path::Path) -> Result<&str> {
    p.to_str()
        .ok_or_else(|| backend(format!("path is not UTF-8: {}", p.display())))
}

/// Builds and validates a VM configuration from a spec. `network` is the VM
/// end of the frame socket pair, given when `spec.network` is set; the
/// configuration's file handle takes ownership of it.
///
/// Must run on the driver queue (it is only called from queue closures).
fn build_config(
    spec: &VmSpec,
    network: Option<OwnedFd>,
) -> Result<Retained<VZVirtualMachineConfiguration>> {
    let kernel = NSURL::fileURLWithPath(&NSString::from_str(path_str(&spec.kernel)?));
    if spec.disks.is_empty() {
        return Err(backend("a VM needs at least a root disk"));
    }
    sbx_driver::check_shares(&spec.shares)?;
    let share_urls = spec
        .shares
        .iter()
        .map(|sh| {
            Ok(NSURL::fileURLWithPath(&NSString::from_str(path_str(
                &sh.host_path,
            )?)))
        })
        .collect::<Result<Vec<_>>>()?;
    let disk_urls = spec
        .disks
        .iter()
        .map(|d| {
            Ok(NSURL::fileURLWithPath(&NSString::from_str(path_str(
                &d.path,
            )?)))
        })
        .collect::<Result<Vec<_>>>()?;

    // The console log is opened owner-only; the file handle takes the fd.
    let console = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&spec.console_log)?;
    let console_fd = console.into_raw_fd();

    let network_fd = network.map(IntoRawFd::into_raw_fd);

    // SAFETY: plain object construction and property setters on objects
    // created here and not shared with any other thread; the configuration
    // is copied by VZVirtualMachine's initializer. The console and network
    // fds are owned and each handed to an NSFileHandle with closeOnDealloc,
    // which closes it once.
    unsafe {
        let boot = VZLinuxBootLoader::initWithKernelURL(VZLinuxBootLoader::alloc(), &kernel);
        boot.setCommandLine(&NSString::from_str(&spec.cmdline));

        let cfg = VZVirtualMachineConfiguration::new();
        cfg.setBootLoader(Some(&boot));
        let platform = VZGenericPlatformConfiguration::new();
        if let Some(path) = &spec.machine_id {
            let id = machine_identifier(path)?;
            platform.setMachineIdentifier(&id);
        }
        cfg.setPlatform(&platform);
        cfg.setCPUCount(spec.cpus as usize);
        cfg.setMemorySize(spec.memory_mib * 1024 * 1024);

        let mut storage = Vec::with_capacity(spec.disks.len());
        for (disk, url) in spec.disks.iter().zip(&disk_urls) {
            let attachment = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
                VZDiskImageStorageDeviceAttachment::alloc(),
                url,
                disk.read_only,
            )
            .map_err(|e| {
                backend(format!(
                    "disk {}: {}",
                    disk.path.display(),
                    ns_error_text(&e)
                ))
            })?;
            let block = VZVirtioBlockDeviceConfiguration::initWithAttachment(
                VZVirtioBlockDeviceConfiguration::alloc(),
                &attachment,
            );
            storage.push(Retained::into_super(block));
        }
        cfg.setStorageDevices(&NSArray::from_retained_slice(&storage));

        let mut shares = Vec::with_capacity(spec.shares.len());
        for (share, url) in spec.shares.iter().zip(&share_urls) {
            let dir = VZSharedDirectory::initWithURL_readOnly(
                VZSharedDirectory::alloc(),
                url,
                share.read_only,
            );
            let single =
                VZSingleDirectoryShare::initWithDirectory(VZSingleDirectoryShare::alloc(), &dir);
            let fs = VZVirtioFileSystemDeviceConfiguration::initWithTag(
                VZVirtioFileSystemDeviceConfiguration::alloc(),
                &NSString::from_str(&share.tag),
            );
            fs.setShare(Some(&Retained::into_super(single)));
            shares.push(Retained::into_super(fs));
        }
        cfg.setDirectorySharingDevices(&NSArray::from_retained_slice(&shares));

        let handle = NSFileHandle::initWithFileDescriptor_closeOnDealloc(
            NSFileHandle::alloc(),
            console_fd,
            true,
        );
        let serial_attachment =
            VZFileHandleSerialPortAttachment::initWithFileHandleForReading_fileHandleForWriting(
                VZFileHandleSerialPortAttachment::alloc(),
                None,
                Some(&handle),
            );
        let serial = VZVirtioConsoleDeviceSerialPortConfiguration::new();
        serial.setAttachment(Some(&serial_attachment));
        cfg.setSerialPorts(&NSArray::from_retained_slice(&[Retained::into_super(
            serial,
        )]));

        cfg.setSocketDevices(&NSArray::from_retained_slice(&[Retained::into_super(
            VZVirtioSocketDeviceConfiguration::new(),
        )]));
        cfg.setEntropyDevices(&NSArray::from_retained_slice(&[Retained::into_super(
            VZVirtioEntropyDeviceConfiguration::new(),
        )]));
        cfg.setMemoryBalloonDevices(&NSArray::from_retained_slice(&[Retained::into_super(
            VZVirtioTraditionalMemoryBalloonDeviceConfiguration::new(),
        )]));

        if let Some(fd) = network_fd {
            let handle = NSFileHandle::initWithFileDescriptor_closeOnDealloc(
                NSFileHandle::alloc(),
                fd,
                true,
            );
            let attachment = VZFileHandleNetworkDeviceAttachment::initWithFileHandle(
                VZFileHandleNetworkDeviceAttachment::alloc(),
                &handle,
            );
            // A fixed MAC per sandbox, so a saved VM restores into the
            // configuration it was saved from.
            let nic = VZVirtioNetworkDeviceConfiguration::new();
            let mac = VZMACAddress::initWithString(
                VZMACAddress::alloc(),
                &NSString::from_str(&mac_for(&spec.id)),
            )
            .ok_or_else(|| backend("bad MAC address"))?;
            nic.setMACAddress(&mac);
            nic.setAttachment(Some(&Retained::into_super(attachment)));
            cfg.setNetworkDevices(&NSArray::from_retained_slice(&[Retained::into_super(nic)]));
        }

        cfg.validateWithError()
            .map_err(|e| backend(format!("invalid VM configuration: {}", ns_error_text(&e))))?;
        Ok(cfg)
    }
}

/// The VM's machine identifier, kept in `path` (owner-only) so every boot
/// and restore of a sandbox presents the same platform. An unreadable or
/// invalid file is replaced.
fn machine_identifier(path: &std::path::Path) -> Result<Retained<VZGenericMachineIdentifier>> {
    if let Ok(bytes) = std::fs::read(path) {
        let data = NSData::with_bytes(&bytes);
        // SAFETY: plain initializer on a fresh allocation; returns nil for
        // data it does not recognise.
        if let Some(id) = unsafe {
            VZGenericMachineIdentifier::initWithDataRepresentation(
                VZGenericMachineIdentifier::alloc(),
                &data,
            )
        } {
            return Ok(id);
        }
        warn!(path = %path.display(), "invalid machine identifier; making a new one");
    }
    // SAFETY: plain constructor and getter on an object created here.
    let (id, bytes) = unsafe {
        let id = VZGenericMachineIdentifier::new();
        let bytes = id.dataRepresentation().to_vec();
        (id, bytes)
    };
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    std::io::Write::write_all(&mut f, &bytes)?;
    Ok(id)
}

/// A locally administered unicast MAC derived from the sandbox id.
fn mac_for(id: &str) -> String {
    let mut b = [0u8; 6];
    for (i, c) in id.bytes().enumerate() {
        b[i % 6] = b[i % 6].wrapping_mul(31).wrapping_add(c);
    }
    b[0] = (b[0] & 0xfc) | 0x02;
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// How [`VzDriver::boot`] brings a VM up.
enum Boot {
    /// Cold boot from the kernel.
    Start,
    /// Resume from a file `saveMachineStateToURL` wrote.
    Restore(std::path::PathBuf),
}

fn map_state(s: VZVirtualMachineState) -> VmStatus {
    match s {
        VZVirtualMachineState::Stopped => VmStatus::Stopped,
        VZVirtualMachineState::Running => VmStatus::Running,
        VZVirtualMachineState::Starting
        | VZVirtualMachineState::Resuming
        | VZVirtualMachineState::Restoring => VmStatus::Starting,
        VZVirtualMachineState::Stopping
        | VZVirtualMachineState::Pausing
        | VZVirtualMachineState::Saving => VmStatus::Stopping,
        VZVirtualMachineState::Paused => VmStatus::Error("paused".into()),
        VZVirtualMachineState::Error => {
            VmStatus::Error("the hypervisor stopped the VM after an internal error".into())
        }
        other => VmStatus::Error(format!("unknown VM state {}", other.0)),
    }
}

/// A completion block's result slot: the framework calls blocks as `Fn`, so
/// the oneshot sender sits behind a mutex and is taken on first call.
fn once<T: Send + 'static>(tx: oneshot::Sender<T>) -> impl Fn(T) + 'static {
    let tx = Mutex::new(Some(tx));
    move |v| {
        if let Some(tx) = tx.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = tx.send(v);
        }
    }
}

async fn recv<T>(rx: oneshot::Receiver<T>, timeout: Duration, what: &str) -> Result<T> {
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(_)) => Err(backend(format!(
            "{what}: the hypervisor dropped the request"
        ))),
        Err(_) => Err(backend(format!("{what}: timed out after {timeout:?}"))),
    }
}

impl VzDriver {
    pub fn new() -> Result<Self> {
        Ok(Self {
            queue: DispatchQueue::new("io.shebash.sbx.vz", DispatchQueueAttr::SERIAL),
            vms: Mutex::new(HashMap::new()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.vms.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The VM object for `id`, retained, for use on the queue.
    fn vm(&self, id: &str) -> Result<Option<QueueBound<Vm>>> {
        let vms = self.lock();
        let e = vms
            .get(id)
            .ok_or_else(|| DriverError::NotFound(id.to_owned()))?;
        Ok(e.vm.as_ref().map(|v| QueueBound(v.0.clone())))
    }

    /// Releases a VM object on the queue, where it was used.
    fn release_on_queue(&self, vm: QueueBound<Vm>) {
        self.queue.exec_async(move || drop(vm));
    }

    fn state_of(&self, vm: &QueueBound<Vm>) -> VZVirtualMachineState {
        let mut state = VZVirtualMachineState::Error;
        let vm = QueueBound(vm.0.clone());
        self.queue.exec_sync(|| {
            let vm = vm;
            // SAFETY: called on the queue the VM was created with.
            state = unsafe { vm.0.state() };
        });
        state
    }

    /// Creates the VM object for `id` from its spec and brings it up: a
    /// cold boot, or a resume from a saved state.
    async fn boot(&self, id: &str, how: Boot) -> Result<()> {
        let (spec, old) = {
            let vms = self.lock();
            let e = vms
                .get(id)
                .ok_or_else(|| DriverError::NotFound(id.to_owned()))?;
            (
                e.spec.clone(),
                e.vm.as_ref().map(|v| QueueBound(v.0.clone())),
            )
        };
        if let Some(old) = &old {
            match map_state(self.state_of(old)) {
                VmStatus::Stopped | VmStatus::Error(_) => {}
                VmStatus::Running => return Ok(()),
                s => {
                    return Err(DriverError::InvalidState {
                        id: id.to_owned(),
                        state: format!("{s:?}").to_lowercase(),
                        action: "start",
                        needed: "stopped",
                    });
                }
            }
        }

        let (host_net, vm_net) = if spec.network {
            let (host, vm) = sbx_driver::frame_socketpair()?;
            (Some(host), Some(vm))
        } else {
            (None, None)
        };
        let restoring = matches!(how, Boot::Restore(_));
        let (tx, rx) = oneshot::channel::<Result<QueueBound<Vm>>>();
        let queue = self.queue.clone();
        self.queue.exec_async(move || {
            let reply = std::sync::Arc::new(once(tx));
            let cfg = match build_config(&spec, vm_net) {
                Ok(c) => c,
                Err(e) => return reply(Err(e)),
            };
            // SAFETY: we are on `queue`, the queue the VM is bound to; the
            // configuration was validated above.
            let vm = unsafe {
                VZVirtualMachine::initWithConfiguration_queue(
                    VZVirtualMachine::alloc(),
                    &cfg,
                    &queue,
                )
            };
            let started = vm.clone();
            match how {
                Boot::Start => {
                    let handler =
                        RcBlock::new(move |err: *mut NSError| match error_ptr_text(err) {
                            None => reply(Ok(QueueBound(started.clone()))),
                            Some(msg) => {
                                reply(Err(backend(format!("VM failed to start: {msg}"))));
                            }
                        });
                    // SAFETY: on the VM's queue; the block is retained by the
                    // framework until it has been called.
                    unsafe { vm.startWithCompletionHandler(&handler) };
                }
                Boot::Restore(path) => {
                    let url = match path_str(&path) {
                        Ok(p) => NSURL::fileURLWithPath(&NSString::from_str(p)),
                        Err(e) => return reply(Err(e)),
                    };
                    let handler = RcBlock::new(move |err: *mut NSError| {
                        if let Some(msg) = error_ptr_text(err) {
                            return reply(Err(backend(format!("VM failed to restore: {msg}"))));
                        }
                        // A restored VM comes back paused.
                        let reply = reply.clone();
                        let resumed = started.clone();
                        let resume =
                            RcBlock::new(move |err: *mut NSError| match error_ptr_text(err) {
                                None => reply(Ok(QueueBound(resumed.clone()))),
                                Some(msg) => {
                                    reply(Err(backend(format!("VM failed to resume: {msg}"))));
                                }
                            });
                        // SAFETY: completion blocks run on the VM's queue;
                        // the block is retained until called.
                        unsafe { started.resumeWithCompletionHandler(&resume) };
                    });
                    // SAFETY: on the VM's queue; block retained until called.
                    unsafe { vm.restoreMachineStateFromURL_completionHandler(&url, &handler) };
                }
            }
        });
        let timeout = if restoring {
            SAVE_TIMEOUT
        } else {
            START_TIMEOUT
        };
        let vm = recv(rx, timeout, "starting VM").await??;
        debug!(sandbox = id, restored = restoring, "VM started");
        let replaced = {
            let mut vms = self.lock();
            let e = vms
                .get_mut(id)
                .ok_or_else(|| DriverError::NotFound(id.to_owned()))?;
            e.network = host_net;
            e.vm.replace(vm)
        };
        if let Some(r) = replaced {
            self.release_on_queue(r);
        }
        Ok(())
    }

    /// Calls one completion-handler method on a VM, on its queue, and waits.
    async fn vm_call<F>(
        &self,
        vm: QueueBound<Vm>,
        what: &str,
        timeout: Duration,
        call: F,
    ) -> Result<()>
    where
        F: FnOnce(&VZVirtualMachine, &block2::DynBlock<dyn Fn(*mut NSError)>) + Send + 'static,
    {
        let (tx, rx) = oneshot::channel::<Option<String>>();
        self.queue.exec_async(move || {
            let vm = vm;
            let reply = once(tx);
            let handler = RcBlock::new(move |err: *mut NSError| reply(error_ptr_text(err)));
            call(&vm.0, &handler);
        });
        match recv(rx, timeout, what).await? {
            None => Ok(()),
            Some(msg) => Err(backend(format!("{what}: {msg}"))),
        }
    }
}

#[async_trait::async_trait]
impl Driver for VzDriver {
    fn name(&self) -> &'static str {
        "vz"
    }

    fn capabilities(&self) -> Caps {
        Caps {
            vsock: true,
            save_state: true,
            shared_dirs: true,
            network: true,
        }
    }

    async fn host_checks(&self) -> Vec<HostCheck> {
        // SAFETY: class method with no threading requirement.
        let supported = unsafe { VZVirtualMachine::isSupported() };
        vec![
            HostCheck {
                name: "virtualization".into(),
                ok: supported,
                detail: if supported {
                    "Virtualization.framework is available".into()
                } else {
                    "this Mac cannot run VMs (unsupported hardware, or already inside a VM without nested virtualization)".into()
                },
            },
            HostCheck {
                name: "architecture".into(),
                ok: cfg!(target_arch = "aarch64"),
                detail: if cfg!(target_arch = "aarch64") {
                    "Apple Silicon".into()
                } else {
                    "Intel Macs are not supported; guests are arm64".into()
                },
            },
        ]
    }

    async fn create(&self, spec: &VmSpec) -> Result<()> {
        let mut vms = self.lock();
        if vms.contains_key(&spec.id) {
            return Err(DriverError::AlreadyExists(spec.id.clone()));
        }
        vms.insert(
            spec.id.clone(),
            Entry {
                spec: spec.clone(),
                vm: None,
                network: None,
            },
        );
        Ok(())
    }

    async fn start(&self, id: &str) -> Result<()> {
        self.boot(id, Boot::Start).await
    }

    async fn save(&self, id: &str, path: &std::path::Path) -> Result<()> {
        let vm = self.vm(id)?.ok_or_else(|| DriverError::InvalidState {
            id: id.to_owned(),
            state: "stopped".into(),
            action: "save",
            needed: "running",
        })?;
        if map_state(self.state_of(&vm)) != VmStatus::Running {
            return Err(DriverError::InvalidState {
                id: id.to_owned(),
                state: "not running".into(),
                action: "save",
                needed: "running",
            });
        }
        let path = path_str(path)?.to_owned();
        self.vm_call(
            QueueBound(vm.0.clone()),
            "pausing VM",
            STOP_TIMEOUT,
            |vm, h| {
                // SAFETY: on the VM's queue; block retained until called.
                unsafe { vm.pauseWithCompletionHandler(h) }
            },
        )
        .await?;
        let saved = self
            .vm_call(
                QueueBound(vm.0.clone()),
                "saving VM",
                SAVE_TIMEOUT,
                move |vm, h| {
                    let url = NSURL::fileURLWithPath(&NSString::from_str(&path));
                    // SAFETY: on the VM's queue; block retained until called.
                    unsafe { vm.saveMachineStateToURL_completionHandler(&url, h) }
                },
            )
            .await;
        if let Err(e) = saved {
            // A failed save leaves the VM paused; carry on as before.
            let _ = self
                .vm_call(
                    QueueBound(vm.0.clone()),
                    "resuming VM",
                    STOP_TIMEOUT,
                    |vm, h| {
                        // SAFETY: on the VM's queue; block retained until called.
                        unsafe { vm.resumeWithCompletionHandler(h) }
                    },
                )
                .await;
            return Err(e);
        }
        self.vm_call(
            QueueBound(vm.0.clone()),
            "stopping VM",
            STOP_TIMEOUT,
            |vm, h| {
                // SAFETY: on the VM's queue; block retained until called.
                unsafe { vm.stopWithCompletionHandler(h) }
            },
        )
        .await?;
        if let Some(e) = self.lock().get_mut(id) {
            e.network = None;
        }
        debug!(sandbox = id, "VM saved");
        Ok(())
    }

    async fn restore(&self, id: &str, path: &std::path::Path) -> Result<()> {
        self.boot(id, Boot::Restore(path.to_owned())).await
    }

    async fn stop(&self, id: &str, mode: StopMode) -> Result<()> {
        let Some(vm) = self.vm(id)? else {
            return Ok(());
        };
        if map_state(self.state_of(&vm)) == VmStatus::Stopped {
            return Ok(());
        }
        match mode {
            StopMode::Request => {
                let mut result = Ok(());
                let vm = QueueBound(vm.0.clone());
                self.queue.exec_sync(|| {
                    let vm = vm;
                    // SAFETY: on the VM's queue.
                    result = unsafe { vm.0.requestStopWithError() }.map_err(|e| {
                        backend(format!("stop request failed: {}", ns_error_text(&e)))
                    });
                });
                result
            }
            StopMode::Force => {
                let (tx, rx) = oneshot::channel::<Option<String>>();
                self.queue.exec_async(move || {
                    let vm = vm;
                    let reply = once(tx);
                    let handler = RcBlock::new(move |err: *mut NSError| reply(error_ptr_text(err)));
                    // SAFETY: on the VM's queue; block retained until called.
                    unsafe { vm.0.stopWithCompletionHandler(&handler) };
                });
                match recv(rx, STOP_TIMEOUT, "stopping VM").await? {
                    None => Ok(()),
                    Some(msg) => Err(backend(format!("VM failed to stop: {msg}"))),
                }
            }
        }
    }

    async fn status(&self, id: &str) -> Result<VmStatus> {
        Ok(match self.vm(id)? {
            None => VmStatus::Stopped,
            Some(vm) => map_state(self.state_of(&vm)),
        })
    }

    async fn delete(&self, id: &str) -> Result<()> {
        let entry = self
            .lock()
            .remove(id)
            .ok_or_else(|| DriverError::NotFound(id.to_owned()))?;
        if let Some(vm) = entry.vm {
            if map_state(self.state_of(&vm)) != VmStatus::Stopped {
                warn!(
                    sandbox = id,
                    "deleting a VM that is not stopped; forcing it off"
                );
                let (tx, rx) = oneshot::channel::<Option<String>>();
                let v = QueueBound(vm.0.clone());
                self.queue.exec_async(move || {
                    let v = v;
                    let reply = once(tx);
                    let handler = RcBlock::new(move |err: *mut NSError| reply(error_ptr_text(err)));
                    // SAFETY: on the VM's queue; block retained until called.
                    unsafe { v.0.stopWithCompletionHandler(&handler) };
                });
                let _ = recv(rx, STOP_TIMEOUT, "stopping VM").await;
            }
            self.release_on_queue(vm);
        }
        Ok(())
    }

    async fn connect(&self, id: &str, port: u32) -> Result<BoxConn> {
        let vm = self.vm(id)?.ok_or_else(|| DriverError::InvalidState {
            id: id.to_owned(),
            state: "stopped".into(),
            action: "connect",
            needed: "running",
        })?;
        let (tx, rx) = oneshot::channel::<Result<OwnedFd>>();
        self.queue.exec_async(move || {
            let vm = vm;
            let reply = once(tx);
            // SAFETY: on the VM's queue. Our configuration attaches exactly
            // one socket device, a VZVirtioSocketDeviceConfiguration, so the
            // runtime device is a VZVirtioSocketDevice.
            let device = unsafe {
                let devices = vm.0.socketDevices();
                match devices.firstObject() {
                    Some(d) => Retained::cast_unchecked::<VZVirtioSocketDevice>(d),
                    None => return reply(Err(backend("VM has no vsock device"))),
                }
            };
            let handler = RcBlock::new(
                move |conn: *mut VZVirtioSocketConnection, err: *mut NSError| {
                    if let Some(msg) = error_ptr_text(err) {
                        return reply(Err(backend(format!("vsock connect to port {port}: {msg}"))));
                    }
                    // SAFETY: on success the framework passes a valid connection
                    // that lives for the duration of this block.
                    let Some(conn) = (unsafe { conn.as_ref() }) else {
                        return reply(Err(backend("vsock connect returned no connection")));
                    };
                    // The connection closes its own descriptor when released,
                    // so keep a duplicate that we own.
                    // SAFETY: fileDescriptor is valid while `conn` is alive; dup
                    // returns a new descriptor or -1.
                    let fd = unsafe { libc::dup(conn.fileDescriptor()) };
                    if fd < 0 {
                        return reply(Err(DriverError::Io(std::io::Error::last_os_error())));
                    }
                    // SAFETY: `fd` is a freshly duplicated descriptor nobody else owns.
                    reply(Ok(unsafe { OwnedFd::from_raw_fd(fd) }));
                },
            );
            // SAFETY: on the VM's queue; block retained until called.
            unsafe { device.connectToPort_completionHandler(port, &handler) };
        });
        let fd = recv(rx, CONNECT_TIMEOUT, "vsock connect").await??;
        let std_stream = std::os::unix::net::UnixStream::from(fd);
        std_stream.set_nonblocking(true)?;
        let stream = tokio::net::UnixStream::from_std(std_stream)?;
        Ok(Box::new(stream))
    }

    async fn take_network(&self, id: &str) -> Result<OwnedFd> {
        let mut vms = self.lock();
        let e = vms
            .get_mut(id)
            .ok_or_else(|| DriverError::NotFound(id.to_owned()))?;
        e.network
            .take()
            .ok_or_else(|| sbx_driver::no_network(id, e.spec.network))
    }
}

impl Drop for VzDriver {
    fn drop(&mut self) {
        // Release every VM object on the queue it belongs to.
        let entries: Vec<Entry> = self.lock().drain().map(|(_, e)| e).collect();
        for e in entries {
            if let Some(vm) = e.vm {
                self.queue.exec_sync(move || drop(vm));
            }
        }
    }
}
