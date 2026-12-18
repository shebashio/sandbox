//! The `cloud-hypervisor` command line for a [`VmSpec`].

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use sbx_driver::VmSpec;

/// Where one boot's sockets live (a private directory per VM).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub dir: PathBuf,
}

impl Layout {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }
    /// Cloud Hypervisor's REST API.
    pub fn api(&self) -> PathBuf {
        self.dir.join("api.sock")
    }
    /// Host side of the hybrid vsock device.
    pub fn vsock(&self) -> PathBuf {
        self.dir.join("vsock.sock")
    }
    /// The virtio console, served by Cloud Hypervisor.
    pub fn console(&self) -> PathBuf {
        self.dir.join("console.sock")
    }
    /// The vhost-user-net backend's socket.
    pub fn net(&self) -> PathBuf {
        self.dir.join("net.sock")
    }
    /// The `virtiofsd` socket for share number `i`.
    pub fn fs(&self, i: usize) -> PathBuf {
        self.dir.join(format!("fs{i}.sock"))
    }
}

/// Guest CID of every VM: each has its own vsock device and socket, so they
/// need not differ.
pub const GUEST_CID: u32 = 3;

/// A MAC address derived from the sandbox id, stable across boots and
/// locally administered (so it can never be a real vendor's).
pub fn mac_for(id: &str) -> String {
    // FNV-1a: stable across builds and platforms, unlike std's hasher.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in id.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let b = h.to_be_bytes();
    format!("52:54:{:02x}:{:02x}:{:02x}:{:02x}", b[0], b[1], b[2], b[3])
}

fn kv(path: &Path) -> String {
    // Cloud Hypervisor splits its options on `,`; sbxd's paths never hold
    // one (checked by [`check_paths`]).
    path.display().to_string()
}

/// Refuses paths that Cloud Hypervisor's option syntax cannot carry.
pub fn check_paths(spec: &VmSpec, layout: &Layout) -> Result<(), String> {
    let mut paths: Vec<&Path> = vec![&spec.kernel, &layout.dir];
    paths.extend(spec.disks.iter().map(|d| d.path.as_path()));
    for p in paths {
        let s = p.to_string_lossy();
        if s.contains(',') || s.contains('=') || s.contains('\n') {
            return Err(format!(
                "{} cannot be given to cloud-hypervisor (it has ',', '=' or a newline)",
                p.display()
            ));
        }
    }
    Ok(())
}

/// What else the command line needs beyond the spec.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extra {
    /// Restore from this snapshot directory instead of booting.
    pub restore: Option<PathBuf>,
    /// A directory the VMM may write a snapshot into (`vm.snapshot`). It
    /// is fixed at start, since Landlock rules cannot be added later.
    pub save_to: Option<PathBuf>,
    /// Confine the VMM with Landlock (the kernel has
    /// [`crate::confine::VMM_ABI`]).
    pub landlock: bool,
}

/// The full argument list (without the program name).
pub fn ch_args(spec: &VmSpec, layout: &Layout, extra: &Extra) -> Vec<OsString> {
    let mut a: Vec<String> = Vec::new();
    let mut push = |k: &str, v: String| {
        a.push(k.to_owned());
        a.push(v);
    };
    push("--api-socket", format!("path={}", kv(&layout.api())));
    if let Some(snapshot) = &extra.restore {
        push(
            "--restore",
            format!(
                "source_url=file://{},console_socket={}",
                kv(snapshot),
                kv(&layout.console())
            ),
        );
    } else {
        push("--kernel", kv(&spec.kernel));
        push("--cmdline", spec.cmdline.clone());
        push("--cpus", format!("boot={}", spec.cpus.max(1)));
        // Shared memory: the vhost-user devices (net, virtio-fs) map it.
        push(
            "--memory",
            format!("size={}M,shared=on", spec.memory_mib.max(64)),
        );
        for d in &spec.disks {
            push(
                "--disk",
                format!(
                    "path={},readonly={},image_type=raw",
                    kv(&d.path),
                    if d.read_only { "on" } else { "off" }
                ),
            );
        }
        push("--console", format!("socket={}", kv(&layout.console())));
        push("--serial", "off".into());
        push(
            "--vsock",
            format!("cid={GUEST_CID},socket={}", kv(&layout.vsock())),
        );
        push("--rng", "src=/dev/urandom".into());
        push("--balloon", "size=0,free_page_reporting=on".into());
        if spec.network {
            push(
                "--net",
                format!(
                    "vhost_user=true,socket={},mac={},num_queues=2,queue_size=256",
                    kv(&layout.net()),
                    mac_for(&spec.id)
                ),
            );
        }
        for (i, s) in spec.shares.iter().enumerate() {
            push(
                "--fs",
                format!("tag={},socket={}", s.tag, kv(&layout.fs(i))),
            );
        }
    }
    // Landlock: the VMM may touch only this VM's files. A restored VM
    // takes its rules from the snapshot's config (the same paths: the run
    // directory, the disks, the save directory it is restored from), and
    // Cloud Hypervisor refuses `--landlock-rules` beside `--restore`.
    if extra.landlock && extra.restore.is_none() {
        a.push("--landlock".into());
        let mut rules: Vec<(PathBuf, &str)> =
            vec![(layout.dir.clone(), "rw"), (spec.kernel.clone(), "r")];
        for d in &spec.disks {
            rules.push((d.path.clone(), if d.read_only { "r" } else { "rw" }));
        }
        if let Some(dir) = &extra.save_to {
            rules.push((dir.clone(), "rw"));
        }
        rules.push(("/dev/urandom".into(), "r"));
        for (p, access) in rules {
            a.push("--landlock-rules".into());
            a.push(format!("path={},access={access}", kv(&p)));
        }
    }
    a.into_iter().map(OsString::from).collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use sbx_driver::{Disk, Share};

    use super::*;

    fn spec() -> VmSpec {
        VmSpec {
            id: "abc123".into(),
            cpus: 2,
            memory_mib: 2048,
            kernel: "/g/Image".into(),
            cmdline: "console=hvc0 root=/dev/vda rw".into(),
            disks: vec![Disk::read_write("/s/root.img"), Disk::read_only("/s/b.img")],
            shares: vec![Share {
                tag: "ws0".into(),
                host_path: "/home/a/proj".into(),
                read_only: false,
            }],
            console_log: "/s/console.log".into(),
            network: true,
            machine_id: None,
        }
    }

    fn strings(v: Vec<OsString>) -> Vec<String> {
        v.into_iter().map(|s| s.into_string().unwrap()).collect()
    }

    fn value_of<'a>(args: &'a [String], key: &str) -> Vec<&'a str> {
        args.windows(2)
            .filter(|w| w[0] == key)
            .map(|w| w[1].as_str())
            .collect()
    }

    #[test]
    fn boots_the_spec_with_every_device() {
        let a = strings(ch_args(
            &spec(),
            &Layout::new("/run/sbx/abc123"),
            &Extra {
                landlock: true,
                ..Extra::default()
            },
        ));
        assert_eq!(
            value_of(&a, "--api-socket"),
            ["path=/run/sbx/abc123/api.sock"]
        );
        assert_eq!(value_of(&a, "--kernel"), ["/g/Image"]);
        assert_eq!(value_of(&a, "--cmdline"), ["console=hvc0 root=/dev/vda rw"]);
        assert_eq!(value_of(&a, "--cpus"), ["boot=2"]);
        assert_eq!(value_of(&a, "--memory"), ["size=2048M,shared=on"]);
        assert_eq!(
            value_of(&a, "--disk"),
            [
                "path=/s/root.img,readonly=off,image_type=raw",
                "path=/s/b.img,readonly=on,image_type=raw"
            ]
        );
        assert_eq!(
            value_of(&a, "--console"),
            ["socket=/run/sbx/abc123/console.sock"]
        );
        assert_eq!(value_of(&a, "--serial"), ["off"]);
        assert_eq!(
            value_of(&a, "--vsock"),
            ["cid=3,socket=/run/sbx/abc123/vsock.sock"]
        );
        let net = value_of(&a, "--net");
        assert_eq!(net.len(), 1);
        assert!(net[0].starts_with("vhost_user=true,socket=/run/sbx/abc123/net.sock,mac=52:54:"));
        assert_eq!(
            value_of(&a, "--fs"),
            ["tag=ws0,socket=/run/sbx/abc123/fs0.sock"]
        );
        assert!(a.contains(&"--landlock".to_owned()));
        let rules = value_of(&a, "--landlock-rules");
        assert!(rules.contains(&"path=/run/sbx/abc123,access=rw"));
        assert!(rules.contains(&"path=/g/Image,access=r"));
        assert!(rules.contains(&"path=/s/root.img,access=rw"));
        assert!(rules.contains(&"path=/s/b.img,access=r"));
        // Shares are virtiofsd's business, not the VMM's.
        assert!(!rules.iter().any(|r| r.contains("/home/a/proj")));
    }

    #[test]
    fn no_network_no_net_device() {
        let mut s = spec();
        s.network = false;
        s.shares.clear();
        let a = strings(ch_args(&s, &Layout::new("/r"), &Extra::default()));
        assert!(value_of(&a, "--net").is_empty());
        assert!(value_of(&a, "--fs").is_empty());
    }

    #[test]
    fn restore_takes_the_snapshot_and_no_boot_options() {
        let extra = Extra {
            restore: Some("/s/vm.state".into()),
            landlock: true,
            ..Extra::default()
        };
        let a = strings(ch_args(&spec(), &Layout::new("/r"), &extra));
        assert_eq!(
            value_of(&a, "--restore"),
            ["source_url=file:///s/vm.state,console_socket=/r/console.sock"]
        );
        assert!(value_of(&a, "--kernel").is_empty());
        assert!(value_of(&a, "--disk").is_empty());
        // Landlock comes back from the snapshot's own config.
        assert!(!a.iter().any(|x| x.starts_with("--landlock")));
    }

    #[test]
    fn the_save_directory_is_writable() {
        let extra = Extra {
            save_to: Some("/h/vmm-saves/abc".into()),
            landlock: true,
            ..Extra::default()
        };
        let a = strings(ch_args(&spec(), &Layout::new("/r"), &extra));
        let rules = value_of(&a, "--landlock-rules");
        assert!(rules.contains(&"path=/h/vmm-saves/abc,access=rw"));
        let a = strings(ch_args(
            &spec(),
            &Layout::new("/r"),
            &Extra {
                landlock: true,
                ..Extra::default()
            },
        ));
        assert!(
            !value_of(&a, "--landlock-rules")
                .iter()
                .any(|r| r.contains("vmm-saves"))
        );
    }

    #[test]
    fn mac_is_stable_and_locally_administered() {
        assert_eq!(mac_for("abc123"), mac_for("abc123"));
        assert_ne!(mac_for("abc123"), mac_for("abc124"));
        assert!(mac_for("x").starts_with("52:54:"));
        assert_eq!(mac_for("x").len(), 17);
    }

    #[test]
    fn paths_with_option_separators_are_refused() {
        let mut s = spec();
        s.disks[0].path = "/s/a,b.img".into();
        assert!(check_paths(&s, &Layout::new("/r")).is_err());
        assert!(check_paths(&spec(), &Layout::new("/r")).is_ok());
    }

    #[test]
    fn without_landlock_for_the_vmm_there_are_no_rules() {
        // A kernel before Landlock ABI 3: Cloud Hypervisor would refuse
        // to start with `--landlock`, so it runs under seccomp alone.
        let extra = Extra {
            save_to: Some("/h/vmm-saves/abc".into()),
            ..Extra::default()
        };
        let a = strings(ch_args(&spec(), &Layout::new("/r"), &extra));
        assert!(!a.iter().any(|x| x.starts_with("--landlock")));
        assert_eq!(value_of(&a, "--kernel"), ["/g/Image"]);
    }
}
