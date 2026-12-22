# Linux

`sbx` on Linux runs each sandbox as a KVM microVM: `sbxd` starts one
[Cloud Hypervisor](https://github.com/cloud-hypervisor/cloud-hypervisor)
process per VM and one [virtiofsd](https://gitlab.com/virtio-fs/virtiofsd)
per shared folder. Both are bundled, pinned and checksummed
(`packaging/linux/versions.env`); you do not install them yourself.

## Kubernetes access

Use the same `sbx` command to [select a cluster](../crates/sbx/README.md)
or list configured targets with `sbx --local ls --all`. Cluster-only clients
can run without local KVM or a local daemon. For OAuth, check that
`/usr/bin/secret-tool` is installed and the user's Secret Service keyring is
unlocked before signing in. SBX never stores the token in a plaintext file.
Local cluster profiles use their configured SSH identities instead.

## Supported hosts

| Distribution | Versions | Package |
|---|---|---|
| Ubuntu | 24.04 and later; 22.04 with the HWE kernel (6.8) | `.deb` |
| Debian | 13; 12 with the bookworm-backports kernel | `.deb` |
| Fedora | 41 and later | `.rpm` |
| RHEL, Rocky Linux, AlmaLinux | 10; 9 only if its kernel passes `sbx doctor`'s `kvm` check (not yet tested) | `.rpm` |

On x86_64 and arm64 (aarch64). Other distributions with glibc 2.34 or newer,
systemd and a new enough kernel (below) can use the tarball.

## Requirements

- **KVM.** `/dev/kvm` must exist: virtualization enabled in the firmware
  (Intel VT-x or AMD-V; on arm64, a kernel booted at EL2).
- **Linux 6.8 or later.** Cloud Hypervisor maps guest memory with
  `KVM_SET_USER_MEMORY_REGION2` and will not start a VM without it
  (`KVM_CAP_USER_MEMORY2`, new in 6.8). On Debian 12 install the backports
  kernel (`sudo apt install -t bookworm-backports linux-image-amd64`, or
  `-arm64`, then reboot); on Ubuntu 22.04 the HWE kernel
  (`sudo apt install linux-generic-hwe-22.04`). `sbx doctor` asks KVM itself,
  so a distribution kernel that backports it passes too.
- **Access to `/dev/kvm`** for the user who runs `sbxd`:

  | Distribution | `/dev/kvm` | What to do |
  |---|---|---|
  | Ubuntu, Debian | `root:kvm 0660` | `sudo usermod -aG kvm $USER`, then log out and back in |
  | Fedora | usually `0666` (udev rule) | nothing, normally |
  | RHEL, Rocky, Alma | `root:kvm 0660` | `sudo usermod -aG kvm $USER`, then log out and back in |

  Check with `ls -l /dev/kvm` and `id`. The packages and `install.sh` print
  this hint when the access is missing; they never change groups themselves.
- **Cloud VMs** need nested virtualization: on AWS a metal instance (or a
  type that supports nested virtualization), on GCP
  `--enable-nested-virtualization`, on Azure a size that supports it (Dv3,
  Ev3 and later). Without it there is no `/dev/kvm`.
- **systemd**, for the per-user `sbxd` service.

## Install

Download the file for your architecture from the
[releases page](https://github.com/shebashio/sandbox/releases), and check it
against `SHA256SUMS-linux-<arch>` (and, if you like, its provenance with
`gh attestation verify <file> --repo shebashio/sandbox`).

The package is called `shebash-sbx` (Docker's sandbox CLI is also `sbx`);
the commands are `sbx`, `sbxd` and `git-remote-sbx`.

### Ubuntu and Debian

```bash
sudo apt install ./shebash-sbx_<version>-1_amd64.deb     # or _arm64.deb
```

### Fedora, RHEL, Rocky, Alma

```bash
sudo dnf install ./shebash-sbx-<version>-1.x86_64.rpm    # or .aarch64.rpm
```

Both install:

| Path | What |
|---|---|
| `/usr/bin/sbx`, `/usr/bin/sbxd`, `/usr/bin/git-remote-sbx` | the commands |
| `/usr/libexec/sbx/cloud-hypervisor`, `/usr/libexec/sbx/virtiofsd` | the bundled VMM helpers |
| `/usr/share/sbx/guest/` | guest kernel (`vmlinux` on x86_64, `Image` on arm64), `kernel.config`, `builder.img`, `sbx-init` |
| `/usr/lib/systemd/user/sbxd.service` | the per-user service |
| `/usr/share/doc/sbx/third-party/` | Cloud Hypervisor and virtiofsd licences |

### Tarball (any distribution, no root needed)

```bash
tar xzf sbx-<version>-linux-x86_64.tar.gz                # or -aarch64
cd sbx-<version>-linux-x86_64
./install.sh                                             # into ~/.local
```

`install.sh` copies the same tree into `PREFIX` (default `~/.local`) and
writes the service, with `ExecStart` pointing at `PREFIX/bin/sbxd`, to
`~/.config/systemd/user/sbxd.service`. It checks `/dev/kvm` and AppArmor and
tells you what is left to do; it never uses `sudo` itself. For a system-wide
install, `PREFIX=/usr/local sudo -E ./install.sh`. Make sure `PREFIX/bin` is on
your `PATH`.

## Start sbxd

`sbxd` is a per-user service: each user who runs sandboxes starts their own.

```bash
systemctl --user enable --now sbxd
sbx doctor
```

`sbx doctor` checks the host and the daemon. `journalctl --user -u sbxd`
shows the daemon's log. `sbx daemon install` writes and starts the same user
service, if you prefer it to `systemctl`.

`sbx stop` saves a running sandbox's VM and `sbx start` resumes it where it
was, processes and all, in well under a second. That needs a virtiofsd that
can hand its state over (one with `--migration-mode`, as the bundled one
has). With an older one the sandbox boots afresh, and `sbx doctor` says so.

A user service stops when you log out. On a headless host or a server you
reach over SSH, keep it running:

```bash
sudo loginctl enable-linger $USER
```

## Where things live

| What | Where |
|---|---|
| Sandboxes, templates, disks, audit log | `~/.local/share/sbx` |
| A stopped sandbox's saved VM (memory and device state) | `~/.local/share/sbx/sandboxes/<id>/vm.state` |
| Daemon log | the journal: `journalctl --user -u sbxd` |

`SBX_CH` and
`SBX_VIRTIOFSD` point `sbxd` at other `cloud-hypervisor` and `virtiofsd`
binaries; by default it uses the ones in `../libexec/sbx/` next to its own
binary.

## AppArmor and SELinux

**Ubuntu 24.04** (and 23.10 and later) lets a program create user namespaces
only if an AppArmor profile allows it. `virtiofsd` sandboxes itself in one.
The `.deb` installs `/etc/apparmor.d/shebash-sbx-virtiofsd`, which gives
`/usr/libexec/sbx/virtiofsd` exactly that (`userns`) and leaves it otherwise
unconfined, and loads it. It does so only where AppArmor 4 is installed
(Ubuntu 24.04, Debian 13): older parsers cannot read the `userns` rule, and
those releases do not restrict user namespaces anyway. Local additions go in
`/etc/apparmor.d/local/shebash-sbx-virtiofsd`.

With the tarball, `install.sh` prints the two commands that install the same
profile for `PREFIX/libexec/sbx/virtiofsd` when the restriction is on
(`sysctl kernel.apparmor_restrict_unprivileged_userns` is `1`).

**Landlock.** `cloud-hypervisor` confines itself to its own sandbox's files
with Landlock, which needs Landlock ABI 3 (Linux 6.2). A kernel that has
Cloud Hypervisor's KVM requirement but an older Landlock (a distribution
backport) runs it under its seccomp filter alone, and `virtiofsd` keeps the
Landlock the kernel has; `sbx doctor` says which applies.

**SELinux** (Fedora, RHEL) in enforcing mode should need no change: `sbxd`,
`cloud-hypervisor` and `virtiofsd` run as your user in the unconfined user
domain, like other programs you start. If a denial shows up in
`sudo ausearch -m avc -ts recent`, report it with that output.

## Uninstall

```bash
systemctl --user disable --now sbxd      # each user who enabled it
sudo apt remove shebash-sbx              # Ubuntu, Debian
sudo dnf remove shebash-sbx              # Fedora, RHEL
```

Removing the `.deb` unloads and removes the AppArmor profile. For a tarball
install (default `PREFIX=~/.local`):

```bash
systemctl --user disable --now sbxd
rm -f ~/.config/systemd/user/sbxd.service
rm -f ~/.local/bin/sbx ~/.local/bin/sbxd ~/.local/bin/git-remote-sbx
rm -f ~/.local/lib/systemd/user/sbxd.service
rm -rf ~/.local/libexec/sbx ~/.local/share/sbx/guest ~/.local/share/sbx/apparmor ~/.local/share/doc/sbx
```

Your sandboxes stay in `~/.local/share/sbx` until you delete it.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `/dev/kvm does not exist` | Virtualization is off in the firmware, the `kvm_intel`/`kvm_amd` module is not loaded (`lsmod \| grep kvm`), or this is a cloud VM without nested virtualization. |
| `Permission denied` on `/dev/kvm` | You are not in its group: `sudo usermod -aG kvm $USER`, then log out and back in (a new SSH session is enough; `newgrp kvm` works for one shell). |
| `sbx` says it cannot reach sbxd | `systemctl --user status sbxd`; `journalctl --user -u sbxd -e`. Over SSH without a login session, `systemctl --user` needs `loginctl enable-linger`. |
| Shared folders fail on Ubuntu 24.04 (`virtiofsd` cannot create a namespace) | The AppArmor profile is not loaded: `sudo aa-status \| grep shebash`; reinstall the `.deb`, or for the tarball run the commands `install.sh` printed. |
| `sbxd` dies when you log out | Enable lingering: `sudo loginctl enable-linger $USER`. |
| `install.sh: this tarball is for x86_64` | You downloaded the other architecture: `uname -m` says which one you need. |

## Building the packages

On Linux (Ubuntu 22.04, so the binaries run on glibc 2.34 and later):

```bash
sudo apt install build-essential pkg-config libseccomp-dev libcap-ng-dev
cargo install --locked cargo-deb --version 3.8.0
cargo install --locked cargo-generate-rpm --version 0.21.1
make guest            # or put the guest for this arch in target/guest
make linux-packages   # target/dist: tarball, .deb, .rpm, the server .deb and .rpm, SHA256SUMS-linux-<arch>
```

`make linux-packages` (`scripts/package-linux.sh`) runs only on Linux and
builds for the host's architecture. It fetches the helpers with
`scripts/fetch-vmm.sh`: Cloud Hypervisor's static release binary, checked
against its pinned sha256, and virtiofsd built from source at its pinned tag
and commit. The release workflow builds both architectures on native
runners, attests every file and adds them to the draft release.
