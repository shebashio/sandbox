# SHE BASH Sandbox — Design

Status: **Draft for review** · Owner: Austin · Date: 2026-12-15 · Tracking: digin

## 1. What it is

SHE BASH Sandbox runs AI coding agents (Claude Code, Codex, Gemini CLI, Copilot,
custom agents) **unsupervised but contained**. Each sandbox is a **microVM** with
its own kernel, its own private Docker Engine, a project workspace, and a
deny-by-default network. The agent can do anything inside the VM; nothing it
does reaches the host, the LAN, or credentials it was never meant to hold.

One CLI, one API, three places to run:

| Backend | Where | VMM | Phase |
|---|---|---|---|
| `vz` | macOS (Apple Silicon) | Apple Virtualization.framework | **v1** |
| `kvm` | Linux host / bare metal / nested-virt VM | Cloud Hypervisor (Rust) | **built** (LAB-28, §4.3) |
| `cloud` | SHE BASH hosted (EKS commercial, GovCloud) | Kata Containers + Firecracker, RuntimeClass | v2 |
| `hyperv` | Windows | Hyper-V / WHP | later |

Inspired by the *model* of Docker Sandboxes (microVM per sandbox, private
engine, workspace sharing, egress policy, credential proxy). **No Docker
Sandboxes code, binaries, name or branding is used** — it is proprietary
("All rights reserved"). Everything here is built on permissively licensed parts
(§12) so the product can be sold and self-hosted.

## 2. Goals / non-goals

**Goals**
- Hardware-virtualized boundary per sandbox (not a shared-kernel container).
- Same CLI and API whether the sandbox is local or hosted (`sbx context use`).
- Workspace appears inside the VM **at the same absolute path** as on the host.
- Secrets never enter the guest: injected on the wire by the host gateway.
- Deny-by-default egress with a readable policy file and a full connection log.
- Agent can `docker build` / `docker run` inside its own engine — no host socket.
- Sub-2s warm start on macOS (APFS clone + VM state restore).
- One codebase usable by internal agents, commercial customers and gov
  (FIPS build, audit trail mapped to NIST 800-53 AU/SC/AC controls).

**Non-goals (v1)**
- GPU passthrough. Windows host. Multi-node local clusters.
- A GUI. (CLI + API first; a dashboard rides on the API later.)
- Replacing CI runners. (Possible later; not the v1 product.)

## 3. Language: Rust

Everything we write is **Rust** (2024 edition, stable toolchain pinned in
`rust-toolchain.toml`).

- The product *is* a security boundary. Memory safety in the daemon, the guest
  init and the packet path matters more than anywhere else we ship code; C or
  Zig would put the gateway's parser and TLS path back in memory-unsafe code.
- The ecosystem around microVMs is already Rust: Firecracker, Cloud Hypervisor,
  the rust-vmm crates, Kata's agent and `runtime-rs`, libkrun.
- One static binary per component, no runtime, small guest footprint.
- `unsafe` is allowed only in the FFI layers (`objc2` Virtualization.framework
  calls, vsock/ioctl) and each block carries a `// SAFETY:` comment.
  `#![forbid(unsafe_code)]` everywhere else.

## 4. Architecture

```mermaid
flowchart TD
  subgraph Host["Host (macOS v1)"]
    CLI["sbx CLI"] -->|gRPC over unix socket| D["sbxd daemon"]
    D --> DRV["Driver: vz | kvm"]
    D --> IMG["Template store<br/>OCI → disk, content-addressed"]
    D --> NET["Gateway<br/>userspace TCP/IP + policy + cred swap"]
    D --> AUD["Audit log<br/>hash-chained JSON + OTel"]
    KC[("Keychain / secret store")] --> NET
  end
  subgraph VM["microVM (one per sandbox)"]
    AG["sbx-init (PID 1)"]
    AG --> PTY["agent process<br/>claude / codex / …"]
    AG --> DK["private dockerd"]
    WS["/Users/me/proj<br/>virtio-fs"]
  end
  DRV -->|boot, virtio| VM
  AG <-->|vsock: control, exec, PTY| D
  VM <-->|virtio-net frames → gateway only| NET
  NET -->|allowlisted egress| INET(("Internet"))
  CLI -.->|HTTPS + OIDC| CP["Hosted control plane"]
  CP --> K8S["EKS: Kata/Firecracker pods"]
```

### 4.1 Cargo workspace

| Crate | Kind | Role |
|---|---|---|
| `sbx` | bin | CLI (`clap`). Talks to a *context*: local `sbxd` socket or a hosted API URL. |
| `sbxd` | bin | Per-host daemon (`tokio`). Owns VMs, templates, gateway, audit. launchd (macOS) / systemd (Linux). Runs as the user, never root. |
| `sbx-init` | bin, static musl | PID 1 in the guest: mounts, workspace, reaping, dockerd supervision, clock sync; serves the control channel over vsock (exec, PTY attach/resize, signals, file ops, health). |
| `sbx-proto` | lib | Protobuf API (`prost` + `tonic`): one definition for the local socket, the hosted API and the guest channel. |
| `sbx-driver` | lib | The `Driver` trait and shared VM types. |
| `driver-vz` | lib, macOS | Virtualization.framework via `objc2-virtualization`. |
| `driver-kvm` | lib, Linux | Cloud Hypervisor as a child process (its REST API on a unix socket), virtiofsd per share, an in-process vhost-user-net backend (§4.3). |
| `sbx-image` | lib | OCI pull, verify (cosign), convert to disk, CoW clone. |
| `sbx-gateway` | lib + bin | Userspace network stack (`smoltcp`), DNS, policy, TLS credential swap (`rustls`), connection log. Library inside `sbxd`; standalone bin for hosted. |
| `sbx-policy` | lib | Policy file parse/merge/evaluate. No I/O, fuzzed. |
| `sbx-audit` | lib | Event schema, hash chain, sinks (file, OTel). |
| `sbx-web` | lib | Browser UI server (`axum`): JSON over HTTP for the unary calls (proto3 JSON via `pbjson`), Server-Sent Events for streams, a WebSocket terminal bridged to `Exec`, and the Vue app from `web/` embedded at build time. `Authenticator` and `Backend` traits keep one server for `sbx web` (local token, one socket) and `sbx-api` (Cloudflare Access, a socket per tenant). |
| `sbx-api` | bin | Hosted control plane: verifies Cloudflare Access sign-ins, maps each email to a tenant (SQLite), routes to that tenant's sbxd socket, enforces quotas and rate limits, meters usage, serves the admin API and `/metrics`, and provisions tenants from the CLI (as root). |

### 4.2 Driver trait

Everything backend-specific sits behind one trait so the CLI, API, templates,
network and audit code are shared:

```rust
#[async_trait::async_trait]
pub trait Driver: Send + Sync {
    fn capabilities(&self) -> Caps; // snapshots, virtio-fs, rosetta, …
    async fn create(&self, spec: &VmSpec) -> Result<VmId>;
    async fn start(&self, id: &VmId) -> Result<()>;
    async fn stop(&self, id: &VmId, mode: StopMode) -> Result<()>;
    async fn save_state(&self, id: &VmId) -> Result<()>; // fast resume
    async fn delete(&self, id: &VmId) -> Result<()>;
    async fn vsock_connect(&self, id: &VmId, port: u32) -> Result<VsockStream>;
    async fn net_frames(&self, id: &VmId) -> Result<FramePipe>; // to gateway
}
```

`VmSpec` = CPUs, memory, kernel, root disk (template clone), state disk, shared
dirs, vsock ports, one network device. The network device is **never** bridged,
NAT'd by the OS, or given a host-routable address: it is a raw frame pipe whose
only other end is our gateway (§7).

**As built (M7): fast resume.** The trait has `save(id, path)` and
`restore(id, path)` (default: unsupported) and `Caps.save_state`. `sbx stop`
asks the guest to `sync` (the `SyncDisks` RPC, so the disks stand on their
own), then the VZ driver pauses the VM, `saveMachineStateToURL`s it to
`sandboxes/<id>/vm.state` (`0600`) and stops it; sbxd records a fingerprint
of the VM (sbxd version, `VmSpec`, kernel size and mtime) beside it. `sbx
start` restores and resumes only when the fingerprint matches, and deletes the
state file whatever happens: a saved state is used once, since the disks move
on as soon as the VM runs. A failed or skipped restore cold-boots from the
disks (`sandbox.resume_skipped` says why). Restoring needs the same platform,
so each sandbox keeps a `VZGenericMachineIdentifier` (`machine-id`) and a MAC
derived from its id. `stop --force` saves nothing. Virtualization encrypts the
state with a Secure Enclave key that works only while the user's session is
unlocked, so a start while the screen is locked boots instead. The gateway
starts fresh on resume: fake-IP DNS answers are reissued, open TCP
connections through the gateway are reset.

### 4.3 The Linux driver (`kvm`, as built: LAB-28)

Cloud Hypervisor, not Firecracker: Firecracker has no virtio-fs, and the
workspace is a virtio-fs share (§6). Each VM is its own processes, started
by sbxd as the user (never root) in their own process group, with every
socket in a private run directory (`$XDG_RUNTIME_DIR/sbx-<hash>/<id>`, short
because unix socket paths are limited to 107 bytes):

| `VmSpec` | Cloud Hypervisor |
|---|---|
| kernel | `--kernel` (arm64 `Image`, x86_64 `vmlinux`) |
| disks | `--disk path=…,image_type=raw[,readonly=on]`, in order (`/dev/vda…`) |
| console log | `--console socket=`; sbxd copies it to the log with `O_APPEND`, so truncating the log stays safe. `--serial off` |
| vsock | hybrid vsock (`--vsock cid=3,socket=`): dial the socket, send `CONNECT <port>\n`, read `OK …\n`, hand back the stream |
| shares | one `virtiofsd` per share, `--fs tag=,socket=`; `--memory shared=on` so vhost-user devices can map guest memory |
| network | `--net vhost_user=true` on a **vhost-user-net backend inside sbxd** (`driver_kvm::net`, rust-vmm crates) that moves each frame between the virtqueues and the VM end of `frame_socketpair()`. No tap, bridge, `CAP_NET_ADMIN` or user namespace: the gateway contract is the same raw frame pipe as on macOS |
| save / restore | pause, `vm.snapshot`, shut down / `--restore source_url=` (below) |

**Confinement.** Cloud Hypervisor runs with its default seccomp filter and
`--landlock`: it may open only its run directory, the kernel, its disks, its
save directory and `/dev/urandom`. Cloud Hypervisor treats every filesystem
access up to Landlock ABI 3 (`Truncate`, Linux 6.2) as a hard requirement, so
on a kernel without it sbxd leaves `--landlock` off and the VMM runs under
seccomp alone; `sbx doctor` says which. The host needs Linux 6.8 or later all
the same: Cloud Hypervisor (v55) requires `KVM_CAP_USER_MEMORY2`, and sbxd
asks KVM for it (doctor, and before each boot) rather than trusting the
version, since distribution kernels backport. virtiofsd runs `--sandbox=namespace` where
unprivileged user namespaces work; where they do not (Ubuntu 24.04 restricts
them through AppArmor unless a profile allows it), sbxd re-executes itself as
a Landlock launcher (`sbxd __sbx-landlock`) that limits virtiofsd to the
share (read-only for `:ro` shares) and its socket, then runs it with
`--sandbox=none`. Namespaces and Landlock cannot be combined (pivot_root and
mount are refused under Landlock). virtiofsd always runs with
`--inode-file-handles=never`: handles need `CAP_DAC_READ_SEARCH`, and looking
them up opens the filesystem's mount point, outside the Landlock rules.

**Lifecycle.** A boot waits until `vm.info` says `Running`, failing at once if
Cloud Hypervisor or a virtiofsd exits. `stop` asks the guest to power off (an
ACPI power button with `StopMode::Request`), then `vmm.shutdown`, and kills
after 10 s. When the guest powers itself off, the next `status` reaps
virtiofsd and removes the run directory. A new sbxd kills helpers an old one
left (found by their command lines naming its run directory) and clears it.
The REST client reads each answer to its `Content-Length`: Cloud Hypervisor
keeps the connection open whatever `Connection: close` says.

**Fast resume.** `Caps.save_state` is on only when the virtiofsd found can
hand its state over (`--migration-mode`; the packaged 1.15 can, distro 1.10
cannot): without that a restored guest's open files and cached lookups in the
workspace are dead (`EBADF`). `save` pauses the VM, has it write a snapshot
into `<SBX_HOME>/vmm-saves/<id>/snapshot` (the one place Landlock lets it
write, fixed when it started), shuts it down and renames the directory to
`sandboxes/<id>/vm.state`; so a saved VM is a file (vz) or a directory (kvm),
and sbxd and checkpoints handle both. `restore` renames it back into the save
directory (the restored VMM takes its Landlock rules from the snapshot, and
they do not cover the sandbox's directory) and starts Cloud Hypervisor with
`--restore`. virtiofsd runs `--migration-mode=find-paths
--migration-on-error=guest-error`: open files are found again by path, and a
file deleted on the host meanwhile fails for the guest alone. On restore
Cloud Hypervisor sets each queue's base to the guest's *available* index; the
network backend completes every buffer as soon as it takes one, so it puts
each queue back on the guest's used index (`net::resync`), or the receive
queue would see no buffers ever. A saved VM that the current driver cannot
restore is deleted before the boot, which changes the disks under it. Measured
on nested KVM (arm64): save 0.2–0.4 s, resume about 120 ms, 2 GiB guest
written sparse (about 80 MB).

**Doctor.** `sbx doctor` checks `/dev/kvm` (with the `usermod -aG kvm` fix),
both helpers and their versions, whether resume is available, Landlock and
the architecture.

## 5. Guest image and templates

- **Kernel**: upstream LTS, minimal virtio-only config (arm64 first, x86_64 for
  Linux hosts). We publish the config and a source offer (GPL-2.0).
  *As built (LAB-27):* `guest/kernel/sbx.config` holds the common options and
  `sbx-arm64.config` / `sbx-x86_64.config` the per-arch ones, applied
  together on `allnoconfig`. arm64 is gcc-built `Image` for
  Virtualization.framework; x86_64 is the uncompressed ELF `vmlinux` that
  Cloud Hypervisor boots through its PVH entry note (PVH, KVM guest, ACPI,
  PCI MMCONFIG, 8250 serial for early debugging), cross-compiled with
  clang/lld so an arm64 Mac builds it natively. The builder disk is the
  guest-arch wolfi-base with e2fsprogs installed by `apk --root --arch` from
  the build host, so neither arch needs emulation.
- **`sbx-init`** is injected into every root disk at `/.sbx/sbx-init` and booted
  with `init=/.sbx/sbx-init`: a directory of its own, so no image layout
  (merged `/usr`, a symlinked `/sbin`) can redirect it. No systemd in the guest.
- **Templates are OCI images.** `sbxd` pulls and verifies them, then converts
  them to a content-addressed ext4 disk `templates/<digest>.img`. Conversion
  runs **inside a short-lived builder VM** booted from the base template (it has
  `mkfs.ext4` and tar). This keeps GPL filesystem tools off the host and needs
  no host packages; result is cached by digest.
  *As built (M2 slice 2):* the host flattens the layers into one tar in Rust
  (`sbx-image`: OCI whiteouts, `..` refused, entries under a symlink dropped,
  owner names cleared so ids are numeric), injects `sbx-init`, and attaches the
  tar read-only to a builder VM booted from `builder.img` with its root
  read-only. The builder runs `mkfs.ext4`, `sbx-init mount`, busybox `tar -x`,
  `e2fsck`. Disk key = sha256(disk format, image digest, sbx-init digest).
  Wolfi's public `e2fsprogs` has no libarchive, so `mkfs.ext4 -d <tarball>`
  (which would avoid the mount) is not available.
- **Template trust** *(as built, M2 slice 4)*: a policy of rules (repository
  or prefix → OIDC issuer + certificate identity); built-in rule for
  `cgr.dev/chainguard/`, user rules in `$SBX_HOME/trust.json`. An uncovered
  repository is refused before any network access unless sbxd runs with
  `--allow-unverified-templates`. Otherwise the tag is resolved once, and that
  digest must carry a cosign signature (legacy `.sig` tag or Sigstore bundle
  referrer) whose certificate chains to Fulcio with a valid Rekor bundle, whose
  signed payload names that digest, and whose subject and issuer match a rule;
  only then is that digest pulled. Verification uses `sigstore-rs` with the
  public-good trust root over TUF.
- **Per-sandbox root** = copy-on-write clone of the template disk (APFS
  `clonefile` on macOS, reflink on Linux): instant and near-free.
- **State disk** (`/var/lib/docker`, `$HOME`) persists for the sandbox's life so
  caches, tools and agent memory survive `stop`/`start`.
  *As built (M2 slice 3):* one empty 64 GiB sparse ext4 is made once by the
  builder VM and APFS-cloned per sandbox, attached as `/dev/vdb` and named on
  the kernel command line (`sbx.state=`). `sbx-init` mounts it at `/.sbx/state`
  and bind-mounts `root/` → `/root` (seeded from the image on first boot,
  written to a temp dir and renamed so a crash cannot leave it half-seeded) and
  `docker/` → `/var/lib/docker`. A configured state disk that fails to mount
  powers the VM off rather than running without its state.
- Template images are built **from Chainguard/Wolfi** with `apko`/`melange`,
  pinned by digest, scanned with Trivy, SBOM + cosign signature (standard
  `containers`). Official templates: `base`, `claude`, `codex`, `gemini`,
  `copilot`, `polyglot`. Customers can `FROM` a template to make their own.
  *As built (M2 slice 4b):* `templates/base/apko.yaml` + `apko.lock.json`
  (every package version pinned; `make template-lock` re-pins). Pipeline in
  `.github/workflows/templates.yml` + `scripts/template.sh`: build per arch
  from the lockfile, Trivy gate on High/Critical, push to
  `ghcr.io/shebashio/sandbox/<name>`, check pushed == scanned digests, cosign
  keyless sign, `actions/attest` provenance + per-arch SPDX SBOM, verify
  (`gh attestation verify` with `--signer-workflow`, and sbxd's own verifier),
  then tag `latest`. sbxd's built-in policy trusts `ghcr.io/shebashio/sandbox/`
  signed by that workflow on `main`. Decisions and gaps:
  - Packages come from the public Wolfi repository, not the org's Chainguard
    registry: it needs no pull-token secret in CI, and the base template has
    no FIPS variant to choose (`containers` §1.2 gap, recorded here).
  - The template runs as root inside the guest: it is a VM root filesystem
    booted by `sbx-init`, not a container image, and the microVM is the
    boundary. A non-root agent user arrives with workspace uid mapping (M3).
  - Provenance is SLSA Build Level 2; the build is not in an isolated
    reusable workflow (`sec-provenance` §3).
- Agent CLIs come **from their official sources**, never redistributed
  from a private copy; users bring their own agent licence / API key.
  *As built (M6):* one `agent` image (`templates/agent`: base plus Docker 29,
  containerd, Node.js 26, Python 3.13, gh, ripgrep) behind the built-in
  `claude`, `codex` and `gemini` templates (`crates/sbxd/src/agents.rs`).
  apko cannot run `npm install`, and baking a vendor CLI into our published
  image would redistribute it, so the CLI is installed **on first run**
  instead of at build time: `sbx run <agent>` asks sbxd to start the agent,
  and sbxd runs a small launcher that `npm install --prefix ~/.local`s the
  vendor package (allowing only that package's install script) if the
  command is missing, then execs it with the agent's own approval prompts
  off and the user's arguments after `--`. `~/.local` is on the state disk.
  The agent templates follow `ghcr.io/shebashio/sandbox/agent:latest`
  (resolved and signature-checked per create, digest recorded), as Docker
  Sandboxes' agent templates follow their tags; `base` stays pinned.
  `sbxd --template NAME=REF` adds or redirects names (mirrors, local
  builds) and `--insecure-registry HOST:PORT` allows a plain-HTTP registry.

## 6. Workspace

Modelled on Docker Sandboxes. Two modes:

| Mode | Backend | How |
|---|---|---|
| direct mount (default) | vz, kvm | virtio-fs share of each workspace, mounted at the **same absolute path** in the guest. Live, two-way. |
| `--clone` | any | Git repos only. The host repo is shared read-only at `/run/sandbox/source`; the agent works on a clone in the guest; the host gets a `sandbox-<name>` remote to fetch its branches. |

**As built (direct mount).** `sbx run TEMPLATE [PATH...]`: the first path is
the primary workspace (default: the current folder), mounted read-write at its
own path; it is the default working directory. More paths are
`PATH[:TARGET][:ro]`, mounted at TARGET (default: their own path), read-only
with `:ro`. The CLI canonicalizes host paths; sbxd validates them again.

- **Driver.** One `VZVirtioFileSystemDeviceConfiguration` per workspace, tag
  `ws0` (primary), `ws1`…, each a `VZSingleDirectoryShare` with the share's
  read-only flag. Kernel: `CONFIG_FUSE_FS`, `CONFIG_VIRTIO_FS`.
- **Guest.** After the guest is ready, sbxd calls `PrepareWorkspaces` with the
  host uid/gid and the mounts. sbx-init creates or updates the `agent` user
  (passwordless sudo, home `/home/agent` on the state disk) and mounts each
  tag `nosuid,nodev[,ro]`. It is idempotent, so restarts remount.
- **Agent user.** `sbx exec` / `shell` / `run` run as `agent` unless
  `-u root`. Docker uses uid 1000; we give the agent the **host user's
  uid/gid**, because VZ's virtio-fs has no id mapping: files the agent creates
  are the host user's either way, and this way `ls -l` in the guest agrees.
- **Refused host paths.** Directories only. `/`, `$HOME` and its ancestors,
  credential dirs in home (`.ssh`, `.aws`, `.azure`, `.config`, `.docker`,
  `.gnupg`, `.kube`, `Library`) and anything inside them, and socket dirs
  (`/var/run`, `/run`). Overlapping or nested workspaces are refused.
- **Refused targets.** Must be absolute, normalised, without `:`; never `/`,
  nor in, at or above system paths (`/bin`, `/etc`, `/usr`, `/proc`, `/home/agent`,
  `/.sbx`, `/var/lib/docker`, …), so a mount cannot shadow the guest's own
  files.
- **As built (`--clone`).** The primary must be a repository's main checkout
  (`.git` a directory; worktrees and submodules are refused). Its share
  (`ws0`) is read-only at the VZ level. `PrepareWorkspaces` carries
  `git_clone`: sbx-init mounts `ws0` at `/run/sandbox/source`, runs `git
  clone` as the agent into `/.sbx/state/workspace` (via a scratch directory
  and a rename, so an interrupted clone is redone), and bind-mounts it at the
  workspace's path. The clone's `origin` is the read-only source, so `git
  fetch origin` picks up new host commits. On the host, the CLI adds remote
  `sandbox-<name>` = `sbx::<name>`; git runs `git-remote-sbx`, which offers
  only `connect`, and on `connect git-upload-pack` pipes stdin/stdout to `git
  upload-pack <workspace>` run as the agent over the exec stream (starting the
  sandbox if needed). `connect git-receive-pack` is refused. `sbx rm` removes
  the remote only if it still points at the sandbox.
- **Fixed at creation.** Mounts are part of the sandbox record. `sbx run`
  with no extras resumes it with its own; a different set is refused with a
  hint to `sbx rm` it.

## 7. Network and egress policy

Modelled on Docker Sandboxes' network policy (sbx 0.56). Plan and slices:
`tasks/todo.md` M4.

- The guest has one virtio-net device. Its other end is a frame pipe
  (`VZFileHandleNetworkDeviceAttachment` on macOS; vhost-user-net or a tap in a
  private netns on Linux) into `sbx-gateway`. **No vmnet, no bridge, no OS NAT.**
- The gateway runs a userspace TCP/IP stack (`smoltcp`), is the guest's router
  and DNS server, and opens every upstream connection itself, so every flow
  passes the policy check.

**Policy (as built, slice 1; named policies, LAB-17).** `sbx-policy` is pure
Rust (no I/O); sbxd keeps everything in `$SBX_HOME/policy.json` (0600,
`version` 1, written atomically before a change takes effect) and serves it
over the `Policies` API.

- **Named policies**: built-ins `allow-all` (`**`), `balanced` (the list in
  `crates/sbx-policy/src/presets.rs`: AI APIs, code hosts, language and OS
  package repositories, container registries, certificate status) and
  `deny-all` are generated from the code, never stored, read-only, with rule
  ids `balanced:N`. Custom policies (`create NAME --from P`) are snapshots:
  every rule of P at that moment, stored under `custom` with their own `rN`
  rules; `from` is kept only for display.
- **Assignment**: `default` names the policy new sandboxes get and that
  sandboxes never given one use; `assigned` maps a sandbox id to its policy
  (set at create with `--policy`, swapped with `use`, dropped when the
  sandbox is removed). No policy for a sandbox means **no network**;
  `sbx run` without `--policy` asks for a default on a terminal and refuses
  otherwise. A custom policy cannot be deleted while it is the default or
  assigned.
- **Rules**: `sbx policy allow|deny network [--policy P | --sandbox S]
  RES[,RES]`. Resources: `host`, `*.one-level`, `**.any-depth` (wildcards
  never cover the apex), `host:port`, IPv4/IPv6 CIDR (`[v6]:port`), `**`.
  Case-insensitive; a bare `*` is refused. With neither flag the rule goes
  into the default policy, refused when that is a built-in. A sandbox's own
  rules sit on top of its policy and are removed with it.
- **Migration**: a version-0 file (`preset` plus global and sandbox rules) is
  converted on load and written back. An untouched preset becomes the
  built-in default; otherwise the global rules become custom policy `custom`
  (from the preset), the default. Sandbox rules are unchanged, so every
  verdict is the same before and after.
- **Evaluation**: deny beats allow from any scope; otherwise the first allow
  that matches; otherwise "no matching allow rule (default deny)". The same
  resource cannot be allowed and denied in one scope.
- **Hard denies, under every preset**: 0/8, 10/8, 100.64/10, 127/8,
  169.254/16 (cloud metadata), 172.16/12, 192.0.0/24, 192.168/16, 198.18/15
  (reserved for the gateway's name addresses), multicast, 240/4; `::`, `::1`,
  fc00::/7, fe80::/10, ff00::/8, AWS's fd00:ec2::254; IPv4-mapped and NAT64
  addresses by their IPv4 address; `localhost` and `*.localhost`.
- **DNS** (slice 2) answers only names some allow rule covers and no portless
  deny rule covers; everything else is NXDOMAIN.
- `sbx policy ls [SANDBOX] [--json]`, `check network host[:port]` (port 443
  by default; exits 1 when denied), `rm network --id|--resource`, `init`,
  `reset`.

**Gateway (as built, slice 2).** `crates/sbx-gateway`, one per running
sandbox, started by sbxd after the VM boots and stopped with it.

- **Wire**: the driver makes an `AF_UNIX`/`SOCK_DGRAM` socket pair per boot
  (one Ethernet frame per datagram; send buffer 1 MiB, receive 4 MiB as
  Virtualization.framework asks). The VM end goes to
  `VZFileHandleNetworkDeviceAttachment` on a virtio-net device; sbxd takes the
  host end (`Driver::take_network`). Builder VMs get no device.
- **Guest addressing**: static, from the kernel command line
  (`ip=10.0.2.15::10.0.2.2:255.255.255.0::eth0:off`; `CONFIG_IP_PNP`, no DHCP
  client). sbx-init writes `/etc/resolv.conf` naming only 10.0.2.2 from
  `sbx.dns=`.
- **Frame filter**, before the stack: ARP; IPv4 TCP from 10.0.2.15; UDP to
  10.0.2.2:53. Everything else (IPv6, ICMP, other UDP, IP fragments, spoofed
  sources) is dropped unanswered.
- **Stack**: `smoltcp` with AnyIP and a default route through its own
  10.0.2.2, so every destination terminates at the gateway. Frames go to it
  one at a time, so a new listening socket takes exactly the SYN it was made
  for.
- **DNS**: a small codec of our own (one question, no compression in the
  query). An A query for a name `Policy::resolves` allows gets an address from
  198.18.0.0/15 that stands for that name for this boot (TTL 60 s; the pool
  wraps after 131 070 names); AAAA and other types for it are NOERROR with no
  answer; everything else is NXDOMAIN. `host.docker.internal` is 10.0.2.2.
  Nothing is forwarded.
- **A SYN** is decided before anything is answered: to a pool address, by its
  name (`Policy::check`); to 10.0.2.2, as the host's loopback
  (`Policy::check_host_loopback`: only an allow rule written exactly
  `localhost:PORT`); otherwise by the literal address (an IP or CIDR rule, and
  never a hard-denied one, so an unassigned pool address is refused too).
  Denied: no socket, so the stack answers with RST. Allowed: a listening
  socket with its SYN-ACK paused while the gateway resolves the name on the
  host, checks each address again (`Policy::check_resolved`: hard denies and
  CIDR deny rules) and connects to the first that passes. Only then does the
  guest get its SYN-ACK; if no address passes or connects (30 s overall), it
  gets RST, as from a closed port. Server-first protocols work because
  upstream is connected before the guest's handshake completes.
- **SNI**: for named and literal-address flows (not the host), the first bytes
  the guest sends are held until a TLS ClientHello is read (one record, at
  most 16 KiB). A server name that differs from the connected name must be
  allowed on that port too; a ClientHello that cannot be read is refused.
  Other protocols pass unchanged.
- **Relay**: a Tokio task per connection on a host `TcpStream`, joined to the
  stack by bounded channels (8 × 16 KiB each way) and one `Notify`;
  half-closes are carried both ways. At most 1024 connections per sandbox.
- **Live policy**: the gateway reads a snapshot of sbxd's policy for each DNS
  query and each new connection; open connections are not cut by a change.
- **Events**: the gateway reports one `ConnEvent` (sandbox, time, host,
  port or none for a lookup, SNI, verdict, rule, reason, bytes up/down,
  duration) through an `EventSink` for every refused lookup, every refused
  connection (by the policy, by the resolved address, or by its SNI), every
  allowed connection upstream refused (verdict allowed, reason
  `upstream failed: …`), and every relayed connection when it ends, with its
  byte counts. Each is also logged at info as `gateway.lookup` or
  `gateway.conn`. Allowed lookups are not events (the connection that
  follows is).

Parsers (frame, DNS, SNI) have randomized and mutated-input no-panic tests on
stable Rust. Coverage-guided `cargo-fuzz` targets (`fuzz/`, outside the
workspace, nightly only) cover the frame classifier, the SNI peek, the DNS
resolver under a policy, and `sbx-policy`'s resource parser and `check`. Each
asserts invariants, not only absence of panics; the gateway exposes its
internals to them through a hidden `fuzzing` feature. The first runs found
that a host name ending in a number (`66.7.66.7.`) parsed as a host pattern
but printed as an IP address; names whose last label is all digits are now
refused (RFC 3696 §2). CI fuzzes each target for 30 seconds. `crates/sbx-gateway/tests/gateway.rs` plays the guest with a
second smoltcp stack over a real socket pair.

**Audit (slice 3, as built)**: sbxd's `ConnLog` is the sink. It folds events
into one entry per (sandbox, verdict, host, port, rule, reason) with a count,
first and last seen, the last SNI, and summed bytes and duration; at most
4096 entries, the least recently seen dropped first. Memory only: it starts
empty when sbxd restarts; the audit log below keeps every event durably.
A removed sandbox's entries go with it. API `Policies.Log` returns the blocked
then the allowed entries, most recent first, `limit` each;
`Policies.FollowLog` streams each event as it is recorded (a follower more
than 1024 events behind skips ahead). CLI: `sbx policy log [SANDBOX]
[--limit N] [--json] [-f]`, Docker's BLOCKED/ALLOWED sections and SANDBOX,
HOST, RULE, REASON, LAST SEEN, COUNT columns; a lookup shows as
`host (lookup)`. `-f` is ours.
**Inbound (slice 4, as built)**: as Docker's `sbx run -p` and
`sbx port publish|unpublish|ls`. A spec is
`[[HOST_IP:]HOST_PORT:]SANDBOX_PORT[/PROTOCOL]`; the host address defaults
to 127.0.0.1 and a missing host port is picked by the OS on each start.
Ports are stored with the sandbox (`-p` applies at create and is ignored on
re-attach, as in Docker; `sbx port publish` adds to a stopped or running
sandbox) and kept across stops. While the sandbox runs, sbxd listens on each
and hands every accepted connection to the gateway (`Dialer::forward`),
which opens a TCP connection from 10.0.2.2 to the guest's port over smoltcp
and relays it with the same machinery as egress. Inbound connections are
not egress decisions: no policy check, no `sbx policy log` entry. Publishing
on a running sandbox binds all the new ports or none; a host port another
sandbox publishes, or that overlaps one (0.0.0.0 vs 127.0.0.1), is refused.
A port that cannot be had when the sandbox starts is shown `failed` in
`sbx port ls` without stopping the start. The guest's service must listen on
0.0.0.0, as in Docker.

Differences: IPv4 and TCP only (`tcp`/`tcp4`; `tcp6` and `udp*` are refused
with the reason), since the guest network has neither; publishing on a
stopped sandbox records the port for its next start instead of starting it;
`sbx port ls` has a table and `--json` (no YAML).

**Differences from Docker**: one userspace stack instead of a forward proxy
plus transparent path (TLS termination comes with credentials, M5); hard
denies hold even under `allow-all`; the balanced list is published; no policy
file in the project (rules are managed through the CLI, as in Docker).

**Audit log (M7, as built)**: `sbx-audit`. sbxd's structured `tracing`
events already name every security-relevant action (`event = "<kind>"`), so
the audit log is a tracing layer with its own filter: INFO and above events
whose kind is in `sbx_audit::AUDITED` (daemon start/stop and its risky
flags, sandbox create/start/stop/remove/exec/agent/upgrade, resume skips,
secret set/remove, policy changes, template verification, published ports,
the gateway's connection, lookup, inbound, interception and secret events,
and the command monitor's `guest.exec`, `guest.exit` and
`guest.activity_lost`) are
appended to `$SBX_HOME/audit/audit.jsonl` (`0600`, directory `0700`)
whatever `--log` says. Each line is a JSON object with members in a fixed
order (`seq`, `ts`, `kind`, `level`, `target`, `fields`, `prev`, `hash`);
`hash` is the SHA-256 of the line with its trailing `,"hash":"…"` removed and
`prev` the hash of the line before (64 zeros for the first). So any edit,
insertion, removal or reordering breaks the chain at a reported line, and
anyone can check it without our code. At 64 MiB the file is renamed
`audit-<first seq>.jsonl` and the chain continues; sbxd never deletes old
files. On start sbxd continues the chain from the last line, drops a line cut
short by a crash (and logs `audit.truncated` with the byte count), and
refuses to start if the last line fails its own hash. It claims the socket
first, so only one sbxd writes a home's log. `sbx audit verify` checks the
whole chain from the state directory (no daemon). Cutting lines off the end
is not detectable locally: with `--otlp-endpoint URL` (or the standard
`OTEL_EXPORTER_OTLP_*` variables) each record is also exported as an OTLP
log record over HTTP/protobuf, with `audit.seq`, `audit.hash` and
`audit.prev` attributes, so a collector holds a copy and can check the chain
itself. Values of secrets are never in events; `sandbox.exec` records the
program, not its arguments (the command monitor's `guest.exec` records the
arguments, redacted in the guest).

**Command monitor (LAB-19, as built)**: what runs inside the guest, not only
what `sbx exec` starts. sbx-init (PID 1) is the collector, so there is no new
daemon or eBPF toolchain in the guest:

- *Exec*: Linux audit over `NETLINK_AUDIT`. The kernel cmdline carries
  `audit=1 audit_backlog_limit=8192`; at boot sbx-init registers as the audit
  daemon, sets failure to printk (an overloaded queue never panics the guest),
  adds one rule (`always,exit arch=<guest> -S execve,execveat`) and locks the
  configuration (`enabled=2`) until reboot, so root in the guest cannot
  remove the rule or turn audit off, and as PID 1 its registration cannot be
  taken. The kernel captures argv, cwd, exe, uid and pids synchronously at
  exec; sbx-init assembles SYSCALL/EXECVE/CWD/PATH/PROCTITLE records by
  serial (EXECVE arguments may be hex-encoded or split) into one event.
- *Fork and exit*: the proc connector (`NETLINK_CONNECTOR`, `CN_IDX_PROC`).
  `process::spawn` labels each root it starts with a session (`agent`,
  `exec`, `shell`, set by sbxd in `ExecStart.session` because only it knows
  which is which); children inherit through fork events; anything else is
  `system`. Exit events give the code or signal and the duration. Its exec
  events are sent synchronously, while audit records go through the
  kernel's queue: they tell the monitor when an exit must wait for an exec
  still in that queue (the last command of `sh -c` runs in the shell's
  process and can exit before its exec is delivered), and their timestamps
  date each exec more finely than audit's coarse clock. Audit records are
  read whole from each datagram: the kernel's `nlmsg_len` for them leaves out
  the netlink header.
- *Redaction* happens in the guest, so a secret never crosses vsock: values
  of flags and `key=value` pairs named like password/token/secret/api-key,
  `Bearer …`, and known token prefixes. The environment is never read. argv
  is capped at 4 KiB with a count of what was cut.
- *Transport*: a ring of 8192 events per boot (`seq`, `boot_id`), served by
  `Guest.Activity(after_seq)` (server-streaming: replay, then follow), with
  losses (kernel `lost` and ring overflow) reported as events of their own.
- *Host*: sbxd runs one collector per running sandbox (started with the
  gateway, stopped with it), resumes from its last seq and restarts at 0 on a
  new `boot_id`, so stop/resume neither repeats nor skips. Each event becomes
  an audited tracing event and a row in an in-memory `ActivityLog` (4096
  rows, broadcast to followers), served by `Sandboxes.Activity` to `sbx
  activity` and the dashboard's Activity tab. A guest that answers
  `Unimplemented` predates the monitor: `Sandbox.monitor` says
  `unsupported`, and `sbx upgrade` (a stopped sandbox only) clones the
  template disk for the same image digest, built with the current sbx-init,
  over `root.img` and discards the saved VM state; the state disk is kept.

## 8. Credentials

Secrets **never enter the VM**. As built (M5):

1. Register once: `sbx secret set <service> [--sandbox S]`, read from a hidden
   prompt or stdin, never printed. Stored in the macOS login keychain
   (`security-framework`, service `dev.shebash.sbx`, account
   `global/<svc>` or `sandbox/<id>/<svc>`), or a 0600 JSON file with
   `SBX_SECRET_STORE=file` (the only store on Linux; Secrets Manager / Vault
   for hosted). Sandbox scope beats global; sandbox secrets go with `sbx rm`.
2. The service table (`crates/sbxd/src/secrets.rs`) fixes, per service, its
   hosts, env vars and auth headers, as Docker Sandboxes does for its built-in
   providers (anthropic, github, google, groq, mistral, openai, openrouter,
   xai, …). Custom secrets (`sbx secret set-custom`,
   `crates/sbxd/src/custom_secrets.rs`) let the user name them instead: host
   patterns parsed by `sbx_policy` (never `**`, a top-level domain or an
   address), one env var (not a service's or a CA variable), and headers
   (default: Docker's `secret.custom.defaultHeaders`; `Host` and other
   framing headers refused, also by the gateway itself). The value is stored
   like a service's under `custom:<ENV>`; the record, with a random
   `sbx-cs-…` placeholder, is in `$SBX_HOME/custom-secrets.json`.
3. Each sandbox gets its own CA (`rcgen`, ECDSA P-256, `CN=sbx sandbox <id> CA`,
   path length 0). sbx-init installs the certificate at `/etc/sbx/ca.pem` and
   appends it to the system bundle; exec sets `SSL_CERT_FILE`,
   `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`,
   `GIT_SSL_CAINFO`, and the service's env vars to a **placeholder** (shaped
   like a real key where tools check the prefix, e.g. `sk-ant-…`, `gho_…`).
4. The gateway intercepts a connection only when it is to a host name on port
   443 and that name belongs to a service or matches a custom secret with a
   stored value; this is
   decided per connection, so `set`/`rm` act on running sandboxes. It
   terminates TLS (`rustls`, ALPN `http/1.1`) with a leaf issued for that name,
   and proxies HTTP/1.1 (`hyper`, upgrades passed through) over a fresh TLS
   connection verified with the host trust store (`rustls-platform-verifier`).
   In each request the placeholder is replaced in the service's auth headers
   (raw, `Bearer`, or inside `Basic`); a placeholder anywhere else (URL, other
   headers) gets a 403. All other connections are relayed byte for byte.
5. Every swap is a `gateway.secret` log event and the connection's policy log
   row lists the services used (never the value).

An agent that dumps its environment or memory finds only placeholders; a
compromised sandbox cannot exfiltrate a usable key. Known gaps: responses are
not scanned for an echoed value; no name constraints on the CA (it is trusted
only inside its own VM); HTTP/2 to intercepted hosts is negotiated down.

## 9. Private Docker engine

`dockerd` (Moby, Apache-2.0) runs inside the guest, supervised by `sbx-init`,
storage on the state disk. Registry pulls go through the same egress policy.
No host Docker socket is ever exposed.

*As built (M6):* in any template that has `/usr/bin/dockerd`, sbx-init starts
it once per boot after the workspaces are prepared (the agent's group exists
then), with `--group=<agent gid>` (std's `Command::uid` drops supplementary
groups, so the socket goes to the agent's primary group rather than a
`docker` group), `--ip6tables=false` (no IPv6 in the guest) and
`--shutdown-timeout=5`; restarts it with backoff (1 s doubling to 30 s,
reset after a minute up); and on `sbx stop` sends it SIGTERM and waits up to
7 s before powering off (the host waits 10 s). The socket is the default
`/var/run/docker.sock`, so no `DOCKER_HOST` is needed. Docker 29 uses the
containerd image store (`overlayfs` snapshotter) on the ext4 state disk.
The guest kernel gained namespaces, cgroup v2 controllers with cgroup BPF
(runc's device filter), overlayfs, veth, bridge and netfilter (legacy
xtables, which Wolfi's `iptables` drives, plus nf_tables). Container traffic
is NATed to the guest's address and leaves through the sbxd gateway, so
container DNS and connections obey the sandbox's policy.

## 10. CLI

```text
sbx run claude [path...]        create-or-resume sandbox for path + agent, attach
                                extra paths: PATH[:TARGET][:ro]
sbx run --clone claude [path]   work on a clone; `git fetch sandbox-<name>`
sbx run --template ./tpl codex  run with a custom template
sbx ls                          list sandboxes (state, template, uptime, cpu/mem)
sbx exec [-u U] [-w D] <sbx> -- <cmd>  run a command (as agent; -u root)
sbx shell [-u U] [-w D] <sbx>   interactive shell
sbx stop|start|rm <sbx>         lifecycle (stop saves state for fast resume)
sbx logs <sbx> [-f]             agent + system logs
sbx policy init|reset|create|delete|use|show|allow|deny|rm|ls|check|log  egress policies
sbx port publish|unpublish|ls <sbx> [spec...]   host ports into a sandbox (-p on run)
sbx secret set|set-custom|ls|rm credentials (values never printed)
sbx sync pull|push <sbx>        copy/git workspace modes
sbx template ls|pull|build      templates
sbx context ls|use|login        local daemon vs hosted endpoints
sbx doctor                      check host support, entitlements, disk, versions
sbx web [--listen A] [--no-open]  the same in a browser (loopback, one-time token)
```

Sandbox identity = hash(workspace path, template) by default, so
`sbx run claude` in the same folder resumes the same sandbox.

## 11. Hosted (v2)

- `sbx-api` on EKS, same protobuf API. OIDC login (`sbx context login`),
  tenants, per-tenant quotas, per-second metering → usage events → billing.
- Each sandbox = one pod with `runtimeClassName: kata-fc` on bare-metal or
  nested-virtualization node pools; `sbx-init` runs as the pod's entrypoint,
  `sbx-gateway` is the only egress path (pod NetworkPolicy denies all else).
- Delivered through Flux per standard `ops-gitops`; exposed only behind
  Cloudflare Access per `ops-ingress`.
- **First hosted step (LAB-32, built)**: one KVM host runs one sbxd per
  tenant, each as its own Linux user `sbxt-<n>` (`sbxd@<n>.service`), with
  `SBX_HOME=/var/lib/sbx/tenants/<n>` and its socket at
  `/run/sbx/tenants/<n>/sbxd.sock`. `sbx-api` serves the `sbx-web` UI and
  API on loopback behind cloudflared and Cloudflare Access:
  - **Sign-in**: every request carries `Cf-Access-Jwt-Assertion`, verified
    (RS256) against the team's JWKS for `aud`, `iss`, `exp` and `nbf`; the
    email comes only from the verified claims. An email with no tenant gets
    `NOT_PROVISIONED`; admins are a configured email list.
  - **Reaching a tenant's sbxd**: sbxd takes `--control-uid` /
    `SBX_CONTROL_UID` (the sbx-api user). Its socket is then `0666` inside a
    `0750` directory owned by the tenant with group `sbx-api`, so only the
    tenant and sbx-api can reach it, and the peer check admits exactly those
    two uids. sbxd refuses a shared socket whose directory others can enter.
  - **Hosted rules in sbxd**: `--workspace-root` / `SBX_WORKSPACE_ROOT`
    makes sbxd create each workspace itself under that root and refuse host
    paths, extra mounts, `--clone` and published ports. sbx-api refuses the
    same first; sbxd's check is the backstop. A repository (`https://` only)
    is cloned inside the sandbox after it starts, so the tenant's egress
    policy governs the fetch and the host never fetches a URL.
  - **Quotas** (sandboxes, running, vCPUs, memory; 0 is no limit) are
    checked against the tenant's own `List` before `Create` and `Start`,
    including the terminal's start and the repository clone's, and the
    call is made under a per-tenant lock taken before the check. Mutating
    calls are rate limited per person (30 burst, 1/s); each tenant may hold
    8 terminals and 16 live views (`--max-terminals` caps the whole server).
  - **Metering**: every 15 s the running sandboxes' allocated vCPU- and
    MiB-seconds are written to SQLite, keyed by interval so a restart never
    counts twice. `sbx-api usage export` writes CSV.
  - **Administration**: `sbx-api tenant add|ls|quota|suspend|resume|rm`,
    run as root, creates the user, enables `sbxd@<n>` and records the
    tenant; the server itself refuses to run as root. The command splits
    itself: root answers only host requests named by tenant number, and a
    copy running as the service user (`--service-user`, default `sbx-api`)
    does the rest, so root never opens a file in the service user's
    directories. Admins also have
    `/api/v1/admin` and the Admin page (list, quotas, suspend, usage).
    Suspending stops what runs and refuses every call.
  - **Audit and metrics**: mutating calls and admin actions go to a
    hash-chained audit log (the CLI keeps its own chain); Prometheus
    `/metrics` is served on a separate loopback listener.

  The HTTP API is the one `sbx web` serves ([web-api.md](web-api.md)), so
  the browser UI is the same locally and hosted. Installing and running it:
  [hosting.md](hosting.md) (packages `shebash-sbx` and
  `shebash-sbx-server`, units `sbx-api.service` and `sbxd@.service`). Disk is limited with a host
  filesystem quota on the tenant root, not from sbxd.
- **GovCloud / FIPS build**: `rustls` on the `aws-lc-rs` FIPS provider
  (FIPS 140-3 validated module) behind a `fips` Cargo feature; Chainguard FIPS
  bases; audit events shipped to the customer's SIEM; STIG/ASD evaluation
  before ATO work.

## 12. Security model

| Threat | Control |
|---|---|
| Agent escapes to host | Hardware VM boundary; only vsock ports we serve; NIC wired only to our gateway; `sbxd` unprivileged; minimal guest kernel; Rust everywhere on the host side. |
| Agent exfiltrates code/secrets | Deny-by-default egress, NXDOMAIN for unknown names, raw IPs denied, connection log. |
| Agent acts unseen | Command monitor: every exec in the guest recorded by kernel audit, locked against root in the guest, redacted in the guest, hash-chained on the host. |
| Agent steals API keys | Keys only in host keychain; placeholder swap at gateway for named hosts. |
| Agent attacks LAN / cloud metadata | Hard-coded non-overridable denies. |
| Agent wrecks the project | `copy` mode + `sync pull` review; snapshots. |
| Malicious template | cosign-verified before use; digest pinning. |
| Malformed guest traffic | Policy and packet parsing in safe Rust; `sbx-policy` and gateway parsers fuzzed (`cargo-fuzz`). |
| Supply chain | Crates vetted (Sonatype, `cargo-deny`, `cargo-audit`), `Cargo.lock` committed, SBOM, attested releases (`sec-provenance`). |
| Tampered audit | Append-only, hash-chained local log; hosted ships off-box. |
| One hosted tenant reaches another | One Linux user and one sbxd per tenant; the tenant socket admits only its owner and sbx-api; sbx-api routes by the email in a verified Access JWT; hosted sbxd refuses host paths, mounts and published ports. |

Controls mapped later for the gov package: AC-4, AC-6, AU-2, AU-9, AU-12,
SC-7, SC-13, SC-39, SI-7, CM-7.

## 13. Third-party components (all permit commercial use)

| Component | Use | License |
|---|---|---|
| `objc2`, `objc2-virtualization` | Virtualization.framework bindings | MIT / Apache-2.0 / Zlib |
| `tokio`, `tokio-vsock` | async runtime, vsock | MIT / Apache-2.0 |
| `tonic`, `prost` | gRPC API | MIT / Apache-2.0 |
| `smoltcp` | userspace TCP/IP in the gateway | 0BSD |
| `rustls`, `aws-lc-rs`, `rcgen` | TLS, FIPS crypto, per-sandbox CA | Apache-2.0 / MIT / ISC |
| `oci-client`, `sigstore` | template pull and verify | Apache-2.0 |
| `security-framework` | macOS Keychain | MIT / Apache-2.0 |
| `clap`, `serde`, `tracing`, `opentelemetry` | CLI, config, logs | MIT / Apache-2.0 |
| Moby (dockerd) | private engine in guest | Apache-2.0 |
| Cloud Hypervisor (static release binary) | Linux VMM, a separate process per sandbox; bundled in the Linux packages (`libexec/sbx/`) | Apache-2.0 AND BSD-3-Clause |
| virtiofsd (built from source) | Linux workspace sharing, a separate process per share; bundled in the Linux packages (`libexec/sbx/`) | Apache-2.0 AND BSD-3-Clause |
| `vhost`, `vhost-user-backend`, `virtio-queue`, `vm-memory`, `vmm-sys-util` | vhost-user-net backend in sbxd | Apache-2.0 / BSD-3-Clause |
| `virtio-bindings` | virtio constants for it | Apache-2.0 / BSD-3-Clause (generated from Linux UAPI headers, which carry the syscall-note exception; Sonatype labels it BSD-3-Clause-GPL-2.0) |
| `landlock` | confining virtiofsd | MIT / Apache-2.0 |
| Kata Containers | hosted RuntimeClass (v2) | Apache-2.0 |
| apko / melange / Wolfi | guest + template images | Apache-2.0 (packages vary) |
| Linux kernel, e2fsprogs | guest only | GPL-2.0 — shipped as guest binaries with source offer |

Every crate is checked with Sonatype before it is added; `cargo-deny` enforces
the licence allowlist (no GPL/AGPL/SSPL in host binaries).

The bundled Linux helpers are pinned with their sha256s (and virtiofsd's tag
commit) in `packaging/linux/versions.env`; `scripts/fetch-vmm.sh` fails
closed on any mismatch. Their licence texts ship in
`share/doc/sbx/third-party/`. See [linux.md](linux.md).

## 14. Packaging and release (macOS v1)

- `sbxd` must be **codesigned with `com.apple.security.virtualization`** and
  notarized; distributed as a signed `.pkg` and a Homebrew tap.
- Release builds attested with `actions/attest` (`sec-provenance`).
- **As built (M7)**: `sbx daemon install|uninstall|status` writes and loads a
  per-user LaunchAgent (`io.shebash.sbxd`, `RunAtLoad`, `KeepAlive` on
  failure, `LimitLoadToSessionType = Aqua` because sbxd needs the GUI
  session's keychain and the Secure Enclave key for saved VMs).
  `scripts/package.sh` (`make pkg`) builds the release tarball, a
  `productbuild` `.pkg` (arm64, macOS 14+, payload under `/usr/local`) and
  the Homebrew formula from `packaging/`; sbxd finds the guest in
  `<prefix>/share/sbx/guest` next to its binary when `$SBX_HOME/guest` does
  not exist. `.github/workflows/release.yml` runs on `v*` tags: guest on
  `ubuntu-24.04-arm`, binaries/pkg on `macos-15` with Developer ID signing
  (hardened runtime) and notarization from secrets (required for a tag),
  `actions/attest` over every file, `gh attestation verify` pinned to the
  workflow, then a draft release. SLSA Build Level 2 (no isolated reusable
  build workflow).
- **Linux (LAB-25)**: `sbx daemon install|uninstall|status` writes a systemd
  user unit (`~/.config/systemd/user/sbxd.service`, `Restart=on-failure`,
  `KillMode=mixed`, `TimeoutStopSec=300` so sbxd can stop its VMs) and
  drives it with `systemctl --user`. Disk images are copied with
  `sbxd::disk::copy`: a clone on APFS, a reflink on btrfs/XFS, and elsewhere
  a copy of the data extents only (`SEEK_DATA`/`SEEK_HOLE`), so a sparse
  20 GiB state disk stays sparse on ext4.
- **CI caveat**: GitHub-hosted macOS runners cannot run nested VMs, so VM
  integration tests run on a self-hosted Apple Silicon runner; unit tests,
  `clippy`, `cargo-deny` and fuzz smoke runs everywhere.

## 15. Alternatives considered

- **libkrun** (Rust, Apache-2.0) as one VMM for macOS and Linux. Attractive and
  used by Podman; rejected for v1 because Virtualization.framework gives us
  Apple-maintained save/restore, Rosetta for Linux and virtio-fs for free.
  Kept as a candidate `driver-krun` if a single VMM across hosts pays off.
- **Own VMM on rust-vmm + Hypervisor.framework.** Maximum control, far more
  code; not worth it before the product exists.
- **Go** (first draft). Replaced by Rust for memory safety on the boundary
  and alignment with Firecracker/Cloud Hypervisor/Kata.
- **C / Zig.** Lower level but memory-unsafe in exactly the code an attacker
  inside the VM can reach.

## 16. Open questions

1. ~~Binary name~~ — decided 2026-12-15: CLI `sbx`, daemon `sbxd`.
   **Risk:** Docker's standalone sandbox CLI is also `sbx`. Installing both
   collides in `PATH`, and the shared name invites brand confusion. Mitigations
   to decide before public release: ship a `shebash-sbx` alias, detect and warn
   in `sbx doctor`, get a trademark check on the product name.
2. Licence for *our* code: closed source, or open-core (CLI/init open, hosted
   and enterprise policy closed)?
3. x86_64 guests on Apple Silicon via Rosetta for Linux — v1 or later?
4. Which agents get official templates at launch?
