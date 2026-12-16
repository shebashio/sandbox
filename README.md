# SHE BASH Sandbox

Run AI coding agents unsupervised, each in its own **microVM**: own kernel, own
disk, no path back to the host. CLI `sbx`, daemon `sbxd`. Rust throughout.

Design: [docs/design.md](docs/design.md) · Plan: [tasks/todo.md](tasks/todo.md) ·
Tracking: digin project LAB (design page 698, milestones LAB-3…LAB-10).

> Status: **M0 + M1** — daemon, API, CLI, fake driver, and a real
> Virtualization.framework microVM on Apple Silicon with exec/shell over vsock.
> No workspace sharing, network, templates or credentials yet (M2–M5).

## Layout

| Crate | What |
|---|---|
| `crates/sbx` | CLI (`sbx run / ls / exec / shell / start / stop / rm / doctor`) and client library |
| `crates/sbxd` | Daemon: sandbox records, disks, lifecycle, gRPC API on a unix socket |
| `crates/sbx-proto` | Protobuf API (`sbx.v1`): host API + guest channel, compiled with `protox` (no `protoc` needed) |
| `crates/sbx-driver` | `Driver` trait every backend implements, plus `FakeDriver` for tests |
| `crates/driver-vz` | macOS backend on Apple Virtualization.framework (`objc2-virtualization`) |
| `crates/sbx-init` | PID 1 in the guest: mounts, reaping, PTY/pipe exec, `Guest` API on vsock |
| `guest/` | Guest kernel config and the Docker build for the kernel and root disk |

## How a session flows

```mermaid
sequenceDiagram
  participant U as sbx
  participant D as sbxd
  participant V as VZ microVM
  participant I as sbx-init (PID 1)
  U->>D: Create (workspace, template)
  D->>D: APFS-clone root.img
  U->>D: Start
  D->>V: boot kernel, root disk, vsock, console log
  V->>I: init=/sbin/sbx-init
  D->>I: Health over vsock (until ready)
  U->>D: Exec stream (stdin, resize, signals)
  D->>I: proxy stream over vsock
  I-->>U: stdout / stderr / exit status
```

## Local development (macOS, Apple Silicon)

Prerequisites: Xcode command-line tools (for `codesign`), `rustup`, Docker
(any engine with BuildKit) for the guest build. The Rust toolchain is pinned in
`rust-toolchain.toml` and installs itself.

```bash
make guest          # build guest kernel (Linux 6.18 LTS) + root disk into target/guest
make guest-install  # copy them into ~/Library/Application Support/sbx/guest
make build          # build sbx and sbxd; sign sbxd with the virtualization entitlement
```

Run the daemon in one terminal:

```bash
target/debug/sbxd --log-pretty
```

Use it from another:

```bash
target/debug/sbx doctor
target/debug/sbx run base ~/code/myproject     # boots the VM and opens a shell
target/debug/sbx ls
target/debug/sbx exec myproject-base -- uname -a
target/debug/sbx stop myproject-base
target/debug/sbx rm myproject-base
```

`sbx run` in the same folder resumes the same sandbox (its id is a hash of the
workspace path and template).

### Why `sbxd` must be signed

Virtualization.framework only works for binaries carrying the
`com.apple.security.virtualization` entitlement. `make sbxd` signs the dev
build ad hoc (`codesign --sign -`), which is enough to run locally. Release
builds are signed with a Developer ID and notarized (M7). A plain
`cargo build` produces an unsigned `sbxd` that fails to start VMs.

### Without a hypervisor

`sbxd --driver fake` runs the whole daemon and API with an in-process fake
guest (it never runs host commands). It is what the integration tests use,
and works on Linux and in CI.

## Tests

```bash
make test    # unit + integration tests (fake driver, real unix socket)
make lint    # fmt + clippy for host crates and the Linux guest target
make deny    # licence policy (no copyleft), advisories, sources
make smoke   # boots a real VM: exec, stdin, exit codes, hostname, no NIC, stop/start/rm
```

`make smoke` needs Apple Silicon and the guest assets. GitHub-hosted macOS
runners cannot run nested VMs, so CI runs it only on a self-hosted runner
labelled `sbx-vm` (set the repo variable `SBX_VM_RUNNER=true`).

## Security notes (M1)

- **Boundary**: each sandbox is a hardware-virtualized VM. The guest has no
  network device at all; its only channel to the host is vsock, and the guest
  API accepts connections only from the host CID.
- **Local API**: `sbxd` listens on `$SBX_HOME/sbxd.sock` inside a `0700`
  directory; the socket is `0600` and every call is checked against the
  caller's uid (`SO_PEERCRED`/`getpeereid`). sbxd refuses to start if
  `$SBX_HOME` is readable by others.
- **Workspaces**: `/` and your home directory are refused as workspaces.
- **No host environment crosses into the guest**: exec forwards only `TERM`.
- **Logs**: structured JSON to stderr with `event`, `sandbox` fields; exec logs
  the program name only, never the arguments (they can carry secrets).
- **Guest user**: processes in the guest run as root *inside the VM* in M1.
  Mapping to an unprivileged guest user arrives with workspace sharing (M3).
- **Supply chain**: every crate vetted with Sonatype before it was added;
  `cargo deny` blocks copyleft licences and unknown sources; the kernel
  tarball is pinned to a sha256 from kernel.org's signed checksum list; the
  build base image is pinned by digest.

## Operations

| Symptom | Look at |
|---|---|
| `guest did not become ready` | `$SBX_HOME/sandboxes/<id>/console.log` (kernel + sbx-init output) |
| `invalid VM configuration … entitlement` | `sbxd` not signed: `make sbxd` |
| `sbxd is already running` | another daemon owns the socket; stop it or use `--home` |
| Sandbox stuck after a crash | `sbx stop --force <name>`, then `sbx start` |

State lives in `$SBX_HOME` (default `~/Library/Application Support/sbx`):
`sandboxes.json` (records, `0600`), `sandboxes/<id>/` (root disk clone,
console log), `guest/` (kernel and base root disk).
