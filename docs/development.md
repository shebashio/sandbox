# Development

Building, testing and releasing SHE BASH Sandbox. For using it, see the [user guide](guide.md).

Status: **M0–M7 done**; signed releases await the Developer ID secrets.
Design: [design.md](design.md) · Plan: [tasks/todo.md](../tasks/todo.md) ·
Tracking: digin project LAB (design page 698, milestones LAB-3…LAB-11).

## Layout

| Crate | What |
|---|---|
| `crates/sbx` | CLI (`sbx run / ls / exec / shell / start / stop / rm / port / policy / secret / audit / daemon / doctor`) and client library |
| `crates/sbxd` | Daemon: sandbox records, disks, lifecycle, gRPC API on a unix socket |
| `crates/sbx-proto` | Protobuf API (`sbx.v1`): host API + guest channel, compiled with `protox` (no `protoc` needed) |
| `crates/sbx-driver` | `Driver` trait every backend implements, plus `FakeDriver` for tests |
| `crates/driver-vz` | macOS backend on Apple Virtualization.framework (`objc2-virtualization`) |
| `crates/sbx-policy` | Egress policy: presets, allow/deny rules, hard denies (pure, no I/O) |
| `crates/sbx-gateway` | A sandbox's whole network: userspace TCP/IP (`smoltcp`) on the VM's only NIC, DNS, policy per connection |
| `crates/sbx-audit` | Hash-chained audit log (JSON lines), verification, OTLP log export |
| `crates/sbx-image` | OCI pull (blobs verified by digest, size-capped) and layer flattening with whiteouts |
| `crates/sbx-init` | PID 1 in the guest: mounts, reaping, PTY/pipe exec, `Guest` API on vsock |
| `guest/` | Guest kernel config and the Docker build for the kernel, builder disk and `sbx-init` |

## How a session flows

```mermaid
sequenceDiagram
  participant U as sbx
  participant D as sbxd
  participant V as VZ microVM
  participant I as sbx-init (PID 1)
  U->>D: Create (workspace, template)
  D->>D: template disk cached? else pull + build (below)
  D->>D: APFS-clone the template disk
  U->>D: Start
  D->>V: boot kernel, root disk, vsock, console log
  V->>I: init=/.sbx/sbx-init
  D->>I: Health over vsock (until ready)
  U->>D: Exec stream (stdin, resize, signals)
  D->>I: proxy stream over vsock
  I-->>U: stdout / stderr / exit status
```

## Build and run from source (macOS, Apple Silicon)

Prerequisites: Xcode command-line tools (for `codesign`), `rustup`, Docker
(any engine with BuildKit) for the guest build. The Rust toolchain is pinned in
`rust-toolchain.toml` and installs itself.

```bash
make guest          # build guest kernel (Linux 6.18 LTS), builder disk and sbx-init into target/guest
make guest-install  # copy them into ~/Library/Application Support/sbx/guest
make build          # build sbx and sbxd; sign sbxd with the virtualization entitlement
```

`make guest` builds for the build host's architecture unless given
`ARCH=arm64|x86_64` (`guest/build.sh [arch]` is the same). The host's own
architecture goes to `target/guest`, which `guest-install`, `make pkg` and
the smoke scripts read; the other one to `target/guest-<arch>`. The kernel is
`Image` on arm64 (Virtualization.framework) and `vmlinux` on x86_64 (an ELF
with a PVH entry, for Cloud Hypervisor on Linux hosts). Neither needs
emulation: on an arm64 Mac the x86_64 kernel is cross-compiled with
clang/lld and the builder disk is assembled with `apk --root --arch`.
`make guest-install ARCH=…` installs that architecture's files.

```bash
make guest ARCH=x86_64   # target/guest-x86_64/{vmlinux,kernel.config,builder.img,sbx-init}
```

To use your build day to day, install it at a stable path and run sbxd from
there under launchd:

```bash
make install-daemon   # make install, then `sbx daemon install` from ~/.local/bin
make install          # only copy sbx, sbxd and git-remote-sbx into ~/.local/bin
make install PREFIX=/opt/sbx PROFILE=release
```

The LaunchAgent then runs `~/.local/bin/sbxd`, a copy, so building or
switching branches in a checkout no longer changes the daemon you use; run
`make install-daemon` again to update it. Each binary is copied to a new name
and renamed into place, so a running sbxd is never overwritten, and a
symlink from an older setup is replaced rather than followed. Restarting sbxd
saves running sandboxes; the next start resumes them.

Or run the daemon in one terminal:

```bash
target/debug/sbxd --log-pretty
```

Use it from another:

```bash
target/debug/sbx doctor
target/debug/sbx run base ~/code/myproject     # boots the VM and opens a shell
target/debug/sbx ls
target/debug/sbx exec myproject-base -- uname -a
target/debug/sbx exec -u root myproject-base -- id
target/debug/sbx rm --force myproject-base
# extra workspaces: PATH[:TARGET][:ro]
target/debug/sbx run base ~/code/myproject ~/code/lib:ro ~/data:/opt/data
target/debug/sbx stop myproject-base
target/debug/sbx rm myproject-base
```

`sbx run` in the same folder resumes the same sandbox (its id is a hash of the
workspace path and template).

## Why `sbxd` must be signed

Virtualization.framework only works for binaries carrying the
`com.apple.security.virtualization` entitlement. `make sbxd` signs the dev
build ad hoc (`codesign --sign -`), which is enough to run locally. Release
builds are signed with a Developer ID and notarized (M7). A plain
`cargo build` produces an unsigned `sbxd` that fails to start VMs.

## Without a hypervisor

`sbxd --driver fake` runs the whole daemon and API with an in-process fake
guest (it never runs host commands). It is what the integration tests use,
and works on Linux and in CI.

## Building the official templates

Official templates live in `templates/<name>/`: an apko config that builds a
Wolfi root filesystem (aarch64 and x86_64) and an `apko.lock.json` pinning
every package version. `scripts/template.sh` runs apko, Trivy and cosign from
container images pinned by digest, checking each tool image's cosign signature
before use; it needs only Docker and jq.

```bash
make template-scan              # build every arch from the lockfile, fail on High/Critical
make template-lock              # re-pin to the newest Wolfi packages (commit the lockfile)
```

`.github/workflows/templates.yml` scans on pull requests. On `main` it builds,
scans and pushes `ghcr.io/shebashio/sandbox/<name>:sha-<commit>`, checks the
pushed per-arch images are byte-for-byte the scanned ones (apko is
reproducible from the lockfile), signs the index with cosign keyless,
attests SLSA provenance and a per-arch SPDX SBOM with `actions/attest`,
verifies the attestations and the signature (the latter with sbxd's own Rust
verifier, anonymously), and only then tags it `latest`. Provenance is SLSA
Build Level 2. The package must be public for sbxd to pull it anonymously.

## Tests

```bash
make test    # unit + integration tests (fake driver, real unix socket)
make lint    # fmt + clippy for host crates and the Linux guest target
make deny    # licence policy (no copyleft), advisories, sources
make smoke   # boots real VMs: template build + cache, state disk persistence, exec, exit codes, no NIC, stop/start (resume) /rm
make smoke-agent  # the agent image from its lockfile via a local registry: sbx run claude/codex/gemini, Docker in the VM
make fuzz    # coverage-guided fuzzing, FUZZ_TIME=60 seconds per target
make demo    # re-record docs/assets/demo.gif on a real VM (needs vhs)
```

`make fuzz` needs a nightly toolchain and `cargo-fuzz`
(`rustup toolchain install nightly --profile minimal` and
`cargo install cargo-fuzz --locked`). The targets live in `fuzz/`, a crate
outside the workspace so stable builds never see it:

| Target | Feeds | Checks |
|---|---|---|
| `frame` | raw Ethernet frames to the gateway's classifier | no panic; ethertype, source and DNS destination match the classification |
| `sni` | TLS records to the SNI peek | a name is non-empty, at most 253 bytes, lowercase, without a trailing dot |
| `dns` | DNS queries to the resolver under a fixed policy | replies are deterministic, match the query id, fit 512 bytes; answered names are allowed and their fake IPs map back |
| `policy_resource` | text to the resource parser | parse, print, parse gives the same resource, and printing is stable |
| `policy_check` | hosts, addresses and ports to `check` | no panic; under allow-all the hard-deny floor still holds |

Findings land in `fuzz/artifacts/<target>/`; replay one with
`cd fuzz && cargo +nightly fuzz run <target> artifacts/<target>/<file>`.
CI runs every target for 30 seconds on a pinned nightly.

`make smoke` needs Apple Silicon, the guest assets and network access to
`ghcr.io` (it pulls `base` into a throwaway `SBX_HOME`). GitHub-hosted macOS
runners cannot run nested VMs, so CI runs it only on a self-hosted runner
labelled `sbx-vm` (set the repo variable `SBX_VM_RUNNER=true`).

### On Linux

`scripts/vm-smoke.sh` also runs on a Linux host with `/dev/kvm` and the
`kvm` driver: it expects a resume only where `sbx doctor` says resume is
available, and otherwise checks the cold boot. Point it at the helpers with
`SBX_CH` and `SBX_VIRTIOFSD` (or install them in `<prefix>/libexec/sbx`).
`SBX_SMOKE_REQUIRE_RESUME=1` makes it fail instead of falling back to the
cold boot. CI's `vm-smoke-linux` job runs it that way on GitHub's x86_64
`ubuntu-24.04` runner, which has `/dev/kvm`. It also sets
`SBX_SMOKE_FLEET=1` to run the [SSH fleet smoke](fleet-smoke.md) before
the final audit check. This uses the same freshly built daemon and guest.
For an installed guest, set `SBX_SMOKE_GUEST_DIR` to its absolute directory.
The default remains `target/guest` in the checkout.

From an Apple Silicon Mac (M3 or later, macOS 15 or later), the Linux hosts
are Lima VMs with nested virtualization:

```bash
brew install lima
make guest                                 # the guest the smoke test boots
scripts/linux-testbed.sh up                # sbx-ubuntu-24.04, sbx-debian-12, sbx-fedora
scripts/linux-testbed.sh test              # clippy, tests and the VM smoke in each
scripts/linux-testbed.sh test fedora       # or just one
scripts/linux-testbed.sh shell debian-12   # look around
scripts/linux-testbed.sh down
```

Each VM sees the checkout read-only at the same path and builds into
`~/target` inside the VM. `test` fetches the pinned helpers with
`scripts/fetch-vmm.sh` unless `SBX_CH` and `SBX_VIRTIOFSD` are set in the VM
(on Fedora, which has no static libcap-ng, it links that VM's virtiofsd
dynamically). `up` provisions again a VM whose provisioning did not finish.

Known limits of the testbed, not of sbx:

- **Debian 12** needs its bookworm-backports kernel (Cloud Hypervisor needs
  Linux 6.8): `sudo apt install -t bookworm-backports linux-image-cloud-arm64`
  in the VM, then restart it. On the stock 6.1 `sbx doctor` says so.
- **Fedora 45** (Linux 7.2): restoring a saved VM makes macOS stop the whole
  Lima VM (no guest panic; the nested hypervisor ends it). Everything else
  passes, including the cold-boot path. Ubuntu 24.04 (6.8) and Debian 12
  (6.12) resume fine on the same Mac.

## Releasing

`make pkg` (needs `make guest`) builds everything a release ships into
`target/dist`: the tarball (`bin/`, `share/sbx/guest/`) Homebrew installs,
the `.pkg`, the rendered formula `sbx.rb` and `SHA256SUMS`. Without signing
variables the binaries are signed ad hoc (fine on this Mac only); with
`SBX_SIGN_IDENTITY` / `SBX_INSTALLER_IDENTITY` (Developer ID Application /
Installer) they get the hardened runtime and a secure timestamp, and with
`SBX_NOTARY_PROFILE` (a `notarytool store-credentials` profile) the `.pkg` is
notarized and stapled.

Pushing a tag `v<version>` matching the workspace version runs
`.github/workflows/release.yml`: the guest is built on a Linux arm64 runner,
the rest on macOS. With the Developer ID secrets listed in the workflow the
release is signed and notarized, `.pkg` included; without them it is an ad
hoc signed **prerelease** with no `.pkg` (Homebrew does not quarantine what a
formula installs, so Gatekeeper never checks it; a downloaded `.pkg` would be
blocked). Every file gets a GitHub artifact
attestation (`actions/attest`, SLSA Build Level 2), which is verified
(`gh attestation verify --signer-workflow …/release.yml`) before a **draft**
release is created; publishing it, and copying `sbx.rb` into the
`shebashio/homebrew-tap` repository, are done by a person. Check a download
with:

```bash
gh attestation verify sbx-0.1.0-darwin-arm64.pkg --repo shebashio/sandbox
```

To publish to Homebrew: publish the draft release, then copy its `sbx.rb`,
unchanged, to `Formula/sbx.rb` in
[shebashio/homebrew-tap](https://github.com/shebashio/homebrew-tap) through
a pull request. Users then run `brew tap shebashio/tap`,
`brew trust --formula shebashio/tap/sbx` (Homebrew loads no formula from a
tap it does not trust) and `brew install shebashio/tap/sbx`. Both
repositories are public, so Homebrew downloads the release tarball
anonymously.

## Recording the README demo

`docs/assets/demo.gif` is a real session, not a mock-up. `make demo` starts a
throwaway sbxd, pulls the published `claude` template (signature checked),
installs Claude Code and caches `hello-world` in the sandbox, then has
[vhs](https://github.com/charmbracelet/vhs) type `docs/assets/demo.tape`
against it. The stored API key is a fake one; the recording only ever shows
the placeholder. Needs `make guest`, `brew install vhs`, the IBM Plex Mono
font (`brew install --cask font-ibm-plex-mono`) and an unlocked screen, since
the last scene resumes a saved VM.
