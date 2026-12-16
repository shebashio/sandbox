# SHE BASH Sandbox — Build Plan

Design: [docs/design.md](../docs/design.md). Rust. macOS (Apple Silicon) first.
Each milestone ends in something runnable and tested. Tracked in digin project LAB (design: LAB page 698).

## M0 — Repo and API skeleton · LAB-3
- [x] `git init`, Cargo workspace (crates per design §4.1), `rust-toolchain.toml`, edition 2024
- [x] `sbx-proto`: protobuf API + `tonic` server on a unix socket in `sbxd`
- [x] `Driver` trait + fake driver; CLI `ls/run/rm` working end-to-end against fake
- [x] CI: `fmt`, `clippy -D warnings`, `cargo test`, `cargo-deny`, `cargo-audit`; crates vetted via Sonatype
- [x] README with local dev setup

## M1 — Boot a microVM on macOS (`vz` driver) · LAB-4
- [x] `driver-vz` via `objc2-virtualization`: kernel + root disk boot, CPUs/memory, serial console log
- [x] Codesign `sbxd` with `com.apple.security.virtualization` (ad hoc `codesign -s -` locally)
- [x] Guest `sbx-init` (static musl, PID 1) over vsock: health, exec, PTY attach, resize, signals, clock sync
- [x] `sbx shell` / `sbx exec` work; `sbx doctor` checks host support
- [x] Integration test that boots a VM (`scripts/vm-smoke.sh`, `make smoke`)
- [ ] Register the self-hosted Apple Silicon runner (label `sbx-vm`) and set repo variable `SBX_VM_RUNNER` so CI runs the smoke job

## M2 — Templates · LAB-6
Templates are OCI images. `sbxd` pulls them, flattens the layers on the host in pure Rust
(never unpacking onto the host filesystem), injects `sbx-init`, and turns the result into an
ext4 disk inside a short-lived builder VM (keeps `mkfs.ext4` off the host). Disks are cached by
(manifest digest, sbx-init digest); each sandbox gets an APFS clone.

Slice 1 — pull and flatten (`sbx-image`)
- [x] Reference parsing; anonymous pull for linux/arm64; blobs stored by digest and verified while written
- [x] Size limits (layers, total bytes); gzip and uncompressed layers, clear error on others
- [x] Flatten layers into one tar with OCI whiteouts (`.wh.`, opaque dirs), path normalisation, `..` rejected
- [x] Inject `/.sbx/sbx-init`; drop entries under a symlink; clear owner names; unit tests for whiteouts, opaque dirs, dir/file replacement, hardlinks, traversal

Slice 2 — convert in a builder VM and boot from it
- [x] `VmSpec` extra disks (read-only flag) in `driver-vz` and the fake driver
- [x] Builder disk (`builder.img`: wolfi-base + e2fsprogs + sbx-init) replaces `root.img` in guest assets
- [x] `sbxd` template cache: per-key lock, builder VM runs `mkfs.ext4`, `sbx-init mount`, busybox `tar -x`, `e2fsck` from the flat tar disk; atomic rename
- [x] `sbx run <template>` takes a built-in name (`base`) or an OCI reference; resolved digest recorded
- [x] Smoke test boots `base` from the converted wolfi-base disk

Slice 3 — state disk
- [x] Per-sandbox state disk (64 GiB sparse) cloned from a cached empty ext4; `sbx-init` mounts it for `/root` (seeded from the image) and `/var/lib/docker`; boot stops if it cannot mount

Slice 4 — verify and publish
- [x] Cosign (keyless) verification of templates before conversion: trust policy (built-in Chainguard rule + `trust.json`), digest-bound, refused before network when uncovered; live tests (`--ignored`) and smoke
- [x] `base` template built with apko from Wolfi (lockfile-pinned), Trivy gate, SBOM, cosign signed, provenance + SBOM attested, verified before `latest`: `templates/base`, `scripts/template.sh`, `templates.yml`; built-in trust rule for `ghcr.io/shebashio/sandbox/`
- [x] First publish to `ghcr.io/shebashio/sandbox/base` (`sha256:494dbf3b…`, public); built-in `base` pinned to it; smoke boots it and checks the signer is our workflow

## M3 — Workspace · LAB-7
Modelled on Docker Sandboxes (`sbx run [flags] TEMPLATE [PATH...]`). Only named
folders ever enter the guest; `/`, `$HOME`, its ancestors and credential dirs
are refused (stricter than Docker, which documents no such rule).

Slice 1 — direct mount (default) + agent user
- [x] Guest kernel: `CONFIG_FUSE_FS`, `CONFIG_VIRTIO_FS`
- [x] `VmSpec.shares` (tag, host dir, read-only); vz: one `VZVirtioFileSystemDeviceConfiguration` + `VZSingleDirectoryShare` per share; `Caps.shared_dirs`; fake driver records shares
- [x] `sbx run TEMPLATE [PATH...]`: first path primary (default: current dir), extras `PATH[:TARGET][:ro]`; target absolute, not `/`, no `:`/NUL, not a system or reserved path, no duplicates; fixed at create (a different set on re-run is an error: remove and recreate)
- [x] Guest RPC `PrepareWorkspaces {uid, gid, mounts}` sent when the guest is ready: sbx-init creates mountpoints and mounts each virtio-fs tag at its target (`nosuid,nodev`, `ro` where asked); idempotent across restarts
- [x] Guest user `agent`, home `/home/agent` on the state disk, passwordless sudo (sbx-init writes the sudoers drop-in; `sudo` added to `templates/base`). Docker uses uid 1000; we use the host user's uid/gid because Virtualization.framework's virtio-fs has no id mapping, and a different uid could not write the user's files
- [x] Exec runs as `agent` in the primary workspace by default; `sbx exec -u root`, `-w/--workdir`; proto fields `user`, existing `cwd`
- [x] Tests: share spec, path parsing and rules, e2e; smoke: same path in guest, live both ways, guest writes owned by the host user, `:ro` refuses writes, `id -u` = host uid, `sudo -n true` works — all verified on hardware except sudo
- [ ] Re-pin built-in `base` once `sudo` is published (PR #6), then add `sudo -n true` to the smoke

Slice 2 — `--clone` (git repositories)
- [ ] `sbx run --clone`: primary must be a git repo's main checkout; host repo shared read-only at `/run/sandbox/source`; sbx-init clones it (checked-out ref) to the workspace path on the state disk, owned by `agent`
- [ ] Host repo gets remote `sandbox-<name>` with URL `sbx::<name>`; `sbx` doubles as git remote helper `git-remote-sbx` (`connect` capability) that runs `git upload-pack`/`receive-pack` in the guest over the exec stream, so `git fetch sandbox-<name>` brings the agent's commits back
- [ ] `sbx rm` removes the `sandbox-<name>` remote; `--clone` fixed at create, no-op on re-attach; extra workspaces stay direct mounts
- [ ] Smoke: commit in guest, `git fetch sandbox-<name>` on host shows it, host working tree untouched

- [ ] Docs (README, design §6 as built), digin LAB-7

## M4 — Network gateway · LAB-5
- [ ] virtio-net frame pipe → `smoltcp` gateway (DHCP, router, DNS); no vmnet/bridge
- [ ] `sbx-policy` (YAML, default deny, hard denies), fuzzed
- [ ] Connection audit events; `sbx policy log/allow/deny`
- [ ] Inbound port forward to host 127.0.0.1

## M5 — Credentials · LAB-8
- [ ] Keychain-backed `sbx secret set/ls/rm`
- [ ] Per-sandbox CA (`rcgen`), placeholder env vars, `rustls` header swap for named hosts only
- [ ] Tests: secret never appears in guest env, disk, or logs

## M6 — Private Docker + agent templates · LAB-9
- [ ] dockerd in guest supervised by `sbx-init`
- [ ] `claude`, `codex`, `gemini` templates; `sbx run claude .` end-to-end

## M7 — Ship macOS v1 · LAB-10
- [ ] VM state save/restore for fast resume; `stop/start`
- [ ] launchd agent, signed + notarized `.pkg`, Homebrew tap
- [ ] Attested release pipeline (`sec-provenance`)
- [ ] Hash-chained audit log + OTel export

## Later
- [ ] `kvm` driver (Firecracker / Cloud Hypervisor) for Linux
- [ ] Hosted: `sbx-api`, OIDC, tenants, metering, Kata on EKS via Flux
- [ ] GovCloud FIPS build (`aws-lc-rs` FIPS feature), STIG/ASD evaluation
- [ ] Windows `hyperv` driver

## Review

### M0 + M1 (2026-12-15)
Verified on Apple Silicon, macOS 27.2, with `make lint test deny` green and `scripts/vm-smoke.sh` PASS.

- Guest: Linux 6.18.68 (allnoconfig + `guest/kernel/sbx.config`, 7.2 MB Image), wolfi-base root disk, `sbx-init` as PID 1.
- Timing: guest healthy ~230 ms after start; `sbx run base . -- true` ~0.35 s end to end; clean stop ~0.8 s.
- PTY: `/dev/pts/0`, resize, `TERM` forwarded; SIGINT on a non-tty exec gives exit 130; `exit 3` propagates.
- Guest has no NIC (only `lo`); guest API accepts host CID only; local socket 0600 in a 0700 home with a peer-uid check.
- Clock: sbxd sets the guest clock after boot (`SyncClock`); smoke test checks skew < 5 s.
- Tests: 14 host unit and e2e tests (e2e over a real unix socket with the fake driver), plus `sbx-init` unit tests in the Linux CI job.

Open, not blocking M2:
- Org Chainguard registry (`cgr.dev/shebash.io`) needs a pull token; the build uses public `cgr.dev/chainguard/wolfi-base` pinned by digest.
- Base template has no `mount` binary, so a guest-root remount of a `:ro` share can't be smoke-tested; the VZ share is created read-only regardless.
- `sbx` is also the name of Docker's sandbox CLI; revisit before public release.
