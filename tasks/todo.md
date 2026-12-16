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
- [ ] Pull OCI image → ext4 disk built in a builder VM, cached by digest; APFS clonefile per sandbox
- [ ] State disk for `$HOME` and `/var/lib/docker`
- [ ] Guest kernel config + build (arm64), `base` template built with apko from Wolfi
- [ ] Cosign verify templates before use

## M3 — Workspace · LAB-7
- [ ] virtio-fs mount at the same absolute path; uid/gid mapping
- [ ] `copy` mode + `sbx sync pull`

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
- Guest runs as root until M3 (uid mapping).
- `sbx` is also the name of Docker's sandbox CLI; revisit before public release.
