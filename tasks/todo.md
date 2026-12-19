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
- [x] Tests: share spec, path parsing and rules, e2e; smoke: same path in guest, live both ways, guest writes owned by the host user, `:ro` refuses writes, `id -u` = host uid, `sudo -n true` works — all verified on hardware
- [x] Re-pin built-in `base` once `sudo` is published (PR #6), then add `sudo -n` to the smoke

Slice 2 — `--clone` (git repositories)
- [x] `sbx run --clone`: primary must be a git repo's main checkout; host repo shared read-only at `/run/sandbox/source`; sbx-init clones it (checked-out ref) to the workspace path on the state disk, owned by `agent`
- [x] Host repo gets remote `sandbox-<name>` with URL `sbx::<name>`; a second binary `git-remote-sbx` (`connect` capability only) runs `git upload-pack` as the agent in the guest over the exec stream (push refused), so `git fetch sandbox-<name>` brings the agent's commits back
- [x] `sbx rm` removes the `sandbox-<name>` remote; `--clone` fixed at create, no-op on re-attach; extra workspaces stay direct mounts
- [x] Smoke: commit in guest, `git fetch sandbox-<name>` on host shows it, host working tree untouched

- [x] Docs (README, design §6 as built), digin LAB-7

## M4 — Network gateway · LAB-5
Modelled on Docker Sandboxes' network policy (docs.docker.com/ai/governance/local,
sbx 0.56): deny by default, presets, `sbx policy allow|deny network` rules
(global or `--sandbox`), DNS answers only allowed names, UDP off, ICMP blocked,
`sbx policy log`, `-p`/`sbx port publish` bound to 127.0.0.1. Differences:
our gateway is a userspace TCP/IP stack on the VM's only NIC, so every flow is
"transparent" (no forward proxy until M5 needs TLS termination for
credentials); private, link-local/metadata, CGNAT and host loopback are
**hard-denied** even under `allow-all` (Docker documents no such floor); the
balanced preset's list is published in the docs (Docker's is not).

Slice 1 — policy (no networking yet)
- [x] `sbx-policy` crate, pure, with randomized no-panic tests (cargo-fuzz targets come with slice 2's packet parsers): patterns `host`, `*.one-level`, `**.any-depth`, `host:port`, IPv4/IPv6 CIDR, `**` (bare `*` rejected); case-insensitive; deny beats allow; global vs per-sandbox scope; contradicting rule in the same scope refused; hard-deny floor; `check(host|ip, port) -> Verdict { allowed, rule, reason }`
- [x] Presets `allow-all`, `balanced` (AI APIs, package managers, OS repos, code hosts, registries; listed in docs), `deny-all`
- [x] Policy store `$SBX_HOME/policy.json` (0600, atomic) owned by sbxd; sandbox-scoped rules removed with the sandbox
- [x] API `Policies` service + CLI: `sbx policy init <preset>`, `reset`, `allow|deny network [--sandbox S] RES[,RES]`, `rm network --resource R | --id ID`, `ls [--json]`, `check network host[:port] [--sandbox S]` (exit 1 when denied)
- [x] `sbx run` with no policy: prompt for a preset on a terminal, otherwise refuse with the `sbx policy init` hint (Docker: "networks remain blocked until their egress policy is installed")

Slice 2 — gateway (guest gets a network)
- [x] Kernel: `CONFIG_NETDEVICES`, `CONFIG_VIRTIO_NET`, `CONFIG_IP_PNP`; guest address static via kernel `ip=` (no DHCP); sbx-init writes a root-owned `/etc/resolv.conf` from `sbx.dns=`
- [x] `VmSpec.network`, `Driver::take_network`; driver-vz: `VZVirtioNetworkDeviceConfiguration` + `VZFileHandleNetworkDeviceAttachment` on one end of a `SOCK_DGRAM` socketpair (one frame per datagram), a new pair per boot; fake driver: a real socketpair, guest end for tests
- [x] `sbx-gateway` crate in sbxd: `smoltcp` interface on the frame pipe (ARP, IPv4; IPv6/UDP/ICMP/fragments dropped by a filter first), per-flow TCP sockets created on SYN with the SYN-ACK held until upstream connects, relayed to host sockets with tokio
- [x] DNS on the gateway (own minimal codec instead of `hickory-proto`: one question, A only): A answers only for names an allow rule matches, as **fake IPs** from 198.18.0.0/15 mapped to the name per sandbox; NXDOMAIN otherwise; AAAA empty. A flow to a fake IP is checked by its name and the gateway resolves it on the host at connect time, so policy is exact per name (no shared-IP leak, as Docker has) and DNS rebinding cannot reach hard-denied addresses (checked on the resolved IP)
- [x] cargo-fuzz targets (nightly, outside the workspace) for the frame, DNS and SNI parsers and `sbx-policy` resources and `check`; `make fuzz`, 30 s per target in CI on a pinned nightly. First finding fixed: host names ending in a number are refused
- [x] TLS ClientHello SNI peeked (randomized no-panic tests; fuzzing above): an SNI that differs from the flow's name must be allowed too (no domain fronting past the policy); raw-IP flows need an IP/CIDR rule
- [x] `host.docker.internal` → host loopback only for ports a `localhost:PORT` rule allows
- [x] Smoke: allowed HTTPS works, denied host is NXDOMAIN, allowed name on denied port refused, metadata IP and RFC1918 refused under `allow-all`, `ping` fails

Slice 3 — audit and log
- [x] Per-connection event (sandbox, host, SNI, port, rule, verdict, reason, bytes up/down, duration) from the gateway for refused lookups, refused connections (policy, resolved address, SNI), upstream failures and finished connections; logged as `gateway.conn` / `gateway.lookup`; sbxd `ConnLog` aggregate per (sandbox, verdict, host, port, rule, reason), 4096 entries, memory only (until M7's audit log), dropped with the sandbox
- [x] `sbx policy log [SANDBOX] [--limit N] [--json]` with Docker's BLOCKED/ALLOWED sections and columns (SANDBOX, HOST, RULE, REASON, LAST SEEN, COUNT); `-f` follows live (ours), ended on daemon shutdown; API `Policies.Log` / `FollowLog`
- [x] Tests: gateway events end to end, ConnLog unit, CLI rendering, daemon e2e from a guest DNS frame to the API; smoke checks the table and `--json`

Slice 4 — inbound ports
- [x] `sbx run -p [[HOST_IP:]HOST_PORT:]SANDBOX_PORT[/tcp]` (create-time), `sbx port publish|ls|unpublish`; default bind 127.0.0.1; ephemeral host port when omitted; overlapping bindings refused (across sandboxes, 0.0.0.0 overlaps every address); all-or-none publish on a running sandbox; mappings kept across stop; `tcp6`/`udp` refused with the reason; PORTS column in `sbx ls`
- [x] Gateway dials the guest over smoltcp (`Dialer::forward`, from 10.0.2.2, same relay as egress, no egress event); smoke: a server in the guest on 0.0.0.0 reachable from the host on 127.0.0.1 only, ephemeral and fixed ports, unpublish, inactive while stopped, back after start, released by rm

Later (not M4): approval requests for blocked hosts (Docker's balanced/deny-all flow), UDP egress (experimental in Docker), HTTP method/path rules and TLS termination (M5, with credentials).

## M5 — Credentials · LAB-8
- [x] Keychain-backed `sbx secret set/ls/rm` (global or `--sandbox`; file store with `SBX_SECRET_STORE=file`, the Linux default)
- [x] Per-sandbox CA (`rcgen`), placeholder env vars, `rustls` header swap for named hosts only (HTTPS on 443, per connection; 403 for a placeholder in the URL or an unbound header)
- [x] Tests: secret never appears in guest env, disk, or logs (daemon e2e with the fake driver, gateway e2e over smoltcp, hardware smoke against api.github.com with a fake token)

Later (not M5): custom services, response scanning for echoed values, HTTP/2 to intercepted hosts, Secrets Manager / Vault for hosted.

## M6 — Private Docker + agent templates · LAB-9
- [x] dockerd in guest supervised by `sbx-init` (container kernel config; socket for the agent's group; clean stop; restart with backoff)
- [x] `claude`, `codex`, `gemini` templates; `sbx run claude .` end-to-end (`templates/agent` image, CLIs installed from the vendor's npm package on first run; `make smoke-agent` on Apple Silicon)

Later (not M6): pin the agent image by digest if we stop following `latest`; `copilot` and `polyglot` templates; `sbx template ls|pull|build`.

## M7 — Ship macOS v1 · LAB-10
- [x] VM state save/restore for fast resume; `stop/start`
  - `stop` syncs guest disks, saves (`vm.state`, `0600`, fingerprinted), stops; `start` restores once, else cold-boots; `stop --force` saves nothing
  - persistent machine identifier + MAC per sandbox; restore needs the session unlocked (Secure Enclave key)
  - verified: resume 283 ms with tmpfs kept (unlocked); smokes check the cold-boot fallback while locked
- [x] launchd agent, signed + notarized `.pkg`, Homebrew tap
  - `sbx daemon install|uninstall|status [--print]` (per-user LaunchAgent, Aqua session); plist checked with `plutil` in tests, not loaded
  - `make pkg`: tarball + `.pkg` + formula + SHA256SUMS; ad hoc locally, Developer ID + notarization from env; packaged binaries boot a VM from an unpacked prefix
  - needs from Austin: Developer ID Application/Installer certs + notary credentials as secrets; a `shebashio/homebrew-tap` repo
- [x] Attested release pipeline (`sec-provenance`)
  - `release.yml` on `v*` tags: guest (ubuntu-24.04-arm) → package (macos-15, signing required for tags) → `actions/attest` → verify → draft release; actionlint clean; not run yet (no tag pushed)
- [x] Hash-chained audit log + OTel export
  - `sbx-audit`: tracing layer with its own filter → `$SBX_HOME/audit/audit.jsonl` (SHA-256 chain, fixed member order, rotation at 64 MiB, torn-tail recovery, corrupt tail refused); `sbx audit verify [--json]`
  - OTLP logs over HTTP/protobuf (`--otlp-endpoint` / `OTEL_EXPORTER_OTLP_*`) with seq/hash/prev attributes; opentelemetry 0.33.1 vetted with Sonatype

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

### M7 (2026-12-16)
Verified on Apple Silicon, macOS 27.2: `make lint test deny` green (193 tests), `make smoke` and `make smoke-agent` PASS, `make pkg` builds, and the packaged (release, ad hoc signed) binaries boot a VM from an unpacked prefix with the audit chain intact.

- Fast resume: stop → start 283 ms with tmpfs intact when the session is unlocked. With the screen locked, Virtualization cannot use its Secure Enclave key for the saved state (SEP error -25308, reported as "permission denied"), so start cold-boots; both smokes check that fallback when locked. The resume of a running Docker container (agent smoke) was verified only through that fallback overnight; rerun `make smoke-agent` unlocked to see the container survive.
- Audit log: chain, rotation, torn-tail recovery and tamper detection unit-tested; vm-smoke checks `sbx audit verify`, the expected event kinds, owner-only mode, and that a stored secret's value is absent.
- launchd agent: plist generated and linted (`plutil`) in tests; not loaded on this Mac.
- Release workflow: actionlint clean; not run (no tag pushed). Signing and notarization need Developer ID certificates and notary credentials as repository secrets; the tap needs a `shebashio/homebrew-tap` repository.

## Portal redesign
- [x] Isolate work on main and trace the existing web routes and live stats.
- [x] Refresh shared navigation, typography, actions and mobile layout.
- [x] Build a live fleet view with filtering, sorting and quick terminal access.
- [x] Test interactions, build the production bundle and review browser previews.

### Review

Production bundle and type check passed. All 82 web tests passed. Chromium verified four real stopped sandboxes, search reset, view switching, creation dialog, details and all six local navigation destinations at phone width. No VM state was changed. Running guest actions and hosted administration were not exercised against a live server.

### Interactive preview
- [x] Embed the current production bundle and start the loopback server.
- [x] Verify the signed-in dashboard and leave it open for local testing.

Verified the live dashboard in the in-app browser with four stopped sandboxes.

- [x] Recheck the listener, reload and navigate into a sandbox and back.
- [x] Open a separate authenticated local browser fallback. Health returned 200 and the served index matched the production build.

### Fleet queries across CLI, portal and API
- [x] Add optional search, state, template and policy filters to Sandboxes.List. Preserve unfiltered callers and reject invalid states.
- [x] Add sbx ls filters, JSON and ID-only output with compatibility for older daemons.
- [x] Extend live web filters, copy a shell-safe CLI query and export matching rows.
- [x] Verify the daemon, HTTP, CLI and web paths, document examples and refresh the local preview.

### Fleet query review
85 web tests, type checking, production build, workspace Clippy, rustfmt, five web integration tests and the daemon lifecycle test passed. The rebuilt CLI and in-app browser both selected three Claude sandboxes out of four. Both session-local previews served the production index. No installed binaries or VMs were changed.

### Operations release
- [x] Bulk start, stop and checkpoint with explicit targets and per-item outcomes.
- [x] Keyboard palette for navigation and sandbox actions.
- [x] Bounded resource history with CPU, memory and network activity.
- [x] Reusable blueprints with validated configuration and explicit workspaces.
- [x] Searchable audit history with isolation and verification.
- [x] Authenticated API explorer with schema discovery and safe execution.
- [x] Opt-in lifecycle webhooks with bounded delivery and safe destinations.
- [x] Integrate, test and verify a fresh authenticated interactive browser preview.

### Operations review

- 550 Rust tests passed, six ignored. All 95 web tests, production build, rustfmt and workspace Clippy passed.
- Rebuilt CLI listed 33 methods. Local list and history queries succeeded.
- Verified the command palette, resource readings, bulk selection, blueprint list, disabled hooks, authenticated list request, audit verification and full reload in the signed-in browser. Both preview builds matched web/dist.
- No live bulk mutations, new VM launches or outbound webhook deliveries. Webhooks are opt-in and sampled. Resource history is per connection.

### Portal PR
- [x] Confirm the branch base matches current main and review the intended files.
- [ ] Verify the staged patch and signed commit, publish and open the PR.
- [ ] Review every CI result, fix regressions and verify the final revision.

### P0 fleet and isolation
- [x] Add a private registry for explicit SSH targets and host aliases, with health checks and pinned host verification.
- [x] Route host-scoped CLI calls and authenticated web/API lifecycle requests without changing global defaults or falling back to local.
- [x] Harden session, routing and transport boundaries. Add independent negative tests.
- [x] Verify real SSH to the Lima KVM testbed, sandbox lifecycle and isolation. Rebuild and reload the interactive preview.

### Acceptance
Local mode keeps its existing API and hosted tenants cannot reach the local host registry. Browser sessions can register approved targets only. No host credentials cross the API. Confirm remote routing with read and mutation tests using disposable VMs only.

### Fleet review
Verified the controller against the local daemon and a Lima Ubuntu ARM64 KVM daemon through pinned SSH. Created a disposable guest via CLI, saved and resumed it via HTTP, recovered a marker from guest shared memory via CLI, and opened and disconnected its shell from the browser. Left the guest running for the interactive preview in a separate registry. Existing VMs were untouched.

570 Rust and 100 frontend tests passed. Workspace Clippy, rustfmt, the production web build and diff checks passed. Network and login-keychain tests remain opt-in. Independent routing tests cover separate daemon state, stale targets, hosted access, authentication, streams and terminal requests. This does not constitute an external security audit.

### Continuous fleet plan
Goal — a developer can safely run an agent on a selected local or remote machine, inspect it, recover from a disconnect, and resume work from the CLI, portal or API. Every iteration starts with a reproducible case, fixes it, runs focused checks, then records evidence here.

- [x] 1. Protect host identity through removal, alias reuse and reconnect. Test revocation with active connections, dead SSH recovery and stale writes. Never replay a mutation or redirect to local.
- [x] 2. Make inventory and health usable for humans and scripts. Expose consistent machine-readable CLI results, help the portal recover from a failed probe, and check host-specific commands.
- [x] 3. Make the real-host smoke repeatable with opt-in, disposable resources. Verify local separation, remote exec, save/resume, removal and cleanup. Document prerequisites and recovery.
- [x] 4. Run workspace tests, lint, release web build and a real browser walkthrough. Refresh the signed-in preview and record validation boundaries.

### Fleet iteration review
Retain existing sandbox data and unrelated changes. Keep approval local. Completion requires passing automated checks plus a live Ubuntu KVM run and a usable portal. Track x86_64 and external audit separately from evidence obtained here.

The Ubuntu ARM64 KVM smoke passed through API create, CLI start, guest shared memory retention, stop and verified removal. A separate SSH test terminated its own connection, verified reconnection and withdrew access with an active lease. Added generation pins for copied commands and matching CLI/HTTP inventory and probe fields.

The final build rejects duplicate generations and changed SSH endpoints. Verified 575 default Rust tests, 103 browser-app tests, the opt-in live SSH reconnect test and a second real-host lifecycle smoke. Clippy with warnings denied, formatting, diff checks and the production UI build passed. Checked driver and version in the signed-in portal, reloaded the remote inventory and verified the copied CLI command includes its registration generation.

### Fleet Linux validation
- [x] Check prior x86_64 evidence and PR status.
- [x] Exercise real SSH fleet lifecycle on the existing Linux KVM CI fixture using an isolated test account or local loopback endpoint.
- [x] Verify script safety, cleanup, workflow and available live tests.

### Linux review
PR #45 at be38c55 passed the original GitHub x86_64 vm-smoke-linux check (run 50425533792, job 155586078602). The extended job remains local. On Ubuntu ARM64 with kernel 6.8.0-147-generic, the complete VM smoke passed with resume required, loopback SSH fleet checks enabled, the rebuilt sbx and sbxd, and installed guest assets. Fixed a command-monitor race by waiting for the final probe command and matching exit. Verified temporary server and directory cleanup on success and injected failure. Verified portal health and the remote KVM probe afterward.

The macOS workspace passed 575 tests and Ubuntu passed 241 sbx and sbx-web tests. Clippy passed on both. Actionlint, formatting, both new scripts under ShellCheck, the existing VM smoke at ShellCheck warning level, and diff whitespace checks passed.

### Publish fleet
- [x] Confirm the portal parent and check branch availability.
- [ ] Sign and push the fleet changes, then open a PR against the portal branch.
- [ ] Check Linux x86_64 KVM and all other CI jobs, fix failures and verify the published revision.
