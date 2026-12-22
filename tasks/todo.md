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

## Supply chain PR review
- [x] Verify open heads and gates
- [x] Review changes and check merge order

### Review
All seven heads passed CI. Verified live rulesets and existing approvals. Review #54 first, refresh #59 and #48 before approval, reconcile #51 tests, and hold #49 for scratch isolation and YAML rewrite fixes. #56 and #58 are conflicted drafts. No remote changes.

## Supply chain merge
- [x] Verify revisions and post findings
- [ ] Approve and merge 54, 59, 48 in order and verify

### Review
Approved all three. Merged #54 d41cb88 and #48 f17acfe. Posted reviews on #49 and #51. Resolved #59 governance conflicts, passed 10 local tests and all four final checks. Merge blocked pending second team approval. Auto-merge disabled.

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
- [x] Sign and push the fleet changes, then open a PR against the portal branch.
- [x] Check Linux x86_64 KVM and all other CI jobs, fix failures and verify the published revision.

### Publication review
Signed and pushed 9334a84. GitHub verified the signature. PR #47 is stacked on #45. Run 50460158062 passed, including Linux x86_64 job 155697670159 and KVM job 155697670413 with mandatory resume, fleet lifecycle and audit checks. The self-hosted Apple VM and external signing enforcement checks skipped. Retarget after #45 lands.

### Land fleet and continue hardening
- [ ] Confirm #45 merged to main before changing #47 or enabling auto-merge.
- [ ] Verify the retargeted diff, reconcile main with a signed merge if necessary, and check main CI and auto-merge.
- [ ] While awaiting review, test reconnect, stale identity and concurrent request behavior across CLI, web and API. Fix verified gaps and rerun affected checks.

### Agent npm installs and updates
- [x] Reproduce the npm prefix mismatch and check current vendor releases and security metadata.
- [x] Repair both existing Claude homes. Provision fresh Claude and Codex guests and test non-root local installs, global installs and CLI updates.
- [x] Give non-root agent sessions a writable default npm prefix across exec, terminal and agent launch. Preserve explicit environment overrides, base images and root sessions.
- [x] Verify new sessions and persistent state on a clean daemon and document the repair for older installs.

### Agent verification
Initial npm installs specified a writable prefix while subsequent global commands tried to create /usr/local/lib/node_modules as the unprivileged agent. npm 12 also skipped the Claude native installer, leaving a stub despite a successful install exit code. Verified fresh Mac VMs on Claude Code 2.1.353 and Codex CLI 0.179.0. Repaired the two existing Claude homes and retained their original running/stopped states. Verified ordinary npm reinstall, update, executable versions, root isolation and actual resume on clean ARM64 Linux VMs. Removed disposable VMs and daemon homes. The installed Mac daemon is unchanged. Signed commit 36258a2 passed CI on PR #47 including x86_64 KVM, run 50518561840.

The default macOS socket now works with SSH forwarding. Verified the path with an OpenSSH argument regression test, a live path containing spaces and x86_64 CI run 50516835304. PR #45 remains open with squash auto-merge and one independent approval required. Do not enable #47 auto-merge against the portal branch.

### Local Mac daemon rollout
- [x] Inventory the live service, disks, VM states and published ports. Check backup space and rollback options.
- [x] Build the locked daemon at 36258a2, sign it for virtualization and stage it independently of Homebrew.
- [x] Save active VMs, protect persistent data and switch the login service. Restore only the previously running VMs.
- [x] Verify VM identities and resume, then test non-root npm installs and updates in fresh disposable Claude and Codex VMs.

### Mac rollout review
Installed signed release build 36258a2 via io.shebash.sbxd with the existing Homebrew 0.3.0 guest path to preserve saved VM fingerprints. Stopped sh.brew.sbx and left the formula and CLI intact. The private pre-update folder next to the installed build holds APFS clones of the four disk pairs, machine IDs, saved memory and specs, sandbox metadata, policy and the previous service definition. These are local rollback copies, not independent backups of host workspaces.

Verified three unchanged boot IDs and npm settings, unchanged stopped VM memory, original disk identities, policies, workspaces and port 8080. Fresh Claude Code 2.1.353 and Codex CLI 0.179.0 passed local install, global install and update as agent, root isolation and stop/start persistence. Removed both test VMs and matched the original inventory. Doctor passed. Restarted the preview on loopback port 53323 and verified both dashboard and terminal HTTP responses.

Keep the Homebrew guest assets at their original path until a compatible upgrade. For binary rollback, gracefully save active VMs, run `sbx daemon uninstall`, then `brew services start sbx` and start only the previously active VMs. Leave the live disks in place.

### SBX logo
- [x] Design a distinct green terminal prompt folded around a cube and a custom SBX wordmark. Check the mark at tab and sidebar sizes.
- [x] Apply it to the web portal and animate the same cube in the terminal banner, keeping SBX readable throughout the turn.
- [x] Test both builds, inspect the live portal and terminal output and export previews.

### SBX logo review
Added the SBX vector lockup to the sidebar and signed-out page and redrew the prompt cube for the favicon. The terminal renders the cube from rotating coordinates at the existing dashboard cadence. The lettering stays upright. Narrow terminals retain room for stats.

Verified the embedded dashboard and SVG responses in a browser at 1360 and 390 pixels, including reload and home navigation. Confirmed the live portal assets on loopback port 53324. Exercised the TUI in a pseudo-terminal at 105, 60 and 44 columns, including a clean quit. Web build and 103 tests passed. Rust formatting, Clippy and 165 CLI tests passed. The separate live SSH integration test stayed ignored. Homebrew and the daemon were left untouched.

### Local CLI update and logo PR
- [x] Build an optimized CLI with the new portal. Install it for the user and keep Homebrew and the running daemon intact.
- [x] Launch bare sbx from a login shell, check animation and normal exit, and confirm the sandbox inventory.
- [x] Sign the logo changes only, push to the open PR and verify the remote commit and checks.

### CLI install and push review
The login shell resolves sbx through ~/.local/bin/sbx to the optimized build beside the local daemon. Verified animated output and normal exit from bare sbx in a 100 by 32 terminal. The daemon PID and all four sandbox records stayed unchanged. The embedded logo and favicon match the committed files. Homebrew remains available via /opt/homebrew/bin/sbx.

GitHub verified signed commit 506d21a on PR #47. CI run 50578168743 succeeded, including the x86_64 KVM smoke. The conditional self-hosted Mac VM job was skipped. PR #45 still requires review, so #47 remains stacked on its branch.

### Terminal header placement
- [x] Anchor the spinning SBX logo on the left and keep the six information rows aligned together on the right. Preserve compact layouts.
- [x] Test the full, cube-only and stats-only widths. Install the release CLI and verify the visible layout in a login terminal.
- [x] Verify the signed layout correction on the logo PR.

### Terminal header review
The new layout test failed against the old banner, then passed at 120, 66, 60, 48 and 40 columns. The CLI passed 166 tests and Clippy. The separate live SSH test remained ignored. Installed the optimized binary and confirmed the left-side cube rotated, the SBX wordmark stayed fixed and all six information rows started at column 50 across 49 frames of an 86-column login terminal. The daemon remained running.

GitHub verified signed commit 550627c on PR #47. CI run 50578903656 passed including x86_64 KVM. The optional self-hosted VM job was skipped. On the default Terminal profile at 11 pt, Core Text resolves SF Mono Braille patterns to Apple Braille, with a 13 pt line height and 9.23 pt full-dot glyph. Reproduced the uneven rows using the actual font metrics. No terminal preferences changed.

### First-run and sandbox usability findings
- [x] Document first-run policy selection and provide a port demo that works with a shipped template.
- [x] Preserve shell separators during token masking without weakening redaction.
- [x] Keep routine Docker existence checks out of Failed only while preserving raw activity and actionable errors.
- [x] Round remaining idle time up across UI displays while leaving actual timeouts untouched.
- [x] Resolve guest self-hostnames locally without opening egress or hiding real denied traffic.
- [x] Verify deny precedence within one policy and in sandbox overrides, including removal and persistence.
- [x] Make web create start the sandbox and handle partial success safely.
- [x] Run targeted regressions, cross-stack checks and an isolated smoke test without modifying existing VMs.

### First-run and sandbox usability review
- The Rust workspace passed 590 tests with seven ignored. The production web build and all 120 web tests passed. Formatting, Clippy, release builds for both Linux guest architectures and diff checks passed.
- The real Apple Silicon smoke suite passed, including save and resume, local hostname mapping and masked command separators. In a separate isolated VM, the guest resolved its own name locally. The deny rule survived a daemon restart and a new blocked GitHub lookup appeared in the network log. Removing the deny rule restored the original allow.
- A headless browser created a running VM, verified guest execution through the CLI and reopened the stopped VM without another Start. The CLI showed 2h after the timer began. Routine Docker rule probes were filtered while other failures stayed visible.
- The guide’s Python demo returned Hello from sbx on loopback with the shipped agent image. The minimal base image remains unchanged. No real API key was used. Disposable VMs and temporary files were removed. Existing installations and sandboxes were left alone. Linux KVM was not run locally.

### Per-sandbox Network tab
- [x] Trace the existing Network stream through the web API to daemon history and live filters.
- [x] Add a deep-linked Network tab using the selected VM ID for history, live traffic and rule actions. Keep the global Network page available.
- [x] Verify filters, counts, navigation and isolation with automated tests and two real disposable VMs, then record the results.

### Network tab review
The production web build, embedded CLI build, 123 web tests and diff checks passed. Chromium with two real VMs on a shared policy verified filtered history and live requests, search, verdict filters, the connection drawer, direct links, reloads and the global page. A VM-specific rule changed only that VM’s result. Verified that the table fits a 390px viewport and its drawer retains rule actions. Removed both temporary VMs and their isolated daemon.

### SSH onboarding and unified fleet
- [x] Verify and remove sbx-ubuntu and sbx-fedora.
- [x] Remove sbx-debian-12 after SSH installation tests, per the expanded cleanup request.
- [x] Implement a controller-only SSH flow to review host key and login, inspect runtime support, optionally install missing sbxd from a verified bundle, then probe before atomically saving.
- [x] Reuse the flow across sbx host, authenticated local web API and an Add Host wizard. Preserve legacy profile support and scope credentials to the controller.
- [x] Show local and remote sandboxes in one inventory with host-specific failures and generation-pinned navigation.
- [x] Run regressions and test on an isolated real SSH/KVM target, verify the updated preview and document usage and limits.
- [x] Import a simple saved SSH address on explicit request and review it before contacting the destination.

### SSH onboarding and unified fleet review
- The authenticated wizard installed sbxd on a Debian ARM64 KVM host. Verified remote execution, save and resume with an in-memory marker, CLI service restart, generation-scoped navigation and Network, and per-host errors after shutdown. The combined inventory showed two existing local sandboxes and the remote test sandbox.
- Fixed the Linux installation directory permissions exposed by the published bundle. Verified the macOS release, code signatures, entitlement and LaunchAgent plist in a temporary home with service activation stubbed. Live service installation on a second Mac and x86_64 KVM were not exercised here.
- Removed the three requested Lima instances and verified their directories were absent. The local daemon still lists both existing sandboxes.
- The embedded web build, 143 web tests, 616 Rust tests (7 ignored), strict workspace Clippy, formatting, ShellCheck and diff checks passed. An authenticated browser filled the saved SSH alias from its literal settings with no request to the remote machine. The new preview uses a separate loopback address to preserve the original tab.

### Workbench x86_64 KVM verification
- [x] Pin the workbench registration and verify host architecture, KVM, release, capacity and current workload.
- [x] Boot a dedicated sandbox through the fleet controller and verify workspace, isolation, network, execution and state across save and restore.
- [x] Run the full Linux smoke with mandatory resume in an isolated home. Diagnose any failures, fix them and rerun affected checks.
- [x] Confirm the test sandbox is stopped, remove temporary infrastructure, verify existing workloads and record results.

### Workbench x86_64 KVM review
- Ubuntu 24.04 on kernel 7.0.0-42-generic passed the installed 0.3.0 KVM path with Cloud Hypervisor 55, virtiofsd 1.15.0, Landlock and the x86_64 Linux 6.18.68 guest. The first resume took 160 ms in the daemon. Boot ID, process ID and process start time matched and the heartbeat advanced. A forced boot cleared RAM and kept the changed state disk. Restoring the saved checkpoint recovered both the original process and prior disk contents.
- Built the working tree CLI, daemon and guest init with pinned Rust 1.100.1 in an isolated staging directory using the packaged x86_64 vmlinux, builder disk and VMM helpers. The full vm-smoke.sh passed with SBX_SMOKE_REQUIRE_RESUME=1 and SBX_SMOKE_FLEET=1, including authenticated fleet API, resume, removal and audit checks.
- Removed the throwaway build, checkpoint and markers. Left kvm-check stopped with saved state, an empty dedicated workspace and a per-sandbox balanced policy. The installed service remained active. Fleet reported two local sandboxes and one on workbench with no host errors. No product fixes were needed.

### Create and start stall
- [x] Inspect the active portal, fleet inventory and daemon stages without resubmitting.
- [x] Reproduce the failure and address the blocking stage. Show progress and actionable errors without duplicate starts.
- [x] Test slow, failed and successful creation through the real browser and workbench, then refresh the live build.

### Create and start review
- The first workbench Claude image was downloading while the original button stayed disabled. The daemon completed the request. Verified the running VM and left its workspace and policy unchanged.
- Creation now follows the List, Create and Start requests with an elapsed timer. The dialog explains image preparation and absent network defaults, displays inline failures and can move progress into the current tab. Deadlines bound the wait and the UI avoids automatically retrying a mutation.
- An isolated workbench daemon and an authenticated browser verified a cold Claude pull, an invalid folder and explicit per-VM policy selection. Fixed the ID-based detail heading found in the cold run. Rechecked foreground and background creation with one Create and one Start each and verified the correct detail name. All 146 web tests, the production web and embedded CLI builds and diff checks passed. Removed the three temporary VMs and test daemon. Final preview readiness returned 200.

### Download counters and tab-independent sandbox startup
- [x] Count exact compressed bytes accepted by the downloader against uncached manifest layers. Skip cached layers and expose progress through a private daemon stream without changing existing Create callers.
- [x] Have the authenticated web server accept a creation as a background operation, carry it through Start with existing reuse, quota, audit, clone and host identity checks, and let a reopened portal recover status. Bound history and admission.
- [x] Render MB and percentage for known transfers, honest stage-only status for cached or legacy daemons, and distinguish browser disconnects from job failures.
- [x] Run automated regressions and verify real empty-cache creation while closing and reopening the browser. Protect existing VMs and publish a working preview.

### Download progress and detached startup review
- An isolated x86_64 KVM run pulled 279,836,362 bytes for Claude. Closed all tabs during transfer, recovered increasing MB and percentage on the same job, then closed again through disk preparation and boot. A single submission reached running state. Confirmed the architecture from inside the guest.
- Verified a cached Claude launch after closing immediately on acceptance, a Base launch against the older daemon, and stopped-sandbox reuse. Removed the three disposable sandboxes, isolated daemons and remote build. Verified existing VM IDs, states and published port were unchanged.
- Passed 155 web tests, 626 Rust tests (7 ignored), the production web build, the embedded CLI build, formatting, Clippy with warnings denied, diff checks, and three streaming tests on Linux. The updated loopback portal passed readiness and authentication checks.
- The web process must stay alive. Live byte counts require updated host daemons. Both original daemons stayed running to avoid interrupting active work.

### SBX film · 60-second previs
- [x] Check supported agents, the network and activity controls, and brand assets. Plan one 16:9 sequence with an audible timing guide.
- [x] Animate the agent opening, a concrete risk, the drop into separate microVMs, and selective file, network and key access. Finish on monitoring and the product mark.
- [x] Inspect frames, transitions and sound. Verify a playable, exactly 60-second preview and supply the cut for review before final production.

### SBX previs review
- Created a 60-second timing cut and 12-frame storyboard. The three agent marks drop into separate microVMs. The install-script scenario and monitoring events are illustrative.
- Verified 1,440 frames at 24 fps, 1920 × 1080, H.264, 60.000 seconds of stereo AAC, −16.0 LUFS, eight chapter points and an optional English caption track. Full decode passed and reviewed frames from the exported file.
- Tested playback, chapter selection, frame stepping, looping and 17 caption cues in Chrome. Temporary narration, score and timecode remain for editorial review. Final production is on hold at the requested previs stage.

### SBX launch film · final cut
- [x] Capture actual Activity and Network views of one isolated demo VM. Verify the displayed data and crop out private information.
- [x] Rebuild the animated scenes as a cinematic sequence with perspective, moving lights, physical landings and a clean product reveal. Match the launch film to the 60-second story and remove review graphics.
- [x] Finish voice, music, effects and timed captions. Integrate the portal footage, inspect key frames, verify a full decode, timing and audio levels, and deliver a playable master.

### SBX launch film review
- The 3D drop uses distinct landings and synchronized sound. Reviewed the three approaches, lid closure, lighting, and transition to the product mark at export resolution.
- Captured the genuine Activity, Network and Connection views from an isolated demo sandbox. Two project tests passed, the package registry returned HTTP 200 and the unlisted destination was denied at DNS. The opening security risk is hypothetical. Removed the disposable demo VM.
- Decoded both delivery files successfully. Each is 60.000 seconds and 1,440 frames at 24 fps, with 48 kHz stereo sound. Measured −16.0 LUFS and −3.3 dBFS true peak on the 1080p file. Verified all 18 optional English captions against the sidecar. The 4K version includes scaled 2720 × 1530 UI captures.

### SBX film story revision
- [x] Review the actual agent workflow and security model, including who decides what the agent can touch.
- [x] Write and time a new 60-second story around one developer task, keeping the drop and the genuine monitoring sequence. Leave the film intact for review.

### Story review
- Verified clone mode, per-VM Docker, approval behavior and egress controls in the guide and security model. Timed the proposed “One approval” read against the three impacts. The checkout regression and code review are new story beats to stage, separate from the genuine portal captures. The prior exports remain intact.

### SBX fleet film
- [x] Time the approved “machine of its own” script and score, with a pause before the drop.
- [x] Recut the agent sequence, integrate genuine portal captures and animate one continuous pullback to a fleet.
- [x] Review frames and audio, decode both exports and verify duration and captions.

### Fleet film review
- The new 60-second cut uses the approved narration, three landings and real Activity, Network and Fleet captures. The portal shows two reporting hosts and three sandboxes. The closing 3D illustration pulls back to 91 machines in one shot.
- Both H.264 deliveries decoded without errors at 24 fps, 1,440 frames and 48 kHz stereo. All 21 optional caption cues match the script and sidecar. Verified the landing transients within one frame and inspected the exported frames through the end card. The previous film remains intact.

### Cinematic narration and brand close
- [x] Direct a new local voice performance and measure pauses against the approved text.
- [x] Retime the picture and score. Leave silence before the drop and build a ten-second SBX and SHE BASH finish.
- [x] Verify the exports, subtitle timings, impact sync, loudness and brand artwork.

### Cinematic cut review
- The new 74-second cut includes a ten-second SBX and SHE BASH close. The original copy is intact with “From SHE BASH” added to the ending. The final mix has 1.63 seconds of silence before the reveal and all three landings are in sync within a frame.
- Inspected the rendered frames including the portal, fleet and brand marks. Both files decoded at 24 fps with 1,776 frames and 22 matching caption cues. The stereo delivery measures −16.0 LUFS and −1.9 dBFS true peak. The earlier version remains available.

### Male narration cut
- [x] Compare male reads against the locked 74-second edit.
- [x] Fit a deeper narration to the original cues and preserve the score, effects and captions.
- [x] Check both delivery resolutions against the original video streams and verify audio levels and timing.

### Male narration review
- Compared male voice profiles on three lines. Recorded a local blend of Onyx, Michael and Fenrir with the original 18 narration cues. Preserved the 74-second edit.
- Both releases decoded successfully. The 1,776 video packet hashes and timestamps match their respective source files. The 22 subtitle cues match, and the drop audio matches sample for sample in the uncompressed mix. Measured 1.63 seconds of pre-reveal silence, −16.2 LUFS and −1.9 dBFS true peak.

### ElevenLabs voice pass
- [x] Locate an authorized ElevenLabs interface and select a cinematic male voice.
- [x] Render the approved lines and fit them to the locked narration windows.
- [x] Check the mix, subtitles and video packet timing at both resolutions.

### ElevenLabs review
- Used Brian with Eleven v3 and a separate pickup for the introduction and closing line. Checked the spoken script locally and fitted the read to the original 18 cues.
- Both 74-second deliveries passed decoding. Verified identical video content and timestamps, 22 matching caption cues, 1.63 seconds of pre-drop silence and sample-identical landing audio in the PCM mix. Final loudness measured −15.9 LUFS and −2.5 dBFS true peak.

### SBX v0.4.0 publication
- [x] Check stacked PRs, review gates, working changes, target versions and Apple signing.
- [x] Sign and push product code, tests, documentation and workspace version. Run CI and resolve failures.
- [x] Land approved changes on main, publish a signed tag and verify release artifacts for both Linux architectures and Apple Silicon.
- [x] Publish the verified draft and land the release formula in the Homebrew tap. Check the published distribution.

#### Publication review
- Merged #45 and #47 with the approved review override after green checks. The signed v0.4.0 tag points to ccc3799dd71b734950a75814706fa9ab0bd9217b. The main CI and release workflows passed.
- Rust and web tests, lint and secrets checks passed. Linux x86_64 KVM and SSH fleet passed with save and resume. Local Apple Silicon verified resume while unlocked and the packaged binaries passed the locked-session cold-boot fallback.
- Published https://github.com/shebashio/sandbox/releases/tag/v0.4.0 as a prerelease because the Apple archive is signed ad hoc. Verified 16 assets, 15 provenance records, all manifests, three archive layouts and the eight Linux package payloads and architectures. Checked all Linux package URLs publicly.
- Merged shebashio/homebrew-tap#4 normally. Verified Ruby, Homebrew style, launchd output, version commands, binary signatures, and byte equality between the tested Apple archive, published files and the matching formula in the tap. Left the local installation and user sandboxes alone.

### SBX 0.4.0 installed upgrade
- [x] Inventory both daemons, CLI paths, guest data, sessions, snapshots and platform compatibility. Confirm the exact release assets.
- [x] Stage verified binaries and a rollback path. Protect saved and live work before switching each host.
- [x] Upgrade and verify the Mac and workbench daemon, CLI and host access.
- [x] Compare every sandbox and its storage against the baseline and record the result.

#### Installed upgrade review
- The Mac uses Homebrew 0.4.0 via the user CLI link and io.shebash.sbxd LaunchAgent. The installed files matched the tested release and brew test passed. Workbench uses the per-user 0.4.0 Linux package and enabled systemd unit.
- The daemon version is part of vm_fingerprint. Kept private rollback copies of the 0.3.0 binaries, settings, VM disk and memory files. Mac backup at ~/Library/Application Support/sbx-local/pre-0.4.0-20261220 and workbench backup at ~/.local/state/sbx-backups/pre-0.4.0-20261220. Do not mix saved memory with disks from a different point in time.
- Compared complete disk images and memory to the backups before starting the active Mac VM. The two previously stopped VMs remained stopped. Verified all three sandbox identities, lifecycle states, workspaces, policies, host registration, both audit chains and Mac checkpoint 2348b014. The installed workbench daemon passed isolated KVM shared-folder write, save and resume.
- test1-claude booted with the original state disk and workspace. macOS SecurityAgent blocked the new binary in SecItemCopyMatching during the post-boot history check, ahead of starting the original Docker container and npm dev processes. The host port for guest 3000 changed from 56128 to 54674.

### Restore test1-claude after Keychain approval
- [x] Confirm pending commands, guest access, original Claude history and current container and server state.
- [x] Restore only missing workloads using their original settings. Check the UI, API, container, workspace and published Mac port.
- [x] Recheck the fleet and record results.

#### Restore review
- Keychain approval unblocked the original commands. Claude history matched the pre-upgrade checksum. Opened the saved session in Mac Terminal and confirmed a single interactive Claude process. Verified the original container and both development servers.
- Verified the storefront through the Mac browser, all eight products against the workspace catalog, order history access and the health endpoint. Vite required a loopback mapping on 3000 for live reload. Added it alongside 54674 and verified the browser connected. Opened the authenticated SBX dashboard in Chrome under the current login session.
- The original checkpoint and audit chain verified. Fleet IDs and settings matched. The separate workbench test-claude switched to running during these checks and was left alone. Local work-claude remained stopped.

### Security-first Kubernetes and Helm design
- [x] Trace existing SBX isolation, host, agent, networking, storage and hosted authorization boundaries.
- [x] Check KubeVirt, Kubernetes and Helm capabilities in primary documentation. Compare alternatives and identify required proofs.
- [x] Specify the target design, chart boundaries and defaults, delivery stages, risks, rollback and acceptance criteria.
- [x] Review security invariants and product parity. Deliver a plan only, without deployment or cluster changes.

#### Kubernetes design review
- Wrote docs/kubernetes-plan.md covering KubeVirt suitability, runtime changes, two-VM adversarial isolation proof, tenant authorization, storage, Helm, rollback and release gates.
- Reviewed local references and upstream KubeVirt, Kubernetes and Helm documentation. Verified repository-relative links and parsed the illustrative values. No manifests installed, no dependencies changed and no cluster accessed. Feasibility of the isolated secondary network and guest tunnel remains an explicit prototype gate.

### Kiri P0 isolation
- [x] Pin the local Kiri target, capture workload baselines and inspect virtualization, networking and resource constraints.
- [x] Implement a bounded, disposable two-guest isolation prototype and test harness using the SBX gateway.
- [x] Validate allowed and denied traffic, separation, control and gateway failure with independent evidence. Document any unsupported cases.
- [x] Remove only temporary test resources, verify existing data and report results.

#### Kiri P0 review
- Confirmed that the single local ARM64 Kiri node lacks a KVM device and the KubeVirt and Multus APIs. Kept native execution disabled. The offline Helm contract passed both architectures and 24 negative cases.
- Ran the hybrid lab with two disposable hardware-backed VZ guests, actual SBX gateway pods and an independent receiver. Verified peer rejection, synthetic header substitution, 24 negative curl probes, UDP probe arrival, independent NetworkPolicy denial and midstream gateway failure with the other guest still online. Checked socket, payload and completed response counts.
- Passed formatting, strict Clippy, ShellCheck, five safety tests, five Rust example tests and 66 existing gateway and policy tests. Confirmed normal and failure-path namespace removal.
- Rechecked all three original sandbox IDs and states, the saved checkpoint and local health endpoint. No production code, user daemon, cluster configuration or existing sandbox was changed.
- [x] Kiri lacks native KVM. Verified the native isolation matrix separately on workbench below.

### Native P0 on workbench
- [x] Snapshot sandbox inventory and inspect host access, capacity, nested KVM and network separation.
- [x] Choose an isolated topology, verify sources and plan rollback without touching existing services or data.
- [x] Provision dedicated local Kubernetes nodes, KubeVirt and Multus. Verify acceleration and network enforcement.
- [x] Exercise two native guests with SBX gateways against the P0 acceptance matrix, fixing issues and recording gaps.
- [x] Recheck workload identities, health and storage. Document results and safe operations.

#### Native P0 review
- Kept the existing K3s cluster and all SBX installations separate. Provisioned two unprivileged, resource-capped VM services on workbench, with signed Ubuntu overlays, loopback SSH, hardware KVM, K3s v1.37.4+k3s1, KubeVirt v1.10.0 and Multus v4.3.2. Both nodes share one physical host.
- Verified actual KVM vCPU descriptors, tokenless launchers, guest NIC inventory, independent bridge rules and policy denial on a live listener. Explicitly disabled forwarding on the gateway interfaces. Fixed setup for large CRDs and verified changed boot IDs instead of assuming reboot timer precision.
- The same-node and cross-node runs passed with guest root and nested Docker. The clean automated rerun reconciled 20 accepts, 16 connections with payload, 14 authorized completions and 2 interrupted streams, with zero unexpected deliveries. Stale identity, cross-guest control, replay, boot, revocation and gateway removal checks passed. Rerun transcript on workbench in the private lab directory, matrix-1.log, SHA-256 a91cd03c729c1387308c6792a58c98bacf894853e4d6ef6b51b1cb5c28a6e613.
- Removed disposable namespaces and test keys. Verified no VMIs, no attached test bridge ports, healthy KubeVirt and both Multus instances. Left the dedicated lab running. The original cluster still has 15 namespaces and 216 pods. Rechecked the three existing sandbox IDs and states, checkpoint 2348b014 and HTTP 200 on local health.
- Rust formatting, strict example Clippy, 66 existing tests, nine example tests, five Kiri and five native safety tests, Helm offline tests, ShellCheck, local links and whitespace checks passed. This is lab evidence for the controlled topology. Production admission, provider integration, dependency advisories and the general Helm deployment remain separate work.

### P1 Kubernetes product integration
- [x] Check sandbox baselines, dedicated cluster identity and prerequisites. Trace CLI, local web, hosted API, authorization and persistent state.
- [x] Specify a fail-closed operator-controlled backend and common product contract. Separate runtime privilege from user input.
- [x] Implement approved cluster selection, scoped lifecycle and guest access through CLI, web and API with durable operation tracking.
- [x] Verify isolation, lifecycle and denial paths against the dedicated cluster. Check local regressions and original data, remove only P1 test resources.
- [x] Document supported operations, remaining security gates and verification results.

#### P1 review
- The opt-in CLI and authenticated portal use the same closed API and operator profiles. Added lifecycle operations, guest execution, scoped event views, a journal, per-allocation reconciliation and encrypted persistent workspaces in the separate KubeVirt lab.
- Verified browser create with immediate tab close, concurrent replay, conflict and capacity rejection, a controller restart while scheduling and unchanged VMI UID. Verified browser command, stop, event history and viewer restrictions. The authenticated hosted router exercised the same live guest with a signed test identity and rejected a second and a suspended tenant. No public endpoint was added.
- Kept the existing outer memory caps. Sized each guest at 512 MiB to fit the control replicas, separated worker queues and serialized device setup. Fixed resolver file permissions and verified a new DNS denial at the gateway. A certificate enrollment failed closed on a cold start. Switched to explicit public DER validation and checked transfer before handshake. The retry succeeded.
- Confirmed separate claim UIDs, live LUKS mappings, signed guest control and UID 2001. Both test checksums survived stop and cold start, including a retained removal and restore for the CLI workspace. Confirmed the secondary account could see no primary resources and the restricted reader could not mutate or execute.
- Retired only the explicitly marked CLI fixture after verifying namespace, PVC, PV, ownership, command count and detachment. Archived its journal. Disabled both test keys, removed test-only provisioning and protected p1-browser for interactive use. Verified one free slot and HTTP 200 in the live portal.
- Rechecked all original local and workbench sandbox IDs, states, checkpoint 2348b014 and existing local app health. No daemon upgrade, existing cluster mutation or conversion of existing sandboxes. Production failover, full checkpoint recovery, dedicated admission policy and Helm packaging remain outside this lab validation.
- Passed Rust formatting, strict Clippy, 336 regular Rust tests (two ignored by default), the separately invoked live hosted test, 165 web tests, production UI build, both Rust binaries, 15 broker/storage tests, five P0 safety checks, ShellCheck and diff checks.

### P2 — standalone control, recovery and unified inventory
- [x] Verify original sandbox and checkpoint identities and read-only cluster baseline. Scope changes to the dedicated workbench lab.
- [x] Unify the default web inventory and CLI listing across targets. Preserve identity on collisions. Route start, create, status and access to the selected target. Keep missing capabilities explicit.
- [x] Ship a standalone in-cluster SBX web/API binary and strict Helm control chart with two replicas, authenticated TLS, namespace isolation, pinned image, bounded privileges and no local sbxd dependency.
- [x] Verify lifecycle readiness, controller recovery, fencing and disk safety. Distinguish control failover from workload relocation. Never attach a disk to a new writer based only on a timer, pod disappearance or node status.
- [x] Exercise install, authenticated access, replica loss, upgrade, rollback, authorization denial, sandbox boot, command and preservation checks on workbench. Recheck existing workloads. Document topology, rollback and outstanding production gates.

- [ ] Production host and storage failover. The only available workbench lab has one physical machine, one K3s server, a node-local SQLite journal and local block volumes. There is no CSI class, external fence or independent failure domain. Do not relocate a writer under these conditions.

#### P2 review
- The unified portal and CLI include SSH and Kubernetes targets with scoped IDs. Chromium exercised the local controller and the standalone application over a private test transport with mTLS. Verified the real unprivileged command channel and guest startup after the browser closed. The standalone chart serves web/API independently of the Mac with a separately installed restricted runtime.
- Evicted an API pod during creation and replayed the same request on its peer. Verified one operation and one claim. Rolled back and forward to two ready replicas on separate nodes. Tested client pin, missing client, host, origin, CSRF and daemon-route rejection.
- Removed only the disposable guest VMI after syncing and unmounting its workspace. Automatic recovery created a new VMI with the original claim and matching file checksum. Interrupted the operator during another boot. The restarted process reused the VMI and completed the same operation. Verified UID 2001, denied DNS and no guest API token. This is cold recovery on the pinned node.
- Archived the disposable journal and released its test-only allocation after verifying all IDs. The original retained guest had unchanged namespace, PV, PVC and detached disk identity. The SSH sandbox stayed running. A separate pair of local removal events at 09:54 UTC on Dec 21 left the Mac inventory empty. Prior backup directories and a checkpoint exist. No restore or changes to those backups.
- Passed 356 Rust tests with two ignored by default, then ran the opt-in hosted tenant test separately. Passed 172 UI tests, production web build, 28 Python tests, strict Clippy, formatting, ShellCheck, diff checks, Helm lint, 78 rejected chart inputs, package render and live smoke. The package is lab-only. No public ingress, cloud deployment or production rollout.

### Kubernetes agent and session parity
- [x] Inspect cluster identity, free capacity, installed APIs and the existing local template and terminal contracts.
- [x] Add immutable per-sandbox base, Claude, Codex and Gemini selection with an offline pinned guest payload. Verify executable versions as the sandbox UID. Keep credentials out of images and deny guest egress.
- [x] Add a scoped, bounded interactive PTY over the signed serial channel and restricted SSH relay. Require operator access and exact tenant, VM and boot identity. Support resize, real-time input/output, teardown and CLI/browser clients.
- [x] Implement explicit live save and resume with filesystem sync, VM UID and disk checks. Preserve suspended guests across operator restart and never cold-boot on uncertain state. Advertise RAM residency honestly.
- [x] Verify with the private workbench lab, using only marked disposable guests. Test unauthorized access, live state continuity, workspace and inventory preservation, web, CLI and deployed API. Record limitations and results.

#### Agent and session review
- Verified all three agent executables in separate encrypted workbench guests. Claude reached the offline error and Gemini reached its trust prompt after increasing its memory limit. Model requests and authentication remain blocked by design.
- Verified CLI terminal input, interrupt, resize and exit, browser terminal and standalone mTLS WebSocket access as UID 2001. The broker rejected viewer and cross-tenant access. Cross-origin upgrades failed. Save with a connected terminal was rejected.
- Verified a paused VMI survived an operator restart. Resumed through the standalone API. Also exercised Save and Resume in Chromium and matched the original boot ID, system process IDs and start ticks, and workspace checksum. Pause requires the same live node and RAM. Closing the terminal ends its children.
- Passed 378 regular Rust tests with two opt-in tests ignored by default, the separate hosted workbench test, 184 web tests, 49 Python tests, formatting, strict Clippy, ShellCheck, diff checks, the production web build and the Helm suite including 78 rejected inputs. Both deployed replicas passed the authenticated smoke test.
- Archived the test journals and retired only the marked disposable guests with UID, owner, usage and detachment checks. Confirmed test provisioning disabled, one slot free, original p1-browser volume unchanged and workbench test-claude running. The installed Mac binaries were left in place.

### Secure agent access and durable resource release
- [x] Inventory the private workbench lab, resident VM, volume identities, resource headroom and available KubeVirt subresources.
- [x] Bind new agent gateways to reviewed provider HTTPS names only. Require authenticated transport, public addresses, exact TLS names, unprivileged workloads and independent network enforcement. Verify denied paths and real vendor TLS without reading user secrets.
- [x] Persist VM state on a separate encrypted device. Verify hibernation, guest identity, volume fencing, device compatibility and replay handling. Retain legacy allocations without modifying their disks.
- [x] Integrate the broker, CLI, web and API. Expose actual policy and save mode, preserving older guests and failing closed on ambiguous recovery.
- [x] Exercise a disposable isolated guest on workbench. Check before/after process identity, workspace hash, removal of compute and gateway resources, encrypted detachment and service recovery. Verify existing allocations, negative tests and offline regressions.

#### Workbench review
- Migrated a journal copy before switching the broker. Confirmed original VM and PVC UIDs and the retained workspace inode. Helm revision 11 served the updated web/API from both replicas and rejected missing or incorrect mTLS clients.
- On an isolated Claude guest, verified the interactive setup screen, TLS to Anthropic and its expected unauthenticated 401. Confirmed denial of other-provider DNS, raw destinations, metadata, Kubernetes service addresses and absent or mismatched TLS names. The live Rust dialer separately verified certificates for all 12 approved hosts. No vendor login, model inference or host credentials were used.
- Verified three encrypted disk saves. After the first restore, the replacement VM's clock and old network neighbour delayed recovery. Added a verified resume retry path, switched the guest to acpi_pm before hibernation, restored wall time from the new RTC and reset the isolated interface before authenticating. The subsequent browser cycle and CLI save with mTLS API resume completed without intervention. Verified no VMI, launcher, gateway, open mapper or compute lease while saved. The system survived an idle broker restart. A new VMI recovered the same guest boot ID, process ID and start tick, volatile marker and workspace checksum. Final wall time matched the RTC within one second.
- A cold start changed the boot ID and preserved the workspace checksum. Added bounded waiting for asynchronous launcher and bridge detachment. The final Stop succeeded. Archived the marked fixture history and reclaimed only its verified volumes. One new allocation remains available. Existing running guests still use their legacy mode until their next cold start.
- Passed 417 ordinary Rust tests (two opt-in tests skipped), nine gateway example tests plus the live Linux provider test, 191 web tests, 75 Python tests, strict Clippy, formatting, ShellCheck, diff checks and 78 Helm rejection cases. Encrypted hibernation still depends on the original storage node and reviewed hardware. Disconnected shells terminate their children.

### Upgrade the existing workbench test guest
- [x] Confirm the Kubernetes target and original identity. Only test (045c48de49671667510bc90ccde8f43a) is in scope.
- [x] Inspect the live guest read-only, including active sessions, persistent mounts and user-owned files on ephemeral paths. Check storage headroom, operator code and existing volume identities.
- [x] Preserve files before cold shutdown. Check a content and metadata manifest, verify a private rollback copy, then upgrade through the existing broker with the original sandbox ID and workspace PVC.
- [x] Recover the first boot after the node resolver timed out. Enable signed control before gateway enrollment, retry only temporary DNS failures with a fixed limit, and check the installed policy before resuming tests.
- [x] Verify provider-only TLS, negative cases, agent startup and disk hibernation. Check detached resources, a restored process, original file manifest, guest identity, clock, and unaffected inventory. Record results.

#### Existing guest review
- Preserved the sandbox ID, namespace and original encrypted workspace. Verified a private encrypted archive and a byte-identical offline workspace backup on sbx-p0-1. The original workspace held only lost+found. Home and workspace contents, owners and modes matched after upgrade, resume and removal of the temporary proof file and process.
- The first enrollment failed closed when the node timed out resolving claude.ai. Enabled signed control before provider enrollment and bounded temporary resolver retries. The broker passed 70 local tests and four provider checks on the node. Restarted only the idle lab broker and kept a copy of the prior scripts.
- Save released the slot, VMI, launcher, gateway and both disk mappings. A replacement VMI with the same two PVCs restored the original guest boot ID, process invocation, PID, start tick and file digest. Wall time matched the RTC within one second.
- Before and after resume, Claude 2.1.353 ran as UID 2001. Verified TLS reached the Anthropic models endpoint and returned 401 without credentials. Other-provider DNS, unrelated domains, metadata, direct IP traffic, cluster access and absent or incorrect TLS names were denied. No model inference or user credentials were used.
- Both API replicas passed the mTLS checks. The authenticated portal showed test running with agent-https and Disk save. The retained p1-browser volume stayed detached with its original IDs. Checkpoints and backup are node-local.

### Portable workbench checkpoints and cluster-first access
- [x] Read-only baseline of the UID-pinned lab, original workloads, KVM and storage. Never migrate or stop existing guests to test.
- [x] Exercise gated transfer of a sealed, offline checkpoint to the second KVM node. Bind disks, guest identity, hardware, writer exclusion and per-node gateway enforcement. Refuse partial or unverified state. Keep a safe recovery source.
- [x] Make the standalone cluster API the primary CLI route after OAuth sign-in. Authenticate access tokens against explicit issuer, key, audience and operator policy. Keep mTLS and local fallback explicit, never silently redirect a failed cloud operation to the Mac.
- [ ] Verify a minimal authenticated Claude response via the guest gateway if an approved credential exists. Never put keys in exec arguments, logs, files, or checkpoints.
- [x] Exercise live transfers and negative checks on an isolated fixture. Verify original IDs, data and services remain unchanged. Record any missing external requirements.

#### Paired worker review
- Verified the same process invocation, start tick, guest boot ID, tmpfs marker and workspace digest through two saves and resumes between sbx-p0-1 and sbx-p0-2 and back. Both workers are nested on workbench. This requires both nodes and an available operator. It does not tolerate loss of a host.
- Confirmed Claude 2.1.353, verified provider TLS and 401 without credentials, denied unrelated DNS, direct IPs, metadata, Kubernetes and incorrect TLS names on both nodes. The minimal Claude inference probe required sign-in. No usable Claude login or Anthropic credential was available. The first status probe initialized Claude settings. Preserved those two generated files under /var/backups/sbx-claude-auth-check-1797889684 inside test. Added a preflight check and verified no further writes.
- Reclaimed only the marked test fixture, preserved its evidence, confirmed both original allocations and the free slot. The original test VMI, boot ID, volume UIDs, home and workspace manifests were unchanged. Verified p1-browser detached with original inode and volume UIDs.
- After the live round trip, tested and deployed placement-loss, pre-VMI retry, destination verification and disk-space safeguards. Passed 96 Python tests, 399 Rust tests with two opt-in tests skipped, formatting, Clippy, ShellCheck and 84 Helm rejection cases. Verified Helm revision 12 through the Service and both replicas with mTLS and rejected unauthorized requests.
- OAuth has local end-to-end HTTPS and WebSocket coverage. The cluster API remains pinned mTLS until an approved issuer, signing keys, operator subject, client registration, audience and reachable TLS authority are configured. The CLI build is in the worktree. Existing local CLI installation and daemon were left in place.

### Authelia identity with Cloudflare Tunnel transport (supersedes Cloudflare sign-in)
- [x] Verify the existing workbench tunnel, proxy, cluster routing and administrative access. Keep unrelated wildcard applications unchanged.
- [x] Deploy a private Authelia origin for the authentication host with protected key material and enrollment tooling.
- [x] Deploy separate CLI and browser JWT verification. Verify the original mTLS access path on both replicas.
- [ ] Verify Authelia sign-in with the enrolled operator through the two public hostnames.
- [x] Route both hosts from the existing workbench tunnel connector to protected origins. Verify that direct and spoofed requests fail.
- [x] Verify two-factor consent and both grant types on an isolated instance with disposable credentials.
- [x] Verify the two public hostnames after the owner updated Cloudflare Access.
- [ ] Verify live TLS, login and denial paths, retained data and the final deployment. Document remaining operator actions.

#### Authelia deployment review

- Deployed the isolated Authelia and SBX edge containers, exact-host Traefik routes and pinned SSH relay on workbench. Both images rescanned without high or critical findings. The edge has only the public CA and private Unix socket. No cluster client key or public Docker port was added.
- Helm revision 13 verifies the pinned Authelia issuer, operator, API audience and distinct CLI and web clients. Both replicas passed mTLS checks. The original guest remained running with unchanged VMI and volume UIDs.
- Confirmed the login redirect and denial checks from the connector network. Verified password-only rejection, real TOTP, consent, signed five-minute tokens and subject equality in an isolated disposable instance. Removed the test resources. Rust auth tests and gateway race tests passed.
- At initial deployment both public URLs returned HTTP 302 to Cloudflare Access. No Cloudflare settings changed. The owner is disabled until private enrollment. Public sign-in, the browser inventory and the CLI cannot be verified with the real operator yet. The installed 0.4.0 CLI lacks login. The worktree build includes it.

#### Public cutover checks

- [x] Verify that Cloudflare passes both HTTPS hostnames to the intended origins.
- [x] Confirm the running container's owner and MFA enrollment status without reading credential values into output.
- [x] Verify the public issuer, pinned signing key, browser authorization path, CLI device grant and rejection of unauthenticated and spoofed access.
- [ ] Verify the real owner session and inventory after private enrollment and MFA. Preserve the existing cluster and volumes.

#### Public cutover review

- Both public HTTPS hostnames worked through the tunnel. Verified the discovery documents, issuer signing key against the private pin, S256 PKCE and protected cookies. The live browser reached Authelia. A CLI device request was pending approval and issued no token. Anonymous access and a forged bearer were rejected with 401, a cross-origin write with 403 and a malformed callback with 400.
- Tested the live enrollment script in a disposable private terminal on tmpfs. The temporary account became an operator and passed Argon2id verification. The actual mounted user file still contained one disabled account with no operator group or second factor. No live credentials were changed.
- Confirmed the original VMI remained running, volume and guest UIDs matched, and both control replicas were ready.

#### Live operator verification

- [x] Check active membership and serving containers. Open a fresh web authorization request.
- [x] Verify the operator's own second factor, browser consent and authenticated Kubernetes inventory.
- [ ] Authenticate the CLI with the same operator and compare IDs to the browser and the private cluster.
- [x] Exercise management on an isolated sandbox, remove only that fixture, then recheck existing VM and disk identities.

#### Authelia email verification

- [x] Check Cloudflare SMTPS with certificate validation using the clipboard credential privately. Test the enrolled recipient and requested sender without sending unsolicited mail.
- [x] If accepted, keep the credential encrypted on workbench and restrict outbound access to SMTP. Preserve owner information and existing MFA state.
- [x] Validate delivery, the production login path and denial checks after any changes.

#### Standalone portal navigation

- [x] Restore the shared sidebar and mobile drawer. Keep local API controls and background requests out of the Kubernetes portal.
- [x] Provide working sandbox, cluster, operations, network and activity navigation using authorized Kubernetes data. Preserve the selected guest and role constraints.
- [x] Test linked destinations and denial cases, build the embedded assets and roll out without affecting workloads.

#### Shared sandbox detail

- [x] Finish the disposable operator test and verify original guest identities and capacity.
- [x] Trace the standard sbx web detail flow and the Kubernetes data boundary. Keep cluster and guest identity in routes.
- [x] Reuse the same detail shell, tabs, lifecycle actions, terminal and history controls for both targets. Keep unavailable capabilities explicit and protect local daemon access.
- [x] Verify actual data, role checks, routes, and isolation with focused tests and the production build. Check the workbench deployment and preserve existing guests.

#### Review

- TOTP enrollment and web consent confirmed. The operator's CLI grant is still outstanding. The sandbox smoke used the private authenticated API. Verified UID-pinned test-only cleanup and restored the original allocation count.
- Upgraded the broker's indexed journal query. Workbench returned 80 network decisions alongside 66 activity events for the running guest. Verified the detached guest independently.
- The production web build, 210 web tests and 97 native operator tests passed. Helm revision 15 serves identical checked scripts and styles at both workbench replicas and the Service. Private authenticated deep links and inventory passed. Anonymous, wrong certificate, invalid origin and daemon access checks failed closed. Public sign-in starts at the portal root. A direct link without a session returns 401.
- Verified the existing test VM instance UID and all three original disk claim UIDs after rollout. No session was opened on either original sandbox. Authenticated UI interaction was covered by component tests. The live checks used the private client certificate, without the owner's browser credentials.

#### Network parity
- [x] Record validated destination, SNI, rule, reason and counters in a bounded private gateway buffer. Keep secrets and guest payloads out of pod logs.
- [x] Scope collection by guest, boot, and tenant. Serve the normal LogResponse on the standard web stream endpoint with the same authentication and role restrictions.
- [x] Use the standard Network page and per-guest tab with a single stream consumer. Preserve old links, separate unauthorized mutations, and identify missing historical destinations.
- [x] Exercise both verdicts with real traffic on workbench. Verify access denials, deployed assets and preserved data before reporting.

#### Network parity review

- Workbench Helm revision 16 serves the shared Network route on two replicas. Checked deep links and asset hashes through both pods and the Service. Public sign-in redirects and anonymous access to the log returns 401.
- On a disposable unprivileged guest, the gateway permitted HTTPS to `api.anthropic.com:443` and refused DNS for `blocked.sbx.test`. The private log recorded both reasons. Neither destination appeared in pod logs.
- Verified sandbox and fleet snapshots via the authenticated Log RPC and SSE, plus six malformed or unauthorized requests. Replayed actual test rows through both Vue table and drawer views. These checks used private mTLS and component rendering, without the owner's browser session.
- Passed 214 web tests, production build, 102 operator tests, 64 Rust web tests and 21 standalone API tests. The native Linux gateway tests passed with one ignored. The Rust HTTP integration tests needed permission to bind local sockets.
- Reclaimed only the marked fixture and its verified temporary volumes. Both original sandboxes were already retained and remain retained. All three original claim UIDs match, the journal has no broken references and one allocation is free. Historical destinations were never captured and cannot be reconstructed.

#### Kubernetes network rule edits from the shared log

- [x] Share the existing host confirmation, AddRules request and response for authorized operators on sandbox and cluster Network views. Keep local behavior intact and require explicit sandbox and cluster.
- [x] Validate the tenant, role and exact DNS host through the API and broker. Persist per-sandbox overrides, keep the public HTTPS boundary and reject unsafe addresses, patterns and other ports.
- [x] Reconcile Kubernetes NetworkPolicy, pod firewall, TLS pins and the gateway's decision engine on changes and subsequent boots. Acknowledge live changes before reporting success.
- [x] Verify the UI, API, storage and real allows and denies in a disposable workbench VM. Check authorization, restart persistence and cleanup against the original disk identities.

#### Review of Kubernetes network edits

- Workbench's earlyoom service had terminated both isolated nodes. Verified the two offline overlays, made byte-compared private cold backups and restarted the original nodes. Confirmed the cluster, service and all three original claim identities. Both original sandboxes remained retained.
- Shipped the shared AddRules handler, network actions, broker tables and live gateway. The portal runs Helm revision 18 with two ready replicas. The same API handles daemon and cluster changes. Kubernetes accepts exact public HTTPS names scoped to one sandbox. The latest confirmed choice replaces an earlier override.
- Reboot had cleared the lab's temporary mTLS client. Used an isolated ClusterIP release of the same image with private test certificates and the restricted broker mount. No changes to the public issuer, client pins or login. Authenticated checks used this private release. The public root redirected to sign-in and unauthenticated AddRules returned 401.
- Rendered streamed guest rows in the shared Vue component and submitted the actual requests produced by the fleet and drawer confirmations through the mTLS test client. Verified DNS denial, public HTTPS 200, then explicit denial from inside one running VM. Found and corrected gateway revision-local rule IDs. Repeated after cold start and checked the log IDs against AddRules. Tested rejected origins, wrong certificate, anonymous, viewer, wrong tenant, missing and ambiguous cluster, broad rules and private names.
- 227 web tests, 108 broker tests, 132 Rust API and web tests and 34 Kubernetes CLI tests passed. Final Linux gateway example passed 20 tests. One external test in each of the Rust API and gateway suites was ignored. Production web build, formatting and diff checks passed.
- Reclaimed the verified test guest and volumes, removed temporary API resources and credentials, verified the original capacity, empty override tables, live image digests and healthy replicas. No user sandbox was started or stopped.

#### Manage Kubernetes sandbox network rules

- [x] Share the Policies Get, AddRules and RemoveRules endpoints with the local CLI and web portal. Return the template rules and every persisted sandbox override, even without traffic.
- [x] Add atomic override edits by ID, removal by ID or exact host, and per-sandbox inherited rule blocking and restoration. Keep template definitions immutable, public HTTPS limits enforced, and all writes audited and tenant scoped.
- [x] Wire the existing policy commands, OAuth and local profile clients and the shared web sandbox Network tab. Verify stale edits, viewer restrictions, failures and empty states.
- [x] Exercise list, add, edit, remove and restore on an isolated workbench VM with actual traffic. Verify deployment, original disk identities, and cleanup.

#### Review of Kubernetes rule management

- Deployed the backed-up broker update and Helm revision 19 on workbench. Both production replicas use the tested digest with their original trust settings. Updated the separate sbx-workbench executable after backing up the matching old binary. The Homebrew CLI and local daemon are unchanged.
- Mounted the shared Vue Network tab in a live integration test. Sent its 11 policy requests to a private mTLS release of the same image. Confirmed the six Claude defaults, HTTPS 200 after adding an allow, denial after renaming and changing the decision, removal and provider DNS block and restoration from inside the test VM.
- Verified CLI views by name and ID, JSON, add, atomic edit, removal by ID and offline removal by hostname. Matched gateway log IDs to the CLI and API. Rejected stale edits, stale removals, malformed selectors and template deletion. The initial direct post-create probe encountered a busy storage lock. The regular authenticated API confirmed the unprivileged guest and all subsequent commands succeeded.
- The auxiliary viewer and second-tenant SSH accounts lacked enrolled keys. Kept them unchanged and verified viewer read, viewer write denial and cross-tenant isolation directly on the broker. The live portal redirected to login and all three RPCs returned 401 anonymously. Authenticated testing used the private endpoint and the operator profile. No interactive public login was used.
- Passed 426 Rust tests (two ignored), 240 web tests, 113 broker tests and a separate live Vue test. Verified the production web build, release CLI, format and whitespace. Removed the isolated test service, credentials, marked guest and both test disks. Original sandbox states and all three claim identities match. One slot is free with no pending changes or leftover overrides.

#### One installed sbx for local and Kubernetes

- [x] Check the Mac PATH, binaries, profile and OAuth selection, existing sandbox state and live service.
- [x] Give the standard CLI an opt-in private workbench profile without relying on shell exports. Keep explicit profile configuration, OAuth and hosted access isolated.
- [x] Build one release executable, back up both user-bin entries, replace the user-level sbx link with the verified build and retire the second executable. Leave the Homebrew keg and daemon intact.
- [x] Test local and cluster operations and combined inventory via sbx. Verify user sandbox state and remove test-only resources. Document the result.

#### Unified CLI review

- The separate command was a second install of the same CLI. Archived the previous user-bin entries, installed one verified release build under the normal sbx command and kept the Homebrew daemon, helper and keg unchanged. Checked the daemon service definition, doctor and launchd process before and after the smoke.
- Standard CLI discovery reads only the account's private profiles manifest in the normal home. Configured the existing workbench operator mapping there without copying SSH keys. Verified a fresh interactive login shell and combined inventory without environment overrides. Hosted authorization and explicit OAuth routing stay separate.
- Ran temporary arm64 Mac and x86_64 workbench guests concurrently. Verified file round trips, qualified IDs, cross-target refusal, Mac restart and disk save and resume onto the other workbench node. The standard rm command rejects a running Kubernetes guest and retains a stopped one. The Kubernetes fixture used sbx kube create with a test request ID so its disks could be safely reclaimed.
- Both marked guests and their temporary storage were reclaimed. Verified the original empty local inventory, two retained Kubernetes sandboxes, three original PVC UIDs, one free allocation, healthy broker and two API replicas. No existing guest changed state.
- 427 Rust tests passed, two opt-in tests ignored. Formatting, Clippy with warnings denied and whitespace checks passed. The live exercise used the configured operator profile. OAuth routing was covered by the automated suite.

#### Unified CLI release v0.5.0

- [x] Verify the base commit, public repository, tap, signing mode and review gates.
- [x] Review the complete worktree for private material, align package metadata and test the release candidate.
- [x] Sign and push the release branch, open a PR and resolve CI failures.
- [x] Merge the green PR under the approved review path and tag the exact merged revision.
- [x] Withhold v0.5.0 after the post-merge smoke failure and move publishing to v0.5.1.

#### Release review

- PR #48 passed required CI and the Linux x86_64 mandatory resume and SSH checks. All three native rehearsal packages passed. The self-hosted Mac VM smoke job was disabled.
- The repository verified both signed commits and the merged commit. Used the explicitly authorized admin merge for pending code-owner approval after the checks passed. Signed v0.5.0 on the exact tested tree at 0d0f222.
- Post-merge x86_64 KVM CI failed at `run --clone` with ECHILD. Git and PID 1 raced to wait for the same child. Keep the signed v0.5.0 tag intact and withhold publication.

#### Unified CLI patch v0.5.1

- [x] Use the guest reaper for Git, drain stderr before waiting and preserve error diagnostics.
- [x] Test immediate exits, signal termination and pipe pressure with a live Linux reaper.
- [ ] Run the full KVM smoke including cloning and resume.
- [ ] Review and merge the signed patch after green checks, then verify the new signed tag against the tested tree.
- [ ] Verify tagged packages, provenance, release CLI and Homebrew formula before publishing.

#### Patch review

- Git uses the same PID registration as other guest children. The blocking workspace thread drains a bounded stderr tail before receiving the exit status.
- Both Linux musl targets passed Clippy with warnings denied. All 31 Linux guest tests passed in an unprivileged offline arm64 container, including 25 additional repetitions of the clone regression test.
