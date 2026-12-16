# SHE BASH Sandbox

Run AI coding agents unsupervised, each in its own **microVM**: own kernel, own
disk, no path back to the host. CLI `sbx`, daemon `sbxd`. Rust throughout.

Design: [docs/design.md](docs/design.md) · Plan: [tasks/todo.md](tasks/todo.md) ·
Tracking: digin project LAB (design page 698, milestones LAB-3…LAB-10).

> Status: **M0–M7 done** (release signing awaits Developer ID secrets) — daemon, API, CLI, fake driver, a
> real Virtualization.framework microVM on Apple Silicon with exec/shell over
> vsock, templates pulled from OCI registries and turned into disks in a
> builder VM after their cosign signature is verified, a per-sandbox state
> disk, workspaces shared live at their host paths (or cloned with `--clone`)
> with commands running as an unprivileged `agent` user, a guest network that
> is only a userspace gateway enforcing the egress policy, published ports,
> credentials that stay on the host, agent templates (`claude`, `codex`,
> `gemini`) with a private Docker engine in the VM, fast resume of stopped
> sandboxes, a hash-chained audit log with OTLP export, a launchd agent, and
> an attested release pipeline (`.pkg`, Homebrew).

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

## Templates

A template is an OCI image: `base` (our own, built from `templates/base`, pinned by digest)
or any reference, e.g. `sbx run ghcr.io/acme/agent@sha256:… .`. The first use
of an image:

```mermaid
flowchart TD
  P[trust rule covers the repository?] -->|no| X[refused]
  P -->|yes| R[resolve tag to one digest]
  R --> V[cosign: valid Fulcio cert + Rekor bundle, signed over that digest, by the rule's identity]
  V -->|no| X
  V -->|yes| A[sbx-image: pull that digest's linux/arm64 manifest + layers]
  A --> B[verify each blob's sha256 and size]
  B --> C[flatten layers on the host in Rust: whiteouts, no '..', nothing written through a symlink]
  C --> D[inject /.sbx/sbx-init; write one tar]
  D --> E[builder VM: root read-only, tar read-only, empty 8 GiB sparse disk]
  E --> F[mkfs.ext4, extract tar, e2fsck]
  F --> G[templates/&lt;key&gt;.img, key = image digest + sbx-init digest + disk format]
```

### Agent templates

`claude`, `codex` and `gemini` are the `agent` image (built from
`templates/agent`: Wolfi with Docker 29, Node.js 26, Python 3.13, git, gh,
ripgrep) plus the vendor's CLI, as in Docker Sandboxes:

```bash
target/debug/sbx secret set anthropic       # once; the key stays on the host
target/debug/sbx run claude .               # Claude Code, approval prompts off
target/debug/sbx run claude . -- --continue # arguments after -- go to the agent
target/debug/sbx run codex ~/src/api        # Codex CLI (secret: openai)
target/debug/sbx run gemini .               # Gemini CLI (secret: google)
```

The CLIs are not in the image. The first `sbx run` in a sandbox installs the
vendor's npm package (`@anthropic-ai/claude-code`, `@openai/codex`,
`@google/gemini-cli`) into `~/.local` on the state disk, so it is there after
`sbx stop`/`start` and can update itself; we redistribute nothing proprietary.
They run with their own approval prompts off
(`--dangerously-skip-permissions`, `--dangerously-bypass-approvals-and-sandbox`,
`--yolo`): the microVM, the egress policy and host-side credentials are the
boundary. `sbx exec` and `sbx shell` on the same sandbox run commands as
usual. The agent templates follow the image's `latest` tag (signature-checked,
digest recorded on the sandbox); `base` is pinned by digest.

**Docker in the sandbox.** sbx-init starts `dockerd` at boot in templates
that have it, restarts it if it dies, and stops it cleanly (containers get
5 s) before the VM powers off. Its socket is `/var/run/docker.sock`, owned by
the agent's group, so `docker`, `docker compose` and `docker buildx` work
without sudo; images and volumes live in `/var/lib/docker` on the state disk.
Containers' traffic leaves through the sandbox's gateway like everything
else, so the egress policy applies to them and to image pulls (the balanced
preset allows Docker Hub, ghcr.io, cgr.dev, quay.io and public.ecr.aws). The
host's Docker is never reachable. Engine log: `sbx exec -u root <sbx> -- cat
/var/log/dockerd.log`.

To try an unpublished build of a template, serve it from a local registry
and point a name at it (`scripts/agent-smoke.sh` does exactly this):

```bash
sbxd --allow-unverified-templates --insecure-registry localhost:5000 \
     --template claude=localhost:5000/sandbox/agent:dev
```

`--template NAME=REF` also redirects a built-in name to a mirror (its trust
rule still applies); `--insecure-registry` uses plain HTTP for that
registry only.

### Trust policy

Templates must be signed (Sigstore keyless / cosign) by an identity the trust
policy names for their repository. Built in: `cgr.dev/chainguard/` signed by
Chainguard's release workflow, and `ghcr.io/shebashio/sandbox/` (our official
templates) signed by this repo's `templates.yml` workflow on `main`. Add your
own in `$SBX_HOME/trust.json`:

```json
{
  "version": 1,
  "rules": [
    {
      "repository": "ghcr.io/acme/",
      "issuer": "https://token.actions.githubusercontent.com",
      "identity": "https://github.com/acme/agent-images/.github/workflows/release.yml@refs/heads/main"
    }
  ]
}
```

`repository` is exact (`ghcr.io/acme/agent`) or a prefix ending in `/`;
`identity` is the certificate subject (a workflow URI, or an email for
interactive signers). Any rule covering a repository is sufficient. sbxd reads
the file at start and refuses to start if it is malformed. Images no rule
covers are refused before any network request; `sbxd
--allow-unverified-templates` admits them unverified for local testing (logged
as `template.unverified`). Images a rule covers are always verified, flag or
not. Verification happens when a disk is built: a disk already built from a
digest is reused without re-checking, so delete `templates/` after removing
trust in a signer.

### Building the official templates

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

### State disk

Each sandbox also gets a **state disk** (64 GiB sparse ext4, cloned from one
empty disk the builder makes once). `sbx-init` mounts it at `/.sbx/state` and
bind-mounts `/root`, `/home` and `/var/lib/docker` from it, seeding `/root`
and `/home` from the image the first time. All survive `sbx stop` / `sbx start`; `sbx rm` deletes
them with the sandbox.

Image contents are never unpacked onto the host, and `mkfs.ext4` (GPL) runs
only inside the guest. A reference pinned by digest whose disk is already built
needs no network. Tags are resolved on every create; the resolved manifest
digest is recorded on the sandbox (`image`).

### Stop and fast resume

`sbx stop` saves the running VM (memory and devices) next to its disks and
`sbx start` resumes it where it was, in well under a second: processes,
`/tmp` and running containers carry on. The saved state is about the size of
the guest memory in use, owner-only, encrypted by Virtualization.framework
with a key held in this Mac's Secure Enclave, and used once. sbxd boots from
the disks instead when the VM changed since the save (new sbxd, kernel or
resources), when the restore fails, or when the screen is locked (the
Secure Enclave key is usable only while you are logged in and unlocked).
Before saving, the guest flushes its disks, so nothing on disk depends on the
saved state. `sbx stop --force` pulls the plug and saves nothing. After a
resume, connections that went through the gateway are reset.

## Install (macOS 14+, Apple Silicon)

From a release: the signed, notarized `sbx-<version>-darwin-arm64.pkg`
installs `sbx` and `sbxd` into `/usr/local/bin` and the guest into
`/usr/local/share/sbx/guest`; or, from the Homebrew tap, `brew install
shebashio/tap/sbx`. Then start the daemon at login and check the machine:

```bash
sbx daemon install    # launchd agent ~/Library/LaunchAgents/io.shebash.sbxd.plist; logs in ~/Library/Logs/sbx/
sbx daemon status
sbx doctor
```

`sbx daemon install --print` shows the agent's plist without installing it;
`sbx daemon uninstall` stops and removes it (`brew services start sbx` is the
Homebrew equivalent). The agent runs only in your logged-in GUI session,
where sbxd can use your keychain and resume saved VMs. To remove the `.pkg`:
`sbx daemon uninstall`, then `sudo rm /usr/local/bin/sbx /usr/local/bin/sbxd`,
`sudo rm -r /usr/local/share/sbx` and `sudo pkgutil --forget io.shebash.sbx`.
Your sandboxes stay in `~/Library/Application Support/sbx` until you delete it.

## Local development (macOS, Apple Silicon)

Prerequisites: Xcode command-line tools (for `codesign`), `rustup`, Docker
(any engine with BuildKit) for the guest build. The Rust toolchain is pinned in
`rust-toolchain.toml` and installs itself.

```bash
make guest          # build guest kernel (Linux 6.18 LTS), builder disk and sbx-init into target/guest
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
target/debug/sbx exec -u root myproject-base -- id
target/debug/sbx rm --force myproject-base
# extra workspaces: PATH[:TARGET][:ro]
target/debug/sbx run base ~/code/myproject ~/code/lib:ro ~/data:/opt/data
target/debug/sbx stop myproject-base
target/debug/sbx rm myproject-base
```

`sbx run` in the same folder resumes the same sandbox (its id is a hash of the
workspace path and template).

### Workspaces

The primary workspace (first path, default `.`) is shared into the VM with
virtio-fs at the **same absolute path**, read-write and live both ways, and is
the default working directory. Extra paths are `PATH[:TARGET][:ro]`. Commands
run as `agent` (passwordless sudo, home `/home/agent` on the state disk) with
your uid/gid, so files it writes are yours; `-u root` runs as root, `-w DIR`
picks the working directory. Extra mounts are fixed when the sandbox is created:
`sbx rm` it to change them. See [design §6](docs/design.md#6-workspace).

`--clone` gives the agent its own copy instead of your live folder (git
repositories only, as in Docker Sandboxes). Your repository is shared
read-only at `/run/sandbox/source`, cloned once onto the sandbox's state disk
and mounted at the same path; uncommitted files stay on the host. `sbx run`
adds a remote `sandbox-<name>` to your repository, and `git fetch
sandbox-<name>` brings the agent's commits back through `git-remote-sbx`, which
is built next to `sbx` and must be on your `PATH`. Fetch only: pushing into a
sandbox is refused. `sbx rm` removes the remote.

```bash
target/debug/sbx run --clone base ~/code/myproject
PATH="$PWD/target/debug:$PATH" git -C ~/code/myproject fetch sandbox-myproject-base
```

### Egress policy

Sandboxes are deny-by-default on the network, as in Docker Sandboxes. Pick a
preset once (`sbx run` asks on a terminal):

```bash
target/debug/sbx policy init balanced     # or allow-all, deny-all
target/debug/sbx policy allow network api.example.com,**.example.org:443
target/debug/sbx policy deny network --sandbox myproject-base github.com:22
target/debug/sbx policy check network example.com   # exit 1 when denied
target/debug/sbx policy ls
```

Deny beats allow. Private networks, the host, link-local and cloud metadata
are blocked under every preset. The `balanced` list is in
`crates/sbx-policy/src/presets.rs`. Changes apply to the next DNS lookup and
connection in every running sandbox.

Inside a sandbox, only TCP gets out, and only where the policy says:

- A name no rule allows does not resolve (NXDOMAIN); an allowed name on a port
  no rule allows is refused (connection reset). Literal IP addresses need an
  IP or CIDR rule.
- TLS connections that ask the server for a different name (SNI) than the one
  connected to are cut unless that name is allowed too.
- UDP (other than DNS to the gateway), ICMP and IPv6 do not leave the VM, so
  `ping` and QUIC fail.
- The host is `host.docker.internal`, reachable only on ports you allow as
  `localhost:PORT`: `sbx policy allow network localhost:3000`.

What sandboxes tried to reach, blocked first, one row per host, rule and
reason:

```bash
target/debug/sbx policy log                 # every sandbox; --limit N per section (default 50)
target/debug/sbx policy log myproject-base --json
target/debug/sbx policy log -f              # each decision as it happens (--json: one object per line)
```

The log is kept in sbxd's memory (up to 4096 rows, least recently seen
dropped first) and starts empty when sbxd restarts; sbxd's own log has every
event as `gateway.conn` and `gateway.lookup`. A sandbox's rows go when it is
removed.

### Published ports

A server in a sandbox is reachable from the host only on ports you publish,
as in Docker Sandboxes. The service must listen on `0.0.0.0` in the guest.

```bash
target/debug/sbx run -p 8080:3000 base .         # at create; ignored when re-attaching
target/debug/sbx port publish myproject-base 3000   # the OS picks the host port
target/debug/sbx port ls myproject-base             # PORT / STATE; --json
target/debug/sbx port unpublish myproject-base 3000 # every host port for sandbox port 3000
```

Published ports listen on 127.0.0.1 unless you name another address
(`0.0.0.0:8080:3000` exposes it to your network). They are kept across
`sbx stop`/`start` (an OS-picked port changes) and released by `sbx rm`.
TCP over IPv4 only.

See [design §7](docs/design.md#7-network-and-egress-policy).

### Secrets

API keys stay on the host, as in Docker Sandboxes. Store one per service,
for every sandbox or for one:

```bash
target/debug/sbx secret set anthropic                 # prompts, input hidden
gh auth token | target/debug/sbx secret set -f github # from a pipe; -f replaces
target/debug/sbx secret set openai --sandbox myproject-base
target/debug/sbx secret ls                            # SCOPE / SERVICE / ENV; --json
target/debug/sbx secret rm github
```

Services: `anthropic`, `cursor`, `droid`, `github`, `google`, `groq`,
`mistral`, `nebius`, `openai`, `openrouter`, `xai` (hosts and env vars in
`crates/sbxd/src/secrets.rs`; `sbx secret ls --json` lists them). Values go to
the login keychain (service `dev.shebash.sbx`); `SBX_SECRET_STORE=file` keeps
them in `$SBX_HOME/secrets.json` (0600) instead, which is the only store on
Linux. A sandbox-scoped secret wins over a global one and goes with `sbx rm`.

Inside the sandbox the agent sees only a placeholder in the variable it
expects (`ANTHROPIC_API_KEY`, `GH_TOKEN`, …) and a per-sandbox CA in its
trust store. HTTPS to that service's hosts, and only those, is terminated by
sbxd's gateway with a certificate from that CA; the placeholder is replaced
by the stored value in the service's auth header (Bearer, Basic or its own
header) and the request is re-encrypted to the real host, verified against
the macOS trust settings. Everything else is relayed untouched. A
placeholder in the URL or in another header is refused with a 403, so it
cannot be bounced into a query string or a header the service echoes.
`sbx policy log` shows which secrets each connection used (names only), and
`set`/`rm` apply to the next request in running sandboxes.

The CA's key is `$SBX_HOME/sandboxes/<id>/ca.key` (0600) and never leaves the
host. Not covered yet: secrets for services outside the list, responses that
echo the real value back, and HTTP/2 to intercepted hosts (ALPN offers
HTTP/1.1 only, which every listed API accepts).

### Audit log

sbxd appends every security-relevant event to `$SBX_HOME/audit/audit.jsonl`:
sandbox lifecycle and `exec` (program, user), secret and policy changes,
template verification, published ports, and every connection, lookup and
credential injection the gateway allowed or refused. Each line carries the
SHA-256 of the line before it, so editing, removing or reordering lines is
detected:

```bash
target/debug/sbx audit verify          # audit log intact: 1234 events (seq 1-1234) in 1 file
target/debug/sbx audit verify --json
```

To keep a copy off the machine (which also catches lines cut off the end),
export the events as OpenTelemetry logs:

```bash
target/debug/sbxd --otlp-endpoint http://collector.example:4318/v1/logs
# or the standard variables: OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_EXPORTER_OTLP_HEADERS
```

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
make smoke   # boots real VMs: template build + cache, state disk persistence, exec, exit codes, no NIC, stop/start (resume) /rm
make smoke-agent  # the agent image from its lockfile via a local registry: sbx run claude/codex/gemini, Docker in the VM
make fuzz    # coverage-guided fuzzing, FUZZ_TIME=60 seconds per target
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
the rest on macOS; the job refuses to release without the Developer ID
secrets listed in the workflow. Every file gets a GitHub artifact
attestation (`actions/attest`, SLSA Build Level 2), which is verified
(`gh attestation verify --signer-workflow …/release.yml`) before a **draft**
release is created; publishing it, and copying `sbx.rb` into the
`shebashio/homebrew-tap` repository, are done by a person. Check a download
with:

```bash
gh attestation verify sbx-0.1.0-darwin-arm64.pkg --repo shebashio/sandbox
```

While this repository is private, Homebrew can only fetch the tarball with a
`HOMEBREW_GITHUB_API_TOKEN` that can read it.

## Security notes

- **Boundary**: each sandbox is a hardware-virtualized VM. Its channels to
  the host are vsock (the guest API accepts connections only from the host
  CID) and one virtio-net device whose other end is sbxd's userspace gateway,
  not the host's network: no bridge, NAT or vmnet. Every DNS answer and TCP
  connection is decided there against the egress policy; the gateway resolves
  names on the host and checks the resolved addresses again, so DNS rebinding
  cannot reach private, loopback or metadata addresses.
- **Local API**: `sbxd` listens on `$SBX_HOME/sbxd.sock` inside a `0700`
  directory; the socket is `0600` and every call is checked against the
  caller's uid (`SO_PEERCRED`/`getpeereid`). sbxd refuses to start if
  `$SBX_HOME` is readable by others.
- **Workspaces**: only the directories you name are shared, mounted
  `nosuid,nodev`. Refused: files, `/`, your home directory and its ancestors,
  credential directories in home (`.ssh`, `.aws`, `.config`, `.docker`,
  `.gnupg`, `.kube`, `Library`, …) and socket directories. Mount targets cannot
  land on or above guest system paths. `:ro` is set on the VZ share itself as
  well as on the guest mount.
- **No host environment crosses into the guest**: exec forwards only `TERM`,
  plus sbxd's own CA-bundle variables and secret placeholders.
- **Secrets**: stored values never reach the guest (env, disk, logs or the
  API); only placeholders do. The gateway swaps them in only for HTTPS to the
  service's own hosts, after verifying the real server, and logs the service
  name, never the value. Each sandbox has its own CA, valid only for it; the
  private key stays on the host.
- **Logs**: structured JSON to stderr with `event`, `sandbox` fields; exec logs
  the program name only, never the arguments (they can carry secrets).
- **Guest user**: commands run as `agent`, which has your host uid/gid
  (virtio-fs on VZ has no id mapping) and passwordless sudo, as in Docker
  Sandboxes: the VM is the boundary, not the guest user. Only `agent` and
  `root` are accepted for `-u`.
- **Agents and Docker**: agent CLIs run with their own approval prompts off,
  and the agent can use the in-VM Docker engine (root in the guest, as sudo
  already is). Neither widens the boundary: containers share the VM's
  kernel, network gateway and policy, and the host Docker socket is never
  shared. The launcher lets npm run only the vendor package's install script.
- **Templates**: signature-verified with the Sigstore public-good trust root
  (fetched over TUF) against the trust policy, over the exact digest that is
  then pulled. Blobs are stored only under their verified sha256 (a registry
  cannot choose file names); downloads stop at the size the manifest declared;
  layer count and total size are capped.
- **Advisory exception**: `RUSTSEC-2023-0071` (rsa, Marvin) is ignored in
  `deny.toml` / `.cargo/audit.toml`: it reaches us only through sigstore's
  unused interactive-signing dependency (`openidconnect`); sbxd does no RSA
  private-key operations.
- **Supply chain**: every crate vetted with Sonatype before it was added;
  `cargo deny` blocks copyleft licences and unknown sources; the kernel
  tarball is pinned to a sha256 from kernel.org's signed checksum list; the
  build base image is pinned by digest.

## Operations

| Symptom | Look at |
|---|---|
| `guest did not become ready` | `$SBX_HOME/sandboxes/<id>/console.log` (kernel + sbx-init output) |
| `cannot mount state disk` (sandbox powers off at boot) | sandbox `console.log`; the state disk is `sandboxes/<id>/state.img` |
| `builder VM failed to make the disk` | `$SBX_HOME/templates/builds/<key>.console.log` (kept on failure) |
| `no trust rule covers …` | add a rule to `$SBX_HOME/trust.json` and restart sbxd |
| `refusing …: signature verification failed` | the message lists who did sign; check the image and your rule's `identity`/`issuer` |
| `cannot pull …` | network or registry; private registries are not supported yet (anonymous pulls only) |
| Agent gets 401 from its API in a sandbox | `sbx secret ls` (scope), `sbx policy log` (`secrets` column), sbxd log `gateway.secret` events |
| TLS errors to an AI API in the sandbox | the tool must trust `/etc/sbx/ca.pem` (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` are set); sbxd log `gateway.intercept` |
| `docker: Cannot connect to the Docker daemon` | engine still starting (a few seconds after boot) or crashing: `/var/log/dockerd.log` in the sandbox (as root) |
| `sbx run claude` stops at `installing … failed` | `sbx policy log` (registry.npmjs.org must be allowed); the npm output is printed above the error |
| `invalid VM configuration … entitlement` | `sbxd` not signed: `make sbxd` |
| `sbx daemon status` says loaded but not running | `~/Library/Logs/sbx/sbxd.log`; launchd restarts a crashed sbxd every 10 s at most |
| `sbxd is already running` | another daemon owns the socket; stop it or use `--home` |
| Sandbox stuck after a crash | `sbx stop --force <name>`, then `sbx start` |
| `sbxd: audit log … run sbx audit verify` at start | the last audit line fails its hash: `sbx audit verify` shows where; keep the file as evidence and move it aside (`audit/audit.jsonl`) to start a new chain |
| `sbx audit verify` reports a break | the log was changed at that line (or a file in the middle removed); compare with your OTLP collector's copy |
| `start` booted instead of resuming | sbxd log `sandbox.resume_skipped`: "permission denied" means the screen was locked (the saved state's key is in the Secure Enclave); "VM changed" means sbxd, the kernel or the sandbox's resources changed |

State lives in `$SBX_HOME` (default `~/Library/Application Support/sbx`):
`sandboxes.json` (records, `0600`), `sandboxes/<id>/` (root disk clone,
console log, state disk `state.img`, `machine-id`, and while stopped the saved
VM `vm.state` + `vm.state.spec`), `images/blobs/sha256/` (pulled layers),
`templates/<key>.img` and `templates/state-<format>.img` (template disks and
the empty state disk; safe to delete, rebuilt on next use), `guest/` (kernel,
builder disk, sbx-init), `audit/` (the audit log; never deleted by sbxd).
