# Kubernetes workspaces on the dedicated lab

P1 is an opt-in pilot on the [native KubeVirt and Multus lab](../native-p0/README.md). It does not enroll an existing cluster, change the active kubeconfig, or move any local or fleet sandboxes. Keep production credentials and sensitive repositories out of this lab.

## Connect

Build the portal and CLI from the same checkout. Select a profile supplied by the lab administrator. Use **Sandboxes** in the dashboard. The [standalone deployment](../native-p2/README.md) also runs without a local daemon.

The [standard CLI](../../crates/sbx/README.md#configure-a-local-profile) and
`sbx web` discover a private manifest at `~/.config/sbx-kubernetes/profiles.json`.
For a session-specific override, set the environment variable as below.
To disable local profile discovery, move the default manifest aside and
unset `SBX_KUBE_PROFILES`.

```sh
(cd web && npm run build)
SBX_WEB_REQUIRE_UI=1 cargo build --locked -p sbx --bin sbx
export SBX_KUBE_PROFILES="$HOME/.config/sbx-kubernetes/workbench/profiles.json"
target/debug/sbx kube clusters
target/debug/sbx kube --cluster workbench list
target/debug/sbx web --no-open
```

Open the printed sign-in link locally and keep it private. The profile file and SSH configuration both need absolute paths, owner-only mode 0600, trusted parent directories and a single hard link. Keep the SSH configuration under administrator control. Use an explicit IdentityFile, BatchMode, pinned host keys and a separate restricted SSH identity for each tenant and privilege level. Never reuse an account across tenants. A profile maps an authenticated principal to the SSH account, so an incorrect mapping can expose that account's workspaces.

```json
{"profiles":[{"tenant":"local","name":"workbench","role":"operator","sshConfig":"/etc/sbx/lab/ssh_config","alias":"p1-workbench"}]}
```

For hosted use in a private test process, replace `local` with the assigned tenant ID such as `t1`. Each tenant has a single role per cluster. Viewers may read inventory, operation status and events. Roles also apply at the broker independently of the client. Remove the profile to revoke new API requests and disable the corresponding authorized key for direct access. An accepted operation keeps running. No SSH endpoint, private key, Kubernetes token or path is sent to the browser. See the [HTTP contract](../../docs/web-api.md#kubernetes-lab).

## Exercise a workspace

```sh
lab() { target/debug/sbx kube --cluster workbench "$@"; }
lab create example --wait
lab list
# Use the sandbox ID shown by list.
lab exec "$ID" -- sh -lc 'id; pwd; date > check; sha256sum check'
lab events "$ID"
lab stop "$ID" --wait
lab remove "$ID" --wait
lab restore "$ID" --wait
lab start "$ID" --wait
lab exec "$ID" -- sha256sum /workspace/check
```

Use `--json` for scripts. If the client disconnects after admission, check `lab operation "$OP_ID"` or list the recent operations. A caller may supply `--request-id` for idempotent lifecycle retries. Exec takes up to 256 arguments in 8192 UTF-8 bytes of compact JSON. It runs as UID 2001, without privilege escalation, inside a transient unit limited to 15 seconds, 64 tasks and 256 MiB. Output is truncated after 1024 bytes. The web command box runs `sh -lc`. Avoid secrets in commands.

New guests have two private LUKS2 block devices. The 512 MiB workspace and
6 GiB Ubuntu system disk survive Stop and Start. Stop is a cold shutdown.
Remove retains both volumes and the name. Restore returns to stopped.
There are three storage allocations and two independent compute slots.
Guests request 512 MiB, or 1024 MiB for Gemini, plus launcher overhead.
Actual scheduling also depends on free memory and storage.

## Agents and interactive sessions

Choose the template at creation. Existing workspaces default to the base image.
Open the sandbox's **Terminal** tab and select **Attach agent** or **Shell**.
**Logs** and **Activity** use the sanitized journal. **Network** uses the
[shared network log](../../docs/web-api.md#network-decisions). Switching
tabs keeps the terminal connected.
The CLI equivalents are shown below. Exit the agent before opening another
session and exit the shell before saving.

```sh
target/debug/sbx --cluster workbench run claude --name review
target/debug/sbx --cluster workbench shell review
target/debug/sbx --cluster workbench save review
target/debug/sbx --cluster workbench resume review
```

The shell runs as UID 2001 in `/workspace` with no capabilities. The broker
requires the owning tenant and operator role. One interactive session owns the
signed serial channel exclusively. Commands and lifecycle changes must wait
until it closes. The session ends after five minutes without input, 30 minutes
total or a lost 20-second lease. Disconnecting terminates its process group.


### Network boundary

Base starts offline. Legacy guests require a cold restart. A new agent starts with
its [reviewed names](../../crates/sbx-gateway/examples/kiri_gateway/agent.rs).
The operator resolves those names at boot, rejects private responses
and pins public IPv4 addresses. It retries temporary resolver errors twice.
If any lookup still fails, the gateway stays closed. The guest enables its
signed console before enrollment so a failed cold start can be stopped and
started again after node DNS recovers. For a failed restore, retry Resume
to keep the checkpoint and its reservation.

In **Network**, operators can choose **Allow host** or **Block host** on
an eligible DNS or HTTPS row. The [standard AddRules endpoint](../../docs/web-api.md#edit-a-host-from-network)
stores one choice per sandbox and exact hostname in the operator journal.
An explicit block masks a template allow. An explicit allow can restore
access. Neither can alter another sandbox or bypass public address checks.
The limit is 64 overrides and 320 pinned addresses per guest. Treat every
approved host as a possible data recipient.

The sandbox's **Network rules** list uses the same Policies Get, AddRules
and RemoveRules RPCs as the CLI. The broker keeps a catalog in
`network_rules.TEMPLATE_HOSTS` for offline reads. When upgrading the gateway,
verify each template against its `agent-hosts` output and update the catalog
in the same rollout. A mismatch prevents opening egress. A replacement
checks both affected hosts before saving the overrides and pending pins
in one transaction. Removing an override restores the inherited decision.

For a running sandbox the operator records the requested revision and
addresses together, updates the gateway pod's NetworkPolicy and firewall,
then publishes the complete policy on private tmpfs. The gateway swaps
the HTTPS pins and rules together and acknowledges the revision. The
private guest link stays connected. Already established sessions may persist.
The broker retries interrupted updates using the same pins on that boot.
If confirmation is pending, inspect the operator journal and gateway health
before relying on the rule. Never edit the pod firewall by hand. On a fresh
boot or disk resume, the operator resolves the effective host list again.
Gateways started before this feature require a restart to pick up the image.

Only the specific gateway pod receives a
NetworkPolicy exception and a matching network-namespace nftables rule for
TCP 443. The VM has no default pod interface. Frames travel over the private
authenticated link. The gateway requires an approved TLS server name
matching the selected IP. It rejects missing or encrypted server names.
Provider TLS terminates at the agent. An agent can send data to any approved
provider. No local credentials are copied.
Use provider login only in trusted deployments. Credentials entered into
an agent can be present in its own files and saved memory.

The gateway records refused lookups and completed or refused connections.
It keeps two private 256 KiB files in memory. The broker samples these every
five seconds and stores up to 2,000 decisions per sandbox in SQLite. The
collector checks the gateway identity, boot and slot. Reads are scoped by
tenant and optionally by sandbox. Protect the database and its backups as
sensitive data. Destinations, TLS names, rule matches, reasons and counters
are visible to authorized readers. Pod logs and the activity journal omit
destinations. Request headers, paths and payloads stay out of both logs.
Rotation, queue overflow or collection failures can leave gaps. Use a
separate audit sink if complete coverage is required.

### Disk save

Save closes the authenticated network link and uses Linux hibernation inside
the VM. The signed setup job prepares an exclusive swapfile and a restore-only
initramfs. It refuses ordinary boot while a restore is outstanding. The
operator checks a clean shutdown, the swap image signature and the original
volume identities. It seals the closed ciphertext digests before releasing
the compute slot. A saved guest needs no pod, VMI, gateway or open mapper.
Resume verifies the original hardware specification, volume UIDs and sealed
ciphertext, then attaches the disks to a new VMI. The signed controller checks
the restored boot ID and thaw receipt before restoring normal boot. Connections
must reconnect through a fresh gateway. The checkpoint is single-use. The [paired-worker configuration](portable.md)
supports resume on the other node. A handoff requires both hosts. It cannot
recover a lost disk, unavailable operator or lost wrapping key.

An already running legacy guest keeps its original RAM pause and deny-all
policy until a cold Stop and Start. Preserve any legacy files outside
`/workspace` before stopping. Do not upgrade by editing the slot journal,
swapping a guest's volumes or unpausing a saved guest outside the broker.

### Stage private template disks

1. On a trusted Linux amd64 build host with Python 3.11+, curl and e2fsprogs,
   run [build_agents.py](build_agents.py) by absolute path from an empty,
   mode-0700 directory outside the checkout. The builder verifies SHA-512 pins
   in [agents.lock.json](agents.lock.json) before extracting selected files.
   It never runs vendor installation scripts. Gemini includes its Node runtime.
   Review vendor terms before distribution. Keep the archives private.
2. Transfer the resulting `agent-<tool>.tar` archives to the dedicated storage
   node. For each approved tool (`claude`, `codex` or `gemini`), import with
   `k3s ctr images import --no-unpack "agent-$tool.tar"`. Inspect the manifest
   digest with `k3s ctr images ls`, verify it against the approved build, then
   tag with `k3s ctr images tag "localhost/sbx/agent-$tool:p0" "localhost/sbx/agent-$tool@$digest"`.
3. Install a root-owned mode-0600 JSON object at
   `/var/lib/sbx-p1/agent-images.json` mapping approved tool names to their
   full `sha256:` digests. Without the file only base guests are available.
   KubeVirt uses preloaded images only. Verify each template boots and passes
   the unprivileged version check. Retain the original mapping and local images
   for existing guests. A changed digest blocks their next boot. Restore the
   approved mapping to roll back, leaving the sandbox identity pins intact.

### Root image and gateway prerequisites

Build the private node from the same signed Ubuntu Noble amd64 cloud image
as P0. Verify the image against Canonical's signed checksums and convert it
on a trusted build host with `qemu-img convert -f qcow2 -O raw noble-server-cloudimg-amd64.img noble.raw`.
Stage it as root, mode 0600, at `/var/lib/sbx-p1/noble.raw` after the initial
operator install and before accepting requests. The broker verifies the raw
SHA-256 in [storage.py](storage.py) during the first encrypted copy. The pin
covers the kernel, initramfs tools and GRUB layout used for hibernation. Keep
the system image and the guest's tools disk consistent across restores.
Allow space for the seed and three fully allocated pairs of encrypted disks.

Package the current gateway as `policy` for both offline and agent templates.
Import it on both nodes, verify the manifest digest and compare it to
`GATEWAY` in [runtime.py](runtime.py). Keep old images for running guests.
Include [network_rules.py](network_rules.py), [network_log.py](network_log.py), [provider.py](provider.py),
the hibernate scripts and the matching [wire.sh](../native-p0/wire.sh)
in the trusted operator installation. No guest or Helm values can supply a
registry, resolver address, endpoint or proxy.

### Upgrading and verifying recovery

Upgrade the API and clients first. Back up the operator journal with SQLite's
backup API. Wait for running operations and terminal sessions to finish.
Under the operator lock the journal upgrade checks retained disks and migrates
compute slots transactionally. Keep the upgraded journal with its disks.
Reverting to the previous schema after any new writes risks losing allocations.
Do not roll back by restoring only the database.

When testing, use a separately marked disposable guest. Confirm access to
the selected provider over authenticated TLS without an API key, check a
different provider is denied and record the guest boot ID, a process start
tick and a workspace checksum. Save, verify both device mappings are closed
and that the namespace has no pods or VMI. Restart the operator while idle.
Resume, check the same three values, compare the RTC and guest wall clock
and verify the gateway again. The VMI UID must change. Do not reuse a consumed
image. An interrupted restore reserves the original allocation. Use Resume
to repeat verification on the same VMI. Inspect identity, disk and clock
errors before intervening. Never force a cold boot of a suspended volume.

## Lab operator

Use a fresh, dedicated P0 lab with persistent network units, verified hardware KVM and pinned node SSH keys. Never target the outer workbench K3s cluster. Do not overlap the P0 matrix with P1. The two-node topology shares one physical host. P1 storage and both VMs are pinned to the first node.

1. Verify the kube-system UID independently. On node 1 verify Ubuntu's cryptsetup, systemd-creds, loop devices, OpenSSL, nft, virtctl, k3s, Python 3.12 and the digest-pinned P0 guest and tools images. Allow room for the KubeVirt control replicas and both guests including launcher overhead.
2. Build the Linux amd64 [gateway example](../../crates/sbx-gateway/examples/kiri_gateway/main.rs) with the locked dependencies. Stage the verified gateway and BusyBox with the [image builder](../native-p0/image.py) using `python3 image.py policy bin/lab=lab bin/sh=busybox bin/busybox=busybox`. For dynamically linked binaries include the loader and required libraries at their runtime paths. Verify the manifest digest as described above and tag by digest. The runtime never pulls a replacement. A different build needs a reviewed digest update.
3. Stage this directory plus P0's `native.py`, `control.py`, `console_agent.py`, `guest.py`, `segments.sh` and `wire.sh` together under root-owned `/opt/sbx-p1`. Provide a single Ed25519 public key in `sbxp1.pub`. Only stage `sbxp1view.pub` or `sbxp1test.pub` for a separately authorized viewer or second test tenant. Stage no private keys. Run `sudo bash /opt/sbx-p1/install.sh "$VERIFIED_UID"` once on node 1. It creates the restricted accounts, network prerequisite and broker. Verify `systemctl is-active sbx-p1` and run the CLI checks above.
4. The trusted root service holds the lab's admin kubeconfig. SSH runs only a restricted relay into its Unix socket. The broker derives the account from kernel peer credentials. It serializes mutations per slot and disk setup across slots. SQLite transactions reserve IDs and survive controller restarts. Each slot has an isolated bridge, tokenless launcher, authenticated gateway link and an explicit upstream policy.

### Recovery and verification

Inspect `journalctl -u sbx-p1`, the operation ID, scheduler events, VMI and claim UIDs before intervention. A failed allocation stays reserved. Check the private network, storage mapping and launcher first. Use Stop to fence a failed cold boot before starting again. For a failed resume, follow the restore procedure above. Never force detach a disk, reformat an existing image, bypass a UID mismatch or clear the journal to resolve a failed operation. If a node disappears, quarantine its allocation and reconcile the original node before any recovery. The list shows journal state. Commands recheck the live runtime.

Before maintenance stop all pilot sandboxes and verify no VMIs or active workspace mappings. Stop the broker and preserve the entire private node disk, credential wrapping key, cluster state and operator journal together. Disable client profiles and restricted keys to withdraw access. Keep the network guard installed while workloads exist. The host-bound credential protects offline workspace files only while the node remains trusted. Independent backup restore, automated node-loss fencing, least-privilege cluster admission and a packaged Helm upgrade path remain production gates.

Run the offline suites from the repository root with `python3 -B -m unittest discover -s scripts/native-p1`, `cargo test --locked -p sbx -p sbx-web -p sbx-api` and `(cd web && npm test)`. For the opt-in hosted route test use only a private t1-only test profile and set `SBX_KUBE_LIVE_ID` and `SBX_KUBE_LIVE_NAME` to the running disposable guest ID and name. Run `cargo test --locked -p sbx-api --lib e2e::kubernetes_live_lab -- --ignored --exact`. It exercises signed test identities over the application router, executes `id -u` in the guest and verifies denial after suspension.
