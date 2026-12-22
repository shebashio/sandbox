# Paired KVM workers on workbench

The standalone Kubernetes service owns the user-facing API. The operator on
`sbx-p0-1` serializes admission and holds the operation journal. No CLI user
needs the broker's credentials. After [OAuth sign-in](../../crates/sbx/README.md)
the CLI uses the cluster by default.

## Handoff

Save hibernates the guest on its current host, checks the suspend header and
releases the VMI, launcher, gateway, disk mappings and slot. It records the
hardware, boot, volume identities and SHA-256 of each closed LUKS device.
A normal Resume or Start of a saved guest selects the other host when the
pair is configured. Stop followed by Start is a cold boot on the current host.

The operator checks both nodes, KVM availability, CPU flags, bridge guards,
the pinned SSH identity, namespace and disk ownership. Separate prebound
local PVs keep each worker's node affinity intact. An isolated worker accepts
only fixed storage, status and gateway actions. It has no API credentials.
The transfer carries closed ciphertext and the volume key through authenticated
SSH. The receiving host rewraps the key with its own systemd host key. No
plaintext key goes in a file, environment, command line or Kubernetes Secret.
Both worker roots and the operator are trusted with guest data.

On return, the operator stages changed ciphertext blocks while reserving disk
headroom. Only after verifying the incoming stream does it update the inactive
copy. It keeps the source closed. Both destination digests must match before
the placement marker is committed. The virtual firmware UUID, kernel, network
device, guest-visible disk order and pinned agent image stay the same.
The broker checks the restored boot ID and wall clock and reauthenticates
the dedicated provider gateway. TCP connections may need to reconnect.

**This is planned movement between healthy workers.** Both VMs share the
workbench host. The journal, Kubernetes server and node-local wrapping keys
are still dependencies. An inactive copy may be stale. Do not force a boot
from it, delete a placement file, relabel a PV or treat a timeout as fencing.
Keep independent backups. Budget for two disk pairs per migrated sandbox
and temporary staging space on the destination.

## Enroll the second lab worker

1. Verify the private cluster UID, node UIDs and host keys out of band.
   Confirm both hosts use the same reviewed kernel, CPU features, KVM,
   KubeVirt, Multus and pinned local images. Check free storage. Reserve
   the dedicated worker bridges and keep guest traffic off the host network.
2. Install the current operator scripts on node one, including
   `portable.py`. On node two stage `storage.py`, `peer_worker.py`,
   `install-peer.sh`, and the P0 `wire.sh` and `segments.sh` under
   root-owned `/opt/sbx-p1`. Use the same versions on both nodes.
3. As root on node one, generate a dedicated Ed25519 transfer identity in
   `/var/lib/sbx-p1/peer.key` with mode 0600. Pass only the public key
   over the verified admin channel to the following one-time installation
   on node two. The script expects a fresh worker and a verified numeric
   private source address. It refuses to adopt an existing firewall.

```sh
bash /opt/sbx-p1/install-peer.sh "$P0_UID" "$WORKER_UID" "$OPERATOR_IP" < "$TRANSFER_PUBLIC_KEY"
```

4. On node one store the independently verified node-two host public key
   in a dedicated `peer.known` file. Use this `peer.conf` in
   `/var/lib/sbx-p1`, substituting the verified destination address. Both
   files must be root-owned and private.

```sshconfig
Host sbx-peer
    HostName WORKER_IP
    User sbx-peer
    IdentityFile /var/lib/sbx-p1/peer.key
    UserKnownHostsFile /var/lib/sbx-p1/peer.known
    GlobalKnownHostsFile /dev/null
    HostKeyAlgorithms ssh-ed25519
    StrictHostKeyChecking yes
    BatchMode yes
    IdentitiesOnly yes
    IdentityAgent none
    ConnectTimeout 5
    ServerAliveInterval 10
    ServerAliveCountMax 3
    ClearAllForwardings yes
    ForwardAgent no
    LogLevel ERROR
```

5. Verify the worker service, firewall baseline and forced command before
   enabling placement. Write a root-only `/var/lib/sbx-p1/peer.json` on
   node one with exactly the same public `cluster` and `node` UUIDs as
   the installer's file on node two. Enable only while idle. Verify
   release and restore in both directions with a disposable workload.

## Checks and recovery

- Record the sandbox ID, guest boot ID, a process start tick and hashes
  of one workspace file and one tmpfs file. Verify every value after each
  resume. Confirm a new VMI on the other node. While saved check for zero
  gateway pods, launchers, VMIs, mappings and compute leases.
- If a resume fails, inspect the operation and disk headroom. Restore the
  original node, trust material and verified bindings, then retry Resume.
  The same operation generation keeps its destination. Uncertain ownership,
  partially created unrecorded bindings and an unavailable writer require
  operator inspection. Do not purge or recreate a claim by name.
- For rollback, finish outstanding restores and return all migrated guests
  to node one before retiring the pair. Keep the placement-aware broker
  until all guests and checkpoints are accounted for. An older operator
  can select a stale volume. Preserve both disk sets and all key envelopes.

## Authenticated Claude check

Use a clean, trusted Claude guest with a dedicated lab account. Sign in
through Claude inside that guest. Close the terminal before testing. The
following check can consume one short model request. It disables tools,
skills, MCP configuration and session persistence, uses an empty temporary
directory, and prints only a fixed status. No API key belongs in the command.

```sh
python3 scripts/native-p1/claude-smoke.py --cluster workbench "$SANDBOX_ID"
```

A login-required result or an unauthenticated HTTP 401 is insufficient to
prove inference. Saved memory and the encrypted home can contain an agent
login. Use only a designated test identity.
