# Native KubeVirt isolation lab on workbench

This is a disposable engineering experiment on two Linux nodes, both running on **one physical workbench**. The existing workbench K3s installation, its CNI and the installed SBX daemons are outside the experiment. Neither workbench's default kubeconfig nor the Mac's current context is used.

## Inspect or repeat

Connect using the existing SSH alias. From the private lab directory on workbench, run the status check and compare the kube-system UID with the cluster you intended to use. The run command takes this UID explicitly. It requires both nodes and all three preloaded image digests. Keep this cluster dedicated to the lab.

```sh
ssh workbench
cd "$HOME/sbx-native-p0"
scripts/native-p0/status.sh
scripts/native-p0/run.sh '<verified lab kube-system UID>'
```

The [runner](run.sh) takes an exclusive lock and generates fresh state in a private directory on the control node. The [orchestrator](matrix.py) creates exactly three new namespaces. Existing names cause a failure. The cleanup path checks the cluster UID, per-run namespace UID and ownership label before removing each one. A connection failure, hard shutdown or changed UID can leave resources behind. Inspect before retrying. Never purge by prefix. Never run bootstrap commands against an existing general-purpose cluster.

The two outer VMs use transient user services, 5 GiB and 3.5 GiB of RAM, CPU caps and private copy-on-write disks. The workbench user needs KVM access. SSH forwards bind to loopback only. The control connection uses the two nodes' SSH host keys pinned against their QEMU consoles. Only the isolated nodes handle cluster tokens. No tunnel to the Kubernetes API or public service is needed.

After the tests, keep the dedicated cluster available or gracefully shut down its nodes. For maintenance, verify that the status check lists no VMIs, then shut down the worker before the server over the pinned connections. The user services do not auto-start after a workbench reboot. To resume the lab, start node 1, wait for its private socket, start node 2 and repeat the status check. Keep the base disk and both overlay disks together. Never overwrite the base or delete a disk to resolve a lock.

```sh
# Only on workbench, from the private directory, with no test running.
for n in 2 1; do
  ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes \
      -i client -p "5280$n" -o UserKnownHostsFile="$PWD/known" ubuntu@127.0.0.1 \
      "test \"\$(hostname -s)\" = sbx-p0-$n && sudo systemctl poweroff"
done
# On a later startup, after both previous processes have exited.
scripts/native-p0/node.sh 1
test -S lan.sock && scripts/native-p0/node.sh 2
scripts/native-p0/status.sh
```

## Security boundary under test

```text
  disposable guest root / nested Docker
             │
         SBX TAP ── framed Ethernet over per-boot mTLS
             │
  sole virtio NIC on an isolated Multus bridge
             │           no IP on the node bridge, no uplink
             │           nftables limits the address pair and TLS port
       gateway pod ── userspace SBX policy, TLS checks, header substitution
             │
     pod network ── NetworkPolicy ── controlled HTTPS receiver and guard listener
```

Each node has two dedicated bridges. Each active bridge has exactly two members. The VM and its matching gateway stay together, including in the cross-node case where the two **pairs** are on separate nodes. Both segments can use the same addresses. [Bridge rules](segments.sh) allow the pair's ARP and TCP 9443 and block input to the node, node-originated frames and other forwarded traffic. The [gateway setup](wire.sh) disables kernel forwarding inside each pod before assigning the underlay address. There is no privileged gateway container or guest access to a node device. The platform administrator runs the node setup. The trusted KubeVirt and Multus components themselves require elevated permissions.

[Guest control](control.py) uses an authenticated KubeVirt serial console and per-guest SSH signatures on one-use challenges. Each request checks the VMI UID. This deliberately enables serial access for the lab. [The offline Helm contract](../../deploy/helm/sbx-kubevirt-p0/README.md) keeps serial disabled. Cloud-init carries only a public verification key and the disposable console code. The lab exchanges public TLS certificates over this channel. Private TLS keys are generated at each endpoint. The guest has no Kubernetes credential or primary pod interface. The application traffic never passes through kubectl or the API server.

The [gateway example](../../crates/sbx-gateway/examples/kiri_gateway/main.rs) uses the existing SBX stack with a controlled resolver and test-only upstream. The independent receiver checks slot-specific random markers. The client sends a placeholder. No user credentials are used. [The ledger](evidence.py) compares TCP accepts, first payloads, complete responses and interrupted transfers per gateway IP. A disallowed TLS name can open TCP to the already permitted receiver before SNI inspection. It must send **zero payload**. An extra receiver event, including a stray TCP accept, fails the run.

## Native acceptance matrix

| Stage | Required evidence |
| --- | --- |
| Admission and hardware | Two Ready nodes, KubeVirt Deployed, emulation off, Multus on both, matching VMI UID, KVM device allocations and QEMU vCPU descriptors. Check tokenless pods and actual secondary attachments. |
| Same and separate nodes | Guest root and real [nested Docker](nested.sh) each complete verified HTTPS. Exercise cross-slot DNS, blocked names, port restrictions, private DNS answers, literal addresses, node, API, peer, metadata, receiver, host alias and TLS name mismatches. |
| Alternate paths | [Guest tests](guest.py) observe outgoing UDP, alternate DNS, IPv6 and alternate-source traffic. Temporarily route controlled /32 destinations through the actual virtio link, require no replies and restore the routes. Verify pod-level isolation against a second, live TCP listener. |
| Revocation and reuse | Revoke A while streaming. Confirm progress stops, fresh connections fail and B remains available. Present the previous client's actual certificate to a replacement gateway on the same segment. Require explicit TLS rejection before recreating A on the other node. |
| Loss and reboot | Delete B's gateway during transfer. Verify partial data stops and A succeeds. Reboot B with fresh control authorization. Require a different boot ID, no default route, rejected old and cross-VM keys, rejected replay and no new delivery. |

## Workbench evidence

The automated rerun on 2026-12-21 used two fresh guests on worker 2. It then replaced A on worker 1, keeping B on worker 2. The receiver ledger below excludes the independent guard listener.

| Source | Accepted TCP | Sent payload | Complete HTTPS | Interrupted streams |
| --- | ---: | ---: | ---: | ---: |
| A, initial boot | 5 | 4 | 3 | 1 |
| B | 10 | 8 | 7 | 1 |
| A, replacement boot | 5 | 4 | 4 | 0 |
| Total | 20 | 16 | 14 | 2 |

The four rejected SNI checks accounted for the four zero-payload connections. All 14 completed requests carried the expected test marker. The two separate 65,536-byte streams stopped at 1,280 bytes on revocation and 7,936 bytes on pod deletion. The other VM succeeded after each fault. All four guest checks observed five outgoing TAP probes and six outgoing underlay probes apiece with no matching replies. Both placements passed nested Docker and synthetic credential checks. Reusing a stale TLS identity, old and cross-guest control keys, and replaying an already signed job all failed. The guest boot ID changed and the rebooted guest stayed offline.

The experiment exposed two configuration issues. K3s enabled IPv4 forwarding in the gateway network namespaces, so the lab explicitly disables it and verifies the value. A systemd timer can fire later than its requested offset, so the reboot check waits for evidence of a changed boot ID. The lab keeps the independent bridge filtering in place through both failures.

## Provisioning record

The tested setup uses Ubuntu Noble amd64 cloud images with SHA-256 `8b30889c4dd7210ebb9a875fb57ea0a678064afcbeea2c73fc921352dacf8757`. The [node launcher](node.sh) verifies the signed Ubuntu SHA256SUMS against the host's Ubuntu cloud-image keyring. Each node uses its own overlay, a cloud-init seed, QEMU hardware acceleration and a private Unix socket for inter-node traffic.

The [K3s bootstrap](cluster.sh) uses v1.37.4+k3s1 with Flannel bound to the private link. The [operator installation](operators.sh) records the checksums for KubeVirt v1.10.0, virtctl and the Multus v4.3.2 manifest. It pins the Multus image digest, enables namespace isolation and uses the [K3s CNI paths](https://docs.k3s.io/networking/multus-ipams). Use Kubernetes server-side apply for the large CRDs. [Service setup](persist.sh) orders the bridge firewall before K3s on subsequent boots.

The private image archive builder [image.py](image.py) packages the verified Ubuntu QCOW2, a read-only ISO of the Linux gateway and local Docker tools, and the unprivileged gateway container. Images are imported into both lab nodes' private containerd stores. The [test configuration](native.py) pins the tested manifest digests and forbids pulling these images. Different builds require separate verification and new pins. Bootstrap scripts record this lab's specific inputs and assume the verified assets are staged. They are not a generic cluster installer.

## Limits

This proves the measured topology and test cases. It does not certify arbitrary internet egress, tenant admission, malicious cluster administrators, production secret providers or separate physical fault domains. A compromised guest can always read its own guest key. The console assumes a trusted operator, and privileged users could change attachments outside the lab. Keep actual credentials and unrelated workloads out of this cluster. Review upstream advisories and compatibility, enforce admission and expiring identity leases independently, replace console administration with a scoped broker and repeat against the production image before enabling the hosted service.
