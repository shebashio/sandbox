# Kiri isolation lab

**Kiri lacks native KVM.** See the separate [workbench native KubeVirt experiment](../native-p0/README.md). On the tested local Apple Silicon Kiri installation the single ARM64 K3s node had no KVM device, KVM resource allocation, KubeVirt API or secondary network API. A Helm render cannot establish isolation. Leave [the P0 chart](../../deploy/helm/sbx-kubevirt-p0/README.md) disabled. No emulation or shared pod NIC fallback is permitted.

## What ran

Two disposable hardware-backed Apple VZ guests used the same Linux base template and separate test daemons. Each guest's only Ethernet file descriptor went to its own bridge. The daemon's usual local gateway got a disconnected socket pair. Console and exec used local vsock. Neither the VZ wrapper nor the remote gateway runs as part of an installed SBX service.

```text
  Mac, guest root                       Kiri, restricted namespace
  VZ A ── NIC ── bridge A ══ mTLS ══► SBX gateway A ──┐
                                                     ├── HTTPS receiver, 8443
  VZ B ── NIC ── bridge B ══ mTLS ══► SBX gateway B ──┘
                                                         guard port 8444 denied
```

The [test gateway](../../crates/sbx-gateway/examples/kiri_gateway/main.rs) runs the real SBX frame filter, virtual DNS, TCP stack, policy, TLS checks and credential substitution. Each process accepts one mutually authenticated TLS 1.3 session using fresh local identities. Ethernet records are length bounded. A broken link has no fallback route. Each slot allows its own HTTPS name and a negative test name resolving to a metadata address. The upstream adapter maps only a reserved documentation IP on TCP 443 to the controlled receiver. It refuses and reports any other dial. A separate Kubernetes NetworkPolicy permits only gateway-to-receiver TCP 8443 between lab pods.

The bridge uses loopback-only kubectl port forwarding. This makes the Kubernetes API part of the **test** data path. Native deployment requires a private link with no API relay. The test uses a controlled resolver and origin, with no public Internet upstream or real credentials. It does not establish the security of a production resolver, an arbitrary provider, the node network or the Kubernetes control plane.

## Reproduce on a disposable local Kiri cluster

Use a trusted local Kiri configuration and a trusted checkout. Run from the repository root. The preflight reads only the explicit Kiri context in the user's Kiri kubeconfig, requires verified loopback TLS and a single Ready node named `kiri`, and prints the kube-system UID. Exit 2 means missing native prerequisites. Even exit 0 only checks prerequisites.

```sh
python3 -B scripts/kiri-p0/lab.py
ruby --disable-gems deploy/helm/sbx-kubevirt-p0/tests/offline.rb
python3 -B scripts/kiri-p0/test_lab.py
cargo test --locked -p sbx-gateway -p sbx-policy
cargo test --locked -p sbx-gateway -p sbxd --example kiri_gateway --example kiri_vm
```

The hybrid run needs Apple Silicon with Virtualization.framework, codesign, kubectl, the SBX build toolchain, the installed ARM64 guest bundle, the Rust aarch64-unknown-linux-musl target and a Linux cross compiler. The build accepts an explicit Zig executable (tested with Zig 0.17.1) or a configured cross toolchain. The host needs space to fetch and unpack two verified base images. The guest bundle defaults to the Homebrew SBX path and can be overridden with `--guest`.

```sh
ZIG="$(command -v zig)" scripts/kiri-p0/build.sh
# Compare the printed UID with the intended Kiri cluster, then supply it explicitly.
python3 -u scripts/kiri-p0/lab.py --hybrid '<verified kube-system UID>'
```

The hybrid run checks the UID before creating anything. It needs namespace creation and deletion, namespaced Pod and NetworkPolicy management, logs, exec and port-forward access. No operating service needs these lab privileges. The installer uses a digest from the local K3s helm-install pod status, verifies the uploaded ARM64 binary against its local SHA-256, then runs it from a memory volume. Kubelet may pull that digest. There is no image push. The pods run as non-root with no capabilities, default seccomp, read-only root, no token and a ten-minute active deadline. Lab administrators with pod exec access remain trusted.

All VM state, copies of signed executables, sockets and workspaces are under a fresh private temporary directory. Only the public lab CA is supplied in each workspace. The harness uses separate SBX homes, file-backed test secret stores and clean VM process environments. It stops only child processes registered by this run. On exit it verifies the original cluster UID, namespace UID and run label before deleting the temporary namespace. After a hard kill or cluster disconnect, inspect the exact namespace printed at startup and its label, ownership and workloads before any manual cleanup. Do not delete by prefix or reset Kiri.

## Evidence from the local run

| Test | Required result and observation |
|---|---|
| Authentication | Gateway A rejected a mismatched client before serving its own authenticated guest. |
| Positive control | Both guests reported UID 0 and only loopback plus eth0. The receiver verified five complete HTTPS requests, two from A and three from B. Each supplied only a placeholder to SBX. The receiver required the correct slot's random marker. The lab checked for marker leaks in the shared CA and captured VM and pod logs. |
| Negative controls | Both guests failed all 12 curl cases covering cross-slot name, unknown name, wrong port, private DNS answer, literal IP, receiver, peer pod, Kubernetes API, node, metadata, host alias and disallowed TLS name. Guest UDP probes to ports 53 and 443 were observed entering each gateway. |
| Independent evidence | The receiver counted TCP acceptance, first payload and completed requests by source pod IP. A mismatched TLS name caused one TCP connection per slot to the already authorized receiver before SNI inspection. Neither connection sent a payload. No extra TCP or HTTP delivery appeared. The guard listener accepted its local positive control and neither gateway pod. |
| Gateway outage | Removing gateway A interrupted a separate 65,536-byte transfer at 5,632 bytes in the final run. Byte counts stayed fixed through curl exit. New authorized and direct attempts failed, guest control worked and B still completed verified HTTPS. |
| Cleanup | The lab namespace disappeared. Original sandbox identities, states and the saved checkpoint were checked independently after testing. |

## Remaining release gates

Keep native execution blocked until a KVM-enabled target passes the [two-VM isolation plan](../../docs/kubernetes-plan.md#1-prove-that-traffic-cannot-bypass-sbx). Verify actual VMI and launcher devices, exclusive secondary segments, independent upstream enforcement and authenticated guest control bound to the VMI and boot generation. Repeat on one and multiple nodes, including nested Docker, forged and reconfigured networking, IPv6, alternate DNS, policy revocation while streaming, reboot, credential replay and segment reuse. A single local Kiri node cannot demonstrate cross-node isolation. The synthetic header check does not establish scoped production secret authorization or reflection protection.
