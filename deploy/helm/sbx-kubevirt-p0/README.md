# SBX KubeVirt P0 · offline isolation contract

This chart illustrates the two-VM experiment in the [Kubernetes plan](../../../docs/kubernetes-plan.md). It is **not an installable SBX service or evidence of isolation**. Local Kiri lacks KVM and KubeVirt. The default render is empty. An explicitly enabled render contains exactly two namespaced `kubevirt.io/v1` VirtualMachines, named `<release>-a` and `<release>-b`, both with `runStrategy: Halted`. There is no start option, hook, gateway, workload identity, grant, network definition, service, persistent storage or cluster configuration in the chart.

## Offline review

From this directory, use local Helm and Ruby with its standard library. The tests use no plugins, dependency downloads, Kubernetes clients or server validation. The fixture uses a nonexistent registry and synthetic evidence. Never use it for deployment.

```sh
export KUBECONFIG=/dev/null HELM_NO_PLUGINS=1
helm lint --strict .
helm template lab .
helm template lab . -n p0-guests -f tests/render-only.yaml
helm template lab . -n p0-guests -f tests/render-only.yaml --set lab.architecture=arm64
ruby --disable-gems tests/offline.rb
```

The suite checks exact resource and device shapes, the peer mapping and both CPU profiles. It rejects missing prerequisites, unsafe overrides, bad digests and conflicting allocations. Run both lint and template with schema validation enabled. Lint alone can downgrade a template failure. Neither checks installed CRDs, admission, scheduling, hardware, firmware, image contents or actual connectivity.

## Operator inputs and independent checks

Supply `enabled: true`, a complete `lab` object and all six boolean gates. Use [values.yaml](values.yaml) and the [closed schema](values.schema.json). Inputs contain only identifiers, acknowledgements and digests. Never put secrets, repository credentials, enrollment material or arbitrary manifests in values.

Bind `lab.vmNamespace` to the release namespace and use a separate `lab.gatewayNamespace`. Both must be dedicated, existing lab namespaces. The chart accepts single lower-case DNS labels starting with a letter. For each slot under `lab.a` and `lab.b`, set a distinct `network` and `gateway`. They identify reserved resources, not requested permissions.

An independent platform owner must verify a signed, current report for the exact cluster revision, KubeVirt and network provider versions, workers, namespace UIDs, release, chart and image digests, architecture, admission policies, network UIDs and gateway reservations. Record its SHA256 digest in `lab.evidenceDigest`. Helm copies the reference onto each VM. It cannot authenticate that report, check leases or detect drift. The platform must deny creation or activation without verified evidence, block starts by default, recheck all mutations and quarantine affected segments on drift or loss of enforcement.

| Required gate | Evidence the operator must obtain outside Helm |
| --- | --- |
| `dedicatedHardwareKvm` | Dedicated Linux workers of the selected architecture, functioning KVM hardware and device allocation, KubeVirt emulation fallback disabled, capacity and enforced placement. |
| `admissionEnforced` | Independent fail-closed validation of VM, VMI, launcher and subresource operations, authorized ownership, quotas and approved digests. Deny additional devices, volumes, network changes, hotplug, sidecars, console access, forwarding and unapproved starts. |
| `launcherIsolatedAndTokenless` | Inspect generated Pods for token automount disabled, no projected token, injected credentials or unapproved mounts, and independent restrictions on launcher networking. Disable mesh injection. |
| `privateSegmentsVerified` | Two independently isolated, exclusive two-peer links, anti-spoofing, no node or upstream path and no other members. Prove enforcement on same-node and cross-node placements. |
| `gatewayPeersReserved` | Separate platform-owned peer identities and attachments, authenticated transport, fail-closed policy, independent upstream firewall and emergency fencing. The platform must supply the implementation. |
| `bootImageVerified` | Validate signature, issuer, provenance, architecture, boot firmware, guest tools, absence of reusable credentials and the exact platform-specific disk image digest. |

## Machine profile

Both slots use one architecture, one host-passthrough vCPU each, 1 GiB of guest memory, one virtio disk and one virtio bridge NIC. Budget launcher overhead separately. The chart accepts only a fully qualified, untagged `lab.containerDisk` reference with a dotted registry hostname, repository path and `@sha256:` followed by 64 lower-case hex digits. No registry port, pull secret or writable persistent volume is accepted. Both VMs use the same verified **ephemeral** base disk. Expect to lose guest changes at teardown. No restore, persistence or migration contract is provided.

| `lab.architecture` | Guest | Firmware profile |
| --- | --- | --- |
| `amd64` | x86_64 | q35, BIOS |
| `arm64` | AArch64 | virt, UEFI without Secure Boot or persistent NVRAM |

The architecture and the protected worker label `shebash.io.node-restriction.kubernetes.io/sbx-p0-kvm=true` constrain placement. Require the [Node authorizer and NodeRestriction](https://kubernetes.io/docs/concepts/scheduling-eviction/assign-pod-node/#node-isolation-restriction). Neither a label nor host-passthrough proves acceleration. Require [KubeVirt cluster configuration](https://kubevirt.io/user-guide/cluster_admin/installation/) with `spec.configuration.developerConfiguration.useEmulation` false and confirm actual KVM use. Reject software fallback.

The device list disables automatic pod, vsock, graphics, input, serial-console and balloon attachment and disables disk hotplug. No service-account volume is present. [Launcher token automount](https://github.com/kubevirt/kubevirt/blob/main/pkg/virt-controller/services/template.go) is a Pod field. Check the installed controller's behavior and enforce `automountServiceAccountToken: false` on the result. No VM field here can enforce Pod admission.

## Gateway attachment contract

Each VM requests just its own existing secondary Multus NetworkAttachmentDefinition (NAD) in the VM namespace. The following **VM metadata only** describes the other end. These annotations neither attach a gateway nor grant it access.

| Annotation under `sbx.shebash.io/` | Meaning |
| --- | --- |
| `gateway-peer` | Reserved gateway namespace and peer name, separated by a slash |
| `gateway-networks` | JSON array containing exactly one [Multus network selection](https://github.com/k8snetworkplumbingwg/multus-cni/blob/master/docs/how-to-use.md) for the peer's `sbx0`, with the matching NAD name and VM namespace |
| `preflight-digest` | Reference to external verification evidence |

Only a separately authorized platform component may apply the verified selection to the matching peer. Recheck identity, NAD UID and exclusivity independently of these annotations. If the provider cannot restrict cross-namespace attachment to that exact peer, reject the topology. Never broaden namespace access. Distinct names can still refer to the same backing segment. Forbid shared bridges, host addresses, IPAM routes, DHCP, uplinks, metadata access and generic forwarding. The peer may expose only the bounded authenticated SBX transport on that link. Its upstream path must enforce SBX policy without NAT or IP forwarding from guests. The launcher Pod can still have a primary network. Inspect actual interfaces, routes and token mounts before accepting a configuration.

Keep starts separately forbidden until the lab owner approves a disposable experiment. Require controlled receivers and independent counters for same-node and cross-node isolation tests, forged traffic, loss of the gateway, revocation, replay and segment reuse. Prove authorized guest control and HTTPS with synthetic credentials separately. The [dedicated workbench experiment](../../../scripts/native-p0/README.md) runs separate disposable VMIs with an authenticated serial test console. That experiment does not exercise this halted chart or approve a production deployment. Fence and drain before changes or deletion, retain external evidence, and quarantine allocations until all previous endpoints and sessions are gone.

Upstream references include the [KubeVirt API](https://kubevirt.io/api-reference/main/definitions.html), [interfaces](https://kubevirt.io/user-guide/network/interfaces_and_networks/), [container disks](https://kubevirt.io/user-guide/storage/disks_and_volumes/#containerdisk), [virtual hardware](https://kubevirt.io/user-guide/compute/virtual_hardware/) and [Arm64 restrictions](https://kubevirt.io/user-guide/cluster_admin/virtual_machines_on_Arm64/). Check the exact target release before any lab review.
