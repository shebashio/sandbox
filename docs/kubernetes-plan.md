# SBX on Kubernetes

**P0 · Native isolation tested on a dedicated two-node workbench lab**

The [native runbook and test matrix](../scripts/native-p0/README.md) describe the KVM-backed KubeVirt experiment. Separate Multus links, a node bridge firewall and the SBX gateway enforce the tested paths. Both nodes share one physical workbench. The [Kiri lab](../scripts/kiri-p0/README.md) remains useful for Apple Silicon development. The [Helm prototype](../deploy/helm/sbx-kubevirt-p0/README.md) stays disabled by default. The live experiment uses disposable VMIs with signed serial control and has no hosted service or production credentials.

**P1 · Opt-in workbench lifecycle pilot**

The [P1 runbook](../scripts/native-p1/README.md) covers the CLI, portal, [HTTP API](web-api.md#kubernetes-lab), durable operation journal, two fixed allocations and retained encrypted workspaces. The pilot uses a dedicated node operator and defaults to denied guest egress. It exercises a subset of stages 2 and 3 below. Restore reactivates retained storage. Independent backups, full disk checkpoints and production admission remain open.

**P2 · Standalone control service and limited recovery**

The [workbench release](../scripts/native-p2/README.md) uses a [Helm chart](../deploy/helm/sbx/README.md) to run two web/API replicas on different nodes. The main portal combines all configured targets. The standalone service sees only its cluster. An accepted lifecycle operation survives a disconnected client, API eviction and operator process restart. Guest loss can recover on the original storage node after fencing. Cross-node disk failover, independent control-plane quorum, managed storage and operator redundancy are still production gates. The product decision below describes the target architecture.

**Workbench · Agent templates and interactive sessions**

The [workbench pilot](../scripts/native-p1/README.md#agents-and-interactive-sessions) now boots approved Claude, Codex and Gemini payloads. The CLI and web portal share a tenant-scoped terminal and can pause and resume the same running guest. New agent sandboxes use a provider-specific HTTPS gateway. Disk save hibernates Linux to encrypted storage and releases the VM and gateway. The [paired-worker handoff](../scripts/native-p1/portable.md) can resume on the other KVM node while both hosts are healthy. The [OAuth CLI](../crates/sbx/README.md) can use the standalone service as its primary target. Legacy running guests retain RAM pause and offline networking until a cold restart. Detached terminals end their children.

## Product decision

Use **KubeVirt** to run one hardware-backed Linux VM per sandbox. Keep the existing Mac and Linux drivers. A developer selects an approved cluster in Fleet, chooses an agent and repository, and gets the same terminal, network decisions, activity timeline and lifecycle controls. They never need a kubeconfig. The existing hosted API is the starting point.

The first customer is one organization on a dedicated x86_64 cluster with dedicated KVM workers. Assume arbitrary root inside every guest, including nested Docker, a malicious repository and hostile output. A user must be unable to read another user's disks, use their secrets, reach cluster services or grant themselves access. Start with one sandbox per private network segment. Keep unrelated production workloads off these nodes. Separate mutually distrustful organizations by cluster until a separate tenancy review approves sharing.

**First investment:** a two-VM isolation prototype. A working terminal and an allowed HTTPS request must coexist with a provably blocked direct connection from guest root. If that fails, stop the rollout. The fallback is an authenticated Kubernetes control plane managing dedicated external SBX KVM hosts with the existing gateway. Keep the fallback explicit and opt-in.

| Option | Decision |
|---|---|
| KubeVirt with hardware acceleration | First choice for native VM scheduling, lifecycle and persistent volumes. Requires a new network and guest transport integration. |
| Existing Linux KVM hosts behind a cluster API | Lower change to the VM boundary. Requires a separately operated host fleet. |
| Ordinary agent pods or privileged SBX pods mounting node devices | Reject for this design. The former share the node kernel and the latter give application code host-level responsibilities. |

## What changes from SBX 0.4.0

| Current contract | Proposed change |
|---|---|
| [Driver](../crates/sbx-driver/src/lib.rs) returns a local Ethernet file descriptor and uses host file paths | Introduce a remote runtime interface above the local driver. Model volume references, lifecycle operations, guest streams and capabilities explicitly. Keep local fast paths intact. |
| [Daemon](../crates/sbxd/src/daemon.rs) owns VM lifetime and binds the userspace gateway | A reconciler observes KubeVirt VM and VMI identity across restarts. Extract the gateway and policy logic for a separate per-sandbox process. |
| [Guest API](../crates/sbx-init/src/linux/server.rs) relies on the host vsock CID | Provide a separately authenticated cluster transport for the same guest RPCs. Preserve local vsock behavior. |
| [Hosted backend](../crates/sbx-api/src/backend.rs) uses per-tenant Linux UIDs, Unix sockets and process-local locks | Keep JWT validation, rate controls, metering and audit semantics. Replace UID routing with tenant-scoped identities and durable transactional reservations. Generalize the [web backend](../crates/sbx-web/src/backend.rs) beyond a concrete local client. |
| [Hosted restrictions](web-api.md) forbid arbitrary mounts and publishing ports | Retain them. Add controlled repository import and an optional authenticated preview service later. Keep SSH host enrollment local-only. |

## Trust boundaries

```text
 Web and CLI ── authenticated requests ──► SBX API ──► PostgreSQL + outbox
                                              │                │
                               authorized streams       tenant reconciler
                                              │                │ scoped RBAC
                                    session broker        KubeVirt VM + PVCs
                                              │                │
                                      per-VM gateway ◄══════ guest root
                                              │         private two-peer link
                                     policy + DNS + TLS
                                              │
                                scoped credential broker ──► approved origins

 API, controllers, gateway and storage events ──► independent audit sink
```

Kubernetes administrators, KubeVirt, the node kernel, network provider, storage administrators and the key service remain trusted. A compromised node or cluster administrator may see guest memory or disks. This design makes no confidential-computing claim. The API and broker are high-value targets. Constrain their privileges, isolate them from execution workers and audit their use.

### 1. Prove that traffic cannot bypass SBX

KubeVirt can attach a pod network by default. Standard NetworkPolicy has node-traffic exceptions. A default-deny YAML file alone cannot establish SBX's [existing boundary](security.md). See [KubeVirt interfaces](https://kubevirt.io/user-guide/network/interfaces_and_networks/) and [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/).

* Prototype a platform-provisioned, isolated secondary network per sandbox using Multus and an independently validated network provider. Only the VM and its gateway may join. Multus provides attachment. The provider must enforce separation, anti-spoofing and no node, uplink, DHCP, metadata or shared routing. Disable automatic pod NIC attachment, forbid a primary guest NIC and verify the actual generated interfaces. The launcher pod still needs its own restrictions.
* For the pilot, provision a small fixed number of isolated segments and gateways through the platform configuration. Lease one exclusively to each running VM. The controller cannot create network definitions. Reject exhaustion. Quarantine a segment until the previous VM, credentials, connections and attachment are gone.
* Prototype a tunnel from the guest's virtual Ethernet device to the gateway over this link. Carry framed packets into the existing Rust gateway, with a separately authorized stream for guest control. The only reachable peer on the underlying link is a bounded transport listener. The gateway has no IP forwarding, NAT or generic proxy. Guest root can remove the tunnel and send arbitrary packets. Neither action may create a route. No Kubernetes API server in the packet path.
* Bind each session to tenant, sandbox UUID, VMI UID, boot generation and expiry. Use mutual TLS with one-time, boot-specific enrollment on the isolated link. Pin the broker identity, verify the expected network attachment independently and reject replays. Guest credentials are extractable by root and convey no authority beyond that guest. Prove bootstrap, revocation and replay resistance before allowing real credentials. Leave host vsock disabled in this profile. [KubeVirt vsock](https://kubevirt.io/user-guide/compute/vsock/) requires a separate security review.
* The gateway resolves permitted names itself and checks every destination again after DNS, CNAMEs and redirects. Deny by default. Block loopback, node, pod, service, control plane, private, link-local and metadata destinations even when reached through an allowed name. Include public cluster endpoints. Block direct IP, alternate DNS, arbitrary UDP, QUIC and unsupported IPv6 paths. Disable host-loopback forwarding. Enforce a second restrictive upstream firewall independent of the gateway.
* No credentials in the guest, VM spec, bootstrap disk or Helm values beyond the single-purpose enrollment material. Preserve SBX placeholders. The trusted broker validates destination, tenant, policy revision, HTTP method, path and header, verifies upstream TLS, then injects only the scoped credential. Block cross-origin redirects and credential reflection. Use short-lived grants, per-sandbox CA keys outside the VM and automatic rotation. Provider access can still exfiltrate data to permitted endpoints. Restrict repositories and provider accounts, cap traffic and audit use.
* A dead gateway leaves the guest offline. A stale policy or authorization lease closes connections and blocks new ones. Fail closed on unknown identity, audit backlog exhaustion or missing enforcement. Maintain a separate emergency stop and recovery path.

**Go/no-go test** — use two test identities and two VMs on the same node, then different nodes. From guest root and nested Docker, verify controlled deny cases for peer, node, cluster DNS/API, metadata and direct internet traffic. Test forged addressing, guest network reconfiguration, segment reuse, reboot, gateway loss and policy revocation during a transfer. Use independent network counters and controlled receiving endpoints to prove zero unauthorized delivery. Verify approved HTTPS still succeeds with a synthetic credential absent from guest and logs. If the provider cannot guarantee this topology, keep cluster execution disabled.

### 2. Authorize every operation

* Keep Access JWT checks on the hosted path. For portable installs, add OIDC with issuer, audience, signature, expiry and nonce validation. Use authorization code with PKCE for interactive clients. Map immutable issuer and subject to an approved membership server-side. Require MFA for administrative roles. Never trust a tenant, namespace, endpoint or group supplied by a client.
* Define separate rights for viewing, operating, executing, using secrets, granting egress, snapshotting, restoring and purging. An operator who can run code can read its workspace. Policy or credential expansion requires separate approval. Tenant policy can only narrow platform rules. Deny cross-tenant identifiers consistently, including streams, activity, errors and bulk actions.
* Reauthorize WebSockets and live streams on connection and periodically. Suspension fences new work, closes sessions, revokes grants and halts VMs. Block reconnect with stale tickets. Keep origin, CSRF, request-size and terminal limits. Treat repository content, command output, links and audit text as untrusted.
* Only the tenant reconciler receives a projected, short-lived Kubernetes identity with a namespaced Role. Scope it to the necessary VM lifecycle verbs, VMI observation and approved PVC operations. Add snapshot verbs only with the feature. No tenant Kubernetes access, wildcard grants, general pod creation, Secret reads, RBAC writes, node access, raw consoles, VNC, port-forwarding or arbitrary subresources. Disable token automount elsewhere, including launcher pods where supported. Never project cluster credentials into a guest.
* Treat VM creation as privileged even with scoped RBAC. Independently enforce a closed template at admission on creation and mutation, including generated VMIs, volume sources, network annotations, hotplug and clone paths. Require an authorized allocation, immutable ownership and approved image digests. Reject cross-sandbox volume references, host disks, host paths, user data, service account volumes, host devices, arbitrary kernel arguments, extra NICs and scheduling overrides. Check actual launcher pods separately. Protect policy labels and admission exemptions from the reconciler. Use fail-closed validation with a separate platform owner for cross-object checks.
* Keep API, gateway and controller pods non-root with read-only roots, dropped capabilities, no privilege escalation and runtime-default seccomp. Isolate infrastructure exceptions needed by KubeVirt and the network provider. No blanket privileged SBX namespace. Apply resource quotas, maximum VM sizes, disk, connection and bandwidth caps, taints and enforced placement. Require hardware KVM. Forbid software fallback.

References — [Kubernetes RBAC risks](https://kubernetes.io/docs/concepts/security/rbac-good-practices/), [KubeVirt authorization](https://kubevirt.io/user-guide/cluster_admin/authorization/), [admission policy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/) and [KubeVirt installation](https://kubevirt.io/user-guide/cluster_admin/installation/).

### 3. Keep data durable across failures

* Build x86_64 first. Test [direct kernel boot](https://kubevirt.io/user-guide/virtual_machines/boot_from_external_source/) with SBX init, audit flags, virtio devices and Docker. Validate the Linux guest kernel format for QEMU independently of Cloud Hypervisor. Build a signed bootable disk if needed. Never unpack an untrusted repository or template on a worker host. Verify signature, issuer, digest and build provenance for the kernel, guest, base disks, chart and service images before promotion.
* Use encrypted per-sandbox root, state and workspace PVCs with distinct identities and a single writer. Select a CSI class with snapshots and tested fencing. Prefer [ReadWriteOncePod](https://kubernetes.io/docs/concepts/storage/persistent-volumes/) where supported. Validate device identification and persistent paths for home, Docker and repositories instead of assuming disk order. Default to an empty workspace or approved in-guest Git clone. No host filesystem, host Docker socket or shared writable image cache.
* Persist tenant, placement, immutable sandbox ID, desired and observed generation, template digest, volume UIDs, policy revision, quota reservation and operation status in PostgreSQL. Transactionally reserve capacity and record the operation and outbox entry. Use idempotency keys and generation fences. Reconcile native KubeVirt resources by UID. A restarted controller must rediscover existing VMs. Quarantine ownership mismatches or a missing disk. Never silently create a blank replacement.
* On stop, block new writes, quiesce, flush, shut down gracefully and confirm volume detachment. Report a timeout and retain disks if quiescing fails. On node loss, fence the previous writer before reattachment. A checkpoint captures all disks offline with a verified manifest. Restore to new volumes, validate ownership and integrity, then switch over with rollback. Keep the original until explicit expiry. Reapply current security policy on restore.
* Advertise **cold start with disk persistence** in the first release. KubeVirt [pause](https://kubevirt.io/user-guide/user_workloads/lifecycle/) holds memory on the host. [CSI snapshots](https://kubevirt.io/user-guide/storage/snapshot_restore_api/) protect volumes. Offer memory resume only after testing encrypted RAM capture, compatibility across upgrades, session revocation and live-process continuity. No automatic import of Mac or Cloud Hypervisor saved RAM.
* Helm uninstall, controller deletion and ordinary sandbox removal must retain data. Keep runtime volumes outside the Helm release and avoid cascading owner references to disposable resources. Use retained storage and snapshot classes, off-cluster encrypted backups and protected namespaces. Separate recoverable deletion from an audited purge after retention and approval. Exercise recovery from namespace loss and database rollback. Never promise recovery based solely on an in-cluster snapshot.

### 4. Make the product consistent across web, CLI and API

| Workflow | Planned behavior |
|---|---|
| Connect and list | Add a Kubernetes-backed SBX endpoint to Fleet using HTTPS and identity login. Show authorized clusters alongside local and SSH hosts. Never ask a user for an admin kubeconfig. |
| Create | Pick a signed template, repository and approved size/policy. Return an operation ID and persist progress. Closing a tab or retrying a request produces one sandbox. Show actual bytes transferred and a percentage only if total size is known. |
| Work | Terminal, exec, command activity, network decisions, policy revision, quotas and audit trail scoped to the selected sandbox. Distinguish independently observed gateway/audit events from guest-reported activity that root can falsify. |
| Stop and recover | Show whether stop preserves disk only or supports memory resume. Show checkpoint status, restore verification and retention. Reject unsupported operations in the API as well as the UI. |
| Preview | Initially disabled. Later use authenticated, short-lived access on a separate untrusted-content origin with no SBX cookies or shared parent-domain credentials. No VM ingress, public per-sandbox service or SSH exposure. |

Use the existing RPC semantics for users. Add a capability response and durable operation lookup. Authorize every request, including cluster selection, against the authenticated principal. No raw Kubernetes YAML, arbitrary placement fields or pass-through Kubernetes endpoints. SSH fleet enrollment remains a separate local feature.

## Helm deliverable

**Proposed location** — `deploy/helm/sbx/`. A self-contained Helm chart with `Chart.yaml`, secure `values.yaml`, strict `values.schema.json`, templates, documented deployment profiles, upgrade notes and tests. Ship a signed OCI chart with a compatibility matrix and digest-pinned images. Maintain two release roles so control and tenant components can have separate owners and namespaces.

| Owner | Installs and operates |
|---|---|
| Platform team, separately reviewed | Dedicated KVM workers, KubeVirt and its CRDs, secondary network provider, isolated segments, admission rules, identity trust, encrypted CSI and snapshot support, namespaces, quotas, scoped Roles and bindings, external database, key service and audit destination. |
| Control release | SBX API and web UI, session broker, ClusterIP service, service accounts, restrictive NetworkPolicies, probes, disruption budgets, resource limits, metrics and alert rules. |
| Tenant runtime release | Tenant-scoped reconciler, reserved per-VM gateway capacity, restricted service identities, policy configuration and health checks. Keep trusted components separate from VM namespaces. |
| Runtime controller | Only allocated VM resources, volume claims and approved snapshots. No cluster-scoped installation rights. No SBX CRD required for the first version. |

**Defaults** — provisioning off pending preflight, no anonymous access, no external ingress, no public previews, no raw secret values, default-deny egress, no host mounts, no emulation, cold starts only, retained data. Require explicit identity, issuer, audience, image digests, tenant binding, storage/network class and secret references before activation. Reject unsafe values and unknown fields. Do not accept arbitrary pod snippets or templated overrides. Rotate service credentials automatically at least every 90 days, with short-lived workload identities where possible.

Illustrative chart settings for a first installation, pending implementation

```yaml
role: control
provisioning:
  enabled: false
service:
  type: ClusterIP
ingress:
  enabled: false
security:
  defaultEgress: deny
  requireVerifiedImages: true
  requireHardwareVirtualization: true
storage:
  onDelete: retain
features:
  previews: false
  memoryResume: false
```

Security invariants also apply to objects created outside Helm. A separate platform verifier must attest the installed admission policies, effective runtime RBAC, network isolation test results and storage capabilities for the exact cluster revision. Flipping a value cannot satisfy preflight. Drift invalidates the result, blocks new placements and quarantines affected networks. The API has no Kubernetes token. An issuer or database failure blocks new grants, and each tenant reconciler can only consume its own authenticated work queue.

**Delivery** — render and lint the chart independently. Run schema tests, policy checks, adversarial values tests, secret scans, dependency review, vulnerability scans, SBOM and provenance verification. Check Helm install, rollback and uninstall on a disposable real-KVM cluster. Manage [CRD upgrades](https://helm.sh/docs/chart_best_practices/custom_resource_definitions/) separately. Never let an app upgrade replace the virtualization stack.

For SHE BASH commercial deployments, use a reviewed Flux registration with the application source, its scoped credential reference, namespace, HelmRelease and both registration paths. Use explicit infrastructure dependencies. The chart stays environment-neutral. If exposure is approved, route through the existing Cloudflare Access, tunnel and Traefik path to ClusterIP. Record boundary changes before activation. No second tunnel, NodePort or load balancer. No cluster or environment has been selected for this proposal.

## Delivery gates

| Stage | Demonstration required to proceed |
|---|---|
| 0 · Platform fit | Document threat model, administrator trust, hardware KVM and compatibility matrix. Verify worker capacity, isolated network enforcement, storage encryption, fencing, quotas and incident shutdown on a disposable cluster. |
| 1 · Isolation prototype | Pass the two-VM network tests above, including same-node and cross-node cases. Verify guest control cannot be replayed against another VM. Measure gateway latency and cost per running sandbox. No production secrets. |
| 2 · Durable lifecycle | Create, execute, stop, start, restore and remove via the API. Kill a controller mid-create, retry requests concurrently, exhaust quotas and simulate node loss. Prove one writer, one allocation and preserved files with checksums. |
| 3 · Security and product integration | Exercise web, CLI and API end to end. Attempt cross-tenant actions for every verb, inspect generated workloads, revoke a live session, rotate keys and verify redaction. Confirm background creation survives disconnect and authorized users see only their own events. |
| 4 · Helm pilot | Install from the packaged chart, upgrade, roll back, uninstall and recover. Restore a backup into a clean test environment. Verify no tenant PVC or audit evidence is lost. Publish runbooks and a signed bill of materials. |
| 5 · Production decision | Independent security review, resolved critical/high findings, tested tenant quarantine, verified backups and operator sign-off. Expand architectures, previews, shared tenancy or RAM resume only under separate acceptance tests. |

**Operations** — export append-only audit events to a separately protected destination with actor, tenant, sandbox, operation, policy revision, decision and request ID. Exclude raw arguments, terminal content, credential values and request bodies. Alert on denied internal destinations, admission failures, missing audit delivery, policy drift, gateway loss, duplicate ownership, quota anomalies and stale backups. Track start latency, queue depth, worker headroom and disk consumption.

**Rollback** — disable new provisioning, drain or isolate affected workloads, revoke session and credential leases, retain evidence and restore the previous signed controller/chart against a compatible database schema. Use backward-compatible migrations. If enforcement or storage ownership is uncertain, keep affected VMs fenced until verified. Leave existing local and SSH installations independent throughout the pilot.

**Open decisions after the prototype** — select a validated network and storage provider, decide whether dedicated clusters are affordable per trust domain, agree on retention and recovery objectives, and size concurrency from measured CPU, RAM, storage and gateway overhead. Do not advertise support for an untested managed Kubernetes service.

Standards applied for internal delivery — `ops-gitops`, `ops-ingress`, `sec-secrets` (mandatory).
