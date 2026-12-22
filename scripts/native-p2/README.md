# Standalone SBX control on workbench

The [Helm release](../../deploy/helm/sbx/README.md) serves the real SBX portal and cluster API from two Linux pods. It has no dependency on a Mac, desktop session, local daemon or browser tab. It requires the [existing dedicated runtime](../native-p1/README.md) for guest lifecycle, encrypted storage, the operation journal and the network boundary. Installing the control chart alone on a generic Kubernetes cluster won't provision that infrastructure.

## Connect

Use the [cluster CLI](../../crates/sbx/README.md) to sign in through an
approved issuer once the [OAuth resource server](../../deploy/helm/sbx/README.md#optional-oauth-cli-access)
is configured. The cluster then manages the CLI inventory and all supported
VM commands. A failed request never falls back to a local VM. The lab
ClusterIP and private CA require an administrator-provisioned route and
a trusted HTTPS hostname. Do not publish the broker or disable verification.

The normal dashboard combines daemon, SSH and authorized cluster inventories under **Sandboxes**. Select **New sandbox** and choose **Kubernetes · workbench**. A new VM boots automatically. You can close the tab after acceptance and inspect the operation again. **Command** runs as UID 2001 in the guest. **Stop** cold-shuts down disk guests and keeps both encrypted disks. **Start** boots them again. **Save** preserves running processes. **Resume** can move them to the [paired worker](../native-p1/portable.md). **Remove** retains the volume and its allocation. Choose **Restore** and then **Start** to use it again.

The standalone dashboard exposes only the authorized Kubernetes inventory. The lab identity grants one operator access to a single tenant. Keep this endpoint private. Use the configured HTTPS authority, the dedicated CA and the exact pinned client certificate. Neither a plain browser URL nor a different certificate from that CA grants access. See the [HTTP contract](../../docs/web-api.md#kubernetes-lab) and [CLI examples](../../docs/guide.md#portal-operations). CLI and local portal profiles connect independently to the same restricted operator account.

## Build and install on the private lab

1. Verify the two KVM nodes, KubeVirt, Multus, network tests, operator, existing volume identities and sandbox inventory using the P0 and P1 runbooks. Record the trusted kube-system namespace UID independently as P0_UID. Use only the isolated node's kubeconfig. Check capacity before testing. Keep a protected backup of the journal, disk and host-bound credentials before upgrades.
2. Build on the isolated Ubuntu amd64 builder using the pinned Rust toolchain, reviewed lockfiles and prepopulated dependency caches. The test image contains the installed OpenSSH client, glibc and its shared libraries. Review these packages on the builder. A digest-pinned base alone does not establish provenance for the assembled runtime.

```bash
(cd web && npm run build)
SBX_WEB_REQUIRE_UI=1 cargo build --locked --offline -p sbx-api --bin sbx-cluster
mkdir -p target/p2
crane pull --platform linux/amd64 cgr.dev/shebash.io/static@sha256:a85d6ec120044bf79dafa532c6f974930a067cb24d6fa22a4774a0acb8ad4f49 target/p2/base.tar
python3 scripts/native-p2/image.py
KUBECONFIG=/dev/null bash deploy/helm/sbx/tests/offline.sh
```

3. Transfer cluster.tar privately to both nodes. On each use `k3s ctr images import --no-unpack cluster.tar` and inspect `k3s ctr images ls`. Compare the manifest digest for localhost/sbx/cluster:p2 on both nodes. Add the verified digest reference using `k3s ctr images tag localhost/sbx/cluster:p2 "localhost/sbx/cluster@$DIGEST"` if absent. DIGEST includes the sha256 prefix. Keep the previous verified image on both nodes.
4. Stage scripts/native-p2 and deploy/helm/sbx under root-owned /opt/sbx-p2 on sbx-p0-1. On **first lab installation only**, run `bash scripts/native-p2/identity.sh` as root there with P0_UID exported. It refuses an existing namespace. It creates a restricted namespace, a dedicated Secret and an extra SSH public key with a forced relay command. It leaves the positive and negative test client keys on root-only tmpfs. No key bytes belong in Helm, logs or browser storage.
5. On that same node, verify the actual source IP used by the client and the broker address. The lab smoke test binds the flannel interface on sbx-p0-1. Set OPERATOR_IP to that verified IPv4 address. Verify the restricted namespace UID before any change.

```bash
set -euo pipefail
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
test "$(k3s kubectl get ns kube-system -o jsonpath='{.metadata.uid}')" = "${P0_UID:?}"
test "$(k3s kubectl get ns sbx-control -o jsonpath='{.metadata.uid}')" = "$(cat namespace.uid)"
helm upgrade --install sbx deploy/helm/sbx -n sbx-control \
  -f deploy/helm/sbx/examples/workbench.yaml \
  --set-string "image=localhost/sbx/cluster:p2@${DIGEST:?}" \
  --set-string "operatorCIDR=${OPERATOR_IP:?}/32" --wait --timeout 3m
k3s kubectl -n sbx-control rollout status deployment/sbx
bash scripts/native-p2/smoke.sh
```

The smoke check reads both replicas and the Service, verifies split placement, tokenless pods, an authenticated inventory, missing and unpinned client rejection, host/origin/CSRF checks and unavailable daemon RPC. A realistic lifecycle test also needs an unused slot. Use a dedicated disposable guest, unique request IDs and recorded namespace, VMI, PVC and PV UIDs. Never select a workload by list position. A test-only cleanup requires an explicit provisioning marker and the exact ownership tuple. Ordinary users cannot purge a disk.

## Recovery and limits

- Retry an uncertain lifecycle POST with the same request ID, verb and target. A second replica returns the same operation. Never automatically replay exec. Readiness checks broker inventory and liveness stays independent. A broker outage can temporarily leave zero ready replicas.
- The operator takes an exclusive local lock, journals operations in SQLite and resumes a pending boot after process restart. It verifies the node, namespace, launcher, volume claim, backing file and active LUKS mapping. An exited or missing guest triggers a fresh boot only after the old writer, gateway, bridge interfaces, attachments and device mappings have been fenced. A second loss within five minutes, repeated uncertainty or a failed detach reserves the allocation for inspection. A manual stop takes precedence over a concurrent loss observation.
- For a failed upgrade inspect `helm history sbx -n sbx-control`, verify that the previous image and trust material are still authorized, then run `helm rollback sbx "$REVISION" -n sbx-control --wait`. Verify rollout status and repeat the smoke test. An application rollback never reverses guest state.
- Lab leaf certificates last seven days. Reboot clears the client tmpfs. Provision a fresh versioned Secret, authorized relay key and client identity before expiry. Verify both replicas and remove only the matching retired public key from the restricted account. Revoke compromised access before re-enabling service. Do not rerun first-install initialization or recycle a revoked Secret.
- Both nodes share one workbench. The K3s server and operator journal reside on the first node. Each worker wraps its disk keys locally. If that host is unavailable, leave the disk offline. Never force attach on a timeout. Follow Kubernetes guidance on [node shutdown and fencing](https://kubernetes.io/docs/concepts/cluster-administration/node-shutdown/) and [volume access modes](https://kubernetes.io/docs/concepts/storage/persistent-volumes/#access-modes).
- Production host failover still requires independent failure domains, quorum-backed control and operation state, a replicated encrypted volume provider, external fencing and key recovery, scoped admission and a verified independent restore. The [runtime](../native-p1/README.md) adds interactive agent terminals, provider-specific HTTPS egress and encrypted disk hibernation. Checkpoints depend on the original storage host. Provider authentication remains separate from portal authentication.
