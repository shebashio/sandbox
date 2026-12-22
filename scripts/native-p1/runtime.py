"""Trusted, two-node lab reconciler. Only server-assigned IDs reach the platform."""
import base64
import json
import os
from pathlib import Path
import re
import threading
import time

import storage
import provider
import network_rules
import portable
import hashlib
import uuid
from control import Console, k, run
from native import create, edge_spec, get, preflight, require, vm_spec

STATE = Path("/var/lib/sbx-p1")
GATEWAY = "localhost/sbx/policy@sha256:7197b4a0010e9f69013d9a388f0b8d88620de48ba6d0d59f26e907b15c986037"
LOG_GATEWAY = "localhost/sbx/network@sha256:91313ee8abfcad90e2a7c7607d8ba8250e23d34c6bbfd88ff13cc1a7f5017e12"
LEGACY_EDGE = "localhost/sbx/deny@sha256:85537c7c4076737b568a717b70873a8bba333139698a7e95e2c559af55f863ab"
LEGACY_PROVIDERS = "localhost/sbx/agents@sha256:da7bd92f7c2da14581c9d4bd57a127f8414d698a2a247b99db7c22809934e7eb"
NODE = "sbx-p0-1"
DISKS = threading.RLock()
AGENTS = ("claude", "codex", "gemini")


def agent_images():
    # Operator-owned, local-only image references. A request cannot select a
    # repository, registry, digest, package, mount point or guest command.
    path = STATE / "agent-images.json"
    if not path.exists():
        return {}
    meta = path.lstat()
    require(path.is_file() and not path.is_symlink() and meta.st_uid == 0
            and not meta.st_mode & 0o022, "untrusted template configuration")
    images = json.loads(path.read_text())
    require(isinstance(images, dict) and all(
        key in AGENTS and re.fullmatch(r"sha256:[a-f0-9]{64}", value)
        for key, value in images.items()), "invalid agent image digest")
    return {key: f"localhost/sbx/agent-{key}@{digest}" for key, digest in images.items()}


def encode(data):
    return base64.b64encode(data).decode("ascii")


def write(name, data):
    return f"echo {encode(data)} | base64 -d >{name}\n"


def find(kind, name, *args):
    body = k("get", kind, name, *args, "--ignore-not-found", "-o", "json")
    return json.loads(body) if body else None


def pin(path, value):
    if path.is_file():
        require(path.read_text() == value, "object identity changed")
    else:
        with path.open("x") as f:
            f.write(value)
            f.flush()
            os.fsync(f.fileno())


def firewall():
    current = run("nft", "-s", "list", "table", "bridge", "sbxp1")
    require(current == (STATE / "firewall").read_bytes(), "bridge firewall changed")


def bridges(slot):
    return json.loads(run("ip", "-j", "link", "show", "master", "p1" + slot))


class Runtime:
    def __init__(self, sid, slot, boot):
        require(re.fullmatch("[a-f0-9]{32}", sid) and re.fullmatch("[a-f0-9]{32}", boot)
                and slot in ("a", "b"), "invalid runtime allocation")
        self.sid, self.slot, self.boot = sid, slot, boot
        self.template = "base"
        self.rules = {}
        self.ns = "sbx-p1-" + sid
        self.path = STATE / "instances" / sid
        self.path.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.labels = {"sbx-id": sid}
        self.owner = {**self.labels, "sbx-boot": boot}
        self.durable = (self.path / "system").exists()
        self.key = self.path / ("system.ctl" if self.durable else boot + ".ctl")
        self.upstream = self.path / (boot + ".upstream")
        self.checkpoint = self.path / "checkpoint"
        self.args = ("-n", self.ns)

    @property
    def node(self):
        return portable.location(self.path)

    def ports(self):
        if self.node == portable.PEER:
            return portable.Link(self).status()
        return len(bridges(self.slot))

    def claim(self, name):
        return name + "-peer" if self.node == portable.PEER else name

    def namespace(self, new=False, test_only=False):
        ns = find("namespace", self.ns)
        record = self.path / "namespace"
        if not ns and new and not record.exists():
            labels = dict(self.labels)
            if test_only:
                labels["sbx-test-only"] = "true"
            ns = create("Namespace", self.ns, labels=labels)
        require(ns and ns["metadata"]["labels"].get("sbx-id") == self.sid, "unowned namespace")
        pin(record, ns["metadata"]["uid"])

    def owned(self, kind, name, boot=True):
        obj = find(kind, name, *self.args)
        if obj:
            labels = obj["metadata"].get("labels", {})
            expected = self.owner if boot else self.labels
            require(expected.items() <= labels.items(), "ownership mismatch")
            if boot:
                pin(self.path / (self.boot + "." + kind), obj["metadata"]["uid"])
        return obj

    def provider_policy(self):
        enabled = self.upstream.exists()
        policies = {o["metadata"]["name"]: o for o in get("networkpolicy", *self.args)["items"]}
        require(set(policies) == ({"deny", "provider"} if enabled else {"deny"}), "unexpected policies")
        require(policies["deny"]["spec"] == {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
                "default policy changed")
        if enabled:
            require(policies["provider"]["spec"] == provider.policy(self.owner, self.upstream.read_text()),
                    "provider policy drift")

    def gateway_image(self):
        image = (self.path / (self.boot + ".gateway")).read_text()
        require(image in (GATEWAY, LOG_GATEWAY), "untrusted gateway")
        return image

    def editable(self):
        return self.has_network_file() and self.gateway_image() == GATEWAY

    def policy_edge(self):
        self.namespace()
        edge = self.owned("pod", "edge")
        require(edge and self.gateway_image() == GATEWAY and
                edge["metadata"]["labels"].get("sbx-role") == "edge" and
                not edge["metadata"].get("deletionTimestamp") and
                edge["status"]["phase"] == "Running" and edge["spec"]["nodeName"] == self.node,
                "editable gateway not active")
        container, = edge["spec"]["containers"]
        command = (self.path / (self.boot + ".edge-command")).read_text()
        require(container["image"] == GATEWAY and container["name"] == "edge" and
                container["command"] == ["/bin/sh", "-ec", command], "unexpected gateway")

    def wire(self, pins):
        targets = provider.targets(pins)
        if self.node == portable.PEER:
            require(portable.Link(self).call("wire", targets=targets) is True, "peer link unavailable")
        else:
            options = ["--providers", ",".join(targets)] if targets else []
            run("bash", "wire.sh", *options, "--p1", self.sid, self.slot, timeout=10)

    def publish(self, revision, pins):
        data = network_rules.payload(revision, pins, self.rules).encode("ascii")
        # Keep hostnames out of Kubernetes exec arguments and never publish
        # a partial transfer. Only the edge has access to this tmpfs.
        k(*self.args, "exec", "-i", "edge", "-c", "edge", "--", "/bin/sh", "-ec",
          "umask 077; /bin/busybox cat >/lab/policy.next", data=data, timeout=6)
        require(self.pod("/bin/busybox cat /lab/policy.next") == data, "policy transfer failed")
        self.pod("/bin/busybox mv /lab/policy.next /lab/policy")

    def acknowledge(self, revision):
        for _ in range(8):
            if self.pod("if test -f /lab/applied; then /bin/busybox cat /lab/applied; fi").strip() == revision.encode():
                self.policy_edge()
                return
            time.sleep(.25)
        raise RuntimeError("gateway has not confirmed the policy")

    def apply_policy(self, revision, pins):
        self.policy_edge()
        firewall()
        old = self.upstream.read_text()
        policy = self.owned("networkpolicy", "provider")
        expected = provider.policy(self.owner, pins)
        require(policy and policy["spec"] in (provider.policy(self.owner, old), expected),
                "provider policy drift")
        # A replay may find the outer fence already changed. Never widen the
        # effective path until both outer fences match the new public pins.
        if policy["spec"] != expected:
            meta = policy["metadata"]
            patch = [{"op": "test", "path": "/metadata/" + key, "value": meta[key]}
                     for key in ("uid", "resourceVersion")]
            patch.append({"op": "replace", "path": "/spec", "value": expected})
            k(*self.args, "patch", "networkpolicy", "provider", "--type=json",
              "-p", json.dumps(patch), timeout=6)
        self.wire(pins)
        next_pins = self.upstream.with_suffix(".upstream.next")
        next_pins.unlink(missing_ok=True)
        storage._write(next_pins, pins.encode())
        os.replace(next_pins, self.upstream)
        self.provider_policy()
        self.publish(revision, pins)
        self.acknowledge(revision)

    def open_provider(self):
        if not self.upstream.exists():
            defaults = [] if self.template == "base" else self.pod(
                "/bin/lab agent-hosts " + self.template).decode().splitlines()
            require(tuple(defaults) == network_rules.TEMPLATE_HOSTS[self.template],
                    "template host catalog differs from pinned gateway")
            effective = dict.fromkeys(defaults, True)
            effective.update(self.rules)
            pins = network_rules.resolve([host for host, allowed in effective.items() if allowed])
            network_rules.payload(self.boot, pins, self.rules)
            pin(self.upstream, pins)
        pins = self.upstream.read_text()
        if not self.owned("networkpolicy", "provider"):
            create("NetworkPolicy", "provider", self.ns, "networking.k8s.io/v1", self.owner,
                   spec=provider.policy(self.owner, pins))
        self.owned("networkpolicy", "provider")
        self.provider_policy()
        self.wire(pins)
        self.publish(self.boot, pins)

    def network(self):
        k(*self.args, "patch", "serviceaccount", "default", "--type=merge",
          "-p", '{"automountServiceAccountToken":false}')
        policy = {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}
        if not self.owned("networkpolicy", "deny", False):
            create("NetworkPolicy", "deny", self.ns, "networking.k8s.io/v1", self.labels, spec=policy)
        require(self.owned("networkpolicy", "deny", False)["spec"] == policy, "network policy drift")
        if self.upstream.exists() and not self.owned("networkpolicy", "provider"):
            # Interrupted provisioning may have pinned DNS before creating
            # the policy. Recreate only from the persisted, per-boot pins.
            self.open_provider()
        self.provider_policy()
        config = {"cniVersion": "0.3.1", "type": "bridge", "bridge": "p1" + self.slot,
                  "isGateway": False, "ipMasq": False, "hairpinMode": False, "ipam": {}}
        att = self.owned("network-attachment-definition", "private", False)
        if not att:
            att = create("NetworkAttachmentDefinition", "private", self.ns, "k8s.cni.cncf.io/v1",
                         self.labels, spec={"config": json.dumps(config)})
        if json.loads(att["spec"]["config"]) != config:
            require(not get("pods", *self.args)["items"] and not get("vmi", *self.args)["items"],
                    "network still occupied")
            pin(self.path / "network", att["metadata"]["uid"])
            patch = [{"op": "test", "path": "/metadata/uid", "value": att["metadata"]["uid"]},
                     {"op": "replace", "path": "/spec/config", "value": json.dumps(config)}]
            k(*self.args, "patch", "network-attachment-definition", "private", "--type=json", "-p", json.dumps(patch))
            att = self.owned("network-attachment-definition", "private", False)
        require(json.loads(att["spec"]["config"]) == config, "network attachment changed")
        pin(self.path / "network", att["metadata"]["uid"])

    def platform(self):
        firewall()
        self.require_node()
        self.namespace()
        vm = self.owned("vmi", "guest")
        edge = self.owned("pod", "edge")
        require(vm and edge and vm["status"]["phase"] == "Running" and
                edge["status"]["phase"] == "Running" and vm["status"]["nodeName"] == self.node and
                all("deletionTimestamp" not in o["metadata"] for o in (vm, edge)),
                "runtime not active")
        spec = vm["spec"]
        devices = spec["domain"]["devices"]
        agents = [v["containerDisk"]["image"] for v in spec["volumes"] if v["name"] == "agent"]
        image = self.path / "agent-image"
        require(agents == ([image.read_text()] if image.exists() else []), "agent image changed")
        claims = [v for v in spec["volumes"] if "persistentVolumeClaim" in v]
        expected = [{"name": "workspace", "persistentVolumeClaim": {"claimName": self.claim(storage.CLAIM)}}]
        if self.durable:
            expected_image = self.gateway_image() if self.has_network_file() else (
                LEGACY_PROVIDERS if agents else LEGACY_EDGE)
            require(edge["spec"]["containers"][0]["image"] == expected_image,
                    "gateway image mismatch")
            if self.has_network_file():
                command = (self.path / (self.boot + ".edge-command")).read_text()
                require(edge["spec"]["containers"][0]["command"] == ["/bin/sh", "-ec", command],
                        "gateway role changed")
            require(edge["metadata"]["labels"].get("sbx-role") == "edge", "gateway selector mismatch")
            expected.insert(0, {"name": "noble", "persistentVolumeClaim": {"claimName": self.claim(storage.ROOT_CLAIM)}})
        self.provider_policy()
        require(claims == expected,
                "unexpected workspace claim")
        with DISKS:
            if self.node == portable.PEER:
                portable.Link(self).disks("active")
            else:
                storage.verify_active(self.sid)
                if self.durable:
                    storage.verify_root(self.sid)
        require(not devices["autoattachPodInterface"] and len(devices["interfaces"]) == 1 and
                len(spec["networks"]) == 1 and spec["networks"][0]["multus"]["networkName"] == "private",
                "unexpected VM network")
        pods = get("pod", *self.args)["items"]
        require(len(pods) == 2 and self.ports() == 2, "unexpected segment membership")
        for pod in pods:
            spec = pod["spec"]
            require(spec["nodeName"] == self.node and spec.get("automountServiceAccountToken") is False and
                    not any("projected" in v for v in spec["volumes"]), "unexpected launch credentials")
            status = json.loads(pod["metadata"]["annotations"]["k8s.v1.cni.cncf.io/network-status"])
            require([a["name"] for a in status if not a.get("default")] == [self.ns + "/private"],
                    "unexpected pod network")
            if pod["metadata"]["name"] != "edge":
                require(any(o.get("controller") and o["uid"] == vm["metadata"]["uid"]
                            for o in pod["metadata"].get("ownerReferences", [])), "stale launcher")
                compute = next(c for c in spec["containers"] if c["name"] == "compute")
                require(compute["resources"]["limits"]["devices.kubevirt.io/kvm"] == "1", "no KVM")

    def console(self):
        c = Console(self.ns, self.key)
        require(c.uid.decode() == (self.path / (self.boot + ".vmi")).read_text(), "stale VMI")
        return c

    def pod(self, command):
        return k(*self.args, "exec", "edge", "--", "/bin/sh", "-ec", "umask 077; " + command)

    def require_node(self):
        node = get("node", NODE)
        require(not node["metadata"].get("deletionTimestamp") and
                any(c["type"] == "Ready" and c["status"] == "True"
                    for c in node["status"]["conditions"]), "storage node unavailable")
        pin(self.path / "storage-node", node["metadata"]["uid"])

    def retired(self):
        # An API failure, a different UID, a terminating VMI or an unavailable
        # node can never authorize another writer. The disk fence follows in stop().
        self.require_node()
        self.namespace()
        require((self.path / (self.boot + ".vmi")).is_file(), "missing enrollment")
        vm = self.owned("vmi", "guest")
        if not vm:
            return True
        require(vm["status"].get("nodeName") == self.node and
                not vm["metadata"].get("deletionTimestamp"), "uncertain VMI ownership")
        if vm["status"]["phase"] in ("Succeeded", "Failed"):
            return True
        self.platform()
        require(not self.paused(vm), "unexpected pause")
        return False

    @staticmethod
    def paused(vm):
        return any(c["type"] == "Paused" and c["status"] == "True"
                   for c in vm["status"].get("conditions", []))

    def disk_manifest(self, node=None):
        # Hash only closed ciphertext. No host filesystem parser or guest
        # supplied key is involved, and no mounted volume can be sealed.
        if (node or self.node) == portable.PEER:
            with DISKS:
                return portable.Link(self).disks("digest")
        manifest = {}
        for system in (False, True):
            with DISKS, storage._locked(self.sid, system=system) as w:
                w.idle()
                owner = w.owner()
                w.check(owner)
                require(not w.loop() and not os.path.lexists(w.device), "disk still attached")
                with w.disk.open("rb") as data:
                    digest = hashlib.file_digest(data, "sha256").hexdigest()
                manifest[w.claim] = [owner["pv"], owner["pvc"], digest]
        return manifest

    def verify_checkpoint(self):
        record = json.loads(self.checkpoint.read_text())
        require(record["sid"] == self.sid and record["hardware"] == (self.path / "hardware").read_text()
                and record["disks"] == self.disk_manifest(), "checkpoint changed")

    def place_checkpoint(self, report):
        # A permanent boot-specific decision prevents a retry bouncing back
        # to the previous writer. Only the node and PVC identities may vary.
        record = json.loads(self.checkpoint.read_text())
        source = record.get("node", NODE)
        require(source in (NODE, portable.PEER), "invalid checkpoint placement")
        decision = self.path / (self.boot + ".destination")
        if not decision.exists():
            target = source
            if portable.CONFIG.exists():
                target = portable.PEER if source == NODE else NODE
            if not (self.path / "placement").exists():
                require(self.node == source, "unknown writer")
                storage._write(self.path / "placement", source.encode())
            pin(decision, target)
        target = decision.read_text()
        require(target in (NODE, portable.PEER), "invalid restore destination")
        if self.node == source:
            self.verify_checkpoint()
            if target != source:
                require(not bridges(self.slot), "local segment occupied")
                report("Verifying isolated destination and transferring encrypted disks")
                portable.Link(self).transfer(record, target)
        if target != source:
            require(record["sid"] == self.sid and record["hardware"] == (self.path / "hardware").read_text(),
                    "transfer identity changed")
            actual = self.disk_manifest(target)
            require(set(actual) == set(record["disks"]) == {"system", "workspace"}
                    and all(v[2] == record["disks"][key][2] for key, v in actual.items()),
                    "incoming ciphertext mismatch")
            if self.node == source:
                portable.commit(self.path, target)
        require(self.node == target, "incomplete checkpoint transfer")

    def close_incomplete_restore(self):
        # Only before VMI submission. Recheck ownership and pod/attachment
        # fences on each disk before closing an interrupted partial open.
        require(not (self.path / (self.boot + ".vmi")).exists()
                and not self.owned("vmi", "guest"), "restore already submitted")
        if self.node == portable.PEER:
            portable.Link(self).disks("close")
        else:
            storage.close(self.sid)
            storage.close_root(self.sid)

    def hibernate(self, report):
        require(self.durable, "guest does not support disk save")
        self.require_node()
        self.namespace()
        if self.checkpoint.exists():
            require(json.loads(self.checkpoint.read_text())["boot"] == self.boot, "stale checkpoint")
            self.verify_checkpoint()
            return
        guest = (self.path / (self.boot + ".guest")).read_text()
        offset_file = self.path / (self.boot + ".offset")
        powered = self.path / (self.boot + ".off")
        if not offset_file.exists():
            self.platform()
            report("Preparing the encrypted hibernation image")
            c = self.console()
            ready = c.command(Path("hibernate-setup.sh").read_text())
            require(ready.strip().endswith(("hibernate-ready " + guest).encode()), "wrong boot")
            position = c.command("""read -r _ _ number offset _ < /.sbx-hibernate/identity
start=$(cat /sys/dev/block/$number/start)
echo $(( start * 512 + offset * 4096 ))""")
            offset = int(position)
            require(0 < offset <= storage.ROOT_SIZE - 4096 and offset % 4096 == 0, "invalid swap offset")
            pin(offset_file, str(offset))
        if not powered.exists():
            vm = self.owned("vmi", "guest")
            require(vm, "lost VM during save")
            report("Disconnecting the network and saving guest memory")
            if vm["status"]["phase"] == "Running":
                c = self.console()
                edge = self.owned("pod", "edge")
                require(edge, "gateway missing")
                if edge["status"]["phase"] == "Running":
                    self.pod("/bin/busybox touch /lab/revoke")
                c.command("for i in {1..60}; do test ! -e /sys/class/net/sbx0 && exit 0; sleep .2; done; exit 1")
                if c.command("systemctl is-active sbx-hibernate >/dev/null && echo active || true").strip() != b"active":
                    result = c.command(Path("hibernate-save.sh").read_text())
                    require(result.strip().endswith(("hibernate-armed " + guest).encode()), "wrong guest")
            k(*self.args, "wait", "--for=jsonpath={.status.phase}=Succeeded", "vmi/guest",
              "--timeout=100s", timeout=110)
            require(self.owned("vmi", "guest")["status"]["phase"] == "Succeeded", "unclean shutdown")
            pin(powered, guest)
        report("Releasing the VM and gateway")
        self.stop(report, saving=True)
        report("Verifying encrypted disks and sealing the checkpoint")
        record = dict(sid=self.sid, boot=self.boot, guest=guest, node=self.node, hardware=(self.path / "hardware").read_text(),
                      disks=self.disk_manifest())
        storage._write(self.checkpoint, json.dumps(record).encode())

    def check_saved(self):
        self.platform()
        require(self.paused(self.owned("vmi", "guest")), "saved VM is no longer paused")

    def set_saved(self, saved, report):
        # Never create, reattach, or fall back to cold boot on this path.
        # Replay after a crash observes the existing per-boot VMI UID.
        self.platform()
        vm = self.owned("vmi", "guest")
        if self.paused(vm) != saved:
            if saved:
                report("Syncing the encrypted workspace")
                self.console().command("mountpoint -q /workspace && sync -f /workspace || exit 1")
            report("Pausing the live VM in memory" if saved else "Resuming the same VM")
            self.platform()
            run("virtctl", "pause" if saved else "unpause", "vmi", "guest", *self.args, timeout=30)
            for _ in range(40):
                if self.paused(self.owned("vmi", "guest")) == saved:
                    break
                time.sleep(.5)
            else:
                raise RuntimeError("pause condition not observed")
        self.platform()
        if not saved:
            report("Rechecking the gateway and command channel")
            self.console().command("python3 -c 'import guest; guest.routes(active=True); "
                                   "guest.resolve(\"blocked.sbx.test\", denied=True)'")
            self.check_access()

    def start(self, report, *, initial=False, test_only=False, resume=False):
        # A cold start upgrades a legacy guest without changing its workspace.
        require(resume or not self.checkpoint.exists(), "pending checkpoint")
        consumed = self.path / (self.boot + ".consumed")
        if resume:
            require(self.durable and (self.checkpoint.exists() or consumed.exists()), "missing checkpoint")
            require(self.key.exists() and (self.path / "hardware").exists(), "missing original identity")
        pin(self.path / "system", "v1")
        self.durable = True
        self.key = self.path / "system.ctl"
        report("Checking node, isolation and workspace identity")
        preflight(storage_node_only=True)
        self.require_node()
        require(self.template in ("base", *AGENTS), "invalid template")
        image = None
        if self.template != "base":
            image = agent_images()[self.template]
            pin(self.path / "agent-image", image)
        elif (self.path / "agent-image").exists():
            raise RuntimeError("agent binding missing")
        firewall()
        self.namespace(new=initial, test_only=test_only and initial)
        self.network()
        vm = self.owned("vmi", "guest")
        edge = self.owned("pod", "edge")
        if not vm:
            require(not (self.path / (self.boot + ".vmi")).exists(), "previous VMI vanished")
            require(self.ports() == int(bool(edge)), "segment not fenced")
            report("Preparing encrypted workspace")
            if resume:
                if (self.path / (self.boot + ".opening")).exists():
                    with DISKS:
                        self.close_incomplete_restore()
                self.place_checkpoint(report)
                pin(self.path / (self.boot + ".opening"), self.node)
            with DISKS:
                if self.node == portable.PEER:
                    link = portable.Link(self)
                    require(link.status() == int(bool(edge)), "peer segment not fenced")
                    link.disks("open")
                else:
                    storage.ensure(self.sid, allow_create=initial)
                    storage.ensure_root(self.sid, allow_create=not resume and not self.key.exists())
        if not edge:
            require(not vm, "gateway lost during enrollment")
            pin(self.path / (self.boot + ".gateway"), GATEWAY)
            command = f"native-policy /lab {self.slot} {self.template}"
            spec = edge_spec(self.node[-1], command, GATEWAY)
            pin(self.path / (self.boot + ".edge-command"), spec["containers"][0]["command"][-1])
            del spec["activeDeadlineSeconds"]
            create("Pod", "edge", self.ns, labels={**self.owner, "sbx-role": "edge"}, spec=spec,
                   annotations={"k8s.v1.cni.cncf.io/networks": "private@sbx0"})
            self.owned("pod", "edge")
        if not vm:
            report("Submitting the hardware VM to KubeVirt")
            if not self.key.exists():
                run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key))
            spec = vm_spec(self.key, "1")
            spec["volumes"][0] = {"name": "noble", "persistentVolumeClaim": {"claimName": storage.ROOT_CLAIM}}
            spec["domain"]["firmware"] = {"uuid": str(uuid.UUID(hex=self.sid))}
            mac = "02:" + ":".join(self.sid[i:i+2] for i in range(0, 10, 2))
            spec["domain"]["devices"]["interfaces"][0]["macAddress"] = mac
            # Reserve the entire guest allocation. Gemini's bundled Node
            # runtime needs extra headroom during interactive startup.
            for resources in spec["domain"]["resources"].values():
                resources["memory"] = "1024Mi" if self.template == "gemini" else "512Mi"
            spec["volumes"].append({"name": "workspace", "persistentVolumeClaim": {"claimName": "workspace"}})
            spec["domain"]["devices"]["disks"].append(
                {"name": "workspace", "serial": "sbx-work", "disk": {"bus": "virtio"}})
            if image:
                spec["volumes"].append({"name": "agent", "containerDisk": {
                    "image": image, "imagePullPolicy": "Never"}})
                spec["domain"]["devices"]["disks"].append(
                    {"name": "agent", "serial": "sbx-agent", "disk": {"bus": "virtio", "readonly": True}})
            pin(self.path / "hardware", hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest())
            # Hash the stable guest hardware above, then bind its two backing
            # devices to the selected node without changing guest-visible IDs.
            spec["nodeSelector"]["kubernetes.io/hostname"] = self.node
            for volume in spec["volumes"]:
                if "persistentVolumeClaim" in volume:
                    claim = volume["persistentVolumeClaim"]
                    claim["claimName"] = self.claim(claim["claimName"])
            create("VirtualMachineInstance", "guest", self.ns, "kubevirt.io/v1", self.owner, spec=spec)
            self.owned("vmi", "guest")
        report("Booting hardware VM")
        for resource in ["pod/edge", "vmi/guest"]:
            k(*self.args, "wait", "--for=condition=Ready", resource, "--timeout=135s", timeout=145)
        self.platform()
        report("Waiting for signed guest control")
        c = self.console()
        observed = c.command("cat /proc/sys/kernel/random/boot_id", wait=110).decode().strip()
        require(str(uuid.UUID(observed)) == observed, "bad guest identity")
        if resume:
            record = self.checkpoint if self.checkpoint.exists() else consumed
            require(observed == json.loads(record.read_text())["guest"], "cold boot blocked")
            report("Verifying restored kernel and restoring normal boot")
            finished = c.command(Path("hibernate-finish.sh").read_text())
            require(finished.strip().endswith(("hibernate-finished " + observed).encode()), "unconfirmed thaw")
            # Wall time must come from the new host RTC, not the frozen
            # paravirtual clock. Reject drift before issuing link identities.
            current = c.command('date -u -s "@$(cat /sys/class/rtc/rtc0/since_epoch)" +%s')
            require(abs(int(current) - time.time()) <= 10, "guest clock mismatch")
        pin(self.path / (self.boot + ".guest"), observed)
        # The cloud-init console is transient. Persist its signed replacement
        # before resolving any upstream, so a failed enrollment can reboot.
        c.command(Path("enroll.sh").read_text() + f"""
if [ "$(cat enrollment 2>/dev/null || true)" != {self.boot} ]; then
    rm -f cert.der cert.pem key.der
    ./bin issue /lab
    echo {self.boot} >enrollment
fi""")
        report("Authenticating the private gateway")
        public = c.command("cat cert.der")
        peer = self.pod("/bin/busybox cat /lab/cert.der")
        for cert in (public, peer):
            require(100 < len(cert) < 2048 and
                    run("openssl", "x509", "-inform", "DER", "-outform", "DER", data=cert) == cert,
                    "invalid enrollment certificate")
        if self.pod("if test -e /lab/start; then echo yes; fi").strip() != b"yes":
            self.open_provider()
            # Send only encoded public material, independent of exec stdin
            # forwarding. Verify the exact DER before releasing the listener.
            self.pod(f"echo {encode(public)} | /bin/busybox base64 -d >/lab/peer.der")
            require(self.pod("/bin/busybox cat /lab/peer.der") == public, "peer transfer failed")
            self.pod("/bin/busybox touch /lab/start")
        else:
            require(self.pod("/bin/busybox cat /lab/peer.der") == public, "stale peer")
        for _ in range(20):
            if b"ready" in self.logs().splitlines() or b"authenticated slot=" in self.logs():
                break
            time.sleep(.3)
        else:
            raise RuntimeError("gateway not ready")
        self.acknowledge(self.boot)
        c.command(write("pty_guest.py", Path("pty_guest.py").read_bytes()))
        setup = (write("peer.der", peer) + write("guest.py", Path("guest.py").read_bytes()) +
                 f"template={self.template}\n" +
                 Path("join.sh").read_text())
        report("Mounting encrypted workspace and checking egress")
        require(c.command(setup).strip().endswith(b"workspace-ready"), "guest initialization failed")
        require(b"authenticated slot=" in self.logs(), "gateway not authenticated")
        report("Checking unprivileged command access")
        self.check_access()
        if image:
            report("Verifying the installed agent as the sandbox user")
            result = self.execute([self.template, "--version"])
            version = json.loads(Path("agents.lock.json").read_text())[self.template]["version"]
            require(result["exitCode"] == 0 and version in result["output"], "agent startup failed")

        if resume and self.checkpoint.exists():
            self.checkpoint.rename(consumed)

    def check_access(self):
        check = self.execute(["sh", "-ec", 'test "$(id -u)" = 2001 && test "$PWD" = /workspace && '
                              'test -w . && test -r /etc/resolv.conf && test ! -r /lab && echo ready'])
        require(check == {"exitCode": 0, "output": "ready\n"}, "guest command channel unavailable")

    def has_network_file(self):
        return (self.path / (self.boot + ".gateway")).is_file()

    def network_data(self):
        # Only the private, UID-pinned edge container can provide destinations.
        # A new allocation can reuse a slot, never a prior boot's pod identity.
        self.namespace()
        edge = self.owned("pod", "edge")
        if not edge or edge["status"]["phase"] != "Running":
            return b""
        image = edge["spec"]["containers"][0]["image"]
        require(image == self.gateway_image(),
                "unexpected gateway collector")
        data = k(*self.args, "exec", "edge", "-c", "edge", "--", "/bin/sh", "-ec",
                 "if test -f /lab/network.prev; then /bin/busybox cat /lab/network.prev; fi; "
                 "/bin/busybox cat /lab/network.jsonl", timeout=6)
        require(self.owned("pod", "edge"), "gateway changed during collection")
        return data

    def logs(self, timestamps=False):
        return k(*self.args, "logs", "edge", "--tail=80",
                 "--timestamps=" + str(timestamps).lower(), timeout=5)

    def execute(self, argv):
        self.platform()
        payload = encode(json.dumps(argv, ensure_ascii=False, separators=(",", ":")).encode())
        cmd = write("execute.py", Path("execute.py").read_bytes()) + "python3 execute.py " + payload
        # Remote data is displayed as text only. Never include the guest response in operator logs.
        result = json.loads(self.console().command(cmd, wait=5))
        code, output = result["exitCode"], result["output"]
        require(type(code) is int and 0 <= code <= 255 and isinstance(output, str), "invalid result")
        return {"exitCode": code, "output": output[:4096]}

    def verify_retained(self):
        self.namespace()
        require(not self.owned("vmi", "guest") and not self.owned("pod", "edge"), "still attached")
        with DISKS:
            if self.node == portable.PEER:
                portable.Link(self).disks("close")
                return
            storage.close(self.sid)
            if self.durable:
                storage.close_root(self.sid)

    def wait_detached(self):
        # VMI deletion can precede the launcher's final CNI teardown. Never
        # close a disk or grant the slot to another VM based on elapsed time.
        end = time.monotonic() + 45
        while get("pods", *self.args)["items"] or self.ports():
            require(time.monotonic() < end, "launcher or network still attached")
            time.sleep(.5)

    def stop(self, report, *, saving=False):
        self.namespace()
        vm = self.owned("vmi", "guest")
        if vm:
            report("Quiescing workspace")
            if vm["status"].get("phase") == "Running" and not (self.path / (self.boot + ".synced")).exists():
                self.console().command("if mountpoint -q /workspace; then sync -f /workspace; umount /workspace; fi")
                pin(self.path / (self.boot + ".synced"), self.boot)
            self.delete(vm, "virtualmachineinstances", "vmi/guest")
        edge = self.owned("pod", "edge")
        if edge:
            self.delete(edge, "pods", "pod/edge")
        net = self.owned("networkpolicy", "provider")
        if net:
            self.delete(net, "networkpolicies", "networkpolicy/provider")
        report("Verifying disk and network detachment")
        self.wait_detached()
        with DISKS:
            if self.node == portable.PEER:
                offset = int((self.path / (self.boot + ".offset")).read_text()) if saving else 0
                portable.Link(self).disks("close", offset)
                return
            if saving:
                with storage._locked(self.sid, system=True) as work:
                    work.idle()
                    offset = int((self.path / (self.boot + ".offset")).read_text())
                    # Verify the kernel's S4 header before detaching. On a
                    # replay after close, reopen only this fenced mapping.
                    owner = work.owner()
                    work.check(owner)
                    work.open(owner["luks"])
                    with work.device.open("rb") as data:
                        data.seek(offset + 4096 - 10)
                        require(data.read(10).rstrip(b"\0") == b"S1SUSPEND", "no hibernation image")
            storage.close(self.sid)
            if self.durable:
                storage.close_root(self.sid)
        if self.durable:
            return
        for path in (self.key, Path(str(self.key) + ".pub")):
            path.unlink(missing_ok=True)

    def delete(self, obj, plural, resource):
        base = "/api/v1" if plural == "pods" else "/apis/kubevirt.io/v1"
        if plural == "networkpolicies":
            base = "/apis/networking.k8s.io/v1"
        path = f"{base}/namespaces/{self.ns}/{plural}/{obj['metadata']['name']}"
        options = {"apiVersion": "v1", "kind": "DeleteOptions",
                   "preconditions": {"uid": obj["metadata"]["uid"]}}
        if not obj["metadata"].get("deletionTimestamp"):
            k("delete", "--raw", path, "-f", "-", data=json.dumps(options).encode())
        k(*self.args, "wait", "--for=delete", resource, "--timeout=95s")
