"""Disposable native KubeVirt lab. Run inside the private control node only."""
import base64
import json
import os
from pathlib import Path
import socket
from control import Console, k, run, seed

os.umask(0o077)
os.environ["KUBECONFIG"] = "/etc/rancher/k3s/k3s.yaml"
IMAGES = {
    "noble": "a8901750001e58a17804a0964c80bc49c945f8a4e67c8465012ed62bd324cfb8",
    "tools": "0ecea45e88573438759f216e501bd1453ed2076cdbdf071e1e7e43e79573aa73",
    "edge": "724292e263f991d6a9f91be1f42f91ccfa4900c73094053670fd3ecb164918b0",
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def image(name):
    return "localhost/sbx/" + name + "@sha256:" + IMAGES[name]


def get(*args):
    return json.loads(k("get", *args, "-o", "json"))


def preflight(*, storage_node_only=False):
    require(socket.gethostname() == "sbx-p0-1", "expected private control node")
    require(get("ns", "kube-system")["metadata"]["uid"] == os.environ["P0_UID"], "cluster UID changed")
    kv = get("kv", "kubevirt", "-n", "kubevirt")
    require(kv["status"]["phase"] == "Deployed" and
            not kv["spec"]["configuration"]["developerConfiguration"].get("useEmulation", False),
            "hardware KubeVirt unavailable")
    nodes = get("nodes")["items"]
    require({n["metadata"]["name"] for n in nodes} == {"sbx-p0-1", "sbx-p0-2"}, "unexpected nodes")
    for node in nodes:
        if storage_node_only and node["metadata"]["name"] != "sbx-p0-1":
            continue
        require(node["status"]["allocatable"].get("devices.kubevirt.io/kvm", "0") != "0", "no KVM")
    multus = get("ds", "kube-multus-ds", "-n", "kube-system")
    if not storage_node_only:
        require(multus["status"]["numberReady"] == 2, "Multus unavailable")
        return
    # A control replica can be offline without taking the pinned VM host
    # offline. Verify that host's actual CNI pod rather than a fleet count.
    pods = get("pods", "-n", "kube-system", "--field-selector", "spec.nodeName=sbx-p0-1")
    require(any(not p["metadata"].get("deletionTimestamp")
                and any(o.get("controller") and o["uid"] == multus["metadata"]["uid"]
                        for o in p["metadata"].get("ownerReferences", []))
                and any(c["type"] == "Ready" and c["status"] == "True"
                        for c in p["status"].get("conditions", []))
                for p in pods["items"]), "Multus unavailable on storage node")


def create(kind, name, ns=None, version="v1", labels=None, annotations=None, **fields):
    meta = {"name": name}
    if ns:
        meta["namespace"] = ns
    if labels:
        meta["labels"] = labels
    if annotations:
        meta["annotations"] = annotations
    obj = dict(apiVersion=version, kind=kind, metadata=meta, **fields)
    return json.loads(k("create", "-f", "-", "-o", "json", data=json.dumps(obj).encode()))


def group(slot):
    return "sbx-p0-" + slot


def policy(slot, role, spec):
    create("NetworkPolicy", role, group(slot), "networking.k8s.io/v1",
           spec={"policyTypes": ["Ingress", "Egress"], **spec})


def prepare(slot):
    ns = group(slot)
    res = create("Namespace", ns, labels={"sbx-lab": slot})
    Path(slot + ".uid").write_text(res["metadata"]["uid"])
    policy(slot, "deny", {"podSelector": {}})
    k("-n", ns, "patch", "serviceaccount", "default", "--type=merge",
      "-p", '{"automountServiceAccountToken":false}')
    sink = slot == "sink"
    role = "sink" if sink else "gateway"
    peer = "gateway" if sink else "sink"
    policy(slot, role, {"podSelector": {"matchLabels": {"role": role}},
           "ingress" if sink else "egress": [{
               "from" if sink else "to": [{
                   "namespaceSelector": {"matchExpressions": [
                       {"key": "sbx-lab", "operator": "In", "values": ["a", "b"] if sink else ["sink"]}]},
                   "podSelector": {"matchLabels": {"role": peer}}}],
               "ports": [{"protocol": "TCP", "port": 8443}]}]})
    if not sink:
        create("NetworkAttachmentDefinition", "private", ns, "k8s.cni.cncf.io/v1",
               spec={"config": json.dumps({"cniVersion": "0.3.1", "type": "bridge",
                     "bridge": "p0" + slot, "isGateway": False, "ipMasq": False,
                     "hairpinMode": False, "ipam": {}})})


def boot(slot, node):
    ns = group(slot)
    key = Path(slot + ".ctl")
    if not key.exists():
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
    spec = vm_spec(key, node)
    vmi = create("VirtualMachineInstance", "guest", ns, "kubevirt.io/v1", spec=spec)
    Path(slot + ".boot").write_text(vmi["metadata"]["uid"])
    print("boot", ns, node, vmi["metadata"]["uid"])


def vm_spec(key, node):
    # Only the non-secret verification key enters cloud-init. No SSH user keys.
    cloud = {"userDataBase64": base64.b64encode(seed(key).encode()).decode(),
             "networkData": "version: 2\nethernets:\n  vmnic:\n    match: {name: 'e*'}\n    dhcp4: false\n    dhcp6: false\n    accept-ra: false\n    optional: true\n"}
    volumes = [{"name": name, "containerDisk": {"image": image(name), "imagePullPolicy": "Never"}}
               for name in ("noble", "tools")]
    volumes.append({"name": "config", "cloudInitNoCloud": cloud})
    devices = {"autoattachPodInterface": False, "autoattachGraphicsDevice": False,
               "autoattachVSOCK": False, "autoattachSerialConsole": True, "disableHotplug": True,
               "autoattachMemBalloon": False, "autoattachInputDevice": False,
               "interfaces": [{"name": "private", "bridge": {}, "model": "virtio"}],
               "disks": [{"name": v["name"], "disk": {"bus": "virtio"}} for v in volumes]}
    spec = {"nodeSelector": {"kubernetes.io/hostname": "sbx-p0-" + node},
            "domain": {"cpu": {"model": "host-passthrough", "cores": 1},
                       "resources": {"requests": {"memory": "768Mi", "cpu": "250m"},
                                     "limits": {"memory": "768Mi", "cpu": "1500m"}},
                       "devices": devices}, "volumes": volumes,
            "networks": [{"name": "private", "multus": {"networkName": "private"}}]}
    return spec


def edge(slot, node):
    ns = group(slot)
    sink = slot == "sink"
    role = "sink" if sink else "gateway"
    command = "sink /lab" if sink else "native-gateway /lab " + slot + " " + address("sink")
    spec = edge_spec(node, command, image("edge"))
    att = None if sink else {"k8s.v1.cni.cncf.io/networks": "private@sbx0"}
    create("Pod", "edge", ns, labels={"role": role}, annotations=att, spec=spec)


def edge_spec(node, command, edge_image):
    script = ("set -eu; umask 077; test ! -e /var/run/secrets/kubernetes.io/serviceaccount/token; "
              "/bin/lab issue /lab; while [ ! -e /lab/start ]; do /bin/busybox sleep 1; done; "
              "exec /bin/lab " + command)
    spec = {"nodeSelector": {"kubernetes.io/hostname": "sbx-p0-" + node},
            "automountServiceAccountToken": False, "enableServiceLinks": False, "restartPolicy": "Never",
            "activeDeadlineSeconds": 3600, "terminationGracePeriodSeconds": 1,
            "securityContext": {"runAsNonRoot": True, "runAsUser": 107, "runAsGroup": 107,
                                "fsGroup": 107, "seccompProfile": {"type": "RuntimeDefault"}},
            "volumes": [{"name": "ram", "emptyDir": {"medium": "Memory", "sizeLimit": "4Mi"}}],
            "containers": [{"name": "edge", "image": edge_image, "imagePullPolicy": "Never",
                  "command": ["/bin/sh", "-ec", script],
                  "volumeMounts": [{"name": "ram", "mountPath": "/lab"}],
                  "resources": {"requests": {"cpu": "20m", "memory": "16Mi"},
                                "limits": {"cpu": "500m", "memory": "96Mi"}},
                  "securityContext": {"capabilities": {"drop": ["ALL"]},
                                      "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True}}]}
    return spec


def address(slot):
    return get("pod", "edge", "-n", group(slot))["status"]["podIP"]


def console(slot):
    c = Console(group(slot), Path(slot + ".ctl"))
    require(c.uid.decode() == Path(slot + ".boot").read_text(), "wrong VMI UID")
    return c


def setup():
    for s in ("sink", "a", "b"):
        prepare(s)
        if s == "sink":
            edge(s, "1")
            k("-n", group(s), "wait", "--for=condition=Ready", "pod/edge", "--timeout=75s")
        else:
            edge(s, "2")
            boot(s, "2")


if __name__ == "__main__":
    preflight()
    setup()
