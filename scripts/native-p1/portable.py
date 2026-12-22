"""Offline handoff between the two pinned workbench hosts.

Only the broker knows both Kubernetes and the active placement. The second
host accepts a fixed verb protocol via a forced SSH command, never kubectl.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading

import storage
from native import create, get, k, require

PEER = "sbx-p0-2"
STATE = storage.ROOT.parent
CONFIG = STATE / "peer.json"
BLOCK = 1 << 20


def cpu():
    return hashlib.sha256(next(x for x in Path("/proc/cpuinfo").read_bytes().splitlines(True)
                               if x.startswith(b"flags"))).hexdigest()


def location(path):
    marker = path / "placement"
    if not os.path.lexists(marker):
        # An unmigrated guest has no second writer. Once a destination is
        # selected, a missing pointer must never boot the stale local copy.
        require(not any(path.glob("*.destination"))
                and not (path / "placement.next").exists()
                and not any((storage.ROOT / (prefix + path.name) / "replica.json").exists()
                            for prefix in ("", "system-")), "missing placement record")
        return storage.NODE
    storage._private(marker)
    node = marker.read_text()
    require(node in (storage.NODE, PEER), "unknown placement")
    return node


def commit(path, node):
    require(node in (storage.NODE, PEER), "unknown destination")
    marker = path / "placement"
    tmp = path / "placement.next"
    if tmp.exists():
        storage._private(tmp)
        require(tmp.read_text() == node, "different transfer pending")
    else:
        storage._write(tmp, node.encode())
    os.replace(tmp, marker)
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _stage(source, current, target, size, budget):
    # Stage only changed blocks. Leave at least 12% free for kubelet.
    changes = []
    digest = hashlib.sha256()
    while size:
        data = source.read(min(BLOCK, size))
        require(data, "short disk transfer")
        size -= len(data)
        digest.update(data)
        offset = current.tell()
        old = current.read(len(data))
        require(len(old) == len(data), "short original")
        if old != data:
            budget -= len(data)
            require(budget >= 0, "insufficient staging space")
            changes.append((offset, len(data)))
            require(target.write(data) == len(data), "short disk write")
    require(not source.read(1), "overlong transfer")
    return digest.hexdigest(), changes


def _closed(work):
    work.idle()
    owner = work.owner()
    work.check(owner)
    require(not work.loop() and not os.path.lexists(work.device), "original disk attached")
    return owner


def _restore(work, source, expected):
    # Keep the authoritative peer offline throughout. Only overwrite the
    # inactive replica once the entire incoming stream has been verified.
    owner = _closed(work)
    usage = shutil.disk_usage(work.directory)
    budget = usage.free - max(usage.total * 12 // 100, 1 << 30)
    with tempfile.TemporaryFile(dir=work.directory) as staging, work.disk.open("r+b") as target:
        require(os.fstat(target.fileno()).st_ino == owner["identity"]["disk"], "disk changed")
        digest, changes = _stage(source, target, staging, work.backing, budget)
        require(digest == expected, "peer ciphertext mismatch")
        staging.flush()
        os.fsync(staging.fileno())
        require(_closed(work) == owner, "destination changed")
        staging.seek(0)
        for offset, size in changes:
            target.seek(offset)
            data = staging.read(size)
            require(len(data) == size and target.write(data) == size, "short delta write")
        target.flush()
        os.fsync(target.fileno())
        target.seek(0)
        require(hashlib.file_digest(target, "sha256").hexdigest() == expected, "copy failed")


class Replica(storage._Workspace):
    """Separate local PV and UID pair. Never change a bound PV's affinity."""
    def __init__(self, work):
        super().__init__(work.sid, {"name": work.ns, "uid": work.uid, "labels": {}}, system=work.system)
        self.claim += "-peer"
        self.name = "sbx-p1-peer-" + ("system-" if work.system else "work-") + work.sid
        self.device = storage.MAPPERS / self.name
        self.record = work.directory / "replica.json"

    def pv_spec(self, pvc_uid):
        spec = super().pv_spec(pvc_uid)
        spec["nodeAffinity"] = {"required": {"nodeSelectorTerms": [{"matchExpressions": [
            {"key": "kubernetes.io/hostname", "operator": "In", "values": [PEER]}]}]}}
        return spec

    def bind(self, create_new=False):
        if create_new and not self.record.exists():
            self.idle()
            self.absent("pv", self.name)
            self.absent("pvc", self.claim, "-n", self.ns)
            pvc = create("PersistentVolumeClaim", self.claim, self.ns,
                         labels=self.labels, spec=self.claim_spec())
            uid = pvc["metadata"]["uid"]
            self.fence()
            pv = create("PersistentVolume", self.name, labels=self.labels, spec=self.pv_spec(uid))
            storage._write(self.record, json.dumps({"pv": pv["metadata"]["uid"], "pvc": uid}).encode())
            k("wait", "--for=jsonpath={.status.phase}=Bound", "pvc/" + self.claim,
              "-n", self.ns, "--timeout=45s")
        storage._private(self.record)
        owner = json.loads(self.record.read_bytes())
        self.check(owner)
        return owner


class Link:
    def __init__(self, vm):
        self.vm = vm
        storage._private(CONFIG)
        cfg = json.loads(CONFIG.read_bytes())
        require(cfg["cluster"] == os.environ["P0_UID"], "different cluster")
        self.node = cfg["node"]
        self.args = dict(cluster=cfg["cluster"], node=self.node, sid=vm.sid,
                         namespace=(vm.path / "namespace").read_text(), slot=vm.slot)

    def call(self, action, work=None, **extra):
        request = dict(self.args, action=action, **extra)
        if work:
            request.update(system=work.system, luks=work.owner()["luks"])
        # Host, SSH options and command are never derived from a client.
        argv = ["ssh", "-F", str(STATE / "peer.conf"), "-T", "sbx-peer"]
        with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as proc:
            timer = threading.Timer(900 if action in ("receive", "fetch") else 120, proc.kill)
            timer.start()
            try:
                proc.stdin.write(json.dumps(request).encode() + b"\n")
                if action == "receive":
                    proc.stdin.write(work.key())
                    with work.disk.open("rb") as data:
                        shutil.copyfileobj(data, proc.stdin, BLOCK)
                proc.stdin.close()
                line = proc.stdout.readline(4096)
                require(line.endswith(b"\n"), "peer refused " + action)
                response = json.loads(line)
                require(response["ok"] is True, "peer failed " + action)
                if action == "fetch":
                    _restore(work, proc.stdout, extra["digest"])
                require(not proc.stdout.read(1) and proc.wait() == 0, "peer channel failed")
                return response["result"]
            finally:
                timer.cancel()
                if proc.poll() is None:
                    proc.kill()

    def status(self):
        node = get("node", PEER)
        require(node["metadata"]["uid"] == self.node and not node["metadata"].get("deletionTimestamp")
                and node["status"]["allocatable"].get("devices.kubevirt.io/kvm", "0") != "0"
                and any(c["type"] == "Ready" and c["status"] == "True" for c in node["status"]["conditions"]),
                "peer KVM node unavailable")
        status = self.call("status")
        require(status["cpu"] == cpu(), "incompatible guest CPU")
        return status["ports"]

    def disks(self, action, offset=0):
        result = {}
        for system in (False, True):
            with storage._locked(self.vm.sid, system=system) as work:
                owner = work.owner()
                work.check(owner)
                replica = Replica(work)
                binding = replica.bind()
                if action != "active":
                    replica.idle()
                require(not work.loop() and not os.path.lexists(work.device), "local writer present")
                value = self.call(action, work, **({"offset": offset} if system and offset else {}))
                if action == "digest":
                    require(re.fullmatch("[0-9a-f]{64}", value), "invalid peer digest")
                    result[work.claim] = [binding["pv"], binding["pvc"], value]
                else:
                    require(value is True, "peer operation refused")
        return result

    def transfer(self, record, target):
        require(self.status() == 0, "peer segment occupied")
        require(target in (storage.NODE, PEER) and target != location(self.vm.path), "wrong placement")
        for system in (False, True):
            with storage._locked(self.vm.sid, system=system) as work:
                _closed(work)
                peer = Replica(work)
                peer.bind(create_new=target == PEER)
                peer.idle()
                digest = record["disks"][work.claim][2]
                op = "receive" if target == PEER else "fetch"
                require(self.call(op, work, digest=digest) is True, "transfer failed")
                require(self.call("digest", work) == digest, "peer disk changed")
                _closed(work)
                peer.idle()
