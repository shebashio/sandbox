"""Root-only P1 storage on the isolated control node, after native.preflight().

Serialize guest admission with ensure/close in the operator. RWO alone does
not exclude another writer on the same node. Incomplete provisioning is
quarantined for manual inspection, never adopted or formatted on retry.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import uuid

from native import create, get, k, require

ROOT = Path("/var/lib/sbx-p1/volumes")
MAPPERS = Path("/dev/mapper")
NODE = "sbx-p0-1"
CLAIM = "workspace"
SIZE = 512 << 20
ROOT_CLAIM = "system"
# SHA-256 of the reviewed Noble image converted to raw, before expansion.
ROOT_SHA256 = "da738e39e4bc8a9635a40514a7fc31b5143eed6eacbcb14914bc6a9d4e209a5c"
ROOT_SIZE = 6 << 30  # Includes room for the guest's hibernation swapfile.
OFFSET = 32768  # LUKS2 data offset in 512-byte sectors, outside the advertised capacity.
BACKING = SIZE + OFFSET * 512
ACCESS = {"storageClassName": "", "volumeMode": "Block", "accessModes": ["ReadWriteOnce"]}
AFFINITY = {"required": {"nodeSelectorTerms": [{"matchExpressions": [
    {"key": "kubernetes.io/hostname", "operator": "In", "values": [NODE]}]}]}}


def _run(*args, data=b""):
    # Never put key material in argv, environment, stderr or exception messages.
    try:
        result = subprocess.run(args, input=data, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=120, check=False)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{args[0]} timed out") from None
    require(result.returncode == 0, f"{args[0]} failed ({result.returncode})")
    return result.stdout


def _operator():
    require(os.geteuid() == 0 and socket.gethostname() == NODE, "wrong storage operator or node")
    require(os.environ.get("P0_UID"), "missing preflight cluster UID")


def _private(path, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077
            and (directory or info.st_nlink == 1), "unsafe storage path")
    return info


def _write(path, data):
    with path.open("xb") as out:
        os.fchmod(out.fileno(), 0o400)
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _namespace(sid):
    ns = "sbx-p1-" + sid
    meta = get("ns", ns)["metadata"]
    require(meta["name"] == ns and meta["uid"] and not meta.get("deletionTimestamp")
            and meta["labels"].get("sbx-id") == sid, "namespace ownership mismatch")
    return meta


@contextmanager
def _locked(sid, *, system: bool = False):
    require(isinstance(sid, str) and re.fullmatch("[0-9a-f]{32}", sid), "invalid sandbox ID")
    require(isinstance(system, bool), "invalid volume selection")
    _operator()
    ROOT.parent.mkdir(mode=0o700, exist_ok=True)
    _private(ROOT.parent, True)
    ROOT.mkdir(mode=0o700, exist_ok=True)
    _private(ROOT, True)
    # Hold a per-sandbox lock through offline replication. A large copy
    # must not block identity checks on another live guest. The broker's
    # DISKS mutex still serializes loop allocation and device operations.
    fd = os.open(ROOT / (sid + ".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield _Workspace(sid, _namespace(sid), system=system)
    finally:
        os.close(fd)


class _Workspace:
    def __init__(self, sid, meta, *, system: bool = False):
        self.sid = sid
        self.ns = meta["name"]
        self.uid = meta["uid"]
        self.test = meta["labels"].get("sbx-test-only") == "true"
        self.system = system
        self.claim = ROOT_CLAIM if system else CLAIM
        self.size = ROOT_SIZE if system else SIZE
        self.backing = self.size + OFFSET * 512
        self.capacity = f"{self.size >> 30}Gi" if system else f"{self.size >> 20}Mi"
        self.name = ("sbx-p1-system-" if system else "sbx-p1-work-") + sid
        self.device = MAPPERS / self.name
        self.directory = ROOT / ("system-" + sid if system else sid)
        self.disk = self.directory / "disk.luks"
        self.credential = self.directory / "key.cred"
        self.record = self.directory / "owner.json"
        self.labels = {"sbx-id": sid, "sbx-namespace-uid": self.uid}

    def fence(self):
        require(_namespace(self.sid)["uid"] == self.uid, "namespace UID changed")

    def idle(self):
        self.fence()
        # A sandbox namespace has at most one guest. Include Pending and
        # terminating objects until both the VMI and its launcher are gone.
        require(not get("vmi", "-n", self.ns)["items"], "VMI still present")
        for pod in get("pods", "-n", self.ns)["items"]:
            for volume in pod["spec"].get("volumes", []):
                require(volume.get("persistentVolumeClaim", {}).get("claimName") != self.claim,
                        f"{self.claim} pod still present")
        for attachment in get("volumeattachments.storage.k8s.io")["items"]:
            require(attachment["spec"]["source"].get("persistentVolumeName") != self.name,
                    f"{self.claim} still attached")

    def absent(self, kind, name, *scope):
        require(not k("get", kind, name, *scope, "--ignore-not-found", "-o", "name").strip(),
                f"unexpected existing {kind}")

    def identity(self):
        disk = _private(self.disk)
        require(disk.st_size == self.backing, "unexpected backing size")
        return {"sid": self.sid, "cluster": os.environ["P0_UID"], "namespace": self.uid,
                "node": NODE, "disk": disk.st_ino, "credential": _private(self.credential).st_ino}

    def owner(self):
        _private(self.directory, True)
        require(not _private(self.record).st_mode & 0o222, "writable ownership record")
        owner = json.loads(self.record.read_bytes())
        require(owner["identity"] == self.identity(), f"{self.claim} ownership or UID changed")
        require(owner["pv"] and owner["pvc"] and str(uuid.UUID(owner["luks"])) == owner["luks"],
                f"invalid {self.claim} identity")
        return owner

    def claim_spec(self):
        return {**ACCESS, "volumeName": self.name, "resources": {"requests": {"storage": self.capacity}}}

    def pv_spec(self, pvc_uid):
        return {**ACCESS, "capacity": {"storage": self.capacity}, "persistentVolumeReclaimPolicy": "Retain",
                "local": {"path": str(self.device)}, "nodeAffinity": AFFINITY,
                "claimRef": {"name": self.claim, "namespace": self.ns, "uid": pvc_uid}}

    def check(self, owner, pv_only=False):
        self.fence()
        pv = get("pv", self.name)
        objects = [(pv, self.name, owner["pv"], self.pv_spec(owner["pvc"]))]
        if not pv_only:
            pvc = get("pvc", self.claim, "-n", self.ns)
            require(pvc["metadata"]["namespace"] == self.ns, "wrong PVC namespace")
            objects.append((pvc, self.claim, owner["pvc"], self.claim_spec()))
        for obj, name, uid, expected in objects:
            meta = obj["metadata"]
            require(meta["name"] == name and meta["uid"] == uid and not meta.get("deletionTimestamp")
                    and self.labels.items() <= meta["labels"].items(), "volume ownership or UID changed")
            for key, value in expected.items():
                # Empty PV storageClassName can be omitted by the apiserver.
                actual = obj["spec"].get(key, "") if key == "storageClassName" else obj["spec"][key]
                if key == "claimRef":  # Kubernetes may add kind, apiVersion and resourceVersion.
                    require(value.items() <= actual.items(), "PV claim UID changed")
                else:
                    require(value == actual, f"unexpected volume {key}")

    def loop(self):
        lines = _run("losetup", "--associated", str(self.disk)).decode().splitlines()
        if not lines:
            return None
        loop = lines[0].partition(":")[0]
        require(len(lines) == 1 and re.fullmatch(r"/dev/loop[0-9]+", loop), "ambiguous loop device")
        sys = Path("/sys/class/block") / Path(loop).name / "loop"
        require((sys / "backing_file").read_text().strip() == str(self.disk)
                and all((sys / field).read_text().strip() == "0" for field in ("offset", "sizelimit")),
                "loop backing changed")
        return loop

    def mapped(self, loop, luks, *, fd=None):
        if fd is None and not os.path.lexists(self.device):
            return False
        dev = self.device.stat() if fd is None else os.fstat(fd)
        require(loop and stat.S_ISBLK(dev.st_mode), "foreign mapping")
        sys = Path("/sys/dev/block") / f"{os.major(dev.st_rdev)}:{os.minor(dev.st_rdev)}"
        expected = "CRYPT-LUKS2-" + uuid.UUID(luks).hex + "-" + self.name
        require((sys / "dm/uuid").read_text().strip() == expected
                and [p.name for p in (sys / "slaves").iterdir()] == [Path(loop).name]
                and int((sys / "size").read_text()) * 512 == self.size, "foreign mapping or wrong size")
        return True

    def key(self):
        # The encrypted envelope selects the host key during decryption.
        key = _run("systemd-creds", "decrypt", "--name=" + self.name, "-", "-",
                   data=self.credential.read_bytes())
        require(len(key) == 64, "invalid disk key")
        return key

    def verify_luks(self, loop, luks):
        require(_run("cryptsetup", "luksUUID", loop).decode().strip() == luks, "LUKS UUID changed")

    def _seed_root(self, loop: str, luks: str, image: os.stat_result):
        # Pin both ends and check the actual open mapper before the first write.
        # Never create or truncate a path if the mapper has disappeared.
        fd = os.open(ROOT.parent / "noble.raw", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source, self.device.open("r+b") as target:
            current = os.fstat(source.fileno())
            require(os.path.samestat(current, image) and current.st_ctime_ns == image.st_ctime_ns,
                    "root image changed")
            require(self.mapped(loop, luks, fd=target.fileno()), "system mapping unavailable")
            digest = hashlib.sha256()
            remaining = image.st_size
            while remaining:
                chunk = source.read(min(remaining, 1 << 20))
                require(chunk, "short root image read")
                digest.update(chunk)
                written = target.write(chunk)
                require(written == len(chunk), "short root image write")
                remaining -= len(chunk)
            require(os.fstat(source.fileno()).st_ctime_ns == image.st_ctime_ns, "root image changed")
            require(digest.hexdigest() == ROOT_SHA256, "unapproved root image")
            target.flush()
            os.fsync(target.fileno())

    def open(self, luks, fresh=False, *, image=None):
        loop = self.loop()
        require(not fresh or not loop, "new backing already attached")
        if self.mapped(loop, luks):
            require(not fresh, "mapping already exists")
            self.verify_luks(loop, luks)
            return
        attached = not loop
        if attached:
            loop = _run("losetup", "--find", "--show", "--nooverlap", str(self.disk)).decode().strip()
            require(loop and loop == self.loop(), "loop attachment changed")
        opened = False
        try:
            if fresh:
                _run("cryptsetup", "luksFormat", "--batch-mode", "--type", "luks2",
                     "--offset", str(OFFSET), "--uuid", luks, "--key-file", "-", loop, data=self.key())
            self.verify_luks(loop, luks)
            _run("cryptsetup", "open", "--type", "luks2", "--key-file", "-", loop, self.name,
                 data=self.key())
            require(self.mapped(loop, luks), "mapping unavailable")
            opened = True
            if fresh and self.system:
                self._seed_root(loop, luks, image)
            elif fresh:
                _run("mkfs.ext4", "-q", "-L", "SBXWORK", str(self.device))
        except Exception:
            if opened:
                self.shut(luks)
            elif attached and not os.path.lexists(self.device) and self.loop() == loop:
                _run("losetup", "--detach", loop)
            raise

    def shut(self, luks):
        loop = self.loop()
        active = self.mapped(loop, luks)
        if loop:
            self.verify_luks(loop, luks)
            if active:
                # No forced/deferred removal. The kernel rejects live openers.
                _run("cryptsetup", "close", self.name)
            require(self.loop() == loop and not os.path.lexists(self.device), "mapping changed")
            _run("losetup", "--detach", loop)

    def provision(self):
        self.absent("pvc", self.claim, "-n", self.ns)
        self.absent("pv", self.name)
        require(not os.path.lexists(self.device), "mapping already exists")
        image = None
        if self.system:
            image = _private(ROOT.parent / "noble.raw")
            require(0 < image.st_size <= self.size, "invalid root image size")
        self.directory.mkdir(mode=0o700)
        with self.disk.open("xb") as disk:
            os.fchmod(disk.fileno(), 0o600)
            os.posix_fallocate(disk.fileno(), 0, self.backing)
        _write(self.credential, _run("systemd-creds", "encrypt", "--with-key=host",
                                     "--name=" + self.name, "-", "-", data=secrets.token_bytes(64)))
        luks = str(uuid.uuid4())
        self.open(luks, fresh=True, image=image)
        try:
            self.idle()
            pvc = create("PersistentVolumeClaim", self.claim, self.ns,
                         labels=self.labels, spec=self.claim_spec())
            pvc_uid = pvc["metadata"]["uid"]
            self.fence()
            pv = create("PersistentVolume", self.name, labels=self.labels, spec=self.pv_spec(pvc_uid))
            owner = {"identity": self.identity(), "luks": luks, "test": self.test,
                     "pvc": pvc_uid, "pv": pv["metadata"]["uid"]}
            _write(self.record, json.dumps(owner).encode())
            return owner
        except Exception:
            self.idle()
            self.shut(luks)
            raise


def ensure(sid: str, *, allow_create: bool = True):
    """Provision once or reopen a fenced workspace before submitting the VMI."""
    _ensure(sid, system=False, allow_create=allow_create)


def ensure_root(sid: str, *, allow_create: bool):
    """Only initial guest admission may allocate and seed a new system disk."""
    require(isinstance(allow_create, bool), "invalid root creation policy")
    _ensure(sid, system=True, allow_create=allow_create)


def _ensure(sid, *, system, allow_create):
    with _locked(sid, system=system) as work:
        work.idle()
        fresh = not os.path.lexists(work.directory)
        require(not fresh or allow_create, f"existing {work.claim} missing")
        owner = work.provision() if fresh else work.owner()
        work.check(owner)
        for resource in ("pv/" + work.name, "pvc/" + work.claim):
            k("wait", "--for=jsonpath={.status.phase}=Bound", resource, "-n", work.ns, "--timeout=45s")
        work.check(owner)
        work.idle()
        if not fresh:
            work.open(owner["luks"])


def verify_active(sid: str):
    """Re-attest the live mapping after a controller restart without opening a device."""
    _verify_active(sid, system=False)


def verify_root(sid: str):
    _verify_active(sid, system=True)


def _verify_active(sid, *, system):
    with _locked(sid, system=system) as work:
        owner = work.owner()
        work.check(owner)
        loop = work.loop()
        require(loop and work.mapped(loop, owner["luks"]), f"{work.claim} mapping unavailable")
        work.verify_luks(loop, owner["luks"])


def close(sid: str):
    """Close only the verified mapping. Keep both objects, disk and credential."""
    _close(sid, system=False)


def close_root(sid: str):
    _close(sid, system=True)


def _close(sid, *, system):
    with _locked(sid, system=system) as work:
        owner = work.owner()
        work.check(owner)
        work.idle()
        work.shut(owner["luks"])


def _delete(path, uid):
    # A name-only delete could race a replacement after our last GET.
    options = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid}}
    k("delete", "--raw", "/api/v1/" + path, "-f", "-", data=json.dumps(options).encode())


def cleanup_test(sid: str, *, namespace_uid: str, pvc_uid: str, pv_uid: str):
    """Operator only. A namespace must have sbx-test-only=true at provisioning."""
    _cleanup_test(sid, namespace_uid, pvc_uid, pv_uid, system=False)


def cleanup_root_test(sid: str, *, namespace_uid: str, pvc_uid: str, pv_uid: str):
    _cleanup_test(sid, namespace_uid, pvc_uid, pv_uid, system=True)


def _cleanup_test(sid, namespace_uid, pvc_uid, pv_uid, *, system):
    with _locked(sid, system=system) as work:
        owner = work.owner()
        require(work.test and owner["test"] is True and work.uid == namespace_uid
                and owner["pvc"] == pvc_uid and owner["pv"] == pv_uid, "test cleanup not authorized")
        work.check(owner)
        work.idle()
        work.shut(owner["luks"])
        work.verify_luks(str(work.disk), owner["luks"])
        work.check(owner)
        _delete(f"namespaces/{work.ns}/persistentvolumeclaims/{work.claim}", pvc_uid)
        k("wait", "--for=delete", "pvc/" + work.claim, "-n", work.ns, "--timeout=60s")
        work.check(owner, pv_only=True)
        _delete("persistentvolumes/" + work.name, pv_uid)
        k("wait", "--for=delete", "pv/" + work.name, "--timeout=60s")
        work.idle()
        work.absent("pvc", work.claim, "-n", work.ns)
        work.absent("pv", work.name)
        require(work.owner() == owner and not work.loop() and not os.path.lexists(work.device),
                f"{work.claim} changed during cleanup")
        for path in (work.credential, work.disk, work.record):
            path.unlink()
        work.directory.rmdir()
