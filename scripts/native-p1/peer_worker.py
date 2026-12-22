"""One forced-SSH request on sbx-p0-2. The controller fences guest admission.

Send EOF after the request (including any receive body). Fetch replies with
a flushed success line, then exactly the owned encrypted backing file.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import socket
import sys
import tempfile
from types import SimpleNamespace
import uuid


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def _forbidden(*args, **kwargs):
    raise RuntimeError("control plane unavailable")


# storage imports the controller's native module, which sets KUBECONFIG.
# The standalone worker needs only its assertion helper. Never load the
# controller or give inherited provisioning methods a working client.
if __name__ == "__main__":
    sys.modules["native"] = SimpleNamespace(require=require, get=_forbidden,
                                            k=_forbidden, create=_forbidden)
import storage

NODE = "sbx-p0-2"
CPUINFO = Path("/proc/cpuinfo")
BASE = {"action", "cluster", "node", "sid", "namespace", "slot"}
DISK = {"system", "luks"}
FIELDS = {"status": set(), "wire": {"targets"}, "receive": DISK | {"digest"},
          "fetch": DISK | {"digest"}, "digest": DISK, "open": DISK,
          "active": DISK, "close": DISK}


def _unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate field")
    return result


def _targets(values):
    require(type(values) is list and len(values) <= 12 * 32 and
            len(set(values)) == len(values), "bad target list")
    for value in values:
        require(isinstance(value, str), "bad address")
        ip = ipaddress.IPv4Address(value)
        require(str(ip) == value and ip.is_global and not ip.is_multicast and
                not ip.is_reserved and value != "168.63.129.16" and
                not value.startswith(("192.0.0.", "192.88.99.")), "non-public address")


def _request(source):
    line = source.readline(8193)
    require(len(line) <= 8192 and line.endswith(b"\n"), "invalid frame")
    req = json.loads(line.decode("utf-8"), object_pairs_hook=_unique)
    require(type(req) is dict and req.get("action") in FIELDS, "unknown action")
    action = req["action"]
    fields = BASE | FIELDS[action]
    if action == "close" and "offset" in req:
        fields.add("offset")
    require(req.keys() == fields and req["slot"] in ("a", "b") and
            re.fullmatch("[0-9a-f]{32}", req["sid"]), "invalid request")
    for field in ("cluster", "node", "namespace", "luks"):
        if field in req:
            value = req[field]
            require(isinstance(value, str) and str(uuid.UUID(value)) == value, "invalid UUID")
    if "system" in req:
        require(type(req["system"]) is bool, "invalid disk")
    if "digest" in req:
        require(re.fullmatch("[0-9a-f]{64}", req["digest"]), "invalid digest")
    if action == "wire":
        _targets(req["targets"])
    if action == "close":
        offset = req.get("offset", 0)
        require(type(offset) is int and (offset == 0 or
                (req["system"] and 0 < offset <= storage.ROOT_SIZE - 4096 and
                 offset % 4096 == 0)), "invalid swap offset")
    if action != "receive":
        require(source.read(1) == b"", "trailing input")
    return req


def _timeout(*_):
    raise TimeoutError()


@contextmanager
def _locked(req):
    state = storage.ROOT.parent
    storage._private(state, True)
    binding = state / "peer.json"
    storage._private(binding)
    require(json.loads(binding.read_bytes(), object_pairs_hook=_unique) ==
            {"cluster": req["cluster"], "node": req["node"]}, "wrong peer")
    storage.ROOT.mkdir(mode=0o700, exist_ok=True)
    storage._private(storage.ROOT, True)
    fd = os.open(storage.ROOT, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        signal.alarm(15)
        fcntl.flock(fd, fcntl.LOCK_EX)
        signal.alarm(900)
        baseline = state / "firewall"
        storage._private(baseline)
        rules = storage._run("nft", "-s", "list", "table", "bridge", "sbxp1")
        require(rules and rules == baseline.read_bytes(), "bridge firewall changed")
        yield
    finally:
        os.close(fd)


def _sync(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _transfer(source, size, dest=None):
    digest = hashlib.sha256()
    while size:
        chunk = source.read(min(size, 1 << 20))
        require(chunk, "short read")
        if dest is not None:
            require(dest.write(chunk) == len(chunk), "short write")
        digest.update(chunk)
        size -= len(chunk)
    require(source.read(1) == b"", "trailing bytes")
    return digest.hexdigest()


def _reply(out, result):
    data = json.dumps({"ok": True, "result": result}, separators=(",", ":")).encode() + b"\n"
    require(out.write(data) == len(data), "short reply")
    out.flush()


class PeerDisk(storage._Workspace):
    def __init__(self, req):
        sid = req["sid"]
        super().__init__(sid, {"name": "sbx-p1-" + sid, "uid": req["namespace"], "labels": {}},
                         system=req["system"])
        self.name = "sbx-p1-peer-" + ("system-" if self.system else "work-") + sid
        self.device = storage.MAPPERS / self.name
        self.cluster, self.node, self.luks = req["cluster"], req["node"], req["luks"]
        self.pending = self.directory / "owner.next"

    def identity(self, disk=None, credential=None):
        info = storage._private(disk or self.disk)
        require(info.st_size == self.backing, "wrong size")
        key = storage._private(credential or self.credential)
        require(not key.st_mode & 0o222, "writable credential")
        return {"cluster": self.cluster, "node": self.node, "sid": self.sid,
                "namespace": self.uid, "system": self.system, "luks": self.luks,
                "disk": info.st_ino, "credential": key.st_ino}

    def _record(self, path):
        require(not storage._private(path).st_mode & 0o222, "writable owner")
        record = json.loads(path.read_bytes(), object_pairs_hook=_unique)
        require(record.keys() == {"identity", "received"} and
                record["identity"]["system"] is self.system and
                re.fullmatch("[0-9a-f]{64}", record["received"]), "invalid owner")
        return record

    def owner(self):
        storage._private(self.directory, True)
        current = self.identity()
        saved = self._record(self.record)["identity"]
        if saved != current:
            # A crash between the disk and record renames can only change
            # the disk inode. A stale pending inode could have been reused,
            # so recheck the incoming digest before committing recovery.
            require(saved == dict(current, disk=saved["disk"]), "ownership changed")
            pending = self._record(self.pending)
            require(pending["identity"] == current, "wrong pending owner")
            self.closed()
            with self.disk.open("rb") as data:
                require(_transfer(data, self.backing) == pending["received"], "bad recovery disk")
            _sync(self.directory)
            os.replace(self.pending, self.record)
            _sync(self.directory)
        return current

    def closed(self):
        require(not os.path.lexists(self.device) and not self.loop(), "disk attached")
        self.verify_luks(str(self.disk), self.luks)

    def receive(self, source, digest):
        usage = shutil.disk_usage(storage.ROOT)
        require(usage.free - self.backing >= max(usage.total * 12 // 100, 1 << 30),
                "insufficient space for an offline replica")
        existing = os.path.lexists(self.directory)
        require(not os.path.lexists(self.device), "mapping present")
        if existing:
            prior = self.owner()
            self.closed()
        key = source.read(64)
        require(len(key) == 64, "short key")
        if existing:
            require(hmac.compare_digest(self.key(), key), "key changed")
        with tempfile.TemporaryDirectory(dir=storage.ROOT) as tmp:
            stage = Path(tmp)
            disk = stage / self.disk.name
            with disk.open("xb") as data:
                os.fchmod(data.fileno(), 0o600)
                require(_transfer(source, self.backing, data) == digest, "digest mismatch")
                data.flush()
                os.fsync(data.fileno())
            self.verify_luks(str(disk), self.luks)
            storage._run("cryptsetup", "open", "--test-passphrase", "--type", "luks2",
                         "--key-file", "-", str(disk), data=key)
            credential = self.credential
            if not existing:
                credential = stage / self.credential.name
                envelope = storage._run("systemd-creds", "encrypt", "--with-key=host",
                                        "--name=" + self.name, "-", "-", data=key)
                require(envelope, "empty credential")
                storage._write(credential, envelope)
            record = stage / self.record.name
            # The receive digest is only a recovery pin. Guest writes can
            # legitimately change the ciphertext after the first open.
            owner = {"identity": self.identity(disk, credential), "received": digest}
            storage._write(record, json.dumps(owner).encode())
            require(not os.path.lexists(self.device), "mapping appeared")
            if existing:
                require(self.owner() == prior, "owner changed")
                self.closed()
                # Persist the next inode before replacing the ciphertext.
                # Until that rename, the original record remains authoritative.
                os.replace(record, self.pending)
                _sync(self.directory)
                os.replace(disk, self.disk)
                _sync(self.directory)
                os.replace(self.pending, self.record)
                _sync(self.directory)
            else:
                require(not os.path.lexists(self.directory), "disk appeared")
                os.rename(stage, self.directory)
                _sync(storage.ROOT)

    def read_closed(self, out, expected=None):
        owner = self.owner()
        self.closed()
        fd = os.open(self.disk, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as data:
            info = os.fstat(fd)
            require(info.st_ino == owner["disk"], "disk replaced")
            digest = _transfer(data, self.backing)
            require(os.fstat(fd).st_ctime_ns == info.st_ctime_ns and
                    not os.path.lexists(self.device) and not self.loop(), "disk changed")
            if expected is None:
                return digest
            require(digest == expected, "digest mismatch")
            data.seek(0)
            _reply(out, True)
            require(_transfer(data, self.backing, out) == digest, "disk changed")
            out.flush()

    def active(self):
        loop = self.loop()
        require(loop and self.mapped(loop, self.luks), "inactive mapping")
        self.verify_luks(loop, self.luks)

    def close(self, offset):
        if offset:
            # Reopen on replay, as in Runtime.stop. Pin the checked mapper.
            self.open(self.luks)
            with self.device.open("rb") as data:
                require(self.mapped(self.loop(), self.luks, fd=data.fileno()), "wrong mapping")
                data.seek(offset + 4096 - 10)
                require(data.read(10) == b"S1SUSPEND\0", "no hibernation image")
        self.shut(self.luks)
        self.closed()


def _dispatch(req, source, out):
    action = req["action"]
    result = True
    if action == "status":
        links = json.loads(storage._run("ip", "-j", "link", "show", "master", "p1" + req["slot"]))
        require(type(links) is list, "invalid links")
        with CPUINFO.open("rb") as cpu:
            flags = next(line for line in cpu if line.startswith(b"flags"))
        result = {"ports": len(links), "cpu": hashlib.sha256(flags).hexdigest()}
    elif action == "wire":
        options = ["--providers", ",".join(req["targets"])] if req["targets"] else []
        storage._run("bash", "wire.sh", *options, "--p1", req["sid"], req["slot"])
    else:
        work = PeerDisk(req)
        if action not in ("receive", "digest", "fetch"):
            work.owner()
        if action == "receive":
            work.receive(source, req["digest"])
        elif action == "digest":
            result = work.read_closed(out)
        elif action == "fetch":
            return work.read_closed(out, req["digest"])
        elif action == "open":
            work.open(work.luks)
        elif action == "active":
            work.active()
        elif action == "close":
            work.close(req.get("offset", 0))
        else:
            raise ValueError()
    _reply(out, result)


def _operator():
    require(os.geteuid() == 0 and socket.gethostname() == NODE, "wrong operator")
    require(len(sys.argv) == 1 and Path.cwd() == Path("/opt/sbx-p1") and
            not os.environ.get("SSH_ORIGINAL_COMMAND"), "bad invocation")


def serve(source, out):
    previous = signal.signal(signal.SIGALRM, _timeout)
    signal.alarm(30)
    try:
        req = _request(source)
        with _locked(req):
            _dispatch(req, source, out)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


if __name__ == "__main__":
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.umask(0o077)
        _operator()
        os.environ.clear()
        os.environ["PATH"] = "/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin"
        serve(sys.stdin.buffer, sys.stdout.buffer)
    except BaseException:
        os.write(2, b"peer request failed\n")
        os._exit(1)
