"""Offline forced-command tests with real file publication and simulated devices."""
import fcntl
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


forbidden = Mock(side_effect=AssertionError("unexpected control-plane call"))
with patch.dict(sys.modules, native=SimpleNamespace(require=require, get=forbidden,
                                                    create=forbidden, k=forbidden)):
    sys.modules.pop("storage", None)
    import peer_worker as peer

storage = peer.storage
BASE = dict(cluster=str(uuid.uuid4()), node=str(uuid.uuid4()), namespace=str(uuid.uuid4()),
            sid="1" * 32, slot="a")
LUKS = str(uuid.uuid4())
KEY = os.urandom(64)
BODY = os.urandom((1 << 20) + 57)
RULES = b"table bridge sbxp1 {}\n"
OK = b'{"ok":true,"result":true}\n'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def frame(action, **fields):
    req = dict(BASE, action=action)
    if action in ("receive", "digest", "fetch", "open", "active", "close"):
        req.update(system=False, luks=LUKS)
    if action in ("receive", "fetch"):
        req.update(digest=sha(BODY))
    req.update(fields)
    return json.dumps(req).encode() + b"\n"


class Output(BytesIO):
    def __init__(self):
        super().__init__()
        self.flushed = []

    def flush(self):
        self.flushed.append(self.tell())
        super().flush()


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.binding = self.state / "peer.json"
        storage._write(self.binding, json.dumps(
            {name: BASE[name] for name in ("cluster", "node")}).encode())
        storage._write(self.state / "firewall", RULES)
        self.cpu = self.state / "cpuinfo"
        self.cpu.write_bytes(b"processor : 0\nflags\t: x y\nflags : different\n")
        self.enterContext(patch.object(peer, "CPUINFO", self.cpu))
        self.enterContext(patch.object(peer.shutil, "disk_usage",
                                       return_value=Mock(free=2**33, total=2**34)))
        self.enterContext(patch.multiple(storage, ROOT=self.state / "volumes",
                                         MAPPERS=self.state / "mapper", OFFSET=0,
                                         SIZE=len(BODY), ROOT_SIZE=16384))
        storage.MAPPERS.mkdir()
        self.tool = self.enterContext(patch.object(storage, "_run", side_effect=self.run_tool))
        self.enterContext(patch.object(storage.subprocess, "run",
                                       side_effect=AssertionError("unexpected subprocess")))
        self.loop = self.enterContext(patch.object(storage._Workspace, "loop", return_value=None))
        self.mapped = self.enterContext(patch.object(storage._Workspace, "mapped", return_value=False))
        self.work = peer.PeerDisk(json.loads(frame("digest")))
        self.system = peer.PeerDisk(json.loads(frame("digest", system=True)))
        self.rules = RULES
        self.luks = LUKS

    def run_tool(self, *args, data=b""):
        self.assertFalse(any(KEY in arg.encode() for arg in args))
        if args == ("nft", "-s", "list", "table", "bridge", "sbxp1"):
            return self.rules
        if args == ("ip", "-j", "link", "show", "master", "p1b"):
            return b'[{},{}]'
        if args[:2] == ("bash", "wire.sh"):
            return b"never forward helper output"
        if args[:2] == ("systemd-creds", "encrypt"):
            self.assertEqual(args[2], "--with-key=host")
            self.assertEqual(data, KEY)
            return b"encrypted envelope"
        if args[:2] == ("systemd-creds", "decrypt"):
            self.assertEqual(data, b"encrypted envelope")
            return KEY
        if args[:2] == ("cryptsetup", "luksUUID"):
            return self.luks.encode() + b"\n"
        if args[:3] == ("cryptsetup", "open", "--test-passphrase"):
            self.assertEqual(args[3:7], ("--type", "luks2", "--key-file", "-"))
            if data != KEY:
                raise RuntimeError("wrong passphrase")
            return b""
        if args == ("losetup", "--find", "--show", "--nooverlap", str(self.work.disk)):
            self.loop.return_value = "/dev/loop7"
            return b"/dev/loop7\n"
        if args == ("cryptsetup", "open", "--type", "luks2", "--key-file", "-",
                    "/dev/loop7", self.work.name):
            self.assertEqual(data, KEY)
            self.mapped.return_value = True
            return b""
        if args == ("cryptsetup", "close", self.work.name):
            self.mapped.return_value = False
            return b""
        if args == ("losetup", "--detach", "/dev/loop7"):
            self.loop.return_value = None
            return b""
        self.fail(f"unexpected helper {args[:2]}")

    def send(self, data):
        self.out = Output()
        peer.serve(BytesIO(data), self.out)
        return self.out.getvalue()

    def reject(self, data):
        with self.assertRaises((RuntimeError, ValueError, TypeError, OSError, StopIteration)):
            self.send(data)
        self.assertEqual(self.out.getvalue(), b"")

    def receive(self, body=BODY, **fields):
        self.assertEqual(self.send(frame("receive", digest=sha(body), **fields) + KEY + body), OK)

    def test_schema_and_exact_framing(self):
        line = frame("status")
        cases = [line[:-1], line + line, b" " * 8192 + line, b"\xff\n", b"[]\n",
                 b'{"action":"wire",' + line[1:], frame("exec"), frame("key"),
                 frame("status", command="id"), frame("status", slot="a;id"),
                 frame("open", sid="A" * 32), frame("active", cluster="bad"),
                 frame("digest", system=1), frame("close", luks=LUKS.replace("-", "")),
                 frame("fetch", digest="a" * 63), frame("receive", digest="A" * 64),
                 frame("open", namespace=None), frame("wire"), frame("open", offset=0)]
        for data in cases:
            with self.subTest(header=data[:30]):
                self.reject(data)
        self.tool.assert_not_called()

    def test_peer_firewall_and_cpu(self):
        for field in ("node", "cluster"):
            self.reject(frame("status", **{field: str(uuid.uuid4())}))
        self.binding.chmod(0o644)
        self.reject(frame("status"))
        self.tool.assert_not_called()
        self.binding.chmod(0o400)
        self.rules = RULES.rstrip()
        self.reject(frame("wire", targets=[]))
        self.assertEqual(self.tool.call_count, 1)
        self.rules = RULES
        self.assertEqual(json.loads(self.send(frame("status", slot="b"))),
                         {"ok": True, "result": {"ports": 2, "cpu": sha(b"flags\t: x y\n")}})
        self.cpu.write_bytes(b"no flags\n")
        self.reject(frame("status", slot="b"))

    def test_wire_only_accepts_distinct_public_ipv4(self):
        for value in ["127.0.0.1", "192.0.0.9", "192.88.99.4", "168.63.129.16",
                      "10.0.0.1", "169.254.169.254", "100.64.0.1", "224.0.0.1",
                      "8.8.8.8;id", "8.8.8.8,1.1.1.1", "::1", "example.com", 1, None]:
            self.reject(frame("wire", targets=[value]))
        self.reject(frame("wire", targets=["1.1.1.1"] * 2))
        self.reject(frame("wire", targets="8.8.8.8"))
        self.tool.assert_not_called()
        self.assertEqual(self.send(frame("wire", targets=[])), OK)
        self.tool.assert_called_with("bash", "wire.sh", "--p1", BASE["sid"], "a")
        self.assertEqual(self.send(frame("wire", targets=["1.1.1.1", "8.8.8.8"])), OK)
        self.tool.assert_called_with("bash", "wire.sh", "--providers", "1.1.1.1,8.8.8.8",
                                     "--p1", BASE["sid"], "a")

    def test_disk_pressure_prevents_staging(self):
        with patch.object(peer.shutil, "disk_usage", return_value=Mock(free=1024, total=2**34)):
            with self.assertRaisesRegex(RuntimeError, "insufficient space"):
                peer.PeerDisk.receive(Mock(backing=512), BytesIO(), "0"*64)

    def test_receive_digest_and_flushed_fetch(self):
        self.receive()
        self.assertEqual(self.work.name, "sbx-p1-peer-work-" + BASE["sid"])
        self.assertEqual(self.work.device, storage.MAPPERS / self.work.name)
        self.assertEqual(self.work.disk.read_bytes(), BODY)
        self.assertEqual(self.work.credential.read_bytes(), b"encrypted envelope")
        for file in (self.work.record, self.work.disk, self.work.credential):
            self.assertEqual(file.stat().st_mode & 0o077, 0)
            self.assertNotIn(KEY, file.read_bytes())
        self.tool.reset_mock()
        self.assertEqual(self.send(frame("digest")), b'{"ok":true,"result":"' + sha(BODY).encode() + b'"}\n')
        self.reject(frame("fetch", digest="0" * 64))
        self.assertEqual(self.send(frame("fetch")), OK + BODY)
        self.assertEqual(self.out.flushed, [len(OK), len(OK) + len(BODY)])
        self.assertFalse(any(call.args[0] == "systemd-creds" for call in self.tool.call_args_list))

    def test_bad_initial_transfer_never_publishes(self):
        for body in (KEY[:-1], KEY + BODY[:-1], KEY + BODY + b"x",
                     KEY + BODY[::-1], KEY[::-1] + BODY):
            self.reject(frame("receive") + body)
            self.assertFalse(self.work.directory.exists())
        self.luks = str(uuid.uuid4())
        self.reject(frame("receive") + KEY + BODY)
        self.assertFalse(self.work.directory.exists())

    def test_repeat_is_fenced_and_preserves_the_envelope(self):
        self.receive()
        credential = self.work.credential.stat().st_ino
        self.receive(slot="b")
        before = self.work.owner()
        for field in ("namespace", "luks"):
            self.reject(frame("receive", **{field: str(uuid.uuid4())}) + KEY + BODY)
        self.reject(frame("receive") + KEY[::-1] + BODY)
        self.reject(frame("receive") + KEY + BODY[::-1])
        self.reject(frame("receive") + KEY + BODY[:-1])
        self.assertEqual(self.work.owner(), before)
        self.assertEqual(self.work.disk.read_bytes(), BODY)
        self.receive(BODY[::-1])
        self.assertEqual(self.work.disk.read_bytes(), BODY[::-1])
        self.assertEqual(self.work.credential.stat().st_ino, credential)

    def test_recover_each_interrupted_rename(self):
        self.receive()
        replace = os.replace
        new = BODY[::-1]
        for destination in (self.work.pending, self.work.disk, self.work.record):
            def interrupt(src, dst):
                if dst == destination:
                    raise OSError("interruption")
                replace(src, dst)

            with patch.object(os, "replace", side_effect=interrupt):
                self.reject(frame("receive", digest=sha(new)) + KEY + new)
            expected = new if destination == self.work.record else BODY
            self.assertEqual(self.send(frame("fetch", digest=sha(expected))), OK + expected)
        self.assertFalse(self.work.pending.exists())
        self.receive()

    def test_pending_record_cannot_adopt_changed_bytes(self):
        self.receive()
        replace = os.replace

        def interrupt(src, dst):
            if dst == self.work.record:
                raise OSError("interruption")
            replace(src, dst)

        with patch.object(os, "replace", side_effect=interrupt):
            self.reject(frame("receive", digest=sha(BODY[::-1])) + KEY + BODY[::-1])
        self.work.disk.write_bytes(BODY)
        self.reject(frame("open"))
        self.reject(frame("fetch"))
        self.assertTrue(self.work.pending.exists())

    def test_fetch_rechecks_inode_and_attachment_before_reply(self):
        self.receive()
        verify = peer.PeerDisk.verify_luks

        def swap(work, path, luks):
            verify(work, path, luks)
            work.disk.rename(work.directory / "prior")
            work.disk.write_bytes(BODY)

        with patch.object(peer.PeerDisk, "verify_luks", swap):
            self.reject(frame("fetch"))
        os.replace(self.work.directory / "prior", self.work.disk)
        self.loop.side_effect = [None, "/dev/loop7"]
        self.reject(frame("fetch"))

    def test_inactive_only_and_live_mapping_checks(self):
        self.receive()
        self.reject(frame("active"))
        self.assertEqual(self.send(frame("open")), OK)
        self.assertEqual(self.send(frame("active")), OK)
        self.assertEqual(self.send(frame("open")), OK)
        self.mapped.return_value = False
        for action in ("fetch", "digest", "active", "receive"):
            self.reject(frame(action) + (KEY + BODY if action == "receive" else b""))
        self.mapped.return_value = True
        self.luks = str(uuid.uuid4())
        self.reject(frame("active"))
        self.reject(frame("close"))
        self.luks = LUKS
        self.assertEqual(self.send(frame("close")), OK)
        self.assertEqual(self.send(frame("close", offset=0)), OK)
        self.assertEqual(self.send(frame("fetch")), OK + BODY)
        self.work.device.symlink_to("foreign")
        self.reject(frame("receive") + KEY + BODY)
        self.reject(frame("digest"))

    def test_unsafe_paths_and_inode_changes(self):
        self.receive()
        self.work.credential.chmod(0o644)
        self.reject(frame("digest"))
        self.work.credential.chmod(0o400)
        self.work.record.chmod(0o600)
        self.reject(frame("open"))
        self.work.record.chmod(0o400)
        old = self.work.disk.with_suffix(".old")
        self.work.disk.rename(old)
        self.work.disk.symlink_to(old)
        self.reject(frame("fetch"))
        self.work.disk.unlink()
        self.work.disk.write_bytes(BODY)
        self.work.disk.chmod(0o600)
        self.reject(frame("digest"))
        self.reject(frame("receive") + KEY + BODY)

    def test_system_close_checks_exact_header_before_shutdown(self):
        self.receive(bytes(storage.ROOT_SIZE), system=True)
        self.assertEqual(self.system.name, "sbx-p1-peer-system-" + BASE["sid"])
        for offset in (True, -4096, 1, 4096.0, storage.ROOT_SIZE):
            self.reject(frame("close", system=True, offset=offset))
        self.reject(frame("close", offset=4096))
        close = frame("close", system=True, offset=4096)
        self.system.device.write_bytes(bytes(8192))
        with patch.object(peer.PeerDisk, "open") as opened, patch.object(peer.PeerDisk, "shut") as shut:
            self.mapped.return_value = True
            self.reject(close)
            shut.assert_not_called()
            self.system.device.write_bytes(bytes(8192 - 10) + b"S1SUSPEND\0")
            self.mapped.return_value = False
            self.reject(close)
            shut.assert_not_called()
            self.mapped.return_value = True
            shut.side_effect = lambda _: self.system.device.unlink()
            self.assertEqual(self.send(close), OK)
            opened.assert_called_with(LUKS)
            shut.assert_called_once_with(LUKS)

    def test_exclusive_lock_times_out_and_releases(self):
        storage.ROOT.mkdir(mode=0o700)
        fd = os.open(storage.ROOT, os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            alarm = signal.alarm
            with patch.object(signal, "alarm", side_effect=lambda t: alarm(1 if t == 15 else t)):
                with self.assertRaises(TimeoutError):
                    self.send(frame("wire", targets=[]))
            self.tool.assert_not_called()
        finally:
            os.close(fd)
        self.assertEqual(self.send(frame("wire", targets=[])), OK)


class EntryPointTests(unittest.TestCase):
    def test_only_dedicated_root_invocation_is_allowed(self):
        with (patch.object(peer.socket, "gethostname", return_value=peer.NODE) as host,
              patch.object(os, "geteuid", return_value=0) as uid,
              patch.object(Path, "cwd", return_value=Path("/opt/sbx-p1")),
              patch.object(sys, "argv", ["peer_worker.py"]),
              patch.dict(os.environ, {}, clear=True)):
            peer._operator()
            host.return_value = "sbx-p0-1"
            with self.assertRaises(RuntimeError):
                peer._operator()
            host.return_value = peer.NODE
            uid.return_value = 1000
            with self.assertRaises(RuntimeError):
                peer._operator()
            uid.return_value = 0
            os.environ["SSH_ORIGINAL_COMMAND"] = "id"
            with self.assertRaises(RuntimeError):
                peer._operator()

    def test_wrong_invocation_only_reports_generic_failure(self):
        result = subprocess.run([sys.executable, "-B", peer.__file__, "unexpected"],
                                input=frame("receive") + KEY, capture_output=True,
                                timeout=10, check=False)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (1, b"", b"peer request failed\n"))


if __name__ == "__main__":
    unittest.main()
