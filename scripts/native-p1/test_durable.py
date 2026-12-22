"""Storage and compute leases are independent. A checkpoint is never a cold boot."""
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
import json
import socket
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "native-p0"))
import broker
import provider
import runtime


class DiskLifecycle(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(broker, "STATE", self.dir))
        self.enterContext(patch.object(broker, "DB", self.dir / "test.db"))
        self.vm = self.enterContext(patch.object(broker, "Runtime")).return_value
        self.vm.has_network_file.return_value = False
        self.vm.logs.return_value = b""
        self.vm.sid = "0" * 32
        self.vm.boot = "1" * 32
        self.vm.slot = "a"
        broker.initialize()

    def request(self, action, **fields):
        return broker.dispatch("sbxp1", dict(action=action, requestId=broker.secrets.token_hex(16), **fields))

    def test_disk_save_releases_compute_and_resume_rebinds(self):
        sid = self.request("create", name="one")["sandboxId"]
        broker.step("a")
        self.request("save", id=sid)
        broker.step("a")
        self.vm.hibernate.assert_called_once()
        with broker.transaction() as db:
            self.assertEqual(broker.free_slots(db), ["a", "b"])
            first = db.execute("SELECT boot FROM sandbox").fetchone()[0]
        self.request("create", name="two")
        broker.step("a")
        self.request("start", id=sid)
        broker.step("b")
        self.assertTrue(self.vm.start.call_args.kwargs["resume"])
        self.assertNotEqual(first, broker.Runtime.call_args.args[2])
        self.assertEqual(broker.Runtime.call_args.args[:2], (sid, "b"))
        self.vm.set_saved.assert_not_called()

    def test_interrupted_resume_can_only_reconcile_reserved_identity(self):
        sid = self.request("create", name="retry")["sandboxId"]
        broker.step("a")
        self.request("save", id=sid)
        broker.step("a")
        self.request("resume", id=sid)
        self.vm.start.side_effect = TimeoutError()
        broker.step("a")
        first = broker.Runtime.call_args.args
        with self.assertRaises(broker.Rejected):
            self.request("stop", id=sid)
        with self.assertRaises(broker.Rejected):
            self.request("start", id=sid)
        self.vm.start.side_effect = None
        self.request("resume", id=sid)
        broker.step("a")
        self.assertEqual(broker.Runtime.call_args.args, first)
        self.assertTrue(self.vm.start.call_args.kwargs["resume"])
        self.vm.stop.assert_not_called()

    def test_uncertain_checkpoint_reserves_compute(self):
        sid = self.request("create", name="one")["sandboxId"]
        broker.step("a")
        self.vm.hibernate.side_effect = ValueError("unconfirmed")
        self.request("save", id=sid)
        broker.step("a")
        inv = broker.dispatch("sbxp1", dict(action="list"))
        self.assertEqual(inv["available"], 1)
        self.assertEqual(inv["sandboxes"][0]["state"], "failed")
        with self.assertRaises(broker.Rejected):
            self.request("resume", id=sid)

    def test_migration_preserves_guest_and_operation(self):
        other = self.dir / "previous.db"
        with patch.object(broker, "DB", other):
            with closing(sqlite3.connect(other)) as db, db:
                db.executescript(broker.SCHEMA.replace("slot TEXT UNIQUE", "slot TEXT NOT NULL UNIQUE"))
                db.execute("INSERT INTO sandbox VALUES('s','primary','old','retained','a','b',42)")
                db.execute("INSERT INTO operation VALUES('o','s','primary','r','old','create','succeeded','ok',42)")
            broker.initialize()
            broker.initialize()
            with broker.transaction() as db:
                self.assertEqual(tuple(db.execute("SELECT id, slot, boot FROM sandbox").fetchone()), ("s",None,"b"))
                self.assertEqual(db.execute("SELECT sandboxId FROM operation").fetchone()[0], "s")
                self.assertFalse(db.execute("PRAGMA foreign_key_check").fetchall())

    def test_waits_for_launcher_and_cni_without_forcing_detach(self):
        with patch.object(runtime, "STATE", self.dir):
            vm = runtime.Runtime("a"*32, "b", "c"*32)
        with patch.object(runtime, "get", side_effect=[{"items":[{}]}, {"items":[]}, {"items":[]}]), \
                patch.object(runtime, "bridges", side_effect=[[{}], []]), patch.object(runtime.time, "sleep") as wait:
            vm.wait_detached()
            self.assertEqual(wait.call_count, 2)
        with patch.object(runtime, "get", return_value={"items":[{}]}), \
                patch.object(runtime.time, "monotonic", side_effect=[0,46]), self.assertRaises(RuntimeError):
            vm.wait_detached()

    def test_corrupt_checkpoint_blocks_resume(self):
        with patch.object(runtime, "STATE", self.dir):
            vm = runtime.Runtime("a"*32, "b", "c"*32)
            (vm.path / "hardware").write_text("abi")
            vm.checkpoint.write_text(json.dumps(dict(sid=vm.sid, hardware="abi", disks={"system":"old"})))
            with patch.object(vm, "disk_manifest", return_value={"system":"changed"}):
                with self.assertRaisesRegex(RuntimeError, "checkpoint changed"):
                    vm.verify_checkpoint()


class Provider(unittest.TestCase):
    def test_transient_dns_retry_still_checks_every_answer(self):
        temporary = socket.gaierror(socket.EAI_AGAIN, "temporary")
        for ip in ("8.8.8.8", "169.254.169.254"):
            answer = [(0, 0, 0, 0, (ip, 443))]
            with self.subTest(ip=ip), patch.object(provider.time, "sleep") as wait, \
                    patch.object(socket, "getaddrinfo", side_effect=[temporary, answer]):
                if ip == "8.8.8.8":
                    self.assertEqual(provider.addresses(["api.example.com"]), "api.example.com 8.8.8.8\n")
                else:
                    with self.assertRaises(RuntimeError):
                        provider.addresses(["api.example.com"])
                wait.assert_called_once_with(1)

    def test_no_partial_pins_on_resolver_failure(self):
        for code, attempts in ((socket.EAI_AGAIN, 3), (socket.EAI_NONAME, 1)):
            answer = [(0, 0, 0, 0, ("8.8.8.8", 443))]
            errors = [socket.gaierror(code, "unavailable")] * attempts
            with self.subTest(code=code), patch.object(provider.time, "sleep"), \
                    patch.object(socket, "getaddrinfo", side_effect=[answer, *errors]) as lookup:
                with self.assertRaises(socket.gaierror):
                    provider.addresses(["api.example.com", "other.example.com"])
                self.assertEqual(lookup.call_count, 1 + attempts)

    def test_dns_rebinding_rejected(self):
        for addr in ("127.0.0.1", "169.254.169.254", "100.64.0.10", "192.168.1.1", "168.63.129.16",
                     "10.43.0.1", "224.0.0.1", "0.0.0.0", "192.0.2.1"):
            with self.subTest(addr=addr), patch.object(socket, "getaddrinfo",
                    return_value=[(0,0,0,0,("8.8.8.8",443)), (0,0,0,0,(addr,443))]):
                with self.assertRaises(RuntimeError):
                    provider.addresses(["api.example.com"])

    def test_policy_only_selects_gateway(self):
        policy = provider.policy({"sbx-boot":"current"}, "api.example.com 8.8.8.8\n")
        self.assertEqual(policy["podSelector"]["matchLabels"], {"sbx-boot":"current","sbx-role":"edge"})
        self.assertEqual(policy["egress"], [{"ports":[{"protocol":"TCP","port":443}],
                                              "to":[{"ipBlock":{"cidr":"8.8.8.8/32"}}]}])
