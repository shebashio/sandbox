"""Offline contract and crash tests. All persistence uses a private temporary DB."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "native-p0"))
import broker

CREATE = dict(action="create", requestId="a" * 32, name="lab")


def call(body, user="sbxp1"):
    return broker.dispatch(user, body)


class BrokerTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(broker, "STATE", Path(tmp)))
        self.enterContext(patch.object(broker, "DB", Path(tmp) / "test.db"))
        self.vm = self.enterContext(patch.object(broker, "Runtime")).return_value
        self.vm.has_network_file.return_value = False
        self.vm.logs.return_value = b""
        self.vm.sid = "0" * 32
        self.vm.boot = "1" * 32
        self.vm.slot = "a"
        with broker.transaction() as db:
            db.executescript(broker.SCHEMA)

    def reject(self, code, body, user="sbxp1"):
        with self.assertRaises(broker.Rejected) as exc:
            call(body, user)
        self.assertEqual(exc.exception.body["code"], code)

    def test_concurrent_retries_and_quota(self):
        with ThreadPoolExecutor(6) as pool:
            ops = list(pool.map(call, [CREATE] * 6))
        self.assertEqual(len({op["id"] for op in ops}), 1)
        call(CREATE, "sbxp1test")
        self.reject("ALREADY_EXISTS", dict(CREATE, name="other"))
        self.reject("RESOURCE_EXHAUSTED", dict(CREATE, requestId="b"*32, name="other"))
        self.assertEqual(call(CREATE), ops[0])

    def test_tenant_and_role(self):
        op = call(CREATE)
        sid = op["sandboxId"]
        self.assertFalse(call(dict(action="list"), "sbxp1test")["operations"])
        self.reject("NOT_FOUND", dict(action="operation", id=op["id"]), "sbxp1test")
        self.reject("NOT_FOUND", dict(action="events", id=sid), "sbxp1test")
        self.reject("PERMISSION_DENIED", CREATE, "sbxp1view")
        for action in ("exec", "start", "stop", "remove", "restore", "terminal", "save", "resume"):
            body = dict(action=action, id=sid)
            if action != "terminal":
                body.update(dict(argv=["id"]) if action == "exec" else dict(requestId="d"*32))
            self.reject("NOT_FOUND", body, "sbxp1test")
            self.reject("PERMISSION_DENIED", body, "sbxp1view")
        self.vm.execute.assert_not_called()

    def test_closed_schema(self):
        for extra in ("tenant", "hostPath", "image", "policy", "command", "role", "purge"):
            self.reject("INVALID_ARGUMENT", {**CREATE, extra: True})
        for args in ([], ["a"]*257, [""], ["a\0b"], ["é"*4095]):
            self.reject("INVALID_ARGUMENT", dict(action="exec", id="0"*32, argv=args))
        self.assertEqual(broker.validate(dict(action="exec", id="0"*32, argv=["é"*4094]), True), "exec")

    def test_crash_reuses_boot_and_only_one_writer(self):
        op = call(CREATE)
        sid = op["sandboxId"]
        with broker.transaction() as db:
            db.execute("UPDATE operation SET state='running'")
            boot = db.execute("SELECT boot FROM sandbox").fetchone()[0]
        self.reject("FAILED_PRECONDITION", dict(action="stop", id=sid, requestId="b"*32))
        self.assertFalse(broker.step("b"))
        self.assertTrue(broker.step("a"))
        broker.Runtime.assert_called_once_with(sid, "a", boot)
        self.assertFalse(broker.step("a"))
        self.assertEqual(call(CREATE)["state"], "succeeded")
        for action, state in (("stop", "stopped"), ("remove", "retained"), ("restore", "stopped"), ("start", "running")):
            call(dict(action=action, requestId=broker.secrets.token_hex(16), id=sid))
            broker.step(None if action in ("remove", "restore") else "a")
            self.assertEqual(call(dict(action="list"))["sandboxes"][0]["state"], state)
        self.assertNotEqual(boot, broker.Runtime.call_args.args[2])
        self.assertEqual(self.vm.verify_retained.call_count, 2)

    def running(self):
        sid = call(CREATE)["sandboxId"]
        broker.step("a")
        self.vm.retired.return_value = True
        self.vm.reset_mock()
        return sid, broker.Runtime.call_args.args[2]

    def test_agent_binding_survives_retries_and_legacy_rows(self):
        with patch.object(broker, "agent_images", return_value={"codex": "local"}):
            job = call(dict(CREATE, template="codex"))
            self.reject("ALREADY_EXISTS", CREATE)
            self.reject("INVALID_ARGUMENT", dict(CREATE, template="codex; sh"))
            self.reject("FAILED_PRECONDITION", dict(CREATE, template="claude", requestId="d"*32))
            broker.step("a")
            self.assertEqual(self.vm.template, "codex")
            self.assertEqual(call(dict(CREATE, template="codex"))["id"], job["id"])
            inv = call(dict(action="list"))
            self.assertEqual(inv["templates"], ["base", "codex"])
            self.assertEqual(inv["sandboxes"][0]["template"], "codex")
        with broker.transaction() as db:
            db.execute("DELETE FROM template")
        self.assertEqual(call(dict(action="list"))["sandboxes"][0]["template"], "base")

    def test_saved_vm_resumes_same_boot_after_crash(self):
        sid, boot = self.running()
        with broker.transaction() as db:
            db.execute("DELETE FROM system_disk")  # Legacy paused guest.
        for i, action in enumerate(("save", "resume", "save", "start")):
            req = dict(action=action, id=sid, requestId=str(i)*32)
            call(req)
            with broker.transaction() as db:
                db.execute("UPDATE operation SET state='running' WHERE state='queued'")
            broker.step("a")
            self.assertEqual(broker.Runtime.call_args.args[2], boot)
            self.assertEqual(self.vm.set_saved.call_args.args[0], action == "save")
            self.assertEqual(call(req)["state"], "succeeded")
            if action == "save":
                self.reject("FAILED_PRECONDITION", dict(action="terminal", id=sid))
                self.reject("FAILED_PRECONDITION", dict(action="exec", id=sid, argv=["id"]))
                broker.observe("a")
                self.assertFalse(broker.step("a"))
        self.vm.start.assert_not_called()
        self.vm.stop.assert_not_called()

    def test_busy_terminal_rejects_lifecycle_change(self):
        sid, _ = self.running()
        with broker.LOCKS["a"]:
            self.reject("FAILED_PRECONDITION", dict(action="save", id=sid, requestId="f"*32))
            self.reject("RESOURCE_EXHAUSTED", dict(action="terminal", id=sid))

    def test_lost_saved_instance_never_cold_boots(self):
        sid, boot = self.running()
        with broker.transaction() as db:
            db.execute("DELETE FROM system_disk")  # Legacy paused guest.
        call(dict(action="save", id=sid, requestId="e"*32))
        broker.step("a")
        self.vm.check_saved.side_effect = RuntimeError("UID changed")
        self.assertEqual(broker.observe("a"), (sid, boot, "saved"))
        self.assertFalse(broker.step("a"))
        self.vm.start.assert_not_called()

    def test_recovery_fences_before_rotation_and_limits_repeated_loss(self):
        sid, boot = self.running()
        broker.observe("a")
        broker.step("a")
        self.assertEqual([c[0] for c in self.vm.method_calls if c[0] in ("start", "stop")],
                         ["stop", "start"])
        self.assertFalse(self.vm.start.call_args.kwargs["initial"])
        self.assertNotEqual(boot, broker.Runtime.call_args.args[2])
        broker.observe("a")
        self.assertFalse(broker.step("a"))
        self.assertEqual(call(dict(action="list"))["sandboxes"][0]["state"], "failed")
        self.assertEqual(self.vm.start.call_count, 1)

    def test_unverifiable_writer_blocks_recovery(self):
        sid, boot = self.running()
        self.vm.retired.side_effect = RuntimeError("node replaced")
        self.assertEqual(broker.observe("a"), (sid, boot, "running"))
        self.assertFalse(broker.step("a"))
        self.vm.stop.assert_not_called()
        self.vm.start.assert_not_called()

    def test_stop_wins_against_concurrent_guest_loss(self):
        sid, _ = self.running()
        def race():
            call(dict(action="stop", id=sid, requestId="c"*32))
            return True
        self.vm.retired.side_effect = race
        broker.observe("a")
        broker.step("a")
        self.assertFalse(broker.step("a"))
        self.vm.start.assert_not_called()
        self.assertEqual(call(dict(action="list"))["sandboxes"][0]["state"], "stopped")

    def test_failed_detachment_cannot_rotate_boot(self):
        _, boot = self.running()
        broker.observe("a")
        self.vm.stop.side_effect = RuntimeError("open writer")
        broker.step("a")
        with broker.transaction() as db:
            row = db.execute("SELECT boot,state FROM sandbox").fetchone()
            self.assertEqual(tuple(row), (boot, "failed"))
        self.vm.start.assert_not_called()

    def test_crash_after_fence_resumes_new_boot(self):
        self.running()
        broker.observe("a")
        with broker.transaction() as db:
            db.execute("UPDATE sandbox SET boot=?", ("e"*32,))
            db.execute("UPDATE operation SET state='running' WHERE state='queued'")
        broker.step("a")
        self.assertEqual(broker.Runtime.call_args.args[2], "e"*32)
        self.vm.stop.assert_not_called()
        self.assertFalse(self.vm.start.call_args.kwargs["initial"])

    def test_network_and_activity_have_independent_history_windows(self):
        sid = call(CREATE)["sandboxId"]
        with broker.transaction() as db:
            for kind in ("exec", "network"):
                for i in range(100):
                    broker.event(db, sid, str(i), kind)
        data = dict(action="events", id=sid)
        history = call(data, "sbxp1view")["events"]
        self.assertEqual([(e["kind"], e["message"]) for e in history],
                         [(kind, str(i)) for kind in ("network", "exec") for i in range(99, 19, -1)])
        self.reject("NOT_FOUND", data, "sbxp1test")

    def test_gateway_only_records_own_redacted_decisions_once(self):
        self.vm.sid = call(CREATE)["sandboxId"]
        self.vm.logs.return_value = (
            b"2026-12-01T10:00:00.000123456Z decision sandbox=a allow=false port=443 bytes=0\n"
            b"2026-12-01T10:00:01Z decision sandbox=b allow=false port=80 bytes=0\n"
            b"2026-12-01T10:00:02Z unrelated content\n")
        broker.decisions(self.vm)
        broker.decisions(self.vm)
        history = call(dict(action="events", id=self.vm.sid))["events"]
        self.assertEqual([e["message"] for e in history if e["kind"] == "network"],
                         ["Denied connection to port 443"])


if __name__ == "__main__":
    unittest.main()
