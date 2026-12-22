"""Exercise the broker with real journal transactions and isolated gateway fixtures."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "native-p0"))
import broker
import network_rules
import provider


class PolicyTests(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(broker, "DB", folder / "journal.db"))
        self.enterContext(patch.object(broker, "STATE", folder))
        broker.initialize()
        self.vm = self.enterContext(patch.object(broker, "Runtime")).return_value
        self.vm.has_network_file.return_value = False
        self.vm.logs.return_value = b""
        self.vm.sid, self.vm.slot, self.vm.boot = "0"*32, "a", "1"*32
        self.vm.upstream = folder / "pins"
        self.vm.upstream.write_text("provider.com 1.1.1.1\n")
        self.vm.apply_policy.side_effect = lambda rev, pins: self.vm.upstream.write_text(pins)
        self.resolve = self.enterContext(patch.object(provider, "_resolve"))
        self.resolve.return_value = [(None, None, None, None, ("1.1.1.1", 443))]
        self.sid = self.lifecycle("create", name="guest")["sandboxId"]
        self.request = dict(action="addRules", sandbox=self.sid,
                            decision="DECISION_ALLOW", resources=["example.com"])

    def lifecycle(self, action, **fields):
        op = broker.dispatch("sbxp1", dict(action=action, requestId=broker.secrets.token_hex(16), **fields))
        self.assertTrue(broker.step("a"))
        return op

    def reject(self, code, user="sbxp1", **fields):
        with self.assertRaises(broker.Rejected) as ctx:
            broker.dispatch(user, {**self.request, **fields})
        self.assertEqual(ctx.exception.body["code"], code)

    def test_authorization_and_literal_targets(self):
        self.reject("PERMISSION_DENIED", "sbxp1view")
        self.reject("NOT_FOUND", "sbxp1test")
        self.reject("INVALID_ARGUMENT", sandbox="guest")
        self.reject("INVALID_ARGUMENT", policy="agent-https")
        self.reject("INVALID_ARGUMENT", decision="allow")
        for item in ([], ["a.com", "b.com"], "a.com", [1], ["**"], ["*.example.com"], ["a..com"],
                     ["a.com\n"], ["a.com:443"], ["user@a.com"], ["a.0x01"], ["a.123"], ["127.0.0.1"],
                     ["host.docker.internal"], ["a.svc"], ["metadata.google.com"], ["a.localhost"]):
            with self.subTest(item=item):
                self.reject("INVALID_ARGUMENT", resources=item)
        self.resolve.assert_not_called()
        self.vm.apply_policy.assert_not_called()

    def test_nonpublic_or_mixed_answer_cannot_be_granted(self):
        self.resolve.return_value.append((None, None, None, None, ("169.254.169.254", 443)))
        self.reject("FAILED_PRECONDITION")
        with broker.transaction() as db:
            self.assertFalse(network_rules.load(db, self.sid))
        self.vm.apply_policy.assert_not_called()

    def test_retry_and_block_preserve_shared_ip_and_reboot_rules(self):
        first = broker.dispatch("sbxp1", self.request)
        self.assertEqual(first, broker.dispatch("sbxp1", self.request))
        self.assertEqual(first["rules"][0]["sandboxId"], self.sid)
        self.assertEqual(first["rules"][0]["id"], network_rules.rule_id(self.sid, "example.com:443"))
        self.assertEqual(self.vm.upstream.read_text(), "provider.com 1.1.1.1\nexample.com 1.1.1.1\n")
        block = broker.dispatch("sbxp1", dict(self.request, decision="DECISION_DENY"))
        self.assertNotEqual(first["rules"][0]["id"], block["rules"][0]["id"])
        self.assertEqual(block["rules"][0]["id"], network_rules.rule_id(self.sid, "example.com"))
        self.assertEqual(self.vm.upstream.read_text(), "provider.com 1.1.1.1\n")
        self.resolve.assert_called_once_with("example.com")
        self.lifecycle("stop", id=self.sid)
        broker.initialize()
        self.lifecycle("start", id=self.sid)
        self.assertEqual(self.vm.rules, {"example.com": False})
        broker.dispatch("sbxp1", self.request)
        self.assertEqual(self.vm.rules, {"example.com": True})

    def test_no_false_success_and_replay_identical_pins(self):
        self.vm.apply_policy.side_effect = TimeoutError()
        self.reject("UNAVAILABLE")
        previous = self.vm.apply_policy.call_args
        self.vm.apply_policy.side_effect = None
        broker.retry_policies()
        self.assertEqual(previous, self.vm.apply_policy.call_args)
        self.resolve.assert_called_once()
        with broker.transaction() as db:
            self.assertFalse(broker.rows(db, "SELECT * FROM pending_policy"))

    def test_live_terminal_independent_but_lifecycle_fenced(self):
        with broker.LOCKS["a"]:
            broker.dispatch("sbxp1", self.request)
        with broker.policy_lease("primary", self.sid):
            self.reject("RESOURCE_EXHAUSTED")
            with self.assertRaises(broker.Rejected):
                broker.dispatch("sbxp1", dict(action="stop", requestId="4"*32, id=self.sid))
        self.vm.editable.return_value = False
        self.reject("FAILED_PRECONDITION")

    def test_no_empty_egress_allow_and_exact_payload(self):
        self.assertNotIn("egress", provider.policy({}, ""))
        rev = "1"*32
        self.assertEqual(network_rules.payload(rev, "", {}), rev+"\n")
        self.assertEqual(network_rules.payload(rev, "example.com 1.1.1.1\n", {"other.com": False}),
                         rev+"\nallow example.com 1.1.1.1\ndeny other.com\n")
        with self.assertRaises(RuntimeError):
            network_rules.payload(rev, "example.com 1.1.1.1\n", {"example.com": False})

    def read(self):
        return broker.dispatch("sbxp1view", dict(action="getPolicy", sandbox=self.sid))["rules"]

    def remove(self, **fields):
        return broker.dispatch("sbxp1", dict(action="removeRules", sandbox=self.sid, **fields))["removed"]

    def test_scope_and_closed_selectors(self):
        self.assertEqual(self.read(), [])
        remove = dict(action="removeRules", sandbox=self.sid, resource="example.com")
        for user, code, data in [
            ("sbxp1view", "PERMISSION_DENIED", remove),
            ("sbxp1test", "NOT_FOUND", remove),
            ("sbxp1test", "NOT_FOUND", dict(action="getPolicy", sandbox=self.sid)),
            ("sbxp1", "INVALID_ARGUMENT", dict(remove, id="1"*32)),
            ("sbxp1", "INVALID_ARGUMENT", dict(remove, resource="*")),
            ("sbxp1", "INVALID_ARGUMENT", dict(action="removeRules", sandbox=self.sid, id="bad")),
        ]:
            with self.assertRaises(broker.Rejected) as ctx:
                broker.dispatch(user, data)
            self.assertEqual(ctx.exception.body["code"], code)
        self.vm.apply_policy.assert_not_called()

    def test_template_block_and_restore(self):
        with broker.transaction() as db:
            db.execute("UPDATE template SET name='claude' WHERE sid=?", (self.sid,))
        defaults = self.read()
        self.assertEqual(len(defaults), 6)
        host = "api.anthropic.com"
        self.assertEqual(defaults[0]["resource"], host + ":443")
        pins = host + " 1.1.1.1\n"
        self.vm.upstream.write_text(pins)
        explicit = broker.dispatch("sbxp1", dict(self.request, resources=[host]))["rules"][0]
        self.assertNotEqual(defaults[0]["id"], explicit["id"])
        with self.assertRaises(broker.Rejected):
            self.remove(id=defaults[0]["id"])
        block = broker.dispatch("sbxp1", dict(self.request, resources=[host], replaceId=explicit["id"],
                                              decision="DECISION_DENY"))["rules"][0]
        self.assertEqual(self.read(), defaults + [block])
        self.assertEqual(self.vm.upstream.read_text(), "")
        self.assertEqual(self.remove(id=block["id"]), [block])
        self.assertEqual(self.read(), defaults)
        self.assertEqual(self.vm.upstream.read_text(), pins)

    def test_atomic_rename_and_collision(self):
        first = broker.dispatch("sbxp1", self.request)["rules"][0]
        edit = dict(replaceId=first["id"], resources=["new.example.com"])
        self.resolve.return_value = [(None, None, None, None, ("127.0.0.1", 443))]
        self.reject("FAILED_PRECONDITION", **edit)
        self.assertEqual(self.read(), [first])
        self.vm.apply_policy.assert_called_once()
        second = broker.dispatch("sbxp1", dict(self.request, **edit, decision="DECISION_DENY"))["rules"][0]
        self.assertEqual(self.read(), [second])
        self.assertEqual(self.vm.apply_policy.call_count, 2)
        self.assertEqual(self.vm.upstream.read_text(), "provider.com 1.1.1.1\n")
        self.reject("NOT_FOUND", **edit)
        self.lifecycle("stop", id=self.sid)
        broker.dispatch("sbxp1", dict(self.request, decision="DECISION_DENY"))
        self.reject("ALREADY_EXISTS", replaceId=second["id"])
        self.assertEqual(self.remove(resource="new.example.com"), [second])
        broker.initialize()
        self.assertEqual(len(self.read()), 1)
        self.lifecycle("start", id=self.sid)
        self.assertEqual(self.vm.rules, {"example.com": False})

    def test_pending_removal_does_not_report_success(self):
        broker.dispatch("sbxp1", self.request)
        self.vm.apply_policy.side_effect = TimeoutError()
        with self.assertRaises(broker.Rejected):
            self.remove(resource="example.com")
        with self.assertRaises(broker.Rejected) as ctx:
            self.read()
        self.assertEqual(ctx.exception.body["code"], "UNAVAILABLE")
        self.vm.apply_policy.side_effect = None
        broker.retry_policies()
        self.assertEqual(self.read(), [])
