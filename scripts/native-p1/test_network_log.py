"""Verify the gateway-to-LogResponse boundary using a real, private SQLite journal."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "native-p0"))
import broker
import network_log


def decision(seq, **changes):
    row = dict(seq=seq, slot="a", atMs=1700000000000 + seq, host="api.anthropic.com",
               sni="api.anthropic.com", port=443, allowed=True, ruleId="r1", rule="api.anthropic.com:443",
               reason="allowed by rule", bytesUp=50, bytesDown=124, durationMs=23)
    row.update(changes)
    return json.dumps(row).encode() + b"\n"


class NetworkLog(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(broker, "DB", Path(temp) / "journal.db"))
        broker.initialize()
        self.vm = Mock(sid="1"*32, slot="a", boot="2"*32)
        self.vm.has_network_file.return_value = True
        with broker.transaction() as db:
            db.execute("INSERT INTO sandbox VALUES(?, 'primary','dev','running','a',?,1)",
                       (self.vm.sid, self.vm.boot))

    def query(self, **changes):
        data = dict(action="network", sandbox=self.vm.sid, limit=200)
        data.update(changes)
        return broker.dispatch("sbxp1view", data)["entries"]

    def ingest(self, data):
        self.vm.network_data.return_value = data
        broker.decisions(self.vm)

    def test_both_verdicts_rotation_and_exact_totals(self):
        self.ingest(decision(1) + decision(2))
        self.ingest(decision(2) + decision(3, host="blocked.test", port=0, allowed=False,
                                            reason="no matching allow rule (default deny)",
                                            sni="", ruleId="", rule="", bytesUp=0, bytesDown=0, durationMs=0))
        denied, allowed = self.query()
        self.assertEqual((denied["host"], denied["allowed"], denied["port"]), ("blocked.test", False, 0))
        self.assertEqual(allowed, dict(sandboxId=self.vm.sid, sandboxName="dev", host="api.anthropic.com",
                                      sni="api.anthropic.com", port=443, allowed=True,
                                      ruleId=network_log.rule_id(self.vm.sid, "api.anthropic.com:443"),
                                      rule="api.anthropic.com:443", reason="allowed by rule", count="2",
                                      bytesUp="100", bytesDown="248", durationMs="46",
                                      firstSeenMs="1700000000001", lastSeenMs="1700000000002"))
        self.assertEqual(self.query(limit=1), [denied])
        self.assertEqual(self.query(sandbox=""), [denied, allowed])
        self.vm.logs.assert_not_called()
        with broker.transaction() as db:
            self.assertFalse(broker.rows(db, "SELECT message FROM event WHERE message LIKE '%.com%'"))

    def test_identity_pins_and_viewer_scope(self):
        self.ingest(decision(1, slot="b"))
        self.assertFalse(self.query())
        boot = self.vm.boot
        self.vm.boot = "3"*32
        self.ingest(decision(1))
        self.assertFalse(self.query())
        self.vm.boot = boot
        self.ingest(decision(1))
        query = dict(action="network", sandbox="", limit=1)
        self.assertEqual(broker.dispatch("sbxp1test", query), {"entries": []})
        with self.assertRaises(broker.Rejected) as exc:
            broker.dispatch("sbxp1test", dict(query, sandbox=self.vm.sid))
        self.assertEqual(exc.exception.body["code"], "NOT_FOUND")
        for changes in (dict(tenant="primary"), dict(limit=True), dict(limit=0), dict(limit=5001),
                        dict(sandbox="../guest"), dict(sandbox=None)):
            with self.assertRaises(broker.Rejected):
                self.query(**changes)

    def test_closed_records_and_incomplete_tail(self):
        for invalid in [dict(host="bad.test/path"), dict(host="bad..test"), dict(reason="text\ninjected"),
                        dict(sni="a@b"), dict(port=65536), dict(seq_no=2), dict(allowed=1),
                        dict(payload="private"), dict(bytesUp=-1)]:
            self.ingest(decision(1, **invalid))
        self.ingest(b"not json\n" + decision(2)[:37])
        self.assertEqual(self.query(), [])
        self.ingest(decision(2, host=""))
        row, = self.query()
        self.assertEqual(row["reason"], "Destination redacted")
        self.assertFalse(row["sni"] or row["rule"] or row["ruleId"])

    def test_bounded_per_guest_and_boot_sequence_restart(self):
        with patch.object(network_log, "WINDOW", 2):
            self.ingest(decision(1) + decision(2) + decision(3))
            self.ingest(decision(1) + decision(2) + decision(3))
            self.assertEqual(self.query()[0]["count"], "2")
            self.vm.boot = "4"*32
            with broker.transaction() as db:
                db.execute("UPDATE sandbox SET boot=?", (self.vm.boot,))
            self.ingest(decision(1, host="example.org", rule="", sni="", ruleId=""))
            self.assertEqual({r["host"] for r in self.query()}, {"api.anthropic.com", "example.org"})

    def test_legacy_migration_idempotent(self):
        with broker.transaction() as db:
            db.execute("PRAGMA user_version=0")
            broker.event(db, self.vm.sid, "Denied DNS lookup", "network")
            broker.event(db, self.vm.sid, "Allowed connection to port 443", "network")
        broker.initialize()
        broker.initialize()
        records = self.query()
        self.assertEqual(len(records), 2)
        self.assertTrue(all(not r["host"] and r["reason"] == network_log.LEGACY and r["count"] == "1"
                            for r in records))

    def test_inherited_and_explicit_ids_are_distinct(self):
        with broker.transaction() as db:
            db.execute("INSERT INTO template VALUES(?, 'claude')", (self.vm.sid,))
        self.ingest(decision(1))
        resource = "api.anthropic.com:443"
        self.assertEqual(self.query()[0]["ruleId"], network_log.inherited_id(self.vm.sid, resource))
        explicit = network_log.rule_id(self.vm.sid, resource)
        with broker.transaction() as db:
            db.execute("INSERT INTO host_rule VALUES(?, 'api.anthropic.com', ?, 1)", (self.vm.sid, explicit))
        self.ingest(decision(2))
        self.assertEqual(self.query()[0]["ruleId"], explicit)


if __name__ == "__main__":
    unittest.main()
