"""Offline placement and transport invariants."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "native-p0"))
import portable
import runtime
import storage


class Handoff(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(runtime, "STATE", root))
        self.enterContext(patch.object(portable, "CONFIG", root / "peer.json"))
        portable.CONFIG.touch()
        self.vm = runtime.Runtime("a"*32, "b", "b"*32)
        (self.vm.path / "hardware").write_text("abi")
        self.disks = {k: ["pv", "pvc", k] for k in ("workspace", "system")}
        self.vm.checkpoint.write_text(json.dumps(dict(sid=self.vm.sid, hardware="abi", disks=self.disks)))
        self.enterContext(patch.object(runtime, "bridges", return_value=[]))
        self.link = self.enterContext(patch.object(portable, "Link")).return_value
        self.vm.disk_manifest = Mock(return_value=self.disks)

    def test_transfer_and_replay_keep_original_target(self):
        self.vm.place_checkpoint(Mock())
        self.assertEqual(self.vm.node, portable.PEER)
        self.vm.place_checkpoint(Mock())
        self.link.transfer.assert_called_once()
        self.assertEqual(self.vm.node, portable.PEER)

    def test_source_digest_mismatch_never_sends(self):
        self.vm.disk_manifest.return_value = {}
        with self.assertRaises(RuntimeError):
            self.vm.place_checkpoint(Mock())
        self.link.transfer.assert_not_called()

    def test_failure_retains_source(self):
        self.link.transfer.side_effect = OSError()
        with self.assertRaises(OSError):
            self.vm.place_checkpoint(Mock())
        self.assertEqual(self.vm.node, storage.NODE)

    def test_wrong_incoming_ciphertext_rejected(self):
        self.vm.disk_manifest.side_effect = [self.disks, {**self.disks, "system":["x","y","changed"]}]
        with self.assertRaises(RuntimeError):
            self.vm.place_checkpoint(Mock())

        self.assertEqual(self.vm.node, storage.NODE)
        self.vm.disk_manifest.side_effect = None
        self.vm.place_checkpoint(Mock())
        self.assertEqual(self.link.transfer.call_count, 2)
        self.assertEqual(self.vm.node, portable.PEER)

    def test_lost_placement_never_selects_stale_local_copy(self):
        self.vm.place_checkpoint(Mock())
        (self.vm.path / "placement").unlink()
        with self.assertRaisesRegex(RuntimeError, "missing placement"):
            self.vm.place_checkpoint(Mock())
        with self.assertRaises(RuntimeError):
            portable.location(self.vm.path)

    def test_partial_open_recovery_never_closes_submitted_guest(self):
        with patch.object(self.vm, "owned", return_value=None) as owned, \
                patch.object(storage, "close") as close, patch.object(storage, "close_root") as root:
            self.vm.close_incomplete_restore()
            close.assert_called_once_with(self.vm.sid)
            root.assert_called_once_with(self.vm.sid)
            portable.commit(self.vm.path, portable.PEER)
            self.vm.close_incomplete_restore()
            self.link.disks.assert_called_once_with("close")
            owned.return_value = {"status": {"phase": "Pending"}}
            with self.assertRaises(RuntimeError):
                self.vm.close_incomplete_restore()
            self.assertEqual(self.link.disks.call_count, 1)

    def test_return_and_disabled_placement(self):
        portable.commit(self.vm.path, portable.PEER)
        checkpoint = json.loads(self.vm.checkpoint.read_text())
        checkpoint["node"] = portable.PEER
        self.vm.checkpoint.write_text(json.dumps(checkpoint))
        self.vm.place_checkpoint(Mock())
        self.assertEqual(self.vm.node, storage.NODE)
        portable.CONFIG.unlink()
        self.vm.boot = "c"*32
        del checkpoint["node"]
        self.vm.checkpoint.write_text(json.dumps(checkpoint))
        self.vm.place_checkpoint(Mock())
        self.link.transfer.assert_called_once()

    def test_replica_pins_distinct_claim_and_node(self):
        for system in (True, False):
            work = storage._Workspace(self.vm.sid, {"uid":"1","name":self.vm.ns,"labels":{}}, system=system)
            peer = portable.Replica(work)
            self.assertEqual(peer.claim, work.claim + "-peer")
            self.assertNotEqual(work.device, peer.device)
            self.assertIn(portable.PEER, str(peer.pv_spec("x")["nodeAffinity"]))
            self.assertNotIn(portable.PEER, str(work.pv_spec("x")["nodeAffinity"]))

    def test_delta_staging_and_truncation(self):
        data = bytes(portable.BLOCK) + b"raw"
        def stage(value, budget):
            before = io.BytesIO(bytes(len(data)))
            out = io.BytesIO()
            digest, changes = portable._stage(io.BytesIO(value), before, out, len(data), budget)
            self.assertEqual(out.getvalue(), b"raw")
            self.assertEqual(changes, [(portable.BLOCK, 3)])
            self.assertEqual(digest, hashlib.sha256(data).hexdigest())
        stage(data, 3)
        for value, budget in ((data, 2), (data+b"extra", 10), (data[:-1], 10)):
            with self.assertRaises(RuntimeError):
                stage(value, budget)

    def test_bad_stream_keeps_replica(self):
        disk = self.vm.path / "disk"
        disk.write_bytes(b"safe")
        w = Mock(directory=self.vm.path, disk=disk, backing=4)
        digest = hashlib.sha256(b"next").hexdigest()
        owner = {"identity":{"disk":disk.stat().st_ino}}
        with patch.object(portable, "_closed", return_value=owner), \
                patch.object(portable.shutil, "disk_usage", return_value=Mock(total=2**35, free=2**34)):
            for stream in (b"short", b"", b"evil"):
                with self.assertRaises(RuntimeError):
                    portable._restore(w, io.BytesIO(stream), digest)
                self.assertEqual(disk.read_bytes(), b"safe")
            portable._restore(w, io.BytesIO(b"next"), digest)
            self.assertEqual(disk.read_bytes(), b"next")
