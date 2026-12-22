"""Offline storage tests. No native import side effects, subprocesses or device access."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


spec = importlib.util.spec_from_file_location("p1_storage", Path(__file__).with_name("storage.py"))
storage = importlib.util.module_from_spec(spec)
with patch.dict(sys.modules, native=types.SimpleNamespace(
        get=Mock(), k=Mock(), create=Mock(), require=require)):
    spec.loader.exec_module(storage)

SID = "a" * 32
NS = "sbx-p1-" + SID
IDS = {"namespace_uid": "ns-uid", "pv_uid": "pv-uid", "pvc_uid": "pvc-uid"}
ROOT_IDS = {"namespace_uid": "ns-uid", "pv_uid": "system-pv-uid", "pvc_uid": "system-pvc-uid"}


class FakeDisk:
    def __init__(self, claim, name, loop, ids, root):
        self.claim = claim
        self.name = name
        self.loop_name = loop
        self.ids = ids
        self.loop = None
        self.active = False
        self.luks = None
        self.objects = {}
        self.path = str(root / "volumes" / (SID if claim == "workspace" else "system-" + SID) / "disk.luks")
        self.contents = root / (name + ".raw")


class StorageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.directory = root / "volumes" / SID
        self.ns = {"name": NS, "uid": "ns-uid", "labels": {"sbx-id": SID, "sbx-test-only": "true"}}
        self.image = root / "noble.raw"
        self.work = FakeDisk("workspace", "sbx-p1-work-" + SID, "/dev/loop123", IDS, root)
        self.system = FakeDisk("system", "sbx-p1-system-" + SID, "/dev/loop124", ROOT_IDS, root)
        self.disks = (self.work, self.system)
        self.waits = []
        self.users = {"pods": [], "vmi": [], "volumeattachments.storage.k8s.io": []}
        self.commands = []
        self.deleted = []
        self.enterContext(patch.dict(os.environ, P0_UID="test-cluster"))
        self.enterContext(patch.multiple(storage, ROOT=root / "volumes", MAPPERS=root / "mapper",
                                         get=self.get, k=self.k, _run=self.run_tool,
                                         _operator=Mock()))
        self.enterContext(patch.object(storage, "create", self.create))
        storage.MAPPERS.mkdir()
        self.enterContext(patch.object(storage._Workspace, "loop", lambda w: self.disk(w.name).loop))
        self.enterContext(patch.object(storage._Workspace, "mapped",
                                       lambda w, loop, uid, **kw: self.disk(w.name).active))
        self.enterContext(patch.object(os, "posix_fallocate", lambda fd, start, size: os.ftruncate(fd, size),
                                       create=True))
        self.enterContext(patch.object(storage.subprocess, "run", side_effect=AssertionError("real command")))

    def test_restart_never_provisions_a_missing_disk(self):
        with self.assertRaisesRegex(RuntimeError, "existing workspace missing"):
            storage.ensure(SID, allow_create=False)
        self.assertFalse(self.directory.exists())
        self.assertFalse(self.work.objects)

    def test_live_verification_cannot_reopen_an_inactive_mapping(self):
        storage.ensure(SID)
        storage.verify_active(SID)
        storage.close(SID)
        with self.assertRaisesRegex(RuntimeError, "mapping unavailable"):
            storage.verify_active(SID)
        self.assertFalse(self.work.active)

    def get(self, kind, *args):
        if kind == "ns":
            self.assertEqual(args, (NS,))
            return {"metadata": self.ns}
        if kind in self.users:
            return {"items": self.users[kind]}
        return self.disk(args[0]).objects[kind]

    def disk(self, name):
        return next(d for d in self.disks if name in (d.claim, d.name, d.loop_name, d.path))

    def create(self, kind, name, ns=None, **fields):
        resource = {"PersistentVolumeClaim": "pvc", "PersistentVolume": "pv"}[kind]
        disk = self.disk(name)
        self.assertNotIn(resource, disk.objects)
        obj = {"metadata": {"name": name, "uid": disk.ids[resource + "_uid"], "namespace": ns,
                            "labels": fields["labels"]}, "spec": fields["spec"]}
        disk.objects[resource] = copy.deepcopy(obj)
        return obj

    def k(self, action, *args, **kwargs):
        if action == "get":
            self.assertIn("--ignore-not-found", args)
            return b"present" if args[0] in self.disk(args[1]).objects else b""
        if action == "wait":
            self.waits.append(args[1])
            return b""
        self.assertEqual((action, args[0], args[-2:]), ("delete", "--raw", ("-f", "-")))
        resource = "pvc" if "/persistentvolumeclaims/" in args[1] else "pv"
        disk = self.disk(args[1].rsplit("/", 1)[1])
        uid = json.loads(kwargs["data"])["preconditions"]["uid"]
        self.assertEqual(uid, disk.objects[resource]["metadata"]["uid"])
        self.deleted.append(resource)
        del disk.objects[resource]

    def run_tool(self, *args, data=b""):
        self.commands.append(args)
        tool = args[0]
        if tool == "systemd-creds":
            self.assertEqual(args[-2:], ("-", "-"))
            disk = self.disk(args[-3].removeprefix("--name="))
            if args[1] == "encrypt":
                self.assertIn("--with-key=host", args)
                self.assertEqual(len(data), 64)
                disk.secret = data
                return b"wrapped"
            self.assertEqual(data, b"wrapped")
            return disk.secret
        if tool == "losetup":
            disk = self.disk(args[-1])
            if args[1] == "--detach":
                self.assertFalse(disk.active)
                self.assertEqual(args[2], disk.loop)
                disk.loop = None
                return b""
            self.assertIn("--nooverlap", args)
            disk.loop = disk.loop_name
            return disk.loop.encode()
        if tool == "mkfs.ext4":
            self.assertTrue(self.work.active)
            self.assertIn("SBXWORK", args)
            self.assertEqual(args[-1], str(storage.MAPPERS / self.work.name))
            return b""
        self.assertEqual(tool, "cryptsetup")
        disk = self.disk(args[-1])
        device = storage.MAPPERS / disk.name
        if args[1] == "luksUUID":
            return disk.luks.encode()
        if args[1] == "close":
            device.unlink()
            disk.active = False
            return b""
        self.assertEqual(data, disk.secret)
        self.assertIn("--key-file", args)
        if args[1] == "luksFormat":
            self.assertIsNone(disk.luks)
            self.assertIn("luks2", args)
            disk.luks = args[args.index("--uuid") + 1]
        else:
            self.assertEqual(args[1], "open")
            self.assertEqual(args[-2], disk.loop)
            disk.contents.touch()
            device.symlink_to(disk.contents)
            disk.active = True
        return b""

    def test_invalid_id_never_reaches_operator(self):
        for sid in ("", SID.upper(), SID + "\n", "../" + SID, "0" * 31, 123):
            with self.assertRaises(RuntimeError):
                storage.ensure(sid)
        storage._operator.assert_not_called()

    def stage_image(self, data=b"guest\0disk"):
        self.image.write_bytes(data)
        self.image.chmod(0o600)
        self.enterContext(patch.object(storage, "ROOT_SHA256", hashlib.sha256(data).hexdigest()))

    def test_changed_root_seed_is_never_published(self):
        self.stage_image()
        self.image.write_bytes(b"replacement")
        with self.assertRaisesRegex(RuntimeError, "unapproved root image"):
            storage.ensure_root(SID, allow_create=True)
        self.assertFalse(self.system.objects)
        self.assertFalse(self.system.active)

    def test_system_seed_is_synced_once_before_publication(self):
        data = bytes(range(256)) * 4096 + b"\0tail"
        self.stage_image(data)
        synced = []
        fsync = os.fsync

        def sync(fd):
            fsync(fd)
            if self.system.active and os.path.samestat(os.fstat(fd), self.system.contents.stat()):
                self.assertFalse(self.system.objects)
                self.assertEqual(self.system.contents.read_bytes(), data)
                synced.append(True)

        with patch.object(os, "fsync", sync):
            storage.ensure_root(SID, allow_create=True)
        self.assertEqual(synced, [True])
        self.assertEqual(self.image.read_bytes(), data)
        pv = self.system.objects["pv"]["spec"]
        pvc = self.system.objects["pvc"]["spec"]
        self.assertEqual(pv["capacity"], {"storage": "6Gi"})
        self.assertEqual(pv["capacity"], pvc["resources"]["requests"])
        self.assertEqual(pv["claimRef"], {"uid": ROOT_IDS["pvc_uid"], "namespace": NS, "name": "system"})
        self.assertEqual(pv["persistentVolumeReclaimPolicy"], "Retain")
        self.assertEqual(pvc["volumeName"], self.system.name)
        self.assertEqual(pv["local"]["path"], str(storage.MAPPERS / self.system.name))
        self.assertEqual(self.waits, ["pv/" + self.system.name, "pvc/system"])
        for spec in (pv, pvc):
            self.assertEqual(spec["volumeMode"], "Block")
            self.assertEqual(spec["accessModes"], ["ReadWriteOnce"])
        with storage._locked(SID, system=True) as w:
            self.assertEqual(w.disk.stat().st_size, (6 << 30) + (16 << 20))
            self.assertEqual(w.owner()["luks"], self.system.luks)
        self.system.contents.write_bytes(b"guest changes and hibernation data")
        self.image.unlink()
        storage.ensure_root(SID, allow_create=True)
        storage.verify_root(SID)
        storage.close_root(SID)
        with self.assertRaisesRegex(RuntimeError, "mapping unavailable"):
            storage.verify_root(SID)
        self.assertFalse(self.system.active)
        storage.ensure_root(SID, allow_create=False)
        storage.verify_root(SID)
        self.assertEqual(self.system.contents.read_bytes(), b"guest changes and hibernation data")
        self.assertEqual(sum("luksFormat" in cmd for cmd in self.commands), 1)
        self.assertFalse(any(cmd[0] == "mkfs.ext4" for cmd in self.commands))

    def test_system_and_workspace_are_independent(self):
        storage.ensure(SID)
        with storage._locked(SID) as work:
            owner = work.owner()
            self.assertEqual(work.directory, self.directory)
            self.assertEqual(set(owner["identity"]),
                             {"sid", "cluster", "namespace", "node", "disk", "credential"})
        self.stage_image()
        storage.ensure_root(SID, allow_create=True)
        storage.verify_active(SID)
        storage.verify_root(SID)
        self.assertNotEqual(self.work.secret, self.system.secret)
        self.assertNotEqual(self.work.luks, self.system.luks)
        with storage._locked(SID, system=True) as system:
            self.assertNotEqual(system.device, work.device)
            self.assertNotEqual(system.credential, work.credential)
            self.assertNotEqual(system.owner()["pv"], owner["pv"])
        storage.close_root(SID)
        storage.verify_active(SID)
        for key in ROOT_IDS:
            with self.assertRaisesRegex(RuntimeError, "not authorized"):
                storage.cleanup_root_test(SID, **{**ROOT_IDS, key: "replacement"})
        self.assertFalse(self.deleted)
        storage.cleanup_root_test(SID, **ROOT_IDS)
        self.assertFalse(system.directory.exists())
        self.assertFalse(self.system.objects)
        self.assertEqual(self.waits[-2:], ["pvc/system", "pv/" + self.system.name])
        storage.verify_active(SID)
        with storage._locked(SID) as work:
            self.assertEqual(work.owner(), owner)

    def test_system_creation_requires_explicit_permission_and_absence(self):
        self.stage_image()
        with self.assertRaises(TypeError):
            storage.ensure_root(SID)
        for policy in (False, "false"):
            with self.assertRaises(RuntimeError):
                storage.ensure_root(SID, allow_create=policy)
        for kind in ("pv", "pvc"):
            with patch.dict(self.system.objects, {kind: {}}):
                with self.assertRaisesRegex(RuntimeError, "existing"):
                    storage.ensure_root(SID, allow_create=True)
        self.assertFalse(self.commands)
        self.assertFalse(Path(self.system.path).parent.exists())

    def test_system_image_must_be_private_regular_nonempty_and_fit(self):
        self.stage_image()
        lstat = Path.lstat

        def foreign_owner(path):
            info = lstat(path)
            if path == self.image:
                return Mock(wraps=info, st_mode=info.st_mode, st_uid=info.st_uid + 1, st_nlink=1)
            return info

        with patch.object(Path, "lstat", foreign_owner), self.assertRaisesRegex(RuntimeError, "unsafe"):
            storage.ensure_root(SID, allow_create=True)
        self.image.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, "unsafe storage path"):
            storage.ensure_root(SID, allow_create=True)
        self.image.chmod(0o600)
        other = self.image.rename(self.image.with_suffix(".other"))
        self.image.symlink_to(other)
        with self.assertRaisesRegex(RuntimeError, "unsafe storage path"):
            storage.ensure_root(SID, allow_create=True)
        self.image.unlink()
        self.image.hardlink_to(other)
        with self.assertRaisesRegex(RuntimeError, "unsafe storage path"):
            storage.ensure_root(SID, allow_create=True)
        other.unlink()
        for size in (0, (6 << 30) + 1):
            os.truncate(self.image, size)
            with self.assertRaisesRegex(RuntimeError, "image size"):
                storage.ensure_root(SID, allow_create=True)
        self.assertFalse(self.commands)
        self.assertFalse(Path(self.system.path).parent.exists())

    def test_image_replaced_during_provision_is_never_copied(self):
        self.stage_image()

        def swap_image(*args, **kwargs):
            if args[:2] == ("cryptsetup", "open"):
                self.image.rename(self.image.with_suffix(".old"))
                self.stage_image(b"replacement")
            return self.run_tool(*args, **kwargs)

        with patch.object(storage, "_run", swap_image), self.assertRaisesRegex(RuntimeError, "image changed"):
            storage.ensure_root(SID, allow_create=True)
        self.assertEqual(self.system.contents.read_bytes(), b"")
        self.assertFalse(self.system.objects)
        self.assertIsNone(self.system.loop)

    def test_failed_system_sync_quarantines_disk_without_retrying_seed(self):
        self.stage_image()
        fsync = os.fsync

        def fail_sync(fd):
            if self.system.active:
                raise OSError("sync failed")
            fsync(fd)

        with patch.object(os, "fsync", fail_sync), self.assertRaisesRegex(OSError, "sync failed"):
            storage.ensure_root(SID, allow_create=True)
        self.assertFalse(self.system.active)
        self.assertIsNone(self.system.loop)
        self.assertFalse(self.system.objects)
        self.assertTrue(Path(self.system.path).exists())
        self.commands.clear()
        with self.assertRaises(FileNotFoundError):
            storage.ensure_root(SID, allow_create=True)
        self.assertFalse(self.commands)

    def test_system_fences_consumers_and_replaced_claims(self):
        self.stage_image()
        storage.ensure_root(SID, allow_create=True)
        self.commands.clear()
        for kind, consumer in (
            ("vmi", {}),
            ("pods", {"spec": {"volumes": [{"persistentVolumeClaim": {"claimName": "system"}}]}}),
            ("volumeattachments.storage.k8s.io", {"spec": {"source": {
                "persistentVolumeName": self.system.name}}}),
        ):
            with patch.dict(self.users, {kind: [consumer]}):
                with self.assertRaises(RuntimeError):
                    storage.close_root(SID)
                with self.assertRaises(RuntimeError):
                    storage.cleanup_root_test(SID, **ROOT_IDS)
        with patch.dict(self.system.objects["pv"]["spec"]["claimRef"], uid="replacement"):
            with self.assertRaisesRegex(RuntimeError, "claim UID"):
                storage.verify_root(SID)
            with self.assertRaises(RuntimeError):
                storage.ensure_root(SID, allow_create=True)
        self.assertTrue(self.system.active)
        self.assertFalse(self.commands)
        self.assertFalse(self.deleted)

    def test_prebound_private_disk_and_reopen(self):
        storage.ensure(SID)
        pv, pvc = self.work.objects["pv"]["spec"], self.work.objects["pvc"]["spec"]
        self.assertEqual(pv["claimRef"], {"uid": "pvc-uid", "namespace": NS, "name": "workspace"})
        self.assertEqual(pvc["volumeName"], self.work.objects["pv"]["metadata"]["name"])
        self.assertEqual(pv["persistentVolumeReclaimPolicy"], "Retain")
        self.assertEqual(pv["capacity"], {"storage": "512Mi"})
        self.assertEqual(pv["capacity"], pvc["resources"]["requests"])
        for obj in (pv, pvc):
            self.assertEqual(obj["storageClassName"], "")
            self.assertEqual(obj["volumeMode"], "Block")
            self.assertEqual(obj["accessModes"], ["ReadWriteOnce"])
        terms = pv["nodeAffinity"]["required"]["nodeSelectorTerms"]
        self.assertEqual(terms, [{"matchExpressions": [{"key": "kubernetes.io/hostname",
                          "operator": "In", "values": ["sbx-p0-1"]}]}])
        self.assertEqual((self.directory / "key.cred").read_bytes(), b"wrapped")
        self.assertEqual((self.directory / "disk.luks").stat().st_size, 528 << 20)
        del pv["storageClassName"]  # Kubernetes omits the empty class on a PV.
        storage.ensure(SID)
        storage.close(SID)
        storage.close(SID)
        self.assertIsNone(self.work.loop)
        self.assertFalse(self.deleted)
        storage.ensure(SID)
        self.assertTrue(self.work.active)
        for action in ("luksFormat", "mkfs.ext4", "encrypt"):
            self.assertEqual(sum(action in cmd for cmd in self.commands), 1)
        self.assertEqual(sum("open" in cmd for cmd in self.commands), 2)

    def test_partial_state_and_foreign_resources_never_formatted(self):
        self.work.objects["pv"] = {}
        with self.assertRaises(RuntimeError):
            storage.ensure(SID)
        self.work.objects.clear()
        self.directory.mkdir(parents=True, mode=0o700)
        (self.directory / "disk.luks").write_bytes(b"keep")
        with self.assertRaises((OSError, RuntimeError)):
            storage.ensure(SID)
        self.assertEqual((self.directory / "disk.luks").read_bytes(), b"keep")
        self.assertFalse(self.commands)

    def test_replaced_identities_and_changed_affinity_fail_closed(self):
        storage.ensure(SID)
        commands = list(self.commands)
        for meta in (self.ns, self.work.objects["pv"]["metadata"], self.work.objects["pvc"]["metadata"],
                     self.work.objects["pv"]["spec"]["claimRef"]):
            with patch.dict(meta, uid="replacement"), self.assertRaises(RuntimeError):
                storage.close(SID)
        with patch.dict(self.work.objects["pv"]["spec"], nodeAffinity={}), self.assertRaises(RuntimeError):
            storage.ensure(SID)
        self.assertEqual(commands, self.commands)
        self.assertTrue(self.work.active)

    def test_live_or_terminating_consumer_blocks_close_and_cleanup(self):
        storage.ensure(SID)
        for kind, consumer in (
            ("vmi", {}),
            ("pods", {"metadata": {"deletionTimestamp": "now"}, "spec": {"volumes": [
                {"persistentVolumeClaim": {"claimName": "workspace"}}]}}),
            ("volumeattachments.storage.k8s.io", {"spec": {"source": {
                "persistentVolumeName": self.work.objects["pv"]["metadata"]["name"]}}}),
        ):
            with patch.dict(self.users, {kind: [consumer]}):
                with self.assertRaises(RuntimeError):
                    storage.close(SID)
                with self.assertRaises(RuntimeError):
                    storage.cleanup_test(SID, **IDS)
        self.assertTrue(self.work.active)
        self.assertFalse(self.deleted)

    def test_wrong_luks_uuid_does_not_open_or_reformat(self):
        storage.ensure(SID)
        storage.close(SID)
        self.commands.clear()
        self.work.luks = "replacement"
        with self.assertRaisesRegex(RuntimeError, "LUKS UUID"):
            storage.ensure(SID)
        self.assertFalse(self.work.active)
        self.assertIsNone(self.work.loop)
        self.assertFalse(any(cmd[0] == "mkfs.ext4" or cmd[1] in ("open", "luksFormat")
                             for cmd in self.commands))
        with self.assertRaisesRegex(RuntimeError, "LUKS UUID"):
            storage.cleanup_test(SID, **IDS)
        self.assertFalse(self.deleted)

    def test_replaced_disk_and_symlink_never_reopened(self):
        storage.ensure(SID)
        storage.close(SID)
        disk = self.directory / "disk.luks"
        saved = disk.rename(self.directory / "saved")
        disk.symlink_to(saved)
        self.commands.clear()
        with self.assertRaisesRegex(RuntimeError, "unsafe storage path"):
            storage.ensure(SID)
        disk.unlink()
        with disk.open("xb") as replacement:
            os.fchmod(replacement.fileno(), 0o600)
            replacement.truncate(storage.BACKING)
        with self.assertRaisesRegex(RuntimeError, "ownership"):
            storage.ensure(SID)
        self.assertFalse(self.commands)

    def test_busy_mapping_does_not_detach_or_delete(self):
        storage.ensure(SID)

        def busy(*args, **kwargs):
            if args[:2] == ("cryptsetup", "close"):
                raise RuntimeError("busy")
            return self.run_tool(*args, **kwargs)

        with patch.object(storage, "_run", busy), self.assertRaisesRegex(RuntimeError, "busy"):
            storage.cleanup_test(SID, **IDS)
        self.assertTrue(self.work.active)
        self.assertIsNotNone(self.work.loop)
        self.assertFalse(self.deleted)

    def test_adding_test_label_later_cannot_authorize_cleanup(self):
        del self.ns["labels"]["sbx-test-only"]
        storage.ensure(SID)
        self.ns["labels"]["sbx-test-only"] = "true"
        with self.assertRaisesRegex(RuntimeError, "not authorized"):
            storage.cleanup_test(SID, **IDS)
        self.assertFalse(self.deleted)

    def test_cleanup_requires_original_uids_and_deletes_only_owned_objects(self):
        storage.ensure(SID)
        for key in IDS:
            with self.assertRaises(RuntimeError):
                storage.cleanup_test(SID, **{**IDS, key: "other"})
        self.assertFalse(self.deleted)
        storage.cleanup_test(SID, **IDS)
        self.assertEqual(self.deleted, ["pvc", "pv"])
        self.assertFalse(self.directory.exists())


if __name__ == "__main__":
    unittest.main()
