"""Offline regression cases for destructive actions, false passes and trust boundaries."""
import base64
import gzip
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

import evidence
import matrix
import native
from control import Console, seed


class Safety(unittest.TestCase):
    def test_inline_cloud_init_fits_and_contains_exact_console_agent(self):
        from contextlib import chdir
        with tempfile.TemporaryDirectory() as tmp, chdir(Path(__file__).resolve().parent):
            key = Path(tmp) / "control"
            Path(str(key) + ".pub").write_text("ssh-ed25519 " + "A"*68 + " guest")
            data = seed(key)
            self.assertLessEqual(len(data.encode()), 2048)
            payload = re.search(r"echo '([A-Za-z0-9+/=]+)' [|] base64", data)[1]
            self.assertEqual(gzip.decompress(base64.b64decode(payload)), Path("console_agent.py").read_bytes())

    def test_storage_node_requires_its_own_ready_multus(self):
        nodes = [{"metadata": {"name": f"sbx-p0-{i}"},
                  "status": {"allocatable": {"devices.kubevirt.io/kvm": "1" if i == 1 else "0"}}}
                 for i in (1, 2)]
        owner = {"uid": "ds", "controller": True}
        pod = {"metadata": {"ownerReferences": [owner]},
               "status": {"conditions": [{"type": "Ready", "status": "True"}]}}
        data = {"ns": {"metadata": {"uid": "expected"}},
                "kv": {"status": {"phase": "Deployed"},
                       "spec": {"configuration": {"developerConfiguration": {}}}},
                "nodes": {"items": nodes}, "ds": {"metadata": {"uid": "ds"}},
                "pods": {"items": [pod]}}
        with patch("native.socket.gethostname", return_value="sbx-p0-1"), \
                patch.dict("os.environ", {"P0_UID": "expected"}), \
                patch("native.get", side_effect=lambda kind, *args: data[kind]) as read:
            native.preflight(storage_node_only=True)
            self.assertIn("spec.nodeName=sbx-p0-1", read.call_args.args)
            with self.assertRaisesRegex(RuntimeError, "KVM"):
                native.preflight()
            owner["uid"] = "stale"
            with self.assertRaisesRegex(RuntimeError, "Multus"):
                native.preflight(storage_node_only=True)

    def test_other_cluster_fails_before_creation(self):
        with patch("native.socket.gethostname", return_value="sbx-p0-1"), \
                patch.dict("os.environ", {"P0_UID": "expected"}), \
                patch("native.get", return_value={"metadata": {"uid": "other"}}), \
                patch("matrix.setup") as setup:
            with self.assertRaisesRegex(RuntimeError, "UID"):
                matrix.main("setup")
            setup.assert_not_called()

    def test_replaced_namespace_is_never_deleted(self):
        for uid, role in [("replaced", "a"), ("original", "other")]:
            with patch.object(Path, "is_file", return_value=True), \
                    patch.object(Path, "read_text", return_value="original"), \
                    patch("matrix.get", return_value={"metadata": {"uid": uid, "labels": {"sbx-lab": role}}}), \
                    patch("matrix.k") as kube:
                with self.assertRaisesRegex(RuntimeError, "replaced"):
                    matrix.cleanup()
                kube.assert_not_called()

    def test_stale_control_handle_does_not_send_commands(self):
        with patch.object(Console, "identity", side_effect=[b"before", b"after"]), \
                patch("control.pty.openpty") as terminal:
            with self.assertRaisesRegex(RuntimeError, "replaced"):
                Console("lab", Path("unused")).command("true")
            terminal.assert_not_called()

    def test_no_extra_tcp_handshake_or_payload(self):
        for extra in (b"accepted", b"payload", b"delivered", b"stream"):
            with patch("evidence.logs", return_value=extra + b" 10.0.0.2\n"), \
                    patch.object(Path, "exists", return_value=False), \
                    patch.object(Path, "write_text") as write:
                with self.assertRaisesRegex(RuntimeError, "unexpected events"):
                    evidence.check()
                write.assert_not_called()

    def test_only_digest_pinned_lab_images(self):
        for name in ("noble", "tools", "edge"):
            self.assertRegex(native.image(name), "^localhost/sbx/" + name + "@sha256:[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
