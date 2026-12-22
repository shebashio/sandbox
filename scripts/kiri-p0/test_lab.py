"""Offline tests for the lab's safety boundaries and independent evidence."""
import json
import unittest
from unittest.mock import patch

import lab


class SafetyTests(unittest.TestCase):
    def test_remote_insecure_or_proxied_context_rejected_before_contact(self):
        for cluster in ({"server": "https://example.invalid"},
                        {"server": "https://127.0.0.1:6443", "insecure-skip-tls-verify": True},
                        {"server": "https://127.0.0.1:6443", "proxy-url": "https://example.invalid"}):
            config = json.dumps({"clusters": [{"cluster": cluster}]})
            with patch.object(lab, "kube", return_value=config) as kube:
                with self.assertRaisesRegex(RuntimeError, "verified local"):
                    lab.preflight()
                kube.assert_called_once_with("config", "view", "--minify", "-o", "json")

    def test_replaced_namespace_or_cluster_never_deleted(self):
        run = lab.Lab("original", {}, None, None)
        for cluster, uid, label in [("other", "first", run.ns),
                                    ("original", "second", run.ns),
                                    ("original", "first", "other")]:
            replies = [{"metadata": {"uid": cluster}},
                       {"metadata": {"uid": uid, "labels": {"sbx-p0": label}}}]
            with patch.object(lab, "read", side_effect=replies), patch.object(lab, "kube") as kube:
                with self.assertRaisesRegex(RuntimeError, "refusing cleanup"):
                    run.cleanup("first")
                kube.assert_not_called()

    def test_wrong_uid_never_creates_lab(self):
        with patch.object(lab, "preflight", return_value=("local", {}, False)), \
                patch("sys.argv", ["lab.py", "--hybrid", "wrong"]), patch.object(lab, "Lab") as run:
            with self.assertRaisesRegex(RuntimeError, "UID mismatch"):
                lab.main()
            run.assert_not_called()

    def test_reject_unexpected_socket_payload_or_delivery(self):
        run = lab.Lab("original", {}, None, None)
        run.ips = {"a": "10.0.0.1", "b": "10.0.0.2"}
        baseline = b"accepted 10.0.0.1\naccepted 10.0.0.2\n"
        for event in (b"accepted", b"payload", b"delivered", b"stream", b"invalid marker"):
            with patch.object(run, "logs", return_value=baseline + event + b" 10.0.0.2\n"):
                with self.assertRaises(RuntimeError):
                    run.check_counts(0, 0)

    def test_local_errors_cannot_pass_for_blocked_traffic(self):
        run = lab.Lab("original", {}, None, None)
        for status in ("0", "60", "127", "28"):
            with patch.object(run, "guest", return_value=status):
                with self.assertRaisesRegex(RuntimeError, "unexpected curl status"):
                    run.denied("a", "direct", "https://192.0.2.10")


if __name__ == "__main__":
    unittest.main()
