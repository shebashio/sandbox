"""Offline broker, forced-command and local PTY tests. No cluster or SSH."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "native-p0"))
import pty_guest as guest
import relay
import terminal


def frame(**fields):
    return json.dumps(fields).encode() + b"\n"


class TerminalTests(unittest.TestCase):
    def setUp(self):
        self.pool = self.enterContext(ThreadPoolExecutor(2))
        self.vm = Mock()
        self.console = self.vm.console.return_value
        self.console.uid = self.console.identity.return_value = b"enrolled"
        self.console.key = Path("vm.ctl")
        self.sign = self.enterContext(patch.object(terminal, "run", return_value=b"test signature"))
        self.client, self.request = self.pair()
        self.out = self.enterContext(self.client.makefile("rb"))
        self.reader = self.enterContext(self.request.makefile("rb"))
        self.writer = self.enterContext(self.request.makefile("wb", buffering=0))

    def pair(self):
        pair = socket.socketpair()
        for sock in pair:
            self.enterContext(sock)
            sock.settimeout(3)
        return pair

    def serve(self):
        return terminal.serve(self.vm, self.reader, self.writer, self.request)

    def attach(self, initial=b""):
        serial, self.port = self.pair()
        self.lines = guest.Lines(self.port.fileno())
        self.enterContext(patch.object(terminal, "console_port",
                                       return_value=nullcontext(guest.Lines(serial.fileno()))))
        self.client.sendall(b"request\n" + initial)
        self.assertEqual(self.reader.readline(), b"request\n")
        self.future = self.pool.submit(self.serve)
        self.assertEqual(self.line(), b"")
        self.assertEqual(self.line(), b"HELLO")
        nonce = b"a" * 64
        self.port.sendall(b"virtctl banner\r\nNONCE " + nonce + b"\n")
        payload = base64.b64encode(b"exec python3 /lab/pty_guest.py")
        self.assertEqual(self.line(), b"JOB " + payload + b" " + base64.b64encode(self.sign.return_value))
        self.sign.assert_called_once_with("ssh-keygen", "-Y", "sign", "-f", "vm.ctl", "-n", "sbx-p0",
                                          data=nonce + b"." + payload, timeout=5)
        self.stream = guest.Stream(self.port.fileno(), self.sign.return_value, guest=True)

    def line(self):
        end = time.monotonic() + 3
        while time.monotonic() < end:
            line = self.lines.read(end - time.monotonic())
            if line is not None:
                return line
        self.fail("missing console line")

    def finish(self):
        self.port.sendall(b"\nRESULT 0 \n")
        self.future.result(timeout=3)
        self.assertEqual(self.request.gettimeout(), 3)

    def test_schema(self):
        self.assertEqual(terminal.client_frames(frame(cols=500, rows=2)), [b"W 500 2"])
        for line in [b'{"data":"YQ==","data":"Yg=="}', b"[]", b"null", b'{"close":true}',
                     frame(cols=True, rows=2), frame(cols=2.0, rows=2), frame(cols=1, rows=2),
                     frame(cols=2, rows=501), frame(cols=80, rows=24, data="YQ=="), frame(data=None),
                     frame(data="!"), frame(data="AA==\n"), frame(data="AB=="),
                     frame(data=base64.b64encode(bytes(4097)).decode())]:
            with self.assertRaises(ValueError):
                terminal.client_frames(line)

    def test_stale_identity(self):
        self.console.identity.return_value = b"replacement"
        with patch.object(terminal.pty, "openpty") as opened:
            self.serve()
            opened.assert_not_called()
        self.vm.console.assert_called_once()
        self.sign.assert_not_called()
        self.assertIn("error", json.loads(self.out.readline()))

    def test_replaced_after_attachment(self):
        self.console.identity.return_value = b"replacement"
        a, b = self.pair()
        a.sendall(b"NONCE " + b"b" * 64 + b"\n")
        with self.assertRaises(RuntimeError):
            terminal.start(self.console, guest.Lines(b.fileno()))
        self.sign.assert_not_called()

    def test_prefetch_binary_resize_and_exit(self):
        data = bytes(range(256)) * 16
        encoded = base64.b64encode(data).decode()
        self.attach(frame(cols=132, rows=44) + frame(data=encoded))
        self.stream.send(b"READY")
        self.assertEqual(json.loads(self.out.readline()), {"ready": True})
        self.assertEqual(self.stream.unpack(self.line()), b"W 132 44")
        self.stream.send(b"ACK")
        received = bytearray()
        for _ in range(4):
            body = self.stream.unpack(self.line())
            self.assertTrue(body.startswith(b"D "))
            received.extend(guest.decode(body[2:]))
            self.stream.send(b"ACK")
        self.assertEqual(received, data)
        self.stream.send(b"D " + encoded.encode())
        self.assertEqual(json.loads(self.out.readline()), {"data": encoded})
        self.stream.send(b"X 27")
        self.finish()
        self.assertEqual(json.loads(self.out.readline()), {"exit": 27})

    def test_bad_input_closes_and_redacts(self):
        self.attach(b'{"data":"bad secret"}\n')
        self.stream.send(b"READY")
        self.assertEqual(json.loads(self.out.readline()), {"ready": True})
        self.assertEqual(self.stream.unpack(self.line()), b"CLOSE")
        self.finish()
        self.assertEqual(json.loads(self.out.readline()), {"error": "Terminal session ended unexpectedly"})

    def test_disconnect_before_ready(self):
        self.attach()
        self.client.shutdown(socket.SHUT_WR)
        self.assertEqual(self.stream.unpack(self.line()), b"CLOSE")
        self.finish()

    def test_launch_denied_does_not_wait_for_another_result(self):
        self.attach()
        self.port.sendall(b"DENIED\n")
        self.future.result(timeout=3)
        self.assertIsInstance(json.loads(self.out.readline())["error"], str)

    def test_idle_closes(self):
        self.attach()
        with patch.object(terminal, "IDLE", 0):
            self.stream.send(b"READY")
            self.assertEqual(self.stream.unpack(self.line()), b"CLOSE")
            self.finish()

    def test_replay_and_cross_session_rejected(self):
        self.attach()
        self.stream.send(b"READY")
        self.out.readline()
        self.client.sendall(frame(cols=80, rows=24))
        line = self.line()
        with self.assertRaises(ValueError):
            guest.Stream(-1, b"different", guest=True).unpack(line)
        self.stream.unpack(line)
        with self.assertRaises(ValueError):
            self.stream.unpack(line)
        self.client.shutdown(socket.SHUT_WR)
        self.assertEqual(self.stream.unpack(self.line()), b"CLOSE")
        self.finish()

    def test_relay_prefetched_input_and_half_close(self):
        left, right = self.pair()
        inbound, ssh_in = self.pair()
        outbound, ssh_out = self.pair()
        source = self.enterContext(os.fdopen(os.dup(inbound.fileno()), "rb"))
        ssh_in.sendall(b"request\nfirst\n")
        self.assertEqual(source.readline(), b"request\n")
        future = self.pool.submit(relay.duplex, left, source, outbound.fileno())
        self.assertEqual(right.recv(64), b"first\n")
        right.sendall(b'{"rea')
        right.sendall(b'dy":true}\n')
        self.assertEqual(ssh_out.recv(64), b'{"ready":true}\n')
        ssh_in.sendall(b"more\n")
        self.assertEqual(right.recv(64), b"more\n")
        ssh_in.shutdown(socket.SHUT_WR)
        self.assertEqual(right.recv(64), b"")
        right.sendall(b"exit\n")
        right.shutdown(socket.SHUT_WR)
        self.assertEqual(ssh_out.recv(64), b"exit\n")
        future.result(timeout=3)

    def test_relay_rejection_is_a_safe_string(self):
        left, right = self.pair()
        inbound, _ = self.pair()
        outbound, ssh_out = self.pair()
        source = self.enterContext(os.fdopen(os.dup(inbound.fileno()), "rb"))
        right.sendall(frame(error={"code": "PERMISSION_DENIED", "message": "private"}))
        relay.duplex(left, source, outbound.fileno())
        self.assertEqual(json.loads(ssh_out.recv(256)), {"error": "Terminal unavailable"})

    def test_forced_command_and_one_shot_rpc(self):
        with patch.dict(os.environ, SSH_ORIGINAL_COMMAND="other"), patch.object(socket, "socket") as connect:
            with self.assertRaises(SystemExit):
                relay.main()
            connect.assert_not_called()
        request = frame(action="list")
        response = frame(result={"sandboxes": []})
        with patch.dict(os.environ, SSH_ORIGINAL_COMMAND="sbx-kubernetes-v1"), \
                patch.object(sys, "stdin", buffer=io.BytesIO(request)), \
                patch.object(sys, "stdout", buffer=io.BytesIO()) as output, \
                patch.object(socket, "socket") as connect:
            channel = connect.return_value.__enter__.return_value
            channel.makefile.return_value = io.BytesIO(response + b"extra\n")
            relay.main()
            channel.sendall.assert_called_once_with(request)
            channel.shutdown.assert_called_once_with(socket.SHUT_WR)
            self.assertEqual(output.buffer.getvalue(), response)

    def test_guest_close_and_lost_controller(self):
        host, port = self.pair()
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        stream = guest.Stream(port.fileno(), b"test", guest=True)
        sender = guest.Stream(host.fileno(), b"test", guest=False)
        os.write(slave, b"SBX-PTY-READY\n")
        sender.send(b"PING")
        sender.send(b"CLOSE")
        self.assertIsNone(guest.pump(port.fileno(), master, Mock(), stream))
        os.write(slave, b"SBX-PTY-READY\n")
        with patch.object(guest, "LEASE", 0), self.assertRaises(TimeoutError):
            guest.pump(port.fileno(), master, Mock(), stream)

    def test_gemini_unit_has_room_for_node(self):
        with patch.object(guest.Path, "is_file", return_value=True), patch.object(subprocess, "Popen") as popen:
            guest.launch(42)
        self.assertIn("--property=MemoryMax=640M", popen.call_args.args[0])

    def test_guest_unit_and_cleanup(self):
        with patch.object(guest.Path, "is_file", return_value=False), patch.object(subprocess, "Popen") as popen:
            job = guest.launch(42)
        args = popen.call_args.args[0]
        for option in ["--uid=sbxworker", "--working-directory=/workspace", "--property=MemoryMax=256M",
                       "--property=TasksMax=64", "--property=PrivateDevices=yes",
                       "--property=ProtectSystem=strict", "--property=NoNewPrivileges=yes",
                       "--property=CapabilityBoundingSet=", "--property=KillMode=control-group"]:
            self.assertIn(option, args)
        self.assertIn("/opt/sbx/bin:/usr/local/bin:/usr/bin:/bin", args[-1])
        self.assertIn("os.getuid() != 2001", args[-1])
        job.poll.return_value = None
        with patch.object(subprocess, "run") as run:
            guest.stop(job)
        job.kill.assert_called_once()
        job.wait.assert_called_once()
        self.assertEqual(run.call_args.args[0], ["systemctl", "stop", guest.UNIT])

    def test_local_pty_raw_bytes_and_sigwinch(self):
        # Substitute an unprivileged local probe for the VM's transient unit.
        probe = """
import os, signal, termios, fcntl, tty
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
tty.setraw(0)
def report(*args):
    os.write(1, ('%dx%d' % os.get_terminal_size()).encode())
signal.signal(signal.SIGWINCH, report)
os.write(1, b'SBX-PTY-READY\\n')
data = b''
while len(data) < 256:
    data += os.read(0, 256 - len(data))
os.write(1, data)
raise SystemExit(17)
"""
        self.attach()
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        with subprocess.Popen([sys.executable, "-IB", "-c", probe], stdin=slave, stdout=slave,
                              start_new_session=True) as job:
            os.close(slave)
            try:
                pumping = self.pool.submit(guest.pump, self.port.fileno(), master, job, self.stream)
                self.assertEqual(json.loads(self.out.readline()), {"ready": True})
                self.client.sendall(frame(cols=123, rows=45))
                self.assertEqual(guest.decode(json.loads(self.out.readline())["data"].encode()), b"123x45")
                binary = bytes(range(256))
                self.client.sendall(frame(data=base64.b64encode(binary).decode()))
                echoed = bytearray()
                while len(echoed) < len(binary):
                    echoed.extend(guest.decode(json.loads(self.out.readline())["data"].encode()))
                self.assertEqual(echoed, binary)
                self.assertEqual(pumping.result(timeout=3), 17)
                self.stream.send(b"X 17")
                self.finish()
            finally:
                if job.poll() is None:
                    job.kill()


if __name__ == "__main__":
    unittest.main()
