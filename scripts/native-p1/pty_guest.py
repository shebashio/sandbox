"""Signed console job. Only the root controller touches the serial device."""
import base64
import errno
import fcntl
import hmac
import os
from pathlib import Path
import pwd
import select
import struct
import subprocess
import termios
import time
import tty

PATH = "/opt/sbx/bin:/usr/local/bin:/usr/bin:/bin"
LEASE = 20
UNIT = "sbx-terminal.service"


def decode(encoded):
    data = base64.b64decode(encoded, validate=True)
    if len(data) > 4096 or base64.b64encode(data) != encoded:
        raise ValueError()
    return data


def write_all(fd, data):
    end = time.monotonic() + 4
    while data:
        if not select.select([], [fd], [], max(0, end - time.monotonic()))[1]:
            raise TimeoutError()
        count = os.write(fd, data[:512])
        if not count:
            raise EOFError()
        data = data[count:]


class Lines:
    """Bounded nonblocking reads, retaining any coalesced frames."""
    def __init__(self, fd):
        self.fd = fd
        self.buf = bytearray()
        os.set_blocking(fd, False)

    def read(self, timeout):
        if b"\n" not in self.buf:
            if not select.select([self.fd], [], [], max(0, timeout))[0]:
                return None
            block = os.read(self.fd, 8192)
            if not block:
                raise EOFError()
            self.buf.extend(block)
        end = self.buf.find(b"\n")
        if end > 8192 or (end < 0 and len(self.buf) > 8192):
            raise ValueError()
        if end < 0:
            return None
        line = bytes(self.buf[:end])
        del self.buf[:end + 1]
        return line.rstrip(b"\r")


class Stream:
    """Bind frames to this one-use JOB and direction, fail closed on loss or replay.

    The signature travels over the trusted, authenticated console. These tags
    guard stream continuity, not confidentiality or a hostile console admin.
    """
    def __init__(self, fd, signature, *, guest):
        self.fd = fd
        self.signature = signature
        self.tx, self.rx = (b"G", b"H") if guest else (b"H", b"G")
        self.sent = self.received = 0

    def tag(self, direction, number, body):
        return hmac.digest(self.signature, direction + struct.pack(">Q", number) + body,
                           "sha256").hex().encode()

    def send(self, body):
        tag = self.tag(self.tx, self.sent, body)
        write_all(self.fd, b"PTY " + tag + b" " + body + b"\n")
        self.sent += 1

    def unpack(self, line):
        prefix, tag, body = line.split(b" ", 2)
        if prefix != b"PTY" or not hmac.compare_digest(tag, self.tag(self.rx, self.received, body)):
            raise ValueError()
        self.received += 1
        return body


def resize(fd, cols, rows):
    if not 2 <= cols <= 500 or not 2 <= rows <= 500:
        raise ValueError()
    # The tty driver delivers SIGWINCH to the current foreground process group.
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


# systemd passes open slave descriptors with --pipe. Acquire the controlling
# tty *in the unprivileged service*, before bash enables interactive job control.
SHELL = """
import fcntl, os, termios
if os.getuid() != 2001 or os.geteuid() != 2001:
    raise SystemExit(1)
if os.getsid(0) != os.getpid():
    os.setsid()
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
os.write(1, b'SBX-PTY-READY\\n')
os.execve('/bin/bash', ['bash', '--noprofile', '--norc', '-i'],
          dict(HOME='/workspace', USER='sbxworker', LOGNAME='sbxworker',
               SHELL='/bin/bash', TERM='xterm-256color', LANG='C.UTF-8',
               HISTFILE='/dev/null', PATH=%r))
""" % PATH


def launch(slave):
    # The template disk is mounted read-only by the trusted guest bootstrap.
    memory = "640M" if Path("/opt/sbx/bin/gemini").is_file() else "256M"
    properties = ("Type=exec", "RuntimeMaxSec=1800", "TimeoutStopSec=2", "KillMode=control-group",
                  "TasksMax=64", "MemoryMax=" + memory, "NoNewPrivileges=yes", "CapabilityBoundingSet=",
                  "ProtectSystem=strict", "ReadWritePaths=/workspace", "PrivateTmp=yes",
                  "PrivateDevices=yes", "RestrictSUIDSGID=yes", "LimitCORE=0")
    return subprocess.Popen(
        ["systemd-run", "--pipe", "--wait", "--quiet", "--collect", "--expand-environment=no",
         "--unit=" + UNIT, "--uid=sbxworker", "--working-directory=/workspace",
         *("--property=" + prop for prop in properties), "--", "/usr/bin/python3", "-I", "-c", SHELL],
        stdin=slave, stdout=slave, stderr=slave)


def pump(port, master, job, stream):
    lines = Lines(master)
    deadline = time.monotonic() + 10
    while True:
        if time.monotonic() >= deadline:
            raise TimeoutError()
        line = lines.read(deadline - time.monotonic())
        if line is not None:
            if line != b"SBX-PTY-READY":
                raise RuntimeError()
            break
    stream.send(b"READY")
    incoming = Lines(port)
    pending = bytearray()
    last = time.monotonic()
    while time.monotonic() - last < LEASE:
        while lines.buf:
            stream.send(b"D " + base64.b64encode(lines.buf[:4096]))
            del lines.buf[:4096]
        readable, writable, _ = select.select([port, master], [master] if pending else [], [],
                                               0 if b"\n" in incoming.buf else .5)
        if port in readable or b"\n" in incoming.buf:
            line = incoming.read(0)
            if line is not None:
                body = stream.unpack(line)
                last = time.monotonic()
                if body == b"CLOSE":
                    return None
                if body == b"PING":
                    stream.send(b"PONG")
                elif pending:
                    raise ValueError()
                elif body.startswith(b"W "):
                    _, cols, rows = body.split()
                    resize(master, int(cols), int(rows))
                    stream.send(b"ACK")
                elif body.startswith(b"D "):
                    pending.extend(decode(body[2:]))
                    if not pending:
                        raise ValueError()
                else:
                    raise ValueError()
        if writable:
            del pending[:os.write(master, pending)]
            if not pending:
                stream.send(b"ACK")
        if master in readable:
            try:
                data = os.read(master, 4096)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                data = b""
            if not data:
                return job.wait(timeout=5)
            stream.send(b"D " + base64.b64encode(data))
    raise TimeoutError()


def stop(job):
    # A caller can disappear during launch. Reap systemd-run and stop the
    # named cgroup too, including jobs that ignored SIGHUP or called setsid.
    if job.poll() is None:
        job.kill()
        job.wait(timeout=3)
    subprocess.run(["systemctl", "stop", UNIT], timeout=7, check=False,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    worker = pwd.getpwnam("sbxworker")
    if worker.pw_uid != 2001 or not os.path.ismount("/workspace"):
        raise RuntimeError()
    with open("/dev/ttyS0", "r+b", buffering=0) as port:
        tty.setraw(port, termios.TCSANOW)
        os.set_blocking(port.fileno(), False)
        stream = Stream(port.fileno(), Path("/run/job.sig").read_bytes(), guest=True)
        master, slave = os.openpty()
        try:
            try:
                os.fchown(slave, worker.pw_uid, worker.pw_gid)
                resize(slave, 80, 24)
                job = launch(slave)
            finally:
                os.close(slave)
            try:
                status = pump(port.fileno(), master, job, stream)
            finally:
                stop(job)
        finally:
            os.close(master)
        if status is not None:
            stream.send(b"X %d" % (status if 0 <= status <= 255 else 1))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # The parent forwards stdout/stderr in RESULT. Never include session data.
        raise SystemExit(1) from None
