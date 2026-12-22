"""Broker side of an exclusive, signed native P1 terminal session."""
import base64
from contextlib import contextmanager, suppress
import json
import os
import pty
import re
import select
import subprocess
import time
import tty

from control import run
from pty_guest import LEASE, Lines, Stream, decode, write_all

JOB = b"exec python3 /lab/pty_guest.py"
IDLE = 300
LIFETIME = 1800


class AgentEnded(Exception):
    """The outer agent already owns the serial port again."""


def disconnected(request):
    # Detect hangup even with a backlog of unconsumed socket input.
    poller = select.poll()
    poller.register(request, select.POLLHUP | getattr(select, "POLLRDHUP", 0))
    return bool(poller.poll(0))


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError()
    return obj


def client_frames(line):
    msg = json.loads(line.decode("utf-8"), object_pairs_hook=unique)
    if type(msg) is dict:
        if msg.keys() == {"data"} and type(msg["data"]) is str:
            data = decode(msg["data"].encode("ascii"))
            # Keep each acknowledged serial write well below the tty input queue.
            return [b"D " + base64.b64encode(data[i:i+1024]) for i in range(0, len(data), 1024)]
        if msg.keys() == {"cols", "rows"} and all(
                type(v) is int and 2 <= v <= 500 for v in msg.values()):
            return [b"W %d %d" % (msg["cols"], msg["rows"])]
    raise ValueError()


@contextmanager
def console_port(console):
    if not console.uid or console.identity() != console.uid:
        raise RuntimeError()
    master, slave = pty.openpty()
    try:
        try:
            tty.setraw(slave)
            child = subprocess.Popen(["virtctl", "console", "-n", console.ns, "guest", "--timeout=1"],
                                     stdin=slave, stdout=slave, stderr=slave)
        finally:
            os.close(slave)
        try:
            yield Lines(master)
        finally:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)
    finally:
        os.close(master)


def start(console, lines):
    end = time.monotonic() + 15
    retry = 0
    while time.monotonic() < end:
        if time.monotonic() >= retry:
            write_all(lines.fd, b"\nHELLO\n")
            retry = time.monotonic() + 2
        line = lines.read(.25)
        match = re.fullmatch(rb"NONCE ([a-f0-9]{64})", line or b"")
        if match:
            # Recheck after virtctl has actually attached, before signing.
            if console.identity() != console.uid:
                raise RuntimeError()
            payload = base64.b64encode(JOB)
            signature = run("ssh-keygen", "-Y", "sign", "-f", str(console.key), "-n", "sbx-p0",
                            data=match[1] + b"." + payload, timeout=5)
            write_all(lines.fd, b"JOB " + payload + b" " + base64.b64encode(signature) + b"\n")
            return Stream(lines.fd, signature, guest=False)
    raise TimeoutError()


def result(lines, timeout):
    # Keep the slot until the outer console agent has regained the serial port.
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        line = lines.read(end - time.monotonic())
        if line == b"RESULT 0 ":
            return
        if line and (line.startswith(b"RESULT ") or line in (b"DENIED", b"ERROR")):
            raise RuntimeError()
    raise TimeoutError()


def exchange(lines, stream, reader, request, emit):
    began = last_input = last_reply = ping = time.monotonic()
    ready = False
    waiting = None
    buf = bytearray()
    frames = []
    # StreamRequestHandler may have prefetched terminal bytes with the
    # initial request. Drain its buffered reader even without socket readiness.
    request.setblocking(False)
    while True:
        now = time.monotonic()
        if (now - began >= LIFETIME or now - last_input >= IDLE or
                now - last_reply >= LEASE or (waiting is not None and now - waiting >= LEASE)):
            raise TimeoutError()
        if disconnected(request):
            return None
        if len(buf) <= 8192:
            chunk = reader.read(8192)
            if chunk == b"":
                return None
            if chunk:
                buf.extend(chunk)
        if ready and waiting is None:
            if not frames:
                end = buf.find(b"\n")
                if end > 8192 or (end < 0 and len(buf) > 8192):
                    raise ValueError()
                if end >= 0:
                    frames = client_frames(bytes(buf[:end]))
                    del buf[:end + 1]
            if frames:
                stream.send(frames.pop(0))
                waiting = last_input = ping = now
        if ready and now - ping >= 4:
            stream.send(b"PING")
            ping = now
        if b"\n" not in lines.buf:
            inputs = [lines.fd]
            if len(buf) <= 8192:
                inputs.append(request)
            if lines.fd not in select.select(inputs, [], [], .25)[0]:
                continue
        line = lines.read(0)
        if not line:
            continue
        if line in (b"DENIED", b"ERROR") or line.startswith(b"RESULT "):
            raise AgentEnded()
        body = stream.unpack(line)
        last_reply = time.monotonic()
        if not ready:
            if body != b"READY":
                raise ValueError()
            emit(ready=True)
            ready = True
            ping = last_reply
        elif body == b"ACK" and waiting is not None:
            waiting = None
        elif body.startswith(b"D "):
            decode(body[2:])
            emit(data=body[2:].decode("ascii"))
        elif re.fullmatch(rb"X [0-9]{1,3}", body) and int(body[2:]) <= 255:
            return int(body[2:])
        elif body != b"PONG":
            raise ValueError()


def serve(vm, rfile, wfile, request):
    """Called under the broker's slot lock after authorization and vm.platform()."""
    def emit(**message):
        request.settimeout(4)
        try:
            wfile.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
            wfile.flush()
        finally:
            request.setblocking(False)

    previous = request.gettimeout()
    try:
        if disconnected(request):
            return
        console = vm.console()
        with console_port(console) as lines:
            stream = start(console, lines)
            try:
                status = exchange(lines, stream, rfile, request, emit)
            except AgentEnded:
                raise
            except Exception:
                with suppress(Exception):
                    stream.send(b"CLOSE")
                    result(lines, 10)
                raise
            if status is not None:
                result(lines, 5)
                emit(exit=status)
            else:
                stream.send(b"CLOSE")
                result(lines, 10)
    except Exception:
        with suppress(OSError):
            emit(error="Terminal session ended unexpectedly")
    finally:
        request.settimeout(previous)
