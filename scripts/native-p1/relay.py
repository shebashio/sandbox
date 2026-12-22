#!/usr/bin/python3 -I
"""Unprivileged forced SSH command. No shell, tenant selection or Kubernetes credentials."""
import json
import os
import select
import socket
import sys


def duplex(channel, source, dest):
    """Forward bounded buffers both ways, including any prefetched stdin."""
    channel.setblocking(False)
    os.set_blocking(source.fileno(), False)
    os.set_blocking(dest, False)
    upstream = downstream = b""
    sending = receiving = True
    opening = bytearray()
    while receiving or downstream:
        if sending and receiving and not upstream:
            upstream = source.read(16384)
            if upstream == b"":
                channel.shutdown(socket.SHUT_WR)
                sending = False
        reads, writes = [], []
        if receiving and not downstream:
            reads.append(channel)
        if downstream:
            writes.append(dest)
        if receiving and sending:
            if upstream:
                writes.append(channel)
            else:
                reads.append(source)
        readable, writable, _ = select.select(reads, writes, [], 330)
        if not readable and not writable:
            raise TimeoutError()
        if dest in writable:
            downstream = downstream[os.write(dest, downstream):]
        if channel in readable:
            downstream = channel.recv(16384)
            receiving = bool(downstream)
            if opening is not None:
                opening.extend(downstream)
                end = opening.find(b"\n")
                if end < 0 and receiving and len(opening) <= 8192:
                    downstream = b""
                elif 0 <= end <= 8192 and json.loads(opening[:end]) == {"ready": True}:
                    downstream = bytes(opening)
                    opening = None
                else:
                    # Pre-attach broker errors use a structured RPC envelope.
                    # Expose only the terminal protocol's safe string error.
                    downstream = b'{"error":"Terminal unavailable"}\n'
                    receiving = False
        if receiving and channel in writable:
            upstream = upstream[channel.send(upstream):]


def main():
    if os.environ.get("SSH_ORIGINAL_COMMAND") != "sbx-kubernetes-v1":
        sys.exit(1)
    data = sys.stdin.buffer.readline(32769)
    if len(data) > 32768 or not data.endswith(b"\n"):
        sys.exit(1)
    request = json.loads(data)
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(31)
        channel.connect("/run/sbx-p1/broker.sock")
        channel.sendall(data)
        if isinstance(request, dict) and request.get("action") == "terminal":
            duplex(channel, sys.stdin.buffer, sys.stdout.fileno())
            return
        channel.shutdown(socket.SHUT_WR)
        with channel.makefile("rb") as reader:
            response = reader.readline(262145)
        if len(response) > 262144 or not response.endswith(b"\n"):
            sys.exit(1)
        sys.stdout.buffer.write(response)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RecursionError):
        sys.exit(1)
