"""Resolve approved HTTPS destinations before opening pod egress."""
import ipaddress
import re
import socket
import time

from native import require


def _resolve(host):
    for delay in (1, 2, 0):
        try:
            return socket.getaddrinfo(host + ".", 443, socket.AF_INET, socket.SOCK_STREAM)
        except socket.gaierror as error:
            if error.errno != socket.EAI_AGAIN or not delay:
                raise
            time.sleep(delay)


def addresses(hosts):
    require(0 < len(hosts) <= 12 and len(hosts) == len(set(hosts)), "bad provider list")
    lines = []
    for host in hosts:
        require(re.fullmatch(r"[a-z0-9.-]{1,128}", host), "bad provider host")
        answers = _resolve(host)
        ips = sorted({item[4][0] for item in answers})
        require(0 < len(ips) <= 32, "missing or oversized provider answer")
        for value in ips:
            ip = ipaddress.IPv4Address(value)
            require(ip.is_global and not ip.is_multicast and not ip.is_reserved and
                    value != "168.63.129.16" and not value.startswith(("192.0.0.", "192.88.99.")), "non-public provider address")
            lines.append(f"{host} {value}\n")
    return "".join(lines)


def targets(pins):
    ips = sorted({line.split()[1] for line in pins.splitlines()})
    require(all(str(ipaddress.IPv4Address(i)) == i for i in ips), "bad destination")
    return ips


def policy(owner, pins):
    ips = targets(pins)
    spec = {"podSelector": {"matchLabels": {**owner, "sbx-role": "edge"}},
            "policyTypes": ["Egress"]}
    # An empty "to" inside an egress rule would allow every destination.
    if ips:
        spec["egress"] = [{"ports": [{"port": 443, "protocol": "TCP"}],
                           "to": [{"ipBlock": {"cidr": ip + "/32"}} for ip in ips]}]
    return spec
