"""Export only the public issuer pins used by the workstation cluster."""
import http.client
import ipaddress
import json
import sqlite3
import subprocess
import uuid


def trust():
    inspect = subprocess.check_output(
        ["docker", "inspect", "-f", '{{(index .NetworkSettings.Networks "sbx-auth_private").IPAddress}}',
         "sbx-auth-authelia-1"], text=True
    )
    ip = ipaddress.IPv4Address(inspect.strip())
    if not ip.is_private:
        raise ValueError("Unexpected issuer address")
    client = http.client.HTTPConnection(str(ip), 9091, timeout=4)
    client.request("GET", "/jwks.json", headers={
        "Host": "auth.example.org", "X-Forwarded-Host": "auth.example.org",
        "X-Forwarded-Proto": "https"
    })
    response = client.getresponse()
    if response.status != 200:
        raise ValueError("Issuer not ready")
    key, = json.loads(response.read(8192))["keys"]
    if set(key) != {"use", "kty", "kid", "alg", "n", "e"} or (
        key["kty"], key["use"], key["alg"], key["e"]
    ) != ("RSA", "sig", "RS256", "AQAB"):
        raise ValueError("Unexpected signing key")
    with sqlite3.connect("file:state/auth.sqlite3?mode=ro", uri=True) as db:
        (subject,), = db.execute(
            "SELECT identifier FROM user_opaque_identifier WHERE username=? "
            "AND service='openid' AND sector_id=''", ("sbxowner",)
        )
    return {
        "issuer": "https://auth.example.org", "clientId": "sbx-cli",
        "webClientId": "sbx-web", "audience": "urn:sbx:workbench",
        "operatorSubject": str(uuid.UUID(subject)), "jwks": {"keys": [key]},
    }


if __name__ == "__main__":
    print(json.dumps(trust()))
