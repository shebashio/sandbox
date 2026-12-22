"""Run on workbench via python3 -IB - < test-grants.py over batch SSH.

Exercise the deployed Authelia image with fresh in-memory state. The test
simulates the TLS proxy on a private bridge. It never follows external URLs.
Use the original two-factor policy and enroll only the temporary user.
"""

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import resource
import runpy
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import uuid
from contextlib import closing
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.twofactor.totp import TOTP


HOST = "auth.example.org"
ISSUER = "https://" + HOST
CALLBACK = "https://sbx.example.org/oauth/callback"
AUDIENCE = "urn:sbx:workbench"
SCOPE = "sbx:manage"
GRANT = "urn:ietf:params:oauth:grant-type:device_code"
CONSENT = "/api/oidc/consent"
IMAGE = "sbx-authelia:4.39.28-p1"


class Failure(Exception):
    """Only fixed, non-sensitive diagnostics may be printed."""


def require(ok, message):
    if not ok:
        raise Failure(message)


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=60,
                          stdin=subprocess.DEVNULL, text=True).stdout.strip()


def prepare(root, username, password):
    source = Path.home() / "sbx-auth"
    for name in ("configuration.yml", "initialize", "compose.yaml", "enroll"):
        path = source / name
        require(path.is_file() and not path.is_symlink(), "unexpected deployment input")
        shutil.copyfile(path, root / name)

    config = (root / "configuration.yml").read_text()
    require(config.count("- policy: two_factor") == 1
            and config.count("authorization_policy: operators") == 2,
            "expected both clients to require two factors")
    compose = root / "compose.yaml"
    original = compose.read_text()
    require(original.count("restart: unless-stopped") == 1, "unexpected restart policy")
    compose.write_text(original.replace("restart: unless-stopped",
                                        'restart: "no"\n    logging: {driver: none}'))
    # /dev/shm may be mounted noexec. Invoke both interpreters explicitly.
    init = root / "initialize"
    init.write_text(init.read_text().replace("./enroll --initialize",
                                             "python3 -IB ./enroll --initialize"))
    run("bash", str(init))
    password_hash = runpy.run_path(str(root / "enroll"))["password_hash"]
    account = {"displayname": "Grant test", "email": username + "@example.invalid",
               "groups": ["sbx-operators"], "disabled": False,
               "password": password_hash(password.encode())}
    users = root / "identities/users.yml"
    users.chmod(0o600)
    users.write_text(json.dumps({"users": {username: account}}))
    users.chmod(0o400)


def check_project(compose, root):
    config = json.loads(run(*compose, "config", "--format", "json"))
    require(list(config["services"]) == ["authelia"], "unexpected service")
    service = config["services"]["authelia"]
    network = config["networks"]["private"]
    require(service["image"] == IMAGE and service["logging"]["driver"] == "none"
            and not service.get("ports") and not service.get("network_mode")
            and list(service["networks"]) == ["private"] and network["internal"]
            and not network.get("external") and network["name"] == root.name.lower() + "_private",
            "unsafe compose configuration")
    for mount in service["volumes"]:
        require(mount["type"] == "bind" and Path(mount["source"]).resolve().is_relative_to(root),
                "unexpected bind mount")
    for secret in config["secrets"].values():
        require(Path(secret["file"]).resolve().is_relative_to(root), "unexpected secret source")


def private_ip(compose, project):
    container = run(*compose, "ps", "-q", "authelia")
    network = project + "_private"
    info = json.loads(run("docker", "network", "inspect", network))[0]
    require(info["Internal"] and info["Driver"] == "bridge"
            and info["Labels"]["com.docker.compose.project"] == project
            and list(info["Containers"]) == [container], "bridge isolation failed")
    address = ipaddress.ip_interface(info["Containers"][container]["IPv4Address"]).ip
    require(address.is_private and not address.is_loopback, "unexpected bridge address")
    return str(address)


def local_path(url):
    require(url.startswith(ISSUER + "/"), "unexpected issuer endpoint")
    return url[len(ISSUER):]


def enroll_totp(compose, username):
    # Non-TTY exec returns the provisioning URI over a private pipe. No QR
    # output, supplied seed or force flag. Authelia's own store is on tmpfs.
    output = run(*compose, "exec", "-T", "authelia", "/app/authelia",
                 "storage", "user", "totp", "generate", username,
                 "--config", "/config/configuration.yml",
                 "--config.experimental.filters", "template")
    match = re.search(r"with URI '(otpauth://totp/[^'\s]+)'", output)
    require(match is not None, "missing TOTP enrollment URI")
    uri = urlsplit(match[1])
    require(uri.path.endswith(":" + username), "unexpected TOTP account")
    params = parse_qs(uri.query, strict_parsing=True)
    seed, = params["secret"]
    algorithm = {"SHA1": hashes.SHA1, "SHA256": hashes.SHA256, "SHA512": hashes.SHA512}
    return TOTP(base64.b32decode(seed + "=" * (-len(seed) % 8)),
                int(params["digits"][0]), algorithm[params["algorithm"][0].upper()](),
                int(params["period"][0]))


class Session:
    def __init__(self, address, *, browser=False):
        self.address = address
        self.cookies = SimpleCookie() if browser else None

    def request(self, method, path, *, form=None, body=None, redirect=False):
        headers = {"Host": HOST, "X-Forwarded-Proto": "https", "X-Forwarded-Host": HOST}
        if self.cookies is not None:
            headers.update({"Origin": ISSUER, "Referer": ISSUER + "/"})
            if self.cookies:
                headers["Cookie"] = "; ".join(m.OutputString(attrs=[]) for m in self.cookies.values())
        else:
            headers["Accept"] = "application/json"
        data = None
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            data = urlencode(form)
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body)
        conn = http.client.HTTPConnection(self.address, 9091, timeout=8)
        try:
            conn.request(method, path, data, headers)
            response = conn.getresponse()
            if self.cookies is not None:
                for cookie in response.headers.get_all("Set-Cookie", []):
                    self.cookies.load(cookie)
            raw = response.read()
            if redirect and response.status in (302, 303):
                return response.headers["Location"]
            require(not redirect and response.status in (200, 204),
                    f"unexpected HTTP {response.status}")
            return json.loads(raw) if raw else {}
        finally:
            conn.close()

    def check_level(self, username, level):
        state = self.request("GET", "/api/state")["data"]
        require(state["username"] == username and state["authentication_level"] == level,
                f"expected authentication level {level}")

    def consent(self, client, *, expect_denial=False, **query):
        if not expect_denial:
            prompt = self.request("GET", CONSENT + "?" + urlencode(query))["data"]
            require(prompt["client_id"] == client and prompt["scopes"] == [SCOPE],
                    "unexpected consent request")
        if "user_code" in query:
            query["subflow"] = "device_authorization"
        result = self.request("POST", CONSENT, body={
            **query, "client_id": client, "claims": [], "consent": True,
            "pre_configure": False,
        })
        if expect_denial:
            require(result.get("status") == "KO" and not result.get("data"),
                    f"{client} did not reject password-only consent")
            return
        require(result.get("status") == "OK", f"{client} rejected two-factor consent")
        return result["data"]


def begin_web(browser):
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    params = urlencode({"client_id": "sbx-web", "response_type": "code", "scope": SCOPE,
                        "audience": AUDIENCE, "redirect_uri": CALLBACK, "state": state,
                        "code_challenge_method": "S256", "code_challenge": challenge.rstrip(b"=")})
    location = browser.request("GET", "/api/oidc/authorization?" + params, redirect=True)
    query = parse_qs(urlsplit(local_path(location)).query)
    return query["flow_id"][0], state, verifier


def web(browser, api, flow_id, state, verifier):
    approved = browser.consent("sbx-web", flow_id=flow_id)
    location = browser.request("GET", local_path(approved["redirect_uri"]), redirect=True)
    result = parse_qs(urlsplit(location).query)
    require(location.startswith(CALLBACK + "?") and result.get("state") == [state]
            and result.get("iss", [ISSUER]) == [ISSUER] and "error" not in result
            and len(result.get("code", [])) == 1 and len(result["code"][0]) <= 4096,
            "invalid authorization callback")
    return api.request("POST", "/api/oidc/token", form={
        "grant_type": "authorization_code", "client_id": "sbx-web", "code": result["code"][0],
        "redirect_uri": CALLBACK, "code_verifier": verifier, "scope": SCOPE, "audience": AUDIENCE,
    })


def begin_device(api, meta):
    endpoint = local_path(meta["device_authorization_endpoint"])
    ticket = api.request("POST", endpoint, form={
        "client_id": "sbx-cli", "audience": AUDIENCE, "scope": SCOPE,
    })
    local_path(ticket["verification_uri"])
    require(ticket["device_code"] and identifier(ticket["user_code"])
            and len(ticket["user_code"]) <= 128, "invalid device response")
    return ticket


def device(browser, api, meta, ticket):
    endpoint = local_path(meta["device_authorization_endpoint"])
    approved = browser.consent("sbx-cli", user_code=ticket["user_code"])
    browser.request("PUT", endpoint, form={"flow_id": approved["flow_id"],
                                           "user_code": ticket["user_code"]})
    interval = ticket.get("interval", 5)
    require(0 < interval <= 30 and interval < ticket["expires_in"], "invalid polling interval")
    time.sleep(interval)
    return api.request("POST", local_path(meta["token_endpoint"]), form={
        "client_id": "sbx-cli", "grant_type": GRANT, "device_code": ticket["device_code"],
    })


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def identifier(value):
    return isinstance(value, str) and 1 <= len(value) <= 512 and all("!" <= c <= "~" for c in value)


def verify(response, keys, client):
    """Mirror the access-token profile in crates/sbx-api/src/bin/cluster/oauth.rs."""
    token = response["access_token"]
    head, payload, signature = token.split(".")
    header = json.loads(decode(head))
    claims = json.loads(decode(payload))
    kid = header["kid"]
    require(len(keys) == 1 and identifier(kid) and keys[0]["kid"] == kid, "JWKS key mismatch")
    jwk = keys[0]
    n = int.from_bytes(decode(jwk["n"]), "big")
    require(set(jwk) == {"kid", "alg", "use", "kty", "n", "e"}
            and (jwk["kty"], jwk["alg"], jwk["use"], jwk["e"]) == ("RSA", "RS256", "sig", "AQAB")
            and n.bit_length() in (2048, 3072, 4096) and n % 2, "invalid signing key")
    key = rsa.RSAPublicNumbers(65537, n).public_key()
    key.verify(decode(signature), f"{head}.{payload}".encode(), padding.PKCS1v15(), hashes.SHA256())

    aud = claims.get("aud")
    array = isinstance(aud, list)
    audiences = aud if array else [aud]
    labels = [a if a in (client, AUDIENCE) else "other" for a in audiences]
    now = int(time.time())
    iat, exp, nbf = claims["iat"], claims["exp"], claims.get("nbf", 0)
    scopes = claims.get("scp") if "scp" in claims else claims.get("scope", "").split(" ")
    checks = {
        "bearer": response["token_type"].lower() == "bearer" and len(token) <= 8192,
        "web cookie": client != "sbx-web" or (
            len(token) <= 3800 and re.fullmatch(r"[A-Za-z0-9._~+/-]+", token)
            and "error" not in response and response.get("scope", SCOPE) == SCOPE
        ),
        "expires_in": 1 <= response["expires_in"] <= 300,
        "response scope": SCOPE in response.get("scope", SCOPE).split(),
        "header": set(header) == {"kid", "alg", "typ"} and header["alg"] == "RS256"
                  and header["typ"] in ("at+jwt", "application/at+jwt"),
        "iss": claims.get("iss") == ISSUER,
        "aud": aud in (AUDIENCE, [AUDIENCE]),
        "sub": identifier(claims.get("sub")),
        "client_id": claims.get("client_id") == client,
        "azp": claims.get("azp", client) == client,
        "token_use": claims.get("token_use", "access") == "access",
        "time": all(type(t) is int and t >= 0 for t in (iat, exp, nbf))
                and max(iat, nbf) <= now < exp and exp - iat <= 300,
        "scope/scp": ("scope" in claims) != ("scp" in claims) and isinstance(scopes, list)
                     and SCOPE in scopes and len(set(scopes)) == len(scopes)
                     and all(identifier(s) and '"' not in s and "\\" not in s for s in scopes),
    }
    print(client, "verified signature", "aud=" + (str(labels) if array else labels[0]),
          f"lifetime={exp - iat}s", flush=True)
    failures = [name for name, ok in checks.items() if not ok]
    require(not failures, "incompatible: " + ", ".join(failures))
    print(client, "RS256", header["typ"], "scp=[sbx:manage]" if scopes == [SCOPE]
          and "scp" in claims else "manage scope present", flush=True)
    return claims["sub"]


def exercise(root, address, username, password, totp):
    api, browser = Session(address), Session(address, browser=True)
    meta = api.request("GET", "/.well-known/oauth-authorization-server")
    require(meta["issuer"] == ISSUER, "discovery issuer mismatch")
    keys = api.request("GET", "/jwks.json")["keys"]
    login = browser.request("POST", "/api/firstfactor", body={
        "username": username, "password": password, "keepMeLoggedIn": False,
    })
    require(login.get("status") == "OK", "first factor rejected")
    browser.check_level(username, 1)
    # Use identical pending requests before and after the session upgrade.
    pending = begin_web(browser)
    ticket = begin_device(api, meta)
    browser.consent("sbx-web", flow_id=pending[0], expect_denial=True)
    browser.consent("sbx-cli", user_code=ticket["user_code"], expect_denial=True)
    print("PASS password alone cannot approve either grant", flush=True)

    second = browser.request("POST", "/api/secondfactor/totp", body={
        "token": totp.generate(int(time.time())).decode("ascii"),
    })
    require(second.get("status") == "OK", "TOTP rejected")
    browser.check_level(username, 2)
    print("PASS TOTP upgraded the session to level 2", flush=True)

    subjects = []
    for client, grant, args in (("sbx-web", web, pending), ("sbx-cli", device, (meta, ticket))):
        try:
            subjects.append(verify(grant(browser, api, *args), keys, client))
        except Exception as error:
            diagnose(client, error)
    require(len(subjects) == 2, "grant test failed")
    require(subjects[0] == subjects[1], "different subjects cannot share one operator pin")
    # Same pin query as trust.py, against the disposable account only.
    db_uri = (root / "state/auth.sqlite3").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(db_uri, uri=True)) as db:
        (subject,), = db.execute(
            "SELECT identifier FROM user_opaque_identifier WHERE username=? "
            "AND service='openid' AND sector_id=''", (username,)
        )
    require(subjects[0] == str(uuid.UUID(subject)), "subject differs from exported operator pin")
    print("PASS both grants match the scratch operator pin", flush=True)


def diagnose(stage, error):
    # Never echo URLs, response bodies, subprocess output or exception arguments.
    trace = error.__traceback__
    lines = []
    while trace and trace.tb_frame.f_code.co_filename == __file__:
        lines.append(str(trace.tb_lineno))
        trace = trace.tb_next
    reason = str(error) if isinstance(error, Failure) else type(error).__name__
    print(f"FAIL {stage} at lines {'/'.join(lines)}: {reason}", flush=True)


def check_absent(compose, project):
    require(not run(*compose, "ps", "-aq"), "scratch project has containers")
    require(not run("docker", "network", "ls", "-q", "--filter",
                    "label=com.docker.compose.project=" + project), "scratch project has networks")


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require(run("findmnt", "-no", "FSTYPE", "/dev/shm") == "tmpfs", "tmpfs required")
    root = Path(run("mktemp", "-d", "/dev/shm/sbxgrantsXXXXXXXXXXXX"))
    project = root.name.lower()
    try:
        username, password = "test" + secrets.token_hex(8), secrets.token_urlsafe(40)
        prepare(root, username, password)
        compose = ("docker", "compose", "-p", project, "--env-file", str(root / ".env"),
                   "-f", str(root / "compose.yaml"))
        check_project(compose, root)
        check_absent(compose, project)
        try:
            run(*compose, "up", "-d", "--no-build", "--pull", "never", "--wait",
                "--wait-timeout", "35")
            address = private_ip(compose, project)
            exercise(root, address, username, password, enroll_totp(compose, username))
        finally:
            run(*compose, "down", "--timeout", "5")
            check_absent(compose, project)
            print("Scratch container and network removed", flush=True)
    finally:
        shutil.rmtree(root)
        print("Scratch directory removed", flush=True)


def interrupt(signum, frame):
    raise Failure("interrupted")


if __name__ == "__main__":
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, interrupt)
    try:
        main()
    except Exception as error:
        diagnose("scratch", error)
        sys.exit(1)
