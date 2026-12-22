"""Sandbox-scoped HTTPS overrides. Only the operator resolves approved names."""
import re
import secrets
import uuid

import provider
from native import require

SCHEMA = """
CREATE TABLE IF NOT EXISTS host_rule(
 sid TEXT NOT NULL REFERENCES sandbox(id) ON DELETE CASCADE,
 host TEXT NOT NULL, id TEXT NOT NULL UNIQUE, allowed INTEGER NOT NULL CHECK(allowed IN (0,1)),
 PRIMARY KEY(sid,host));
CREATE TABLE IF NOT EXISTS pending_policy(
 sid TEXT PRIMARY KEY REFERENCES sandbox(id) ON DELETE CASCADE,
 boot TEXT NOT NULL, revision TEXT NOT NULL, pins TEXT NOT NULL);
"""

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
RESERVED = {"arpa", "internal", "invalid", "localhost", "local", "lan", "onion",
            "home", "corp", "test", "example", "svc", "private", "cluster", "alt"}
MAX_RULES = 64

# Offline catalog for the pinned policy gateway. Runtime checks agent-hosts
# before opening egress so a changed image cannot silently change the baseline.
TEMPLATE_HOSTS = {
    "base": (),
    "claude": ("api.anthropic.com", "claude.ai", "claude.com", "platform.claude.com",
               "mcp-proxy.anthropic.com", "code.claude.com"),
    "codex": ("api.openai.com", "auth.openai.com", "chatgpt.com"),
    "gemini": ("generativelanguage.googleapis.com", "oauth2.googleapis.com", "cloudcode-pa.googleapis.com"),
}


def valid_host(host):
    if type(host) is not str or not 3 <= len(host) <= 128:
        return False
    labels = host.split(".")
    return (len(labels) > 1 and "metadata" not in labels and labels[-1] not in RESERVED
            and not re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)", labels[-1])
            and all(LABEL.fullmatch(label) for label in labels))


def load(db, sid):
    return {host: bool(allowed) for host, allowed in db.execute(
        "SELECT host,allowed FROM host_rule WHERE sid=? ORDER BY host", (sid,))}


def rule_id(sid, resource):
    # The gateway numbers rules by position within each revision. Its exact
    # HTTPS allows carry :443 and its DNS-level denies are portless. Derive
    # the same identity at ingestion even for late events from an older policy.
    return uuid.uuid5(uuid.UUID(hex=sid), resource).hex


def inherited_id(sid, resource):
    # An explicit allow can match its template exactly. An inherited ID
    # must never select the writable override on a later removal.
    return rule_id(sid, "default:" + resource)


def override(box, host, allowed):
    return dict(id=rule_id(box["id"], host + ":443" if allowed else host),
                sandboxId=box["id"], sandboxName=box["name"], resource=host,
                decision="DECISION_ALLOW" if allowed else "DECISION_DENY", origin="added")


def describe(box, rules):
    defaults = TEMPLATE_HOSTS[box["template"]]
    name = "agent-https" if defaults else "deny-all"
    rows = [dict(id=inherited_id(box["id"], host + ":443"), decision="DECISION_ALLOW",
                 resource=host + ":443", policy=name, origin="default") for host in defaults]
    rows.extend(override(box, host, allowed) for host, allowed in rules.items())
    return dict(name=name, builtin=True, rules=rows)


def save(db, box, removed, added, pins):
    sid = box["id"]
    if removed:
        changed = db.execute("DELETE FROM host_rule WHERE sid=? AND host=? AND id=?",
                             (sid, removed["resource"], removed["id"]))
        require(changed.rowcount == 1, "override changed")
    if added:
        db.execute("""INSERT INTO host_rule VALUES(?,?,?,?) ON CONFLICT(sid,host)
            DO UPDATE SET allowed=excluded.allowed, id=excluded.id""",
                   (sid, added["resource"], added["id"], added["decision"] == "DECISION_ALLOW"))
    if pins is not None:
        # A process crash can leave any of the three enforcement layers updated.
        # Replay the identical public pins, never a second DNS answer for this boot.
        db.execute("INSERT OR REPLACE INTO pending_policy VALUES(?,?,?,?)",
                   (sid, box["boot"], secrets.token_hex(16), pins))
    return {"rules": [added]} if added else {"removed": [removed]}


def resolve(hosts):
    return "".join(provider.addresses([h]) for h in sorted(hosts))


def changed_pins(current, template, rules, hosts):
    # Removing a block may re-enable a template provider. Resolve any
    # newly allowed name before committing either half of a replacement.
    for host in sorted(hosts):
        allowed = rules.get(host, host in TEMPLATE_HOSTS[template])
        if current is not None:
            current = edit(current, host, allowed)
        elif allowed:
            resolve([host])
    return current


def edit(pins, host, allowed):
    # Never resolve an unrelated host when blocking one. Keep existing answers
    # stable even when a second name shares an address with the first.
    kept = [line for line in pins.splitlines(True) if line.split()[0] != host]
    if allowed and len(kept) == len(pins.splitlines()):
        return pins + resolve([host])
    return pins if allowed else "".join(kept)


def payload(revision, pins, rules):
    require(re.fullmatch("[0-9a-f]{32}", revision), "invalid policy revision")
    lines = pins.splitlines()
    enabled = {line.split()[0] for line in lines}
    require(all(valid_host(h) and (h in enabled) == allow for h, allow in rules.items()),
            "inconsistent host overrides")
    data = revision + "\n" + "".join("allow " + line + "\n" for line in lines)
    data += "".join(f"deny {host}\n" for host in sorted(rules) if not rules[host])
    # Reserve space for a block even at the address limit.
    require(len(lines) <= 384 - MAX_RULES and len(data) <= 65536, "policy exceeds the gateway limit")
    return data
