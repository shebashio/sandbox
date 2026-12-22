"""Private gateway decisions, scoped to the operator's sandbox and boot identity."""
import ipaddress
import json
import re

from network_rules import TEMPLATE_HOSTS, inherited_id, rule_id

WINDOW = 2000
MAX_PAGE = 200 * 1024  # Leave room for the forced-command relay's JSON envelope.
LEGACY = "Destination unavailable (legacy gateway)"
SCHEMA = """
CREATE TABLE IF NOT EXISTS network_entry(
 sid TEXT NOT NULL REFERENCES sandbox(id) ON DELETE CASCADE,
 boot TEXT NOT NULL, seq INTEGER NOT NULL, atMs INTEGER NOT NULL,
 allowed INTEGER NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
 sni TEXT NOT NULL, ruleId TEXT NOT NULL, rule TEXT NOT NULL, reason TEXT NOT NULL,
 bytesUp INTEGER NOT NULL, bytesDown INTEGER NOT NULL, durationMs INTEGER NOT NULL,
 UNIQUE(sid,boot,seq));
CREATE INDEX IF NOT EXISTS network_window ON network_entry(sid);
"""
INSERT = "INSERT INTO network_entry VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
FIELDS = {"seq", "atMs", "allowed", "host", "port", "sni", "ruleId", "rule", "reason",
          "bytesUp", "bytesDown", "durationMs", "slot"}


def destination(value):
    if not value:
        return True
    if ":" in value:
        try:
            ipaddress.IPv6Address(value)
            return True
        except ValueError:
            return False
    return all(1 <= len(part) <= 63 and not part.startswith("-") and not part.endswith("-")
               for part in value.split("."))


def valid(record, slot):
    if not isinstance(record, dict) or set(record) != FIELDS or record["slot"] != slot:
        return False
    if type(record["allowed"]) is not bool:
        return False
    for key in ("seq", "atMs", "port", "bytesUp", "bytesDown", "durationMs"):
        if type(record[key]) is not int or not 0 <= record[key] < 2**63:
            return False
    if not record["seq"] or not 0 < record["atMs"] < 253402300800000 or record["port"] > 65535:
        return False
    for key, pattern in (("host", r"[a-zA-Z0-9._:-]{0,253}"), ("sni", r"[a-zA-Z0-9._:-]{0,253}"),
                         ("ruleId", r"[a-zA-Z0-9_-]{0,64}"), ("rule", r"[a-zA-Z0-9._:*-]{0,264}"),
                         ("reason", r"[a-zA-Z0-9 .,:()_\[\]*-]{0,512}")):
        if not isinstance(record[key], str) or not re.fullmatch(pattern, record[key]):
            return False
    return destination(record["host"]) and destination(record["sni"])


def decode(data, slot):
    # Files may rotate or a read may end in a partial line. Ignore incomplete
    # records and let the next snapshot supply them. Never echo failed input.
    if len(data) > 2 * 262144 + 2:
        raise ValueError("oversized network snapshot")
    for line in data.split(b"\n"):
        if not line or len(line) > 2048:
            continue
        try:
            record = json.loads(line.decode("ascii"))
        except (ValueError, RecursionError):
            continue
        if valid(record, slot):
            if not record["host"]:
                record.update(reason="Destination redacted", sni="", rule="", ruleId="")
            yield record


def trim(db, sid):
    db.execute("""DELETE FROM network_entry WHERE sid=? AND rowid <=
        (SELECT rowid FROM network_entry WHERE sid=? ORDER BY rowid DESC LIMIT 1 OFFSET ?)""",
               (sid, sid, WINDOW))


def legacy(db, sid, boot, seq, at, allowed, port, sent=0):
    db.execute(INSERT, (sid, boot, seq, at * 1000, allowed, "", port, "", "", "", LEGACY, sent, 0, 0))


def migrate(db):
    # Run once during initialization. Never infer a host from a policy or port.
    for sid, in db.execute("SELECT id FROM sandbox"):
        history = db.execute("""SELECT rowid,at,message FROM event WHERE sid=? AND kind='network'
            ORDER BY rowid DESC LIMIT ?""", (sid, WINDOW)).fetchall()
        for seq, at, message in reversed(history):
            match = re.fullmatch(r"(Allowed|Denied) (?:DNS lookup|connection to port (\d{1,5}))", message)
            if match and int(match[2] or 0) <= 65535:
                legacy(db, sid, "legacy", seq, at, match[1] == "Allowed", int(match[2] or 0))


def ingest(db, vm, records):
    if not db.execute("SELECT 1 FROM sandbox WHERE id=? AND boot=? AND slot=?",
                      (vm.sid, vm.boot, vm.slot)).fetchone():
        return
    cursor, = db.execute("SELECT coalesce(max(seq),0) FROM network_entry WHERE sid=? AND boot=?",
                         (vm.sid, vm.boot)).fetchone()
    template = db.execute("SELECT name FROM template WHERE sid=?", (vm.sid,)).fetchone()
    defaults = set(TEMPLATE_HOSTS[template[0]]) if template else set()
    defaults.difference_update(host for host, in db.execute(
        "SELECT host FROM host_rule WHERE sid=? AND allowed=1", (vm.sid,)))
    inherited = {host + ":443" for host in defaults}
    for row in records:
        if row["seq"] <= cursor:
            continue
        cursor = row["seq"]
        identify = inherited_id if row["rule"] in inherited else rule_id
        identity = identify(vm.sid, row["rule"]) if row["ruleId"] and row["rule"] else ""
        db.execute(INSERT, (vm.sid, vm.boot, cursor, row["atMs"], row["allowed"], row["host"],
                            row["port"], row["sni"], identity, row["rule"], row["reason"],
                            row["bytesUp"], row["bytesDown"], row["durationMs"]))
        # Keep the long-lived operator journal free of guest-controlled names.
        verdict = "Allowed" if row["allowed"] else "Denied"
        message = verdict + (" DNS lookup" if not row["port"] else f" connection to port {row['port']}")
        db.execute("INSERT INTO event VALUES(?,?,?,?)", (vm.sid, row["atMs"] // 1000, "network", message))
    trim(db, vm.sid)


def snapshot(db, tenant, sandbox, limit):
    # Same grouping key and proto JSON scalar types as sbxd Policies.Log.
    rows = db.execute("""SELECT n.*, s.name FROM network_entry n JOIN sandbox s ON s.id=n.sid
        WHERE s.tenant=? AND (?='' OR s.id=?) ORDER BY n.rowid DESC""", (tenant, sandbox, sandbox))
    groups = {}
    for row in rows:
        key = tuple(row[k] for k in ("sid", "allowed", "host", "port", "ruleId", "reason"))
        if key not in groups:
            groups[key] = dict(sandboxId=row["sid"], sandboxName=row["name"], allowed=bool(row["allowed"]),
                               host=row["host"], port=row["port"], ruleId=row["ruleId"], rule=row["rule"],
                               reason=row["reason"], sni=row["sni"], count=0, firstSeenMs=row["atMs"],
                               lastSeenMs=row["atMs"], bytesUp=0, bytesDown=0, durationMs=0)
        group = groups[key]
        group["count"] += 1
        group["firstSeenMs"] = min(group["firstSeenMs"], row["atMs"])
        group["lastSeenMs"] = max(group["lastSeenMs"], row["atMs"])
        if not group["sni"]:
            group["sni"] = row["sni"]
        for field in ("bytesUp", "bytesDown", "durationMs"):
            group[field] = min(2**64 - 1, group[field] + row[field])
    entries, size = [], 0
    for group in sorted(groups.values(), key=lambda g: g["lastSeenMs"], reverse=True)[:limit]:
        for field in ("firstSeenMs", "lastSeenMs", "count", "bytesUp", "bytesDown", "durationMs"):
            group[field] = str(group[field])
        size += len(json.dumps(group)) + 1
        if size > MAX_PAGE:
            break
        entries.append(group)
    return {"entries": entries}
