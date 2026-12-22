"""The dedicated lab's local control socket, reservation journal and reconciler."""
from contextlib import closing, contextmanager
from datetime import datetime
import fcntl
import grp
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import socketserver
import sqlite3
import struct
import threading
import time
import traceback

from native import preflight
import network_log
import network_rules
import terminal
from runtime import AGENTS, Runtime, STATE, agent_images, firewall

SOCKET = Path("/run/sbx-p1/broker.sock")
DB = STATE / "operations.sqlite"
ACCOUNTS = {"sbxp1": ("primary", True), "sbxp1view": ("primary", False), "sbxp1test": ("secondary", True)}
LOCKS = {s: threading.Lock() for s in ("a", "b", None)}
# A live PTY owns the command channel, not the network policy. Serialize
# changes independently, and fence boot transitions using the same reservation.
POLICY_LOCKS = {slot: threading.Lock() for slot in LOCKS}
CAPACITY = 3
TRANSITIONS = {
    "create": ((), "creating", "running"),
    "start": (("stopped", "saved"), "starting", "running"),
    "save": (("running",), "saving", "saved"),
    "resume": (("saved",), "resuming", "running"),
    "stop": (("running", "failed"), "stopping", "stopped"),
    "remove": (("stopped",), "removing", "retained"),
    "restore": (("retained",), "restoring", "stopped"),
}
ID = re.compile(r"[a-f0-9]{32}")
SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS sandbox(
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL,
 slot TEXT UNIQUE CHECK (slot IN ('a','b')), boot TEXT NOT NULL, createdAt INTEGER NOT NULL,
 UNIQUE(tenant, name));
CREATE TABLE IF NOT EXISTS operation(
 id TEXT PRIMARY KEY, sandboxId TEXT NOT NULL REFERENCES sandbox(id), tenant TEXT NOT NULL,
 requestId TEXT NOT NULL, target TEXT NOT NULL, action TEXT NOT NULL, state TEXT NOT NULL,
 message TEXT NOT NULL, createdAt INTEGER NOT NULL, UNIQUE(tenant,requestId));
CREATE UNIQUE INDEX IF NOT EXISTS pending ON operation(sandboxId) WHERE state IN ('queued','running');
CREATE TABLE IF NOT EXISTS event(sid TEXT NOT NULL REFERENCES sandbox(id), at INTEGER NOT NULL,
 kind TEXT NOT NULL, message TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS by_sandbox ON event(sid,at);
CREATE INDEX IF NOT EXISTS activity_by_sandbox ON event(sid) WHERE kind != 'network';
CREATE INDEX IF NOT EXISTS network_by_sandbox ON event(sid) WHERE kind = 'network';
CREATE TABLE IF NOT EXISTS gateway_cursor(sid TEXT PRIMARY KEY REFERENCES sandbox(id),
 boot TEXT NOT NULL, stamp TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS recovery(sid TEXT PRIMARY KEY REFERENCES sandbox(id) ON DELETE CASCADE,
 op TEXT NOT NULL, previous TEXT NOT NULL, attempted INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS template(sid TEXT PRIMARY KEY REFERENCES sandbox(id) ON DELETE CASCADE,
 name TEXT NOT NULL CHECK(name IN ('base','claude','codex','gemini')));
CREATE TABLE IF NOT EXISTS system_disk(sid TEXT PRIMARY KEY REFERENCES sandbox(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS live_resume(op TEXT PRIMARY KEY REFERENCES operation(id) ON DELETE CASCADE);
""" + network_log.SCHEMA + network_rules.SCHEMA
OP = "SELECT id,sandboxId,action,state,message,createdAt FROM operation WHERE tenant=? "


class Rejected(Exception):
    def __init__(self, code, message):
        self.body = {"code": code, "message": message}


def validate(data, operator):
    def valid(ok):
        if not ok:
            raise Rejected("INVALID_ARGUMENT", "Invalid cluster request")
    valid(type(data) is dict and type(data.get("action")) is str)
    action = data["action"]
    valid(action in (*TRANSITIONS, "list", "operation", "events", "network", "getPolicy", "addRules", "removeRules", "exec", "terminal"))
    if action in (*TRANSITIONS, "exec", "terminal", "addRules", "removeRules") and not operator:
        raise Rejected("PERMISSION_DENIED", "Operator access required")
    fields = {"action"}
    if action in TRANSITIONS:
        fields.add("requestId")
    if action == "create":
        fields.add("name")
        if "template" in data:
            fields.add("template")
            valid(data["template"] in ("base", "ubuntu-24.04", *AGENTS))
        valid(type(data.get("name")) is str and re.fullmatch("[a-z][a-z0-9-]{0,31}", data["name"]))
    elif action in ("getPolicy", "addRules", "removeRules"):
        fields.add("sandbox")
        valid(type(data.get("sandbox")) is str and ID.fullmatch(data["sandbox"]))
        if action == "addRules":
            fields.update(("decision", "resources"))
            valid(data.get("decision") in ("DECISION_ALLOW", "DECISION_DENY"))
            resources = data.get("resources")
            valid(type(resources) is list and len(resources) == 1 and network_rules.valid_host(resources[0]))
            if "replaceId" in data:
                fields.add("replaceId")
                valid(type(data["replaceId"]) is str and ID.fullmatch(data["replaceId"]))
        elif action == "removeRules":
            if "id" in data:
                fields.add("id")
            else:
                fields.add("resource")
                valid(network_rules.valid_host(data.get("resource")))
    elif action == "network":
        fields.update(("sandbox", "limit"))
        valid(type(data.get("sandbox")) is str and (not data["sandbox"] or ID.fullmatch(data["sandbox"])))
        valid(type(data.get("limit")) is int and 1 <= data["limit"] <= 5000)
    elif action != "list":
        fields.add("id")
    if action == "exec":
        fields.add("argv")
        args = data.get("argv")
        valid(type(args) is list and 0 < len(args) <= 256 and args[0]
              and all(type(arg) is str and "\0" not in arg for arg in args)
              and len(json.dumps(args, ensure_ascii=False, separators=(",", ":")).encode()) <= 8192)
    valid(set(data) == fields)
    for key in fields.intersection({"id", "requestId"}):
        valid(type(data[key]) is str and ID.fullmatch(data[key]))
    return action


@contextmanager
def transaction():
    db = sqlite3.connect(DB, timeout=4)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE")
        yield db
        db.commit()
    finally:
        db.close()


def initialize():
    # Offline under operator.lock. Preserve all IDs and references, including
    # in-flight reservations. Only detached, retained rows lose their lease.
    with closing(sqlite3.connect(DB)) as db, db:
        db.executescript(SCHEMA)
        if next(col[3] for col in db.execute("PRAGMA table_info(sandbox)") if col[1] == "slot"):
            db.execute("BEGIN IMMEDIATE")
            for sid, slot, boot in db.execute("SELECT id,slot,boot FROM sandbox WHERE state='retained'"):
                Runtime(sid, slot, boot).verify_retained()
            definition = SCHEMA.split("CREATE TABLE IF NOT EXISTS sandbox", 1)[1].split(";", 1)[0]
            db.execute("CREATE TABLE replacement" + definition)
            db.execute("INSERT INTO replacement SELECT * FROM sandbox ORDER BY rowid")
            db.execute("UPDATE replacement SET slot=NULL WHERE state='retained'")
            db.execute("DROP TABLE sandbox")
            db.execute("ALTER TABLE replacement RENAME TO sandbox")
            if db.execute("PRAGMA foreign_key_check").fetchone():
                raise RuntimeError("journal migration rejected")
        if db.execute("PRAGMA user_version").fetchone()[0] == 0:
            network_log.migrate(db)
            db.execute("PRAGMA user_version=1")


def free_slots(db):
    used = {r[0] for r in db.execute("SELECT slot FROM sandbox WHERE slot IS NOT NULL")}
    return [s for s in "ab" if s not in used]


def reserve(db):
    slots = free_slots(db)
    if not slots:
        raise Rejected("RESOURCE_EXHAUSTED", "No private compute slots available")
    return slots[0]


def disk(db, sid):
    return db.execute("SELECT 1 FROM system_disk WHERE sid=?", (sid,)).fetchone() is not None


def rows(db, sql, *params):
    return [dict(r) for r in db.execute(sql, params)]


def one(db, sql, *params):
    row = db.execute(sql, params).fetchone()
    if row is None:
        raise Rejected("NOT_FOUND", "Resource not found")
    return dict(row)


def event(db, sid, message, kind="lifecycle"):
    db.execute("INSERT INTO event VALUES(?,?,?,?)", (sid, int(time.time()), kind, message))


def decisions(vm):
    if vm.has_network_file():
        data = vm.network_data()
        records = list(network_log.decode(data, vm.slot))
        if records:
            with transaction() as db:
                network_log.ingest(db, vm, records)
        return
    # Old running gateways only emitted a redacted summary. Never substitute
    # an inferred destination or double-count a new gateway's stderr copy.
    data = vm.logs(timestamps=True).decode("ascii", errors="ignore")
    with transaction() as db:
        last = db.execute("SELECT stamp FROM gateway_cursor WHERE sid=? AND boot=?",
                          (vm.sid, vm.boot)).fetchone()
        cursor = last[0] if last else ""
        for line in data.splitlines():
            match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z) "
                                 rf"decision sandbox={vm.slot} allow=(true|false) port=(\d{{1,5}}) bytes=(\d{{1,19}})", line)
            if not match:
                continue
            stamp, allowed, port, sent = match.groups()
            if int(port) > 65535 or int(sent) >= 2**63:
                continue
            timestamp = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            stamp = stamp[:19] + stamp[20:-1].ljust(9, "0")
            if stamp <= cursor:
                continue
            decision = "Allowed" if allowed == "true" else "Denied"
            message = decision + (" DNS lookup" if port == "0" else f" connection to port {int(port)}")
            at = int(timestamp.timestamp())
            seq = db.execute("INSERT INTO event VALUES(?,?,?,?)", (vm.sid, at, "network", message)).lastrowid
            network_log.legacy(db, vm.sid, vm.boot, seq, at, allowed == "true", int(port), int(sent))
            cursor = stamp
        if cursor and (not last or last[0] != cursor):
            network_log.trim(db, vm.sid)
            db.execute("INSERT OR REPLACE INTO gateway_cursor VALUES(?,?,?)", (vm.sid, vm.boot, cursor))


def collect(vm):
    try:
        decisions(vm)
    except Exception as exc:
        # A log read error cannot undo an executed command or block a safe stop.
        report_failure(exc)


def submit(db, tenant, data):
    action, request = data["action"], data["requestId"]
    target = data.get("name", data.get("id"))
    template = data.get("template", "base")
    if template == "ubuntu-24.04":
        template = "base"
    live = False
    existing = db.execute("SELECT * FROM operation WHERE tenant=? AND requestId=?", (tenant, request)).fetchone()
    if existing:
        if (existing["target"] != target or existing["action"] != action or
                (action == "create" and selection(db, existing["sandboxId"]) != template)):
            raise Rejected("ALREADY_EXISTS", "Request ID already used for a different operation")
        return one(db, OP + "AND requestId=?", tenant, request)
    now = int(time.time())
    _, state, _ = TRANSITIONS[action]
    if action == "create":
        if template != "base" and template not in agent_images():
            raise Rejected("FAILED_PRECONDITION", "Agent disk unavailable")
        if db.execute("SELECT 1 FROM sandbox WHERE tenant=? AND name=?", (tenant, target)).fetchone():
            raise Rejected("ALREADY_EXISTS", "Sandbox name already reserved")
        if db.execute("SELECT count(*) FROM sandbox").fetchone()[0] >= CAPACITY:
            raise Rejected("RESOURCE_EXHAUSTED", "No storage allocations available")
        slot = reserve(db)
        sid = secrets.token_hex(16)
        db.execute("INSERT INTO sandbox VALUES(?,?,?,?,?,?,?)",
                   (sid, tenant, target, state, slot, secrets.token_hex(16), now))
        db.execute("INSERT INTO template VALUES(?,?)", (sid, template))
        db.execute("INSERT INTO system_disk VALUES(?)", (sid,))
    else:
        sid = target
        box = one(db, "SELECT * FROM sandbox WHERE tenant=? AND id=?", tenant, sid)
        # An interrupted restore must finish on its enrolled VMI. Never
        # turn a failed thaw into a cold start or relinquish its reservation.
        retry = False
        if box["state"] == "failed" and disk(db, sid):
            previous = db.execute("""SELECT o.state, l.op FROM operation o
                LEFT JOIN live_resume l ON l.op=o.id WHERE o.sandboxId=? AND o.tenant=?
                ORDER BY o.rowid DESC LIMIT 1""", (sid, tenant)).fetchone()
            if previous and previous["state"] == "failed" and previous["op"]:
                if action != "resume" or not box["slot"]:
                    raise Rejected("FAILED_PRECONDITION", "Retry Resume to verify the interrupted restore")
                retry = True
        if not retry and box["state"] not in TRANSITIONS[action][0]:
            raise Rejected("FAILED_PRECONDITION", "Invalid transition from " + box["state"])
        if POLICY_LOCKS[box["slot"]].locked():
            raise Rejected("FAILED_PRECONDITION", "Wait for the network rule update to finish")
        if box["slot"] and LOCKS[box["slot"]].locked():
            raise Rejected("FAILED_PRECONDITION", "Close the active terminal or wait for the command to finish")
        live = retry or box["state"] == "saved"
        slot, boot = box["slot"], box["boot"]
        if (action == "start" and not live) or (live and not retry and disk(db, sid)):
            slot = slot or reserve(db)
            boot = secrets.token_hex(16)
            db.execute("INSERT OR IGNORE INTO system_disk VALUES(?)", (sid,))
        db.execute("UPDATE sandbox SET state=?,boot=?,slot=? WHERE id=?", (state, boot, slot, sid))
    op = secrets.token_hex(16)
    db.execute("INSERT INTO operation VALUES(?,?,?,?,?,?,?,?,?)",
               (op, sid, tenant, request, target, action, "queued", "Queued", now))
    if live:
        db.execute("INSERT INTO live_resume VALUES(?)", (op,))
    event(db, sid, action + " queued")
    return one(db, OP + "AND id=?", tenant, op)


def selection(db, sid):
    # P1/P2 rows have no template record and were all plain Ubuntu.
    row = db.execute("SELECT name FROM template WHERE sid=?", (sid,)).fetchone()
    return row[0] if row else "base"


def instance(box):
    return Runtime(box["id"], box["slot"] or "a", box["boot"])


@contextmanager
def policy_lease(tenant, sid):
    with transaction() as db:
        box = one(db, "SELECT * FROM sandbox WHERE tenant=? AND id=?", tenant, sid)
        if box["state"] not in ("running", "stopped", "saved") or not disk(db, sid):
            raise Rejected("FAILED_PRECONDITION", "Start the sandbox before editing network rules")
        box["template"] = selection(db, sid)
        lock = POLICY_LOCKS[box["slot"]]
        rules = network_rules.load(db, sid)
        if not lock.acquire(blocking=False):
            raise Rejected("RESOURCE_EXHAUSTED", "Another network edit is in progress")
    try:
        yield box, rules
    finally:
        lock.release()


def reconcile_policy(box, rules):
    sid, boot = box["id"], box["boot"]
    with transaction() as db:
        pending = db.execute("SELECT revision,pins FROM pending_policy WHERE sid=? AND boot=?",
                             (sid, boot)).fetchone()
    if not pending:
        return
    vm = instance(box)
    vm.rules = rules
    vm.apply_policy(*pending)
    with transaction() as db:
        db.execute("DELETE FROM pending_policy WHERE sid=? AND boot=? AND revision=?", (sid, boot, pending[0]))
        event(db, sid, "Network policy applied")


def get_policy(tenant, sid):
    with transaction() as db:
        box = one(db, "SELECT id,name FROM sandbox WHERE tenant=? AND id=?", tenant, sid)
        box["template"] = selection(db, sid) if disk(db, sid) else "base"
        if db.execute("SELECT 1 FROM pending_policy WHERE sid=?", (sid,)).fetchone():
            raise Rejected("UNAVAILABLE", "Waiting for the gateway to confirm the policy")
        return network_rules.describe(box, network_rules.load(db, sid))


def plan_change(box, rules, data):
    removed = added = None
    if data["action"] == "removeRules" or "replaceId" in data:
        identity = data.get("id", data.get("replaceId"))
        for host, allowed in rules.items():
            candidate = network_rules.override(box, host, allowed)
            if candidate["id"] == identity or data.get("resource") == host:
                removed = candidate
                break
        if not removed:
            raise Rejected("NOT_FOUND", "Sandbox override not found. Refresh the rules.")
        del rules[removed["resource"]]
    if data["action"] == "addRules":
        host, = data["resources"]
        if removed and host in rules:
            raise Rejected("ALREADY_EXISTS", "Another override already uses this host")
        if host not in rules and len(rules) >= network_rules.MAX_RULES:
            raise Rejected("RESOURCE_EXHAUSTED", "Sandbox host rule limit reached")
        rules[host] = data["decision"] == "DECISION_ALLOW"
        added = network_rules.override(box, host, rules[host])
    return removed, added


def change_rules(tenant, data):
    sid = data["sandbox"]
    with policy_lease(tenant, sid) as (box, rules):
        previous = rules.copy()
        removed, added = plan_change(box, rules, data)
        affected = {row["resource"] for row in (removed, added) if row}
        current = None
        if box["state"] == "running":
            vm = instance(box)
            if not vm.editable():
                raise Rejected("FAILED_PRECONDITION", "Restart this sandbox to enable network editing")
            reconcile_policy(box, previous)
            vm.policy_edge()
            current = vm.upstream.read_text()
        try:
            pins = network_rules.changed_pins(current, box["template"], rules, affected)
            if pins is not None:
                network_rules.payload(box["boot"], pins, rules)
        except (OSError, RuntimeError, ValueError):
            raise Rejected("FAILED_PRECONDITION", "Cannot pin this host to public HTTPS addresses")
        with transaction() as db:
            if not db.execute("SELECT 1 FROM sandbox WHERE id=? AND tenant=? AND boot=? AND state=?",
                              (sid, tenant, box["boot"], box["state"])).fetchone():
                raise Rejected("FAILED_PRECONDITION", "Sandbox state changed")
            reply = network_rules.save(db, box, removed, added, pins)
            event(db, sid, "HTTPS host rule removed" if not added else
                  "HTTPS host rule saved (" + ("allow" if added["decision"] == "DECISION_ALLOW" else "block") + ")")
        if pins is not None:
            try:
                reconcile_policy(box, rules)
            except Exception as exc:
                report_failure(exc)
                raise Rejected("UNAVAILABLE", "Policy saved. Gateway confirmation pending. Check before relying on this rule.")
        return reply


def dispatch(account, data, stream=None):
    if account not in ACCOUNTS:
        raise Rejected("PERMISSION_DENIED", "Account unavailable")
    tenant, operator = ACCOUNTS[account]
    action = validate(data, operator)
    if action == "getPolicy":
        return get_policy(tenant, data["sandbox"])
    if action in ("addRules", "removeRules"):
        return change_rules(tenant, data)
    if action == "network":
        # Read a consistent tenant snapshot without taking a writer lock.
        with closing(sqlite3.connect(DB, timeout=4)) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            if data["sandbox"]:
                one(db, "SELECT id FROM sandbox WHERE tenant=? AND id=?", tenant, data["sandbox"])
            return network_log.snapshot(db, tenant, data["sandbox"], data["limit"])
    with transaction() as db:
        if action == "list":
            boxes = rows(db, "SELECT id,name,state,createdAt FROM sandbox WHERE tenant=? ORDER BY rowid", tenant)
            for box in boxes:
                box["template"] = selection(db, box["id"])
                durable = disk(db, box["id"])
                box["saveMode"] = "disk" if durable else "ram"
                box["policy"] = "agent-https" if durable and box["template"] != "base" else "deny-all"
            images = agent_images()
            available = min(len(free_slots(db)), CAPACITY - db.execute("SELECT count(*) FROM sandbox").fetchone()[0])
            return {"sandboxes": boxes, "templates": ["base", *(a for a in AGENTS if a in images)],
                    "capacity": CAPACITY, "available": available, "saveMode": "disk",
                    "policy": "agent-https", "template": "ubuntu-24.04", "retention": "workspace",
                    "operations": rows(db, OP + "ORDER BY rowid DESC LIMIT 32", tenant)}
        if action == "operation":
            return one(db, OP + "AND id=?", tenant, data["id"])
        if action in TRANSITIONS:
            return submit(db, tenant, data)
        sid = data["id"]
        box = one(db, "SELECT * FROM sandbox WHERE tenant=? AND id=?", tenant, sid)
        if action == "events":
            # Bound each view independently. DNS bursts must not evict all activity.
            return {"events": rows(db, """
                WITH activity AS (
                    SELECT rowid AS seq,at,kind,message FROM event
                    WHERE sid=? AND kind != 'network' ORDER BY rowid DESC LIMIT 80
                ), network AS (
                    SELECT rowid AS seq,at,kind,message FROM event
                    WHERE sid=? AND kind = 'network' ORDER BY rowid DESC LIMIT 80
                )
                SELECT at,kind,message FROM (
                    SELECT * FROM activity UNION ALL SELECT * FROM network
                ) ORDER BY seq DESC""", sid, sid)}
        if box["state"] != "running":
            raise Rejected("FAILED_PRECONDITION", "Sandbox is not running")
        lock = LOCKS[box["slot"]]
        if not lock.acquire(blocking=False):
            raise Rejected("RESOURCE_EXHAUSTED", "Guest channel is busy")
    try:
        vm = instance(box)
        if action == "terminal":
            if stream is None:
                raise Rejected("INVALID_ARGUMENT", "Terminal stream required")
            vm.platform()
            with transaction() as db:
                event(db, sid, "Terminal connected", "terminal")
            try:
                terminal.serve(vm, stream.rfile, stream.wfile, stream.request)
            finally:
                collect(vm)
                with transaction() as db:
                    event(db, sid, "Terminal disconnected", "terminal")
            return None
        result = vm.execute(data["argv"])
        collect(vm)
        result["output"] = "".join(c for c in result["output"] if c.isprintable() or c in "\r\n\t")
        with transaction() as db:
            event(db, sid, f"Command exited {result['exitCode']}", "exec")
        return result
    finally:
        lock.release()


def report_failure(exc):
    frame = traceback.extract_tb(exc.__traceback__)[-1]
    # Never emit task inputs, commands, signed frames or guest output.
    print(f"operation error {type(exc).__name__} in {Path(frame.filename).name}:{frame.lineno}", flush=True)


def observe(slot):
    # A single worker per slot owns reconciliation. Do not hold a database
    # transaction across platform requests. A simultaneous user stop wins.
    with transaction() as db:
        row = db.execute("SELECT * FROM sandbox WHERE slot=? AND state IN ('running','saved')", (slot,)).fetchone()
    if not row:
        return
    sid, boot = row["id"], row["boot"]
    try:
        if row["state"] == "saved":
            instance(row).check_saved()
            return
        if not instance(row).retired():
            return
    except Exception as exc:
        report_failure(exc)
        return sid, boot, row["state"]
    now = int(time.time())
    with transaction() as db:
        if POLICY_LOCKS[slot].locked():
            return
        if not db.execute("SELECT 1 FROM sandbox WHERE id=? AND boot=? AND state='running'",
                          (sid, boot)).fetchone():
            return
        last = db.execute("SELECT attempted FROM recovery WHERE sid=?", (sid,)).fetchone()
        if last and now - last[0] < 300:
            quarantine(db, sid, boot, "Repeated guest loss. Check the retained disk before restarting.")
            return
        op = secrets.token_hex(16)
        message = "Guest exited. Verifying the previous disk writer has detached"
        db.execute("INSERT INTO operation VALUES(?,?,?,?,?,?,?,?,?)",
                   (op, sid, row["tenant"], secrets.token_hex(16), sid, "start", "queued", message, now))
        db.execute("INSERT OR REPLACE INTO recovery VALUES(?,?,?,?)", (sid, op, boot, now))
        db.execute("UPDATE sandbox SET state='starting' WHERE id=?", (sid,))
        event(db, sid, message, "recovery")


def quarantine(db, sid, boot, message, state="running"):
    if db.execute("UPDATE sandbox SET state='failed' WHERE id=? AND boot=? AND state=?",
                  (sid, boot, state)).rowcount:
        event(db, sid, message, "recovery")


def step(slot):
    with transaction() as db:
        op = db.execute("""SELECT * FROM operation WHERE state IN ('queued','running')
                           AND sandboxId IN (SELECT id FROM sandbox WHERE slot IS ?)
                           ORDER BY rowid LIMIT 1""", (slot,)).fetchone()
        if not op:
            return False
        sid = op["sandboxId"]
        box = one(db, "SELECT * FROM sandbox WHERE id=? AND tenant=?", sid, op["tenant"])
        template = selection(db, sid)
        durable = disk(db, sid)
        rules = network_rules.load(db, sid)
        live = db.execute("SELECT 1 FROM live_resume WHERE op=?", (op["id"],)).fetchone()
        recovery = db.execute("SELECT previous FROM recovery WHERE sid=? AND op=?", (sid, op["id"])).fetchone()
        db.execute("UPDATE operation SET state='running' WHERE id=?", (op["id"],))
    phase = "Checking allocation"
    def progress(message):
        nonlocal phase
        phase = message
        with transaction() as db:
            db.execute("UPDATE operation SET message=? WHERE id=?", (message, op["id"]))
            event(db, sid, message)
    with LOCKS[box["slot"]]:
        try:
            vm = instance(box)
            action = op["action"]
            if recovery and box["boot"] == recovery["previous"]:
                progress("Fencing previous guest and encrypted workspace")
                if not vm.retired():
                    raise RuntimeError("previous writer is active")
                vm.stop(progress)
                # Rotate only after the old VMI, launcher, gateway, bridge
                # ports, dm-crypt mapping and loop device have all gone.
                with transaction() as db:
                    new = secrets.token_hex(16)
                    if db.execute("UPDATE sandbox SET boot=? WHERE id=? AND boot=? AND state='starting'",
                                  (new, sid, box["boot"])).rowcount != 1:
                        raise RuntimeError("stale recovery")
                vm = instance({**box, "boot": new})
            vm.rules = rules
            if durable and (action == "save" or live):
                vm.template = template
                if live:
                    vm.start(progress, resume=True)
                    collect(vm)
                else:
                    collect(vm)
                    vm.hibernate(progress)
            elif action == "save" or live:
                vm.set_saved(action == "save", progress)
            elif action in ("create", "start"):
                vm.template = template
                marker = STATE / "test-only"
                fixture = marker.is_file() and marker.read_text().strip() == op["requestId"]
                vm.start(progress, initial=action == "create", test_only=fixture)
                collect(vm)
            elif action == "stop":
                if vm.owned("pod", "edge"):
                    collect(vm)
                vm.stop(progress)
            else:
                vm.verify_retained()
            state = TRANSITIONS[action][2]
            status, message = "succeeded", {"running": "Ready", "saved": ("Encrypted checkpoint saved. Compute released" if durable else "Paused in memory on this node"),
                                            "retained": "Encrypted workspace retained",
                                            "stopped": "Workspace safe on disk"}[state]
        except Exception as exc:
            report_failure(exc)
            state, status = "failed", "failed"
            message = f"{phase} failed. Allocation reserved for safe recovery."
            if durable and live:
                message = f"Retry Resume to verify the original checkpoint. {phase} failed."
        with transaction() as db:
            db.execute("UPDATE operation SET state=?,message=? WHERE id=?", (status, message, op["id"]))
            db.execute("UPDATE sandbox SET state=? WHERE id=?", (state, sid))
            if state in ("stopped", "retained") or (state == "saved" and durable):
                db.execute("DELETE FROM pending_policy WHERE sid=?", (sid,))
                db.execute("UPDATE sandbox SET slot=NULL WHERE id=?", (sid,))
            event(db, sid, message)
    return True


def retry_policies():
    with transaction() as db:
        pending = rows(db, """SELECT s.id,s.tenant FROM sandbox s JOIN pending_policy p
            ON s.id=p.sid AND s.boot=p.boot WHERE s.state='running'""")
    for row in pending:
        try:
            with policy_lease(row["tenant"], row["id"]) as (box, rules):
                if box["state"] == "running":
                    reconcile_policy(box, rules)
        except Rejected:
            continue
        except Exception as exc:
            report_failure(exc)


def sample_network():
    # Independent of browser count and terminal locks. Never put Kubernetes
    # I/O inside a database transaction or in the lifecycle watchdog.
    while True:
        try:
            retry_policies()
            with transaction() as db:
                guests = rows(db, "SELECT id,slot,boot FROM sandbox WHERE state='running'")
            for guest in guests:
                vm = instance(guest)
                if vm.has_network_file():
                    collect(vm)
        except Exception as exc:
            report_failure(exc)
        time.sleep(5)


def worker(slot):
    next_check, suspect = 0, None
    while True:
        try:
            if not step(slot):
                if time.monotonic() >= next_check:
                    failure = observe(slot)
                    if failure and failure == suspect:
                        with transaction() as db:
                            quarantine(db, failure[0], failure[1],
                                       "Runtime identity or gateway unavailable. Recovery blocked.", failure[2])
                    suspect = failure
                    next_check = time.monotonic() + 15
                time.sleep(.6)
        except Exception as exc:
            report_failure(exc)
            time.sleep(3)


class Handler(socketserver.StreamRequestHandler):
    timeout = 4

    def handle(self):
        try:
            creds = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            account = pwd.getpwuid(struct.unpack("3i", creds)[1]).pw_name
            line = self.rfile.readline(32769)
            if len(line) > 32768 or not line.endswith(b"\n"):
                raise ValueError()
            result = dispatch(account, json.loads(line), self)
            if result is None:
                return
            reply = {"result": result}
        except Rejected as exc:
            reply = {"error": exc.body}
        except Exception as exc:
            report_failure(exc)
            reply = {"error": {"code": "UNAVAILABLE", "message": "Sandbox control unavailable"}}
        self.wfile.write(json.dumps(reply, separators=(",", ":")).encode() + b"\n")


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    slots = threading.BoundedSemaphore(12)

    def process_request(self, request, client_address):
        self.slots.acquire()
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def main():
    os.umask(0o077)
    lease = (STATE / "operator.lock").open("a")
    fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
    preflight(storage_node_only=True)
    firewall()
    initialize()
    SOCKET.unlink(missing_ok=True)
    with Server(str(SOCKET), Handler) as server:
        os.chown(SOCKET, 0, grp.getgrnam("sbx-clients").gr_gid)
        os.chmod(SOCKET, 0o660)
        # A pending scheduler decision must never prevent stopping the other VM.
        for slot in LOCKS:
            threading.Thread(target=worker, args=(slot,), daemon=True).start()
        threading.Thread(target=sample_network, daemon=True).start()
        server.serve_forever()


if __name__ == "__main__":
    main()
