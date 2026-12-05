"""SQLite persistence and atomic changes to the simulation."""

import ipaddress
import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from .events import demo_fixture, identity, indicators, normalize, utc

MAX_WINDOW = 86_400_000
MAX_EVENTS = 1600


def now_ms():
    return time.time_ns() // 1_000_000


class ConflictError(ValueError):
    pass


class Store:
    def __init__(
        self, path, *, clock=now_ms, retention_days=7, ports=None, entropy=3.85
    ):
        self.path = Path(path)
        self.clock = clock
        self.retention = retention_days * MAX_WINDOW
        self.thresholds = {"entropy_threshold": entropy}
        if ports is not None:
            self.thresholds["ports"] = ports
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.path.touch(mode=0o600, exist_ok=True)
        with self.session() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY, mode TEXT NOT NULL, ms INTEGER NOT NULL,
                    flow TEXT NOT NULL, a TEXT NOT NULL, b TEXT NOT NULL, process TEXT NOT NULL,
                    data TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS events_time ON events(mode, ms, id);
                CREATE INDEX IF NOT EXISTS events_flow ON events(mode, flow, ms);
                CREATE INDEX IF NOT EXISTS events_origin ON events(mode, a, ms);
                CREATE INDEX IF NOT EXISTS events_peer ON events(mode, b, ms);
                CREATE INDEX IF NOT EXISTS events_process ON events(mode, process, ms);
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY, event TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
                    mode TEXT NOT NULL, scope TEXT NOT NULL, ms INTEGER NOT NULL, detail TEXT NOT NULL,
                    dismissed TEXT, dismissed_by TEXT
                );
                CREATE INDEX IF NOT EXISTS alerts_window ON alerts(mode, ms, id);
                CREATE INDEX IF NOT EXISTS alerts_scope ON alerts(mode, scope, ms);
                CREATE TABLE IF NOT EXISTS suppressions (
                    mode TEXT NOT NULL, scope TEXT NOT NULL, until INTEGER NOT NULL,
                    reason TEXT NOT NULL, actor TEXT NOT NULL, PRIMARY KEY(mode, scope)
                );
                CREATE TABLE IF NOT EXISTS bookmarks (
                    id TEXT PRIMARY KEY, actor TEXT NOT NULL, mode TEXT NOT NULL, start INTEGER NOT NULL,
                    end INTEGER NOT NULL, entity TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS rules (
                    id TEXT PRIMARY KEY, event TEXT NOT NULL, flow TEXT NOT NULL, mode TEXT NOT NULL,
                    target TEXT NOT NULL, state TEXT NOT NULL, proposal TEXT NOT NULL,
                    duration INTEGER NOT NULL, expires INTEGER
                );
                CREATE TABLE IF NOT EXISTS audit (
                    sequence INTEGER PRIMARY KEY, ms INTEGER NOT NULL, actor TEXT NOT NULL,
                    rule TEXT NOT NULL REFERENCES rules(id), action TEXT NOT NULL, target TEXT NOT NULL,
                    reason TEXT NOT NULL, outcome TEXT NOT NULL, request TEXT NOT NULL,
                    UNIQUE(actor, action, request)
                );
                INSERT OR IGNORE INTO schema_version VALUES (1);
                COMMIT;
            """)

    @contextmanager
    def session(self):
        db = sqlite3.connect(self.path, timeout=8)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    def seed(self):
        self.record(demo_fixture())

    def record(self, records):
        events = [normalize(value) for value in records]
        self.record_normalized(events)
        return events

    def record_normalized(self, events):
        with self.session() as db:
            for item in sorted(events, key=lambda item: (item["ms"], item["id"])):
                self._record_one(db, item)

    def _record_one(self, db, item):
        changed = db.execute(
            "INSERT OR IGNORE INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                item["id"],
                item["mode"],
                item["ms"],
                item["flow"],
                item["a"],
                item["b"],
                item["process"].get("id", ""),
                json.dumps(item),
            ),
        ).rowcount
        flags = (
            indicators(item, **(self.thresholds if item["mode"] == "live" else {}))
            if changed
            else []
        )
        if not flags:
            return
        scope = item["remote"] + "/" + item["protocol"] + "/" + str(item["port"])
        mode, timestamp = item["mode"], item["ms"]
        if db.execute(
            "SELECT 1 FROM suppressions WHERE mode=? AND scope=? AND until>?",
            (mode, scope, timestamp),
        ).fetchone():
            return
        if db.execute(
            "SELECT 1 FROM alerts WHERE mode=? AND scope=? AND ms BETWEEN ? AND ?",
            (mode, scope, timestamp - 300000, timestamp + 300000),
        ).fetchone():
            return
        alert = {
            "id": "al-" + identity(item["id"]),
            "event": item["id"],
            "flow": item["flow"],
            "ms": timestamp,
            "utc": item["utc"],
            "severity": "high" if len(flags) > 1 else "medium",
            "confidence": "moderate" if len(flags) > 1 else "low",
            "indicators": flags,
            "scope": scope,
            "title": "Unusual outbound connection"
            if item["src"] == item["local"]
            else "Unusual domain observed",
        }
        db.execute(
            "INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)",
            (alert["id"], item["id"], mode, scope, timestamp, json.dumps(alert)),
        )

    def state(self, mode, start, end, entity=""):
        if (
            mode not in ("demo", "live")
            or not 0 <= start <= end
            or end - start > MAX_WINDOW
        ):
            raise ValueError("Use a valid dataset and time range of at most 24 hours")
        constraint = "mode=? AND ms BETWEEN ? AND ?"
        params = (mode, start, end)
        where = constraint
        if entity:
            where += " AND (id=? OR flow=? OR a=? OR b=? OR process=?)"
            params += (entity,) * 5
        with self.session() as db:
            rows = db.execute(
                "SELECT data FROM events WHERE "
                + where
                + " ORDER BY ms DESC, id DESC LIMIT ?",
                (*params, MAX_EVENTS + 1),
            ).fetchall()
            alerts = db.execute(
                "SELECT detail,dismissed,dismissed_by FROM alerts WHERE "
                + constraint
                + " ORDER BY ms DESC,id DESC LIMIT 100",
                (mode, start, end),
            ).fetchall()
        events = [json.loads(row["data"]) for row in reversed(rows[:MAX_EVENTS])]
        event_ids = {event["id"] for event in events}
        return {
            "events": events,
            "truncated": len(rows) > MAX_EVENTS,
            "alerts": [
                {
                    **json.loads(row["detail"]),
                    "dismissed": row["dismissed"],
                    "dismissed_by": row["dismissed_by"],
                }
                for row in reversed(alerts)
                if json.loads(row["detail"])["event"] in event_ids
            ],
            "start": start,
            "end": end,
            "mode": mode,
        }

    def prune(self):
        with self.session() as db:
            timestamp = self.clock()
            db.execute(
                "DELETE FROM events WHERE mode='live' AND ms<?",
                (timestamp - self.retention,),
            )
            db.execute("DELETE FROM suppressions WHERE until<=?", (timestamp,))
            self._expire(db)

    def dismiss(self, alert, actor, reason, suppress_seconds):
        with self.session() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT mode,scope,ms FROM alerts WHERE id=?", (alert,)
            ).fetchone()
            if row is None:
                raise LookupError("Alert unavailable")
            db.execute(
                "UPDATE alerts SET dismissed=?,dismissed_by=? WHERE id=?",
                (reason, actor, alert),
            )
            if suppress_seconds:
                until = (
                    row["ms"] if row["mode"] == "demo" else self.clock()
                ) + suppress_seconds * 1000
                db.execute(
                    "INSERT OR REPLACE INTO suppressions VALUES (?, ?, ?, ?, ?)",
                    (row["mode"], row["scope"], until, reason, actor),
                )

    def bookmarks(self, actor):
        with self.session() as db:
            return [
                dict(row)
                for row in db.execute(
                    "SELECT id,mode,start,end,entity FROM bookmarks WHERE actor=? ORDER BY rowid DESC LIMIT 100",
                    (actor,),
                )
            ]

    def bookmark(self, actor, mode, start, end, entity):
        if (
            mode not in ("demo", "live")
            or not 0 <= start <= end
            or end - start > MAX_WINDOW
        ):
            raise ValueError("Invalid bookmark window")
        marker = "bm-" + identity(actor, mode, start, end, entity)
        with self.session() as db:
            db.execute(
                "INSERT OR IGNORE INTO bookmarks VALUES (?, ?, ?, ?, ?, ?)",
                (marker, actor, mode, start, end, entity),
            )
        return marker

    def _log(self, db, actor, rule, action, reason, outcome, request):
        db.execute(
            "INSERT INTO audit(ms,actor,rule,action,target,reason,outcome,request) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                self.clock(),
                actor,
                rule["id"],
                action,
                rule["target"],
                reason,
                outcome,
                request,
            ),
        )

    def preview(self, alert_id, actor, duration, range_start, range_end, mode):
        if not 5 <= duration <= 3600:
            raise ValueError("Expiry must be 5–3600 seconds")
        with self.session() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT events.data,alerts.detail FROM alerts JOIN events ON events.id=alerts.event
                WHERE alerts.id=? AND alerts.dismissed IS NULL AND alerts.mode=? AND alerts.ms BETWEEN ? AND ?""",
                (alert_id, mode, range_start, range_end),
            ).fetchone()
            if row is None:
                raise LookupError("Active evidence is outside this time window")
            event, alert = json.loads(row["data"]), json.loads(row["detail"])
            address = ipaddress.ip_address(event["remote"])
            if (
                not event["local"]
                or address.is_loopback
                or address.is_multicast
                or address.is_unspecified
                or address.is_link_local
            ):
                raise ValueError(
                    "This alert does not identify a valid remote containment target"
                )
            existing = db.execute(
                """SELECT rules.* FROM rules JOIN audit ON audit.rule=rules.id
                WHERE rules.event=? AND rules.duration=? AND rules.state='draft'
                AND audit.action='preview' AND audit.actor=?""",
                (event["id"], duration, actor),
            ).fetchone()
            if existing:
                return self._rule(existing)
            rule_id = "rule-" + uuid.uuid4().hex
            proposal = {
                "adapter": "simulation",
                "type": "deny-outbound-ip",
                "reason": alert["title"],
                "expected_impact": "Would deny new outbound traffic to this IP if a matching host rule existed.",
                "rollback": "Remove this simulated rule. Other rules are unaffected.",
                "evidence": {"id": event["id"], "utc": event["utc"]},
            }
            db.execute(
                "INSERT INTO rules VALUES (?, ?, ?, ?, ?, 'draft', ?, ?, NULL)",
                (
                    rule_id,
                    event["id"],
                    event["flow"],
                    event["mode"],
                    str(address),
                    json.dumps(proposal),
                    duration,
                ),
            )
            rule = db.execute("SELECT * FROM rules WHERE id=?", (rule_id,)).fetchone()
            self._log(db, actor, rule, "preview", proposal["reason"], "draft", rule_id)
            return self._rule(rule)

    def _rule(self, row):
        return {**dict(row), "proposal": json.loads(row["proposal"])}

    def _expire(self, db):
        for row in db.execute(
            "SELECT * FROM rules WHERE state='active' AND expires<=?", (self.clock(),)
        ).fetchall():
            if db.execute(
                "UPDATE rules SET state='expired' WHERE id=? AND state='active'",
                (row["id"],),
            ).rowcount:
                self._log(
                    db,
                    "system",
                    row,
                    "expire",
                    "Approved interval elapsed",
                    "expired",
                    row["id"],
                )

    def rules(self, mode):
        with self.session() as db:
            self._expire(db)
            rules = db.execute(
                "SELECT * FROM rules WHERE mode=? ORDER BY rowid DESC LIMIT 100",
                (mode,),
            ).fetchall()
            audit = db.execute(
                """SELECT audit.* FROM audit JOIN rules ON rules.id=audit.rule
                WHERE rules.mode=? ORDER BY sequence DESC LIMIT 100""",
                (mode,),
            ).fetchall()
        return {
            "rules": [self._rule(row) for row in rules],
            "audit": [{**dict(row), "utc": utc(row["ms"])} for row in audit],
        }

    def transition(self, rule_id, action, actor, reason, request, confirm):
        if confirm is not True:
            raise ValueError("Explicit confirmation is required")
        states = {"apply": ("draft", "active"), "rollback": ("active", "rolled_back")}
        if action not in states:
            raise ValueError("Unknown transition")
        before, after = states[action]
        with self.session() as db:
            db.execute("BEGIN IMMEDIATE")
            self._expire(db)
            row = db.execute("SELECT * FROM rules WHERE id=?", (rule_id,)).fetchone()
            if row is None:
                raise LookupError("Rule unavailable")
            previous = db.execute(
                "SELECT rule, reason, outcome FROM audit WHERE actor=? AND action=? AND request=?",
                (actor, action, request),
            ).fetchone()
            if previous:
                if previous["rule"] != rule_id or previous["reason"] != reason:
                    raise ConflictError("Request ID already used with different inputs")
                if previous["outcome"].startswith("rejected:"):
                    raise ConflictError(previous["outcome"])
                return self._rule(row)
            if row["state"] != before:
                self._log(
                    db, actor, row, action, reason, "rejected: " + row["state"], request
                )
                failed = row["state"]
            elif (
                action == "apply"
                and db.execute(
                    "SELECT 1 FROM rules WHERE mode=? AND target=? AND state='active'",
                    (row["mode"], row["target"]),
                ).fetchone()
            ):
                failed = "another rule is active for this target"
                self._log(
                    db, actor, row, action, reason, "rejected: " + failed, request
                )
            else:
                expiry = (
                    self.clock() + row["duration"] * 1000
                    if action == "apply"
                    else row["expires"]
                )
                db.execute(
                    "UPDATE rules SET state=?,expires=? WHERE id=?",
                    (after, expiry, rule_id),
                )
                self._log(db, actor, row, action, reason, after, request)
                return self._rule(
                    db.execute("SELECT * FROM rules WHERE id=?", (rule_id,)).fetchone()
                )
        raise ConflictError(f"Cannot {action} a rule in state {failed}")
