"""Authenticated baseline versions and append-only scan snapshots."""
import hashlib
import hmac
import json
import os
import secrets
import shutil
import socket
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock

from .engine import DEFAULT_POLICY, collect, compare

BASE = Path(__file__).resolve().parent.parent
SAMPLE = BASE / "examples" / "config"
SSH = Path("ssh/sshd_config")


class AuditError(Exception):
    pass


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def private_key(path):
    if not path.exists():
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as f:
            f.write(secrets.token_bytes(32))
    key = path.read_bytes()
    if len(key) != 32:
        raise AuditError("Invalid baseline key.")
    return key


class Audit:
    def __init__(self, home, config=None):
        self.home = Path(os.path.abspath(home))
        self.demo = config is None
        self.host = socket.gethostname()
        self.lock = RLock()
        self.policy = DEFAULT_POLICY.copy()
        self.interval = 300
        if self.demo:
            self.roots = [self.home / "samples"]
        else:
            config = Path(config).absolute()
            settings = json.loads(config.read_text(encoding="utf-8-sig"))
            if not isinstance(settings, dict) or set(settings) - {"paths", "key_only", "inbound_tcp", "interval_seconds"}:
                raise AuditError("Unknown configuration field.")
            paths = settings.get("paths")
            if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() for p in paths):
                raise AuditError("Provide an array of file or directory paths.")
            self.roots = [Path(os.path.abspath(config.parent / p)) for p in paths]
            for root in self.roots:
                if (self.home.resolve().is_relative_to(root.resolve())
                        or root.resolve().is_relative_to(self.home.resolve())):
                    raise AuditError("Keep the audit state outside monitored paths.")
            self.interval = settings.get("interval_seconds", 300)
            for k in self.policy:
                self.policy[k] = settings.get(k, self.policy[k])
        ports = self.policy["inbound_tcp"]
        if (not isinstance(ports, list) or any(type(p) != int or not 1 <= p <= 65535 for p in ports)
                or type(self.policy["key_only"]) is not bool or type(self.interval) is not int
                or (self.interval != 0 and self.interval < 10)):
            raise AuditError("Invalid ports, key_only or interval (0 or at least 10 seconds).")
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.db = self.home / "audit.sqlite3"
        key_path = self.home / "baseline.key"
        if self.db.exists() and not key_path.exists():
            raise AuditError("Baseline key missing. Recover the original key.")
        self.key = private_key(key_path)
        with self.connect() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS baselines(
                version INTEGER PRIMARY KEY, document TEXT NOT NULL, mac TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS scans(
                id INTEGER PRIMARY KEY, time TEXT, version INTEGER, source TEXT,
                status TEXT, files TEXT, total INTEGER, affected INTEGER, count INTEGER,
                host TEXT);
            CREATE TABLE IF NOT EXISTS findings(
                id INTEGER PRIMARY KEY, scan INTEGER, detail TEXT, reviewed INTEGER DEFAULT 0);
            CREATE INDEX IF NOT EXISTS scan_idx ON findings(scan);
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, time TEXT, event TEXT);
            """)
            first = not self.latest(c)
        if self.demo and first:
            if self.roots[0].exists():
                raise AuditError("Existing demo samples have no baseline. Use a fresh state directory.")
            from .gate import check
            if check(SAMPLE, BASE / "approved.json"):
                raise AuditError("Bundled sample verification failed.")
            shutil.copytree(SAMPLE, self.roots[0])
            self.approve(self.preview()["digest"], "Initial demo")
            self.scan("Initial demo")
            self.simulate(True)

    @contextmanager
    def connect(self):
        with self.lock:
            conn = sqlite3.connect(self.db, timeout=15)
            conn.row_factory = sqlite3.Row
            try:
                with conn:
                    yield conn
            finally:
                conn.close()

    def event(self, c, message):
        c.execute("INSERT INTO events(time,event) VALUES(?,?)", (now(), message))

    def latest(self, c):
        row = c.execute("SELECT * FROM baselines ORDER BY version DESC LIMIT 1").fetchone()
        if not row:
            return None
        tag = hmac.digest(self.key, row["document"].encode(), "sha256").hex()
        if not hmac.compare_digest(tag, row["mac"]):
            raise AuditError("Baseline authentication failed. Recover a trusted backup.")
        doc = json.loads(row["document"])
        if row["version"] != doc["version"]:
            raise AuditError("Baseline version mismatch.")
        return doc

    def scope(self):
        return dict(host=self.host, roots=[p.as_posix() for p in self.roots], policy=self.policy)

    def preview(self):
        with self.connect() as c:
            previous = self.latest(c)
            files, errors, issues = collect(self.roots, self.policy)
            if errors or issues or not files:
                raise AuditError("Approval blocked. Check empty paths, read errors and policies. "
                                 + encode([errors, issues])[:1500])
            doc = dict(scope=self.scope(), version=previous["version"] + 1 if previous else 1, files=files)
            return dict(**doc, digest=hashlib.sha256(encode(doc).encode()).hexdigest())

    def approve(self, digest, source):
        with self.lock:
            doc = self.preview()
            if not hmac.compare_digest(doc.pop("digest"), digest):
                raise AuditError("Snapshot changed. Review the new preview first.")
            doc.update(time=now(), source=source)
            message = encode(doc)
            tag = hmac.digest(self.key, message.encode(), "sha256").hex()
            with self.connect() as c:
                c.execute("INSERT INTO baselines VALUES(?,?,?)", (doc["version"], message, tag))
                self.event(c, f"{source} approved baseline v{doc['version']}")
            return doc["version"]

    def scan(self, source="Manual"):
        with self.connect() as c:
            base = self.latest(c)
            if not base or base["scope"] != self.scope():
                raise AuditError("Approve a baseline for this host, path list and policy before scanning.")
            files, errors, alerts = collect(self.roots, self.policy)
            rows = compare(base["files"], files, errors, alerts)
            affected = len({r["path"] for r in rows})
            status = "Incomplete" if any(r["kind"] == "Unavailable" for r in rows) else (
                "Review" if rows else "Clean")
            scan_id = c.execute("INSERT INTO scans VALUES(NULL,?,?,?,?,?,?,?,?,?)",
                                (now(), base["version"], source, status, encode(files),
                                 len(files), affected, len(rows), self.host)).lastrowid
            c.executemany("INSERT INTO findings(scan,detail) VALUES(?,?)",
                          [(scan_id, encode(r)) for r in rows])
            self.event(c, f"{source} scan #{scan_id} · {status} · {len(rows)} findings")
            return self.report(scan_id, c)

    def report(self, scan_id, conn=None):
        if conn is None:
            with self.connect() as c:
                return self.report(scan_id, c)
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not row:
            raise AuditError("Unknown scan.")
        report = dict(row)
        report["files"] = json.loads(report["files"])
        report["findings"] = [dict(json.loads(r["detail"]), id=r["id"], reviewed=bool(r["reviewed"]))
                              for r in conn.execute("SELECT * FROM findings WHERE scan=? ORDER BY id", (scan_id,))]
        return report

    def review(self, item):
        with self.connect() as c:
            if not c.execute("UPDATE findings SET reviewed=1 WHERE id=? AND reviewed=0", (item,)).rowcount:
                raise AuditError("Finding is unknown or already reviewed.")
            self.event(c, f"Reviewed finding SA-{item:04d}")

    def summary(self):
        with self.connect() as c:
            base = self.latest(c)
            history = [dict(r) for r in c.execute(
                "SELECT id,time,version,source,status,total,affected,count FROM scans ORDER BY id DESC LIMIT 100")]
            events = [dict(r) for r in c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 100")]
            return dict(demo=self.demo, interval=self.interval, scope=self.scope(), history=history,
                        baseline=base, events=events, matches=bool(base and base["scope"] == self.scope()),
                        latest=self.report(history[0]["id"], c) if history else None)

    def simulate(self, enabled):
        if not self.demo:
            raise AuditError("Only demo files can be changed.")
        with self.lock:
            path = self.roots[0] / SSH
            good = (SAMPLE / SSH).read_bytes()
            altered = good.replace(b"PermitRootLogin no", b"PermitRootLogin yes")
            with self.connect() as c:
                approved = self.latest(c)["files"][path.as_posix()]["sha256"]
            if (hashlib.sha256(good).hexdigest() != approved or path.resolve() != path
                    or path.stat().st_nlink != 1 or path.read_bytes() not in (good, altered)):
                raise AuditError("Sample changed externally. Refusing to overwrite it.")
            path.write_bytes(altered if enabled else good)
            return self.scan("Demo change" if enabled else "Demo restore")
