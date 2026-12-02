"""Local persistence: SQLite store, hash-chained audit log and sync outbox.

Why SQLite: every decision is written in one ACID transaction (record +
audit entry + outbox entry), so an interrupted run can never leave a
half-saved decision or a corrupted JSON file.

Records mirror the six Notion bases. Property values are plain Python
values keyed by the Notion property names, exactly like fixtures/demo.json.
Relations are stored on the "a" side of each pair (see schema.RELATIONS) as
lists of record keys (the "ID externe").
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from veille.notion.schema import BASES, BASES_BY_KEY, RELATIONS

GENESIS_HASH = "0" * 64
ALG_SHA256 = "sha256"
ALG_HMAC = "hmac-sha256"
_A_SIDE = {(r.a, r.b) for r in RELATIONS}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS records (
    base TEXT NOT NULL,
    key TEXT NOT NULL,
    page_id TEXT,
    props TEXT NOT NULL,
    rels TEXT NOT NULL DEFAULT '{}',
    remote_props TEXT,
    remote_edited TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (base, key)
);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    base TEXT,
    key TEXT,
    before TEXT,
    after TEXT,
    meta TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    base TEXT NOT NULL,
    key TEXT NOT NULL,
    op TEXT NOT NULL,
    payload TEXT NOT NULL,
    base_values TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""

OUTBOX_PENDING = "pending"
OUTBOX_DONE = "done"
OUTBOX_FAILED = "failed"
OUTBOX_CONFLICT = "conflict"


def utcnow() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _dump(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _load(raw: str | None, default: Any = None) -> Any:
    return default if raw is None else json.loads(raw)


@dataclass
class Record:
    base: str
    key: str
    props: dict[str, Any]
    rels: dict[str, list[str]] = field(default_factory=dict)
    page_id: str | None = None
    remote_props: dict[str, Any] | None = None
    remote_edited: str | None = None
    updated_at: str = ""

    @property
    def title(self) -> str:
        return str(self.props.get(BASES_BY_KEY[self.base].title_prop) or self.key)


@dataclass
class AuditEntry:
    seq: int
    ts: str
    actor: str
    action: str
    base: str | None
    key: str | None
    before: Any
    after: Any
    meta: Any
    prev_hash: str
    hash: str
    alg: str = ALG_SHA256

    def body(self) -> dict[str, Any]:
        body = {
            "seq": self.seq,
            "ts": self.ts,
            "actor": self.actor,
            "action": self.action,
            "base": self.base,
            "key": self.key,
            "before": self.before,
            "after": self.after,
            "meta": self.meta,
            "prev_hash": self.prev_hash,
        }
        # The algorithm is sealed in keyed entries, so it cannot be swapped silently.
        # Plain sha256 entries keep the original body for backward compatibility.
        if self.alg != ALG_SHA256:
            body["alg"] = self.alg
        return body

    def compute_hash(self, key: bytes | None = None) -> str:
        data = _dump(self.body()).encode("utf-8")
        if self.alg == ALG_HMAC:
            if not key:
                raise AuditKeyMissing("AUDIT_KEY is required to verify HMAC entries")
            return hmac.new(key, data, hashlib.sha256).hexdigest()
        return hashlib.sha256(data).hexdigest()


class AuditKeyMissing(RuntimeError):
    pass


@dataclass
class AuditCheck:
    ok: bool
    broken_at: int | None
    checked: int
    reason: str = ""
    keyed: int = 0


@dataclass
class OutboxItem:
    id: int
    base: str
    key: str
    op: str
    payload: dict[str, Any]
    base_values: dict[str, Any]
    status: str
    attempts: int
    next_attempt_at: str | None
    last_error: str | None
    created_at: str
    updated_at: str


class Store:
    def __init__(self, path: Path | str, *, audit_key: str | bytes | None = None) -> None:
        self.path = Path(path)
        # With a key, new audit entries are HMAC-SHA256: someone who can edit the
        # database file cannot recompute a valid chain without the key.
        self._audit_key = audit_key.encode("utf-8") if isinstance(audit_key, str) else audit_key
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        # Streamlit reruns scripts in worker threads: one connection guarded by a lock.
        self._conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None, timeout=30)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.executescript(SCHEMA_SQL)
        columns = {r["name"] for r in self._conn.execute("PRAGMA table_info(audit)").fetchall()}
        if "alg" not in columns:  # migration for stores created before keyed audit
            self._conn.execute(f"ALTER TABLE audit ADD COLUMN alg TEXT NOT NULL DEFAULT '{ALG_SHA256}'")

    @property
    def audit_keyed(self) -> bool:
        return bool(self._audit_key)

    def close(self) -> None:
        self._conn.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """Serialized write transaction: everything inside commits or nothing does."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    # -- meta ---------------------------------------------------------------

    def get_meta(self, k: str, default: str | None = None) -> str | None:
        row = self._conn.execute("SELECT v FROM meta WHERE k = ?", (k,)).fetchone()
        return row["v"] if row else default

    def set_meta(self, k: str, v: str, conn: sqlite3.Connection | None = None) -> None:
        sql = "INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v"
        if conn is not None:
            conn.execute(sql, (k, v))
            return
        with self.tx() as c:
            c.execute(sql, (k, v))

    # -- records ------------------------------------------------------------

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> Record:
        return Record(
            base=row["base"],
            key=row["key"],
            page_id=row["page_id"],
            props=_load(row["props"], {}),
            rels=_load(row["rels"], {}),
            remote_props=_load(row["remote_props"]),
            remote_edited=row["remote_edited"],
            updated_at=row["updated_at"],
        )

    def get(self, base: str, key: str) -> Record | None:
        row = self._conn.execute("SELECT * FROM records WHERE base = ? AND key = ?", (base, key)).fetchone()
        return self._row_to_record(row) if row else None

    def records(self, base: str) -> list[Record]:
        rows = self._conn.execute("SELECT * FROM records WHERE base = ? ORDER BY key", (base,)).fetchall()
        return [self._row_to_record(r) for r in rows]

    def by_page_id(self, page_id: str) -> Record | None:
        row = self._conn.execute("SELECT * FROM records WHERE page_id = ?", (page_id,)).fetchone()
        return self._row_to_record(row) if row else None

    def count(self, base: str | None = None) -> int:
        if base:
            row = self._conn.execute("SELECT COUNT(*) FROM records WHERE base = ?", (base,)).fetchone()
        else:
            row = self._conn.execute("SELECT COUNT(*) FROM records").fetchone()
        return int(row[0])

    def save(self, record: Record, conn: sqlite3.Connection) -> None:
        record.updated_at = utcnow()
        conn.execute(
            """
            INSERT INTO records (base, key, page_id, props, rels, remote_props, remote_edited,
                                 updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(base, key) DO UPDATE SET
                page_id = excluded.page_id, props = excluded.props, rels = excluded.rels,
                remote_props = excluded.remote_props, remote_edited = excluded.remote_edited,
                updated_at = excluded.updated_at
            """,
            (
                record.base,
                record.key,
                record.page_id,
                _dump(record.props),
                _dump(record.rels),
                None if record.remote_props is None else _dump(record.remote_props),
                record.remote_edited,
                record.updated_at,
            ),
        )

    def related(self, base: str, key: str, target: str) -> list[Record]:
        """Records of base `target` linked to (base, key), whichever side stores the link."""
        if (base, target) in _A_SIDE:
            rec = self.get(base, key)
            keys = (rec.rels.get(target) or []) if rec else []
            return [r for k in keys if (r := self.get(target, k))]
        if (target, base) in _A_SIDE:
            return [r for r in self.records(target) if key in (r.rels.get(base) or [])]
        return []

    def link(self, a_base: str, a_key: str, b_base: str, b_key: str) -> Record:
        """Return the a-side record with the link added (caller saves it)."""
        if (a_base, b_base) not in _A_SIDE:
            a_base, a_key, b_base, b_key = b_base, b_key, a_base, a_key
        if (a_base, b_base) not in _A_SIDE:
            raise ValueError(f"No relation between {a_base} and {b_base}")
        rec = self.get(a_base, a_key)
        if rec is None:
            raise KeyError(f"{a_base}/{a_key}")
        keys = rec.rels.setdefault(b_base, [])
        if b_key not in keys:
            keys.append(b_key)
        return rec

    # -- audit --------------------------------------------------------------

    def append_audit(
        self,
        conn: sqlite3.Connection,
        *,
        actor: str,
        action: str,
        base: str | None = None,
        key: str | None = None,
        before: Any = None,
        after: Any = None,
        meta: Any = None,
    ) -> AuditEntry:
        last = conn.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        entry = AuditEntry(
            seq=(last["seq"] + 1) if last else 1,
            ts=utcnow(),
            actor=actor,
            action=action,
            base=base,
            key=key,
            before=before,
            after=after,
            meta=meta,
            prev_hash=last["hash"] if last else GENESIS_HASH,
            hash="",
            alg=ALG_HMAC if self._audit_key else ALG_SHA256,
        )
        entry.hash = entry.compute_hash(self._audit_key)
        conn.execute(
            "INSERT INTO audit (seq, ts, actor, action, base, key, before, after, meta, "
            "prev_hash, hash, alg) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                entry.seq,
                entry.ts,
                actor,
                action,
                base,
                key,
                _dump(before),
                _dump(after),
                _dump(meta),
                entry.prev_hash,
                entry.hash,
                entry.alg,
            ),
        )
        return entry

    def audit_entries(self, limit: int | None = None, key: str | None = None) -> list[AuditEntry]:
        sql = "SELECT * FROM audit"
        args: tuple = ()
        if key:
            sql += " WHERE key = ?"
            args = (key,)
        sql += " ORDER BY seq DESC"
        if limit:
            sql += f" LIMIT {int(limit)}"
        return [
            AuditEntry(
                seq=r["seq"],
                ts=r["ts"],
                actor=r["actor"],
                action=r["action"],
                base=r["base"],
                key=r["key"],
                before=_load(r["before"]),
                after=_load(r["after"]),
                meta=_load(r["meta"]),
                prev_hash=r["prev_hash"],
                hash=r["hash"],
                alg=r["alg"],
            )
            for r in self._conn.execute(sql, args).fetchall()
        ]

    def check_audit(self) -> AuditCheck:
        """Walk the chain and report the first problem, if any."""
        prev = GENESIS_HASH
        keyed = 0
        entries = sorted(self.audit_entries(), key=lambda e: e.seq)
        for expected_seq, entry in enumerate(entries, start=1):
            done = expected_seq - 1
            if entry.seq != expected_seq:
                return AuditCheck(False, entry.seq, done, "entrée manquante ou insérée", keyed)
            if entry.prev_hash != prev:
                return AuditCheck(False, entry.seq, done, "chaînage rompu", keyed)
            if entry.alg == ALG_SHA256 and keyed:
                return AuditCheck(False, entry.seq, done, "entrée non signée après des entrées signées", keyed)
            try:
                expected = entry.compute_hash(self._audit_key)
            except AuditKeyMissing:
                return AuditCheck(False, entry.seq, done, "clé AUDIT_KEY absente : vérification impossible", keyed)
            if not hmac.compare_digest(expected, entry.hash):
                return AuditCheck(False, entry.seq, done, "contenu modifié", keyed)
            keyed += entry.alg == ALG_HMAC
            prev = entry.hash
        return AuditCheck(True, None, len(entries), "", keyed)

    def verify_audit(self) -> tuple[bool, int | None, int]:
        """Compatibility wrapper: (ok, first_broken_seq, entries_checked)."""
        check = self.check_audit()
        return check.ok, check.broken_at, check.checked

    def chain_id(self) -> str:
        """Random identifier of this audit chain, created once per store."""
        value = self.get_meta("chain_id")
        if not value:
            value = uuid.uuid4().hex
            self.set_meta("chain_id", value)
        return value

    def last_audit(self) -> AuditEntry | None:
        entries = self.audit_entries(limit=1)
        return entries[0] if entries else None

    def export_audit_jsonl(self) -> str:
        entries = sorted(self.audit_entries(), key=lambda e: e.seq)
        return "\n".join(_dump({**e.body(), "alg": e.alg, "hash": e.hash}) for e in entries) + "\n"

    # -- outbox -------------------------------------------------------------

    def enqueue(
        self,
        conn: sqlite3.Connection,
        *,
        base: str,
        key: str,
        op: str,
        payload: dict[str, Any],
        base_values: dict[str, Any] | None = None,
    ) -> int:
        now = utcnow()
        cur = conn.execute(
            "INSERT INTO outbox (base, key, op, payload, base_values, status, created_at, "
            "updated_at, next_attempt_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                base,
                key,
                op,
                _dump(payload),
                _dump(base_values or {}),
                OUTBOX_PENDING,
                now,
                now,
                now,
            ),
        )
        return int(cur.lastrowid or 0)

    @staticmethod
    def _row_to_outbox(r: sqlite3.Row) -> OutboxItem:
        return OutboxItem(
            id=r["id"],
            base=r["base"],
            key=r["key"],
            op=r["op"],
            payload=_load(r["payload"], {}),
            base_values=_load(r["base_values"], {}),
            status=r["status"],
            attempts=r["attempts"],
            next_attempt_at=r["next_attempt_at"],
            last_error=r["last_error"],
            created_at=r["created_at"],
            updated_at=r["updated_at"],
        )

    def outbox(self, status: str | None = None, *, due_only: bool = False) -> list[OutboxItem]:
        sql, args = "SELECT * FROM outbox", []
        clauses = []
        if status:
            clauses.append("status = ?")
            args.append(status)
        if due_only:
            clauses.append("(next_attempt_at IS NULL OR next_attempt_at <= ?)")
            args.append(utcnow())
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id"
        return [self._row_to_outbox(r) for r in self._conn.execute(sql, args).fetchall()]

    def outbox_item(self, item_id: int) -> OutboxItem | None:
        r = self._conn.execute("SELECT * FROM outbox WHERE id = ?", (item_id,)).fetchone()
        return self._row_to_outbox(r) if r else None

    def pending_keys(self) -> set[tuple[str, str]]:
        rows = self._conn.execute(
            "SELECT DISTINCT base, key FROM outbox WHERE status IN (?, ?, ?)",
            (OUTBOX_PENDING, OUTBOX_CONFLICT, OUTBOX_FAILED),
        ).fetchall()
        return {(r["base"], r["key"]) for r in rows}

    def update_outbox(
        self,
        conn: sqlite3.Connection,
        item_id: int,
        *,
        status: str,
        error: str | None = None,
        next_attempt_at: str | None = None,
        attempts_delta: int = 0,
        base_values: dict[str, Any] | None = None,
    ) -> None:
        sets = "status = ?, last_error = ?, next_attempt_at = ?, attempts = attempts + ?, "
        sets += "updated_at = ?"
        args: list[Any] = [status, error, next_attempt_at, attempts_delta, utcnow()]
        if base_values is not None:
            sets += ", base_values = ?"
            args.append(_dump(base_values))
        args.append(item_id)
        conn.execute(f"UPDATE outbox SET {sets} WHERE id = ?", args)  # noqa: S608 - fixed columns

    # -- bootstrap ----------------------------------------------------------

    def is_empty(self) -> bool:
        return self.count() == 0

    def load_fixtures(self, data: dict[str, Any], actor: str = "system:fixtures") -> int:
        """Load the demo dataset into an empty store (offline mode bootstrap)."""
        loaded = 0
        with self.tx() as conn:
            for base in BASES:
                for raw in data.get(base.key, []):
                    props = {k: v for k, v in raw.items() if k not in ("id", "rel")}
                    rec = Record(base=base.key, key=raw["id"], props=props, rels=raw.get("rel") or {})
                    self.save(rec, conn)
                    loaded += 1
            self.append_audit(
                conn,
                actor=actor,
                action="bootstrap",
                meta={"records": loaded, "source": "fixtures"},
            )
        return loaded
