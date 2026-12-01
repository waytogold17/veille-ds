"""Two-way synchronisation between the local store and Notion.

pull(): Notion -> store. Records with unsynced local changes keep their
        local values (the outbox will push them), only their page mapping
        and remote snapshot are refreshed.
push(): store outbox -> Notion. Each item is applied with:
        - field-level conflict detection: before overwriting a field we read
          the page and compare it with the value we last saw. If a human
          changed it in Notion meanwhile, the item goes to "conflict" and is
          shown in the UI instead of being silently overwritten.
          (last_edited_time alone is not enough: Notion rounds it to the minute.)
        - retry with exponential backoff on transient errors (429/5xx),
          "failed" status with the Notion message on validation errors.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from veille.notion.client import NotionClient, NotionError, normalize_id
from veille.notion.registry import BaseRef
from veille.notion.schema import (
    BASES,
    BASES_BY_KEY,
    EXTERNAL_ID,
    RELATIONS,
    build_properties,
    decode_page,
    live_types,
)
from veille.store import (
    OUTBOX_CONFLICT,
    OUTBOX_DONE,
    OUTBOX_FAILED,
    OUTBOX_PENDING,
    OutboxItem,
    Record,
    Store,
)

_A_SIDE = {(r.a, r.b) for r in RELATIONS}
MAX_ATTEMPTS = 8


@dataclass
class SyncReport:
    pushed: int = 0
    conflicts: int = 0
    failed: int = 0
    deferred: int = 0
    pulled: int = 0
    errors: list[str] = field(default_factory=list)

    def summary(self) -> str:
        parts = []
        if self.pulled:
            parts.append(f"{self.pulled} lus depuis Notion")
        parts.append(f"{self.pushed} envoyés")
        if self.deferred:
            parts.append(f"{self.deferred} en attente")
        if self.conflicts:
            parts.append(f"{self.conflicts} conflits")
        if self.failed:
            parts.append(f"{self.failed} en échec")
        return ", ".join(parts)


def normalize_value(value: Any) -> Any:
    """Comparable form of a property value (Notion and local shapes differ slightly)."""
    if value in (None, "", []):
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int | float):
        return round(float(value), 6)
    if isinstance(value, list):
        return sorted(str(v) for v in value)
    return str(value).strip()


def _ref_types(client: NotionClient, refs: Mapping[str, BaseRef]) -> dict[str, dict[str, str]]:
    return {k: live_types(client.retrieve_data_source(r.data_source_id)) for k, r in refs.items()}


def pull(store: Store, client: NotionClient, refs: Mapping[str, BaseRef]) -> SyncReport:
    report = SyncReport()
    pages: dict[str, list[dict[str, Any]]] = {}
    key_of_page: dict[str, str] = {}
    for base in BASES:
        rows = [decode_page(p) for p in client.query_data_source(refs[base.key].data_source_id)]
        pages[base.key] = rows
        for row in rows:
            ext = (row.get(EXTERNAL_ID.name) or "").strip()
            key_of_page[normalize_id(row["_id"])] = ext or f"N-{row['_id'][:8]}"

    pending = store.pending_keys()
    with store.tx() as conn:
        for base in BASES:
            own_props = {p.name for p in base.props if p.name != EXTERNAL_ID.name}
            for row in pages[base.key]:
                page_id = normalize_id(row["_id"])
                key = key_of_page[page_id]
                remote = {k: row.get(k) for k in own_props}
                rels: dict[str, list[str]] = {}
                for rel in RELATIONS:
                    if rel.a != base.key:
                        continue
                    ids = row.get(rel.prop_on(base.key)) or []
                    rels[rel.b] = [key_of_page[normalize_id(i)] for i in ids if normalize_id(i) in key_of_page]
                current = store.get(base.key, key)
                if current and (base.key, key) in pending:
                    current.page_id = page_id
                    current.remote_edited = row.get("_last_edited_time")
                    store.save(current, conn)
                    continue
                store.save(
                    Record(
                        base=base.key,
                        key=key,
                        page_id=page_id,
                        props=remote,
                        rels=rels,
                        remote_props=dict(remote),
                        remote_edited=row.get("_last_edited_time"),
                    ),
                    conn,
                )
                report.pulled += 1
        store.append_audit(conn, actor="system:sync", action="pull", meta={"records": report.pulled})
        store.set_meta("last_pull", datetime.now(UTC).isoformat(), conn)
    return report


def _backoff(attempts: int) -> str:
    delay = min(5 * (2**attempts), 3600)
    return (datetime.now(UTC) + timedelta(seconds=delay)).replace(microsecond=0).isoformat()


def _relation_values(store: Store, base: str, rels: Mapping[str, list[str]]) -> tuple[dict[str, list[str]], list[str]]:
    """Map relation keys to page ids. Returns (values by property name, missing keys)."""
    values: dict[str, list[str]] = {}
    missing: list[str] = []
    for target, keys in rels.items():
        if (base, target) not in _A_SIDE:
            continue
        prop = BASES_BY_KEY[target].title
        ids = []
        for k in keys:
            rec = store.get(target, k)
            if rec and rec.page_id:
                ids.append(rec.page_id)
            else:
                missing.append(f"{target}/{k}")
        values[prop] = ids
    return values, missing


def _detect_conflicts(item: OutboxItem, remote: Mapping[str, Any]) -> list[str]:
    conflicts = []
    for name, new in item.payload.get("props", {}).items():
        if name not in item.base_values:
            continue
        seen = normalize_value(item.base_values[name])
        now = normalize_value(remote.get(name))
        if now != seen and now != normalize_value(new):
            conflicts.append(f"{name}: Notion={remote.get(name)!r}, attendu={item.base_values[name]!r}")
    return conflicts


def push_item(
    store: Store,
    client: NotionClient,
    refs: Mapping[str, BaseRef],
    types: Mapping[str, Mapping[str, str]],
    item: OutboxItem,
    *,
    force: bool = False,
) -> str:
    """Apply one outbox item. Returns the resulting status."""
    rec = store.get(item.base, item.key)
    if rec is None:
        with store.tx() as conn:
            store.update_outbox(conn, item.id, status=OUTBOX_FAILED, error="record deleted locally")
        return OUTBOX_FAILED

    props = dict(item.payload.get("props", {}))
    rel_values, missing = _relation_values(store, item.base, item.payload.get("rels", {}))
    if missing:
        # A linked record is not in Notion yet (its own create is queued): retry later.
        with store.tx() as conn:
            store.update_outbox(
                conn,
                item.id,
                status=OUTBOX_PENDING,
                error=f"waiting for {', '.join(missing)}",
                next_attempt_at=_backoff(0),
            )
        return OUTBOX_PENDING

    try:
        if item.op == "create" or not rec.page_id:
            props[EXTERNAL_ID.name] = rec.key
            body = build_properties(types[item.base], {**props, **rel_values})
            page = client.create_page(refs[item.base].data_source_id, body)
        else:
            if not force and item.base_values:
                remote = decode_page(client.retrieve_page(rec.page_id))
                conflicts = _detect_conflicts(item, remote)
                if conflicts:
                    with store.tx() as conn:
                        store.update_outbox(conn, item.id, status=OUTBOX_CONFLICT, error="; ".join(conflicts))
                        store.append_audit(
                            conn,
                            actor="system:sync",
                            action="sync_conflict",
                            base=item.base,
                            key=item.key,
                            meta={"outbox_id": item.id, "fields": conflicts},
                        )
                    return OUTBOX_CONFLICT
            body = build_properties(types[item.base], {**props, **rel_values})
            page = client.update_page(rec.page_id, body)
    except NotionError as exc:
        with store.tx() as conn:
            if exc.retryable and item.attempts + 1 < MAX_ATTEMPTS:
                store.update_outbox(
                    conn,
                    item.id,
                    status=OUTBOX_PENDING,
                    error=str(exc),
                    next_attempt_at=_backoff(item.attempts + 1),
                    attempts_delta=1,
                )
                return OUTBOX_PENDING
            store.update_outbox(conn, item.id, status=OUTBOX_FAILED, error=str(exc), attempts_delta=1)
        return OUTBOX_FAILED
    except (KeyError, ValueError) as exc:
        # Local schema ahead of Notion (e.g. a new property): never crash the sync loop.
        with store.tx() as conn:
            store.update_outbox(
                conn,
                item.id,
                status=OUTBOX_FAILED,
                error=f"{exc} - relancer scripts/setup_notion.py pour mettre le schéma Notion à jour",
                attempts_delta=1,
            )
        return OUTBOX_FAILED

    with store.tx() as conn:
        fresh = store.get(item.base, item.key) or rec
        fresh.page_id = normalize_id(page["id"])
        fresh.remote_edited = page.get("last_edited_time")
        fresh.remote_props = {**(fresh.remote_props or {}), **props}
        fresh.remote_props.pop(EXTERNAL_ID.name, None)
        store.save(fresh, conn)
        store.update_outbox(conn, item.id, status=OUTBOX_DONE, attempts_delta=1)
    return OUTBOX_DONE


def push(
    store: Store,
    client: NotionClient,
    refs: Mapping[str, BaseRef],
    *,
    only_ids: set[int] | None = None,
) -> SyncReport:
    report = SyncReport()
    items = [i for i in store.outbox(OUTBOX_PENDING, due_only=True)]
    if only_ids is not None:
        items = [i for i in items if i.id in only_ids]
    if not items:
        return report
    types = _ref_types(client, refs)
    order = {b.key: n for n, b in enumerate(BASES)}
    # Creates first (in base order) so relations can resolve their page ids.
    items.sort(key=lambda i: (i.op != "create", order.get(i.base, 99), i.id))
    for item in items:
        status = push_item(store, client, refs, types, item)
        if status == OUTBOX_DONE:
            report.pushed += 1
        elif status == OUTBOX_CONFLICT:
            report.conflicts += 1
        elif status == OUTBOX_FAILED:
            report.failed += 1
        else:
            report.deferred += 1
    return report


def resolve_conflict(
    store: Store,
    client: NotionClient,
    refs: Mapping[str, BaseRef],
    item_id: int,
    *,
    keep: str,
    actor: str,
) -> str:
    """keep='local' overwrites Notion; keep='notion' discards the local change."""
    item = store.outbox_item(item_id)
    if item is None or item.status != OUTBOX_CONFLICT:
        raise ValueError("No conflict to resolve for this item")
    rec = store.get(item.base, item.key)
    if keep == "local":
        status = push_item(store, client, refs, _ref_types(client, refs), item, force=True)
    elif keep == "notion":
        remote = decode_page(client.retrieve_page(rec.page_id)) if rec and rec.page_id else {}
        with store.tx() as conn:
            if rec:
                for name in item.payload.get("props", {}):
                    if name in remote:
                        rec.props[name] = remote[name]
                rec.remote_props = {
                    **(rec.remote_props or {}),
                    **{k: remote.get(k) for k in item.payload.get("props", {}) if k in remote},
                }
                store.save(rec, conn)
            store.update_outbox(conn, item.id, status=OUTBOX_DONE, error="resolved: kept Notion")
        status = OUTBOX_DONE
    else:
        raise ValueError("keep must be 'local' or 'notion'")
    with store.tx() as conn:
        store.append_audit(
            conn,
            actor=actor,
            action="conflict_resolved",
            base=item.base,
            key=item.key,
            meta={"outbox_id": item.id, "kept": keep, "result": status},
        )
    return status
