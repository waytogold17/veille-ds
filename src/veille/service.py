"""Application service: the single entry point used by the UI, the CLI and the agents.

Every state change follows the same path, in one local transaction:
    1. update the record in the local store,
    2. append a hash-chained audit entry (who, when, before/after),
    3. enqueue the Notion change in the outbox.
Then, when Notion is reachable, the outbox is flushed (PATCH /v1/pages/{id}).
The UI always shows whether a change is synced, pending, failed or in conflict.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import date
from typing import Any

from veille.config import Settings
from veille.fixtures import load_fixtures
from veille.notion.client import NotionClient, NotionError
from veille.notion.registry import BaseRef, RegistryError, resolve
from veille.notion.schema import BASES_BY_KEY, RELATIONS
from veille.notion.sync import SyncReport, pull, push, resolve_conflict
from veille.store import (
    OUTBOX_CONFLICT,
    OUTBOX_DONE,
    OUTBOX_FAILED,
    OUTBOX_PENDING,
    Record,
    Store,
)

log = logging.getLogger(__name__)

VALIDER, CORRIGER, REJETER = "valider", "corriger", "rejeter"
STATUS_BY_ACTION = {VALIDER: "Validée", CORRIGER: "Corrigée", REJETER: "Rejetée"}
DECISION_FIELDS = (
    "Libellé",
    "Statut validation",
    "Commentaire relecteur",
    "Décidé par",
    "Décidé le",
)
LOT_FIELDS = ("Avancement", "Statut")
_A_SIDE = {(r.a, r.b) for r in RELATIONS}


class DecisionError(ValueError):
    """Business rule violation (missing comment, empty label, unknown record...)."""


@dataclass
class ActionResult:
    key: str
    status: str
    local_saved: bool
    sync: str  # done | pending | failed | conflict | offline
    message: str
    audit_seq: int


class Veille:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        store: Store | None = None,
        client: NotionClient | None = None,
    ) -> None:
        self.settings = settings or Settings.load()
        self.store = store or Store(self.settings.state_dir / "veille.db", audit_key=self.settings.audit_key)
        self._client = client
        self._refs: dict[str, BaseRef] | None = None
        self.last_error: str | None = None

    # -- connectivity -------------------------------------------------------

    @property
    def online(self) -> bool:
        if self._client is not None:
            return bool(self.settings.notion_parent_page_id)
        return self.settings.notion_enabled and bool(self.settings.notion_parent_page_id)

    @property
    def client(self) -> NotionClient:
        if self._client is None:
            self._client = NotionClient(self.settings.notion_token or "")
        return self._client

    def refs(self) -> dict[str, BaseRef]:
        if self._refs is None:
            self._refs = resolve(self.client, self.settings.notion_parent_page_id or "", self.settings.state_dir)
        return self._refs

    def bootstrap(self) -> str:
        """Fill an empty store: from Notion when online, else from the demo fixtures."""
        if not self.store.is_empty():
            return "existing"
        if self.online:
            try:
                self.pull()
                if not self.store.is_empty():
                    return "notion"
            except (NotionError, RegistryError) as exc:
                self.last_error = str(exc)
                log.warning("Notion bootstrap failed, using fixtures: %s", exc)
        self.store.load_fixtures(load_fixtures(self.settings.fixtures_path))
        return "fixtures"

    # -- sync ---------------------------------------------------------------

    def pull(self) -> SyncReport:
        return pull(self.store, self.client, self.refs())

    def push(self, only_ids: set[int] | None = None) -> SyncReport:
        if not self.online:
            return SyncReport(deferred=len(self.store.outbox(OUTBOX_PENDING)))
        try:
            report = push(self.store, self.client, self.refs(), only_ids=only_ids)
            if report.pushed:
                self.anchor()
            return report
        except (NotionError, RegistryError) as exc:
            self.last_error = str(exc)
            report = SyncReport(deferred=len(self.store.outbox(OUTBOX_PENDING)))
            report.errors.append(str(exc))
            return report

    def anchor(self) -> int | None:
        """Copy the head of the audit chain to Notion (best effort, never blocks a sync)."""
        from veille.audit_anchor import anchor_audit

        try:
            return anchor_audit(self)
        except NotionError as exc:
            self.last_error = f"ancrage du journal impossible : {exc}"
            return None

    def retry_failed(self) -> int:
        failed = self.store.outbox(OUTBOX_FAILED)
        with self.store.tx() as conn:
            for item in failed:
                self.store.update_outbox(conn, item.id, status=OUTBOX_PENDING, error=item.last_error)
        return len(failed)

    def resolve(self, outbox_id: int, keep: str, actor: str) -> str:
        return resolve_conflict(self.store, self.client, self.refs(), outbox_id, keep=keep, actor=actor)

    def _flush(self, outbox_id: int) -> str:
        if not self.online:
            return "offline"
        self.push(only_ids={outbox_id})
        item = self.store.outbox_item(outbox_id)
        return item.status if item else OUTBOX_FAILED

    # -- human decisions ----------------------------------------------------

    def decide(
        self,
        key: str,
        action: str,
        *,
        actor: str,
        comment: str | None = None,
        new_label: str | None = None,
        sync: bool = True,
        auth: str = "none",
    ) -> ActionResult:
        actor = (actor or "").strip()
        comment = (comment or "").strip()
        new_label = (new_label or "").strip()
        if not actor:
            raise DecisionError("Le nom du relecteur est obligatoire (traçabilité).")
        if action not in STATUS_BY_ACTION:
            raise DecisionError(f"Action inconnue : {action}")
        rec = self.store.get("exigences", key)
        if rec is None:
            raise DecisionError(f"Exigence introuvable : {key}")
        current_label = str(rec.props.get("Libellé") or "")
        if action == CORRIGER:
            if not new_label:
                raise DecisionError("Corriger exige un nouveau libellé.")
            if new_label == current_label:
                raise DecisionError("Le nouveau libellé est identique à l'actuel.")
        if action == REJETER and not comment:
            raise DecisionError("Rejeter exige un commentaire.")

        before = {f: rec.props.get(f) for f in DECISION_FIELDS}
        changes: dict[str, Any] = {
            "Statut validation": STATUS_BY_ACTION[action],
            "Décidé par": actor,
            "Décidé le": date.today().isoformat(),
        }
        if comment or action == REJETER:
            changes["Commentaire relecteur"] = comment
        if action == CORRIGER:
            changes["Libellé"] = new_label
        # Conflict base: what Notion had when we last synced (or local value offline).
        seen = rec.remote_props if rec.remote_props is not None else rec.props
        base_values = {f: seen.get(f) for f in changes}

        with self.store.tx() as conn:
            rec.props.update(changes)
            self.store.save(rec, conn)
            entry = self.store.append_audit(
                conn,
                actor=actor,
                action=f"decision:{action}",
                base="exigences",
                key=key,
                before=before,
                after={f: rec.props.get(f) for f in DECISION_FIELDS},
                meta={"proposed_by": rec.props.get("Proposé par"), "auth": auth},
            )
            outbox_id = self.store.enqueue(
                conn,
                base="exigences",
                key=key,
                op="update",
                payload={"props": changes},
                base_values=base_values,
            )
        sync_status = self._flush(outbox_id) if sync else "pending"
        return ActionResult(
            key=key,
            status=STATUS_BY_ACTION[action],
            local_saved=True,
            sync=sync_status,
            message=_sync_message(sync_status),
            audit_seq=entry.seq,
        )

    def update_lot(
        self,
        key: str,
        *,
        actor: str,
        avancement: float | None = None,
        statut: str | None = None,
        sync: bool = True,
        auth: str = "none",
    ) -> ActionResult:
        actor = (actor or "").strip()
        if not actor:
            raise DecisionError("Le nom de l'auteur est obligatoire (traçabilité).")
        rec = self.store.get("lots", key)
        if rec is None:
            raise DecisionError(f"Lot introuvable : {key}")
        changes: dict[str, Any] = {}
        if avancement is not None:
            if not 0 <= avancement <= 1:
                raise DecisionError("L'avancement doit être compris entre 0 et 100 %.")
            changes["Avancement"] = round(float(avancement), 4)
        if statut:
            changes["Statut"] = statut
        if not changes:
            raise DecisionError("Aucune modification.")
        seen = rec.remote_props if rec.remote_props is not None else rec.props
        with self.store.tx() as conn:
            before = {f: rec.props.get(f) for f in LOT_FIELDS}
            rec.props.update(changes)
            self.store.save(rec, conn)
            entry = self.store.append_audit(
                conn,
                actor=actor,
                action="lot:update",
                base="lots",
                key=key,
                before=before,
                after={f: rec.props.get(f) for f in LOT_FIELDS},
                meta={"auth": auth},
            )
            outbox_id = self.store.enqueue(
                conn,
                base="lots",
                key=key,
                op="update",
                payload={"props": changes},
                base_values={f: seen.get(f) for f in changes},
            )
        sync_status = self._flush(outbox_id) if sync else "pending"
        return ActionResult(
            key,
            str(rec.props.get("Statut")),
            True,
            sync_status,
            _sync_message(sync_status),
            entry.seq,
        )

    # -- agent writes -------------------------------------------------------

    def create_record(
        self,
        base: str,
        key: str,
        props: dict[str, Any],
        *,
        actor: str,
        rels: dict[str, list[str]] | None = None,
        meta: dict[str, Any] | None = None,
        conn: Any = None,
    ) -> Record:
        """Create a record (no-op if the key exists). Must be called inside store.tx()."""
        if conn is None:
            raise ValueError("create_record must run inside a store transaction")
        if base not in BASES_BY_KEY:
            raise ValueError(base)
        existing = self.store.get(base, key)
        if existing:
            return existing
        rec = Record(base=base, key=key, props=dict(props), rels=dict(rels or {}))
        self.store.save(rec, conn)
        self.store.append_audit(conn, actor=actor, action="create", base=base, key=key, after=props, meta=meta)
        self.store.enqueue(conn, base=base, key=key, op="create", payload={"props": props, "rels": rec.rels})
        return rec

    def link(self, a_base: str, a_key: str, b_base: str, b_key: str, *, actor: str, conn: Any) -> None:
        """Add a relation and queue the a-side relation update. Inside store.tx()."""
        rec = self.store.link(a_base, a_key, b_base, b_key)
        self.store.save(rec, conn)
        target = b_base if rec.base == a_base else a_base
        self.store.enqueue(
            conn,
            base=rec.base,
            key=rec.key,
            op="update",
            payload={"props": {}, "rels": {target: rec.rels[target]}},
        )
        self.store.append_audit(
            conn,
            actor=actor,
            action="link",
            base=rec.base,
            key=rec.key,
            meta={"target": target, "keys": rec.rels[target]},
        )

    # -- read models --------------------------------------------------------

    def status(self) -> dict[str, Any]:
        check = self.store.check_audit()
        ok, broken, checked = check.ok, check.broken_at, check.checked
        return {
            "mode": "Notion" if self.online else "hors-ligne",
            "records": self.store.count(),
            "pending": len(self.store.outbox(OUTBOX_PENDING)),
            "failed": len(self.store.outbox(OUTBOX_FAILED)),
            "conflicts": len(self.store.outbox(OUTBOX_CONFLICT)),
            "done": len(self.store.outbox(OUTBOX_DONE)),
            "audit_ok": ok,
            "audit_broken_at": broken,
            "audit_entries": checked,
            "audit_reason": check.reason,
            "audit_keyed": self.store.audit_keyed,
            "last_anchor_seq": self.store.get_meta("last_anchor_seq"),
            "last_error": self.last_error,
        }


def _sync_message(status: str) -> str:
    return {
        OUTBOX_DONE: "Enregistré en local et synchronisé dans Notion.",
        OUTBOX_PENDING: "Enregistré en local, synchronisation Notion en attente (nouvel essai auto).",
        OUTBOX_FAILED: "Enregistré en local, Notion a refusé la modification (voir la file).",
        OUTBOX_CONFLICT: "Enregistré en local, conflit : la page a été modifiée dans Notion.",
        "offline": "Enregistré en local (mode hors-ligne), sera poussé vers Notion à la reconnexion.",
    }.get(status, status)
