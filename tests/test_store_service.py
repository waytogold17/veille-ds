"""Store, audit chain, outbox and the human decision workflow (offline and online)."""

from __future__ import annotations

import sqlite3

import pytest

from veille.config import DEFAULT_FIXTURES, Settings
from veille.fixtures import load_fixtures
from veille.notion.schema import decode_page
from veille.notion.setup import ensure_bases, ensure_relations, seed
from veille.service import CORRIGER, REJETER, VALIDER, DecisionError, Veille
from veille.store import OUTBOX_CONFLICT, OUTBOX_DONE, OUTBOX_PENDING, Store


@pytest.fixture
def offline(tmp_path) -> Veille:
    settings = Settings(offline=True, state_dir=tmp_path)
    v = Veille(settings)
    assert v.bootstrap() == "fixtures"
    return v


@pytest.fixture
def online(fake, client, tmp_path) -> tuple[Veille, dict]:
    refs = ensure_bases(client, fake.parent_page_id)
    ensure_relations(client, refs)
    ids = seed(client, refs, load_fixtures(DEFAULT_FIXTURES))
    settings = Settings(notion_token="t", notion_parent_page_id=fake.parent_page_id, state_dir=tmp_path)
    v = Veille(settings, client=client)
    assert v.bootstrap() == "notion"
    return v, ids


# -- store ------------------------------------------------------------------


def test_bootstrap_loads_fixtures_and_relations(offline):
    s = offline.store
    assert s.count("exigences") == 8
    textes = [r.key for r in s.related("exigences", "EX-01", "textes")]
    assert set(textes) == {"CVE-2023-34362", "CVE-2024-3400", "CVE-2023-4966"}
    assert [r.key for r in s.related("lots", "L-01", "exigences")] == ["EX-01"]


def test_transaction_is_atomic(offline):
    s = offline.store
    before = s.count()
    with pytest.raises(RuntimeError), s.tx() as conn:
        s.append_audit(conn, actor="x", action="y")
        raise RuntimeError("boom")
    assert s.count() == before
    assert s.verify_audit()[0]


def test_audit_chain_detects_tampering(offline):
    offline.decide("EX-02", VALIDER, actor="Joseph Gomez")
    offline.decide("EX-03", REJETER, actor="Joseph Gomez", comment="Hors périmètre")
    ok, broken, n = offline.store.verify_audit()
    assert ok and broken is None and n == 3
    raw = sqlite3.connect(offline.store.path)
    raw.execute("UPDATE audit SET actor = 'mallory' WHERE seq = 2")
    raw.commit()
    raw.close()
    ok, broken, _ = offline.store.verify_audit()
    assert not ok and broken == 2


def test_audit_export_is_jsonl(offline):
    offline.decide("EX-02", VALIDER, actor="J")
    lines = offline.store.export_audit_jsonl().strip().splitlines()
    assert len(lines) == 2 and '"hash"' in lines[-1]


# -- decision rules (subject requirements) ----------------------------------


def test_validate_sets_status_and_traceability(offline):
    r = offline.decide("EX-02", VALIDER, actor="Joseph Gomez")
    rec = offline.store.get("exigences", "EX-02")
    assert rec.props["Statut validation"] == "Validée"
    assert rec.props["Décidé par"] == "Joseph Gomez"
    assert r.local_saved and r.sync == "offline"
    entry = offline.store.audit_entries(limit=1)[0]
    assert entry.before["Statut validation"] == "À valider"
    assert entry.after["Statut validation"] == "Validée"


def test_correct_requires_new_label_and_keeps_history(offline):
    with pytest.raises(DecisionError):
        offline.decide("EX-02", CORRIGER, actor="J")
    old = offline.store.get("exigences", "EX-02").props["Libellé"]
    with pytest.raises(DecisionError):
        offline.decide("EX-02", CORRIGER, actor="J", new_label=old)
    offline.decide("EX-02", CORRIGER, actor="J", new_label="Chiffrer en AES-256 au repos")
    rec = offline.store.get("exigences", "EX-02")
    assert rec.props["Libellé"] == "Chiffrer en AES-256 au repos"
    assert rec.props["Statut validation"] == "Corrigée"
    entry = offline.store.audit_entries(limit=1)[0]
    assert entry.before["Libellé"] == old
    assert entry.after["Libellé"] == "Chiffrer en AES-256 au repos"


def test_reject_requires_comment(offline):
    with pytest.raises(DecisionError, match="commentaire"):
        offline.decide("EX-03", REJETER, actor="J", comment="   ")
    offline.decide("EX-03", REJETER, actor="J", comment="Doublon de EX-01")
    rec = offline.store.get("exigences", "EX-03")
    assert rec.props["Statut validation"] == "Rejetée"
    assert rec.props["Commentaire relecteur"] == "Doublon de EX-01"


def test_actor_is_mandatory(offline):
    with pytest.raises(DecisionError, match="relecteur"):
        offline.decide("EX-02", VALIDER, actor=" ")


def test_offline_decisions_are_queued(offline):
    offline.decide("EX-02", VALIDER, actor="J")
    items = offline.store.outbox(OUTBOX_PENDING)
    assert len(items) == 1 and items[0].payload["props"]["Statut validation"] == "Validée"


def test_store_survives_reopen(offline, tmp_path):
    offline.decide("EX-02", VALIDER, actor="J")
    offline.store.close()
    again = Store(tmp_path / "veille.db")
    assert again.get("exigences", "EX-02").props["Statut validation"] == "Validée"


# -- online: Notion PATCH, conflicts, retries -------------------------------


def test_decision_is_patched_to_notion(online, fake, client):
    v, ids = online
    r = v.decide("EX-02", CORRIGER, actor="Joseph Gomez", new_label="Nouveau libellé")
    assert r.sync == OUTBOX_DONE
    page = decode_page(client.retrieve_page(ids["EX-02"]))
    assert page["Libellé"] == "Nouveau libellé"
    assert page["Statut validation"] == "Corrigée"
    assert page["Décidé par"] == "Joseph Gomez"
    assert ("PATCH", f"/v1/pages/{ids['EX-02']}") in fake.calls


def test_concurrent_notion_edit_is_detected_as_conflict(online, client):
    v, ids = online
    # Someone edits the page directly in Notion after our last pull.
    client.update_page(ids["EX-04"], {"Statut validation": {"select": {"name": "Rejetée"}}})
    r = v.decide("EX-04", VALIDER, actor="J")
    assert r.sync == OUTBOX_CONFLICT
    page = decode_page(client.retrieve_page(ids["EX-04"]))
    assert page["Statut validation"] == "Rejetée"  # not silently overwritten
    item = v.store.outbox(OUTBOX_CONFLICT)[0]
    assert "Statut validation" in item.last_error
    # The reviewer chooses to keep the local decision.
    assert v.resolve(item.id, "local", actor="J") == OUTBOX_DONE
    assert decode_page(client.retrieve_page(ids["EX-04"]))["Statut validation"] == "Validée"


def test_keep_notion_version_on_conflict(online, client):
    v, ids = online
    client.update_page(ids["EX-05"], {"Statut validation": {"select": {"name": "Rejetée"}}})
    v.decide("EX-05", VALIDER, actor="J")
    item = v.store.outbox(OUTBOX_CONFLICT)[0]
    v.resolve(item.id, "notion", actor="J")
    assert v.store.get("exigences", "EX-05").props["Statut validation"] == "Rejetée"


def test_transient_failure_stays_pending_then_succeeds(online, fake, client):
    v, ids = online
    fake.fail_next = [503] * 20  # longer than the client's own retries
    r = v.decide("EX-07", VALIDER, actor="J")
    assert r.sync == OUTBOX_PENDING
    assert r.local_saved
    fake.fail_next = []
    with v.store.tx() as conn:  # make it due now
        item = v.store.outbox(OUTBOX_PENDING)[0]
        v.store.update_outbox(conn, item.id, status=OUTBOX_PENDING, next_attempt_at=None)
    v.push()
    assert decode_page(client.retrieve_page(ids["EX-07"]))["Statut validation"] == "Validée"


def test_lot_update_is_synced(online, client):
    v, ids = online
    v.update_lot("L-01", actor="J", avancement=0.9, statut="En cours")
    assert decode_page(client.retrieve_page(ids["L-01"]))["Avancement"] == 0.9


def test_agent_created_records_are_pushed_with_relations(online, client):
    v, ids = online
    with v.store.tx() as conn:
        v.create_record(
            "exigences",
            "EX-AG-1",
            {"Libellé": "Exigence agent", "Statut validation": "À valider", "Proposé par": "Agent"},
            actor="agent:test",
            conn=conn,
        )
        v.link("textes", "CVE-2024-3400", "exigences", "EX-AG-1", actor="agent:test", conn=conn)
    report = v.push()
    assert report.failed == 0 and report.conflicts == 0
    new = v.store.get("exigences", "EX-AG-1")
    assert new.page_id
    page = decode_page(client.retrieve_page(new.page_id))
    assert ids["CVE-2024-3400"] in page["Textes"]


def test_full_agent_loop_against_notion(online, fake, client):
    """Pull -> collect -> draft -> push: everything lands in Notion, nothing fails."""
    from veille.agents.collector import collect
    from veille.agents.drafter import RulesEngine, draft_pending
    from veille.config import DEFAULT_SAMPLES
    from veille.http import Http

    v, _ = online
    collect(v, Http(offline=True, samples_dir=DEFAULT_SAMPLES))
    drafts = draft_pending(v, [RulesEngine()])
    assert drafts
    report = v.push()
    assert report.failed == 0 and report.conflicts == 0, v.store.outbox("failed")
    assert v.store.outbox(OUTBOX_PENDING) == []
    ex_key = drafts[0].exigences[0]
    page = decode_page(client.retrieve_page(v.store.get("exigences", ex_key).page_id))
    assert page["Statut validation"] == "À valider" and page["Proposé par"] == "Agent"
    assert page["Textes"] and page["Contrôles"]
    # A second Veille instance starting from Notion sees the same state (Notion = source of truth).
    from veille.store import Store

    other = Veille(v.settings, store=Store(":memory:"), client=client)
    assert other.bootstrap() == "notion"
    assert other.store.get("exigences", ex_key).props["Libellé"] == v.store.get("exigences", ex_key).props["Libellé"]
