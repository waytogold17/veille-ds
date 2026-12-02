"""Keyed audit chain (HMAC) and external anchoring in Notion."""

from __future__ import annotations

import sqlite3

from veille.audit_anchor import ANCHOR_PAGE_TITLE, verify_anchors
from veille.config import DEFAULT_FIXTURES, Settings
from veille.fixtures import load_fixtures
from veille.notion.setup import ensure_bases, ensure_relations, seed
from veille.service import VALIDER, Veille
from veille.store import ALG_HMAC, GENESIS_HASH, AuditEntry, Store


def _offline(tmp_path, key=None) -> Veille:
    v = Veille(Settings(offline=True, state_dir=tmp_path, llm_enabled=False, audit_key=key))
    v.bootstrap()
    return v


def _recompute_chain_without_key(db):
    """What an attacker with file access but no key would do after editing a row."""
    raw = sqlite3.connect(db)
    raw.row_factory = sqlite3.Row
    prev = GENESIS_HASH
    for r in raw.execute("SELECT * FROM audit ORDER BY seq").fetchall():
        import json

        e = AuditEntry(
            r["seq"],
            r["ts"],
            r["actor"],
            r["action"],
            r["base"],
            r["key"],
            json.loads(r["before"]),
            json.loads(r["after"]),
            json.loads(r["meta"]),
            prev,
            "",
            "sha256",
        )
        e.hash = e.compute_hash()
        raw.execute("UPDATE audit SET prev_hash = ?, hash = ?, alg = 'sha256' WHERE seq = ?", (prev, e.hash, e.seq))
        prev = e.hash
    raw.commit()
    raw.close()


def test_unkeyed_chain_can_be_forged_by_rewriting_everything(tmp_path):
    # Documents the limit that motivates AUDIT_KEY and anchoring.
    v = _offline(tmp_path)
    v.decide("EX-02", VALIDER, actor="Joseph Gomez")
    raw = sqlite3.connect(v.store.path)
    raw.execute("UPDATE audit SET actor = 'mallory' WHERE seq = 2")
    raw.commit()
    raw.close()
    assert not v.store.check_audit().ok
    _recompute_chain_without_key(v.store.path)
    assert v.store.check_audit().ok  # forged: a plain hash chain alone is not enough


def test_keyed_chain_resists_full_rewrite(tmp_path):
    v = _offline(tmp_path, key="k" * 32)
    v.decide("EX-02", VALIDER, actor="Joseph Gomez")
    assert all(e.alg == ALG_HMAC for e in v.store.audit_entries())
    assert v.store.check_audit().ok
    raw = sqlite3.connect(v.store.path)
    raw.execute("UPDATE audit SET actor = 'mallory' WHERE seq = 2")
    raw.commit()
    raw.close()
    check = v.store.check_audit()
    assert not check.ok and check.broken_at == 2 and check.reason == "contenu modifié"


def test_downgrade_to_unkeyed_entries_is_detected(tmp_path):
    v = _offline(tmp_path, key="k" * 32)
    v.decide("EX-02", VALIDER, actor="J")
    raw = sqlite3.connect(v.store.path)
    raw.execute("UPDATE audit SET alg = 'sha256' WHERE seq = 2")
    raw.commit()
    raw.close()
    assert not v.store.check_audit().ok


def test_keyed_chain_needs_the_key_to_verify(tmp_path):
    v = _offline(tmp_path, key="k" * 32)
    check = Store(v.store.path).check_audit()
    assert not check.ok and "AUDIT_KEY" in check.reason
    assert not Store(v.store.path, audit_key="wrong-key").check_audit().ok


def test_legacy_store_is_migrated_and_still_verifies(tmp_path):
    db = tmp_path / "legacy.db"
    raw = sqlite3.connect(db)
    raw.executescript(
        "CREATE TABLE audit (seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, "
        "action TEXT NOT NULL, base TEXT, key TEXT, before TEXT, after TEXT, meta TEXT, "
        "prev_hash TEXT NOT NULL, hash TEXT NOT NULL);"
    )
    e = AuditEntry(1, "2026-12-01T00:00:00+00:00", "a", "b", None, None, None, None, None, GENESIS_HASH, "")
    e.hash = e.compute_hash()
    raw.execute(
        "INSERT INTO audit VALUES (1, ?, 'a', 'b', NULL, NULL, 'null', 'null', 'null', ?, ?)",
        (e.ts, GENESIS_HASH, e.hash),
    )
    raw.commit()
    raw.close()
    store = Store(db, audit_key="k" * 32)
    assert store.check_audit().ok
    with store.tx() as conn:
        store.append_audit(conn, actor="x", action="y")
    check = store.check_audit()
    assert check.ok and check.keyed == 1


def test_anchors_are_written_to_notion_and_detect_rewrites(fake, client, tmp_path):
    refs = ensure_bases(client, fake.parent_page_id)
    ensure_relations(client, refs)
    seed(client, refs, load_fixtures(DEFAULT_FIXTURES))
    v = Veille(Settings(notion_token="t", notion_parent_page_id=fake.parent_page_id, state_dir=tmp_path), client=client)
    v.bootstrap()
    v.decide("EX-02", VALIDER, actor="Joseph Gomez")  # push -> anchor
    titles = [b["child_page"]["title"] for b in fake.children[fake.parent_page_id] if b["type"] == "child_page"]
    assert titles == [ANCHOR_PAGE_TITLE]
    check = verify_anchors(v)
    assert check.ok and check.checked == 1
    # Local rewrite of the anchored entry (even with a recomputed chain) is caught.
    seq = int(v.store.get_meta("last_anchor_seq"))
    _recompute_chain_without_key(v.store.path)
    raw = sqlite3.connect(v.store.path)
    raw.execute("DELETE FROM audit WHERE seq = ?", (seq,))
    raw.commit()
    raw.close()
    check = verify_anchors(v)
    assert not check.ok and "absente" in check.problems[0]
    # A second anchoring run reuses the same page.
    v.decide("EX-03", VALIDER, actor="Joseph Gomez")
    assert len([b for b in fake.children[fake.parent_page_id] if b["type"] == "child_page"]) == 1


def test_anchors_from_another_store_are_ignored(fake, client, tmp_path):
    refs = ensure_bases(client, fake.parent_page_id)
    ensure_relations(client, refs)
    seed(client, refs, load_fixtures(DEFAULT_FIXTURES))

    def make(path):
        v = Veille(Settings(notion_token="t", notion_parent_page_id=fake.parent_page_id, state_dir=path), client=client)
        v.bootstrap()
        return v

    laptop, job = make(tmp_path / "a"), make(tmp_path / "b")
    laptop.decide("EX-02", VALIDER, actor="J")
    job.decide("EX-03", VALIDER, actor="J")  # e.g. the scheduled workflow
    check = verify_anchors(laptop)
    assert check.ok and check.checked == 1 and check.other_chains == 1
