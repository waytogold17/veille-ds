"""End-to-end provisioning against the in-memory fake Notion."""

from __future__ import annotations

import json

import pytest

from scripts import setup_notion
from veille.config import DEFAULT_FIXTURES
from veille.fixtures import load_fixtures
from veille.notion.registry import RegistryError, load_cache, resolve
from veille.notion.schema import BASES, RELATIONS, decode_page
from veille.notion.setup import ensure_bases, ensure_relations, seed


def _relation_props(fake, title):
    return {
        name: p["relation"]["data_source_id"]
        for name, p in fake.ds_by_title(title)["properties"].items()
        if p["type"] == "relation"
    }


def test_creates_six_bases_with_named_dual_relations(fake, client):
    refs = ensure_bases(client, fake.parent_page_id)
    ensure_relations(client, refs)
    assert len(fake.databases) == 6
    for rel in RELATIONS:
        a, b = refs[rel.a], refs[rel.b]
        assert _relation_props(fake, a.title)[rel.prop_on(rel.a)] == b.data_source_id
        # Notion's default reverse name was replaced by the base title.
        assert _relation_props(fake, b.title)[rel.prop_on(rel.b)] == a.data_source_id
    # No leftover "Related to ..." default names.
    for base in BASES:
        assert not [n for n in _relation_props(fake, base.title) if n.startswith("Related to")]


def test_setup_is_idempotent(fake, client):
    for _ in range(2):
        refs = ensure_bases(client, fake.parent_page_id)
        ensure_relations(client, refs)
    assert len(fake.databases) == 6
    expected = {b.key: sum(b.key in (r.a, r.b) for r in RELATIONS) for b in BASES}
    for base in BASES:
        assert len(_relation_props(fake, base.title)) == expected[base.key]


def test_missing_property_is_added_on_rerun(fake, client):
    refs = ensure_bases(client, fake.parent_page_id)
    fake.ds_by_title("Lots d'action")["properties"].pop("Avancement")
    logs = []
    ensure_bases(client, fake.parent_page_id, log=logs.append)
    assert "Avancement" in fake.ds_by_title("Lots d'action")["properties"]
    assert any("[update] Lots d'action" in line for line in logs)
    assert refs["lots"].data_source_id in fake.data_sources


def test_seed_upserts_and_wires_relations(fake, client):
    refs = ensure_bases(client, fake.parent_page_id)
    ensure_relations(client, refs)
    fixtures = load_fixtures(DEFAULT_FIXTURES)
    ids = seed(client, refs, fixtures)
    total = sum(len(fixtures[b.key]) for b in BASES)
    assert len(fake.pages) == total

    # Re-seeding updates instead of duplicating.
    seed(client, refs, fixtures)
    assert len(fake.pages) == total

    # Dual relation: a link declared on Textes is visible from Exigences.
    ex01 = decode_page(client.retrieve_page(ids["EX-01"]))
    assert ids["CVE-2024-3400"] in ex01["Textes"]
    assert ex01["Libellé"].startswith("Appliquer")
    assert ex01["Statut validation"] == "Validée"


def test_registry_resolves_by_title_and_caches(fake, client, tmp_path):
    refs = ensure_bases(client, fake.parent_page_id)
    resolved = resolve(client, fake.parent_page_id, tmp_path)
    assert {k: v.data_source_id for k, v in resolved.items()} == {
        k: v.data_source_id for k, v in refs.items()
    }
    assert load_cache(tmp_path, fake.parent_page_id) == resolved
    assert load_cache(tmp_path, "00000000000000000000000000000000") is None


def test_registry_reports_missing_bases(fake, client, tmp_path):
    with pytest.raises(RegistryError, match="setup_notion"):
        resolve(client, fake.parent_page_id, tmp_path)


def test_cli_dry_run_needs_no_token(capsys, monkeypatch):
    monkeypatch.delenv("NOTION_TOKEN", raising=False)
    assert setup_notion.main(["--dry-run"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert set(plan["bases"]) == {b.title for b in BASES}
    assert len(plan["relations"]) == len(RELATIONS)


def test_cli_end_to_end_with_seed(fake, client, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("VEILLE_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("NOTION_PARENT_PAGE_ID", fake.parent_page_id)
    assert setup_notion.main(["--seed"], client=client) == 0
    out = capsys.readouterr().out
    assert "[done]   6 bases ready" in out
    assert (tmp_path / "notion_ids.json").is_file()


def test_cli_explains_unshared_parent(fake, client, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("VEILLE_STATE_DIR", str(tmp_path))
    rc = setup_notion.main(["--parent", "1f2a3b4c5d6e7f8091a2b3c4d5e6f708"], client=client)
    assert rc == 1
    assert "share the parent page" in capsys.readouterr().err
