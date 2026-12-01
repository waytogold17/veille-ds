from __future__ import annotations

import copy

from veille.config import DEFAULT_FIXTURES
from veille.fixtures import load_fixtures, validate_fixtures
from veille.notion.schema import BASES


def test_demo_fixtures_are_valid():
    data = load_fixtures(DEFAULT_FIXTURES)
    for base in BASES:
        assert data[base.key], f"no demo rows for {base.title}"


def test_demo_covers_every_validation_status():
    data = load_fixtures(DEFAULT_FIXTURES)
    statuses = {r["Statut validation"] for r in data["exigences"]}
    assert statuses == {"À valider", "Validée", "Corrigée", "Rejetée"}


def test_rejected_requirements_carry_a_comment():
    data = load_fixtures(DEFAULT_FIXTURES)
    for r in data["exigences"]:
        if r["Statut validation"] == "Rejetée":
            assert r.get("Commentaire relecteur")


def test_validator_catches_dangling_and_wrong_side_relations():
    data = copy.deepcopy(load_fixtures(DEFAULT_FIXTURES))
    data["exigences"][0]["rel"]["controles"].append("C-NOPE")
    data["exigences"][0]["rel"]["textes"] = ["CVE-2024-3400"]
    data["lots"][0]["Statut"] = "Peut-être"
    errors = validate_fixtures(data)
    assert any("dangling reference C-NOPE" in e for e in errors)
    assert any("must be declared" in e for e in errors)
    assert any("Peut-être" in e for e in errors)
