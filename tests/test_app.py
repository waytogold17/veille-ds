"""Streamlit smoke tests: every view renders, and the 3 buttons persist decisions."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest

from veille.store import Store

APP = str(Path(__file__).resolve().parents[1] / "app.py")
VIEWS = (
    "1. Fil de veille",
    "2. Textes et matrices",
    "3. Validation humaine",
    "4. Pilotage et échéances",
)


@pytest.fixture
def app(monkeypatch, tmp_path):
    monkeypatch.setenv("VEILLE_OFFLINE", "true")
    monkeypatch.setenv("VEILLE_LLM", "false")
    monkeypatch.setenv("VEILLE_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("NOTION_TOKEN", raising=False)
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception, at.exception
    return at, tmp_path


def _goto(at, view):
    at.sidebar.radio(key="view").set_value(view).run()
    assert not at.exception, at.exception


@pytest.mark.parametrize("view", VIEWS)
def test_every_view_renders(app, view):
    at, _ = app
    _goto(at, view)


def test_collect_and_draft_buttons(app):
    at, tmp = app
    next(b for b in at.button if b.label == "Lancer la collecte").click().run()
    assert not at.exception
    assert any("Collecte" in s.value for s in at.success)
    next(b for b in at.button if b.label == "Rédiger les propositions").click().run()
    assert not at.exception
    store = Store(tmp / "veille.db")
    assert store.get("textes", "CVE-2024-21762") is not None
    assert any(e.key.startswith("EX-AG-") for e in store.records("exigences"))


def test_validate_button_requires_reviewer_then_persists(app):
    at, tmp = app
    _goto(at, VIEWS[2])
    at.button(key="val_EX-02").click().run()
    assert any("relecteur" in e.value for e in at.error)
    at.sidebar.text_input(key="actor").set_value("Joseph Gomez").run()
    at.button(key="val_EX-02").click().run()
    assert not at.exception
    rec = Store(tmp / "veille.db").get("exigences", "EX-02")
    assert rec.props["Statut validation"] == "Validée"
    assert rec.props["Décidé par"] == "Joseph Gomez"
    assert any("Store local" in s.value for s in at.success)
