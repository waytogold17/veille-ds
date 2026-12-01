"""Reviewer authentication: lockout, audit trail, and the login gate in the app."""

from __future__ import annotations

from pathlib import Path

import pytest

from veille.auth import LOCK_SECONDS, MAX_FAILURES, authenticate
from veille.config import Settings
from veille.security import hash_password
from veille.service import Veille
from veille.store import Store

HASH = hash_password("correct horse battery", iterations=1000)


@pytest.fixture
def veille(tmp_path) -> Veille:
    v = Veille(Settings(offline=True, state_dir=tmp_path, users={"joseph": HASH}))
    v.bootstrap()
    return v


def test_login_success_and_failure_are_audited(veille):
    assert not authenticate(veille, "joseph", "nope").ok
    assert not authenticate(veille, "ghost", "whatever").ok
    res = authenticate(veille, "joseph", "correct horse battery")
    assert res.ok and res.user == "joseph"
    actions = [(e.actor, e.action) for e in veille.store.audit_entries()][:3]
    assert actions == [("joseph", "auth:login"), ("ghost", "auth:failure"), ("joseph", "auth:failure")]
    assert veille.store.check_audit().ok


def test_lockout_after_repeated_failures(veille):
    now = 1_000_000.0
    for _ in range(MAX_FAILURES):
        assert not authenticate(veille, "joseph", "bad", now=now).ok
    locked = authenticate(veille, "joseph", "correct horse battery", now=now + 1)
    assert not locked.ok and "verrouillé" in locked.message
    assert authenticate(veille, "joseph", "correct horse battery", now=now + LOCK_SECONDS + 1).ok


st = pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

APP = str(Path(__file__).resolve().parents[1] / "app.py")


def test_app_requires_login_and_uses_the_authenticated_identity(monkeypatch, tmp_path):
    monkeypatch.setenv("VEILLE_OFFLINE", "true")
    monkeypatch.setenv("VEILLE_LLM", "false")
    monkeypatch.setenv("VEILLE_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("VEILLE_USERS", f"joseph:{HASH}")
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception
    assert not at.sidebar.radio  # nothing visible before login
    at.text_input(key="login_user").set_value("joseph")
    at.text_input(key="login_password").set_value("wrong")
    at.button[0].click().run()
    assert any("Identifiants invalides" in e.value for e in at.error)
    at.text_input(key="login_password").set_value("correct horse battery")
    at.button[0].click().run()
    assert not at.exception
    at.sidebar.radio(key="view").set_value("3. Validation humaine").run()
    at.button(key="val_EX-02").click().run()
    assert not at.exception
    store = Store(tmp_path / "veille.db")
    assert store.get("exigences", "EX-02").props["Décidé par"] == "joseph"
    decision = next(e for e in store.audit_entries() if e.action == "decision:valider")
    assert decision.actor == "joseph" and decision.meta["auth"] == "password"


def test_require_auth_without_accounts_blocks_the_app(monkeypatch, tmp_path):
    monkeypatch.setenv("VEILLE_OFFLINE", "true")
    monkeypatch.setenv("VEILLE_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("VEILLE_REQUIRE_AUTH", "true")
    monkeypatch.delenv("VEILLE_USERS", raising=False)
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert any("VEILLE_REQUIRE_AUTH" in e.value for e in at.error)
    assert not at.sidebar.radio
