from __future__ import annotations

import json

from veille.__main__ import main


def test_cli_end_to_end_offline(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("VEILLE_OFFLINE", "true")
    monkeypatch.setenv("VEILLE_LLM", "false")
    monkeypatch.setenv("VEILLE_STATE_DIR", str(tmp_path))
    assert main(["run"]) == 0
    out = capsys.readouterr().out
    assert "Collecte" in out and "Rédaction" in out
    assert main(["status"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["mode"] == "hors-ligne" and status["audit_ok"] and status["pending"] > 0
    assert main(["verify-audit"]) == 0
    assert "chain OK" in capsys.readouterr().out
    assert main(["report"]) == 0
    assert "# Rapport de veille" in capsys.readouterr().out
    assert main(["export-audit"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert all(json.loads(line)["hash"] for line in lines)


def test_cli_hash_password_and_gen_key(monkeypatch, capsys):
    from veille.security import parse_users, verify_password

    monkeypatch.setattr("builtins.input", lambda _: "joseph")
    monkeypatch.setattr("getpass.getpass", lambda _: "a-long-passphrase")
    assert main(["hash-password"]) == 0
    line = capsys.readouterr().out.strip()
    users = parse_users(line)
    assert verify_password("a-long-passphrase", users["joseph"])
    monkeypatch.setattr("getpass.getpass", lambda _: "short")
    assert main(["hash-password"]) == 2
    assert main(["gen-key"]) == 0
    assert len(capsys.readouterr().out.strip()) >= 40


def test_cli_verify_audit_fails_on_tampering(monkeypatch, tmp_path, capsys):
    import sqlite3

    monkeypatch.setenv("VEILLE_OFFLINE", "true")
    monkeypatch.setenv("VEILLE_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("AUDIT_KEY", "k" * 32)
    assert main(["status"]) == 0
    raw = sqlite3.connect(tmp_path / "veille.db")
    raw.execute("UPDATE audit SET actor = 'mallory' WHERE seq = 1")
    raw.commit()
    raw.close()
    capsys.readouterr()
    assert main(["verify-audit"]) == 1
    assert "BROKEN at seq 1" in capsys.readouterr().out
