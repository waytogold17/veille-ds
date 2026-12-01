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
