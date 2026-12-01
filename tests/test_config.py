from __future__ import annotations

from veille.config import Settings


def test_no_token_means_offline(monkeypatch, tmp_path):
    monkeypatch.delenv("NOTION_TOKEN", raising=False)
    monkeypatch.delenv("VEILLE_OFFLINE", raising=False)
    s = Settings.load(env_file=tmp_path / "missing.env")
    assert s.offline
    assert not s.notion_enabled


def test_env_file_is_read_and_env_wins(monkeypatch, tmp_path):
    env = tmp_path / ".env"
    env.write_text('NOTION_TOKEN="from_file"\nNOTION_PARENT_PAGE_ID=abc\n# comment\n')
    monkeypatch.delenv("NOTION_TOKEN", raising=False)
    monkeypatch.setenv("NOTION_PARENT_PAGE_ID", "from_env")
    monkeypatch.delenv("VEILLE_OFFLINE", raising=False)
    s = Settings.load(env_file=env)
    assert s.notion_token == "from_file"
    assert s.notion_parent_page_id == "from_env"
    assert s.notion_enabled


def test_offline_flag_forces_offline(monkeypatch, tmp_path):
    monkeypatch.setenv("NOTION_TOKEN", "x")
    monkeypatch.setenv("VEILLE_OFFLINE", "true")
    assert not Settings.load(env_file=tmp_path / "none").notion_enabled
