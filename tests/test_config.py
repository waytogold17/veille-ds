from __future__ import annotations

from veille.config import Settings


def _clear(monkeypatch):
    for name in ("NOTION_TOKEN", "NOTION_PARENT_PAGE_ID", "VEILLE_OFFLINE", "OPENROUTER_MODEL"):
        monkeypatch.delenv(name, raising=False)


def test_no_token_means_no_notion(monkeypatch, tmp_path):
    _clear(monkeypatch)
    s = Settings.load(env_file=tmp_path / "missing.env")
    assert not s.notion_enabled
    assert not s.offline  # live sources still allowed


def test_env_file_is_read_and_env_wins(monkeypatch, tmp_path):
    _clear(monkeypatch)
    env = tmp_path / ".env"
    env.write_text('NOTION_TOKEN="from_file"\nNOTION_PARENT_PAGE_ID=abc\n# comment\n')
    monkeypatch.setenv("NOTION_PARENT_PAGE_ID", "from_env")
    s = Settings.load(env_file=env)
    assert s.notion_token == "from_file"
    assert s.notion_parent_page_id == "from_env"
    assert s.notion_enabled
    assert s.openrouter_model == "openrouter/auto"


def test_offline_flag_forces_offline(monkeypatch, tmp_path):
    _clear(monkeypatch)
    monkeypatch.setenv("NOTION_TOKEN", "x")
    monkeypatch.setenv("NOTION_PARENT_PAGE_ID", "y")
    monkeypatch.setenv("VEILLE_OFFLINE", "true")
    s = Settings.load(env_file=tmp_path / "none")
    assert s.offline and not s.notion_enabled
