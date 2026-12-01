"""Runtime settings.

Secrets and identifiers are never hardcoded: they come from environment
variables, an optional .env file, or Streamlit secrets (in that order of
precedence: env > .env > st.secrets).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_STATE_DIR = PROJECT_ROOT / ".veille"
DEFAULT_FIXTURES = PROJECT_ROOT / "fixtures" / "demo.json"

_TRUE = {"1", "true", "yes", "on"}


def _load_dotenv(path: Path) -> dict[str, str]:
    """Minimal .env parser (KEY=VALUE, '#' comments). No external dependency."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _streamlit_secrets() -> dict[str, str]:
    """Read st.secrets when running under Streamlit; silently empty otherwise."""
    try:
        import streamlit as st

        return {k: str(v) for k, v in st.secrets.items() if not isinstance(v, dict)}
    except Exception:  # streamlit missing or no secrets file
        return {}


def _lookup(name: str, sources: list[dict[str, str]]) -> str | None:
    for source in sources:
        value = source.get(name)
        if value:
            return value
    return None


@dataclass(frozen=True)
class Settings:
    notion_token: str | None = None
    notion_parent_page_id: str | None = None
    offline: bool = False
    state_dir: Path = DEFAULT_STATE_DIR
    fixtures_path: Path = DEFAULT_FIXTURES
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def notion_enabled(self) -> bool:
        return bool(self.notion_token) and not self.offline

    @classmethod
    def load(cls, env_file: Path | None = None) -> Settings:
        sources = [
            dict(os.environ),
            _load_dotenv(env_file or PROJECT_ROOT / ".env"),
            _streamlit_secrets(),
        ]
        token = _lookup("NOTION_TOKEN", sources)
        offline_raw = (_lookup("VEILLE_OFFLINE", sources) or "").lower()
        # No token means we cannot talk to Notion: fall back to offline mode.
        offline = offline_raw in _TRUE or not token
        state_dir = Path(_lookup("VEILLE_STATE_DIR", sources) or DEFAULT_STATE_DIR)
        fixtures = Path(_lookup("VEILLE_FIXTURES", sources) or DEFAULT_FIXTURES)
        return cls(
            notion_token=token,
            notion_parent_page_id=_lookup("NOTION_PARENT_PAGE_ID", sources),
            offline=offline,
            state_dir=state_dir,
            fixtures_path=fixtures,
        )
