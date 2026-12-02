"""Runtime settings.

Secrets and identifiers are never hardcoded: they come from environment
variables, an optional .env file, or Streamlit secrets (in that order of
precedence: env > .env > st.secrets).

Two independent switches:
- Notion is used when NOTION_TOKEN and NOTION_PARENT_PAGE_ID are set.
- VEILLE_OFFLINE=true forces full offline mode: no Notion, and the collector
  reads fixtures/samples/ instead of the live sources. This is what CI and
  the demo without network use.
"""

from __future__ import annotations

import contextlib
import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_STATE_DIR = PROJECT_ROOT / ".veille"
DEFAULT_FIXTURES = PROJECT_ROOT / "fixtures" / "demo.json"
DEFAULT_SAMPLES = PROJECT_ROOT / "fixtures" / "samples"
DEFAULT_INVENTORY = PROJECT_ROOT / "fixtures" / "inventory.toml"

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


def _users(sources: list[dict[str, str]]) -> dict[str, str]:
    """Reviewer accounts: VEILLE_USERS="alice:<hash>;bob:<hash>" or a [users] table in st.secrets."""
    from veille.security import parse_users

    users = parse_users(_lookup("VEILLE_USERS", sources))
    with contextlib.suppress(Exception):  # no streamlit or no secrets file
        import streamlit as st

        table = st.secrets.get("users")
        if table is not None and hasattr(table, "items"):
            users.update(parse_users(";".join(f"{k}:{v}" for k, v in table.items())))
    return users


@dataclass(frozen=True)
class Settings:
    notion_token: str | None = None
    notion_parent_page_id: str | None = None
    offline: bool = False
    state_dir: Path = DEFAULT_STATE_DIR
    fixtures_path: Path = DEFAULT_FIXTURES
    samples_dir: Path = DEFAULT_SAMPLES
    inventory_path: Path = DEFAULT_INVENTORY
    nvd_api_key: str | None = None
    alert_webhook: str | None = None
    openrouter_api_key: str | None = None
    openrouter_model: str = "openrouter/auto"
    ollama_host: str = "http://localhost:11434"
    ollama_model: str = "llama3.1"
    llm_enabled: bool = True
    audit_key: str | None = None
    users: dict[str, str] = field(default_factory=dict)
    require_auth: bool = False

    @property
    def notion_enabled(self) -> bool:
        return bool(self.notion_token) and bool(self.notion_parent_page_id) and not self.offline

    @classmethod
    def load(cls, env_file: Path | None = None) -> Settings:
        sources = [
            dict(os.environ),
            _load_dotenv(env_file or PROJECT_ROOT / ".env"),
            _streamlit_secrets(),
        ]

        def get(name: str, default: str | None = None) -> str | None:
            return _lookup(name, sources) or default

        return cls(
            notion_token=get("NOTION_TOKEN"),
            notion_parent_page_id=get("NOTION_PARENT_PAGE_ID"),
            offline=(get("VEILLE_OFFLINE", "") or "").lower() in _TRUE,
            state_dir=Path(get("VEILLE_STATE_DIR") or DEFAULT_STATE_DIR),
            fixtures_path=Path(get("VEILLE_FIXTURES") or DEFAULT_FIXTURES),
            samples_dir=Path(get("VEILLE_SAMPLES") or DEFAULT_SAMPLES),
            inventory_path=Path(get("VEILLE_INVENTORY") or DEFAULT_INVENTORY),
            nvd_api_key=get("NVD_API_KEY"),
            alert_webhook=get("ALERT_WEBHOOK_URL"),
            openrouter_api_key=get("OPENROUTER_API_KEY"),
            openrouter_model=get("OPENROUTER_MODEL") or "openrouter/auto",
            ollama_host=get("OLLAMA_HOST") or "http://localhost:11434",
            ollama_model=get("OLLAMA_MODEL") or "llama3.1",
            llm_enabled=(get("VEILLE_LLM", "true") or "true").lower() in _TRUE,
            audit_key=get("AUDIT_KEY"),
            users=_users(sources),
            require_auth=(get("VEILLE_REQUIRE_AUTH", "") or "").lower() in _TRUE,
        )
