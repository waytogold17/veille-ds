"""Runtime resolution of database and data source ids.

No id is hardcoded anywhere: the only input is the parent page id
(NOTION_PARENT_PAGE_ID). The six bases are found by title among the
parent's child databases, then each database is retrieved to read its
data source id (API 2025-09-03). Results are cached in the local state
directory and re-validated when the cache is stale or wrong.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from veille.notion.client import NotionClient, NotionError, normalize_id
from veille.notion.schema import BASES

CACHE_FILE = "notion_ids.json"


@dataclass(frozen=True)
class BaseRef:
    key: str
    title: str
    database_id: str
    data_source_id: str


class RegistryError(RuntimeError):
    pass


def _title_of(block: dict) -> str:
    return (block.get("child_database") or {}).get("title", "").strip()


def discover(client: NotionClient, parent_page_id: str) -> dict[str, BaseRef]:
    """Find the bases under the parent page. Missing bases are simply absent."""
    by_title = {b.title.casefold(): b for b in BASES}
    found: dict[str, BaseRef] = {}
    for block in client.list_children(normalize_id(parent_page_id)):
        if block.get("type") != "child_database" or block.get("archived") or block.get("in_trash"):
            continue
        base = by_title.get(_title_of(block).casefold())
        if base is None or base.key in found:
            continue
        database = client.retrieve_database(block["id"])
        sources = database.get("data_sources") or []
        if not sources:
            raise RegistryError(f"Database '{base.title}' exposes no data source")
        # Multi-source databases are legal since 2025-09-03; the bases we create
        # have a single source, so the first one is the right one.
        found[base.key] = BaseRef(
            key=base.key,
            title=base.title,
            database_id=normalize_id(database["id"]),
            data_source_id=normalize_id(sources[0]["id"]),
        )
    return found


def save_cache(state_dir: Path, parent_page_id: str, refs: dict[str, BaseRef]) -> Path:
    """Atomic write (temp file + rename) so an interrupted run never corrupts the cache."""
    state_dir.mkdir(parents=True, exist_ok=True)
    target = state_dir / CACHE_FILE
    payload = {
        "parent_page_id": normalize_id(parent_page_id),
        "bases": {k: asdict(v) for k, v in refs.items()},
    }
    fd, tmp = tempfile.mkstemp(dir=state_dir, prefix=".notion_ids.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, target)
    return target


def load_cache(state_dir: Path, parent_page_id: str) -> dict[str, BaseRef] | None:
    path = state_dir / CACHE_FILE
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if payload.get("parent_page_id") != normalize_id(parent_page_id):
        return None
    try:
        return {k: BaseRef(**v) for k, v in payload.get("bases", {}).items()}
    except TypeError:
        return None


def resolve(
    client: NotionClient,
    parent_page_id: str,
    state_dir: Path,
    *,
    use_cache: bool = True,
) -> dict[str, BaseRef]:
    """Return refs for all six bases, or raise RegistryError listing what is missing."""
    refs = load_cache(state_dir, parent_page_id) if use_cache else None
    if refs and len(refs) == len(BASES):
        try:
            # Cheap sanity check: one call proves the cache still points somewhere real.
            client.retrieve_data_source(next(iter(refs.values())).data_source_id)
            return refs
        except NotionError as exc:
            if exc.status not in (400, 404):
                raise
    refs = discover(client, parent_page_id)
    missing = [b.title for b in BASES if b.key not in refs]
    if missing:
        raise RegistryError(
            f"Missing Notion bases under the parent page: {missing}. "
            "Run: python scripts/setup_notion.py"
        )
    save_cache(state_dir, parent_page_id, refs)
    return refs
