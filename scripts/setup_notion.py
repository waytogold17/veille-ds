"""Create (or repair) the six related Notion bases under a parent page.

Usage:
    python scripts/setup_notion.py               # create / repair the bases
    python scripts/setup_notion.py --seed        # ... and load the demo fixtures
    python scripts/setup_notion.py --dry-run     # print the planned schema, no network

Configuration (environment, .env or .streamlit/secrets.toml):
    NOTION_TOKEN            internal integration secret
    NOTION_PARENT_PAGE_ID   id or URL of the page shared with the integration

The script is idempotent: run it as many times as needed.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veille.config import Settings
from veille.fixtures import load_fixtures
from veille.notion.client import NotionClient, NotionError, normalize_id
from veille.notion.registry import save_cache
from veille.notion.schema import BASES, RELATIONS
from veille.notion.setup import ensure_bases, ensure_relations, seed


def plan() -> dict:
    """Schema plan as it would be sent to Notion (relations shown symbolically)."""
    return {
        "bases": {b.title: {"properties": b.properties_config()} for b in BASES},
        "relations": [
            f"{r.a}.{r.prop_on(r.a)} <-> {r.b}.{r.prop_on(r.b)} (dual_property)" for r in RELATIONS
        ],
    }


def main(argv: list[str] | None = None, *, client: NotionClient | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", action="store_true", help="load demo fixtures after setup")
    parser.add_argument("--dry-run", action="store_true", help="print the plan and exit")
    parser.add_argument("--parent", help="override NOTION_PARENT_PAGE_ID")
    parser.add_argument("--fixtures", type=Path, help="override the fixtures file")
    args = parser.parse_args(argv)

    if args.dry_run:
        print(json.dumps(plan(), ensure_ascii=False, indent=2))
        return 0

    settings = Settings.load()
    parent = args.parent or settings.notion_parent_page_id
    if client is None and not settings.notion_token:
        print("NOTION_TOKEN is not set (env, .env or st.secrets).", file=sys.stderr)
        return 2
    if not parent:
        print("NOTION_PARENT_PAGE_ID is not set (or use --parent).", file=sys.stderr)
        return 2

    own_client = client is None
    client = client or NotionClient(settings.notion_token or "")
    try:
        parent = normalize_id(parent)
        refs = ensure_bases(client, parent, log=print)
        ensure_relations(client, refs, log=print)
        if args.seed:
            fixtures = load_fixtures(args.fixtures or settings.fixtures_path)
            seed(client, refs, fixtures, log=print)
        cache = save_cache(settings.state_dir, parent, refs)
        print(f"[done]   {len(refs)} bases ready, ids cached in {cache}")
        return 0
    except NotionError as exc:
        print(f"Notion error: {exc}", file=sys.stderr)
        if exc.status in (403, 404):
            print(
                "Hint: share the parent page with your integration "
                "(page menu > Connections > add the integration).",
                file=sys.stderr,
            )
        return 1
    finally:
        if own_client:
            client.close()


if __name__ == "__main__":
    raise SystemExit(main())
