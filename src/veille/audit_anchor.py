"""External anchoring of the audit chain in Notion.

The local chain proves integrity only against someone who cannot rewrite the
whole database (and, with AUDIT_KEY, who does not hold the key). Anchoring
copies the head of the chain (seq + hash) to a Notion page after each sync:
a rewritten or truncated local journal no longer matches the anchors, which
live outside the machine and carry Notion's own edit history.

Each store has a random chain id, so several stores (laptop, scheduled job)
can anchor to the same page without being confused with each other.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from veille.notion.client import NotionError, normalize_id

if TYPE_CHECKING:
    from veille.service import Veille

ANCHOR_PAGE_TITLE = "Journal d'audit - ancres"
_LINE_RE = re.compile(r"chain=([0-9a-f]{32}) \| seq=(\d+) \| hash=([0-9a-f]{64})")


@dataclass
class AnchorCheck:
    ok: bool
    checked: int
    problems: list[str] = field(default_factory=list)
    other_chains: int = 0  # anchors written by other stores (e.g. the scheduled job)


def _anchor_page(veille: Veille, *, refresh: bool = False) -> str:
    cached = None if refresh else veille.store.get_meta("anchor_page_id")
    if cached:
        return cached
    parent = normalize_id(veille.settings.notion_parent_page_id or "")
    page_id = None
    for block in veille.client.list_children(parent):
        if (
            block.get("type") == "child_page"
            and not block.get("archived")
            and not block.get("in_trash")
            and (block.get("child_page") or {}).get("title") == ANCHOR_PAGE_TITLE
        ):
            page_id = block["id"]
            break
    if page_id is None:
        page_id = veille.client.create_child_page(parent, ANCHOR_PAGE_TITLE)["id"]
    page_id = normalize_id(page_id)
    veille.store.set_meta("anchor_page_id", page_id)
    return page_id


def anchor_audit(veille: Veille) -> int | None:
    """Anchor the current head of the chain. Returns the anchored seq, or None."""
    if not veille.online:
        return None
    last = veille.store.last_audit()
    if last is None or int(veille.store.get_meta("last_anchor_seq") or 0) >= last.seq:
        return None
    line = (
        f"veille-ds audit | chain={veille.store.chain_id()} | seq={last.seq} | hash={last.hash} "
        f"| alg={last.alg} | ts={last.ts}"
    )
    try:
        veille.client.append_paragraphs(_anchor_page(veille), [line])
    except NotionError as exc:
        if exc.status != 404:
            raise
        veille.client.append_paragraphs(_anchor_page(veille, refresh=True), [line])
    veille.store.set_meta("last_anchor_seq", str(last.seq))
    return last.seq


def verify_anchors(veille: Veille) -> AnchorCheck:
    page = _anchor_page(veille)
    local = {e.seq: e.hash for e in veille.store.audit_entries()}
    problems: list[str] = []
    checked = others = 0
    chain = veille.store.chain_id()
    for block in veille.client.list_children(page):
        rich = (block.get("paragraph") or {}).get("rich_text") or []
        text = "".join(r.get("plain_text") or (r.get("text") or {}).get("content", "") for r in rich)
        match = _LINE_RE.search(text)
        if not match:
            continue
        if match.group(1) != chain:
            others += 1
            continue
        checked += 1
        seq, anchored = int(match.group(2)), match.group(3)
        if seq not in local:
            problems.append(f"entrée {seq} ancrée dans Notion mais absente du journal local (troncature ?)")
        elif local[seq] != anchored:
            problems.append(f"entrée {seq} : le hash local ne correspond plus à l'ancre Notion (réécriture ?)")
    return AnchorCheck(ok=not problems, checked=checked, problems=problems, other_chains=others)
