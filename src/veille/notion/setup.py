"""Idempotent provisioning of the six related bases, and demo seeding.

Every step reads the live state first, so the setup can be re-run safely:
existing bases are reused, missing properties are added, relations are only
created when absent, and seeded rows are upserted by their "ID externe".
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from veille.notion.client import NotionClient, normalize_id
from veille.notion.registry import BaseRef, discover
from veille.notion.schema import (
    BASES,
    BASES_BY_KEY,
    EXTERNAL_ID,
    RELATIONS,
    build_properties,
    live_types,
)

Log = Callable[[str], None]


def _noop(_: str) -> None:
    return None


def _relation_target(prop: Mapping[str, Any]) -> str | None:
    rel = prop.get("relation") or {}
    target = rel.get("data_source_id")
    return normalize_id(target) if target else None


def ensure_bases(client: NotionClient, parent_page_id: str, log: Log = _noop) -> dict[str, BaseRef]:
    parent = normalize_id(parent_page_id)
    refs = discover(client, parent)
    for base in BASES:
        if base.key in refs:
            ref = refs[base.key]
            live = client.retrieve_data_source(ref.data_source_id)
            existing = live.get("properties", {})
            missing = {p.name: p.config() for p in base.props if p.name not in existing}
            # The title property cannot be added twice; a renamed title is left alone.
            missing = {n: c for n, c in missing.items() if "title" not in c}
            if missing:
                client.update_data_source(ref.data_source_id, missing)
                log(f"[update] {base.title}: added {sorted(missing)}")
            else:
                log(f"[reuse]  {base.title}")
            continue
        database = client.create_database(parent, base.title, base.properties_config())
        data_source_id = normalize_id(database["data_sources"][0]["id"])
        refs[base.key] = BaseRef(
            key=base.key,
            title=base.title,
            database_id=normalize_id(database["id"]),
            data_source_id=data_source_id,
        )
        log(f"[create] {base.title}")
    return refs


def ensure_relations(client: NotionClient, refs: Mapping[str, BaseRef], log: Log = _noop) -> None:
    for rel in RELATIONS:
        a, b = refs[rel.a], refs[rel.b]
        name_on_a, name_on_b = rel.prop_on(rel.a), rel.prop_on(rel.b)

        a_props = client.retrieve_data_source(a.data_source_id).get("properties", {})
        on_a = [n for n, p in a_props.items() if _relation_target(p) == b.data_source_id]
        if not on_a:
            client.update_data_source(
                a.data_source_id,
                {
                    name_on_a: {
                        "relation": {
                            "data_source_id": b.data_source_id,
                            "type": "dual_property",
                            "dual_property": {},
                        }
                    }
                },
            )
            log(f"[link]   {a.title}.{name_on_a} <-> {b.title}.{name_on_b}")
        elif name_on_a not in on_a:
            client.update_data_source(a.data_source_id, {on_a[0]: {"name": name_on_a}})
            log(f"[rename] {a.title}.{on_a[0]} -> {name_on_a}")

        # Notion names the reverse property itself (e.g. "Related to X (Y)"):
        # rename it to the other base's title so both sides read the same way.
        b_props = client.retrieve_data_source(b.data_source_id).get("properties", {})
        on_b = [n for n, p in b_props.items() if _relation_target(p) == a.data_source_id]
        if on_b and name_on_b not in on_b:
            client.update_data_source(b.data_source_id, {on_b[0]: {"name": name_on_b}})
            log(f"[rename] {b.title}.{on_b[0]} -> {name_on_b}")


def _find_by_external_id(client: NotionClient, data_source_id: str, ext_id: str) -> str | None:
    pages = client.query_data_source(
        data_source_id,
        filter={"property": EXTERNAL_ID.name, "rich_text": {"equals": ext_id}},
        page_size=1,
    )
    for page in pages:
        return page["id"]
    return None


def seed(
    client: NotionClient,
    refs: Mapping[str, BaseRef],
    fixtures: Mapping[str, Any],
    log: Log = _noop,
) -> dict[str, str]:
    """Upsert fixture rows, then wire relations. Returns external id -> page id."""
    page_ids: dict[str, str] = {}
    types_by_key: dict[str, dict[str, str]] = {}

    for base in BASES:
        ref = refs[base.key]
        types = live_types(client.retrieve_data_source(ref.data_source_id))
        types_by_key[base.key] = types
        created = updated = 0
        for record in fixtures.get(base.key, []):
            values = {k: v for k, v in record.items() if k not in ("id", "rel")}
            values[EXTERNAL_ID.name] = record["id"]
            props = build_properties(types, values)
            existing = _find_by_external_id(client, ref.data_source_id, record["id"])
            if existing:
                client.update_page(existing, props)
                page_ids[record["id"]] = existing
                updated += 1
            else:
                page = client.create_page(ref.data_source_id, props)
                page_ids[record["id"]] = page["id"]
                created += 1
        log(f"[seed]   {base.title}: {created} created, {updated} updated")

    # Relations are declared on the "a" side of each pair only; the dual
    # property mirrors them on the "b" side.
    linked = 0
    for base in BASES:
        for record in fixtures.get(base.key, []):
            rel_values = {}
            for target_key, ext_ids in (record.get("rel") or {}).items():
                prop = BASES_BY_KEY[target_key].title
                rel_values[prop] = [page_ids[e] for e in ext_ids]
            if rel_values:
                client.update_page(
                    page_ids[record["id"]], build_properties(types_by_key[base.key], rel_values)
                )
                linked += 1
    log(f"[seed]   relations written on {linked} pages")
    return page_ids
