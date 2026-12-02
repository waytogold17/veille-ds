"""In-memory fake of the Notion API (2025-09-03 subset) for offline tests.

It is deliberately strict where real Notion is strict, so tests catch the
classic mistakes: wrong Notion-Version, properties outside
initial_data_source, title sent as rich_text, database_id parents, unknown
properties. Dual relations create a reverse property with a Notion-like
default name, which exercises the renaming logic of the setup.
"""

from __future__ import annotations

import copy
import json
import uuid

import httpx

VERSION = "2025-09-03"


def _id() -> str:
    return str(uuid.uuid4())


def _err(status: int, code: str, message: str) -> httpx.Response:
    return httpx.Response(status, json={"object": "error", "status": status, "code": code, "message": message})


class FakeNotion:
    def __init__(self) -> None:
        self.parent_page_id = _id()
        self.children: dict[str, list[dict]] = {self.parent_page_id: []}
        self.databases: dict[str, dict] = {}
        self.data_sources: dict[str, dict] = {}
        self.pages: dict[str, dict] = {}
        self.calls: list[tuple[str, str]] = []
        self.fail_next: list[int] = []  # status codes to return before serving

    # -- transport --------------------------------------------------------

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append((request.method, path))
        if request.headers.get("Notion-Version") != VERSION:
            return _err(400, "missing_version", "Notion-Version must be 2025-09-03")
        if self.fail_next:
            status = self.fail_next.pop(0)
            headers = {"Retry-After": "0"} if status == 429 else {}
            return httpx.Response(status, headers=headers, json={"code": "rate_limited", "message": "slow down"})
        body = json.loads(request.content) if request.content else {}
        parts = path.strip("/").split("/")[1:]  # drop "v1"
        method = request.method
        try:
            if parts == ["databases"] and method == "POST":
                return self._create_database(body)
            if parts[0] == "databases" and method == "GET":
                return self._ok(self._database_obj(parts[1]))
            if parts[0] == "data_sources" and len(parts) == 2 and method == "GET":
                return self._ok(self._ds_obj(parts[1]))
            if parts[0] == "data_sources" and len(parts) == 2 and method == "PATCH":
                return self._update_ds(parts[1], body)
            if parts[0] == "data_sources" and parts[-1] == "query" and method == "POST":
                return self._query(parts[1], body)
            if parts == ["pages"] and method == "POST":
                return self._create_page(body)
            if parts[0] == "pages" and method == "PATCH":
                return self._update_page(parts[1], body)
            if parts[0] == "pages" and method == "GET":
                return self._ok(self._page_obj(parts[1]))
            if parts[0] == "blocks" and parts[-1] == "children" and method == "PATCH":
                return self._append_children(parts[1], body)
            if parts[0] == "blocks" and parts[-1] == "children" and method == "GET":
                return self._ok(
                    {
                        "results": self.children.get(parts[1], []),
                        "has_more": False,
                        "next_cursor": None,
                    }
                )
        except KeyError as exc:
            return _err(404, "object_not_found", f"Could not find {exc}")
        return _err(400, "invalid_request_url", f"{method} {path}")

    @staticmethod
    def _ok(payload: dict) -> httpx.Response:
        return httpx.Response(200, json=payload)

    # -- databases / data sources -----------------------------------------

    def _create_database(self, body: dict) -> httpx.Response:
        if "properties" in body:
            return _err(400, "validation_error", "properties must be nested under initial_data_source")
        parent = body.get("parent", {})
        if parent.get("type") != "page_id" or parent.get("page_id") not in self.children:
            return _err(404, "object_not_found", "parent page not shared")
        title = body["title"][0]["text"]["content"]
        db_id, ds_id = _id(), _id()
        props = {}
        for name, cfg in body["initial_data_source"]["properties"].items():
            ptype = next(iter(cfg))
            props[name] = {"id": _id()[:4], "name": name, "type": ptype, ptype: cfg[ptype]}
        if sum(p["type"] == "title" for p in props.values()) != 1:
            return _err(400, "validation_error", "exactly one title property required")
        self.databases[db_id] = {"title": title, "data_sources": [ds_id]}
        self.data_sources[ds_id] = {"database_id": db_id, "title": title, "properties": props}
        self.children[self.parent_page_id].append(
            {
                "object": "block",
                "id": db_id,
                "type": "child_database",
                "child_database": {"title": title},
                "archived": False,
                "in_trash": False,
            }
        )
        return self._ok(self._database_obj(db_id))

    def _database_obj(self, db_id: str) -> dict:
        db = self.databases[db_id]
        return {
            "object": "database",
            "id": db_id,
            "title": [{"plain_text": db["title"]}],
            "data_sources": [{"id": ds, "name": self.data_sources[ds]["title"]} for ds in db["data_sources"]],
        }

    def _ds_obj(self, ds_id: str) -> dict:
        ds = self.data_sources[ds_id]
        return {
            "object": "data_source",
            "id": ds_id,
            "properties": copy.deepcopy(ds["properties"]),
            "parent": {"type": "database_id", "database_id": ds["database_id"]},
        }

    def _update_ds(self, ds_id: str, body: dict) -> httpx.Response:
        ds = self.data_sources[ds_id]
        for name, cfg in body.get("properties", {}).items():
            if set(cfg) == {"name"}:
                prop = ds["properties"].pop(name)
                prop["name"] = cfg["name"]
                ds["properties"][cfg["name"]] = prop
                continue
            ptype = next(k for k in cfg if k not in ("name", "type"))
            if ptype == "relation":
                rel = cfg["relation"]
                target = rel.get("data_source_id")
                if not target or target not in self.data_sources:
                    return _err(400, "validation_error", "relation needs a valid data_source_id")
                synced = f"Related to {ds['title']} ({name})"
                ds["properties"][name] = {
                    "id": _id()[:4],
                    "name": name,
                    "type": "relation",
                    "relation": {
                        "data_source_id": target,
                        "database_id": self.data_sources[target]["database_id"],
                        "type": "dual_property",
                        "dual_property": {"synced_property_name": synced},
                    },
                }
                self.data_sources[target]["properties"][synced] = {
                    "id": _id()[:4],
                    "name": synced,
                    "type": "relation",
                    "relation": {
                        "data_source_id": ds_id,
                        "database_id": ds["database_id"],
                        "type": "dual_property",
                        "dual_property": {"synced_property_name": name},
                    },
                }
                continue
            ds["properties"][name] = {
                "id": _id()[:4],
                "name": name,
                "type": ptype,
                ptype: cfg[ptype],
            }
        return self._ok(self._ds_obj(ds_id))

    # -- pages ------------------------------------------------------------

    def _validate(self, ds_id: str, props: dict) -> httpx.Response | None:
        schema = self.data_sources[ds_id]["properties"]
        for name, value in props.items():
            if name not in schema:
                return _err(400, "validation_error", f"{name} is not a property that exists")
            expected = schema[name]["type"]
            if expected not in value:
                return _err(
                    400,
                    "validation_error",
                    f"{name} is expected to be {expected}, got {list(value)}",
                )
        return None

    def _create_page(self, body: dict) -> httpx.Response:
        parent = body.get("parent", {})
        if parent.get("type") == "page_id":
            return self._create_child_page(parent["page_id"], body)
        if parent.get("type") != "data_source_id":
            return _err(400, "validation_error", "parent must be a data_source_id in 2025-09-03")
        ds_id = parent["data_source_id"]
        if ds_id not in self.data_sources:
            return _err(404, "object_not_found", ds_id)
        problem = self._validate(ds_id, body["properties"])
        if problem:
            return problem
        page_id = _id()
        self.pages[page_id] = {"ds": ds_id, "properties": {}, "last_edited_time": "t0"}
        self._apply(page_id, body["properties"])
        return self._ok(self._page_obj(page_id))

    def _update_page(self, page_id: str, body: dict) -> httpx.Response:
        page = self.pages[page_id]
        problem = self._validate(page["ds"], body.get("properties", {}))
        if problem:
            return problem
        self._apply(page_id, body.get("properties", {}))
        page["last_edited_time"] = f"t{len(self.calls)}"
        return self._ok(self._page_obj(page_id))

    def _apply(self, page_id: str, props: dict) -> None:
        page = self.pages[page_id]
        schema = self.data_sources[page["ds"]]["properties"]
        for name, value in props.items():
            page["properties"][name] = copy.deepcopy(value)
            if schema[name]["type"] != "relation":
                continue
            target_ds = schema[name]["relation"]["data_source_id"]
            mirror = next(
                n
                for n, p in self.data_sources[target_ds]["properties"].items()
                if p["type"] == "relation" and p["relation"]["data_source_id"] == page["ds"]
            )
            for ref in value["relation"]:
                other = self.pages[ref["id"]]["properties"].setdefault(mirror, {"relation": []})
                if {"id": page_id} not in other["relation"]:
                    other["relation"].append({"id": page_id})

    def _page_obj(self, page_id: str) -> dict:
        page = self.pages[page_id]
        schema = self.data_sources[page["ds"]]["properties"]
        out = {}
        for name, prop in schema.items():
            ptype = prop["type"]
            value = copy.deepcopy(page["properties"].get(name, {}).get(ptype))
            if ptype in ("title", "rich_text"):
                value = [dict(v, plain_text=v["text"]["content"]) for v in value or []]
            if ptype in ("relation", "multi_select") and value is None:
                value = []
            out[name] = {"id": prop["id"], "type": ptype, ptype: value}
        return {
            "object": "page",
            "id": page_id,
            "properties": out,
            "parent": {"type": "data_source_id", "data_source_id": page["ds"]},
            "last_edited_time": page["last_edited_time"],
            "url": f"https://notion.so/{page_id}",
        }

    def _query(self, ds_id: str, body: dict) -> httpx.Response:
        if ds_id not in self.data_sources:
            return _err(404, "object_not_found", ds_id)
        rows = [p for p in self.pages if self.pages[p]["ds"] == ds_id]
        flt = body.get("filter")
        if flt and "rich_text" in flt:
            wanted = flt["rich_text"]["equals"]
            rows = [
                p
                for p in rows
                if "".join(
                    t["text"]["content"]
                    for t in self.pages[p]["properties"].get(flt["property"], {}).get("rich_text", [])
                )
                == wanted
            ]
        size = body.get("page_size", 100)
        start = int(body.get("start_cursor") or 0)
        chunk = rows[start : start + size]
        more = start + size < len(rows)
        return self._ok(
            {
                "results": [self._page_obj(p) for p in chunk],
                "has_more": more,
                "next_cursor": str(start + size) if more else None,
            }
        )

    def _create_child_page(self, parent_id: str, body: dict) -> httpx.Response:
        if parent_id not in self.children:
            return _err(404, "object_not_found", parent_id)
        page_id = _id()
        title = body["properties"]["title"]["title"][0]["text"]["content"]
        self.children[parent_id].append(
            {
                "object": "block",
                "id": page_id,
                "type": "child_page",
                "child_page": {"title": title},
                "archived": False,
                "in_trash": False,
            }
        )
        self.children[page_id] = []
        return self._ok({"object": "page", "id": page_id})

    def _append_children(self, block_id: str, body: dict) -> httpx.Response:
        if block_id not in self.children:
            return _err(404, "object_not_found", block_id)
        added = []
        for child in body.get("children", []):
            block = copy.deepcopy(child)
            block["id"] = _id()
            for rt in block.get(block["type"], {}).get("rich_text", []):
                rt["plain_text"] = rt["text"]["content"]
            self.children[block_id].append(block)
            added.append(block)
        return self._ok({"object": "list", "results": added})

    # -- helpers for assertions -------------------------------------------

    def ds_by_title(self, title: str) -> dict:
        return next(ds for ds in self.data_sources.values() if ds["title"] == title)
