"""Offline demo dataset: loading and integrity validation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from veille.notion.schema import BASES, BASES_BY_KEY, RELATIONS, Prop
from veille.security import safe_url

_RESERVED = {"id", "rel"}
_A_SIDE = {(r.a, r.b) for r in RELATIONS}


def load_fixtures(path: Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    errors = validate_fixtures(data)
    if errors:
        raise ValueError("Invalid fixtures:\n- " + "\n- ".join(errors))
    return data


def _check_value(prop: Prop, value: Any) -> str | None:
    if value is None:
        return None
    if prop.type == "select" and value not in prop.options:
        return f"'{value}' not in options of {prop.name}"
    if prop.type == "multi_select":
        bad = [v for v in value if v not in prop.options]
        if bad:
            return f"{bad} not in options of {prop.name}"
    if prop.type == "number" and not isinstance(value, int | float):
        return f"{prop.name} must be a number"
    if prop.type == "number" and prop.number_format == "percent" and not 0 <= value <= 1:
        return f"{prop.name} is a percent and must be within [0, 1]"
    if prop.type == "url" and safe_url(value) is None:
        return f"{prop.name} must be an http(s) URL"
    if prop.type == "checkbox" and not isinstance(value, bool):
        return f"{prop.name} must be a boolean"
    return None


def validate_fixtures(data: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    ids: dict[str, str] = {}
    for base in BASES:
        props = {p.name: p for p in base.props}
        for record in data.get(base.key, []):
            rid = record.get("id")
            if not rid:
                errors.append(f"{base.key}: record without id")
                continue
            if rid in ids:
                errors.append(f"duplicate id {rid}")
            ids[rid] = base.key
            if not record.get(base.title_prop):
                errors.append(f"{rid}: missing title '{base.title_prop}'")
            for name, value in record.items():
                if name in _RESERVED:
                    continue
                if name not in props:
                    errors.append(f"{rid}: unknown property '{name}'")
                    continue
                problem = _check_value(props[name], value)
                if problem:
                    errors.append(f"{rid}: {problem}")

    for base in BASES:
        for record in data.get(base.key, []):
            for target, refs in (record.get("rel") or {}).items():
                if target not in BASES_BY_KEY:
                    errors.append(f"{record['id']}: unknown relation target '{target}'")
                    continue
                if (base.key, target) not in _A_SIDE:
                    errors.append(
                        f"{record['id']}: relation {base.key}->{target} must be declared on the '{target}' side"
                    )
                for ref in refs:
                    if ids.get(ref) != target:
                        errors.append(f"{record['id']}: dangling reference {ref} ({target})")
    return errors
