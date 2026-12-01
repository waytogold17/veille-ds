"""FIRST EPSS API: probability of exploitation in the next 30 days."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from veille.http import Http

EPSS_URL = "https://api.first.org/data/v1/epss"
BATCH = 50  # keeps the query string well under URL length limits


def parse_epss(data: dict[str, Any]) -> dict[str, tuple[float, float]]:
    """cve -> (epss, percentile). The API returns numbers as strings."""
    out = {}
    for row in data.get("data", []):
        try:
            out[row["cve"].upper()] = (float(row["epss"]), float(row.get("percentile", 0)))
        except (KeyError, TypeError, ValueError):
            continue
    return out


def fetch_epss(http: Http, cves: Iterable[str]) -> dict[str, tuple[float, float]]:
    ids = sorted({c.upper() for c in cves})
    result: dict[str, tuple[float, float]] = {}
    for i in range(0, len(ids), BATCH):
        chunk = ids[i : i + BATCH]
        data = http.get_json(EPSS_URL, params={"cve": ",".join(chunk)}, sample="epss.json")
        result.update({k: v for k, v in parse_epss(data).items() if k in chunk or http.offline})
    return result
