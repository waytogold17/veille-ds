"""NVD CVE API 2.0.

Without an API key NVD allows 5 requests per 30 seconds (50 with a key):
the collector keeps windows small and sleeps between pages. The publication
window of one request cannot exceed 120 days.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from veille.http import Http

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_WINDOW_DAYS = 120
PAGE_SIZE = 2000


@dataclass
class NvdCve:
    id: str
    published: str
    description: str
    cvss: float | None
    severity: str | None
    vector: str | None
    products: set[tuple[str, str]] = field(default_factory=set)  # (vendor, product) from CPE
    references: list[str] = field(default_factory=list)
    status: str = ""


def _best_cvss(metrics: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    """Prefer CVSS v4.0, then v3.1, v3.0, v2; within a version prefer the NVD 'Primary' score."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entries = sorted(entries, key=lambda m: m.get("type") != "Primary")
        data = entries[0].get("cvssData", {})
        severity = data.get("baseSeverity") or entries[0].get("baseSeverity")
        return data.get("baseScore"), severity, data.get("vectorString")
    return None, None, None


def _products(configurations: list[dict[str, Any]]) -> set[tuple[str, str]]:
    found = set()
    for conf in configurations or []:
        for node in conf.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = match.get("criteria", "").split(":")
                if len(parts) > 5 and match.get("vulnerable", True):
                    found.add((parts[3].lower(), parts[4].lower()))
    return found


def parse_nvd(data: dict[str, Any]) -> list[NvdCve]:
    out = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        descs = cve.get("descriptions", [])
        desc = next((d["value"] for d in descs if d.get("lang") == "en"), "")
        cvss, severity, vector = _best_cvss(cve.get("metrics", {}))
        out.append(
            NvdCve(
                id=cve.get("id", "").upper(),
                published=(cve.get("published") or "")[:10],
                description=desc,
                cvss=cvss,
                severity=severity,
                vector=vector,
                products=_products(cve.get("configurations", [])),
                references=[r["url"] for r in cve.get("references", [])[:5] if "url" in r],
                status=cve.get("vulnStatus", ""),
            )
        )
    return out


def fetch_nvd_recent(
    http: Http,
    start: datetime,
    end: datetime,
    *,
    api_key: str | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> list[NvdCve]:
    if end - start > timedelta(days=MAX_WINDOW_DAYS):
        start = end - timedelta(days=MAX_WINDOW_DAYS)
    headers = {"apiKey": api_key} if api_key else None
    results: list[NvdCve] = []
    index = 0
    while True:
        params = {
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": PAGE_SIZE,
            "startIndex": index,
        }
        data = http.get_json(NVD_URL, params=params, headers=headers, sample="nvd_recent.json")
        results.extend(parse_nvd(data))
        index += int(data.get("resultsPerPage", 0) or 0)
        if http.offline or index >= int(data.get("totalResults", 0) or 0) or not data.get("resultsPerPage"):
            return results
        sleep(0.7 if api_key else 6.5)


def fetch_nvd_by_id(http: Http, cve_id: str, *, api_key: str | None = None) -> NvdCve | None:
    headers = {"apiKey": api_key} if api_key else None
    data = http.get_json(NVD_URL, params={"cveId": cve_id}, headers=headers, sample="nvd_recent.json")
    for cve in parse_nvd(data):
        if cve.id == cve_id.upper():
            return cve
    return None
