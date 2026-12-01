"""CISA Known Exploited Vulnerabilities catalogue.

Official feed first, then the official GitHub mirror (cisagov/kev-data),
which is often reachable from networks that block cisa.gov.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from veille.http import Http, SourceError

KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)


@dataclass(frozen=True)
class KevEntry:
    cve: str
    vendor: str
    product: str
    name: str
    description: str
    date_added: str
    due_date: str
    required_action: str
    ransomware: bool


def parse_kev(data: dict[str, Any]) -> dict[str, KevEntry]:
    entries = {}
    for v in data.get("vulnerabilities", []):
        cve = v.get("cveID", "").strip().upper()
        if not cve:
            continue
        entries[cve] = KevEntry(
            cve=cve,
            vendor=v.get("vendorProject", ""),
            product=v.get("product", ""),
            name=v.get("vulnerabilityName", ""),
            description=v.get("shortDescription", ""),
            date_added=v.get("dateAdded", ""),
            due_date=v.get("dueDate", ""),
            required_action=v.get("requiredAction", ""),
            ransomware=v.get("knownRansomwareCampaignUse", "").lower() == "known",
        )
    return entries


def fetch_kev(http: Http) -> dict[str, KevEntry]:
    errors = []
    for url in KEV_URLS:
        try:
            return parse_kev(http.get_json(url, sample="kev.json"))
        except SourceError as exc:
            errors.append(str(exc))
    raise SourceError("KEV unavailable: " + " | ".join(errors))
