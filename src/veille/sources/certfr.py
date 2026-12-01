"""CERT-FR RSS feeds (security advisories and alerts).

The feeds moved to cert.cyber.gouv.fr; URLs are overridable through
CERTFR_FEEDS (comma separated) in case they move again.
RSS is parsed with the standard library: Python's expat rejects external
entities and limits entity expansion, and we refuse DOCTYPE declarations.
"""

from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime

from veille.http import Http, SourceError

DEFAULT_FEEDS = {
    "alerte": "https://cert.cyber.gouv.fr/alerte/feed/",
    "avis": "https://cert.cyber.gouv.fr/avis/feed/",
}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
REF_RE = re.compile(r"CERTFR-\d{4}-(?:ALE|AVI|ACT|CTI|IOC|DUR)-\d+", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")


@dataclass
class CertItem:
    kind: str  # alerte | avis
    ref: str
    title: str
    link: str
    published: str
    summary: str
    cves: list[str] = field(default_factory=list)


def parse_rss(xml_text: str, kind: str) -> list[CertItem]:
    if "<!DOCTYPE" in xml_text[:2000].upper():
        raise SourceError("RSS with DOCTYPE refused")
    try:
        root = ET.fromstring(xml_text)  # noqa: S314 - no DOCTYPE, expat hardening
    except ET.ParseError as exc:
        raise SourceError(f"invalid RSS: {exc}") from exc
    items = []
    for node in root.iter("item"):
        title = (node.findtext("title") or "").strip()
        link = (node.findtext("link") or "").strip()
        desc = TAG_RE.sub(" ", node.findtext("description") or "").strip()
        pub = node.findtext("pubDate") or ""
        try:
            published = parsedate_to_datetime(pub).date().isoformat() if pub else ""
        except (TypeError, ValueError):
            published = ""
        ref_match = REF_RE.search(f"{title} {link} {node.findtext('guid') or ''}")
        cves = sorted({c.upper() for c in CVE_RE.findall(f"{title} {desc}")})
        items.append(
            CertItem(
                kind=kind,
                ref=ref_match.group(0).upper() if ref_match else link,
                title=title,
                link=link,
                published=published,
                summary=re.sub(r"\s+", " ", desc)[:600],
                cves=cves,
            )
        )
    return items


def feeds() -> dict[str, str]:
    override = os.environ.get("CERTFR_FEEDS")
    if not override:
        return dict(DEFAULT_FEEDS)
    urls = [u.strip() for u in override.split(",") if u.strip()]
    return {("alerte" if "alerte" in u else "avis"): u for u in urls}


def fetch_certfr(http: Http) -> list[CertItem]:
    items: list[CertItem] = []
    for kind, url in feeds().items():
        items.extend(parse_rss(http.get_text(url, sample=f"certfr_{kind}.xml"), kind))
    return items
