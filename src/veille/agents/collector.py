"""Collector agent: autonomous intake of new threats relevant to the inventory.

Pipeline (each source failure is isolated and reported, the run continues):
    1. CISA KEV catalogue         -> exploited-in-the-wild flags
    2. NVD 2.0 recent CVEs        -> description, CVSS, affected CPEs
       + NVD lookup of KEV additions not in the window (online, capped)
    3. inventory filter           -> keep CVEs touching our assets
    4. FIRST EPSS                 -> exploitation probability
    5. scoring                    -> Gravité with explicit reasons
    6. CERT-FR advisories/alerts  -> French official texts on our assets
    7. store + outbox             -> "Textes" pages (actor agent:collector)
    8. alerts                     -> KEV + inventory hit
Known texts are refreshed (EPSS drift, new KEV flag) instead of duplicated.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from veille.alerts import send_alert
from veille.http import Http, SourceError
from veille.inventory import Asset, Inventory
from veille.scoring import score
from veille.security import md_escape, safe_url
from veille.service import Veille
from veille.sources import (
    KevEntry,
    NvdCve,
    fetch_certfr,
    fetch_epss,
    fetch_kev,
    fetch_nvd_by_id,
    fetch_nvd_recent,
)

ACTOR = "agent:collector"
DEFAULT_LOOKBACK_DAYS = 7
MAX_KEV_LOOKUPS = 20
EPSS_REFRESH_DELTA = 0.05
RANK = {"Critique": 4, "Haute": 3, "Moyenne": 2, "Basse": 1}


@dataclass
class Candidate:
    cve: str
    nvd: NvdCve | None = None
    kev: KevEntry | None = None
    assets: list[Asset] = field(default_factory=list)


@dataclass
class CollectReport:
    created: list[str] = field(default_factory=list)
    refreshed: list[str] = field(default_factory=list)
    known: int = 0
    out_of_scope: list[str] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    window: str = ""

    def summary(self) -> str:
        parts = [
            f"{len(self.created)} nouveaux textes",
            f"{len(self.refreshed)} mis à jour",
            f"{self.known} déjà connus",
            f"{len(self.out_of_scope)} hors périmètre",
        ]
        if self.alerts:
            parts.append(f"{len(self.alerts)} alertes")
        if self.errors:
            parts.append("sources en erreur : " + ", ".join(self.errors))
        return ", ".join(parts)


def _truncate(text: str, n: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= n else text[: n - 1].rstrip() + "…"


def _title(c: Candidate) -> str:
    if c.kev:
        return f"{c.cve} - {c.kev.name}"
    desc = c.nvd.description if c.nvd else ""
    return f"{c.cve} - {_truncate(desc, 110)}"


def _text_props(c: Candidate, epss: float | None, internet: bool) -> tuple[dict[str, Any], Any]:
    cvss = c.nvd.cvss if c.nvd else None
    s = score(cvss, epss, c.kev is not None, internet_facing_asset=internet)
    desc = (c.nvd.description if c.nvd else "") or (c.kev.description if c.kev else "")
    parts = [_truncate(desc, 900)]
    if c.assets:
        parts.append("Actifs concernés : " + ", ".join(a.name for a in c.assets))
    parts.append("Priorité : " + s.explain())
    if c.kev:
        parts.append(f"Action CISA (échéance {c.kev.due_date}) : {_truncate(c.kev.required_action, 250)}")
        if c.kev.ransomware:
            parts.append("Utilisée dans des campagnes de rançongiciel.")
    published = (c.nvd.published if c.nvd else "") or (c.kev.date_added if c.kev else "")
    props = {
        "Titre": _truncate(_title(c), 200),
        "Type": "CVE",
        "Source": "CISA KEV" if c.kev else "NVD",
        "Gravité": s.gravite,
        "CVSS": cvss,
        "EPSS": epss,
        "KEV": c.kev is not None,
        "Date": published or None,
        "Lien": f"https://nvd.nist.gov/vuln/detail/{c.cve}",
        "Résumé": " | ".join(parts),
    }
    return props, s


def collect(
    veille: Veille,
    http: Http,
    *,
    inventory: Inventory | None = None,
    since: datetime | None = None,
    now: datetime | None = None,
    include_out_of_scope: bool = False,
) -> CollectReport:
    settings = veille.settings
    inventory = inventory or Inventory.load(settings.inventory_path)
    now = now or datetime.now(UTC)
    if since is None:
        last = veille.store.get_meta("last_collect")
        since = datetime.fromisoformat(last) if last else now - timedelta(days=DEFAULT_LOOKBACK_DAYS)
    if http.offline:
        since = datetime(2000, 1, 1, tzinfo=UTC)  # samples are a fixed snapshot
    report = CollectReport(window=f"{since.date()} -> {now.date()}")

    kev: dict[str, KevEntry] = {}
    try:
        kev = fetch_kev(http)
    except SourceError as exc:
        report.errors["CISA KEV"] = str(exc)

    candidates: dict[str, Candidate] = {}
    try:
        for nvd_cve in fetch_nvd_recent(http, since, now, api_key=settings.nvd_api_key):
            candidates[nvd_cve.id] = Candidate(nvd_cve.id, nvd=nvd_cve, kev=kev.get(nvd_cve.id))
    except SourceError as exc:
        report.errors["NVD"] = str(exc)

    # KEV additions in the window that NVD did not return (old CVEs newly exploited).
    since_day = since.date().isoformat()
    lookups = 0
    for entry in kev.values():
        if entry.date_added < since_day or entry.cve in candidates:
            continue
        if not inventory.match_kev(entry):
            continue
        nvd = None
        if not http.offline and lookups < MAX_KEV_LOOKUPS:
            lookups += 1
            try:
                nvd = fetch_nvd_by_id(http, entry.cve, api_key=settings.nvd_api_key)
            except SourceError as exc:
                report.errors.setdefault("NVD", str(exc))
        candidates[entry.cve] = Candidate(entry.cve, nvd=nvd, kev=entry)

    in_scope: list[Candidate] = []
    for c in candidates.values():
        assets = inventory.match_cpe(c.nvd.products) if c.nvd else []
        if c.kev:
            assets += [a for a in inventory.match_kev(c.kev) if a not in assets]
        c.assets = assets
        if assets or include_out_of_scope:
            in_scope.append(c)
        else:
            report.out_of_scope.append(c.cve)

    epss: dict[str, tuple[float, float]] = {}
    if in_scope:
        try:
            epss = fetch_epss(http, [c.cve for c in in_scope])
        except SourceError as exc:
            report.errors["EPSS"] = str(exc)

    with veille.store.tx() as conn:
        for c in sorted(in_scope, key=lambda x: x.cve):
            e = epss.get(c.cve, (None, None))[0]
            internet = any(a.internet_facing for a in c.assets)
            props, s = _text_props(c, e, internet)
            existing = veille.store.get("textes", c.cve)
            if existing is None:
                veille.create_record(
                    "textes",
                    c.cve,
                    props,
                    actor=ACTOR,
                    conn=conn,
                    meta={
                        "score": s.value,
                        "reasons": s.reasons,
                        "assets": [a.id for a in c.assets],
                    },
                )
                report.created.append(c.cve)
                if c.kev and c.assets:
                    report.alerts.append(c.cve)
                continue
            report.known += 1
            changes = _refresh(existing.props, props)
            if changes:
                before = {k: existing.props.get(k) for k in changes}
                seen = existing.remote_props if existing.remote_props is not None else existing.props
                existing.props.update(changes)
                veille.store.save(existing, conn)
                veille.store.append_audit(
                    conn,
                    actor=ACTOR,
                    action="refresh",
                    base="textes",
                    key=c.cve,
                    before=before,
                    after=changes,
                    meta={"score": s.value},
                )
                veille.store.enqueue(
                    conn,
                    base="textes",
                    key=c.cve,
                    op="update",
                    payload={"props": changes},
                    base_values={k: seen.get(k) for k in changes},
                )
                report.refreshed.append(c.cve)

    _collect_certfr(veille, http, inventory, report)

    for cve in report.alerts:
        rec = veille.store.get("textes", cve)
        if rec is None:
            continue
        send_alert(
            veille.store,
            http,
            key=cve,
            message=f"[veille-ds] {rec.props.get('Gravité')} - {md_escape(rec.title)} - exploitée (CISA KEV) "
            f"et présente dans l'inventaire. {safe_url(rec.props.get('Lien')) or ''}",
            webhook=settings.alert_webhook,
            log_dir=settings.state_dir,
        )

    with veille.store.tx() as conn:
        veille.store.append_audit(
            conn,
            actor=ACTOR,
            action="collect",
            meta={
                "window": report.window,
                "created": report.created,
                "refreshed": report.refreshed,
                "out_of_scope": len(report.out_of_scope),
                "errors": report.errors,
                "mode": "samples" if http.offline else "live",
            },
        )
        if not http.offline:
            veille.store.set_meta("last_collect", now.isoformat(), conn)
        veille.store.set_meta("last_collect_report", report.summary(), conn)
    return report


def _refresh(current: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Fields worth updating on a known text: new KEV flag, EPSS drift, higher severity."""
    changes: dict[str, Any] = {}
    if new.get("KEV") and not current.get("KEV"):
        changes["KEV"] = True
    old_e, new_e = current.get("EPSS"), new.get("EPSS")
    if new_e is not None and (old_e is None or abs(float(new_e) - float(old_e)) >= EPSS_REFRESH_DELTA):
        changes["EPSS"] = new_e
    if RANK.get(str(new.get("Gravité")), 0) > RANK.get(str(current.get("Gravité")), 0):
        changes["Gravité"] = new["Gravité"]
    return changes


def _collect_certfr(veille: Veille, http: Http, inventory: Inventory, report: CollectReport) -> None:
    try:
        items = fetch_certfr(http)
    except SourceError as exc:
        report.errors["CERT-FR"] = str(exc)
        return
    with veille.store.tx() as conn:
        for item in items:
            if veille.store.get("textes", item.ref):
                report.known += 1
                continue
            assets = inventory.match_text(item.title)
            linked = [r for cve in item.cves if (r := veille.store.get("textes", cve))]
            if not assets and not linked:
                continue
            gravite = max(
                (r.props.get("Gravité") for r in linked),
                key=lambda g: RANK.get(g, 0),
                default="Haute" if item.kind == "alerte" else "Moyenne",
            )
            summary = item.summary
            if item.cves:
                summary += " | CVE citées : " + ", ".join(item.cves)
            if assets:
                summary += " | Actifs concernés : " + ", ".join(a.name for a in assets)
            veille.create_record(
                "textes",
                item.ref,
                {
                    "Titre": _truncate(f"{item.ref} - {item.title}", 200),
                    "Type": "Cyberattaque" if item.kind == "alerte" else "Loi-Avis",
                    "Source": "CERT-FR",
                    "Gravité": gravite,
                    "KEV": False,
                    "Date": item.published or None,
                    "Lien": safe_url(item.link),
                    "Résumé": _truncate(summary, 1500),
                },
                actor=ACTOR,
                conn=conn,
                meta={"cves": item.cves, "assets": [a.id for a in assets]},
            )
            report.created.append(item.ref)
