"""Agent loop: collect -> draft -> sync. Used by the CLI, the app and schedulers."""

from __future__ import annotations

from dataclasses import dataclass, field

from veille.agents.collector import CollectReport, collect
from veille.agents.drafter import DraftResult, default_engines, draft_pending
from veille.http import Http
from veille.notion.sync import SyncReport
from veille.service import Veille


@dataclass
class RunReport:
    collect: CollectReport | None = None
    drafts: list[DraftResult] = field(default_factory=list)
    sync: SyncReport | None = None

    def summary(self) -> str:
        parts = []
        if self.collect:
            parts.append("Collecte : " + self.collect.summary())
        if self.drafts:
            engines = sorted({d.engine for d in self.drafts})
            n = sum(len(d.exigences) for d in self.drafts)
            parts.append(f"Rédaction : {n} exigences proposées sur {len(self.drafts)} textes ({', '.join(engines)})")
        if self.sync:
            parts.append("Synchro : " + self.sync.summary())
        return " | ".join(parts)


def make_http(veille: Veille) -> Http:
    return Http(offline=veille.settings.offline, samples_dir=veille.settings.samples_dir)


def run_collect(veille: Veille, http: Http | None = None) -> CollectReport:
    http = http or make_http(veille)
    try:
        return collect(veille, http)
    finally:
        http.close()


def run_draft(veille: Veille, *, limit: int = 10) -> list[DraftResult]:
    return draft_pending(veille, default_engines(veille, offline=veille.settings.offline), limit=limit)


def run_all(veille: Veille, *, draft_limit: int = 10) -> RunReport:
    report = RunReport()
    report.collect = run_collect(veille)
    report.drafts = run_draft(veille, limit=draft_limit)
    report.sync = veille.push()
    return report
