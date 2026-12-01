"""Alerts on actively exploited vulnerabilities that touch the inventory.

Webhook payloads: Discord ({"content"}) when the URL is a Discord webhook,
otherwise {"text"} which Slack and Teams incoming webhooks / workflows accept.
Every alert is also appended to <state_dir>/alerts.log, so the demo shows
alerts even without a webhook. Alerts are de-duplicated per CVE.
"""

from __future__ import annotations

import logging
from pathlib import Path

from veille.http import Http, SourceError
from veille.store import Store, utcnow

log = logging.getLogger(__name__)


def send_alert(
    store: Store,
    http: Http | None,
    *,
    key: str,
    message: str,
    webhook: str | None,
    log_dir: Path,
) -> bool:
    """Send once per key. Returns True when the alert is new."""
    if store.get_meta(f"alerted:{key}"):
        return False
    log_dir.mkdir(parents=True, exist_ok=True)
    with (log_dir / "alerts.log").open("a", encoding="utf-8") as fh:
        fh.write(f"{utcnow()} {message}\n")
    delivered = "log"
    if webhook and http is not None and not http.offline:
        payload = {"content": message} if "discord.com" in webhook else {"text": message}
        try:
            http.post_json(webhook, payload)
            delivered = "webhook"
        except SourceError as exc:
            log.warning("alert webhook failed: %s", exc)
    store.set_meta(f"alerted:{key}", f"{utcnow()} {delivered}")
    return True


def read_alerts(log_dir: Path, limit: int = 20) -> list[str]:
    path = log_dir / "alerts.log"
    if not path.is_file():
        return []
    return path.read_text(encoding="utf-8").splitlines()[-limit:][::-1]
