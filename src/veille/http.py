"""HTTP access for the collector, with an offline mode backed by sample files.

Online: GET with timeout, retry on 429/5xx (Retry-After honoured) and a
descriptive User-Agent. Offline (VEILLE_OFFLINE or no network in CI): each
call names a sample file under fixtures/samples/, so the whole pipeline runs
deterministically without network or keys.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import httpx

from veille import __version__

USER_AGENT = f"veille-ds/{__version__} (EPITA course project; CVE watch)"
MAX_RESPONSE_BYTES = 64 * 1024 * 1024  # a full NVD page is well below this


class SourceError(RuntimeError):
    pass


class Http:
    def __init__(
        self,
        *,
        offline: bool,
        samples_dir: Path,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        timeout: float = 30.0,
        retries: int = 3,
    ) -> None:
        self.offline = offline
        self.samples_dir = samples_dir
        self._sleep = sleep
        self._retries = retries
        self._client = httpx.Client(
            transport=transport,
            timeout=timeout,
            headers={"User-Agent": USER_AGENT},
            follow_redirects=True,
        )

    def close(self) -> None:
        self._client.close()

    def _sample(self, name: str) -> str:
        path = self.samples_dir / name
        if not path.is_file():
            raise SourceError(f"offline sample missing: {path}")
        return path.read_text(encoding="utf-8")

    def get_text(
        self,
        url: str,
        *,
        sample: str,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> str:
        if self.offline:
            return self._sample(sample)
        last: Exception | None = None
        for attempt in range(self._retries + 1):
            try:
                resp = self._client.get(url, params=params, headers=headers)
            except httpx.TransportError as exc:
                last = exc
            else:
                if resp.status_code < 400:
                    if len(resp.content) > MAX_RESPONSE_BYTES:
                        raise SourceError(f"GET {url}: response larger than {MAX_RESPONSE_BYTES} bytes")
                    return resp.text
                last = SourceError(f"GET {url} -> HTTP {resp.status_code}")
                if resp.status_code not in (429, 500, 502, 503, 504):
                    break
                retry_after = resp.headers.get("Retry-After", "")
                if retry_after.isdigit():
                    self._sleep(min(int(retry_after), 60))
                    continue
            if attempt < self._retries:
                self._sleep(min(2**attempt * 2, 30))
        raise SourceError(str(last))

    def get_json(self, url: str, *, sample: str, **kwargs: Any) -> Any:
        text = self.get_text(url, sample=sample, **kwargs)
        try:
            return json.loads(text)
        except ValueError as exc:
            raise SourceError(f"invalid JSON from {url}: {exc}") from exc

    def post_json(self, url: str, payload: Any, *, headers: Mapping[str, str] | None = None) -> Any:
        resp = self._client.post(url, json=payload, headers=headers)
        if resp.status_code >= 400:
            raise SourceError(f"POST {url} -> HTTP {resp.status_code}: {resp.text[:200]}")
        return resp.json() if resp.content else {}
