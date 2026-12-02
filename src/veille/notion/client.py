"""Thin Notion REST client pinned to API version 2025-09-03.

Design choices:
- Databases are containers; rows live in data sources. Queries and schema
  updates go through /v1/data_sources/{id}, page creation uses a
  data_source_id parent. PATCH /v1/pages/{id} is unchanged.
- Every call goes through a single _request() with retry on 429 (honouring
  Retry-After), 5xx and transport errors, plus a client-side throttle
  (Notion allows roughly 3 requests per second per integration).
- Errors surface as NotionError carrying the HTTP status and Notion code so
  callers never silently ignore a failed write.
"""

from __future__ import annotations

import random
import re
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

import httpx

NOTION_API_URL = "https://api.notion.com"
NOTION_VERSION = "2025-09-03"

RETRYABLE_STATUS = frozenset({409, 429, 500, 502, 503, 504})

_UUID_HEX = re.compile(r"([0-9a-fA-F]{32})")
_UUID_DASHED = re.compile(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})")


class NotionError(RuntimeError):
    """Raised when Notion returns a non-success response after retries."""

    def __init__(self, status: int, code: str, message: str, request: str) -> None:
        super().__init__(f"{request} -> HTTP {status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message
        self.request = request

    @property
    def retryable(self) -> bool:
        return self.status in RETRYABLE_STATUS


def normalize_id(value: str) -> str:
    """Accept a raw id, a dashed uuid or a full Notion URL; return a dashed uuid."""
    # Drop query string and fragment: "?v=<view id>" also looks like a uuid.
    value = value.strip().split("?", 1)[0].split("#", 1)[0]
    dashed = _UUID_DASHED.findall(value)
    if dashed:
        return dashed[-1].lower()
    # URLs end with "<slug>-<32 hex>"; take the last 32-hex run.
    matches = _UUID_HEX.findall(value)
    if not matches:
        raise ValueError(f"Not a Notion id or URL: {value!r}")
    h = matches[-1].lower()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


class NotionClient:
    def __init__(
        self,
        token: str,
        *,
        base_url: str = NOTION_API_URL,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 30.0,
        max_retries: int = 5,
        min_interval: float = 0.34,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not token:
            raise ValueError("A Notion integration token is required")
        self._http = httpx.Client(
            base_url=base_url,
            transport=transport,
            timeout=timeout,
            headers={
                "Authorization": f"Bearer {token}",
                "Notion-Version": NOTION_VERSION,
                "Content-Type": "application/json",
            },
        )
        self._max_retries = max_retries
        self._min_interval = min_interval
        self._sleep = sleep
        self._lock = threading.Lock()
        self._last_call = 0.0

    # -- plumbing ---------------------------------------------------------

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> NotionClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _throttle(self) -> None:
        if self._min_interval <= 0:
            return
        with self._lock:
            wait = self._last_call + self._min_interval - time.monotonic()
            if wait > 0:
                self._sleep(wait)
            self._last_call = time.monotonic()

    def _backoff(self, attempt: int, response: httpx.Response | None) -> float:
        if response is not None:
            retry_after = response.headers.get("Retry-After")
            if retry_after:
                try:
                    return min(float(retry_after), 60.0)
                except ValueError:
                    pass
        # Exponential backoff with jitter, capped at 30 s. Jitter is not security relevant.
        return min(0.5 * (2**attempt), 30.0) + random.uniform(0, 0.25)  # noqa: S311

    def _request(self, method: str, path: str, json: dict | None = None) -> dict[str, Any]:
        label = f"{method} {path}"
        last_exc: Exception | None = None
        for attempt in range(self._max_retries + 1):
            self._throttle()
            response: httpx.Response | None = None
            try:
                response = self._http.request(method, path, json=json)
            except httpx.TransportError as exc:
                last_exc = exc
            else:
                if response.status_code < 400:
                    return response.json() if response.content else {}
                if response.status_code not in RETRYABLE_STATUS:
                    raise self._error(response, label)
                last_exc = self._error(response, label)
            if attempt < self._max_retries:
                self._sleep(self._backoff(attempt, response))
        if isinstance(last_exc, NotionError):
            raise last_exc
        raise NotionError(0, "transport_error", str(last_exc), label) from last_exc

    @staticmethod
    def _error(response: httpx.Response, label: str) -> NotionError:
        try:
            body = response.json()
        except ValueError:
            body = {}
        return NotionError(
            response.status_code,
            body.get("code", "unknown"),
            body.get("message", response.text[:200]),
            label,
        )

    # -- databases (containers) ------------------------------------------

    def create_database(
        self,
        parent_page_id: str,
        title: str,
        properties: dict[str, Any],
        *,
        icon: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "parent": {"type": "page_id", "page_id": parent_page_id},
            "title": [{"type": "text", "text": {"content": title}}],
            "initial_data_source": {"properties": properties},
        }
        if icon:
            body["icon"] = {"type": "emoji", "emoji": icon}
        return self._request("POST", "/v1/databases", body)

    def retrieve_database(self, database_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/databases/{database_id}")

    # -- data sources -----------------------------------------------------

    def retrieve_data_source(self, data_source_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/data_sources/{data_source_id}")

    def update_data_source(self, data_source_id: str, properties: dict[str, Any]) -> dict[str, Any]:
        return self._request("PATCH", f"/v1/data_sources/{data_source_id}", {"properties": properties})

    def query_data_source(
        self,
        data_source_id: str,
        *,
        filter: dict | None = None,
        sorts: list | None = None,
        page_size: int = 100,
    ) -> Iterator[dict[str, Any]]:
        """Yield every page of the data source, following pagination cursors."""
        cursor: str | None = None
        while True:
            body: dict[str, Any] = {"page_size": page_size}
            if filter:
                body["filter"] = filter
            if sorts:
                body["sorts"] = sorts
            if cursor:
                body["start_cursor"] = cursor
            data = self._request("POST", f"/v1/data_sources/{data_source_id}/query", body)
            yield from data.get("results", [])
            if not data.get("has_more"):
                return
            cursor = data.get("next_cursor")

    # -- pages ------------------------------------------------------------

    def create_page(self, data_source_id: str, properties: dict[str, Any]) -> dict[str, Any]:
        body = {
            "parent": {"type": "data_source_id", "data_source_id": data_source_id},
            "properties": properties,
        }
        return self._request("POST", "/v1/pages", body)

    def retrieve_page(self, page_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/pages/{page_id}")

    def update_page(self, page_id: str, properties: dict[str, Any]) -> dict[str, Any]:
        return self._request("PATCH", f"/v1/pages/{page_id}", {"properties": properties})

    def create_child_page(self, parent_page_id: str, title: str) -> dict[str, Any]:
        body = {
            "parent": {"type": "page_id", "page_id": parent_page_id},
            "properties": {"title": {"title": [{"type": "text", "text": {"content": title}}]}},
        }
        return self._request("POST", "/v1/pages", body)

    # -- blocks / search --------------------------------------------------

    def append_paragraphs(self, block_id: str, lines: list[str]) -> dict[str, Any]:
        children = [
            {
                "object": "block",
                "type": "paragraph",
                "paragraph": {"rich_text": [{"type": "text", "text": {"content": line[:2000]}}]},
            }
            for line in lines
        ]
        return self._request("PATCH", f"/v1/blocks/{block_id}/children", {"children": children})

    def list_children(self, block_id: str) -> Iterator[dict[str, Any]]:
        cursor: str | None = None
        while True:
            path = f"/v1/blocks/{block_id}/children?page_size=100"
            if cursor:
                path += f"&start_cursor={cursor}"
            data = self._request("GET", path)
            yield from data.get("results", [])
            if not data.get("has_more"):
                return
            cursor = data.get("next_cursor")
