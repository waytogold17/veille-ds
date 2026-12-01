"""Notion integration (API version 2025-09-03)."""

from veille.notion.client import NOTION_VERSION, NotionClient, NotionError, normalize_id

__all__ = ["NOTION_VERSION", "NotionClient", "NotionError", "normalize_id"]
