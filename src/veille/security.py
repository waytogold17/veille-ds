"""Security helpers: URL allow-listing, Markdown escaping, password hashing.

Everything here is standard library only, so it can be reviewed in isolation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from urllib.parse import urlsplit

# -- URLs ---------------------------------------------------------------------

ALLOWED_SCHEMES = frozenset({"http", "https"})
_CTRL = re.compile(r"[\x00-\x20\x7f]")


def safe_url(value: object) -> str | None:
    """Return the URL if it is a plain http(s) link to a host, else None.

    Links come from external feeds (NVD, CERT-FR) and are rendered as clickable
    links in Streamlit and Notion: javascript:, data:, file: and friends are refused.
    """
    if not isinstance(value, str):
        return None
    url = value.strip()
    if not url or len(url) > 2000 or _CTRL.search(url):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ALLOWED_SCHEMES or not parts.hostname:
        return None
    if parts.username or parts.password:  # https://trusted@evil.example
        return None
    return url


# -- Markdown -------------------------------------------------------------------

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|<>~^$])")


def md_escape(value: object) -> str:
    """Escape untrusted text before it is rendered as Markdown.

    Prevents injected images (tracking pixels), fake links, headings and raw
    HTML in the Streamlit UI and in the executive report.
    """
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ")
    # Break bare autolinks so they render as text, not as clickable links.
    text = re.sub(r"(?i)\b(https?|ftp)://", r"\1[:]//", text)
    return _MD_SPECIAL.sub(r"\\\1", text)


# -- passwords --------------------------------------------------------------------

PBKDF2_ITERATIONS = 600_000  # OWASP Password Storage Cheat Sheet, PBKDF2-HMAC-SHA256
_ALG = "pbkdf2_sha256"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password: str, *, iterations: int = PBKDF2_ITERATIONS) -> str:
    if not password:
        raise ValueError("empty password")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"{_ALG}${iterations}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, encoded: str) -> bool:
    """Constant-time check. Malformed hashes simply fail."""
    try:
        alg, iterations, salt, digest = encoded.split("$")
        if alg != _ALG:
            return False
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), _unb64(salt), int(iterations))
        return hmac.compare_digest(candidate, _unb64(digest))
    except (ValueError, TypeError):
        return False


def parse_users(raw: str | None) -> dict[str, str]:
    """Parse "alice:pbkdf2_sha256$...;bob:pbkdf2_sha256$..." into {user: hash}."""
    users: dict[str, str] = {}
    for chunk in (raw or "").split(";"):
        if ":" not in chunk:
            continue
        name, _, encoded = chunk.strip().partition(":")
        name = name.strip()
        if name and encoded.startswith(_ALG + "$"):
            users[name] = encoded.strip()
    return users
