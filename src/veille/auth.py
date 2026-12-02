"""Reviewer authentication (non-repudiation of human decisions).

Accounts are declared by the administrator as PBKDF2-SHA256 hashes
(python3 -m veille hash-password) in VEILLE_USERS or a [users] table of
.streamlit/secrets.toml. The authenticated login becomes the decision author:
there is no free-text "reviewer" field once accounts exist.

Brute force: 5 failures lock the account for 5 minutes. The lock lives in the
store (not in the browser session), so opening a new tab does not reset it.
Every login success and failure is written to the hash-chained audit log.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from veille.security import hash_password, verify_password
from veille.service import Veille

MAX_FAILURES = 5
LOCK_SECONDS = 300
SESSION_IDLE_SECONDS = 30 * 60
_DUMMY_HASH = hash_password("timing-equaliser", iterations=600_000)


@dataclass
class AuthResult:
    ok: bool
    user: str | None
    message: str


def _lock_state(veille: Veille, user: str) -> tuple[int, float]:
    raw = veille.store.get_meta(f"auth_lock:{user}") or "0|0"
    count, _, until = raw.partition("|")
    return int(count or 0), float(until or 0)


def authenticate(veille: Veille, username: str, password: str, *, now: float | None = None) -> AuthResult:
    now = time.time() if now is None else now
    user = (username or "").strip()[:64]
    users = veille.settings.users
    failures, locked_until = _lock_state(veille, user)
    if locked_until > now:
        wait = int(locked_until - now) + 1
        return AuthResult(False, None, f"Compte temporairement verrouillé, réessayez dans {wait} s.")

    encoded = users.get(user)
    # Always run one PBKDF2 so unknown and known users take the same time.
    valid = verify_password(password or "", encoded or _DUMMY_HASH) and encoded is not None

    with veille.store.tx() as conn:
        if valid:
            veille.store.set_meta(f"auth_lock:{user}", "0|0", conn)
            veille.store.append_audit(conn, actor=user, action="auth:login", meta={"method": "password"})
            return AuthResult(True, user, f"Connecté en tant que {user}.")
        failures += 1
        until = now + LOCK_SECONDS if failures >= MAX_FAILURES else 0
        veille.store.set_meta(f"auth_lock:{user}", f"{0 if until else failures}|{until}", conn)
        veille.store.append_audit(
            conn,
            actor=user or "(vide)",
            action="auth:failure",
            meta={"method": "password", "locked": bool(until)},
        )
    if until:
        return AuthResult(False, None, f"Trop d'échecs : compte verrouillé {LOCK_SECONDS // 60} minutes.")
    return AuthResult(False, None, "Identifiants invalides.")


def logout(veille: Veille, user: str, reason: str = "logout") -> None:
    with veille.store.tx() as conn:
        veille.store.append_audit(conn, actor=user, action=f"auth:{reason}")
