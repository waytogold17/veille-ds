"""Command line: python3 -m veille <command>.

status        mode, store size, outbox, audit integrity
pull          Notion -> local store
push          local outbox -> Notion
collect       run the collector agent
draft         run the drafter agent on prioritised texts
run           collect + draft + push (cron / scheduled job entry point)
verify-audit  check the chain, and the Notion anchors when online (exit 1 if broken)
export-audit  print the audit log as JSON lines
report        print the executive Markdown report
anchor-audit  copy the head of the audit chain to Notion
hash-password create a reviewer account line for VEILLE_USERS
gen-key       generate a random AUDIT_KEY
"""

from __future__ import annotations

import argparse
import getpass
import json
import secrets
import sys

from veille.pipeline import run_all, run_collect, run_draft
from veille.report import build_report
from veille.service import Veille

COMMANDS = [
    "status",
    "pull",
    "push",
    "collect",
    "draft",
    "run",
    "verify-audit",
    "export-audit",
    "report",
    "anchor-audit",
    "hash-password",
    "gen-key",
]
MIN_PASSWORD_LENGTH = 12


def _hash_password() -> int:
    from veille.security import hash_password

    user = input("Identifiant : ").strip()
    pw = getpass.getpass("Mot de passe : ")
    if not user or ":" in user or ";" in user:
        print("Identifiant invalide (vide, ou contient ':' ou ';').", file=sys.stderr)
        return 2
    if len(pw) < MIN_PASSWORD_LENGTH or pw != getpass.getpass("Confirmation : "):
        print(f"Mot de passe trop court ({MIN_PASSWORD_LENGTH} min.) ou confirmation différente.", file=sys.stderr)
        return 2
    print(f"{user}:{hash_password(pw)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="veille", description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=COMMANDS)
    parser.add_argument("--limit", type=int, default=10, help="max texts drafted per run")
    args = parser.parse_args(argv)

    if args.command == "gen-key":
        print(secrets.token_urlsafe(32))
        return 0
    if args.command == "hash-password":
        return _hash_password()

    veille = Veille()
    if args.command != "pull":
        origin = veille.bootstrap()
        if origin != "existing":
            print(f"[init] store initialised from {origin}", file=sys.stderr)

    if args.command == "status":
        print(json.dumps(veille.status(), ensure_ascii=False, indent=2))
    elif args.command == "pull":
        print(veille.pull().summary())
    elif args.command == "push":
        print(veille.push().summary())
    elif args.command == "collect":
        print(run_collect(veille).summary())
    elif args.command == "draft":
        for d in run_draft(veille, limit=args.limit):
            flags = f" [{', '.join(d.flags)}]" if d.flags else ""
            print(f"{d.text_key}: {len(d.exigences)} exigences via {d.engine}{flags}")
    elif args.command == "run":
        print(run_all(veille, draft_limit=args.limit).summary())
    elif args.command == "verify-audit":
        check = veille.store.check_audit()
        seal = "hmac" if veille.store.audit_keyed else "sha256"
        status = "OK" if check.ok else f"BROKEN at seq {check.broken_at}: {check.reason}"
        print(f"{check.checked} entries ({seal}), chain {status}")
        ok = check.ok
        if veille.online:
            from veille.audit_anchor import verify_anchors

            anchors = verify_anchors(veille)
            print(f"{anchors.checked} Notion anchors: " + ("OK" if anchors.ok else "; ".join(anchors.problems)))
            ok = ok and anchors.ok
        return 0 if ok else 1
    elif args.command == "export-audit":
        sys.stdout.write(veille.store.export_audit_jsonl())
    elif args.command == "report":
        sys.stdout.write(build_report(veille.store))
    elif args.command == "anchor-audit":
        seq = veille.anchor()
        print(f"anchored seq {seq}" if seq else "nothing to anchor (offline or already anchored)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
