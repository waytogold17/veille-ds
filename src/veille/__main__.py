"""Command line: python3 -m veille <command>.

status        mode, store size, outbox, audit integrity
pull          Notion -> local store
push          local outbox -> Notion
collect       run the collector agent
draft         run the drafter agent on prioritised texts
run           collect + draft + push (cron / scheduled job entry point)
verify-audit  check the hash chain (exit code 1 if broken)
export-audit  print the audit log as JSON lines
report        print the executive Markdown report
"""

from __future__ import annotations

import argparse
import json
import sys

from veille.pipeline import run_all, run_collect, run_draft
from veille.report import build_report
from veille.service import Veille


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="veille", description=__doc__.splitlines()[0])
    parser.add_argument(
        "command",
        choices=[
            "status",
            "pull",
            "push",
            "collect",
            "draft",
            "run",
            "verify-audit",
            "export-audit",
            "report",
        ],
    )
    parser.add_argument("--limit", type=int, default=10, help="max texts drafted per run")
    args = parser.parse_args(argv)

    veille = Veille()
    if args.command not in ("pull",):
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
        ok, broken, n = veille.store.verify_audit()
        print(f"{n} entries, chain {'OK' if ok else f'BROKEN at seq {broken}'}")
        return 0 if ok else 1
    elif args.command == "export-audit":
        sys.stdout.write(veille.store.export_audit_jsonl())
    elif args.command == "report":
        sys.stdout.write(build_report(veille.store))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
