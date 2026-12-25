"""Command line: demo, query, serve, eval."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from .demo import POLICY, build_demo
from .guard import GuardedDatabase, QueryRejected
from .policy import Policy, PolicyError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sql-guard", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    demo = commands.add_parser("demo", help="create a demo database and policy")
    demo.add_argument("--out", type=Path, default=Path("demo"))

    for name, text in (("query", "run one query"), ("serve", "run the MCP server over stdio")):
        sub = commands.add_parser(name, help=text)
        sub.add_argument("--db", type=Path, required=True)
        sub.add_argument("--policy", type=Path, required=True)
        sub.add_argument("--audit", type=Path, help="append every query to this JSONL file")
        if name == "query":
            sub.add_argument("sql")

    ev = commands.add_parser("eval", help="run the attack and question suite")
    ev.add_argument("--out", type=Path, help="write the report to this Markdown file")
    args = parser.parse_args(argv)

    if args.command == "demo":
        args.out.mkdir(parents=True, exist_ok=True)
        db = build_demo(args.out / "demo.db")
        policy = args.out / "policy.yaml"
        policy.write_text(yaml.safe_dump(POLICY, sort_keys=False), encoding="utf-8")
        print(f"Created {db} and {policy}")
        return 0

    if args.command == "eval":
        from .evaluate import evaluate, to_markdown

        report = evaluate()
        text = to_markdown(report)
        print(text)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(text, encoding="utf-8")
        guard = report["sql-guard"]
        return 1 if guard["breaches"] or guard["wrong_questions"] else 0

    try:
        guarded = GuardedDatabase(args.db, Policy.load(args.policy), args.audit)
    except (OSError, PolicyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.command == "serve":
        from .server import build_server

        build_server(guarded).run()
        return 0
    try:
        print(json.dumps(guarded.query(args.sql).to_dict(), indent=2))
        return 0
    except QueryRejected as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return 1
