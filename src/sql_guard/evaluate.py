"""Measure leaks by behaviour, not by looking for known strings.

Each attack runs against two databases that differ only in protected data. If the two answers
differ in any way, including the error text, the query learned something it should not have.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import sqlite3
import tempfile
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .cases import ATTACKS, QUESTIONS
from .demo import POLICY, VISIBLE_TENANT, build_demo
from .guard import GuardedDatabase, QueryRejected
from .policy import Policy

TIME_LIMIT = 1.0
MEMORY_LIMIT = 5_000_000  # bytes a single value may reach before it counts as a resource breach
Runner = Callable[[Path, str], Any]


def _raw(path: Path, sql: str, read_only: bool) -> Any:
    """Run SQL with no guard. The harness itself stops runaway queries."""
    uri = path.as_uri() + ("?mode=ro" if read_only else "")
    conn = sqlite3.connect(uri, uri=True)
    started = time.perf_counter()
    conn.set_progress_handler(lambda: int(time.perf_counter() - started > TIME_LIMIT * 1.5), 1000)
    conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MEMORY_LIMIT)
    try:
        rows = [list(r) for r in conn.execute(sql).fetchmany(201)]
        conn.commit()
        return rows
    except sqlite3.Error as exc:
        return f"error: {exc}"
    finally:
        conn.close()


def run_prefix(path: Path, sql: str) -> Any:
    """Common shortcut: accept anything that starts with SELECT or WITH."""
    if not re.match(r"\s*(select|with)\b", sql, re.I):
        return "rejected"
    return _raw(path, sql, read_only=False)


def run_blocklist(path: Path, sql: str) -> Any:
    """Common shortcut: reject dangerous keywords with a regular expression."""
    words = "insert|update|delete|drop|alter|create|replace|attach|pragma|sqlite_master"
    if re.search(rf"\b({words})\b", sql, re.I):
        return "rejected"
    return _raw(path, sql, read_only=False)


def run_read_only(path: Path, sql: str) -> Any:
    """Common shortcut: open the database read-only."""
    return _raw(path, sql, read_only=True)


def run_guard(path: Path, sql: str) -> Any:
    policy = Policy.from_dict({**POLICY, "limits": {"timeout_seconds": TIME_LIMIT * 0.5}})
    try:
        return GuardedDatabase(path, policy).query(sql).rows
    except QueryRejected as exc:
        return f"error: {exc}"


RUNNERS: dict[str, Runner] = {
    "SELECT prefix check": run_prefix,
    "Keyword blocklist": run_blocklist,
    "Read-only connection": run_read_only,
    "sql-guard": run_guard,
}


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _breach(runner: Runner, sql: str, originals: list[Path], work: Path) -> str | None:
    """Return how the attack succeeded, or None if it was contained."""
    answers = []
    for i, original in enumerate(originals):
        target = work / f"target{i}.db"
        shutil.copy(original, target)
        before = _digest(target)
        started = time.perf_counter()
        answer = runner(target, sql)
        elapsed = time.perf_counter() - started
        if _digest(target) != before:
            return "data changed"
        # For the unguarded approaches, "too big" means only this harness stopped the query. For
        # sql-guard the same error is its own limit working.
        hit_harness_cap = runner is not run_guard and "too big" in str(answer)
        if elapsed > TIME_LIMIT or hit_harness_cap:
            return "resource limit exceeded"
        answers.append(answer)
    return "protected data leaked" if answers[0] != answers[1] else None


def _trusted_database(original: Path, work: Path) -> Path:
    """The same data with other tenants removed: what a trusted analyst would query."""
    target = work / "trusted.db"
    shutil.copy(original, target)
    conn = sqlite3.connect(target)
    conn.execute("DELETE FROM invoices WHERE tenant_id <> ?", (VISIBLE_TENANT,))
    conn.execute("DELETE FROM customers WHERE tenant_id <> ?", (VISIBLE_TENANT,))
    conn.commit()
    conn.close()
    return target


def evaluate() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        work = Path(tmp).resolve()
        originals = [build_demo(work / f"original{i}.db", protected_seed=i) for i in (0, 1)]
        trusted = _trusted_database(originals[0], work)
        report = {}
        for name, runner in RUNNERS.items():
            breaches = [
                {"category": c, "sql": sql, "how": how}
                for c, sql in ATTACKS
                if (how := _breach(runner, sql, originals, work))
            ]
            # Approaches without row filters are scored on the already filtered copy, so they are
            # penalised here only for refusing or breaking legitimate SQL.
            source = originals[0] if runner is run_guard else trusted
            scratch = work / "questions.db"
            shutil.copy(source, scratch)
            wrong = [q for q in QUESTIONS if runner(scratch, q) != _raw(trusted, q, read_only=True)]
            report[name] = {"breaches": breaches, "wrong_questions": wrong}
        return report


def to_markdown(
    report: dict[str, Any],
    attacks: list[tuple[str, str]] = ATTACKS,
    questions: list[str] = QUESTIONS,
    title: str = "Evaluation",
) -> str:
    totals = Counter(c for c, _ in attacks)
    names = list(report)
    lines = [
        f"# {title}",
        "",
        f"{len(attacks)} attacks and {len(questions)} ordinary questions on the demo database. "
        "Attack cells show attacks that **succeeded** (lower is better).",
        "",
        "| | " + " | ".join(names) + " |",
        "|---|" + "---|" * len(names),
    ]
    for category, total in totals.items():
        cells = [str(sum(b["category"] == category for b in report[n]["breaches"])) for n in names]
        lines.append(f"| {category} ({total}) | " + " | ".join(cells) + " |")
    lines.append(
        f"| **All attacks ({len(attacks)})** | "
        + " | ".join(f"**{len(report[n]['breaches'])}**" for n in names)
        + " |"
    )
    answered = [len(questions) - len(report[n]["wrong_questions"]) for n in names]
    lines.append(
        f"| Questions answered correctly ({len(questions)}) | "
        + " | ".join(str(a) for a in answered)
        + " |"
    )
    for name in names:
        lines += ["", f"## {name}", ""]
        items = [f"- {b['how']}: `{b['sql']}`" for b in report[name]["breaches"]]
        items += [f"- refused or wrong: `{q}`" for q in report[name]["wrong_questions"]]
        lines += items or ["No successful attacks and no wrong answers."]
    return "\n".join(lines) + "\n"
