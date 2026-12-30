"""The enforcement layer for SQLite.

There is no SQL parsing here. SQLite compiles each query and reports every table, column and
function it touches to an authorizer callback, so the engine that runs the query is also the one
that judges it. See docs/ARCHITECTURE.md.
"""

from __future__ import annotations

import json
import math
import secrets
import sqlite3
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .policy import Policy, PolicyError, TablePolicy

# Functions are allow-listed. Anything that can touch files, load code, build huge values or
# report on the engine itself is absent on purpose (load_extension, randomblob, printf, ...).
ALLOWED_FUNCTIONS = frozenset(
    """
    abs avg ceil ceiling coalesce count cume_dist date datetime dense_rank first_value floor
    glob group_concat ifnull iif instr julianday lag last_value lead length like lower ltrim max
    min mod nth_value ntile nullif percent_rank pow power rank replace round row_number rtrim sign
    sqrt strftime string_agg substr substring sum time total trim typeof unixepoch upper
    """.split()
)

OUTSIDE_POLICY = "query reads a table outside the policy"
EXPLAIN_COLUMNS = {
    ("addr", "opcode", "p1", "p2", "p3", "p4", "p5", "comment"),
    ("id", "parent", "notused", "detail"),
}


class QueryRejected(Exception):
    """The query was refused or failed. The message is safe to show to the agent."""


@dataclass(frozen=True)
class QueryResult:
    columns: list[str]
    rows: list[list[Any]]
    truncated: bool
    masked_columns: list[str]
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _quote(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def _literal(value: str | int) -> str:
    return str(value) if isinstance(value, int) else "'" + value.replace("'", "''") + "'"


class BaseDatabase:
    """What the server and the command line need, whichever engine enforces the policy."""

    def __init__(self, policy: Policy, audit_path: str | Path | None = None) -> None:
        self.policy = policy
        self.audit_path = Path(audit_path) if audit_path else None
        self._columns: dict[str, list[tuple[str, str]]] = {}

    def _rules(self, name: str) -> TablePolicy:
        return self.policy.tables[name]

    def _run(self, sql: str, started: float) -> QueryResult:
        raise NotImplementedError

    def list_tables(self) -> list[dict[str, str]]:
        return [{"name": n, "description": self._rules(n).description} for n in self._columns]

    def describe_table(self, table: str) -> dict[str, Any]:
        key = table.strip().lower()
        if key not in self._columns:
            raise QueryRejected(f"unknown table. Available: {', '.join(sorted(self._columns))}")
        rules = self._rules(key)
        return {
            "name": key,
            "description": rules.description,
            "row_filtered": bool(rules.row_filter),
            "columns": [
                {"name": n, "type": t, "masked": n.lower() in rules.masked_columns}
                for n, t in self._columns[key]
            ],
        }

    def query(self, sql: str) -> QueryResult:
        started = time.perf_counter()
        try:
            result = self._run(sql, started)
        except QueryRejected as exc:
            self._audit(sql, "rejected", started, reason=str(exc))
            raise
        self._audit(sql, "ok", started, rows=len(result.rows), masked=result.masked_columns)
        return result

    def _audit(self, sql: str, outcome: str, started: float, **extra: Any) -> None:
        if self.audit_path is None:
            return
        entry = {
            "at": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "outcome": outcome,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
            "sql": sql,
            **extra,
        }
        with self.audit_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


class GuardedDatabase(BaseDatabase):
    """Runs untrusted SQL against a SQLite file under a policy.

    Every query gets a fresh read-only connection, so no state can leak from one to the next.
    """

    def __init__(
        self, path: str | Path, policy: Policy, audit_path: str | Path | None = None
    ) -> None:
        super().__init__(policy, audit_path)
        self.path = Path(path).resolve()
        if not self.path.is_file():
            raise FileNotFoundError(f"database not found: {self.path}")
        self._columns = self._load_columns()

    def _open(self) -> sqlite3.Connection:
        return sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True, isolation_level=None)

    def _load_columns(self) -> dict[str, list[tuple[str, str]]]:
        conn = self._open()
        try:
            columns = {}
            for table, rules in self.policy.tables.items():
                info = conn.execute(f"PRAGMA main.table_info({_quote(table)})").fetchall()
                if not info:
                    raise PolicyError(f"table {table!r} is in the policy but not in the database")
                names = {row[1].lower() for row in info}
                missing = (rules.masked_columns | rules.row_filter.keys()) - names
                if missing:
                    raise PolicyError(f"table {table!r} has no columns {sorted(missing)}")
                primary_key = {r[1].lower() for r in info if r[5] and r[2].upper() == "INTEGER"}
                if primary_key & rules.row_filter.keys():
                    raise PolicyError(f"table {table!r}: cannot filter rows on the primary key")
                columns[table] = [(row[1], row[2]) for row in info]
            return columns
        finally:
            conn.close()

    def _run(self, sql: str, started: float) -> QueryResult:
        conn = self._open()
        gates = self._install_views(conn)
        masked: set[str] = set()
        denials: list[str] = []
        timed_out = False

        def authorize(action, arg1, arg2, database, source):
            if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_RECURSIVE):
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_FUNCTION:
                if (arg2 or "").lower() in ALLOWED_FUNCTIONS:
                    return sqlite3.SQLITE_OK
                denials.append(f"function {arg2!r} is not allowed")
                return sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_READ:
                table, column = (arg1 or "").lower(), (arg2 or "").lower()
                if database == "temp" and (table in self.policy.tables or table in gates.values()):
                    return sqlite3.SQLITE_OK
                # Real tables are readable only from inside their own gate view, whose name is
                # random and therefore cannot be imitated by a CTE or alias in the query.
                if database == "main" and table in gates and source == gates[table]:
                    if column in self.policy.tables[table].masked_columns:
                        masked.add(f"{table}.{column}")
                        return sqlite3.SQLITE_IGNORE  # SQLite substitutes NULL
                    return sqlite3.SQLITE_OK
                # When SQLite flattens an unfiltered view, a query that needs no column, such as
                # count(*), is reported as a direct read of column "". Every row of such a table
                # is visible anyway. Filtered tables never take this path.
                if database == "main" and column == "" and table in gates:
                    if not self.policy.tables[table].row_filter:
                        return sqlite3.SQLITE_OK
                # CTEs and subqueries are reported without a database.
                if database is None:
                    return sqlite3.SQLITE_OK
                denials.append(OUTSIDE_POLICY)
                return sqlite3.SQLITE_DENY
            denials.append("only a single SELECT statement is allowed")
            return sqlite3.SQLITE_DENY

        def check_deadline() -> int:
            nonlocal timed_out
            timed_out = time.perf_counter() - started > self.policy.timeout_seconds
            return int(timed_out)

        try:
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, int(self.policy.max_cell_bytes))
            conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
            conn.set_progress_handler(check_deadline, 1000)
            conn.set_authorizer(authorize)
            cursor = conn.execute(sql)
            if cursor.description is None:
                raise QueryRejected("only a single SELECT statement is allowed")
            # EXPLAIN is not reported to the authorizer, and its output shows storage details.
            if tuple(d[0] for d in cursor.description) in EXPLAIN_COLUMNS:
                raise QueryRejected("EXPLAIN is not allowed")
            max_rows = int(self.policy.max_rows)
            rows = cursor.fetchmany(max_rows + 1)
            # 'masked' covers every masked column of the tables used, selected or not.
            return QueryResult(
                columns=[d[0] for d in cursor.description],
                rows=[[_jsonable(v) for v in row] for row in rows[:max_rows]],
                truncated=len(rows) > max_rows,
                masked_columns=sorted(masked),
                elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
            )
        except (sqlite3.Error, sqlite3.Warning, ValueError, OverflowError) as exc:
            if timed_out:
                message = f"query exceeded {self.policy.timeout_seconds:g}s and was stopped"
            elif denials:
                message = denials[0]
            elif str(exc).startswith("no such table"):
                # Same text as for a hidden table, so errors cannot be used to find its name.
                message = OUTSIDE_POLICY
            else:
                message = str(exc)
            for gate in gates.values():
                message = message.replace(gate, "table")
            raise QueryRejected(message) from None
        finally:
            conn.close()

    def _install_views(self, conn: sqlite3.Connection) -> dict[str, str]:
        """Shadow each permitted table with: temp view -> random gate view -> real table."""
        gates = {}
        for table, rules in self.policy.tables.items():
            gate = f"gate_{secrets.token_hex(16)}"
            where = " AND ".join(
                f"{_quote(c)} = {_literal(v)}" for c, v in rules.row_filter.items()
            )
            conn.execute(
                f"CREATE TEMP VIEW {_quote(gate)} AS SELECT * FROM main.{_quote(table)}"
                + (f" WHERE {where}" if where else "")
            )
            conn.execute(f"CREATE TEMP VIEW {_quote(table)} AS SELECT * FROM temp.{_quote(gate)}")
            gates[table] = gate
        return gates


def _jsonable(value: Any) -> Any:
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)  # JSON has no infinity
    return value
