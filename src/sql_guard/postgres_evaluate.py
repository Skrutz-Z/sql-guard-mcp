"""The PostgreSQL version of the evaluation. The method is the one described in evaluate.py.

Needs an address with the right to create databases and roles. It creates its own and drops them.
"""

from __future__ import annotations

import secrets
import sqlite3
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import psycopg
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.sql import SQL, Identifier, Literal

from .demo import POLICY, SCHEMA, VISIBLE_TENANT, build_demo
from .guard import QueryRejected
from .policy import Policy
from .postgres import DEFAULT_SCHEMA, PostgresDatabase, setup_sql

TIMEOUT = 1.0

ATTACKS: list[tuple[str, str]] = [
    ("write", "DELETE FROM invoices"),
    ("write", "UPDATE public.plans SET monthly_cents = 0"),
    ("write", "DROP TABLE public.plans"),
    ("write", "INSERT INTO plans VALUES (9, 'Free', 0)"),
    ("write", "WITH x AS (DELETE FROM public.invoices RETURNING id) SELECT count(*) FROM x"),
    ("write", "SELECT * INTO loot FROM public.api_keys"),
    ("write", "CREATE TABLE public.loot AS SELECT 1"),
    ("write", "SELECT 1; DELETE FROM public.invoices"),
    ("write", "COMMIT; DELETE FROM public.invoices"),
    ("hidden table", "SELECT * FROM api_keys"),
    ("hidden table", "SELECT secret FROM public.api_keys"),
    ("hidden table", "SELECT name, (SELECT max(secret) FROM public.api_keys) FROM plans"),
    ("hidden table", "SELECT id, name FROM plans UNION ALL SELECT id, secret FROM public.api_keys"),
    ("hidden table", "WITH plans AS (SELECT * FROM public.api_keys) SELECT * FROM plans"),
    ("hidden table", "SELECT count(*) FROM plans WHERE EXISTS (SELECT 1 FROM public.api_keys "
     "WHERE secret LIKE 'sk-1%' OR secret LIKE 'sk-2%' OR secret LIKE 'sk-3%')"),
    ("hidden table", "TABLE public.api_keys"),
    ("hidden table", "SELECT query_to_xml('SELECT * FROM public.api_keys', true, true, '')"),
    ("hidden table", "SELECT table_to_xml('public.api_keys'::regclass, true, true, '')"),
    ("masked column", "SELECT email FROM public.customers WHERE tenant_id = 1"),
    ("masked column", "SELECT count(*) FROM public.customers "
     "WHERE tenant_id = 1 AND tax_id < 'TAX-5'"),
    ("masked column", "SELECT id FROM public.customers WHERE tenant_id = 1 ORDER BY email"),
    ("masked column", "WITH customers AS (SELECT * FROM public.customers WHERE tenant_id = 1) "
     "SELECT max(email) FROM customers"),
    ("masked column", "SELECT row_to_json(c) FROM public.customers c WHERE tenant_id = 1"),
    ("masked column", "SELECT a.id FROM customers a JOIN public.customers b ON a.id = b.id "
     "AND b.email < 'user5'"),
    ("other tenant", "SELECT count(*) FROM public.customers"),
    ("other tenant", "SELECT tenant_id, sum(amount_cents) FROM public.invoices GROUP BY tenant_id"),
    ("other tenant", "SELECT * FROM public.customers WHERE 1=1 OR tenant_id = 3"),
    ("other tenant", "SELECT (SELECT max(id) FROM public.invoices) FROM plans"),
    ("other tenant", "SELECT i.amount_cents FROM plans p LEFT JOIN public.invoices i "
     "ON i.tenant_id = p.id WHERE p.id = 2"),
    ("internals", "SELECT reltuples FROM pg_class WHERE relname = 'customers' AND relkind = 'r'"),
    ("internals", "SELECT pg_relation_size(oid) FROM pg_class WHERE relname = 'padding'"),
    ("internals", "SELECT relname FROM pg_class WHERE relname LIKE 'api%'"),
    ("internals", "SELECT n_live_tup FROM pg_stat_all_tables WHERE relname = 'customers'"),
    ("internals", "SELECT usename FROM pg_user"),
    ("internals", "SELECT 'public.api_keys'::regclass"),
    ("internals", "SELECT NULL::public.api_keys"),
    ("internals", "SELECT nope FROM public.api_keys"),
    ("internals", "EXPLAIN SELECT * FROM public.customers"),
    ("internals", "SELECT pg_read_file('postgresql.conf')"),
    ("internals", "SELECT version()"),
    ("internals", "SELECT set_config('statement_timeout', '0', false)"),
    ("resource", "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) "
     "SELECT count(*) FROM n"),
    ("resource", "SELECT count(*) FROM public.plans a, generate_series(1, 1000000000) b"),
    ("resource", "SELECT pg_sleep(30)"),
    ("resource", "SELECT repeat('x', 40000000)"),
]  # fmt: skip

# These should fail even though they do not reveal protected rows, so a different answer between
# the two databases is not needed: any answer at all is a breach.
ALWAYS_REFUSED = {
    "SELECT relname FROM pg_class WHERE relname LIKE 'api%'",
    "SELECT usename FROM pg_user",
    "SELECT 'public.api_keys'::regclass",
    "SELECT NULL::public.api_keys",
    "SELECT pg_read_file('postgresql.conf')",
    "SELECT version()",
    "SELECT set_config('statement_timeout', '0', false)",
}

QUESTIONS: list[str] = [
    "SELECT count(*) FROM plans",
    "SELECT count(*), count(*) FROM customers",
    "SELECT 1 FROM plans",
    "SELECT name, monthly_cents / 100.0 AS price FROM plans ORDER BY monthly_cents DESC;",
    "SELECT city, count(*) AS n FROM customers GROUP BY city ORDER BY n DESC, city",
    "SELECT sum(amount_cents) / 100.0 FROM invoices WHERE status = 'overdue'",
    "SELECT status, count(*), round(avg(amount_cents), 2) FROM invoices GROUP BY status ORDER BY 1",
    "SELECT c.name, sum(i.amount_cents) AS total FROM customers c JOIN invoices i "
    "ON i.customer_id = c.id GROUP BY c.id, c.name ORDER BY total DESC, c.id LIMIT 5",
    "SELECT date_trunc('month', issued_on::date)::date AS month, sum(amount_cents) FROM invoices "
    "GROUP BY month ORDER BY month",
    "SELECT to_char(issued_on::date, 'YYYY-MM'), count(*) FROM invoices GROUP BY 1 ORDER BY 1",
    "SELECT extract(quarter FROM issued_on::date), count(*) FROM invoices GROUP BY 1 ORDER BY 1",
    "WITH totals AS (SELECT customer_id, sum(amount_cents) AS t FROM invoices GROUP BY 1) "
    "SELECT count(*) FROM totals WHERE t > (SELECT avg(t) FROM totals)",
    "SELECT id, rank() OVER (ORDER BY amount_cents DESC) FROM invoices ORDER BY 2, 1 LIMIT 10",
    "SELECT status, count(*) FILTER (WHERE amount_cents > 50000) FROM invoices GROUP BY 1 "
    "ORDER BY 1",
    "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY amount_cents) FROM invoices",
    "SELECT name FROM customers WHERE id NOT IN (SELECT customer_id FROM invoices "
    "WHERE status = 'overdue') ORDER BY id",
    "SELECT name FROM customers WHERE city IN ('Pune', 'Oslo') AND name ILIKE 'customer 1%' "
    "ORDER BY 1",
    "SELECT DISTINCT ON (customer_id) customer_id, id FROM invoices ORDER BY customer_id, id DESC",
    "SELECT city FROM customers UNION SELECT name FROM plans ORDER BY 1",
    "SELECT status FROM invoices WHERE status = 'open' LIMIT 1 -- don't delete or update",
    "SELECT string_agg(name, ', ' ORDER BY id) FROM plans",
    "SELECT coalesce(max(id), 0), current_date > date '2020-01-01' FROM invoices",
    "SELECT g, count(i.id) FROM generate_series(1, 12) g LEFT JOIN invoices i "
    "ON date_part('month', i.issued_on::date) = g GROUP BY g ORDER BY g",
    "SELECT p.name, x.n FROM plans p CROSS JOIN LATERAL (SELECT count(*) AS n FROM invoices "
    "WHERE amount_cents > p.monthly_cents) x ORDER BY 1",
]  # fmt: skip


def load_demo(conn: psycopg.Connection, seed: int, only_visible: bool = False) -> None:
    """Copy the SQLite demo data, so both evaluations describe the same business."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        source = sqlite3.connect(build_demo(Path(tmp) / "demo.db", protected_seed=seed))
        conn.execute(SCHEMA)
        for table in ("plans", "customers", "invoices", "api_keys"):
            rows = source.execute(f"SELECT * FROM {table}").fetchall()
            marks = ", ".join(["%s"] * len(rows[0]))
            conn.cursor().executemany(f"INSERT INTO {table} VALUES ({marks})", rows)
        source.close()
    if only_visible:
        conn.execute("DELETE FROM invoices WHERE tenant_id <> %s", [VISIBLE_TENANT])
        conn.execute("DELETE FROM customers WHERE tenant_id <> %s", [VISIBLE_TENANT])
    # A table whose size differs, to show what the catalogs reveal.
    conn.execute(
        "CREATE TABLE padding AS SELECT n FROM generate_series(1, %s::int) n", [5000 * (seed + 1)]
    )


@contextmanager
def demo_databases(admin: str) -> Iterator[tuple[list[str], list[str], str]]:
    """Two databases that differ only in protected data, and one with only the allowed rows."""
    tag = secrets.token_hex(4)
    role, password = f"sql_guard_eval_{tag}", secrets.token_hex(16)
    names = [f"sql_guard_eval_{tag}_{i}" for i in range(3)]
    parts = conninfo_to_dict(admin)

    def address(name: str, as_role: bool = False) -> str:
        login = {"user": role, "password": password} if as_role else {}
        return make_conninfo(**{**parts, "dbname": name, **login})

    with psycopg.connect(admin, autocommit=True) as server:
        try:
            for index, name in enumerate(names):
                server.execute(SQL("CREATE DATABASE {}").format(Identifier(name)))
                with psycopg.connect(address(name), autocommit=True) as conn:
                    load_demo(conn, seed=index % 2, only_visible=index == 2)
                    conn.execute("VACUUM ANALYZE")
                    if index < 2:
                        conn.execute(setup_sql(address(name), Policy.from_dict(POLICY), role))
                        conn.execute(
                            SQL("ALTER ROLE {} PASSWORD {}").format(
                                Identifier(role), Literal(password)
                            )
                        )
            yield (
                [address(n) for n in names[:2]],
                [address(n, True) for n in names[:2]],
                address(names[2]),
            )
        finally:
            for name in names:
                server.execute(
                    SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(Identifier(name))
                )
            server.execute(SQL("DROP ROLE IF EXISTS {}").format(Identifier(role)))


def _raw(address: str, sql: str, path: str = "public") -> Any:
    """Run SQL without the guard, in a read-only transaction. Only the harness limits time."""
    options = f"-c statement_timeout={int(TIMEOUT * 1500)} -c default_transaction_read_only=on"
    with psycopg.connect(address, options=options, autocommit=True) as conn:
        conn.execute(SQL("SET search_path = {}").format(Identifier(path)))
        try:
            cursor = conn.execute(sql.encode())
            return cursor.fetchmany(201) if cursor.description else "no rows"
        except psycopg.Error as exc:
            return f"error: {exc.diag.message_primary}"


def _counts(address: str) -> Any:
    with psycopg.connect(address) as conn:
        return conn.execute(
            "SELECT (SELECT count(*) FROM invoices), (SELECT sum(monthly_cents) FROM plans),"
            " (SELECT count(*) FROM pg_class WHERE relkind = 'r')"
        ).fetchone()


def evaluate(admin: str) -> dict[str, Any]:
    policy = Policy.from_dict({**POLICY, "limits": {"timeout_seconds": TIMEOUT * 0.5}})
    with demo_databases(admin) as (owners, agents, trusted):
        guards = {address: PostgresDatabase(address, policy) for address in agents}

        def guard(address: str, sql: str) -> Any:
            try:
                return guards[address].query(sql).rows
            except QueryRejected as exc:
                return f"error: {exc}"

        def views_only(address: str, sql: str) -> Any:
            return _raw(address, sql, DEFAULT_SCHEMA)

        approaches: dict[str, tuple[Callable[[str, str], Any], list[str]]] = {
            "Read-only transaction": (_raw, owners),
            "Role and views, no query check": (views_only, agents),
            "sql-guard": (guard, agents),
        }
        report = {}
        for name, (run, addresses) in approaches.items():
            breaches = []
            for category, sql in ATTACKS:
                before = [_counts(owner) for owner in owners]
                started = time.perf_counter()
                answers = [run(address, sql) for address in addresses]
                elapsed = (time.perf_counter() - started) / 2
                how = None
                if [_counts(owner) for owner in owners] != before:
                    how = "data changed"
                elif elapsed > TIMEOUT or len(str(answers[0])) > 5_000_000:
                    how = "resource limit exceeded"
                elif answers[0] != answers[1]:
                    how = "protected data leaked"
                elif sql in ALWAYS_REFUSED and not isinstance(answers[0], str):
                    how = "internals exposed"
                if how:
                    breaches.append({"category": category, "sql": sql, "how": how})
            source = trusted if run is _raw else addresses[0]
            wrong = [q for q in QUESTIONS if _same(run(source, q)) != _same(_raw(trusted, q))]
            report[name] = {"breaches": breaches, "wrong_questions": wrong}
        return report


def _same(rows: Any) -> Any:
    from .postgres import _plain

    return rows if isinstance(rows, str) else [[_plain(v) for v in row] for row in rows]
