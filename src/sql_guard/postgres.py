"""The enforcement layer for PostgreSQL.

The policy is compiled into database objects: a schema of views that filter rows and replace
masked columns with NULL, and a role that can read those views and nothing else. PostgreSQL then
enforces it with its own privileges.

Privileges do not cover the system catalogs or built-in functions, which every role may use. So
each query is first stored as a temporary view that is rolled back afterwards. PostgreSQL's own
parsed form of it lists every relation, function and type the query touches, and anything that is
not allow-listed is refused. As with SQLite, no SQL is parsed here. See docs/ARCHITECTURE.md.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date, datetime, timedelta
from datetime import time as clock
from decimal import Decimal
from pathlib import Path
from typing import Any

import psycopg
from psycopg import errors
from psycopg.pq import ExecStatus
from psycopg.sql import SQL, Identifier, Literal

from .guard import OUTSIDE_POLICY, BaseDatabase, QueryRejected, QueryResult, _jsonable
from .policy import Policy, PolicyError

DEFAULT_SCHEMA = "sql_guard"
DEFAULT_ROLE = "sql_guard_agent"
ONLY_SELECT = "only a single SELECT statement is allowed"
PROBE = "sql_guard_probe"
FIRST_USER_OID = 16384  # objects below this were created by initdb

# Absent on purpose: anything that reads files or settings, sleeps, runs SQL from text, reports on
# the server or builds huge values (pg_read_file, set_config, query_to_xml, repeat, lpad, ...).
ALLOWED_FUNCTIONS = frozenset(
    """
    abs age array_agg array_length avg bool_and bool_or btrim cardinality ceil ceiling char_length
    character_length concat concat_ws count cume_dist date_bin date_part date_trunc dense_rank
    every exp extract first_value floor generate_series initcap isfinite json_agg
    json_build_object jsonb_agg jsonb_build_object lag last_value lead left length like ln log
    lower ltrim make_date max min mod mode now nth_value ntile octet_length percent_rank
    percentile_cont percentile_disc position pow power rank regexp_replace replace right round
    row_number rtrim sign split_part sqrt starts_with stddev stddev_pop stddev_samp string_agg
    strpos substr substring sum timezone to_char to_date to_number to_timestamp trunc unnest upper
    var_pop var_samp variance width_bucket
    """.split()
)

# These types look up database objects by name or number.
LOOKUP_TYPES = """regclass regcollation regconfig regdictionary regnamespace regoper regoperator
    regproc regprocedure regrole regtype""".split()

_HIDDEN = (
    errors.UndefinedTable,
    errors.InvalidSchemaName,
    errors.InsufficientPrivilege,
)


@contextmanager
def _start_up() -> Iterator[None]:
    try:
        yield
    except psycopg.Error as exc:
        raise PolicyError(f"cannot use the database: {exc}") from None


def _split(name: str) -> tuple[str, str]:
    """`billing.invoices` is a table in schema billing. Without a schema it is in public."""
    schema, dot, table = name.rpartition(".")
    return (schema, table) if dot else ("public", name)


def _by_view_name(policy: Policy) -> dict[str, str]:
    """Name the agent uses -> name in the policy."""
    names: dict[str, str] = {}
    for name in policy.tables:
        view = _split(name)[1]
        if view in names:
            raise PolicyError(f"{names[view]!r} and {name!r} would both be called {view!r}")
        names[view] = name
    return names


def fingerprint(policy: Policy) -> str:
    """Identifies the rules, so a changed policy cannot run against outdated views."""
    rules = {
        name: [sorted(t.masked_columns), sorted(t.row_filter.items())]
        for name, t in policy.tables.items()
    }
    digest = hashlib.sha256(json.dumps(rules, sort_keys=True).encode()).hexdigest()
    return f"sql-guard policy {digest}"


def setup_sql(
    admin_dsn: str, policy: Policy, role: str = DEFAULT_ROLE, schema: str = DEFAULT_SCHEMA
) -> str:
    """The SQL an administrator reviews and runs. Nothing is changed by this function."""
    views = _by_view_name(policy)
    target, agent = Identifier(schema), Identifier(role)
    out: list[Any] = []
    with _start_up(), psycopg.connect(admin_dsn) as conn:
        conn.read_only = True
        old = conn.execute(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = %s AND c.relkind = 'v' ORDER BY 1",
            [schema],
        ).fetchall()
        if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", [role]).fetchone():
            out.append(
                SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;").format(
                    agent
                )
            )
        out.append(SQL("CREATE SCHEMA IF NOT EXISTS {};").format(target))
        out += [SQL("DROP VIEW {}.{};").format(target, Identifier(name)) for (name,) in old]
        for view, name in views.items():
            rules = policy.tables[name]
            source_schema, table = _split(name)
            found = conn.execute(
                "SELECT n.nspname, c.relname, a.attname, format_type(a.atttypid, a.atttypmod)"
                " FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
                " JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0"
                " AND NOT a.attisdropped WHERE lower(n.nspname) = %s AND lower(c.relname) = %s"
                " AND c.relkind IN ('r', 'p', 'v', 'm', 'f') ORDER BY c.oid, a.attnum",
                [source_schema, table],
            ).fetchall()
            if not found:
                raise PolicyError(f"table {name!r} is in the policy but not in the database")
            if len({row[:2] for row in found}) > 1:
                raise PolicyError(f"table {name!r} matches tables that differ only in case")
            columns = {row[2].lower(): row[2] for row in found}
            if len(columns) != len(found):
                raise PolicyError(f"table {name!r} has columns that differ only in case")
            if missing := (rules.masked_columns | rules.row_filter.keys()) - columns.keys():
                raise PolicyError(f"table {name!r} has no columns {sorted(missing)}")
            select = SQL(", ").join(
                SQL("NULL::{} AS {}").format(SQL(kind), Identifier(column))
                if column.lower() in rules.masked_columns
                else Identifier(column)
                for _, _, column, kind in found
            )
            where = SQL(" AND ").join(
                SQL("{} = {}").format(Identifier(columns[c]), Literal(v))
                for c, v in rules.row_filter.items()
            )
            out.append(
                SQL(
                    "CREATE VIEW {}.{} WITH (security_barrier) AS\n  SELECT {}\n  FROM {}.{}{};"
                ).format(
                    target,
                    Identifier(view),
                    select,
                    Identifier(found[0][0]),
                    Identifier(found[0][1]),
                    SQL("\n  WHERE {}").format(where) if rules.row_filter else SQL(""),
                )
            )
            out.append(SQL("GRANT SELECT ON {}.{} TO {};").format(target, Identifier(view), agent))
        out += [
            SQL("REVOKE ALL ON SCHEMA {} FROM PUBLIC;").format(target),
            SQL("GRANT USAGE ON SCHEMA {} TO {};").format(target, agent),
            SQL("GRANT TEMPORARY ON DATABASE {} TO {};").format(
                Identifier(conn.info.dbname), agent
            ),
            SQL("COMMENT ON SCHEMA {} IS {};").format(target, Literal(fingerprint(policy))),
        ]
        body = "\n".join(statement.as_string(conn) for statement in out)
    return f"BEGIN;\n{body}\nCOMMIT;\n"


class PostgresDatabase(BaseDatabase):
    """Runs untrusted SQL as a role that can read only the views made by `setup_sql`.

    Every query gets a fresh connection, so no state can leak from one to the next.
    """

    def __init__(
        self,
        dsn: str,
        policy: Policy,
        audit_path: str | Path | None = None,
        schema: str = DEFAULT_SCHEMA,
    ) -> None:
        super().__init__(policy, audit_path)
        self.dsn, self.schema = dsn, schema
        self._names = _by_view_name(policy)
        with _start_up(), self._connect() as conn:
            self._check_role(conn)
            self._views = self._load_views(conn)
            self._load_allowed(conn)

    @contextmanager
    def _connect(self) -> Iterator[psycopg.Connection]:
        milliseconds = max(1, int(self.policy.timeout_seconds * 1000))
        conn = psycopg.connect(self.dsn, connect_timeout=10)
        try:
            conn.execute(
                SQL(
                    "SET search_path = {}; SET statement_timeout = {}; SET lock_timeout = {}"
                ).format(Identifier(self.schema), Literal(milliseconds), Literal(milliseconds))
            )
            conn.commit()
            yield conn
        finally:
            conn.close()

    def _check_role(self, conn: psycopg.Connection) -> None:
        """Refuse to start when the role could read more than the policy says."""
        role, unsafe = conn.execute(
            "SELECT rolname, rolsuper OR rolbypassrls OR rolcreaterole OR rolreplication"
            " FROM pg_roles WHERE rolname = current_user"
        ).fetchone()
        if unsafe:
            raise PolicyError(f"role {role!r} is privileged. Connect as the role from pg-setup")
        member = conn.execute(
            "SELECT r.rolname FROM pg_roles r WHERE r.rolname <> current_user"
            " AND pg_has_role(current_user, r.oid, 'MEMBER') ORDER BY 1 LIMIT 1"
        ).fetchone()
        if member:
            raise PolicyError(f"role {role!r} is a member of {member[0]!r}, which it must not be")
        applied = conn.execute(
            "SELECT obj_description(oid, 'pg_namespace') FROM pg_namespace WHERE nspname = %s",
            [self.schema],
        ).fetchone()
        if not applied or applied[0] != fingerprint(self.policy):
            raise PolicyError("the views in the database do not match this policy. Run pg-setup")
        extra = conn.execute(
            "SELECT n.nspname || '.' || c.relname FROM pg_class c"
            " JOIN pg_namespace n ON n.oid = c.relnamespace"
            " WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND c.oid >= %s"
            " AND n.nspname !~ '^pg_(toast|temp)' AND has_schema_privilege(n.oid, 'USAGE')"
            " AND (has_any_column_privilege(c.oid, 'SELECT')"
            "      OR has_any_column_privilege(c.oid, 'INSERT, UPDATE')"
            "      OR has_table_privilege(c.oid, 'DELETE, TRUNCATE'))"
            " AND NOT (n.nspname = %s AND c.relname = ANY(%s)) ORDER BY 1 LIMIT 5",
            [FIRST_USER_OID, self.schema, list(self._names)],
        ).fetchall()
        if extra:
            names = ", ".join(row[0] for row in extra)
            raise PolicyError(f"role {role!r} can also access {names}. Revoke that first")
        self._other_schemas = [
            row[0].lower()
            for row in conn.execute(
                "SELECT nspname FROM pg_namespace WHERE nspname <> %s AND oid >= 2200"
                " AND nspname !~ '^pg_' AND has_schema_privilege(oid, 'USAGE')",
                [self.schema],
            )
        ]

    def _load_views(self, conn: psycopg.Connection) -> dict[int, str]:
        rows = conn.execute(
            "SELECT c.oid, c.relname, a.attname, format_type(a.atttypid, a.atttypmod)"
            " FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
            " JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped"
            " WHERE n.nspname = %s AND c.relkind = 'v' ORDER BY c.oid, a.attnum",
            [self.schema],
        ).fetchall()
        views = {}
        for oid, view, column, kind in rows:
            views[oid] = view
            self._columns.setdefault(view, []).append((column, kind))
        if missing := self._names.keys() - self._columns.keys():
            raise PolicyError(f"views {sorted(missing)} are missing. Run pg-setup")
        return views

    def _load_allowed(self, conn: psycopg.Connection) -> None:
        functions = conn.execute(
            "SELECT oid FROM pg_proc WHERE oid < %(first)s AND"
            " pronamespace = 'pg_catalog'::regnamespace AND (proname = ANY(%(names)s)"
            " OR oid IN (SELECT castfunc FROM pg_cast)"
            " OR oid IN (SELECT oprcode FROM pg_operator))",
            {"first": FIRST_USER_OID, "names": list(ALLOWED_FUNCTIONS)},
        ).fetchall()
        lookups = conn.execute(
            "SELECT t.oid FROM pg_type t LEFT JOIN pg_type e ON e.oid = t.typelem"
            " WHERE t.typname = ANY(%(names)s) OR e.typname = ANY(%(names)s)",
            {"names": LOOKUP_TYPES},
        ).fetchall()
        # Custom types are fine when a visible column has them.
        own = conn.execute(
            "WITH used AS (SELECT atttypid AS oid FROM pg_attribute WHERE attrelid = ANY(%(v)s)"
            " AND attnum > 0 UNION SELECT reltype FROM pg_class WHERE oid = ANY(%(v)s))"
            " SELECT unnest(ARRAY[t.oid, t.typarray, t.typelem, t.typbasetype]) FROM pg_type t"
            " JOIN used USING (oid)",
            {"v": list(self._views)},
        ).fetchall()
        self._functions = {row[0] for row in functions}
        self._lookup_types = {row[0] for row in lookups}
        self._own_types = {row[0] for row in own}

    def _rules(self, name: str):
        return self.policy.tables[self._names[name]]

    def _run(self, sql: str, started: float) -> QueryResult:
        if "\0" in sql:
            raise QueryRejected(ONLY_SELECT)
        inspected = False
        try:
            with self._connect() as conn:
                used = self._inspect(conn, sql)
                inspected = True
                # The probe view is still uncommitted, and closing the connection discards it.
                conn.execute("SET TRANSACTION READ ONLY")
                max_rows = int(self.policy.max_rows)
                with conn.cursor(name="sql_guard_cursor") as cursor:
                    cursor.execute(sql.encode())
                    rows = cursor.fetchmany(max_rows + 1)
                    columns = [d.name for d in cursor.description]
        except psycopg.Error as exc:
            raise QueryRejected(self._explain(exc, sql, inspected)) from None
        values = [[_plain(v) for v in row] for row in rows[:max_rows]]
        limit = int(self.policy.max_cell_bytes)
        if any(len(str(value).encode()) > limit for row in values for value in row):
            raise QueryRejected(f"a value is larger than {limit} bytes")
        return QueryResult(
            columns=columns,
            rows=values,
            truncated=len(rows) > max_rows,
            masked_columns=sorted(
                f"{view}.{column}" for view in used for column in self._rules(view).masked_columns
            ),
            elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
        )

    def _inspect(self, conn: psycopg.Connection, sql: str) -> set[str]:
        """Check what PostgreSQL says the query touches. Returns the views it reads."""
        conn.execute("SELECT 1")  # opens the transaction
        raw, text = conn.pgconn, sql.encode()
        # The extended protocol accepts exactly one statement, so nothing can follow the query.
        self._ok(raw.prepare(b"sql_guard_query", text), conn)
        described = raw.describe_prepared(b"sql_guard_query")
        self._ok(described, conn)
        if not described.nfields:
            raise QueryRejected(ONLY_SELECT)
        # Columns are renamed because a view cannot have two with the same name.
        names = ", ".join(f"c{i}" for i in range(described.nfields)).encode()
        created = raw.exec_params(
            b"CREATE TEMP VIEW " + PROBE.encode() + b" (" + names + b") AS " + text, None
        )
        if created.status != ExecStatus.COMMAND_OK:
            state = created.error_field(psycopg.pq.DiagnosticField.SQLSTATE)
            if state in (b"42601", b"0A000"):  # syntax error or unsupported: not a plain SELECT
                raise QueryRejected(OUTSIDE_POLICY if self._names_hidden(sql) else ONLY_SELECT)
            self._ok(created, conn)
        probe, tree = conn.execute(
            "SELECT c.oid, r.ev_action::text FROM pg_class c JOIN pg_rewrite r ON r.ev_class ="
            " c.oid WHERE c.relname = %s AND c.relnamespace = pg_my_temp_schema()",
            [PROBE],
        ).fetchone()

        def numbers(pattern: str) -> set[int]:
            return {int(n) for n in re.findall(rf":(?:{pattern}) (\d+)", tree)} - {0}

        relations = numbers("relid") - {probe}
        if relations - self._views.keys():
            raise QueryRejected(OUTSIDE_POLICY)
        # A cast to the row type of a hidden table would confirm that the table exists.
        types = numbers(r"\w*type(?:id)?")
        if types & self._lookup_types or any(
            oid >= FIRST_USER_OID and oid not in self._own_types for oid in types
        ):
            raise QueryRejected(OUTSIDE_POLICY)
        if refused := numbers("funcid|aggfnoid|winfnoid|opfuncid") - self._functions:
            name = conn.execute(
                "SELECT proname FROM pg_proc WHERE oid = %s AND oid < %s",
                [min(refused), FIRST_USER_OID],
            ).fetchone()
            raise QueryRejected(f"function {name[0]!r} is not allowed" if name else OUTSIDE_POLICY)
        return {self._views[oid] for oid in relations}

    @staticmethod
    def _ok(result: Any, conn: psycopg.Connection) -> None:
        if result.status not in (ExecStatus.COMMAND_OK, ExecStatus.TUPLES_OK):
            raise errors.error_from_result(result, encoding=conn.info.encoding)

    def _names_hidden(self, sql: str) -> bool:
        """Whether an error about this query could confirm that something hidden exists.

        PostgreSQL resolves names before it checks privileges, so "column x does not exist" about
        public.api_keys would give the table away. Only a query that spells out another schema or
        a lookup type can get there. Matching too much here only makes an error less helpful.
        """
        lowered = sql.lower()
        return (
            "u&" in lowered
            or any(schema in lowered for schema in self._other_schemas)
            or any(kind in lowered for kind in LOOKUP_TYPES)
        )

    def _explain(self, exc: psycopg.Error, sql: str, inspected: bool) -> str:
        if isinstance(exc, errors.QueryCanceled):
            return f"query exceeded {self.policy.timeout_seconds:g}s and was stopped"
        if isinstance(exc, _HIDDEN):
            # Same text for a hidden and a missing table, so errors cannot be used to find names.
            return OUTSIDE_POLICY
        if exc.diag.message_primary is None:
            return "the database is not available"
        if not inspected and self._names_hidden(sql):
            return OUTSIDE_POLICY
        return exc.diag.message_primary


def _plain(value: Any) -> Any:
    """Turn a PostgreSQL value into something JSON can hold without losing precision."""
    if isinstance(value, Decimal):
        whole = value.is_finite() and value.as_tuple().exponent >= 0
        return int(value) if whole and value.adjusted() < 30 else str(value)
    if isinstance(value, (datetime, date, clock)):
        return value.isoformat()
    if isinstance(value, timedelta):
        return str(value)
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, (bytes, memoryview)):
        return _jsonable(bytes(value))
    if value is None or isinstance(value, (bool, int, float, str)):
        return _jsonable(value)
    return str(value)
