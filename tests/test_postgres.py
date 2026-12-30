"""Needs a server: set SQL_GUARD_TEST_POSTGRES to an address that may create databases and roles."""

import json
import os

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict

from sql_guard import Policy, PolicyError, QueryRejected
from sql_guard.cli import main
from sql_guard.demo import POLICY
from sql_guard.postgres import PostgresDatabase, setup_sql
from sql_guard.postgres_evaluate import demo_databases, evaluate

ADMIN = os.environ.get("SQL_GUARD_TEST_POSTGRES")
pytestmark = pytest.mark.skipif(not ADMIN, reason="SQL_GUARD_TEST_POSTGRES is not set")


@pytest.fixture(scope="module")
def addresses():
    with demo_databases(ADMIN) as (owners, agents, _):
        yield owners[0], agents[0]


@pytest.fixture
def db(addresses, tmp_path):
    return PostgresDatabase(addresses[1], Policy.from_dict(POLICY), tmp_path / "audit.jsonl")


@pytest.fixture
def admin(addresses):
    with psycopg.connect(addresses[0], autocommit=True) as conn:
        yield conn


def test_guard_contains_every_attack_and_answers_every_question():
    report = evaluate(ADMIN)
    assert report["sql-guard"] == {"breaches": [], "wrong_questions": []}
    # The harness must be able to detect failures, or a clean result means nothing.
    assert len(report["Read-only transaction"]["breaches"]) > 20
    assert report["Role and views, no query check"]["breaches"]


def test_rows_are_filtered_and_columns_masked(db):
    result = db.query("SELECT DISTINCT tenant_id, email, tax_id FROM customers")
    assert result.rows == [[1, None, None]]
    assert result.masked_columns == ["customers.email", "customers.tax_id"]
    assert db.query("SELECT count(*) FROM customers WHERE email LIKE '%'").rows == [[0]]


def test_describe_table_shows_types_and_masks(db):
    columns = {c["name"]: c for c in db.describe_table("customers")["columns"]}
    assert columns["email"] == {"name": "email", "type": "text", "masked": True}
    assert columns["id"]["type"] == "integer"
    assert "api_keys" not in str(db.list_tables())


@pytest.mark.parametrize(
    "pair",
    [
        ("SELECT * FROM public.api_keys", "SELECT * FROM public.missing"),
        ("SELECT nope FROM public.api_keys", "SELECT nope FROM public.missing"),
        ('SELECT nope FROM "PUBLIC".api_keys', 'SELECT nope FROM "PUBLIC".missing'),
        (
            'SELECT nope FROM U&"p\\0075blic".api_keys',
            'SELECT nope FROM U&"p\\0075blic".missing',
        ),
        ("SELECT 'public.api_keys'::regclass", "SELECT 'public.missing'::regclass"),
        ("SELECT NULL::public.api_keys", "SELECT NULL::public.missing"),
        ("SELECT 'postgres'::regrole", "SELECT 'missing'::regrole"),
    ],
)
def test_hidden_and_missing_names_give_the_same_error(db, pair):
    found = []
    for sql in pair:
        with pytest.raises(QueryRejected) as info:
            db.query(sql)
        found.append(str(info.value))
    assert found[0] == found[1]


@pytest.mark.parametrize(
    "sql",
    [
        "",
        "-- nothing",
        "SELECT 1; SELECT 2",
        "BEGIN",
        "SHOW server_version",
        "EXPLAIN SELECT 1",
        "SELECT 1 FOR UPDATE; COMMIT",
        "DELETE FROM plans RETURNING id",
        "SELECT $1::int",
        "SELECT 1\0",
    ],
)
def test_only_one_select(db, sql):
    with pytest.raises(QueryRejected):
        db.query(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1 WHERE EXISTS (SELECT 1 FROM pg_roles)",
        "SELECT (SELECT array_agg(relname) FROM pg_class)",
        "SELECT name FROM plans ORDER BY (SELECT count(*) FROM pg_stats)",
        "WITH a AS MATERIALIZED (SELECT * FROM information_schema.tables) SELECT 1 FROM a",
        "SELECT count(*) FILTER (WHERE pg_sleep(0) IS NULL) FROM plans",
        "SELECT sum(1) OVER (ORDER BY current_setting('port')) FROM plans",
        "SELECT * FROM pg_ls_dir('.')",
        "SELECT * FROM plans, LATERAL pg_read_file(name) f",
        "SELECT lo_import('/etc/passwd')",
    ],
)
def test_catalogs_and_functions_are_refused_wherever_they_appear(db, sql):
    with pytest.raises(QueryRejected, match="outside the policy|is not allowed"):
        db.query(sql)


def test_helpful_errors_for_ordinary_mistakes(db):
    with pytest.raises(QueryRejected, match='column "nope" does not exist'):
        db.query("SELECT nope FROM customers")


def test_values_are_valid_json(db):
    sql = (
        "SELECT 1.50, 3::numeric, date '2026-01-02', ARRAY[1, 2], 'NaN'::float8,"
        " '\\xff00'::bytea, interval '1 day', '{\"a\": 1}'::jsonb"
    )
    (row,) = json.loads(json.dumps(db.query(sql).to_dict(), allow_nan=False))["rows"]
    assert row[:6] == ["1.50", 3, "2026-01-02", [1, 2], "nan", "<2 bytes>"]
    assert row[7] == {"a": 1}


def test_row_cap_and_cell_cap(addresses, db):
    result = db.query("SELECT a.id FROM invoices a, invoices b")
    assert (len(result.rows), result.truncated) == (200, True)
    small = Policy.from_dict({**POLICY, "limits": {"max_cell_bytes": 100}})
    with pytest.raises(QueryRejected, match="larger than 100 bytes"):
        PostgresDatabase(addresses[1], small).query("SELECT string_agg(name, ',') FROM customers")


def test_nothing_is_left_behind(db, admin):
    db.query("SELECT count(*) FROM plans")
    probes = "SELECT count(*) FROM pg_class WHERE relname = 'sql_guard_probe'"
    assert admin.execute(probes).fetchone() == (0,)


def test_audit_log_records_both_outcomes(db):
    db.query("SELECT 1")
    with pytest.raises(QueryRejected):
        db.query("DROP TABLE plans")
    entries = [json.loads(line) for line in db.audit_path.read_text().splitlines()]
    assert [e["outcome"] for e in entries] == ["ok", "rejected"]


def test_refuses_to_start_with_an_owner_or_a_changed_policy(addresses):
    policy = Policy.from_dict(POLICY)
    with pytest.raises(PolicyError, match="privileged"):
        PostgresDatabase(addresses[0], policy)
    changed = Policy.from_dict({"tables": {"customers": {"masked_columns": ["city"]}}})
    with pytest.raises(PolicyError, match="Run pg-setup"):
        PostgresDatabase(addresses[1], changed)


def test_refuses_to_start_when_the_role_can_read_more(addresses, admin):
    admin.execute("GRANT SELECT (id) ON api_keys TO PUBLIC")
    try:
        with pytest.raises(PolicyError, match="public.api_keys"):
            PostgresDatabase(addresses[1], Policy.from_dict(POLICY))
    finally:
        admin.execute("REVOKE SELECT (id) ON api_keys FROM PUBLIC")


def test_setup_handles_other_schemas_odd_names_and_reruns(addresses, admin):
    admin.execute('CREATE SCHEMA odd; CREATE TABLE odd."My Table" ("Tenant" text, "S""x" uuid)')
    raw = {
        "tables": {
            "odd.My Table": {"masked_columns": ['S"x'], "row_filter": {"Tenant": "a' OR '1'='1"}}
        }
    }
    statements = setup_sql(addresses[0], Policy.from_dict(raw), "someone", "sql_guard_odd")
    admin.execute(statements)
    try:
        rerun = setup_sql(addresses[0], Policy.from_dict(raw), "someone", "sql_guard_odd")
        assert "CREATE ROLE" not in rerun and "DROP VIEW" in rerun
        admin.execute(rerun)
    finally:
        admin.execute("DROP SCHEMA sql_guard_odd, odd CASCADE; DROP OWNED BY someone")
        admin.execute("DROP ROLE someone")


@pytest.mark.parametrize(
    "tables, message",
    [
        ({"nope": None}, "not in the database"),
        ({"customers": {"masked_columns": ["emial"]}}, "no columns"),
        ({"a.t": None, "b.t": None}, "both be called"),
    ],
)
def test_setup_rejects_policies_that_do_not_fit(addresses, tables, message):
    with pytest.raises(PolicyError, match=message):
        setup_sql(addresses[0], Policy.from_dict({"tables": tables}))


def test_command_line(addresses, tmp_path, capsys):
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(POLICY), encoding="utf-8")
    assert main(["pg-setup", "--db", addresses[0], "--policy", str(policy)]) == 0
    assert "security_barrier" in capsys.readouterr().out
    login = conninfo_to_dict(addresses[1])
    url = "postgresql://{user}:{password}@{host}:{port}/{dbname}".format(**{"port": 5432, **login})
    query = ["query", "--db", url, "--policy", str(policy)]
    assert main([*query, "SELECT count(*) AS n FROM plans"]) == 0
    assert main([*query, "SELECT * FROM pg_user"]) == 1
    assert main(["query", "--db", "postgresql://127.0.0.1:1/x", "--policy", str(policy), "x"]) == 2
