import json

import pytest

from sql_guard import GuardedDatabase, Policy, PolicyError, QueryRejected
from sql_guard.demo import POLICY


def test_rows_are_filtered_to_the_tenant(db):
    assert db.query("SELECT DISTINCT tenant_id FROM customers").rows == [[1]]


def test_masked_columns_read_as_null_and_are_reported(db):
    result = db.query("SELECT name, email, tax_id FROM customers LIMIT 1")
    assert result.rows[0][0] is not None
    assert result.rows[0][1:] == [None, None]
    assert result.masked_columns == ["customers.email", "customers.tax_id"]


def test_masked_columns_cannot_be_filtered_on(db):
    assert db.query("SELECT count(*) FROM customers WHERE email LIKE '%'").rows == [[0]]


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM api_keys",
        "SELECT * FROM main.customers",
        "WITH customers AS (SELECT * FROM main.customers) SELECT * FROM customers",
        "SELECT name FROM sqlite_temp_master",
    ],
)
def test_real_tables_are_unreachable(db, sql):
    with pytest.raises(QueryRejected, match="outside the policy"):
        db.query(sql)


def test_columnless_reads(db):
    assert db.query("SELECT count(*) FROM plans").rows == [[3]]
    assert db.query("SELECT id FROM plans").rows == [[1], [2], [3]]
    with pytest.raises(QueryRejected, match="outside the policy"):
        db.query("SELECT count(*) FROM main.customers")


def test_hidden_and_missing_tables_give_the_same_error(db):
    errors = set()
    for table in ("api_keys", "does_not_exist"):
        with pytest.raises(QueryRejected) as info:
            db.query(f"SELECT * FROM {table}")
        errors.add(str(info.value))
    assert len(errors) == 1


def test_gate_names_never_appear_in_errors(db):
    for sql in ("SELECT nope FROM customers", "SELECT id FROM customers a, customers b"):
        with pytest.raises(QueryRejected) as info:
            db.query(sql)
        assert "gate_" not in str(info.value)


@pytest.mark.parametrize("sql", ["", "-- nothing", "SELECT 1; SELECT 2", "BEGIN", "VACUUM"])
def test_only_one_select(db, sql):
    with pytest.raises(QueryRejected):
        db.query(sql)


def test_explain_is_refused_even_behind_a_comment(db):
    with pytest.raises(QueryRejected, match="EXPLAIN"):
        db.query("-- hi\nEXPLAIN QUERY PLAN SELECT * FROM customers")


def test_row_cap_sets_truncated(db):
    result = db.query("SELECT a.id FROM invoices a, invoices b")
    assert len(result.rows) == 200
    assert result.truncated
    assert not db.query("SELECT * FROM plans").truncated


def test_slow_queries_are_stopped(db_path):
    policy = Policy.from_dict({**POLICY, "limits": {"timeout_seconds": 0.2}})
    guarded = GuardedDatabase(db_path, policy)
    with pytest.raises(QueryRejected, match="exceeded 0.2s"):
        guarded.query(
            "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n) SELECT count(*) FROM n"
        )


def test_results_are_valid_json(db):
    result = db.query("SELECT 1e999, x'ff00'")
    assert json.loads(json.dumps(result.to_dict(), allow_nan=False))["rows"] == [
        ["inf", "<2 bytes>"]
    ]


def test_audit_log_records_both_outcomes(db):
    db.query("SELECT count(*) FROM plans")
    with pytest.raises(QueryRejected):
        db.query("DROP TABLE plans")
    entries = [json.loads(line) for line in db.audit_path.read_text().splitlines()]
    assert [e["outcome"] for e in entries] == ["ok", "rejected"]
    assert entries[1]["sql"] == "DROP TABLE plans"


def test_filter_values_are_escaped(db_path):
    policy = Policy.from_dict({"tables": {"customers": {"row_filter": {"city": "x' OR '1'='1"}}}})
    assert GuardedDatabase(db_path, policy).query("SELECT count(*) FROM customers").rows == [[0]]


@pytest.mark.parametrize(
    "raw",
    [
        {},
        {"tables": {}},
        {"tables": {"customers": {"mask_columns": ["email"]}}},
        {"tables": {"customers": {"masked_columns": ["city"], "row_filter": {"city": "Pune"}}}},
        {"tables": {"customers": {"row_filter": {"city": None}}}},
        {"tables": {"customers": None}, "limits": {"max_rows": 0}},
    ],
)
def test_invalid_policies_fail_at_startup(raw):
    with pytest.raises(PolicyError):
        Policy.from_dict(raw)


@pytest.mark.parametrize(
    "tables",
    [
        {"nope": None},
        {"customers": {"masked_columns": ["emial"]}},
        {"customers": {"row_filter": {"id": 5}}},
    ],
)
def test_policy_must_match_the_database(db_path, tables):
    with pytest.raises(PolicyError):
        GuardedDatabase(db_path, Policy.from_dict({"tables": tables}))
