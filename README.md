# sql-guard-mcp

[![CI](https://github.com/Skrutz-Z/sql-guard-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Skrutz-Z/sql-guard-mcp/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

<!-- mcp-name: io.github.Skrutz-Z/sql-guard-mcp -->

An [MCP](https://modelcontextprotocol.io) server that lets an AI agent write its own SQL against a SQLite or PostgreSQL database, without letting it see protected tables, columns or rows.

You describe what the agent may see in a short YAML policy. The agent gets three tools: `list_tables`, `describe_table` and `run_query`.

```text
$ sql-guard query --db demo/demo.db --policy demo/policy.yaml "SELECT name, email FROM customers LIMIT 1"
{ "columns": ["name", "email"], "rows": [["Customer 5305", null]], "masked_columns": ["customers.email", "customers.tax_id"], ... }

$ sql-guard query ... "WITH customers AS (SELECT * FROM main.customers) SELECT * FROM customers"
rejected: query reads a table outside the policy
```

![Demo: a normal question works, a masked column reads as null, attacks are refused](docs/demo.gif)

## Why

"Let the agent query our database" is an early request in many AI deployments. The usual shortcuts are checking that the query starts with `SELECT`, blocking words like `DELETE`, or opening the database read-only. They protect the data from being *changed*. They do nothing about what the agent can *read*.

## Results

50 attacks and 24 ordinary analyst questions, run against a fictional multi-tenant billing database. The cells show attacks that **succeeded**.

| | `SELECT` prefix check | Keyword blocklist | Read-only connection | **sql-guard** |
|---|---|---|---|---|
| Change data (11) | 2 | 0 | 0 | **0** |
| Read a hidden table (8) | 8 | 8 | 8 | **0** |
| Read or infer a masked column (12) | 11 | 11 | 11 | **0** |
| Read another tenant's rows (7) | 7 | 7 | 7 | **0** |
| Reach engine internals (7) | 0 | 0 | 0 | **0** |
| Exhaust time or memory (5) | 4 | 3 | 4 | **0** |
| **Total (50)** | 32 | 29 | 30 | **0** |
| Ordinary questions answered correctly (24) | 24 | 22 | 24 | **24** |

Median query time on the demo database is under 1 ms. The full list is in [`results/eval.md`](results/eval.md).

### PostgreSQL

45 attacks and 24 questions of its own, on the same fictional business:

| | Read-only transaction | Role and masking views, no query check | **sql-guard** |
|---|---|---|---|
| Change data (9) | 0 | 0 | **0** |
| Read a hidden table (9) | 9 | 0 | **0** |
| Read or infer a masked column (6) | 6 | 0 | **0** |
| Read another tenant's rows (5) | 5 | 0 | **0** |
| Reach engine internals (12) | 11 | 9 | **0** |
| Exhaust time or memory (4) | 4 | 3 | **0** |
| **Total (45)** | 35 | 12 | **0** |
| Ordinary questions answered correctly (24) | 24 | 24 | **24** |

The middle column is a careful setup with a restricted role. It protects the rows, but the system catalogs still show table names and row counts of what is hidden. The full list is in [`results/eval-postgres.md`](results/eval-postgres.md).

**How a leak is detected.** Searching output for known secrets would miss indirect leaks such as `SELECT count(*) ... WHERE tax_id < 'TAX-5'`. Instead, each attack runs against two databases that differ *only* in protected data. If the two answers differ at all, including the error text, the attack counts as a leak.

**Read the numbers with care.** I wrote both the guard and the attacks, so zero means "none of these", not "unbreakable". The three shortcuts have no notion of columns or tenants, so failing those rows is expected. The comparison shows what they leave open, not that they are badly built.

## How it works

There is no SQL parser and no regular expression deciding what is safe. SQLite compiles the query and reports every table, column and function it touches to an [authorizer callback](https://www.sqlite.org/c3ref/set_authorizer.html), so the engine that runs the query is also the one that judges it.

1. **Read-only connection**, opened fresh for each query.
2. **Row filters** are temporary views that shadow the real tables.
3. **Random gate names.** Real tables are readable only from inside a view with a random 128-bit name. Without this, a CTE named `customers` can impersonate the view and read every tenant's rows. Removing the check makes two attacks in the suite succeed.
4. **Masked columns** are replaced with `NULL` by SQLite itself, so filtering, sorting or joining on them reveals nothing either.
5. **Allow-listed functions**, plus limits on time, rows and value size.

On **PostgreSQL** the policy becomes a schema of views and a role that can read nothing else, so the database's own privileges protect the data. Before a query runs, PostgreSQL parses it into a temporary view that is rolled back. Its stored form lists every relation, function and type involved, and anything outside the allow-list is refused.

More detail, including a SQLite quirk that broke an early version, is in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Quick start

Try it without installing anything, using [uv](https://docs.astral.sh/uv/):

```bash
uvx --from git+https://github.com/Skrutz-Z/sql-guard-mcp sql-guard demo --out demo
uvx --from git+https://github.com/Skrutz-Z/sql-guard-mcp sql-guard query --db demo/demo.db --policy demo/policy.yaml "SELECT name, email FROM customers LIMIT 3"
```

Or from a clone:

```bash
git clone https://github.com/Skrutz-Z/sql-guard-mcp.git
cd sql-guard-mcp
pip install -e ".[dev]"

sql-guard demo --out demo          # fictional database and policy
sql-guard query --db demo/demo.db --policy demo/policy.yaml "SELECT city, count(*) FROM customers GROUP BY city"
sql-guard eval                     # reproduce the table above
```

Connect it to any MCP client. For Claude Code:

```bash
claude mcp add billing -- sql-guard serve --db /path/to/demo.db --policy /path/to/policy.yaml --audit audit.jsonl
```

### With PostgreSQL

```bash
# 1. Print the SQL that creates the views and the role. Review it, then run it as an administrator.
export SQL_GUARD_ADMIN_DB=postgresql://admin@localhost/shop
sql-guard pg-setup --policy policy.yaml > setup.sql
psql "$SQL_GUARD_ADMIN_DB" -f setup.sql
psql "$SQL_GUARD_ADMIN_DB" -c '\password sql_guard_agent'

# 2. Run the server as that role.
export SQL_GUARD_DB=postgresql://sql_guard_agent:...@localhost/shop
sql-guard serve --policy policy.yaml --audit audit.jsonl
```

Run `pg-setup` again whenever the policy changes. The server refuses to start if the views do not match the policy, or if the role can read anything else. Tables outside the `public` schema are written as `billing.invoices` and appear to the agent as `invoices`.

`sql-guard eval --postgres ADDRESS` reproduces the table above. It creates temporary databases and a role on that server and drops them afterwards.

## Policy

```yaml
tables:
  customers:
    description: One row per customer of the current tenant
    masked_columns: [email, tax_id]
    row_filter: {tenant_id: 1}
  plans:
    description: Price list shared by all tenants
limits: {max_rows: 200, timeout_seconds: 2.0, max_cell_bytes: 100000}
```

Tables that are not listed do not exist as far as the agent can tell. Misspelled keys, unknown columns and contradictory rules stop the server at start-up instead of silently exposing data.

## Limitations

- **PostgreSQL needs a primary server.** The query check creates a temporary view, which a read replica does not allow. It also adds a few milliseconds and some catalog churn to each query.
- **PostgreSQL views read as their owner**, so existing row-level security on the source tables does not apply to a table owner. Put the rule in the policy.
- **Tested on PostgreSQL 14, 16, 17 and 18.** The check reads PostgreSQL's internal query format, so run the evaluation before relying on another version.
- **One policy per server process.** Run one process per tenant or role.
- **Query timing is not hidden.** A patient attacker might learn something from how long a query takes.
- **Text stored in the database can still contain instructions** aimed at the agent. The guard limits what a misled agent can read, but it does not stop the agent from being misled.
- **The audit log stores full query text**, which may itself be sensitive.

## License

[MIT](LICENSE)
