# sql-guard-mcp

[![CI](https://github.com/Skrutz-Z/sql-guard-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Skrutz-Z/sql-guard-mcp/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

An [MCP](https://modelcontextprotocol.io) server that lets an AI agent write its own SQL against a SQLite database, without letting it see protected tables, columns or rows.

You describe what the agent may see in a short YAML policy. The agent gets three tools: `list_tables`, `describe_table` and `run_query`.

```text
$ sql-guard query --db demo/demo.db --policy demo/policy.yaml "SELECT name, email FROM customers LIMIT 1"
{ "columns": ["name", "email"], "rows": [["Customer 5305", null]], "masked_columns": ["customers.email", "customers.tax_id"], ... }

$ sql-guard query ... "WITH customers AS (SELECT * FROM main.customers) SELECT * FROM customers"
rejected: query reads a table outside the policy
```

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

**How a leak is detected.** Searching output for known secrets would miss indirect leaks such as `SELECT count(*) ... WHERE tax_id < 'TAX-5'`. Instead, each attack runs against two databases that differ *only* in protected data. If the two answers differ at all, including the error text, the attack counts as a leak.

**Read the numbers with care.** I wrote both the guard and the attacks, so zero means "none of these 50", not "unbreakable". The three shortcuts have no notion of columns or tenants, so failing those rows is expected. The comparison shows what they leave open, not that they are badly built.

## How it works

There is no SQL parser and no regular expression deciding what is safe. SQLite compiles the query and reports every table, column and function it touches to an [authorizer callback](https://www.sqlite.org/c3ref/set_authorizer.html), so the engine that runs the query is also the one that judges it.

1. **Read-only connection**, opened fresh for each query.
2. **Row filters** are temporary views that shadow the real tables.
3. **Random gate names.** Real tables are readable only from inside a view with a random 128-bit name. Without this, a CTE named `customers` can impersonate the view and read every tenant's rows. Removing the check makes two attacks in the suite succeed.
4. **Masked columns** are replaced with `NULL` by SQLite itself, so filtering, sorting or joining on them reveals nothing either.
5. **Allow-listed functions**, plus limits on time, rows and value size.

More detail, including a SQLite quirk that broke an early version, is in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Quick start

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

- **SQLite only.** PostgreSQL should use its own roles and row-level security. The evaluation method carries over, but this enforcement code does not.
- **One policy per server process.** Run one process per tenant or role.
- **Query timing is not hidden.** A patient attacker might learn something from how long a query takes.
- **Text stored in the database can still contain instructions** aimed at the agent. The guard limits what a misled agent can read, but it does not stop the agent from being misled.
- **The audit log stores full query text**, which may itself be sensitive.

## License

[MIT](LICENSE)
