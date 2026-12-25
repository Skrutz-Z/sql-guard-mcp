# Architecture

```text
agent --MCP--> server.py --> guard.py --> SQLite (read-only file)
                               |  policy.py   what may be seen
                               +- audit.jsonl one line per query
```

## Why not parse the SQL?

A separate parser has to agree with SQLite about every query. Any input the two read differently is a possible bypass. SQLite's authorizer runs while SQLite compiles the statement, so there is only one interpretation.

## Views and gates

For a table `customers` filtered to tenant 1, each connection starts with:

```sql
CREATE TEMP VIEW gate_<random> AS SELECT * FROM main.customers WHERE tenant_id = 1;
CREATE TEMP VIEW customers     AS SELECT * FROM temp.gate_<random>;
```

SQLite looks in the temp schema first, so `customers` in a query means the view. The authorizer receives the name of the view or subquery that caused each read, and allows `main.customers` only when that name is the gate.

The random name matters. SQLite reports a CTE's name in the same field, so with a predictable name this query would read all tenants:

```sql
WITH customers AS (SELECT * FROM main.customers) SELECT * FROM customers
```

Gate names are removed from error messages, and the temp schema is not readable.

## The column-less read

An early version refused `SELECT count(*) FROM plans`. `plans` has no row filter, so SQLite flattens the view into the real table. Because no column is needed, it then reports a direct read of `main.plans` with an empty column name and no source.

That read is now allowed, but only for tables without a row filter, where every row is visible anyway. A row filter normally forces a column read, so filtered tables do not take this path. The exception is a filter on the integer primary key, which SQLite does not count as a column read. Such policies are refused at start-up.

The first version of the evaluation missed this because no question needed it. Four were added.

## Masking returns NULL instead of an error

Returning `SQLITE_IGNORE` makes SQLite read the column as `NULL`. `SELECT *` keeps working, and comparisons, sorting and joins on the column carry no information. The response lists the masked columns of every table used, so the agent knows that `NULL` does not mean "empty".

## EXPLAIN

EXPLAIN is not reported to the authorizer, and its output includes storage page numbers that depend on hidden data. It is recognised by its fixed output columns.

## Error messages

A hidden table and a nonexistent table produce the same error, so names cannot be discovered by guessing.
