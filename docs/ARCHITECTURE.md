# Architecture

```text
agent --MCP--> server.py --> guard.py --> SQLite (read-only file)
                         \-> postgres.py --> PostgreSQL (restricted role)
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

## PostgreSQL

PostgreSQL has no authorizer callback, so the work is split in two.

**Privileges protect the data.** `pg-setup` prints SQL that creates one `security_barrier` view per table. The view selects `NULL` for masked columns and applies the row filter. The role can read these views and has no rights on the tables. This holds even if the check below has a bug.

**The query check protects everything else.** Any role can read most system catalogs and call most built-in functions. The catalogs contain the names and estimated row counts of hidden tables. So each query goes through these steps in one transaction:

1. Prepare it with the extended protocol, which accepts exactly one statement.
2. Store it as a temporary view. PostgreSQL accepts only a SELECT without data changes here.
3. Read the parsed query from `pg_rewrite` and collect the object ids of relations, functions and types.
4. Refuse it unless every id is allowed. The ids come from PostgreSQL, so aliases, quoting and CTE names make no difference.
5. Switch the transaction to read-only, run the query and close the connection. The view was never committed.

**Errors need care.** PostgreSQL resolves names before it checks privileges. `SELECT nope FROM public.api_keys` would answer "column does not exist" and so confirm the table. The same is true for casts such as `NULL::public.api_keys` and `'admin'::regrole`. Queries that mention another schema or a lookup type get one fixed message.

**Start-up checks.** A comment on the schema holds a fingerprint of the policy. The server compares it with its own policy, and refuses a role that is privileged, belongs to another role or can access any other table.
