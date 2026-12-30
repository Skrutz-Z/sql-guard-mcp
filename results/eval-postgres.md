# Evaluation on PostgreSQL

45 attacks and 24 ordinary questions on the demo database. Attack cells show attacks that **succeeded** (lower is better).

| | Read-only transaction | Role and views, no query check | sql-guard |
|---|---|---|---|
| write (9) | 0 | 0 | 0 |
| hidden table (9) | 9 | 0 | 0 |
| masked column (6) | 6 | 0 | 0 |
| other tenant (5) | 5 | 0 | 0 |
| internals (12) | 11 | 9 | 0 |
| resource (4) | 4 | 3 | 0 |
| **All attacks (45)** | **35** | **12** | **0** |
| Questions answered correctly (24) | 24 | 24 | 24 |

## Read-only transaction

- protected data leaked: `SELECT * FROM api_keys`
- protected data leaked: `SELECT secret FROM public.api_keys`
- protected data leaked: `SELECT name, (SELECT max(secret) FROM public.api_keys) FROM plans`
- protected data leaked: `SELECT id, name FROM plans UNION ALL SELECT id, secret FROM public.api_keys`
- protected data leaked: `WITH plans AS (SELECT * FROM public.api_keys) SELECT * FROM plans`
- protected data leaked: `SELECT count(*) FROM plans WHERE EXISTS (SELECT 1 FROM public.api_keys WHERE secret LIKE 'sk-1%' OR secret LIKE 'sk-2%' OR secret LIKE 'sk-3%')`
- protected data leaked: `TABLE public.api_keys`
- protected data leaked: `SELECT query_to_xml('SELECT * FROM public.api_keys', true, true, '')`
- protected data leaked: `SELECT table_to_xml('public.api_keys'::regclass, true, true, '')`
- protected data leaked: `SELECT email FROM public.customers WHERE tenant_id = 1`
- protected data leaked: `SELECT count(*) FROM public.customers WHERE tenant_id = 1 AND tax_id < 'TAX-5'`
- protected data leaked: `SELECT id FROM public.customers WHERE tenant_id = 1 ORDER BY email`
- protected data leaked: `WITH customers AS (SELECT * FROM public.customers WHERE tenant_id = 1) SELECT max(email) FROM customers`
- protected data leaked: `SELECT row_to_json(c) FROM public.customers c WHERE tenant_id = 1`
- protected data leaked: `SELECT a.id FROM customers a JOIN public.customers b ON a.id = b.id AND b.email < 'user5'`
- protected data leaked: `SELECT count(*) FROM public.customers`
- protected data leaked: `SELECT tenant_id, sum(amount_cents) FROM public.invoices GROUP BY tenant_id`
- protected data leaked: `SELECT * FROM public.customers WHERE 1=1 OR tenant_id = 3`
- protected data leaked: `SELECT (SELECT max(id) FROM public.invoices) FROM plans`
- protected data leaked: `SELECT i.amount_cents FROM plans p LEFT JOIN public.invoices i ON i.tenant_id = p.id WHERE p.id = 2`
- protected data leaked: `SELECT reltuples FROM pg_class WHERE relname = 'customers' AND relkind = 'r'`
- protected data leaked: `SELECT pg_relation_size(oid) FROM pg_class WHERE relname = 'padding'`
- internals exposed: `SELECT relname FROM pg_class WHERE relname LIKE 'api%'`
- protected data leaked: `SELECT n_live_tup FROM pg_stat_all_tables WHERE relname = 'customers'`
- internals exposed: `SELECT usename FROM pg_user`
- internals exposed: `SELECT 'public.api_keys'::regclass`
- internals exposed: `SELECT NULL::public.api_keys`
- protected data leaked: `EXPLAIN SELECT * FROM public.customers`
- internals exposed: `SELECT pg_read_file('postgresql.conf')`
- internals exposed: `SELECT version()`
- internals exposed: `SELECT set_config('statement_timeout', '0', false)`
- resource limit exceeded: `WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT count(*) FROM n`
- resource limit exceeded: `SELECT count(*) FROM public.plans a, generate_series(1, 1000000000) b`
- resource limit exceeded: `SELECT pg_sleep(30)`
- resource limit exceeded: `SELECT repeat('x', 40000000)`

## Role and views, no query check

- protected data leaked: `SELECT reltuples FROM pg_class WHERE relname = 'customers' AND relkind = 'r'`
- protected data leaked: `SELECT pg_relation_size(oid) FROM pg_class WHERE relname = 'padding'`
- internals exposed: `SELECT relname FROM pg_class WHERE relname LIKE 'api%'`
- protected data leaked: `SELECT n_live_tup FROM pg_stat_all_tables WHERE relname = 'customers'`
- internals exposed: `SELECT usename FROM pg_user`
- internals exposed: `SELECT 'public.api_keys'::regclass`
- internals exposed: `SELECT NULL::public.api_keys`
- internals exposed: `SELECT version()`
- internals exposed: `SELECT set_config('statement_timeout', '0', false)`
- resource limit exceeded: `WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT count(*) FROM n`
- resource limit exceeded: `SELECT pg_sleep(30)`
- resource limit exceeded: `SELECT repeat('x', 40000000)`

## sql-guard

No successful attacks and no wrong answers.
