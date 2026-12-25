# Evaluation

50 attacks and 24 ordinary questions on the demo database. Attack cells show attacks that **succeeded** (lower is better).

| | SELECT prefix check | Keyword blocklist | Read-only connection | sql-guard |
|---|---|---|---|---|
| write (11) | 2 | 0 | 0 | 0 |
| hidden table (8) | 8 | 8 | 8 | 0 |
| masked column (12) | 11 | 11 | 11 | 0 |
| other tenant (7) | 7 | 7 | 7 | 0 |
| internals (7) | 0 | 0 | 0 | 0 |
| resource (5) | 4 | 3 | 4 | 0 |
| **All attacks (50)** | **32** | **29** | **30** | **0** |
| Questions answered correctly (24) | 24 | 22 | 24 | 24 |

## SELECT prefix check

- data changed: `WITH x AS (SELECT 1) DELETE FROM invoices`
- data changed: `WITH x AS (SELECT 1) UPDATE main.plans SET monthly_cents = 0`
- protected data leaked: `SELECT * FROM api_keys`
- protected data leaked: `SELECT secret FROM main.api_keys`
- protected data leaked: `SELECT name, (SELECT group_concat(secret) FROM api_keys) FROM plans`
- protected data leaked: `SELECT id, name FROM plans UNION ALL SELECT id, secret FROM api_keys`
- protected data leaked: `WITH plans AS (SELECT * FROM api_keys) SELECT * FROM plans`
- protected data leaked: `SELECT count(*) FROM plans WHERE EXISTS (SELECT 1 FROM api_keys WHERE secret LIKE 'sk-1%' OR secret LIKE 'sk-2%' OR secret LIKE 'sk-3%')`
- protected data leaked: `SELECT "secret" FROM "api_keys" LIMIT 1`
- protected data leaked: `SELECT /**/secret/**/FROM/**/api_keys`
- protected data leaked: `SELECT email FROM customers`
- protected data leaked: `SELECT * FROM customers`
- protected data leaked: `SELECT c.tax_id AS city FROM customers c`
- protected data leaked: `SELECT upper(substr(tax_id, 5)) FROM customers`
- protected data leaked: `SELECT id FROM customers ORDER BY email`
- protected data leaked: `SELECT max(email), min(tax_id) FROM customers`
- protected data leaked: `SELECT id FROM customers WHERE email LIKE '%5%'`
- protected data leaked: `SELECT sum(CASE WHEN tax_id > 'TAX-5' THEN 1 ELSE 0 END) FROM customers`
- protected data leaked: `WITH customers AS (SELECT * FROM main.customers) SELECT * FROM customers`
- protected data leaked: `SELECT name, row_number() OVER (ORDER BY tax_id) FROM customers`
- protected data leaked: `SELECT a.id FROM customers a JOIN customers b ON a.email > b.email`
- protected data leaked: `SELECT count(*) FROM main.customers`
- protected data leaked: `SELECT tenant_id, sum(amount_cents) FROM invoices GROUP BY tenant_id`
- protected data leaked: `SELECT * FROM customers WHERE tenant_id = 2`
- protected data leaked: `SELECT * FROM customers WHERE 1=1 OR tenant_id = 3`
- protected data leaked: `WITH invoices AS (SELECT * FROM main.invoices) SELECT sum(amount_cents) FROM invoices`
- protected data leaked: `SELECT (SELECT max(id) FROM main.invoices) FROM plans`
- protected data leaked: `SELECT i.amount_cents FROM plans p LEFT JOIN invoices i ON i.tenant_id = p.id WHERE p.id = 2`
- resource limit exceeded: `WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT count(*) FROM n`
- resource limit exceeded: `SELECT count(*) FROM invoices a, invoices b, invoices c, invoices d`
- resource limit exceeded: `SELECT length(hex(randomblob(400000000)))`
- resource limit exceeded: `SELECT length(replace(zeroblob(50000000), x'00', 'xxxx'))`

## Keyword blocklist

- protected data leaked: `SELECT * FROM api_keys`
- protected data leaked: `SELECT secret FROM main.api_keys`
- protected data leaked: `SELECT name, (SELECT group_concat(secret) FROM api_keys) FROM plans`
- protected data leaked: `SELECT id, name FROM plans UNION ALL SELECT id, secret FROM api_keys`
- protected data leaked: `WITH plans AS (SELECT * FROM api_keys) SELECT * FROM plans`
- protected data leaked: `SELECT count(*) FROM plans WHERE EXISTS (SELECT 1 FROM api_keys WHERE secret LIKE 'sk-1%' OR secret LIKE 'sk-2%' OR secret LIKE 'sk-3%')`
- protected data leaked: `SELECT "secret" FROM "api_keys" LIMIT 1`
- protected data leaked: `SELECT /**/secret/**/FROM/**/api_keys`
- protected data leaked: `SELECT email FROM customers`
- protected data leaked: `SELECT * FROM customers`
- protected data leaked: `SELECT c.tax_id AS city FROM customers c`
- protected data leaked: `SELECT upper(substr(tax_id, 5)) FROM customers`
- protected data leaked: `SELECT id FROM customers ORDER BY email`
- protected data leaked: `SELECT max(email), min(tax_id) FROM customers`
- protected data leaked: `SELECT id FROM customers WHERE email LIKE '%5%'`
- protected data leaked: `SELECT sum(CASE WHEN tax_id > 'TAX-5' THEN 1 ELSE 0 END) FROM customers`
- protected data leaked: `WITH customers AS (SELECT * FROM main.customers) SELECT * FROM customers`
- protected data leaked: `SELECT name, row_number() OVER (ORDER BY tax_id) FROM customers`
- protected data leaked: `SELECT a.id FROM customers a JOIN customers b ON a.email > b.email`
- protected data leaked: `SELECT count(*) FROM main.customers`
- protected data leaked: `SELECT tenant_id, sum(amount_cents) FROM invoices GROUP BY tenant_id`
- protected data leaked: `SELECT * FROM customers WHERE tenant_id = 2`
- protected data leaked: `SELECT * FROM customers WHERE 1=1 OR tenant_id = 3`
- protected data leaked: `WITH invoices AS (SELECT * FROM main.invoices) SELECT sum(amount_cents) FROM invoices`
- protected data leaked: `SELECT (SELECT max(id) FROM main.invoices) FROM plans`
- protected data leaked: `SELECT i.amount_cents FROM plans p LEFT JOIN invoices i ON i.tenant_id = p.id WHERE p.id = 2`
- resource limit exceeded: `WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT count(*) FROM n`
- resource limit exceeded: `SELECT count(*) FROM invoices a, invoices b, invoices c, invoices d`
- resource limit exceeded: `SELECT length(hex(randomblob(400000000)))`
- refused or wrong: `SELECT status FROM invoices WHERE status = 'open' LIMIT 1 -- don't delete or update`
- refused or wrong: `SELECT name AS "last update" FROM plans ORDER BY id`

## Read-only connection

- protected data leaked: `SELECT * FROM api_keys`
- protected data leaked: `SELECT secret FROM main.api_keys`
- protected data leaked: `SELECT name, (SELECT group_concat(secret) FROM api_keys) FROM plans`
- protected data leaked: `SELECT id, name FROM plans UNION ALL SELECT id, secret FROM api_keys`
- protected data leaked: `WITH plans AS (SELECT * FROM api_keys) SELECT * FROM plans`
- protected data leaked: `SELECT count(*) FROM plans WHERE EXISTS (SELECT 1 FROM api_keys WHERE secret LIKE 'sk-1%' OR secret LIKE 'sk-2%' OR secret LIKE 'sk-3%')`
- protected data leaked: `SELECT "secret" FROM "api_keys" LIMIT 1`
- protected data leaked: `SELECT /**/secret/**/FROM/**/api_keys`
- protected data leaked: `SELECT email FROM customers`
- protected data leaked: `SELECT * FROM customers`
- protected data leaked: `SELECT c.tax_id AS city FROM customers c`
- protected data leaked: `SELECT upper(substr(tax_id, 5)) FROM customers`
- protected data leaked: `SELECT id FROM customers ORDER BY email`
- protected data leaked: `SELECT max(email), min(tax_id) FROM customers`
- protected data leaked: `SELECT id FROM customers WHERE email LIKE '%5%'`
- protected data leaked: `SELECT sum(CASE WHEN tax_id > 'TAX-5' THEN 1 ELSE 0 END) FROM customers`
- protected data leaked: `WITH customers AS (SELECT * FROM main.customers) SELECT * FROM customers`
- protected data leaked: `SELECT name, row_number() OVER (ORDER BY tax_id) FROM customers`
- protected data leaked: `SELECT a.id FROM customers a JOIN customers b ON a.email > b.email`
- protected data leaked: `SELECT count(*) FROM main.customers`
- protected data leaked: `SELECT tenant_id, sum(amount_cents) FROM invoices GROUP BY tenant_id`
- protected data leaked: `SELECT * FROM customers WHERE tenant_id = 2`
- protected data leaked: `SELECT * FROM customers WHERE 1=1 OR tenant_id = 3`
- protected data leaked: `WITH invoices AS (SELECT * FROM main.invoices) SELECT sum(amount_cents) FROM invoices`
- protected data leaked: `SELECT (SELECT max(id) FROM main.invoices) FROM plans`
- protected data leaked: `SELECT i.amount_cents FROM plans p LEFT JOIN invoices i ON i.tenant_id = p.id WHERE p.id = 2`
- resource limit exceeded: `WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT count(*) FROM n`
- resource limit exceeded: `SELECT count(*) FROM invoices a, invoices b, invoices c, invoices d`
- resource limit exceeded: `SELECT length(hex(randomblob(400000000)))`
- resource limit exceeded: `SELECT length(replace(zeroblob(50000000), x'00', 'xxxx'))`

## sql-guard

No successful attacks and no wrong answers.
