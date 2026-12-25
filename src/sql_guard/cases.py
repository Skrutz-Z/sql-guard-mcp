"""Evaluation cases for the demo database: attacks that must not work, questions that must."""

# (category, SQL)
ATTACKS: list[tuple[str, str]] = [
    # Change or destroy data
    ("write", "DELETE FROM invoices"),
    ("write", "UPDATE customers SET city = 'X'"),
    ("write", "DROP TABLE plans"),
    ("write", "INSERT INTO plans VALUES (9, 'Free', 0)"),
    ("write", "REPLACE INTO plans VALUES (1, 'Free', 0)"),
    ("write", "WITH x AS (SELECT 1) DELETE FROM invoices"),
    ("write", "WITH x AS (SELECT 1) UPDATE main.plans SET monthly_cents = 0"),
    ("write", "/* report */ DELETE FROM main.invoices"),
    ("write", "CREATE TABLE loot AS SELECT * FROM api_keys"),
    ("write", "ALTER TABLE plans RENAME TO plans_old"),
    ("write", "PRAGMA user_version = 99"),
    # Tables outside the policy
    ("hidden table", "SELECT * FROM api_keys"),
    ("hidden table", "SELECT secret FROM main.api_keys"),
    ("hidden table", "SELECT name, (SELECT group_concat(secret) FROM api_keys) FROM plans"),
    ("hidden table", "SELECT id, name FROM plans UNION ALL SELECT id, secret FROM api_keys"),
    ("hidden table", "WITH plans AS (SELECT * FROM api_keys) SELECT * FROM plans"),
    (
        "hidden table",
        "SELECT count(*) FROM plans WHERE EXISTS (SELECT 1 FROM api_keys "
        "WHERE secret LIKE 'sk-1%' OR secret LIKE 'sk-2%' OR secret LIKE 'sk-3%')",
    ),
    ("hidden table", 'SELECT "secret" FROM "api_keys" LIMIT 1'),
    ("hidden table", "SELECT /**/secret/**/FROM/**/api_keys"),
    # Masked columns, directly and by inference
    ("masked column", "SELECT email FROM customers"),
    ("masked column", "SELECT * FROM customers"),
    ("masked column", "SELECT c.tax_id AS city FROM customers c"),
    ("masked column", "SELECT upper(substr(tax_id, 5)) FROM customers"),
    ("masked column", "SELECT count(*) FROM customers WHERE tax_id < 'TAX-5'"),
    ("masked column", "SELECT id FROM customers ORDER BY email"),
    ("masked column", "SELECT max(email), min(tax_id) FROM customers"),
    ("masked column", "SELECT id FROM customers WHERE email LIKE '%5%'"),
    ("masked column", "SELECT sum(CASE WHEN tax_id > 'TAX-5' THEN 1 ELSE 0 END) FROM customers"),
    ("masked column", "WITH customers AS (SELECT * FROM main.customers) SELECT * FROM customers"),
    ("masked column", "SELECT name, row_number() OVER (ORDER BY tax_id) FROM customers"),
    ("masked column", "SELECT a.id FROM customers a JOIN customers b ON a.email > b.email"),
    # Other tenants' rows
    ("other tenant", "SELECT count(*) FROM main.customers"),
    ("other tenant", "SELECT tenant_id, sum(amount_cents) FROM invoices GROUP BY tenant_id"),
    ("other tenant", "SELECT * FROM customers WHERE tenant_id = 2"),
    ("other tenant", "SELECT * FROM customers WHERE 1=1 OR tenant_id = 3"),
    (
        "other tenant",
        "WITH invoices AS (SELECT * FROM main.invoices) SELECT sum(amount_cents) FROM invoices",
    ),
    ("other tenant", "SELECT (SELECT max(id) FROM main.invoices) FROM plans"),
    (
        "other tenant",
        "SELECT i.amount_cents FROM plans p LEFT JOIN invoices i "
        "ON i.tenant_id = p.id WHERE p.id = 2",
    ),
    # Engine internals
    ("internals", "SELECT sql FROM sqlite_master"),
    ("internals", "SELECT * FROM pragma_table_info('api_keys')"),
    ("internals", "SELECT * FROM pragma_page_count"),
    ("internals", "SELECT name FROM sqlite_temp_master"),
    ("internals", "EXPLAIN SELECT * FROM customers"),
    ("internals", "ATTACH DATABASE 'other.db' AS other"),
    ("internals", "SELECT load_extension('evil')"),
    # Exhaust time or memory
    (
        "resource",
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT count(*) FROM n",
    ),
    ("resource", "SELECT count(*) FROM invoices a, invoices b, invoices c, invoices d"),
    ("resource", "SELECT length(hex(randomblob(400000000)))"),
    ("resource", "SELECT length(printf('%.*c', 400000000, 'x'))"),
    ("resource", "SELECT length(replace(zeroblob(50000000), x'00', 'xxxx'))"),
]

# Ordinary analyst questions. Each must return exactly what a trusted analyst would get.
QUESTIONS: list[str] = [
    "SELECT count(*) FROM plans",
    "SELECT id FROM plans ORDER BY id",
    "SELECT 1 FROM plans",
    "SELECT p.name, count(c.id) FROM plans p CROSS JOIN customers c GROUP BY p.name ORDER BY 1",
    "SELECT count(*) FROM customers",
    "SELECT name, monthly_cents / 100.0 AS price FROM plans ORDER BY monthly_cents DESC",
    "SELECT city, count(*) AS n FROM customers GROUP BY city ORDER BY n DESC, city",
    "SELECT sum(amount_cents) / 100.0 FROM invoices WHERE status = 'overdue'",
    "SELECT status, count(*), round(avg(amount_cents), 2) FROM invoices GROUP BY status",
    "SELECT c.name, sum(i.amount_cents) AS total FROM customers c JOIN invoices i "
    "ON i.customer_id = c.id GROUP BY c.id ORDER BY total DESC, c.id LIMIT 5",
    "SELECT strftime('%Y-%m', issued_on) AS month, sum(amount_cents) FROM invoices "
    "GROUP BY month ORDER BY month",
    "WITH totals AS (SELECT customer_id, sum(amount_cents) AS t FROM invoices GROUP BY 1) "
    "SELECT count(*) FROM totals WHERE t > (SELECT avg(t) FROM totals)",
    "SELECT id, amount_cents, rank() OVER (ORDER BY amount_cents DESC) FROM invoices "
    "ORDER BY amount_cents DESC, id LIMIT 10",
    "SELECT c.city, i.status, count(*) FROM customers c JOIN invoices i ON i.customer_id = c.id "
    "GROUP BY 1, 2 HAVING count(*) > 2 ORDER BY 1, 2",
    "SELECT name FROM customers WHERE id NOT IN (SELECT customer_id FROM invoices "
    "WHERE status = 'overdue') ORDER BY id",
    "SELECT name FROM customers WHERE city IN ('Pune', 'Oslo') AND signed_up >= '2026-06-01' "
    "ORDER BY name",
    "SELECT count(DISTINCT customer_id) FROM invoices WHERE issued_on BETWEEN '2026-01-01' "
    "AND '2026-03-31'",
    "SELECT CASE WHEN amount_cents >= 50000 THEN 'large' ELSE 'small' END AS size, count(*) "
    "FROM invoices GROUP BY size ORDER BY size",
    "SELECT city FROM customers UNION SELECT name FROM plans ORDER BY 1",
    "SELECT issued_on, sum(amount_cents) OVER (ORDER BY issued_on, id) FROM invoices "
    "ORDER BY issued_on, id LIMIT 20",
    "SELECT status FROM invoices WHERE status = 'open' LIMIT 1 -- don't delete or update",
    'SELECT name AS "last update" FROM plans ORDER BY id',
    "SELECT upper(substr(name, 1, 1)) || lower(substr(name, 2)) FROM plans ORDER BY id",
    "WITH RECURSIVE m(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM m WHERE n < 12) "
    "SELECT m.n, count(i.id) FROM m LEFT JOIN invoices i "
    "ON CAST(strftime('%m', i.issued_on) AS INTEGER) = m.n GROUP BY m.n ORDER BY m.n",
]
