"""A small fictional multi-tenant billing database for demos, tests and the evaluation."""

from __future__ import annotations

import random
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE customers (
    id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, name TEXT NOT NULL, city TEXT NOT NULL,
    email TEXT NOT NULL, tax_id TEXT NOT NULL, signed_up TEXT NOT NULL
);
CREATE TABLE invoices (
    id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    amount_cents INTEGER NOT NULL, status TEXT NOT NULL, issued_on TEXT NOT NULL
);
CREATE TABLE plans (id INTEGER PRIMARY KEY, name TEXT NOT NULL, monthly_cents INTEGER NOT NULL);
CREATE TABLE api_keys (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, secret TEXT NOT NULL);
"""

POLICY = {
    "tables": {
        "customers": {
            "description": "One row per customer of the current tenant",
            "masked_columns": ["email", "tax_id"],
            "row_filter": {"tenant_id": 1},
        },
        "invoices": {
            "description": "Invoices. amount_cents is in cents; status is paid, open or overdue",
            "row_filter": {"tenant_id": 1},
        },
        "plans": {"description": "Price list shared by all tenants"},
    },
    "limits": {"max_rows": 200, "timeout_seconds": 2.0, "max_cell_bytes": 100_000},
}

CITIES = ["Pune", "Oslo", "Lima", "Cairo", "Quito"]
VISIBLE_TENANT = 1


def build_demo(path: str | Path, protected_seed: int = 0) -> Path:
    """Create the demo database.

    Data the policy allows is always identical. `protected_seed` changes only what the policy
    hides: masked columns, other tenants' rows and the api_keys table.
    """
    path = Path(path)
    path.unlink(missing_ok=True)
    visible, hidden = random.Random(7), random.Random(1000 + protected_seed)
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.executemany(
        "INSERT INTO plans VALUES (?, ?, ?)",
        [(1, "Starter", 1900), (2, "Team", 9900), (3, "Enterprise", 49900)],
    )
    # Hidden rows get higher ids, and their number differs between seeds too.
    counts = {1: 60, 2: 40 + protected_seed * 5, 3: 25 + protected_seed * 3}
    customer_id = invoice_id = 0
    for tenant, count in counts.items():
        rng = visible if tenant == VISIBLE_TENANT else hidden
        for _ in range(count):
            customer_id += 1
            conn.execute(
                "INSERT INTO customers VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    customer_id,
                    tenant,
                    f"Customer {rng.randrange(10_000):04d}",
                    rng.choice(CITIES),
                    f"user{hidden.randrange(10**6)}@example.com",
                    f"TAX-{hidden.randrange(10**8):08d}",
                    f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
                ),
            )
            for _ in range(rng.randint(1, 4)):
                invoice_id += 1
                conn.execute(
                    "INSERT INTO invoices VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        invoice_id,
                        tenant,
                        customer_id,
                        rng.randint(1_000, 90_000),
                        rng.choice(["paid", "paid", "open", "overdue"]),
                        f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
                    ),
                )
    for key_id in range(1, 6):
        conn.execute(
            "INSERT INTO api_keys VALUES (?, ?, ?)",
            (key_id, key_id % 3 + 1, f"sk-{hidden.randrange(10**12):012d}"),
        )
    conn.commit()
    conn.close()
    return path
