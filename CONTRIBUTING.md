# Contributing

Bug reports are welcome, and a query that gets past the guard is the most useful kind.

## Setup

```bash
pip install -e ".[dev]"
ruff check . && ruff format . && pytest -q
```

## Adding an attack

Add it to `ATTACKS` in `src/sql_guard/cases.py`, then run `sql-guard eval --out results/eval.md`. Leaks are detected automatically by comparing two databases, so no expected output is needed.

## Commit messages

Use the imperative mood and keep the summary short, for example "Refuse EXPLAIN".
