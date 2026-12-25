# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-19

### Added
- Query guard for SQLite: table allow-list, masked columns, row filters, function allow-list, and limits on time, rows and value size.
- MCP server with `list_tables`, `describe_table` and `run_query`.
- JSONL audit log.
- Evaluation with 50 attacks and 24 ordinary questions, compared with three common shortcuts.
- Test suite, including a test that drives the server as a separate process over MCP, and GitHub Actions CI.
