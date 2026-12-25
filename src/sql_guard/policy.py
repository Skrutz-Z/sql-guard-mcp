"""Access policy: which tables, columns and rows an agent may see."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


class PolicyError(ValueError):
    """The policy file is invalid. Raised at start-up, never during a query."""


@dataclass(frozen=True)
class TablePolicy:
    description: str = ""
    masked_columns: frozenset[str] = frozenset()
    # Equality conditions ANDed together, e.g. {"tenant_id": 1}.
    row_filter: dict[str, str | int] = field(default_factory=dict)


@dataclass(frozen=True)
class Policy:
    tables: dict[str, TablePolicy]
    max_rows: int = 200
    timeout_seconds: float = 2.0
    max_cell_bytes: int = 100_000

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Policy:
        if not isinstance(raw, dict):
            raise PolicyError("policy must be a mapping")
        _reject_unknown(raw, {"tables", "limits"}, "policy")
        raw_tables = raw.get("tables")
        if not isinstance(raw_tables, dict) or not raw_tables:
            raise PolicyError("policy must list at least one table under 'tables'")

        tables = {}
        for name, spec in raw_tables.items():
            spec = spec or {}
            # A typo such as 'mask_columns' must not silently expose data.
            _reject_unknown(spec, {"description", "masked_columns", "row_filter"}, f"table {name}")
            masked = frozenset(str(c).lower() for c in spec.get("masked_columns") or [])
            row_filter = {str(k).lower(): v for k, v in (spec.get("row_filter") or {}).items()}
            for column, value in row_filter.items():
                if isinstance(value, bool) or not isinstance(value, (str, int)):
                    raise PolicyError(f"table {name}: row_filter.{column} must be text or integer")
            overlap = masked & row_filter.keys()
            if overlap:
                raise PolicyError(
                    f"table {name}: {sorted(overlap)} cannot be both masked and a row filter"
                )
            tables[str(name).lower()] = TablePolicy(
                description=str(spec.get("description", "")),
                masked_columns=masked,
                row_filter=row_filter,
            )

        limits = raw.get("limits") or {}
        _reject_unknown(limits, {"max_rows", "timeout_seconds", "max_cell_bytes"}, "limits")
        for key, value in limits.items():
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                raise PolicyError(f"limits.{key} must be a positive number")
        return cls(tables=tables, **limits)

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        return cls.from_dict(yaml.safe_load(Path(path).read_text(encoding="utf-8")))


def _reject_unknown(raw: dict, allowed: set[str], where: str) -> None:
    unknown = set(raw) - allowed
    if unknown:
        raise PolicyError(f"{where}: unknown keys {sorted(unknown)}, expected {sorted(allowed)}")
