"""Safe, policy-controlled SQL access for AI agents."""

from .guard import GuardedDatabase, QueryRejected, QueryResult
from .policy import Policy, PolicyError, TablePolicy

__version__ = "0.1.0"
__all__ = [
    "GuardedDatabase",
    "Policy",
    "PolicyError",
    "QueryRejected",
    "QueryResult",
    "TablePolicy",
]
