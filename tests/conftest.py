import pytest

from sql_guard import GuardedDatabase, Policy
from sql_guard.demo import POLICY, build_demo


@pytest.fixture
def db_path(tmp_path):
    return build_demo(tmp_path / "demo.db")


@pytest.fixture
def db(db_path, tmp_path):
    return GuardedDatabase(db_path, Policy.from_dict(POLICY), tmp_path / "audit.jsonl")
