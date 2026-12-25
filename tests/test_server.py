"""Talk to the server the way an agent does, over the MCP protocol."""

import asyncio
import sys

import pytest
import yaml
from mcp import Client, StdioServerParameters

from sql_guard.demo import POLICY
from sql_guard.server import build_server


def call(server, *calls):
    async def run():
        async with Client(server) as client:
            tools = await client.list_tools()
            results = [await client.call_tool(name, args) for name, args in calls]
            return [t.name for t in tools.tools], [r.structured_content for r in results]

    return asyncio.run(run())


def test_tools_in_memory(db):
    names, (tables, described, rows, refused) = call(
        build_server(db),
        ("list_tables", {}),
        ("describe_table", {"table": "customers"}),
        ("run_query", {"sql": "SELECT count(*) FROM customers"}),
        ("run_query", {"sql": "SELECT * FROM api_keys"}),
    )
    assert names == ["list_tables", "describe_table", "run_query"]
    assert "api_keys" not in str(tables)
    masked = {c["name"] for c in described["columns"] if c["masked"]}
    assert masked == {"email", "tax_id"}
    assert rows["rows"] == [[60]]
    assert refused == {"error": "query reads a table outside the policy"}


@pytest.mark.parametrize("sql, expected", [("SELECT count(*) FROM plans", [[3]])])
def test_stdio_process(db_path, tmp_path, sql, expected):
    policy = tmp_path / "policy.yaml"
    policy.write_text(yaml.safe_dump(POLICY), encoding="utf-8")
    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "sql_guard", "serve", "--db", str(db_path), "--policy", str(policy)],
    )
    _, (result,) = call(server, ("run_query", {"sql": sql}))
    assert result["rows"] == expected
