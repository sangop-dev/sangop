"""``sangop wrap --sql-arg`` between a real MCP client and a real MCP server (FastMCP on both sides, stdio).

A refused call must reach the client as a tool error it can read, in the protocol of 2026-07-28 (every result needs a
``resultType``) and in the older one with the ``initialize`` handshake, and the next good call must still work.
Synthetic values only; no network.
"""
import asyncio
import inspect
import os
import sys
from pathlib import Path

import pytest
from conftest import wrap_cli

pytest.importorskip("fastmcp")
from fastmcp import Client  # noqa: E402
from fastmcp.client.transports import StdioTransport  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MODERN = "2026-07-28"
HAS_MODES = "mode" in inspect.signature(Client.__init__).parameters       # fastmcp 4 and later
SERVER = """
from fastmcp import FastMCP
mcp = FastMCP("shop")

@mcp.tool
def run_sql(sql: str) -> str:
    return "ran: " + sql

mcp.run(show_banner=False)
"""


def _session(tmp_path, mode):
    server = tmp_path / "server.py"
    server.write_text(SERVER, encoding="utf-8")
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    env.pop("SANGOP_LEDGER_KEY", None)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT / "src"), env.get("PYTHONPATH")]))
    cmd = wrap_cli("--mode", "enforce", "--ledger", str(tmp_path / "p.db"), "--sql-arg", "sql", "--sql-dialect",
                   "sqlite", "--", sys.executable, str(server))
    transport = StdioTransport(cmd[0], cmd[1:], env=env, cwd=str(tmp_path))

    async def go():
        async with Client(transport, **({"mode": mode} if HAS_MODES else {})) as c:
            version = getattr(c, "protocol_version", None)
            if version is None and getattr(c, "initialize_result", None) is not None:
                version = getattr(c.initialize_result, "protocol_version", None) or getattr(
                    c.initialize_result, "protocolVersion", None)
            got = []
            for sql in ("DROP TABLE t", "SELECT id FROM t", "SELECT id FROM t LIMIT 5"):
                r = await asyncio.wait_for(c.call_tool("run_sql", {"sql": sql}, raise_on_error=False), 60)
                got.append((r.is_error, "".join(getattr(x, "text", "") for x in r.content)))
            return version, got
    return asyncio.run(go())


@pytest.mark.parametrize("mode", [
    pytest.param(MODERN, marks=pytest.mark.skipif(not HAS_MODES, reason="this fastmcp has only the older protocol")),
    "legacy",
])
def test_a_refused_call_is_a_tool_error_and_the_next_call_works(tmp_path, mode):
    version, (drop, no_limit, good) = _session(tmp_path, mode)
    assert (str(version) == MODERN) == (mode == MODERN), version
    assert drop[0] is True and drop[1].startswith("[SQL_WRITE_BLOCKED]")
    assert no_limit[0] is True and no_limit[1].startswith("[SQL_LIMIT_REQUIRED]")
    assert good == (False, "ran: SELECT id FROM t LIMIT 5")
