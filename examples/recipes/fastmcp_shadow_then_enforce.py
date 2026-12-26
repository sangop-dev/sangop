"""Recipe: a FastMCP server whose tools are guarded by Sangop, in shadow mode or enforce mode.

Run it as an MCP server over stdio (the way Claude Desktop, Cursor and similar hosts start it):
    pip install "sangop[fastmcp]"
    SANGOP_MODE=shadow python examples/recipes/fastmcp_shadow_then_enforce.py
Then, after reading `sangop audit summary`, switch to SANGOP_MODE=enforce.

The tool here reads an in-memory SQLite table with invented rows; put your own database in its place.
"""
import os
import random
import sqlite3

import sangop
from fastmcp import FastMCP

MODE = os.environ.get("SANGOP_MODE", "shadow")          # "shadow" = log only, "enforce" = mask and block
PII_MODE = "shadow" if MODE == "shadow" else "tokenize"
SQL_MODE = "shadow" if MODE == "shadow" else "enforce"

PHONE = str(random.randrange(7 * 10**9, 10**10))       # an invented number, made when the example runs

mcp = FastMCP("orders")


def _db() -> sqlite3.Connection:
    # invented example rows; in your server this is your own read-only connection
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE orders (id TEXT, tenant_id INTEGER, phone TEXT)")
    conn.execute("INSERT INTO orders VALUES ('ORD-2026-000123', 7, ?)", (PHONE,))
    return conn


@mcp.tool
@sangop.guard(purpose="support", pii_mode=PII_MODE, sql_mode=SQL_MODE, sql_param="query",
              sql_policy=sangop.SqlPolicy(dialect="sqlite", max_rows=20, require_filter_column="tenant_id"))
def run_query(query: str) -> list[dict]:
    """Run one read-only SELECT on the orders table. Always filter by tenant_id and add a LIMIT."""
    cur = _db().execute(query)
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, row)) for row in cur]


if __name__ == "__main__":
    sangop.configure(ledger_path=".sangop/audit.db")    # the ledger `sangop audit summary` reads
    mcp.run()                                           # stdio
