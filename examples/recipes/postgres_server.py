"""Recipe: your own small FastMCP server over PostgreSQL (psycopg 3), guarded by Sangop.

Pattern, not yet tested against a live PostgreSQL server. The guard part runs without a database.
    pip install "sangop[fastmcp]" "psycopg[binary]"
    set SANGOP_PG_DSN to the connection string of the read-only role (see docs/recipes/postgres.md)
    python examples/recipes/postgres_server.py
"""
import os

import sangop
from fastmcp import FastMCP

mcp = FastMCP("postgres-readonly")

POLICY = sangop.SqlPolicy(
    dialect="postgres",
    max_rows=50,
    allowed_tables=frozenset({"orders", "customers"}),   # the tables the agent may read, nothing else
    require_filter_column="tenant_id",
)


@mcp.tool
@sangop.guard(purpose="support", sql_param="query", sql_policy=POLICY)
def run_query(query: str) -> list[dict]:
    """Run one read-only SELECT. Filter by tenant_id and add a LIMIT of at most 50."""
    import psycopg                                      # imported here: the guard runs before the driver is needed

    with psycopg.connect(os.environ["SANGOP_PG_DSN"], autocommit=False) as conn:
        conn.read_only = True                           # a read-only transaction, on top of the read-only role
        with conn.cursor() as cur:
            cur.execute("SET LOCAL statement_timeout = '5s'")
            cur.execute(query)
            cols = [c.name for c in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]


if __name__ == "__main__":
    sangop.configure(ledger_path=".sangop/audit.db")
    mcp.run()
