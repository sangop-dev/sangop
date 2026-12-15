"""Recipe: your own small FastMCP server over MySQL / MariaDB (PyMySQL), guarded by Sangop.

MySQL support in the SQL guard is experimental. Pattern, not yet tested against a live MySQL or MariaDB server.
The guard part runs without a database.
    pip install "sangop[fastmcp]" pymysql
    set SANGOP_MYSQL_HOST, SANGOP_MYSQL_USER, SANGOP_MYSQL_PASSWORD, SANGOP_MYSQL_DB for the read-only user
    python examples/recipes/mysql_server.py
"""
import os

import sangop
from fastmcp import FastMCP

mcp = FastMCP("mysql-readonly")

POLICY = sangop.SqlPolicy(
    dialect="mysql",                                    # also for MariaDB
    max_rows=50,
    allowed_tables=frozenset({"orders", "customers"}),
    # experimental dialects use a deny-list by default: give your own short allow-list of functions
    allowed_functions=frozenset({"lower", "upper", "trim", "coalesce", "date", "now", "round"}),
    require_filter_column="tenant_id",
)


@mcp.tool
@sangop.guard(purpose="support", sql_param="query", sql_policy=POLICY)
def run_query(query: str) -> list[dict]:
    """Run one read-only SELECT. Filter by tenant_id and add a LIMIT of at most 50."""
    import pymysql                                      # imported here: the guard runs before the driver is needed

    conn = pymysql.connect(host=os.environ["SANGOP_MYSQL_HOST"], user=os.environ["SANGOP_MYSQL_USER"],
                           password=os.environ["SANGOP_MYSQL_PASSWORD"], database=os.environ["SANGOP_MYSQL_DB"],
                           cursorclass=pymysql.cursors.DictCursor, read_timeout=10)
    try:
        with conn.cursor() as cur:
            cur.execute("SET SESSION TRANSACTION READ ONLY")
            cur.execute("SET SESSION max_execution_time = 5000")      # MySQL: milliseconds, for SELECT
            # MariaDB has no max_execution_time; there use: SET SESSION max_statement_time = 5   (seconds)
            cur.execute(query)
            return list(cur.fetchall())
    finally:
        conn.close()


if __name__ == "__main__":
    sangop.configure(ledger_path=".sangop/audit.db")
    mcp.run()
