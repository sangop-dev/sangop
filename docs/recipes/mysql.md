# Recipe: MySQL / MariaDB behind an MCP server (experimental)

Status: **pattern, not yet tested against a live MySQL or MariaDB server.** MySQL/MariaDB support in the SQL guard
is experimental (PostgreSQL and SQLite are tested in depth). The guard part runs in the test suite without a
database; the driver code and the SQL below were not run here.
Full file: [examples/recipes/mysql_server.py](../../examples/recipes/mysql_server.py).

## What this covers

- Your own small FastMCP server over `PyMySQL`, with the SQL guard on the query argument (`dialect="mysql"`, also
  for MariaDB) and the results masked.
- A MySQL user that can read the tables the agent needs and nothing more.

## What it does not cover

- The SQL guard is a second layer; for MySQL it is experimental and uses a deny-list of functions by default. Give
  it your own `allowed_tables` and `allowed_functions`, and rely on the database user's grants.
- A heavy query is not refused by the guard; the execution time limit cancels it.
- Values the agent puts into the query are not scrubbed.

## 1. A read-only user for the agent

Run as an administrator (replace `shop`, `orders`, `customers`, the host part and the password with your own):

```sql
CREATE USER 'agent_ro'@'%' IDENTIFIED BY 'replace-with-a-long-random-value';
GRANT SELECT ON shop.orders TO 'agent_ro'@'%';
GRANT SELECT ON shop.customers TO 'agent_ro'@'%';
ALTER USER 'agent_ro'@'%' WITH MAX_USER_CONNECTIONS 5;
```

Do not grant `FILE`, `PROCESS`, `SUPER` or privileges on `mysql.*` to this user. Limit the host part (`'%'`) to the
machine the MCP server runs on where you can.

## 2. The server

```bash
pip install "sangop[fastmcp]" pymysql
```

```python
POLICY = sangop.SqlPolicy(
    dialect="mysql",                                    # also for MariaDB
    max_rows=50,
    allowed_tables=frozenset({"orders", "customers"}),
    # experimental dialects use a deny-list by default: give your own short allow-list of functions
    allowed_functions=frozenset({"lower", "upper", "trim", "coalesce", "date", "now", "round"}),
    require_filter_column="tenant_id",
)
```

```python
    try:
        with conn.cursor() as cur:
            cur.execute("SET SESSION TRANSACTION READ ONLY")
            cur.execute("SET SESSION max_execution_time = 5000")      # MySQL: milliseconds, for SELECT
            # MariaDB has no max_execution_time; there use: SET SESSION max_statement_time = 5   (seconds)
            cur.execute(query)
            return list(cur.fetchall())
```

With `dialect="mysql"` the guard also refuses MySQL executable comments (`/*! ... */`) and `--` without a following
space, which MySQL reads differently from other databases. Before going live, run with `sql_mode="shadow"` and read
`sangop audit summary` (see [fastmcp.md](fastmcp.md)).

## 3. A third-party MySQL MCP server

Connect it as a user like `agent_ro` above and use its own read-only setting if it has one. Sangop's `@guard` does
not reach into a server you did not write.

<!-- proxy paragraph: begin -->
**Proxy (experimental).** `sangop wrap -- <the server's command>` runs a third-party stdio MCP server behind
Sangop: it masks the server's results (`--mode enforce`; the default `shadow` only counts) and writes the audit
ledger. It does **not** run the SQL guard and does not scrub the arguments; the database user's grants limit the
queries. See [third-party-and-typescript-servers.md](third-party-and-typescript-servers.md). Pattern, not yet tested
against any MySQL MCP server.
<!-- proxy paragraph: end -->
