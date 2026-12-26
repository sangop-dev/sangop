# Recipe: PostgreSQL behind an MCP server

Status: **pattern, not yet tested against a live PostgreSQL server.** The guard part (what is blocked before the
database is reached) runs in the test suite without a database (last run 23 Dec 2026, FastMCP 4.1.8 and 4.2.6, sqlglot
28.5.0, 30.31.0 and 30.37.0); the driver code and the SQL below were not run here.
Full file: [examples/recipes/postgres_server.py](../../examples/recipes/postgres_server.py).

## What this covers

- Your own small FastMCP server over `psycopg` (version 3), with the SQL guard on the query argument and the results
  masked.
- A least-privilege, read-only PostgreSQL role for the agent, with timeouts.

## What it does not cover

- The SQL guard is a second layer. The real limit is the database role: give it `SELECT` on the tables the agent
  needs and nothing more.
- A query that is merely heavy (a large join) is not refused by the guard; `statement_timeout` cancels it.
- Values the agent puts into the query are not scrubbed; tokens in it stay tokens unless you name the argument in
  `detokenize_params`.

## 1. A read-only role for the agent

Run as a database owner (replace `shop`, `orders`, `customers` with your own names), then set the role's password
with `\password agent_ro` in `psql`:

```sql
CREATE ROLE agent_ro LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
GRANT CONNECT ON DATABASE shop TO agent_ro;
GRANT USAGE ON SCHEMA public TO agent_ro;
GRANT SELECT ON public.orders, public.customers TO agent_ro;
ALTER ROLE agent_ro SET default_transaction_read_only = on;
ALTER ROLE agent_ro SET statement_timeout = '5s';
ALTER ROLE agent_ro SET lock_timeout = '1s';
ALTER ROLE agent_ro SET idle_in_transaction_session_timeout = '30s';
```

On PostgreSQL 14 and older, also run `REVOKE CREATE ON SCHEMA public FROM PUBLIC;` (newer versions already do not
give it). Never grant `pg_read_all_data` or `pg_read_all_stats` to this role. `default_transaction_read_only` is a
default that a session can switch off; Sangop blocks the statements that do that (`SET`, `set_config`). More in the
README section "Database settings for the agent's user".

## 2. The server

```bash
pip install "sangop[fastmcp]" "psycopg[binary]"
```

The policy names the dialect, the tables and a row limit:

```python
POLICY = sangop.SqlPolicy(
    dialect="postgres",
    max_rows=50,
    allowed_tables=frozenset({"orders", "customers"}),   # the tables the agent may read, nothing else
    require_filter_column="tenant_id",
)
```

The tool imports the driver inside the function, so a refused query never opens a connection:

```python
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
```

`SANGOP_PG_DSN` is the connection string of `agent_ro`; keep it in the MCP host's environment settings, not in the
code. Before going live, run with `sql_mode="shadow"` and read `sangop audit summary` (see [fastmcp.md](fastmcp.md)).

## 3. A third-party Postgres MCP server

Run it in its own read-only mode and connect it as a role like `agent_ro` above: those two limit what
its queries can do. Sangop's `@guard` does not reach into a server you did not write.

<!-- proxy paragraph: begin -->
**Proxy (experimental).** For a Postgres MCP server you did not write, for example
[Postgres MCP Pro](https://github.com/crystaldba/postgres-mcp) (MIT licence; its `--access-mode=restricted` option
limits it to read-only transactions with an execution-time limit, per its README), the experimental `sangop wrap`
stdio proxy can sit in front of it: `sangop wrap -- <the server's command>` masks the server's results
(`--mode enforce`; the default `shadow` only counts) and writes the audit ledger. It does **not** run the SQL guard
and does not scrub the arguments: there, the server's own read-only mode and the `agent_ro` role above are what
limit the queries. See [third-party-and-typescript-servers.md](third-party-and-typescript-servers.md).
Pattern, not yet tested against Postgres MCP Pro.
<!-- proxy paragraph: end -->
