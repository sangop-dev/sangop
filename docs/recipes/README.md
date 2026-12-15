# Recipes

Short, copy-paste paths for common MCP setups. Each recipe says what it covers and what it does not, and whether it
was run end-to-end or is a pattern not yet tested against a given server.

| recipe | for |
|--------|-----|
| [fastmcp.md](fastmcp.md) | your own FastMCP tools: shadow mode, read the audit summary, then enforce |
| [postgres.md](postgres.md) | your own FastMCP server over PostgreSQL, plus a read-only role; third-party Postgres MCP servers |
| [mysql.md](mysql.md) | the same for MySQL / MariaDB (experimental) |
| [third-party-and-typescript-servers.md](third-party-and-typescript-servers.md) | MCP servers you did not write (Python, TypeScript, Go) |

The Python in these pages is also in [examples/recipes/](../../examples/recipes/); a test checks that every Python
block here appears there word for word and that those files compile.
