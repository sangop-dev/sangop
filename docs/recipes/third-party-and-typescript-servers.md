# How to protect an MCP server you did not write (Python, TypeScript, Go)

Status: plain answer for the current release. Nothing in this page was tested against a third-party server.

## What this covers

- What Sangop can and cannot do today for an MCP server whose code you do not change.

## What it does not cover

- Tools you write yourself: use `@sangop.guard` ([fastmcp.md](fastmcp.md)).

## Today

`@sangop.guard` wraps Python functions. A server you did not write (a TypeScript or Go server, or a Python server
you do not want to change) is **not covered by `@sangop.guard`**: its results reach the agent unmasked and its queries are not checked, unless you use
the experimental option at the end of this page. What you can do:

- Give the server the least access that works: a read-only database role or user
  ([postgres.md](postgres.md), [mysql.md](mysql.md)), API keys with the narrowest scope, a working folder with just
  the files it needs.
- Use the server's own read-only or restricted mode where it has one.
- If the server is in Python and small, put the tools you need into your own FastMCP server and wrap them with
  `@sangop.guard`.

<!-- proxy paragraph: begin -->
## Experimental: `sangop wrap` (stdio proxy)

`sangop wrap` starts the server's command as a child process and passes the MCP messages between it and your MCP
host. Your host starts `sangop` instead of the server, with the server's own command after `--`.

**1. Shadow first** (the default: everything passes unchanged, Sangop only counts). Give `--ledger` a full path: a host may
start the server in a folder where it cannot write, and `sangop wrap` does not start the server when it cannot open
its ledger (it says so on stderr, which hosts usually show in their MCP log):

```json
{"mcpServers": {"orders": {"command": "sangop", "args": ["wrap", "--ledger", "/home/you/sangop/orders.db",
  "--", "node", "/home/you/orders/build/index.js"]}}}
```

Work with it for a while, then read what it would have masked:

```bash
sangop audit summary --db /home/you/sangop/orders.db
```

**2. Then enforce** (the host gets the masked results):

```json
{"mcpServers": {"orders": {"command": "sangop", "args": ["wrap", "--mode", "enforce",
  "--ledger", "/home/you/sangop/orders.db", "--", "node", "/home/you/orders/build/index.js"]}}}
```

On Windows write the paths like `C:\\Users\\you\\sangop\\orders.db` (JSON needs the double backslash). If the host does not
find `sangop`, use the full path of the program too.

**3. If a tool of the server takes SQL**, name the argument that holds it (look in the server's tool list) and the
database. Shadow first:

```json
{"mcpServers": {"orders": {"command": "sangop", "args": ["wrap", "--ledger", "/home/you/sangop/orders.db",
  "--sql-arg", "sql", "--sql-arg", "query", "--sql-dialect", "postgres",
  "--", "node", "/home/you/orders/build/index.js"]}}}
```

`sangop audit summary` then has a part "SQL checked by sangop wrap" with the reason codes of what would have been
refused ("not checked" means that no run had `--sql-arg`). When the queries your agent needs pass, enforce:

```json
{"mcpServers": {"orders": {"command": "sangop", "args": ["wrap", "--mode", "enforce",
  "--ledger", "/home/you/sangop/orders.db", "--sql-arg", "sql", "--sql-arg", "query", "--sql-dialect", "postgres",
  "--", "node", "/home/you/orders/build/index.js"]}}}
```

In `--sql-dialect` give the database that your server really uses: databases read quotes and comments in different ways.

A refused call is not sent to the server. The agent gets a tool error like `[SQL_LIMIT_REQUIRED] no plain integer LIMIT.
End the query with LIMIT 100 or less.` and can correct the query. Keep the read-only database user as well.

What it does:

- checks every response from the server with the same detectors and media rules as `@sangop.guard`: results of
  `tools/call`, `resources/read`, `prompts/get`, `tasks/result` and `tasks/get` (so a task-augmented `tools/call` is
  checked when its result arrives), their JSON-RPC errors, and an answer to an id the host never sent. Not checked:
  answers to `initialize`, `ping`, `tools/list`, `prompts/list`, `resources/list` and `resources/templates/list` (tool descriptions and schemas pass as sent; an answer that is
  shaped like a tool result is checked anyway); one token vault per proxy process, so a value gets the same token
  in every result;
- `--mode shadow` (default): forwards everything unchanged and only counts what it would mask; `--mode enforce`:
  sends the masked results;
- writes one `proxy_tool_result` event per result to the audit ledger (default `.sangop/proxy_audit.db`; counts by
  kind, never values), so `sangop audit summary --db .sangop/proxy_audit.db` counts what it saw;
- with `--sql-arg NAME` (off by default): checks the SQL in every argument with that name, at any depth and in any
  letter case, with the rules of [the SQL guard](https://github.com/sangop-dev/sangop/blob/main/docs/SQL_GUARD.md): one
  read-only statement with a `LIMIT` of at most `--sql-max-rows` (default 100; 0: no `LIMIT` needed). A value that is
  not text is refused, and so is a message with a repeated key. The SQL is never changed. Each check writes one
  `proxy_sql_check` event: tool, argument name, reason code and statement type, never the query. A name that no tool of
  the server has, and text that looks like SQL in another argument, give one warning on stderr;
- `--kinds EMAIL,AADHAAR` limits the kinds; `--media-mode allow` passes images and other media unscanned (default:
  blocked); `--vault-max-entries N` caps the token vault at N distinct values (after that, new values are redacted
  and one `vault_full` event is written; default: no cap); `--dry-run` prints the command, mode and ledger path and
  starts nothing.

What it does **not** do:

- HTTP or SSE servers (stdio servers only), or several servers behind one proxy;
- scrubbing or detokenizing the arguments the agent sends;
- checking anything outside this one server: a command in a terminal, the host's own file reader (for example of an
  environment file with keys), other MCP servers, and tools that change data without SQL, such as `drop_table(name)`;
- checking SQL in an argument you did not name (it gives a warning), or SQL that the server builds itself; an argument
  that is itself JSON text is looked into only when it is strict JSON;
- checking what the host answers to requests of the server (sampling, elicitation);
- passing answers on without their ledger event in enforce mode: a request whose event cannot be written is answered with
  an error (`LEDGER_FAILED`). In shadow mode the messages still pass unchanged. In both modes a line on stderr says so, the
  exit code of `sangop wrap` is not 0 (the last line and `proxy_exit` name it next to the server's own), `proxy_exit` has the
  number (`ledger_failed`), and once the ledger takes rows again a `ledger_gap` row has it too;
- reading messages of the host that are not UTF-8 (MCP uses UTF-8): with `--sql-arg` in enforce mode a line in UTF-16 can be
  refused without any answer to the host;
- changing requests and notifications from the server (for example `notifications/message`): they pass unchanged;
- checking the server's stderr: it passes through unchanged (hosts often write it to a log file).

In enforce mode a response is rebuilt from the parsed message (top-level keys other than `jsonrpc`, `id`, `result`
and `error` are dropped). A server line that is not valid JSON is never passed on: when it clearly answers a request of
the host, the host gets a fixed JSON-RPC error, otherwise the line is dropped. A line over 16 MiB is answered with a
JSON-RPC error. Both are logged, by length only. The startup line goes to stderr, never to stdout. The language of the server does
not matter (Python, TypeScript, Go). Status: experimental. Tested with small servers in this repository's
tests (one of them over a real SQLite file). Claude Code 2.1.355 on Windows connects through it and lists the server's
tools (23 Dec 2026); tool calls from a real host are not yet tested. Claude Desktop, Cursor and VS Code: not yet tested.
Not tested against a third-party server.
<!-- proxy paragraph: end -->
