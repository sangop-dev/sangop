# How to protect an MCP server you did not write (Python, TypeScript, Go)

Status: plain answer for the current release. Nothing in this page was tested against a third-party server.

## What this covers

- What Sangop can and cannot do today for an MCP server whose code you do not change.

## What it does not cover

- Tools you write yourself: use `@sangop.guard` ([fastmcp.md](fastmcp.md)).

## Today

`@sangop.guard` wraps Python functions. A server you did not write (a TypeScript or Go server, or a Python server
you do not want to change) is **not covered by `@sangop.guard`**: its results reach the agent unmasked unless you use
the experimental option at the end of this page, and its queries are not checked by the SQL guard. What you can do:

- Give the server the least access that works: a read-only database role or user
  ([postgres.md](postgres.md), [mysql.md](mysql.md)), API keys with the narrowest scope, a working folder with just
  the files it needs.
- Use the server's own read-only or restricted mode where it has one.
- If the server is in Python and small, put the tools you need into your own FastMCP server and wrap them with
  `@sangop.guard`.

<!-- proxy paragraph: begin -->
## Experimental: `sangop wrap` (stdio proxy)

`sangop wrap` starts the server's command as a child process and passes the MCP messages between it and your MCP
host. Your host starts `sangop` instead of the server, with the server's own command after `--`:

```json
{"mcpServers": {"orders": {"command": "sangop", "args": ["wrap", "--", "node", "build/index.js"]}}}
```

What it does:

- checks every response from the server with the same detectors and media rules as `@sangop.guard`: results of
  `tools/call`, `resources/read`, `prompts/get`, `tasks/result` and `tasks/get` (so a task-augmented `tools/call` is
  checked when its result arrives), their JSON-RPC errors, and an answer to an id the host never sent. Not checked:
  answers to `initialize`, `ping`, `tools/list`, `prompts/list`, `resources/list` and `resources/templates/list` (tool descriptions and schemas pass as sent); one token vault per proxy process, so a value gets the same token
  in every result;
- `--mode shadow` (default): forwards everything unchanged and only counts what it would mask; `--mode enforce`:
  sends the masked results;
- writes one `proxy_tool_result` event per result to the audit ledger (default `.sangop/proxy_audit.db`; counts by
  kind, never values), so `sangop audit summary --db .sangop/proxy_audit.db` counts what it saw;
- `--kinds EMAIL,AADHAAR` limits the kinds; `--media-mode allow` passes images and other media unscanned (default:
  blocked); `--vault-max-entries N` caps the token vault at N distinct values (after that, new values are redacted
  and one `vault_full` event is written; default: no cap); `--dry-run` prints the command, mode and ledger path and
  starts nothing.

What it does **not** do:

- HTTP or SSE servers (stdio servers only), or several servers behind one proxy;
- scrubbing or detokenizing the arguments the agent sends;
- the SQL guard inside the proxy (the database role and the server's own read-only mode limit the queries);
- changing requests and notifications from the server (for example `notifications/message`): they pass unchanged;
- checking the server's stderr: it passes through unchanged (hosts often write it to a log file).

In enforce mode a response is rebuilt from the parsed message (top-level keys other than `jsonrpc`, `id`, `result`
and `error` are dropped), a server line that is not JSON is dropped and a line over 16 MiB is answered with a JSON-RPC error
(both are logged, by length only). The startup line goes to stderr, never to stdout. The language of the server does
not matter (Python, TypeScript, Go). Status: tested with a small fake server in this repository's tests, not yet
inside a real MCP host or against a third-party server.
<!-- proxy paragraph: end -->
