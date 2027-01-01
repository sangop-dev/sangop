# Recipe: guard your own FastMCP tools (shadow mode, then enforce)

Status: run end-to-end in-process with FastMCP 4.1.8 and 4.2.6 (an in-memory MCP client, no network) on 23 Dec 2026, on
synthetic data.
Full file: [examples/recipes/fastmcp_shadow_then_enforce.py](../../examples/recipes/fastmcp_shadow_then_enforce.py).

## What this covers

- Tools you write yourself with FastMCP, wrapped with `@sangop.guard`.
- What a tool returns: Aadhaar, PAN, phone, e-mail, card numbers, API keys and the other known kinds are masked
  before the model sees them (or, in shadow mode, only counted).
- A SQL argument (`sql_param`): checked before the tool runs; blocked in enforce mode, logged in shadow mode.
- One audit ledger row per call, which `sangop audit summary` counts.

## What it does not cover

- Tools that are not wrapped with `@sangop.guard` (see [third-party-and-typescript-servers.md](third-party-and-typescript-servers.md)).
- The arguments the agent sends: they are not scrubbed (a SQL argument is checked, not scrubbed).
- Keys and passwords outside the nine formats; names, postal addresses and bank account numbers.
- Images, PDFs and audio are blocked by default, not scanned.

## 1. Install

```bash
pip install "sangop[fastmcp]"
```

## 2. Wrap the tool

Put `@mcp.tool` on the outside and `@sangop.guard` directly on the function. The mode comes from an environment
variable, so you can switch without a code change:

```python
MODE = os.environ.get("SANGOP_MODE", "shadow")          # "shadow" = log only, "enforce" = mask and block
PII_MODE = "shadow" if MODE == "shadow" else "tokenize"
SQL_MODE = "shadow" if MODE == "shadow" else "enforce"
```

```python
@mcp.tool
@sangop.guard(purpose="support", pii_mode=PII_MODE, sql_mode=SQL_MODE, sql_param="query",
              sql_policy=sangop.SqlPolicy(dialect="sqlite", max_rows=20, require_filter_column="tenant_id"))
def run_query(query: str) -> list[dict]:
```

Set the ledger once, when the server starts:

```python
if __name__ == "__main__":
    sangop.configure(ledger_path=".sangop/audit.db")    # the ledger `sangop audit summary` reads
    mcp.run()                                           # stdio
```

`configure()` runs a short self-test with synthetic values. Set `SANGOP_LEDGER_KEY` (from `sangop keygen`) in the
server's environment to make the ledger an HMAC chain.

## 3. Start in shadow mode

Point your MCP host (Claude Desktop, Cursor, ...) at the server with `SANGOP_MODE=shadow` in its environment. In
shadow mode nothing is changed or blocked: the agent gets the same results as before, and the ledger records what
Sangop would have masked and which queries it would have blocked.

## 4. Read the summary before switching

```bash
sangop audit summary --db .sangop/audit.db
sangop audit summary --db .sangop/audit.db --since 2026-12-01 --json
```

Look at three things:

- **PII found by kind**: what would be masked. A kind you expected to see in results but do not see means a format
  Sangop does not recognise; a kind you did not expect means data the agent was getting that it maybe should not.
- **SQL would-blocks by reason code** (`shadow`): each code is a query the agent sent that would be refused. For one
  query at a time, `sangop sql-check "SELECT ..." --dialect sqlite --max-rows 20 --require-filter tenant_id` prints
  the code and the reason. Change your tool's description or the policy until the would-blocks are the ones you want.
- **Verify**: the last line must say `OK`.

## 5. Enforce

Restart the server with `SANGOP_MODE=enforce`. Results are now tokenized, and a refused query raises `SangopBlocked`
with a message such as `[SQL_MULTI_STATEMENT] Sangop blocked this query: ...`, which the agent sees as the tool error.
FastMCP also writes a long traceback to the server's stderr for each refused query; that is normal.
Keep reading `sangop audit summary` now and then: blocks are counted by the same reason codes.

## 6. A trusted tool that needs a real value

A tool that sends an SMS needs the real phone number, not its token. Name the argument and the kind:
`@sangop.guard(purpose="notify", detokenize_params=("to",), detokenize_kinds=("PHONE_IN",))`. Other tokens in that
argument stay tokens, and each reveal writes a `detokenize` ledger event with counts by kind, never the values.
Tokens are kept in memory per process, so the two tools must run in the same server process.
