**Status: alpha** (early release; APIs may change - see [Stability and versioning](#stability-and-versioning)).

Sangop is a local-first safety layer between AI agents and your databases and tools: it runs on your machine and makes no network connections of its own.

```bash
pip install sangop
```

![Terminal demo: invented customer values become tokens, DROP and DELETE statements are blocked, and an edited audit ledger row is detected](https://raw.githubusercontent.com/sangop-dev/sangop/main/docs/assets/demo.gif)

Try it yourself: `python examples/demo_india.py` (from a copy of this repository)

[Known limits](#known-limits-open-core) | [SECURITY.md](https://github.com/sangop-dev/sangop/blob/main/SECURITY.md) | [SHARED_RESPONSIBILITY.md](https://github.com/sangop-dev/sangop/blob/main/SHARED_RESPONSIBILITY.md)

# Sangop

*Sangop (संगोप, from Sanskrit sam + gup, roughly "to guard well" - the name is an aim, not a promise).*

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/sangop-dev/sangop/blob/main/LICENSE)
[![Python 3.10 to 3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://github.com/sangop-dev/sangop/blob/main/pyproject.toml)

**A local, deterministic guard for the AI-agent tools you wrap with `@guard` (and, experimentally, for the results of
stdio MCP servers via `sangop wrap`), built for Indian identifiers: it masks the identifiers and secrets it recognises
in results, blocks risky SQL in the query argument you name, and, after `sangop.configure()`, keeps a hash-chained audit
log of what was masked and which SQL was blocked (counts and reason codes, not the masked values).**

## Try it in 10 minutes

Sangop is alpha. The demo uses synthetic values, a temporary folder and no network:

```bash
pip install sangop
sangop demo     # masking, SQL blocking and the audit ledger in one command
```

Then wrap your own tool: see [Protect an MCP tool](#protect-an-mcp-tool) (FastMCP example).

Recipes for FastMCP, PostgreSQL, MySQL and MCP servers you did not write: [docs/recipes/](https://github.com/sangop-dev/sangop/tree/main/docs/recipes).

## Trust facts

- Tokens are keyed HMAC-SHA256 values, not a plain hash. The key is 32 random bytes made for each process/session
  and kept in memory; a token shows 16 hex characters of the HMAC (more on a collision). Same value in the same
  session gives the same token ([tokenizer.py](https://github.com/sangop-dev/sangop/blob/main/src/sangop/tokenizer.py)).
- Releases are built by GitHub Actions and published to PyPI with Trusted Publishing; the publish action
  (`pypa/gh-action-pypi-publish`) adds Sigstore attestations ([release workflow](https://github.com/sangop-dev/sangop/blob/main/.github/workflows/release.yml)).
  From 2026.12.1, an SBOM (CycloneDX) is attached to each release run as a build artifact (GitHub keeps run
  artifacts for a limited time).
- No network connections by design ([tests/test_no_network.py](https://github.com/sangop-dev/sangop/blob/main/tests/test_no_network.py)). No ML model in the hot path.
- Audit ledger rows carry `ts_utc`. The chain is HMAC-SHA256 when `SANGOP_LEDGER_KEY` is set and plain SHA-256
  otherwise, and `sangop audit verify` says which ([audit.py](https://github.com/sangop-dev/sangop/blob/main/src/sangop/audit.py)).
  `sangop audit export` (JSON Lines) and `sangop audit summary` read it without changing it; Sangop never deletes
  rows, rotation is yours ([Audit ledger](https://github.com/sangop-dev/sangop/blob/main/docs/AUDIT_LEDGER.md)).
- Security advisories are published on GitHub, for example
  [GHSA-vrxg-3hp7-xr84](https://github.com/sangop-dev/sangop/security/advisories/GHSA-vrxg-3hp7-xr84).

## Security model and known limits (short)

- Sangop is a second layer. The main wall is a read-only database user that can read what the agent needs and no more.
- It covers the tools you wrap with `@guard`, and, experimentally, stdio MCP servers behind `sangop wrap`.
- It checks what a tool returns. What the agent sends is not scrubbed; the SQL argument you name is checked.
- It finds the kinds listed under [Known limits](#known-limits-open-core) by pattern and checksum. Anything else passes through as it is.
- Files, images and audio are not read. The media it recognises is blocked by default.
- The audit ledger is a file on your machine. Set a key and keep the anchor somewhere else.
- Start in `shadow` mode on your own data: it shows what Sangop finds there before anything is changed.
- More: [Security model](#security-model-read-before-use) and [Known limits](#known-limits-open-core).

## Install

```bash
pip install sangop             # "sangop[fastmcp]" for the FastMCP integration
```

**Tested on:** Linux and Windows with Python 3.10, 3.11, 3.12 and 3.13 in CI on every push, and on the maintainer's
Windows laptop before each release.

## Common questions

**Isn't a read-only database user enough?** A read-only role is a good idea, and we recommend it. It stops writes,
but it does not stop an agent from reading customer rows and passing Aadhaar, PAN or phone numbers, or API keys, on
to the model. Sangop works on what the tool returns: it replaces the identifiers and secrets it recognises with tokens
before the model sees them, blocks the destructive SQL its checks recognise as a second layer, and records each
guarded call in a hash-chained (tamper-evident with a key and anchor) audit ledger. Use both.

**Why not an NER-based PII tool?** They can work together. NER-based PII tools find names, places and other
entities with machine-learning models, and they are good at free text. Sangop is a small, deterministic layer for
MCP / FastMCP tools: it finds structured Indian identifiers and secrets with patterns plus checksums, runs without a
model, and adds a SQL guard and a hash-chained (tamper-evident with a key and anchor) audit ledger. It does not detect
names or addresses that have no
pattern (see [Known limits](#known-limits-open-core)); if you need those, run an NER-based PII tool alongside Sangop.

## Before and after

<!-- readme-example:code -->
```python
import sangop

sangop.configure(ledger_path="demo_audit.db")   # local audit ledger; no network, no telemetry

@sangop.guard(purpose="support", sql_param="query")
def run_query(query: str) -> list[dict]:
    # your real DB call goes here; 999941057058 is UIDAI's published test UID, not a person's number
    return [{"id": 7, "aadhaar": "999941057058"}]

print(run_query("SELECT id, aadhaar FROM customers WHERE id = 7 LIMIT 1"))
try:
    run_query("DELETE FROM users")
except sangop.SangopBlocked as e:
    print(e)
```

<!-- readme-example:output -->
```text
[{'id': 7, 'aadhaar': '[PII_AADHAAR_8bd40a00a823b4c5]'}]
[SQL_WRITE_BLOCKED] Sangop blocked this query: write/DDL statement blocked by read-only policy (DELETE)
$ sangop audit verify --db demo_audit.db
OK (unkeyed): 3 event(s) checked. Ledger is UNKEYED (plain SHA-256 chain, no SANGOP_LEDGER_KEY): edits that recompute the chain and cut-off last rows (truncation) are NOT detected.
anchor: 3:932dccc86c1429cf7924cb5ced927d353422a30cd4e35c325d5723a89fc53332
(keep a copy of the anchor where the ledger's writer cannot change it; pass it as --anchor next time)
```

The agent gets a token instead of the Aadhaar number, the `DELETE` never reaches the database, and the audit
ledger checks out. Set `SANGOP_LEDGER_KEY` (see `sangop keygen`) to make the ledger an HMAC chain.

## What it does by default

- **Scrubs tool results.** Personal data and secrets it recognises in what a guarded tool returns become tokens
  before the agent sees them (arguments the agent sends are not scrubbed).
- **Blocks unsafe SQL.** For the argument you name in `sql_param`, the query is parsed into an AST; writes, DDL,
  several statements and reads without a limit are blocked (`sql_mode="shadow"` only logs).
- **Logs every guarded call** to a local, hash-chained audit ledger, without the values it recognised, once
  `sangop.configure()` has set a ledger path (the default path is `.sangop/audit.db`).
- **No network, no telemetry.** It runs inside your process and opens no connections (`tests/test_no_network.py`).

> **Status: 2027.1 alpha.** Engineering aid only.
> **Not legal advice, and not a compliance guarantee.**
> See [Shared responsibility](https://github.com/sangop-dev/sangop/blob/main/SHARED_RESPONSIBILITY.md) and the [Disclaimer](#disclaimer).

## How it is built

It sits inside your MCP / FastMCP tool server, between the agent and your database or other tools. One decorator is
designed to keep the personal data and secrets it recognises from reaching the model, blocks the destructive or bulk
SQL its checks recognise (on by default), and writes a hash-chained audit ledger of what it masked, blocked or let
through (tamper-evident when `SANGOP_LEDGER_KEY` is set and you keep the anchor; without a key, edits that recompute
the chain or cut the last rows are not detected). It helps reduce risk; it does not catch everything - see
[Known limits](#known-limits-open-core).

- **Local and deterministic.** Runs in-process. **It makes no network connections and sends no telemetry** (checked
  by `tests/test_no_network.py`, which blocks sockets while the library runs). No LLM in the hot path: compiled
  regex + checksums + SQL AST (sqlglot), so the same input is judged the same way every time.
- **Built around Indian identifiers:** Aadhaar (Verhoeff), PAN, GSTIN (check char), IFSC, Indian mobile, UPI ID -
  plus email, cards (Luhn) and nine secret formats (exact list under Known limits). This open core ships a **basic
  rule set** for the common written forms. Accuracy is measured and published with its limits stated
  (see [Accuracy](#accuracy-measured-with-caveats)).
- **Evidence, not a certificate.** The audit ledger is a hash-chained (optionally HMAC-keyed) record you can verify
  and keep as evidence of the safeguards your agents ran under. It does not make an organisation compliant with the
  DPDP Act or any other law, and it is not an audit or a certification (see [Disclaimer](#disclaimer)).
- **Adopt in small steps:** `sangop scan` your own code, run the guard in `shadow` mode (it counts and logs, changes
  nothing), then switch to the default modes (mask and block). See [Recommended adoption path](#recommended-adoption-path-low-risk).
- Small, readable codebase so your team can audit every line before trusting it.

## Quickstart (5 minutes)

You need Python 3.10+ and a copy of this folder. No account, no network, no MCP host.

**Windows (PowerShell)**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[fastmcp]"
python examples\quickstart\client_demo.py
```

**macOS / Linux (bash)**

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[fastmcp]"
python examples/quickstart/client_demo.py
```

You should see three calls (a customer record, a note with an API key pasted in it, an unfiltered query),
each answered three ways: without Sangop, in `shadow` mode (looks, changes nothing) and in `enforce` mode
(personal data replaced by tokens like `[PII_AADHAAR_xxxxxxxxxxxxxxxx]`, the query refused). A destructive `DROP TABLE`
is shown only against `enforce`. Then check the audit log: `sangop audit verify --db .sangop/quickstart_enforce.db`
should print `OK`. All data is invented and generated at run time.

To run the same tools as a real stdio MCP server: `python examples/quickstart/server.py` (or `... shadow`);
`examples/quickstart/claude_desktop_config.example.json` shows the shape of a host config with placeholder paths
(we have not run it in every MCP host; check yours). The step-by-step adoption path (scan, shadow, enforce) is in
[`examples/quickstart/ladder.md`](https://github.com/sangop-dev/sangop/blob/main/examples/quickstart/ladder.md).

**What Sangop does not do** (details in Known limits below): it does not detect names or addresses that have no
pattern, bank account numbers, or anything outside tool calls that go through `@guard`; it finds the common written forms
of the kinds it knows, not every form; it can mask values that are not personal data; it is a pattern matcher, not a judge of your data. Who is responsible for what:
[Shared responsibility](https://github.com/sangop-dev/sangop/blob/main/SHARED_RESPONSIBILITY.md).

## Protect an MCP tool

<!-- readme-mcp-example:code -->
```python
from fastmcp import FastMCP
import sangop

sangop.configure(ledger_path=".sangop/audit.db")   # runs a canary self-test
mcp = FastMCP("support")

@mcp.tool
@sangop.guard(purpose="support", sql_param="query",
              sql_policy=sangop.SqlPolicy(max_rows=20, require_filter_column="tenant_id"))
def run_query(query: str) -> list[dict]:
    # your real database call goes here; this synthetic row uses UIDAI's published test UID
    return [{"id": 7, "tenant_id": 5, "aadhaar": "999941057058"}]
```

What happens on each call:

1. **SQL guard** - the `query` argument is parsed into an AST. Writes/DDL,
   multiple statements, unparseable SQL, row locks (`FOR UPDATE`), a missing or non-literal `LIMIT` (or one above
   `max_rows`, also on `UNION`/`INTERSECT`/`EXCEPT`), row-folding aggregates (`string_agg`, `group_concat`,
   `json_agg`, ...), and file/network/session functions (`pg_read_file`, `dblink`, `load_extension`, `LOAD_FILE`, ...)
   are blocked (`SangopBlocked`). With `require_filter_column`, a plain query that forgot its tenant filter is refused too; this is a
   reminder, not a wall between tenants (see [Known limits](#known-limits-open-core)). A SQL argument that is not a string or `None` (bytes,
   a list, a number, ...) is blocked too; `None` (an optional SQL argument that was not given) means "no SQL", is
   not checked and is noted in the ledger. A `sql_param` name that is not a parameter of the function is an error when the
   guard is made. If the SQL argument is also in `detokenize_params`, the query is checked again after the real
   values are put back, and blocked if it no longer passes (the tool never receives SQL the guard did not check).
   Use `sql_mode="shadow"` to only log. This is a **second layer**: see "Security model" below. FastMCP writes a long
   traceback to stderr for a blocked query; that is normal, the model gets one line with the reason.
2. **PII/secret scrubbing** - the result is scrubbed before the model sees it:
   a PAN (shown here masked as `ABXXXXXX4F`) -> `[PII_PAN_3f9a12c04b7d51e8]`. Modes: `tokenize` (reversible,
   default), `redact`, `shadow` (log only; the original object is returned). Strings, text in bytes (bytes around a masked
   value stay as they are; return text as `str` where you can), dict keys and values,
   lists/tuples/sets, dataclasses, pydantic models, plain objects, generators (item by item) and exception
   messages are all scrubbed. Async tools work too, also behind an ordinary decorator or as an object with an
   async `__call__`: an awaitable that a tool returns is awaited by the guard and its result scrubbed (bytes only when they are not media, see item 3). A lazy iterable **nested inside** a result (a generator, `map`, `zip`, `filter`,
   `iter(...)`, `itertools.chain` inside a dict or list) is read into a list of at most 10,000 items and scrubbed;
   a longer one, an async iterator nested inside a result, or one that raises while being read is replaced by a
   `[SANGOP_BLOCKED: ...]` placeholder and a `nested_iterable_blocked` ledger event (fail closed). A tool that raises gets a `SangopToolError` with a scrubbed message (the original
   exception is not chained) and an `error` event in the ledger. An exception that is not an `Exception`
   (`KeyboardInterrupt`, `SystemExit`, `asyncio.CancelledError`, a library's own `BaseException`) keeps its type,
   with its message, arguments and attributes scrubbed and chained exceptions dropped. A `memoryview` is read like
   bytes. Shared objects are never changed in place: an `Enum` member, or an object whose copy is the object
   itself, is replaced in the result by its scrubbed value (or a scrubbed dict of its attributes). A pydantic model
   is also checked in its JSON form (`model_dump(mode="json")`), so a custom serializer cannot put a value the
   fields do not show into the output.
3. **Recognised media is not let through silently, by default** - images, PDFs, Office files, archives and audio are **not
   read** by Sangop (no OCR). The common formats (PNG, JPEG, GIF, WebP, BMP, TIFF, HEIC/HEIF,
   AVIF, PDF, ZIP/Office, OLE, WAV, Ogg, FLAC, MP3, MP4) are recognised by their content, as raw
   `bytes`/`bytearray`/`memoryview`, as a base64 `data:` URI or base64 text inside a string, or as an MCP
   `ImageContent`, `AudioContent` or `EmbeddedResource` with a blob - also nested anywhere inside a result.
   Only the media piece is replaced; other values in the result are still scanned for personal data. Return a file
   and its text as separate values (see [Known limits](#known-limits-open-core)).
   By default (`media_mode="block"`) each one is replaced by
   `[SANGOP_BLOCKED: media <kind> not scanned]` (an MCP content block becomes a `TextContent`) and a
   `media_blocked` ledger event records kind, detected and claimed MIME type, size, tool and purpose - never the
   content, never a plain hash (an HMAC fingerprint only when a ledger key is set). `media_mode="allow"` (per tool:
   `@sangop.guard(..., media_mode="allow")`, or for all tools: `sangop.configure(media_mode="allow")`) passes media
   on unchanged and **unscanned** and writes `media_unscanned`. Data that claims to be media but cannot be decoded
   is always blocked. `pii_mode="shadow"` changes nothing and only logs.
4. **Just-in-time detokenization** - a trusted tool can receive the real value, but only for the token kinds you
   name: `@sangop.guard(purpose="notify", detokenize_params=("phone",), detokenize_kinds=("PHONE_IN",))`.
   `detokenize_kinds` is **required** with `detokenize_params` (leaving it out is an error); `"*"` reveals every
   kind and is flagged in the ledger. Each reveal writes a `detokenize` event (counts by kind, never the values),
   and a value revealed in a call is masked again if the tool echoes it back as the same text or in a form that Sangop
   recognises.
5. **Audit ledger** - one event per call in SQLite (WAL) with a hash chain. Values Sangop detects as PII are not written in
   clear (personal data it does not recognise can still appear, see Known limits); SQL text is
   stored redacted. Set `SANGOP_LEDGER_KEY` (a long random value, at least 16 characters and preferably 32+, kept outside the ledger) to make it an
   HMAC-SHA256 chain; without a key `sangop audit verify` says the ledger is **unkeyed**. `sangop keygen` prints a
   suitable random key (see CLI). See Known limits.

**The token vault.** Tokens are turned back into real values through a vault in your process's memory
(`sangop.get_vault()`; `sangop.configure()` starts a new one). It grows by one entry for each new distinct value it
tokenizes; `len(sangop.get_vault())` says how many it holds. Call `sangop.get_vault().clear()` between independent
sessions (for example when one user's conversation ends and the next one starts). Tokens given out before `clear()`
can no longer be revealed: `detokenize_params` leaves them as tokens. To cap its memory, set
`sangop.configure(vault_max_entries=10_000)` (default `None`: no cap, as before). Once the vault holds that many
values, values already in it keep their token, every new value is **redacted** (`[REDACTED_<KIND>]`, it cannot be
revealed) until `clear()`, and one `vault_full` ledger event is written. `sangop wrap --vault-max-entries N` does the
same in the proxy.

## Protecting a server you did not write (experimental proxy)

`sangop wrap` starts one stdio MCP server (Python, TypeScript, Go, ...) as a child process and sits between it and
your MCP host. It checks the server's answers to tool calls, resource reads, prompts and tasks, their errors included, with the same
open-core detectors and media rules as `@guard`. Other messages, such as the list of tools, pass as they are. It writes one
`proxy_tool_result` ledger event per checked response (counts by kind, never values; default
ledger `.sangop/proxy_audit.db`). The default mode is `shadow` (forwards everything unchanged and only counts);
`--mode enforce` sends the masked results. Arguments the agent sends are **not** scrubbed; SQL in them is checked only
when you name the argument (next part). In your MCP host's config, put `sangop` in front of the server's own command. Give `--ledger` a full
path: a host may start the server in a folder where it cannot write, and `sangop wrap` does not start the server when it
cannot open its ledger. First only count (shadow):

```json
{"mcpServers": {"support": {"command": "sangop", "args": ["wrap", "--ledger", "/home/you/sangop/support.db",
  "--", "python", "/home/you/support/server.py"]}}}
```

Then, when `sangop audit summary --db /home/you/sangop/support.db` shows what you expect, mask:

```json
{"mcpServers": {"support": {"command": "sangop", "args": ["wrap", "--mode", "enforce",
  "--ledger", "/home/you/sangop/support.db", "--", "python", "/home/you/support/server.py"]}}}
```

On Windows write the paths like `C:\\Users\\you\\sangop\\support.db` (JSON needs the double backslash).

### Check SQL before the server gets it (experimental, off by default)

If a tool of that server takes SQL, name the argument. The query is then judged by the same rules as `sql_param` of
`@guard` ([SQL guard](https://github.com/sangop-dev/sangop/blob/main/docs/SQL_GUARD.md)). First only count (shadow);
`sangop audit summary` shows what would have been refused, by reason code:

```json
{"mcpServers": {"shop": {"command": "sangop", "args": ["wrap", "--ledger", "/home/you/sangop/shop.db",
  "--sql-arg", "sql", "--sql-dialect", "postgres", "--", "node", "/home/you/shop/index.js"]}}}
```

Then refuse:

```json
{"mcpServers": {"shop": {"command": "sangop", "args": ["wrap", "--mode", "enforce", "--ledger", "/home/you/sangop/shop.db",
  "--sql-arg", "sql", "--sql-dialect", "postgres", "--", "node", "/home/you/shop/index.js"]}}}
```

In enforce mode a call whose SQL is refused is not sent to the server; the agent gets a tool error with a reason code such
as `[SQL_WRITE_BLOCKED]` or `[SQL_LIMIT_REQUIRED]` and can correct its query. The SQL itself is never changed. `--sql-arg`
can be repeated; `--sql-max-rows N` is the highest `LIMIT` (default 100; 0: no `LIMIT` needed). In `--sql-dialect` give the
database that your server really uses, so that Sangop uses the rules for that database (without it Sangop prints a warning at
the start). The grants of the database user stay the wall.

What this does not cover: Sangop sees only the calls to the one MCP server it wraps. A command in a terminal, the host's
own file reader (for example of an environment file with keys), other MCP servers, and tools that change data without
SQL (a `drop_table(name)` tool) are not checked. Keep a read-only database user as well.

Details and limits: [MCP servers you did not write](https://github.com/sangop-dev/sangop/blob/main/docs/recipes/third-party-and-typescript-servers.md).

## Recommended adoption path (low risk)

1. `sangop scan .` - offline scan of your own code; changes nothing.
2. `pii_mode="shadow"`, `sql_mode="shadow"` - observe in staging; blocks nothing.
3. Default modes - tokenize PII and block dangerous SQL once you trust the results.

## CLI

```bash
sangop scan PATH            # find secrets/PII in YOUR OWN files (masked output, exit 1 on secrets); says what it did not read
sangop sql-check "SQL"      # check one statement against the policy (prints a reason code when blocked)
sangop audit verify         # check the hash chain of .sangop/audit.db (prints an anchor; use --anchor ID:HASH later)
sangop audit tail -n 20
sangop audit export --since 2026-12-01 --out ledger.jsonl   # every row as JSON Lines (read-only open)
sangop audit summary        # counts: events, PII by kind, SQL blocks by reason code, verify status (--json)
sangop keygen               # print a random 32-byte ledger key (64 hex characters); writes no file
sangop audit verify --allow-unkeyed   # with a key set: accept older rows written before the key (see Known limits)
sangop --version            # the installed version
sangop selftest             # canary test with synthetic values; also prints the active rule set and the loaded plugins
sangop wrap -- python server.py   # EXPERIMENTAL stdio proxy for one MCP server (shadow by default; --mode enforce)
sangop wrap --sql-arg sql --sql-dialect sqlite -- python server.py   # the same, and check the SQL in argument "sql"
```

`sangop keygen` prints only the key on stdout and a short safety note on stderr. It never writes the key to a
file. Keep the key in a password manager (never in git, chat or screenshots) and put it in the environment of the
process that writes the ledger, for example (PowerShell, current session only):

```powershell
$env:SANGOP_LEDGER_KEY = (sangop keygen)
```

Anyone who has the key can write valid ledger rows, so treat it like a password. If you lose it, older keyed rows
can no longer be verified with a new key.

## Measured on the dev machine (2026.12.1, Python 3.12, synthetic data, 14 Dec 2026)

`python bench/bench.py`, three runs on a 2-core laptop (AMD A9-9420e, Windows 10) on mains power with no tests
running; p50 is the middle of the three runs, p99 is the range seen (p99 moves a lot with other programs on the
machine).

| Operation | p50 | p99 |
|---|---|---|
| scrub one sentence | ~0.10 ms | 0.5-3.6 ms |
| `check_sql` one query | ~2.4 ms | 6.3-39.6 ms |
| full guard, 20-row result with ~80 PII values, no ledger | ~10.0 ms | 19.0-32.8 ms |
| full guard, 20-row result with ~80 PII values, with ledger | ~10.7 ms | 22.6-78.9 ms |

The earlier numbers here (v0.1, Python 3.13) came from an older version and another setup; they are not comparable.

**Long texts (same machine, indicative).** A 260 KB text with 20,000 phone numbers takes about 0.2 s. A database
`statement_timeout` and a limit on the size of tool results stay your protection against very large inputs.

Numbers depend on hardware. Run `python bench/bench.py` on your machine.

## Accuracy (measured, with caveats)

We measure on our own synthetic **India-PII benchmark** (English, Hindi and Hinglish, with look-alike decoys): a main
dataset plus seven holdout sets with different seeds, templates and value generators. The sets themselves are kept
private (their values are synthetic but checksum-valid, so one could match a real person by chance); their **sha256
fingerprints** are published in [`bench/india_pii/README.md`](https://github.com/sangop-dev/sangop/blob/main/bench/india_pii/README.md), together with the file format
and the exact method, so anyone can run `bench/india_pii/score.py` on their own data. Strict span matching (kind and
exact start/end must match), micro-averaged. **All rows were measured on 5 Nov 2026 with the rules of release 2026.11.0.** The
main dataset was scored again with 2027.1.0 on 25 Dec 2026 and is unchanged; the holdout rows were not measured again for this
table, so they do not show what 2027.1.0 improved.

**Sangop open core** (this repository, basic rule set):

| Set | Precision | Recall | F1 |
|---|---:|---:|---:|
| main dataset | 1.000 on this synthetic set | 0.977 | 0.988 |
| holdout 1 | 0.995 | 0.860 | 0.922 |
| holdout 2 | 0.986 | 0.737 | 0.843 |
| holdout 3 | 0.883 | 0.531 | 0.663 |
| holdout 4 | 0.926 | 0.459 | 0.614 |
| holdout 5 | 0.742 | 0.404 | 0.523 |
| holdout 6 | 0.708 | 0.749 | 0.728 |
| holdout 7 | 0.929 | 0.338 | 0.495 |

**Sangop Pro** (a separate, closed add-on with tuned rules for how Indian identifiers are actually written; not
publicly available yet; installed on top of this package through the [rules plugin](#rules-plugins) hook, still local):

| Set | Precision | Recall | F1 |
|---|---:|---:|---:|
| main dataset | 1.000 on this synthetic set | 1.000 on this synthetic set | 1.000 on this synthetic set |
| holdout 1 | 0.993 | 0.968 | 0.980 |
| holdout 2 | 0.911 | 0.955 | 0.932 |
| holdout 3 | 0.750 | 0.869 | 0.805 |
| holdout 4 | 0.965 | 0.558 | 0.707 |
| holdout 5 | 0.952 | 0.853 | 0.900 |
| holdout 6 | 0.717 | 0.785 | 0.749 |
| holdout 7 | 0.996 | 0.896 | 0.944 |

How to read these numbers:

- **Holdouts are not all fresh.** Our rule: a holdout is only *scored* until its misses are looked at; after that it
  becomes a development set. Holdouts 1-3 and 5-7 have been used that way, so their numbers are an upper bound. Holdout
  4 is a "known limits" set that is only scored.
- **Where the open core's precision is lower, it is mostly partial masks, not false alarms.** For example, a
  prefix in front of a phone number can stay visible while the number is masked, and
  strict scoring counts that as one wrong and one missed value. Masks that touch no real value at all are no more
  frequent in the open core than with Pro on any of the eight sets.
- **Holdout 4 recall is low for both** because most of its values are kinds Sangop does not detect at all: person
  names, postal addresses and bank account numbers (930 of the 1,236 values Pro misses there).
- Some sets were built to stress fail-safe choices that mask more than strictly needed (an ambiguous number is masked
  whole rather than guessed), which lowers strict precision on purpose.

The benchmark is authored by this project and its generator knows the checksum rules, so treat it as a regression
and comparison aid, not a promise about your data. Speed and memory on one machine (indicative, not a performance
claim, 14 Dec 2026, the laptop above on mains power): `score.py --detector sangop` reports about 0.54 ms per
example on the main dataset (detector plus the script's own file reading) and the process peaks at about 36 MB of
RAM including imports (Windows peak working set). The main dataset scores were re-run that day and are unchanged.

Measured on a synthetic dataset authored by this project; real-world results will differ.

## Security model (read before use)

Sangop is a **second layer**. The real defence for your database is its own **read-only database
user**, restricted to the tables, schemas and rows that the agent may see (row-level security, a separate
read replica, no file/extension privileges). The SQL guard is a deterministic check in front of that user: it
catches the common mistakes and the obvious attacks. For PostgreSQL and SQLite it accepts only functions on a
default allow-list (see "Function allow-list" below); the other dialects are experimental, and there the grants of the
database user are the wall. Give the agent's database account no more rights than it needs, and
treat a guard bypass as a bug to report (see `SECURITY.md`).

SELECT-only grants are not enough: also set default_transaction_read_only = on for the agent's database user (PostgreSQL lets every role create large objects).

Set a **`statement_timeout`** (and a row/memory limit) on the database account: Sangop blocks `WITH RECURSIVE` by
default (`SqlPolicy(allow_recursive=True)` to allow it), but a query that is allowed can still be heavy;
the timeout cancels it.

A separate security review of the pre-release (private) versions 0.1.3 and 0.1.4, before the first public release
2026.11.0 (October 2026, synthetic data only; done by the project's own AI research assistant, **not** a third-party
audit), found six issues in 0.1.3 that are fixed in 0.1.4: scrubbing skipped some return types, error messages and
generators; bulk-extraction and tenant-filter checks could be bypassed; dangerous functions were not blocked. Each
has a regression test in `tests/test_security_regressions.py`. A re-review of 0.1.4 closed four of them and found
two partial (unknown custom objects, `ARRAY(subquery)` and `*_object_agg` folding) plus two small ones (configuration
reads, denial of service); these are fixed in the same release and covered by `tests/test_reaudit_regressions.py`.
This is an early release: use it as one layer, next to the database settings below. It is an aid, not an assurance.

### Database settings for the agent's user

Each line below was checked on PostgreSQL 16.15 and on Python 3.13 with SQLite 3.53 (14 Nov 2026, synthetic data).

PostgreSQL:

- Grant `SELECT` only on the tables (or columns) the agent needs. Never give the agent's user `pg_read_all_data`
  (it reads every table without a `GRANT`) or `pg_read_all_stats` (it shows other sessions' query texts).
- `ALTER ROLE agent SET default_transaction_read_only = on;` makes writes such as `lo_creat()` fail. It is a default,
  not a lock: the session can switch it off with `SET default_transaction_read_only = off` or
  `set_config('default_transaction_read_only', 'off', false)` (Sangop blocks both: only `SELECT` passes and
  `set_config` is denied). Switching it off inside a running transaction fails ("must be set before any query").
  `pg_logical_emit_message()` and `txid_current()` still run under it; Sangop denies them.
- `REVOKE EXECUTE ON FUNCTION set_config(text, text, boolean) FROM PUBLIC;` stops `set_config()` but not the `SET`
  command, and it also affects every other application that uses the same database.
- `ALTER ROLE agent SET statement_timeout = '5s';`, `... SET lock_timeout = '1s';` and
  `... SET idle_in_transaction_session_timeout = '30s';` (pick your own values). A query that
  is allowed can still be heavy; the timeout cancels it.

SQLite:

- Open the database read-only: `sqlite3.connect("file:shop.db?mode=ro", uri=True)`; writes then fail. `ATTACH` can
  still create a new database file on such a connection (Sangop blocks `ATTACH`).
- `PRAGMA query_only = ON` and `PRAGMA trusted_schema = OFF`. The same connection can switch `query_only` off again
  with another `PRAGMA` (Sangop blocks `PRAGMA` statements).
- `conn.enable_load_extension(False)` where your Python build has it; in Python's `sqlite3` loading extensions is
  already off by default.

### Function allow-list (default for PostgreSQL and SQLite)

With `dialect` set to `postgres`, `redshift`, `materialize`, `risingwave` or `sqlite`, or left as `None`, the SQL
guard accepts only functions on a default allow-list: common aggregates (`count`, `sum`, `avg`, `min`, `max`,
`stddev`, `percentile_cont`, ...), window functions (`row_number`, `rank`, `lag`, `lead`, ...), conditionals
(`coalesce`, `nullif`, `greatest`, `least`), math, strings (`lower`, `trim`, `substring`, `replace`,
`regexp_replace`, ...), date and time (`now`, `date_trunc`, `extract`, `to_char`, `strftime`, ...) and functions that
read JSON values, plus syntax such as CAST, CASE, EXTRACT, INTERVAL, LIKE, IN and BETWEEN.
`sangop.sqlguard.default_allowed_functions("postgres")` returns the full list. Any other function is refused, and the
message names it:

```text
function 'my_fn' is not in the default allow-list for postgres; if it is safe for your database, add it with SqlPolicy(extra_allowed_functions={...})
```

Add the names you have checked:

```python
SqlPolicy(dialect="postgres", extra_allowed_functions=frozenset({"my_fn", "reporting.my_fn"}))
```

A call written with a schema (`reporting.my_fn(...)`) is accepted when you add `reporting.my_fn` or `my_fn`; a listed
name called in a schema other than `pg_catalog` (`public.lower(...)`) is treated as your own function and refused
until you add it. `SqlPolicy(allowed_functions=...)` replaces the default list with your own, as before. The other
dialects (MySQL/MariaDB, DuckDB, SQL Server, Oracle, ...) keep the deny-list; set `allowed_functions` for them.

**The backstop still applies to every name, also to names you add:** the deny-list, the family rules below, the
row-folding rules (aggregates and constructs that put many rows into one value), the text-query rule, unicode escapes
and MySQL executable comments. Adding `pg_sleep` or `json_agg` to `extra_allowed_functions` does not let them through.
`repeat`, `printf`, `randomblob` and `zeroblob` are not on the list, because they build large values.

`lpad` and `rpad` are accepted only when the length is written as a number of at most 1000 (`lpad(code, 5, '0')`); a column, an expression or a larger number is refused.

`format()` is accepted only when its format is written in the query, with no `*` width and no width or precision above 1000 (`format('%s-%s', a, b)`, `format('%10s', name)`).

`percentile_cont`, `percentile_disc` and the quantile functions take one plain number from 0 to 1 (or a bind parameter) as the fraction; an array, a cast, a string, a column or a sub-query is refused as row-folding.

Names are checked as the query writes them: a name that sqlglot maps to a listed function (for example `ucase`, `year` or `array_join` on PostgreSQL) is refused unless it is itself on the list.

### Supported SQL dialects

Tested in depth: PostgreSQL and SQLite, which use the default function allow-list above. Experimental: MySQL/MariaDB, DuckDB, SQL Server (T-SQL), Oracle and others, which use a deny-list of functions. For an experimental dialect, the grants of the database user are the wall: give it rights on the tables it may read and no others. Set allowed_tables and an allowed_functions allow-list as an extra check. We fix reported gaps in point releases.

ClickHouse is one of the experimental dialects. Give its database user rights on the tables it may read and no others; that is the
wall there.

Always set SqlPolicy(dialect=...) to the database you run, so the guard uses the rules for that database. The grants of the database user stay the wall.
For MariaDB use `dialect="mysql"`.

These rules run in every case, also on names you allow. For PostgreSQL and SQLite (and for the default
`dialect=None`; the PostgreSQL rules also for `redshift`, `materialize` and `risingwave`) whole families of system
names are blocked, so a new
system function is refused before anyone lists it: functions starting with `pg_`, `lo_`, `txid_` or `dblink`, and
tables starting with `pg_`, except `pg_typeof`, `pg_size_pretty`, `pg_column_size` and the schema tables `pg_tables`,
`pg_views`, `pg_indexes`, `pg_class`, `pg_namespace`, `pg_attribute`, `pg_type` (and `information_schema`, except
`user_mapping_options`); functions and tables starting with `sqlite_`, except `sqlite_version`, `sqlite_source_id`,
`sqlite_compileoption_used` and the tables `sqlite_master`, `sqlite_schema`, `sqlite_temp_master` and
`sqlite_temp_schema`; SQLite `pragma_` functions and tables, except `pragma_table_info`, `pragma_table_xinfo`,
`pragma_index_list`, `pragma_index_info` and `pragma_foreign_key_list`, and the `dbstat` table. PostgreSQL also
blocks functions starting with `postgres_fdw`, `http_` or `crosstab`, and `http`. For DuckDB (and `dialect=None`),
functions starting with `read_`, ending in `_scan`, or with `execute` or `serialize` in the name are blocked. A PIVOT
whose output columns come from the data (DuckDB `ON col` without `IN`, Snowflake `IN (ANY ...)` or `IN (SELECT ...)`)
is blocked as row-folding; a PIVOT that lists its values is allowed. `--` without a following space is refused for
`mysql`, `doris`, `starrocks`, `singlestore` and `dialect=None`. A unicode-escaped name or string (`U&"..."`, `U&'...'`) is
blocked in every dialect. A function whose argument is a bare query (`JSON_ARRAY(SELECT ...)`, `ARRAY(SELECT ...)`)
is blocked as row-folding; EXISTS, IN, ANY / ALL and a bracketed scalar sub-query are allowed. After `IN` only a list in
round brackets, a sub-query, a placeholder or `UNNEST(...)` may stand; a name or a value there is refused in every dialect.
Which placeholders pass depends on the dialect, whose parser has to
read them (examples in [docs/SQL_GUARD.md](https://github.com/sangop-dev/sangop/blob/main/docs/SQL_GUARD.md)).

### Who maintains it, and how

Sangop is built and maintained by Arvind Kumar, an independent founder in Raipur, India, who decides what it does and
signs off every release. What that means for you:

- **A steady rhythm.** We plan one release a month. A serious problem does not wait for it: we aim to ship a patch
  release sooner.
- **A private way to report, and an answer.** Security reports go through GitHub, and we aim to acknowledge them within
  7 days ([SECURITY.md](https://github.com/sangop-dev/sangop/blob/main/SECURITY.md)).
- **Fixes in the open.** Fixed security problems are listed in the changelog, with a regression test for each.
- **Nothing of ours to depend on at run time.** Sangop runs on your machine, with no account, no licence key and no
  server of ours. The licence is Apache-2.0, so you can pin a version, change it, or carry it on yourself.

Development uses AI coding assistants under fixed rules: every change starts with a
failing test; the full suite (about 5,000 test cases, counted on 25 Dec 2026) runs on Linux and Windows before a release; a separate AI-assisted
security review attacks each release candidate, and every fixed finding gets a regression test. None of this is a
third-party audit; one is planned before any enterprise offering. You don't have to take our word for it: the code,
its tests and the speed benchmark are here. Run them, and try to break it ([SECURITY.md](https://github.com/sangop-dev/sangop/blob/main/SECURITY.md)).

A separate paid add-on (Sangop Pro) is planned; it is not available yet.

## Known limits (open core)

Sangop lowers risk; it does not catch everything. This section says what it covers, what it leaves to other layers, and what
to put next to it.

### What to put next to Sangop

| Area | What Sangop covers | What to put next to it |
|---|---|---|
| Database | Refuses the risky SQL its checks recognise, before your tool runs | A read-only user with rights on the tables the agent needs, row-level security for tenants, `statement_timeout`, and a size limit on what a tool returns |
| Indian identifiers, e-mail, cards | Masks the common written forms | A `shadow` run on your own data: compare the counts with what you know is in it, because a zero does not show that nothing is there. Keep fields the agent does not need out of the query |
| Names, addresses, bank account numbers | Not detected | Leave these columns out of the result, or run an NER-based PII tool alongside |
| Keys and passwords | Masks the nine formats below | Keep every other key and password out of tool results |
| Files, images, audio | Blocks the media it recognises, by default | Return files and text as separate values, and keep `media_mode="block"` |
| Agent instructions | Not judged: Sangop does not read the meaning of text | The permission prompts of your MCP host, and as few tools per agent as the job needs |
| Who may call a tool | Not Sangop's job | Authentication and encryption in your host and MCP layer |

### Detection

- **Kinds:** Aadhaar, PAN, GSTIN, IFSC, Indian mobile numbers, UPI IDs, e-mail addresses and payment cards, in the common
  written forms. Pattern rules cannot know every way a value can be written or stored. Look at your own data in `shadow` mode,
  and do not make masking your one safeguard for a sensitive column.
- **Secrets, nine formats:** PEM private keys, JWTs, AWS access key IDs, Anthropic, OpenAI and GitHub keys, Google API keys,
  Slack bot and user tokens, and Telegram bot tokens. **Anything else is not recognised as a secret**, database passwords
  included, and reaches the model unchanged.
- **Look-alikes are masked too.** About 1 in 10 numbers with 13 to 19 digits fits the check digit of a card by chance: some
  timestamps and long IDs, and the IMEI of a phone. A 12-digit number can look like an Aadhaar, and a 10-digit order number like a
  mobile number. A masked integer becomes text, so a tool with a typed result can then fail its output check. If a tool
  returns such numbers and no cards, switch off `CARD` alone:

  ```python
  import sangop
  from sangop.detectors import known_kinds

  @sangop.guard(purpose="orders", kinds=tuple(k for k in known_kinds() if k != "CARD"))
  ```

  A kind that is not in the list is not masked, so start from the full list as shown.
- **Return plain data:** dicts, lists, strings, numbers, dataclasses. Very long or deeply nested values, such as a large
  generator inside a result, can come back as a placeholder instead of their content. Keep results small
  and flat.

### SQL

- The guard reads the text of the query. It does not know your tables, your users or how much a query costs
  ([what it blocks](https://github.com/sangop-dev/sangop/blob/main/docs/SQL_GUARD.md)).
- PostgreSQL and SQLite are tested in depth. The other dialects are experimental. There, the grants of the database user are
  the wall: give it rights on the tables it may read and no others, and set `allowed_tables` and `allowed_functions` as an
  extra check. Always set `dialect` to the database you run.
- `require_filter_column` reminds an agent that forgot the filter. It does not keep tenants apart; row-level security, or a role or
  view for each tenant, does.
- `allowed_tables`: write `schema.table` for any schema except the default one, and test your policy with
  `sangop.sqlguard.check_sql(query, policy)` on the queries your agent really sends. The grants of the database user stay the wall.

### Tokens

- Tokens live in the memory of your process and can be turned back there. Another server instance cannot turn them back, and
  whoever controls the machine can read the originals. Set `vault_max_entries`, or call `get_vault().clear()`, in a long-running process.
- `detokenize_kinds` is a permission by kind of value. Give it to as few tools as you can, name the kinds, and avoid `"*"`. Each
  reveal is written to the ledger.

### Audit ledger

- It is tamper-evident when you set `SANGOP_LEDGER_KEY` (from `sangop keygen`) and keep the printed anchor where the writer of the
  ledger cannot reach it. Take a new anchor often. Without a key, `sangop audit verify` says that the ledger is unkeyed.
- It shows what Sangop recorded. It is not a record of everything that happened on the machine.
- Values that Sangop recognises are not stored in clear. Other data in a query, such as a name, can be: protect the file like
  other sensitive data.
- Give it a folder it can write to, and do not move or delete the file while a process writes to it
  ([rotation](https://github.com/sangop-dev/sangop/blob/main/docs/AUDIT_LEDGER.md#retention-and-rotation)).
- **If a guarded call ends with an error, your tool may already have run.** Check what it did before you run it again.

### `sangop wrap` (experimental)

- The `sangop wrap` proxy works with one stdio server at a time and checks its answers to tool calls, resource
  reads and prompts. Other messages and the server's own log output pass as they are, so keep personal data out of them.
- Tools of other servers, terminal commands and file readers of your host do not go through it.
- Tested with small servers and, for connecting and listing tools, with Claude Code on Windows. Try it in `shadow` mode with your
  host before you switch on masking.

### Plugins

- An installed rules plugin can replace the detection rules. Install the ones you trust; `sangop selftest` shows which rules are active.

Found something Sangop should have caught? Please report it privately:
[SECURITY.md](https://github.com/sangop-dev/sangop/blob/main/SECURITY.md).

## Rules plugins

The detection rules can come from an installed plugin instead of the basic set in this package. A plugin is a normal
Python package that declares an entry point in the group `sangop.plugins`:

```toml
[project.entry-points."sangop.plugins"]
myrules = "my_package.plugin:register"
```

`register(api)` may replace the rule set (`api.set_detectors(...)`, at most one plugin may do this), accept its own
`sangop.configure(...)` options, filter the kinds a guarded call reports, and add fields to ledger records (a plugin must
not add raw values; Sangop does not check them). Plugins load on first use, not at import time. **Fail closed:** if an installed plugin fails to load, every
detection call raises an error instead of falling back to the weaker basic rules, and a `configure(...)` option that no
installed plugin accepts raises `TypeError`. `sangop selftest` reports the active rule set. Sangop Pro uses this hook.
A rule set passed as a list is copied when it is installed (changing the list later has no effect; pass a callable
to switch rules at run time).

## Policy packs

`sangop.load_pack(path)` loads a small, strict, fail-closed YAML policy pack (retention floor, purpose
to PII-kind allowances, safeguard mapping). A key written twice, a YAML anchor or an alias is an error. A tiny **example** pack ships inside the package so you can
try the loader: `sangop.load_pack(sangop.example_pack_path())` (`pip install "sangop[policy]"`). It
is marked EXAMPLE ONLY and is not legal advice. It does not tell you what you must do, and using it
does not make anyone compliant.

## Stability and versioning

Versions are dates (CalVer `YYYY.MM.N`): `2026.11.0` is the first release of November 2026. A release can
come out a little before its month when it contains security fixes (`2027.1.0`: December 2026).
- About one release a month; a monthly release can add new features. Between two of them, a patch release (`.1`,
  `.2`, ...) is made only for a security fix or an install that does not work.
- The stable public API is what this README shows: the Python functions and decorator in the examples above and the
  `sangop` CLI commands. Anything else (internal modules, names starting with `_`) can change without notice.
- Removing or changing a stable feature: first one release with a deprecation warning, then removal in a later release.
  A security fix can leave out the warning; such a change is in the changelog.
- Every change is listed in [CHANGELOG.md](https://github.com/sangop-dev/sangop/blob/main/CHANGELOG.md); security fixes follow [SECURITY.md](https://github.com/sangop-dev/sangop/blob/main/SECURITY.md).

## Security

Report vulnerabilities privately - see [SECURITY.md](https://github.com/sangop-dev/sangop/blob/main/SECURITY.md).

## Disclaimer

This software is provided "AS IS" under the Apache License 2.0, without
warranties of any kind. It helps engineers implement technical safeguards; it
does not make any organisation compliant with the DPDP Act 2023, DPDP Rules
2025, GDPR, the EU AI Act or any other law, and it is not legal advice.
Use `sangop scan` only on code and data you own or are authorised to inspect.
All examples and tests use synthetic data.

Notes on CERT-In advisories (the project's own reading, not official documents):
[CIAD-2026-0049](https://github.com/sangop-dev/sangop/blob/main/docs/CERTIN_CIAD_2026_0049_MAPPING.md) and [CIAD-2026-0058](https://github.com/sangop-dev/sangop/blob/main/docs/CERT_IN_AGENT_LOGGING.md).
More examples: [`examples/`](https://github.com/sangop-dev/sangop/tree/main/examples) (`fastmcp_guarded_tool.py`, `sql_guard_only.py`, `ledger_verify.py`).

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
