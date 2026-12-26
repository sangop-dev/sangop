# Changelog

All notable changes to the open-core `sangop` package. Versions are dates: `YEAR.MONTH.PATCH` (a new release
every month or so; Sangop Pro, a separate add-on, follows the same numbering). Pre-release (alpha).

## 2027.1.0 (December 2026)

This is the January 2027 release, published early because it contains security fixes.

**Security (all earlier releases are affected; please upgrade):**

- SQL guard: in some queries with a CTE (`WITH name AS ...`) a real table was taken for the CTE, so it was not checked against `allowed_tables`, `denied_tables` and the blocked system tables. A name now counts as a CTE only where the database sees it as one. Such names are compared letter by letter, so a query that writes `WITH Recent AS ...` and then `FROM recent` can be refused when `allowed_tables` is set; write both the same way.
- SQL guard: SQLite can read a table whose name stands directly after `IN`, without a sub-query. The table rules (`allowed_tables`, `denied_tables`, `require_filter_column` and the blocked system tables) did not see such a name. After `IN` only a list in round brackets, a sub-query, a placeholder that the parser of the dialect reads, or `UNNEST(...)` is now accepted; a name or a value there is refused in every dialect, with the new code `SQL_IN_TABLE`. This also refuses list forms of DuckDB that read no table, such as `x IN [1, 2]`, `x IN list_column` and `x IN [y for y in [1, 2]]`: write `x IN (1, 2)` and `list_contains(list_column, x)`.
- Detection: two patterns (`data:` URIs and JWTs) needed far more time for long text of a certain form, so one large tool result could keep the guard, `sangop scan` or `sangop wrap` busy for minutes. Both are now read in one pass: 1 MB of such text took less than a second on our laptop. What they find has not changed.
- Revealed values: a tool that gets a real value through `detokenize_params` could send it back unmasked in an error message or a result when its kind was switched off with `kinds`, or when the value stood in a form the detectors do not find, for example glued to a word. A value that was revealed for a call is now masked in the result and the errors of that call. A value shorter than eight characters is masked there only where it stands alone.
- Audit ledger: the reason of a refused query could name a table or function that holds a personal value, and the claimed MIME type of media and the method name in `sangop wrap` were written as they came. These texts are now masked before they are written, and in the message the model gets.
- Media: base64 with escaped slashes (`\/`, as PHP writes JSON) was not recognised as an image or a document. It is now, also with `\u002f` and `%2F`.

**Changed:**

- `@guard(kinds=...)` raises `ValueError` for a plain string, an empty list and a kind that is not known, lower case included. Before, such a guard ran without a warning and masked less than its author meant, or nothing. Kinds of an installed rules plugin are known. `find_all`, `scrub_text` and `scrub_obj` refuse a plain string too.
- `sangop.configure()` can be called again while guarded calls run in other threads; before, the process could crash. A closed `AuditLedger` raises `LedgerError` when a row is added.
- `sangop scan` reads UTF-16 and UTF-32 files with a byte order mark, opens only regular files, and says how many files it did not read and why, and which folders it did not look into, links to folders included (names with `--json`: `files_skipped`, `skipped`, `folders_skipped`). Exit codes are as before.
- `sangop audit export --out` with a path that cannot be written, `audit tail -n` with a number that is out of range, `--since` with a time that is out of range, and `sangop demo` with a ledger key that is too short give one line and exit code 2 instead of a traceback.

**More in this release:**

- **Security (detection, all earlier releases are affected; please upgrade):** a card, Aadhaar or mobile number was often not masked, or only in part, when another number, a date or a time stood one space or one hyphen away from it: `2026-12-24 41XX XXXX XXXX XX11`, `Qty 3 41XX-XXXX-XXXX-XX11`, `98XXXXXX10 23XX XXXX XX24`, `78429 98XXX XXX10`. Lines of a log and tables with spaces between the columns are written like this. Such a value is now looked for from the start of every group of digits, and when two readings fit the same digits all of them are masked. What an earlier release masked in these cases stays masked. The price: about 4 to 6% more findings in lines of numbers without personal data, and more than that for long reference numbers in groups of four: a number in five groups of four digits is masked by chance in about 1 of 8 cases (before: 1 of 10), in six groups about 1 of 6. In lines with several such numbers we measured about 30 to 40% more findings with five groups and about 75 to 90% more with six, and about twice as many when only a space stands between the numbers (all measured on our own synthetic lines). A date or quantity next to a value is masked with it now and then. What is still not found, for example an Aadhaar with exactly four more digits joined to it: README, Known limits.
- **Security (detection, all earlier releases are affected):** an Aadhaar or mobile number after a `+` was not masked in form-encoded URLs, where `+` stands for a space (`q=aadhaar+23XXXXXXXX24`, `msg=call+on+98XXXXXX10`). It is now, when the `+` comes right after a letter, a digit or `=`. A number written `+91...` is found as a mobile number as before, now also right after a word.
- **Security (detection, all earlier releases are affected; please upgrade):** a value right after an escape was often not found, because the last character of the escape looks like a letter in front of the value. In JSON text such as `{"note": "\n98XXXXXX10"}` the mobile number after `\n` was not masked. The same for `\t`, `\r`, `\b`, `\f`, `\uXXXX`, `\xXX` (`repr()` output) and `%XX` (URLs, for example `?pan%3D...`), and for a Telegram bot token in a URL (`/bot<token>`). All detectors, `@guard`, `sangop scan`, the SQL text in the ledger and `sangop wrap` were affected. These values are now found; an escape with a backslash itself stays, so JSON text is still JSON after masking, and an address after `\n` gets the same token as the same address elsewhere. JSON text and URLs take up to about twice as long to check, and more when they hold values that were not found before. What is still not found (a value that is itself escaped, for example `%40` for the `@`): README, Known limits.
- **Security (audit ledger, earlier releases are affected too):** someone who could write the ledger file, without the key, could move the border between the `event` and `record` columns of a row to a `|` inside the record (SQL text with `||` has one). The hash still fitted, `verify` said OK also with the key and an anchor, and `summary` no longer counted the blocked call. `verify` and `summary` now accept a row only in the form Sangop writes (`TAMPERED` otherwise), and `AuditLedger.append` raises `ValueError` for an event name that is empty or has a `|`, and for a record that is not a dict. Hashes are computed as before: clean ledgers of earlier releases stay OK. A ledger in which your own code wrote such event names or records is now reported as `TAMPERED`.
- **Security (audit ledger, earlier releases are affected too):** someone who could write the ledger file could add a trigger, a view, a generated column or a conflict rule to it, so that rows of the real writer were dropped without an error, or an index on an expression that fails only for the rows of blocked calls; `verify` still said OK with the key and an anchor. The writer now checks the structure of the file when it opens it and before every row, and reads each row back before it commits; `verify` and `summary` say `TAMPERED`. When the file does not fit, a guarded tool gives no result (as with every other ledger write error), and `sangop wrap` does not start, or in enforce mode answers each call with an error. **Before you upgrade:** Sangop makes no index on its `events` table, so any index there now counts as a change, also an ordinary one that you added yourself: remove it with `DROP INDEX`, or the writer refuses the file. Other tables in the same file are fine. One ledger row takes about 0.2 ms more (measured on one laptop).
- **Security (audit ledger, earlier releases are affected too):** events that could not be written (a full disk, a lock held too long, a changed file) left no trace once the ledger took rows again. `AuditLedger` now counts them and writes the number in a `ledger_gap` row before the next row, both or neither. A record or tool name with half of an emoji (a lone surrogate, `\ud83d`) is no longer such an event: it ended in a `UnicodeEncodeError` without a row, and is now written with that character as an escape. `verify` and `summary` say how many events are missing (the status stays as it is, because the chain is right). `AuditLedger.append` raises `LedgerError` instead of a bare `sqlite3` error; it is a `sqlite3.DatabaseError`, and the SQLite error is its `__cause__`. Code that catches `sqlite3.OperationalError` around a guarded call should catch `sangop.audit.LedgerError`.
- **Security:** UTF-16 and UTF-32 bytes among the arguments of an exception (`ValueError(data)`) are masked before they become part of the error text.
- **Security:** the SQL parser's warnings no longer write the text of a checked query (values included) to the application's log for statements such as `SHOW`, `CALL`, `VACUUM` or `EXPLAIN`, in `@guard`, `check_sql` and `sangop sql-check`. Only the records of the running check are held back; your own logging of `sqlglot` is not changed. Which queries pass has not changed.
- **Security:** UTF-32 bytes with a byte order mark in which one 4-byte unit is not a character were passed on unmasked as a whole; they are now read around that unit, and every other byte stays as it was.
- **Security (policy packs):** a key written twice in a pack is now an error. Before, the last one counted, so a second `allowed_kinds` could quietly allow more. YAML anchors, aliases and what they make possible (very large or endless structures) are refused as well. `schema_version: true` no longer counts as 1.
- `sangop wrap` (experimental): the answer for a refused call has `resultType: "complete"`; a client of protocol 2026-07-28 did not accept it without that. A refused request whose `id` is null, true/false or an object gets a JSON-RPC error with `id: null`. `--sql-arg` without `--sql-dialect` gives a warning at the start. When an event cannot be written to the ledger while it runs, a line on stderr says so, the exit code is not 0 and `proxy_exit` has the number (`ledger_failed`), also when the ledger takes rows again later. In enforce mode the host gets an error (`LEDGER_FAILED`) for each request whose event could not be written, instead of waiting; in shadow mode the messages pass unchanged. The last line on stderr and `proxy_exit` name the server's exit code (`exit_code`) and that of `sangop wrap` (`proxy_exit_code`) separately. A message with half of an emoji in it no longer leaves a request without an answer. The last line on stderr no longer counts more SQL arguments refused than checked.
- `sangop selftest` names the loaded plugins and checks the masking after their kinds filters; when they switch off all of its test kinds it is not ok (exit code 1), and `configure()` then refuses to go on. `sangop scan` of a path that does not exist says so in one line (exit code 2). An identifier stored in a complex number is masked.
- Docs: what an anchor protects and what it does not (rows cut off between two anchors), how often numbers of 13 to 19 digits look like a card, what plugins must not do, which MCP client and protocol versions `sangop wrap` was tested with.
- **Security (audit ledger):** `sangop audit verify` and `summary` no longer say OK when a ledger key is set and the ledger has rows that are not keyed. Before, someone without the key could delete rows and rebuild the whole chain as plain SHA-256, and `verify` with the key still ended with `OK (unkeyed)` or `OK (mixed)` and exit code 0. If your ledger has older rows from before you set the key, `verify` now says `NOT VERIFIED (mixed)` with exit code 3: compare an anchor and use `--allow-unkeyed` (`verify_report(allow_unkeyed=True)` in Python), or rotate the ledger. Ledgers without a key and fully keyed ledgers give the same result as before.
- Audit ledger: `verify`, `summary`, `export` and `tail` give one clear line and a non-zero exit code for a file that is not a readable ledger (not SQLite, damaged, empty) instead of a traceback; `verify` and `tail` now open the file read-only. With a key set and no rows, `verify` says `0 events: a new ledger, or every row was removed; compare an anchor`. A keyed ledger whose first rows were cut off is labelled `keyed`. The result has a new `status` field (`ok`, `tampered`, `not_verified`).
- **Security:** bytes in UTF-16 or UTF-32 that start with a byte order mark (`text.encode("utf-16")`) are now read, masked and returned in the same encoding; before, values in them passed through unmasked. In bytes that are not valid UTF-8 (for example Latin-1) only the masked part changes, every other byte stays as it was. UTF-16/UTF-32 without a byte order mark is not recognised (README, Known limits).
- **New (experimental):** `sangop wrap --sql-arg NAME` checks the SQL in the tool arguments you name before the server gets it, with the same rules as `@guard(sql_param=...)`: `--sql-dialect NAME`, `--sql-max-rows N` (default 100; 0: no `LIMIT` needed). Off by default; without it the messages from the host go to the server unchanged, as before. Shadow mode counts; enforce mode does not send a refused call and gives the agent a tool error with a reason code. `sangop audit summary` counts these checks by code, or says "not checked". It sees only the calls to the one server it wraps: keep a read-only database user as well.
- `sangop wrap` (experimental): when the ledger cannot be opened, it says so in one line (with the path and `--ledger PATH`), ends with a non-zero exit code and does not start the server. In enforce mode, a server line that is not valid JSON and clearly answers a request of the host becomes a JSON-RPC error for that request, so the host does not wait. An answer to a `*/list` request that is shaped like a tool result is now checked.
- Added: `sangop --version`.
- Docs: README links work on PyPI (absolute URLs); the "Protect an MCP tool" example runs as it is; Known limits say how often timestamps and random IDs look like a card or an Aadhaar and what helps, and what the ledger key alone does not show; host configs for `sangop wrap` show a full `--ledger` path and an enforce example; docs/AUDIT_LEDGER.md says that the hash does not cover `id`.
- Tests: every main safety claim in the README is tied to a test that attacks it (`tests/test_readme_claims.py`).

## 2026.12.1 (2026-12-15)

- **Security (experimental proxy):** `sangop wrap --mode enforce` now fails closed. Every server response is checked unless it answers a pending `initialize`, `ping`, `tools/list`, `prompts/list`, `resources/list` or `resources/templates/list` request: the results of `tasks/result`, `tasks/get` (a task-augmented `tools/call`) and `prompts/get`, an answer to an id the host never sent, a second answer to the same id and a string `error` are now checked; ids 1 and 1.0 are the same id. The enforce output is rebuilt from the parsed message (extra top-level keys are dropped, a duplicate `result` key cannot carry the raw copy). Shadow mode counts the same responses. The server's stderr still passes unchanged (README Known limits).
- **Security:** an exception group whose `exceptions` or `message` property shows parts other than the ones it stores (for example raw parts kept in a module-level dict) is replaced by a plain group of the scrubbed parts; a `GeneratorExit` inside an exception group keeps its type and has its text masked.
- **Security:** an exception group subclass that overrides its `exceptions` or `message` property can no longer keep raw sub-exceptions after the guard: the guard reads the parts the group really stores, so `split()`, `repr()` and printed tracebacks show the scrubbed ones.
- CLI: a command whose output goes to a reader that closes early (for example `sangop audit export | head`) now ends quietly with exit code 1 instead of a traceback.
- Docs: README Known limits says that a secret in a format Sangop does not recognise reaches the model unchanged; a test pins it.
- Tests: SQL with a write hidden in a comment or a string (MySQL executable comments, backslash escapes, dollar quotes, nested comments, a carriage return ending a line comment) stays blocked; Sangop's own log records and warnings never hold a raw recognised value.
- Tests: the large-input timing tests measure the CPU time of the test process instead of the wall clock, and the experimental proxy's tests give a slow CI runner more time to start the server (the proxy's own 5-second default is unchanged).
- CI: GitHub Actions `upload-artifact` and `download-artifact` updated to releases that run on Node 24 (still pinned to full commit SHAs). An SBOM (CycloneDX) is attached to each release run as a build artifact; the files uploaded to PyPI are unchanged. New OpenSSF Scorecard workflow (weekly and on every push to main, results as SARIF in code scanning).
- Docs: README, SECURITY.md and the package description use narrower wording: what is covered by default, when the audit ledger is tamper-evident (key and anchor), what it records, and the current test count.
- Added: `sangop.configure(vault_max_entries=N)` caps the in-memory token vault (default `None`: no cap, nothing changes for existing code). Once the vault holds N distinct values, values already in it keep their token and new values are redacted (`[REDACTED_<KIND>]`, they cannot be revealed) until `sangop.get_vault().clear()`; one `vault_full` ledger event is written. `sangop wrap --vault-max-entries N` does the same in the proxy. The README explains `len(sangop.get_vault())` and when to call `clear()`.
- Dependencies: sqlglot now has an upper bound, `sqlglot>=28.5,<31`; it is raised after the test suite passes with a newer sqlglot (see CONTRIBUTING.md).
- Docs: new docs/SQL_GUARD.md: what the SQL guard blocks (every reason code with an example) and what it does not do (not a permission system, does not know your data, dialect and parser differences; use a least-privilege read-only role and `statement_timeout`). Linked from the README.
- Docs: the README answer about NER-based PII tools is now written without naming a product; docs/MCP_COMPAT.md says that the experimental `sangop wrap` proxy reads MCP stdio messages and is not yet covered by its compatibility tests.
- Added (experimental): `sangop wrap`, a basic stdio proxy for one MCP server you did not write (any language). It checks every server response (results of `tools/call`, `resources/read`, `prompts/get`, `tasks/result` and `tasks/get`, and their JSON-RPC errors) except answers to `initialize`, `ping` and the four `*/list` methods, with the same detectors and media rules as `@guard`, and writes one `proxy_tool_result` ledger event per checked response (counts by kind, never values; default ledger `.sangop/proxy_audit.db`). Default mode `shadow` forwards everything unchanged and only counts; `--mode enforce` sends masked results. Arguments are not scrubbed, there is no SQL guard in the proxy, requests and notifications from the server and the server's stderr pass unchanged, stdio only. Options: `--ledger`, `--kinds`, `--media-mode`, `--dry-run`. The README and docs/recipes/ describe it and its limits.
- Added: `sangop demo` shows masking, SQL blocking and the audit ledger in one command (synthetic values, an in-memory database, a temporary ledger that is deleted at the end, no network).
- Docs: README "Try it in 10 minutes", "Trust facts" and a short "Security model and known limits" section near the top; README image links are absolute URLs, so the demo GIF also shows on PyPI.
- Docs: SECURITY.md states the fix and advisory policy and which versions receive fixes.
- SQL guard: every block has a stable reason code. `SangopBlocked` messages start with it in brackets, followed by the same text as before (for example `[SQL_MULTI_STATEMENT] Sangop blocked this query: expected exactly 1 statement, got 2`); `SqlVerdict.code`, `sangop sql-check` and the ledger (`reason_code`, for blocked and shadow would-block queries) carry it too. What is blocked has not changed. Code that compares the whole message text needs updating.
- Added: `sangop audit export` writes every ledger row as JSON Lines (`--since`, `--out`); `sangop audit summary` counts events, PII by kind, SQL blocks and would-blocks by reason code and detokenize events, and shows the verify result (`--json`). Both open the ledger read-only and read ledgers of earlier releases.
- Docs: new docs/AUDIT_LEDGER.md (what a row holds, verify and anchors, export, summary, reason codes, retention and rotation); linked from the README.
- Docs: new recipes in docs/recipes/: guarding your own FastMCP tools (shadow mode, reading `sangop audit summary`, then enforce), your own FastMCP server over PostgreSQL or MySQL/MariaDB with a read-only database role or user, and what can be done today for MCP servers you did not write. Their Python is in examples/recipes/ and checked by tests; the PostgreSQL and MySQL recipes are marked as a pattern not yet tested against a live server. Linked from the README.
- Tests: new incident-style tests: stacked statements such as `COMMIT; DROP SCHEMA public CASCADE;` (also with `;` in comments and a trailing `--`) are blocked before the tool runs; the nine secret formats in tool output and in exception messages reach neither the model nor the ledger; a trusted tool receives the real phone number it asks for while other tokens stay tokens.

## 2026.12.0 (2026-12-10)

- Docs: README states alpha status and answers two common questions (read-only database roles, using an NER tool alongside); package metadata adds search keywords.
- Media: `data:` URIs are recognised in any letter case (for example `DaTa:image/png;base64,...`), also in short strings.
- Exceptions: custom exception groups whose `derive()` copies their own fields or notes are scrubbed too.
- SQL guard: names inside `pg_catalog.`-qualified calls are checked as written (for example `pg_catalog.lower(ucase(x))` is refused like `lower(ucase(x))`).
- Plugins: a rule set passed as a list is copied when installed (later changes to the list have no effect).
- Self-test: the canary also checks that e-mail addresses are masked.
- CI: GitHub Actions `checkout` and `setup-python` updated to releases that run on Node 24 (still pinned to full commit SHAs); the release workflow leaves out the machine-calibrated 20 MB timing test, which CI still runs on every push.

## 2026.11.2 (2026-11-26)

- **Security:** Security fixes from our internal AI-assisted review (19 Nov 2026): e-mail detection now uses a linear-time scanner and UPI detection uses bounded matching, so very long dotted text can no longer slow the guard (denial of service, no data exposure); masked errors no longer keep raw values in built-in exception groups, traceback locals, or unusual exception attributes. Upgrade recommended.
- E-mail addresses with very long local parts or many labels remain masked in full.
- A tool that returns an awaitable (for example an async tool behind a plain decorator, or an object with an async `__call__`) is now awaited by the guard and its result masked; earlier versions passed such results through unmasked.
- README: the CI line now matches the test matrix; maintainer wording.

## 2026.11.1 (2026-11-17)

- **Tests:** the 20 MB timing test now takes the best of 3 runs and allows 1.5x room over its machine-calibrated budget
  (shared CI runners vary by tens of percent; a real super-linear slowdown is many times slower and is still caught); a new
  check shows the limit still rejects a quadratic function.
- **CI hardening:** GitHub Actions pinned to full commit SHAs, checkout without stored credentials, minimal
  per-job permissions, `pip-audit` and `bandit` in CI, Dependabot for pip and GitHub Actions. Also: an exception
  attribute that cannot be overwritten is now dropped instead of keeping its unscrubbed value (found by bandit).
- **Dependabot:** removed the label settings (those labels do not exist in the repository) and stopped automatic
  major-version update pull requests; minor and patch updates continue.
- **Dependabot:** runs once a month and groups all minor and patch updates into one pull request per ecosystem.
- **README:** new "Stability and versioning" section (monthly releases, stable public API, deprecation policy).
- Documentation, examples and the built-in self-test no longer show identifier-shaped sample values; they use masked forms, Sangop tokens or
  UIDAI's published test UID.

## 2026.11.0 (2026-11-15) - first public release of the open core

What the open core does today:

- **Detectors (basic rule set, ASCII digits 0-9):** Aadhaar (Verhoeff checksum), PAN, GSTIN (check character), IFSC,
  Indian mobile numbers (5-5 digits with or without one space or hyphen, optional `+91`, `91` or `0`), e-mail, payment
  cards (Luhn; ISBN-13 excluded), UPI IDs (known handles, or any handle right after the word "UPI" or "VPA"), and nine
  secret formats (private keys, Anthropic, OpenAI, GitHub, AWS access key, Google API, Slack, Telegram bot, JWT).
  A PEM private key block cut off before its `END` line (length limit, pagination) is masked from the header to the
  end of its key lines; scanning stays linear on 1 MB of headers without `END` (measured under 0.5 s).
- **Tokenizer:** values are replaced by tokens such as `[PII_PAN_3f9a12c04b7d51e8]` (64 bit) before a tool result
  reaches the model; a tool you trust can get selected kinds back (`detokenize_kinds`, every reveal is logged).
  Results are scrubbed in nested containers, dataclasses, pydantic models, generators and error messages.
- **`@guard` decorator** for MCP / FastMCP tools, with `shadow` modes that only count and log.
- **SQL guard** (sqlglot AST): blocks writes, DDL, several statements, missing or unsafe LIMITs (also on set
  operations and hidden aggregates in scalar sub-queries), row-folding aggregates, file/network/session functions,
  `FOR UPDATE`, and weak tenant filters; optional allow-lists for tables and functions.
- **Audit ledger:** SQLite hash chain, HMAC-keyed with `SANGOP_LEDGER_KEY`; `verify` reports keyed / unkeyed / mixed
  and detects cut-off rows with an anchor; values Sangop detects as personal data are not written in clear. `sangop keygen`.
- **Media:** images, PDFs, Office files, archives and audio are recognised by their first bytes and blocked by default
  (`media_mode="block"`), or passed unscanned and logged (`"allow"`).
- **CLI:** `sangop scan`, `sql-check`, `audit verify/tail`, `keygen`, `selftest`.
- **Rules plugins:** an installed package can provide a different rule set through the `sangop.plugins` entry point;
  `selftest()` reports which rule set is active, and a plugin that fails to load stops detection instead of falling
  back to weaker rules.
- **Hardening before the first release:** a SQL argument that is not a string or `None` is blocked (`None`, for
  example an optional argument that was not given, means "no SQL"); a misspelt `sql_param` is
  an error when the guard is made; a SQL argument that gets real values back through detokenization is checked
  again before the tool runs; exceptions that are not `Exception` subclasses keep their type but lose personal
  data from their message; `memoryview` results are read like bytes; `Enum` members and other shared objects are
  never changed by scrubbing; pydantic models are also checked in their JSON form.

- **Minimum sqlglot raised to 28.5** (found by the weekly maintenance check, test first): measured on sqlglot
  28.4.0, the bulk-extraction check missed a Postgres `json_agg` with a `LIMIT`; from 28.5.0 the whole test suite
  passes. **httpx added to the `dev` extra** so the MCP compatibility tests run on a clean install.
- **Tests:** regression tests for row-folding aggregates with LIMIT (Postgres `json_agg` / `jsonb_agg`).
- SQL guard: blocks MySQL/MariaDB executable comments and more row-folding and table-dumping functions (internal AI-assisted review, 14 Nov 2026).
- SQL guard: blocked more write, row-folding and file-reading functions, PostgreSQL attribute-notation aggregates and DuckDB top-N aggregates, SQLite virtual tables and pragma functions, unicode-escaped names, http/fdw extension calls (internal AI-assisted review, 14 Nov 2026).
- SQL guard: PostgreSQL `pg_*` / `lo_*` / `txid_*` / `dblink*`, SQLite `sqlite_*` and DuckDB `read_*` / `*_scan` names are blocked as whole families, with a short named list of harmless exceptions; SQL over 100 KB is refused; with `dialect="mysql"` (also for MariaDB), `--` without a following space is refused (see README, Supported SQL dialects). README: database settings for the agent's user, each checked on PostgreSQL 16 and SQLite.
- SQL guard: blocked PostgreSQL crosstab/xpath_table, DuckDB serialized-SQL execution and dynamic PIVOT (row-folding), plus more system tables (internal AI-assisted review 3, 14 Nov 2026)
- SQL guard: PostgreSQL and SQLite now use a default function allow-list; unknown functions are refused unless added via extra_allowed_functions (internal AI-assisted review 4, 15 Nov 2026).
- SQL guard: percentile functions only take a plain number as the fraction; format() width is limited; names are checked as written (internal AI-assisted review 5, 15 Nov 2026).
- SQL guard: schema-qualified calls (pg_catalog., main.) are checked like plain names; sha2 functions allowed; nested-value and bind-parameter limits documented (internal AI-assisted review 6, 15 Nov 2026).
- **Windows:** the first full test run on Windows found two gaps in the open core's tests (none in the library): the
  test that keeps the examples offline also blocked the loopback connection that every asyncio event loop makes on
  Windows, and the HTTP compatibility test sent its helper server's output to a pipe nobody read, so the server
  stopped once Windows' small pipe was full. Both are fixed, with tests of their own; the CI workflow now runs on
  Linux and Windows.
- **Docs and examples:** the README starts with the install line and a short before/after example whose output is
  checked by a test; three short examples (`examples/fastmcp_guarded_tool.py`, `sql_guard_only.py`,
  `ledger_verify.py`), run offline by the test suite; a note on CERT-In advisory CIAD-2026-0058 and agent tool-call
  records (`docs/CERT_IN_AGENT_LOGGING.md`).

See the README for measured accuracy and the Known limits.

## Earlier private previews

Versions 0.1.0 to 0.1.4 (October-November 2026) were private previews, not published.
