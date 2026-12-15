# The audit ledger

Every call to a tool wrapped with `@sangop.guard` writes events to a local SQLite file (default
`.sangop/audit.db`, set with `sangop.configure(ledger_path=...)`). This page says what a row holds, how to check the
file, how to get the rows out of it, and how to rotate it. Code: [audit.py](../src/sangop/audit.py).

## What is in a row

| column      | meaning |
|-------------|---------|
| `id`        | row number, counts up from 1 |
| `ts_utc`    | time of the event, ISO 8601 in UTC with microseconds (for example `2026-12-14T09:30:00.123456+00:00`) |
| `event`     | event type: `tool_call`, `detokenize`, `selftest`, `media_blocked`, `media_unscanned`, `media_allow_default`, `nested_iterable_blocked`, `vault_full` (the token vault reached `vault_max_entries`), or one a plugin adds |
| `record`    | JSON object with the details (below) |
| `prev_hash` | `hash` of the row before (64 zeros for the first row) |
| `hash`      | SHA-256 (no key) or HMAC-SHA256 (with `SANGOP_LEDGER_KEY`) over `prev_hash`, `ts_utc`, `event` and `record` |
| `alg`       | `sha256` or `hmac-sha256` |

A `tool_call` record holds the tool name, purpose, PII mode, the outcome (`ok`, `error`, `blocked`), `pii_found`
(counts by kind, for example `{"AADHAAR": 2}`), the duration, and, for a tool with a SQL parameter, a `sql` entry:
whether the query passed, the reason, the statement type and the query text with recognised values redacted. A query
that did not pass also has `mode` (`enforce` = blocked, `shadow` = it ran, the guard would have blocked it) and
`reason_code` (see [SQL block reason codes](#sql-block-reason-codes)). A `detokenize` record holds the counts by kind
of the values revealed, never the values.

The ledger never holds the values Sangop recognised (Aadhaar, PAN, e-mail, secrets and the other kinds): only
counts and redacted text (a failed tool call is recorded with its exception type, not its message). Values Sangop
does not recognise (for example names) can still appear in the redacted SQL text; see Known limits in the README.

## Checking the file: `verify` and `--anchor`

```bash
sangop audit verify --db .sangop/audit.db
sangop audit verify --db .sangop/audit.db --anchor 1234:<hash>
```

`verify` recomputes the hash chain and says `OK` or `TAMPERED`, and whether the ledger is `keyed` (HMAC, needs
`SANGOP_LEDGER_KEY` in the environment) or `unkeyed`. Without a key, someone who can write the file can edit rows
and recompute every later hash. Neither mode can see on its own that the newest rows were cut off: `verify` prints an
`anchor` (id and hash of the newest row); keep a copy where the ledger's writer cannot change it and pass it with
`--anchor` next time.

## Getting the rows out: `export`

```bash
sangop audit export --db .sangop/audit.db > ledger.jsonl
sangop audit export --db .sangop/audit.db --since 2026-12-01T00:00:00Z --out ledger-december.jsonl
```

Writes every row as one JSON object per line (JSON Lines) with the fields `id`, `ts_utc`, `event`, `record`,
`prev_hash`, `hash`, `alg`, oldest first, to stdout or to the `--out` file. `record` is the parsed JSON object.
`--since` keeps the rows whose `ts_utc` is at or after the given time (a time without an offset is read as UTC).
Use it to send the rows to your own log system.

The exported fields are enough to check an unkeyed chain outside Sangop: each `hash` is
`sha256(prev_hash + "|" + ts_utc + "|" + event + "|" + record)` where `record` is written as compact JSON with sorted
keys (`json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`). A keyed chain uses
HMAC-SHA256 with the key over the same text.

## Counting: `summary`

```bash
sangop audit summary --db .sangop/audit.db
sangop audit summary --db .sangop/audit.db --since 2026-12-01 --json
```

Prints the number of rows, the first and last `ts_utc`, events by type, PII found by kind (sums of the `pii_found`
counts), SQL blocks (`enforce`) and would-blocks (`shadow`) by `reason_code`, and detokenize events by kind. The last
line is the `verify` result of the **whole** ledger (also with `--since`); the exit code is 3 when it is not OK.
Rows written by releases before reason codes existed are counted under `(no code)`. This is plain counting of raw
data, not a formatted report.

Shadow mode first, enforce later: run with `sql_mode="shadow"` for a while, then read the would-blocks in `summary`
before you switch to `enforce`.

## Read-only

`export` and `summary` open the ledger with SQLite's read-only mode: they never change the file, add no table or
column, and create no `-wal` / `-shm` file when no process has the ledger open. They also work on a ledger that a
running process is writing to (they then read through SQLite's existing `-wal` / `-shm` files) and on ledgers
written by earlier releases. (`verify` and `tail` open the ledger the usual way.)

## SQL block reason codes

Every `SangopBlocked` message from the SQL guard starts with a code in brackets, followed by the same text as
before, for example:

```text
[SQL_MULTI_STATEMENT] Sangop blocked this query: expected exactly 1 statement, got 2
```

`check_sql()` returns it as `SqlVerdict.code`, `sangop sql-check` prints it as `code`, and the ledger stores it as
`reason_code`. Codes are never renamed; new ones may be added. The list is `sangop.sqlguard.REASON_CODES`:

| code | the query was blocked because of |
|------|----------------------------------|
| `SQL_TOO_COMPLEX` | the guard itself failed (for example very deep nesting); fail-closed |
| `SQL_TOO_LONG` | query text longer than the limit |
| `SQL_EXECUTABLE_COMMENT` | MySQL/MariaDB executable comment `/*! */` |
| `SQL_UNICODE_ESCAPE` | unicode-escaped identifier or string (`U&'...'`) |
| `SQL_DASH_COMMENT` | `--` without a following space (MySQL/MariaDB read it differently) |
| `SQL_NESTED_COMMENT` | nested `/* */` comment with no dialect set |
| `SQL_PARSE_ERROR` | the query cannot be parsed; fail-closed |
| `SQL_MULTI_STATEMENT` | not exactly one statement |
| `SQL_WRITE_BLOCKED` | write or DDL statement (or one sqlglot cannot read as a query), or `SELECT ... INTO`, under a read-only policy |
| `SQL_NOT_SELECT` | another statement type (for example `SHOW`, `SET`, `PRAGMA`) under a read-only policy |
| `SQL_ROW_LOCK` | `FOR UPDATE` / `FOR SHARE` or a row-locking table hint under a read-only policy |
| `SQL_ROW_FOLDING` | aggregate or construct that folds many rows into one value |
| `SQL_DENIED_FUNCTION` | a denied function |
| `SQL_TEXT_QUERY` | a query given as text to a function |
| `SQL_VALUE_TOO_LARGE` | `lpad`/`rpad` or `format()` that can build a very large value |
| `SQL_FUNCTION_NOT_ALLOWED` | a function outside the allow-list |
| `SQL_RECURSIVE` | `WITH RECURSIVE` without `allow_recursive=True` |
| `SQL_FILE_PATH_TABLE` | a file path used as a table |
| `SQL_DENIED_TABLE` | a denied table |
| `SQL_TABLE_NOT_ALLOWED` | a table outside `allowed_tables` |
| `SQL_FILTER_REQUIRED` | the required filter column (`require_filter_column`) is missing |
| `SQL_LIMIT_REQUIRED` | no plain integer `LIMIT` |
| `SQL_LIMIT_TOO_HIGH` | `LIMIT` above `max_rows` |
| `SQL_NOT_STRING` | the SQL argument of a guarded tool is not a string (set by `@guard`) |
| `SQL_AFTER_REVEAL` | the query does not pass once its tokens are revealed (set by `@guard`; the message names no detail, the ledger has the real code) |

## Retention and rotation

**Sangop never deletes rows.** The ledger grows until you rotate it. To rotate:

1. Stop the process that writes the ledger (so no row is half-written and SQLite has merged its `-wal` file).
2. Run `sangop audit verify --db <file>` and keep the printed `anchor` of the old file somewhere the writer cannot
   change it.
3. Move the file (and any `-wal` / `-shm` file next to it, if one is still there) to your archive, for example
   `audit-2026-12.db`.
4. Start the process again: it starts a new ledger at the configured path.

Keep old files read-only (file permissions, or a write-once store) and keep their anchors apart from them. You can
still run `verify --anchor`, `export` and `summary` on an old file at any time.

How long logs must be kept depends on your organisation's own legal obligations. For example, many Indian
organisations look at CERT-In's Directions of 28 April 2022 under section 70B(6) of the Information Technology Act
(logs of ICT systems kept for a rolling 180 days) and at the Digital Personal Data Protection Rules, 2025. Sangop
does not decide this for you and does not delete anything on a schedule. This is not legal advice; check with your
own counsel.
