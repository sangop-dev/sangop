# The audit ledger

Every call to a tool wrapped with `@sangop.guard` writes events to a local SQLite file (default
`.sangop/audit.db`, set with `sangop.configure(ledger_path=...)`). This page says what a row holds, how to check the
file, how to get the rows out of it, and how to rotate it. Code: [audit.py](../src/sangop/audit.py).

## What is in a row

| column      | meaning |
|-------------|---------|
| `id`        | row number, counts up from 1; **not** covered by the hash (see [below](#what-the-hash-chain-does-not-show)) |
| `ts_utc`    | time of the event, ISO 8601 in UTC with microseconds (for example `2026-12-14T09:30:00.123456+00:00`) |
| `event`     | event type: `tool_call`, `detokenize`, `selftest`, `media_blocked`, `media_unscanned`, `media_allow_default`, `nested_iterable_blocked`, `vault_full` (the token vault reached `vault_max_entries`), `ledger_gap` (events before it could not be written, see [below](#events-that-could-not-be-written)), or one a plugin adds; never empty and never with a `\|` in it |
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

`verify` recomputes the hash chain and says one of these, and whether the ledger is `keyed` (HMAC, needs
`SANGOP_LEDGER_KEY` in the environment), `unkeyed` or `mixed`:

- `OK` (exit code 0): the chain fits;
- `TAMPERED` (exit code 3): a hash, the chain or the anchor does not fit, a row is not in the form Sangop writes, or the
  file is not built the way Sangop builds it (see [The form of a row and of the file](#the-form-of-a-row-and-of-the-file));
- `NOT VERIFIED` (exit code 3): it cannot be called OK, but the cause may be harmless: a key is set and some rows are
  not keyed, or rows are keyed and no key was given.

A file that is not a readable ledger (not SQLite, damaged, empty) gives one line on stderr and exit code 1.

Without a key, someone who can write the file can edit rows and recompute every later hash. With a key, a chain
rebuilt without the key has rows that are not keyed, and `verify` does not accept those.

### A ledger that was started before you set a key

Rows written before the key was set are not keyed either, and nothing in the file tells them apart from a ledger that
was rebuilt without the key. `verify` and `summary` therefore say `NOT VERIFIED (mixed)` for such a ledger. If you know
that they are older rows:

```bash
sangop audit verify --db .sangop/audit.db --anchor 1234:<hash> --allow-unkeyed
```

`--allow-unkeyed` accepts plain rows that come before every keyed row, so compare an anchor as well. A simpler way is to
[rotate](#retention-and-rotation) the ledger when you set the key: the new file is keyed from its first row.

### The form of a row and of the file

The hash of a row covers one text, `prev_hash|ts_utc|event|record`. So that this text can be read in one way only,
`verify` accepts a row only when `id` is a number from 1 up, `ts_utc` has the form shown above, `event` is text that is not
empty and has no `|`, and `record` is one JSON object. `AuditLedger.append` raises `ValueError` for an event name or a
record that would break this. Releases before 2027.1.0 did not check it: someone who could write the file could move the
border between `event` and `record` to a `|` inside the record (SQL text with `||` has one). The hash still fitted, and
`summary` no longer counted the blocked call.

An SQLite file can also be changed so that it drops rows without an error: with a trigger, a view named `events`, or a
table with a generated column or another conflict rule. The writer then never notices, and a row that was never written
cannot be missed by a hash chain. An index can hold an expression that fails for some rows only, for example for those of
blocked calls. From 2027.1.0 the `events` table must be exactly the one Sangop makes (or the one that
releases before 0.1.4 made), with no trigger and no index on it. The writer checks this when it opens the file and
again before every row, and reads each new row back before it is committed. If something does not fit, it adds nothing and
raises `sangop.audit.LedgerError`: a guarded tool gives no result, and `sangop wrap --mode enforce` answers with an error.
Sangop makes no index on `events`, so any index there counts, also an ordinary one that you added yourself: remove it with
`DROP INDEX <name>` and the ledger is accepted again. To search the rows, [export](#getting-the-rows-out-export) them and
index the copy. Other tables in the same file, and indexes on them, are fine. This costs about 0.2 ms per row (measured on
one laptop, 23 Dec 2026).

If `verify` says that the structure of the file is not Sangop's and you did not change it, keep the file as it is for whoever looks into it, and
start a new ledger (see [Retention and rotation](#retention-and-rotation)). Rows from before the change can still be read
with `export` when `events` is still a table.

### Events that could not be written

A row can fail for a harmless reason (a full disk, another process that holds the lock for more than 30 seconds) or
because someone changed the file for a while. `append` then raises `LedgerError`, a guarded tool gives no result, and
`sangop wrap` writes a line on stderr and ends with an exit code that is not 0 (`proxy_exit_code` in the `proxy_exit` row;
`exit_code` there is the server's own). In enforce mode it answers the request with `LEDGER_FAILED`; it tries the ledger
once per message. The writer also counts such events, and events whose record cannot be written as JSON. The
next row it can write comes after a `ledger_gap` row with the number, for example `{"missed": 3}`. Both rows are written in
one transaction: if the number cannot be written, the row after it is not written either, and the count goes on.

`verify` and `summary` then say how many events could not be written; `verify` can still say `OK`, because the chain itself is
right. The number says that something is missing and where, not what it was. It is kept in the memory of the process that
writes: when that process ends before it can write again, the ledger does not show those events, and the errors it raised
(for `sangop wrap`: stderr and the exit code) are the trace that is left.

Text that UTF-8 cannot hold (half of an emoji) is not a reason to fail: it is written as an escape, the six characters
`\ud83d` for example. In the ledger it then looks the same as text that had these six characters from the start, and two keys
of one record that differ only in this become one, with one of the two values.

### What the hash chain does not show

- **Rows cut off between two anchors.** An anchor protects only the rows that were there when you took it. If the newest
  rows are cut off before you take the next anchor, and the writer goes on after that, the chain and the older anchor both
  fit and nothing shows the gap. An anchor taken before the cut, of one of the rows that were cut, does show it. So take
  anchors often (for example every hour, or after every run) and keep them outside the machine that writes the ledger.
- **Cut-off newest rows, removed rows, an older copy.** Neither mode can see on its own that the newest rows were cut
  off, that every row was removed (with a key set, `verify` then says `0 events: a new ledger, or every row was removed;
  compare an anchor`), or that an older copy of the file was put back. `verify` prints an `anchor` (id and hash of the
  newest row); keep a copy where the ledger's writer cannot change it and pass it with `--anchor` next time.
- **The `id` column.** The hash covers `prev_hash`, `ts_utc`, `event` and `record`, not `id`. Shifting all ids together
  leaves the chain `OK`; the order and the content of the rows are protected. An anchor names an id, so it shows such a
  shift.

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
counts), SQL blocks (`enforce`) and would-blocks (`shadow`) by `reason_code`, detokenize events by kind, and how many events
[could not be written](#events-that-could-not-be-written) (`ledger_gaps` in the JSON). The last line is the `verify` result of the **whole** ledger (also with `--since`, and with the same `--anchor` and
`--allow-unkeyed` options); the exit code is 3 when it is not OK.
Rows written by releases before reason codes existed are counted under `(no code)`. This is plain counting of raw
data, not a formatted report.

For a ledger of `sangop wrap`, `summary` also counts the SQL arguments it checked, by reason code (`proxy_sql` in the JSON).
When no run had `--sql-arg` it says "not checked" (`null`), not 0. Two codes come from the proxy itself:
`SQL_DUPLICATE_KEY` (the same key twice in one object of the request) and `SQL_CHECK_FAILED` (the check itself failed). A
third one, `LEDGER_FAILED`, is only in the answer to the host: the ledger did not take the event, so there is no row.

Shadow mode first, enforce later: run with `sql_mode="shadow"` for a while, then read the would-blocks in `summary`
before you switch to `enforce`.

## Read-only

All `sangop audit` commands open the ledger with SQLite's read-only mode: they never change the file, add no table or
column, and create no `-wal` / `-shm` file when no process has the ledger open. They also work on a ledger that a
running process is writing to (they then read through SQLite's existing `-wal` / `-shm` files) and on ledgers
written by earlier releases.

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
| `SQL_IN_TABLE` | a name or a value right after `IN` instead of a list in round brackets or a sub-query |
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

**Do not delete, move or replace the file while a process writes to it**, for example with a `logrotate` rule. Linux and macOS
allow it, but the process goes on writing to the old file, and rows written after a delete are lost without an error. If you
cannot stop the process, let it change the file itself: `sangop.configure(ledger_path="<new file>")`, with the other settings
you use, closes the old ledger and starts the new one; then do steps 2 and 3 with the old file. `configure()` also starts a new
token vault, so tokens that the model got before can no longer be turned back into values.

Keep old files read-only (file permissions, or a write-once store) and keep their anchors apart from them. You can
still run `verify --anchor`, `export` and `summary` on an old file at any time.

How long logs must be kept depends on your organisation's own legal obligations. For example, many Indian
organisations look at CERT-In's Directions of 28 April 2022 under section 70B(6) of the Information Technology Act
(logs of ICT systems kept for a rolling 180 days) and at the Digital Personal Data Protection Rules, 2025. Sangop
does not decide this for you and does not delete anything on a schedule. This is not legal advice; check with your
own counsel.
