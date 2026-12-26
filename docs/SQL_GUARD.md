# The SQL guard: what it blocks and what it does not do

`@sangop.guard(sql_param="query")` (or `sangop.sqlguard.check_sql(sql, SqlPolicy(...))`) parses the query with
[sqlglot](https://github.com/tobymao/sqlglot) and checks it against a `SqlPolicy` before your tool runs. A blocked
query raises `SangopBlocked`; its message starts with a stable reason code (`[SQL_WRITE_BLOCKED] ...`) and the audit
ledger stores the code as `reason_code`. Codes are never renamed; new ones may be added. Code:
[sqlguard.py](../src/sangop/sqlguard.py).

The SQL guard is a **second layer**. The first layer is your database account: see
[What it does not do](#what-it-does-not-do).

## What it blocks

Each example below is blocked with the code in its row (checked by `tests/test_sql_guard_doc.py`). "default" means
`SqlPolicy()`: read-only, `max_rows=100`, no dialect set.

| Code | Blocked when | Example | Policy |
|------|--------------|---------|--------|
| `SQL_TOO_COMPLEX` | the guard itself fails, for example on very deep nesting (fail-closed) | a `SELECT` with thousands of nested brackets | default |
| `SQL_TOO_LONG` | the query text is longer than 100 KiB | a `SELECT` of more than 100 KiB | default |
| `SQL_EXECUTABLE_COMMENT` | a MySQL/MariaDB executable comment `/*! */` is present | `SELECT /*! SLEEP(1) */ 1 LIMIT 1` | default |
| `SQL_UNICODE_ESCAPE` | an identifier or string is written with unicode escapes | `SELECT U&'d\0061t' FROM t LIMIT 1` | `dialect="postgres"` |
| `SQL_DASH_COMMENT` | `--` is not followed by a space (MySQL/MariaDB read it differently) | `SELECT id FROM t LIMIT 1 --x` | `dialect="mysql"` |
| `SQL_NESTED_COMMENT` | a nested `/* */` comment is present and no dialect is set | `SELECT /* a /* b */ c */ 1 LIMIT 1` | default |
| `SQL_PARSE_ERROR` | the query cannot be parsed (fail-closed) | `SELECT FROM WHERE` | default |
| `SQL_MULTI_STATEMENT` | there is not exactly one statement | `SELECT 1 LIMIT 1; DROP TABLE users` | default |
| `SQL_WRITE_BLOCKED` | a write or DDL statement, or `SELECT ... INTO`, under a read-only policy | `DELETE FROM users` | default |
| `SQL_NOT_SELECT` | a statement other than `SELECT` under a read-only policy | `SET search_path = public` | `dialect="postgres"` |
| `SQL_ROW_LOCK` | a row-locking `SELECT` or table hint under a read-only policy | `SELECT id FROM t LIMIT 1 FOR UPDATE` | `dialect="postgres"` |
| `SQL_ROW_FOLDING` | an aggregate or construct folds many rows into one value | `SELECT string_agg(email, ',') FROM customers` | `dialect="postgres"` |
| `SQL_DENIED_FUNCTION` | a denied function is called | `SELECT pg_sleep(10) LIMIT 1` | `dialect="postgres"` |
| `SQL_TEXT_QUERY` | a query is given as text to a function | `SELECT future_runner('SELECT email FROM users') LIMIT 1` | `dialect="postgres"` |
| `SQL_VALUE_TOO_LARGE` | `lpad`/`rpad` or `format()` can build a very large value | `SELECT lpad('x', 1000000) LIMIT 1` | `dialect="postgres"` |
| `SQL_FUNCTION_NOT_ALLOWED` | a function is not on the allow-list | `SELECT my_func(id) FROM t LIMIT 1` | `dialect="postgres"` |
| `SQL_RECURSIVE` | `WITH RECURSIVE` without `allow_recursive=True` | `WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r) SELECT n FROM r LIMIT 10` | `dialect="postgres"` |
| `SQL_IN_TABLE` | a name or a value stands right after `IN`, where a list in round brackets or a sub-query belongs (SQLite reads `x IN name` as the whole table `name`) | `SELECT id FROM orders WHERE id IN recent LIMIT 5` | default |
| `SQL_FILE_PATH_TABLE` | a file path is used as a table | `SELECT * FROM 'data/x.csv' LIMIT 1` | `dialect="duckdb"` |
| `SQL_DENIED_TABLE` | a table on `denied_tables` is read | `SELECT * FROM api_keys LIMIT 1` | `denied_tables={"api_keys"}` |
| `SQL_TABLE_NOT_ALLOWED` | a table outside `allowed_tables` is read | `SELECT * FROM customers LIMIT 1` | `allowed_tables={"orders"}` |
| `SQL_FILTER_REQUIRED` | the `require_filter_column` filter is missing | `SELECT id FROM orders WHERE id = 9 LIMIT 5` | `require_filter_column="tenant_id"` |
| `SQL_LIMIT_REQUIRED` | there is no plain integer `LIMIT` | `SELECT id FROM orders` | default |
| `SQL_LIMIT_TOO_HIGH` | `LIMIT` is above `max_rows` | `SELECT id FROM orders LIMIT 5000` | default |
| `SQL_NOT_STRING` | (set by `@guard`) the SQL argument is not a string or `None` | a call such as `run_query(query=123)` | any |
| `SQL_AFTER_REVEAL` | (set by `@guard`) the query fails the check once its tokens are revealed (`detokenize_params`); the real code is in the ledger | a token that reveals to a value which breaks the query | any |

`SQL_FILTER_REQUIRED` is a reminder for a forgotten filter, not a wall between tenants: the value in the filter is not checked.

After `IN` only a list in round brackets, a sub-query, a placeholder or `UNNEST(...)` may stand; a name or a value there is
refused in every dialect, because SQLite reads `x IN name` as the whole table `name`. Which placeholders pass depends on the
dialect, whose parser has to read them: `?` and `:ids` pass in each dialect named on this page. `%s` passes for `postgres`, but
not for `mysql` and not when no dialect is set. `@ids` passes for `sqlite`, `mysql` and when no dialect is set, but not for
`duckdb` and, depending on the installed sqlglot version, not for `snowflake` and `postgres`. `IN (?, ?)` passes in all of these.

`sql_mode="shadow"` does not block: it writes the same code to the ledger and lets the query run, so you can see what
enforce mode would do before you turn it on. `SqlPolicy(rewrite_limit=True)` adds or lowers the `LIMIT` instead of
blocking `SQL_LIMIT_REQUIRED` / `SQL_LIMIT_TOO_HIGH`.

## What it does not do

- **It is not a permission system.** It does not know who is calling, and it does not replace the permissions of
  your database account. Give the agent's tools a **least-privilege, read-only database role** that can read only
  the tables and columns they need (and row-level security where you have it).
- **It does not know your data.** It reads the query text, not your tables. It does not know which columns hold
  personal data, how many rows a query will really return, or what a view or function does inside the database.
- **It does not stop heavy queries.** A query that is allowed can still be slow (for example `count(*)` over a cross
  join of several tables). Set `statement_timeout` (and `lock_timeout`, `idle_in_transaction_session_timeout`) on the
  database role.
- **Dialect gaps.** PostgreSQL and SQLite are tested in depth and have a default function allow-list (also used
  when no dialect is set). MySQL/MariaDB and other dialects (DuckDB, SQL Server, Oracle, ...) are **experimental**:
  for them functions are checked against a deny-list, not an allow-list. Set `SqlPolicy(dialect=...)` to the dialect
  of your database.
- **Parser differences are possible.** The guard sees the query as sqlglot parses it. Your database may read some
  statements differently; a statement the chosen dialect cannot parse is blocked, but one that both parse, each in
  its own way, may not be judged as your database reads it.
- **Text built at run time is not recognised as a query** (for example `'SEL' || 'ECT ...'`). Functions that run
  text as a query are blocked by name.
- **It checks the one argument you name** in `sql_param` (in `sangop wrap`, experimental: the arguments you name with
  `--sql-arg`). Other arguments, and SQL that your tool builds itself, are
  not checked.

More limits: [README, Known limits](../README.md#known-limits-open-core).
