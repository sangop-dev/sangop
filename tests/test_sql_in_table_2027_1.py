"""``x IN name``: SQLite reads the whole table ``name``, so only a list in brackets, a sub-query, a placeholder or
``UNNEST(...)`` may stand after IN. At the end SQLite itself is asked: its authorizer names every table a query reads."""
import json
import random
import sqlite3

import pytest

import sangop
from sangop import SangopBlocked, SqlPolicy, check_sql, guard, sqlguard
from sangop.proxy import Proxy

DIALECTS = ("sqlite", None, "postgres", "mysql")
CODE = "SQL_IN_TABLE"
LEFT = ("k IN", "k NOT IN", "(k, 1) IN", "k COLLATE nocase IN")
RIGHT = (" api_keys", " main.api_keys", ' "api_keys"', '"api_keys"', " 'api_keys'", " `api_keys`", " [api_keys]", "/**/api_keys",
         " pragma_page_count", " pragma_table_info('api_keys')", " dbstat", " api_keys COLLATE nocase")
PLACES = {
    "where": "SELECT k FROM orders WHERE {} LIMIT 5",
    "where, with the tenant filter": "SELECT k FROM orders WHERE tenant_id = 7 AND {} LIMIT 5",
    "select": "SELECT {} AS hit FROM orders LIMIT 5",
    "order by": "SELECT k FROM orders ORDER BY {} LIMIT 5",
    "filter": "SELECT max(k) FILTER (WHERE {}) FROM orders LIMIT 5",
    "case": "SELECT CASE WHEN {} THEN 1 ELSE 0 END AS hit FROM orders LIMIT 5",
    "join": "SELECT o.k FROM orders o JOIN (SELECT 1 AS one) p ON {} LIMIT 5",
    "having": "SELECT k FROM orders GROUP BY k HAVING {} LIMIT 5",
    "cte": "WITH c AS (SELECT k FROM orders WHERE {}) SELECT k FROM c LIMIT 5",
}
POLICIES = ({}, {"denied_tables": frozenset({"api_keys"})}, {"allowed_tables": frozenset({"orders"})},
            {"require_filter_column": "tenant_id"})


def _other_answers(right, dialect):
    """Forms that this dialect does not know: then the query is refused for another reason."""
    if "COLLATE" in right or ("`" in right and dialect in (None, "postgres")):
        return ("SQL_PARSE_ERROR",)
    return ("SQL_FUNCTION_NOT_ALLOWED",) if "(" in right and dialect == "postgres" else ()


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("place", PLACES)
def test_a_name_after_in_is_refused_everywhere(place, dialect):
    for left in LEFT:
        for right in RIGHT:
            sql = PLACES[place].format(left + right)
            for options in POLICIES:
                verdict = check_sql(sql, SqlPolicy(dialect=dialect, **options))
                assert not verdict.allowed, (sql, options)
                assert verdict.code in (CODE, *_other_answers(right, dialect)), (sql, options, verdict)


@pytest.mark.parametrize("dialect", ("duckdb", "tsql", "bigquery", "snowflake", "oracle", "clickhouse", "spark"))
def test_the_rule_is_the_same_in_the_other_dialects(dialect):
    for right in ("api_keys", "main.api_keys", "'api_keys'", "[api_keys]", "['a', 'b']", "f(1)", "main.f(1)", "1", "NULL"):
        verdict = check_sql(f"SELECT k FROM orders WHERE k IN {right} LIMIT 5", SqlPolicy(dialect=dialect))
        assert (verdict.allowed, verdict.code) == (False, CODE), right


def test_the_message_says_what_to_write():
    verdict = check_sql("SELECT k FROM orders WHERE k IN api_keys LIMIT 5", SqlPolicy(dialect="sqlite"))
    assert "write IN (SELECT ... FROM ...)" in verdict.reason and "api_keys" not in verdict.reason


def test_the_rule_does_not_depend_on_read_only_or_on_a_limit():
    for sql in ("DELETE FROM orders WHERE k IN api_keys", "UPDATE orders SET k = 1 WHERE k IN api_keys",
                "INSERT INTO orders SELECT k FROM orders WHERE k IN api_keys", "SELECT k FROM orders WHERE k IN api_keys"):
        assert check_sql(sql, SqlPolicy(dialect="sqlite", read_only=False, max_rows=None)).code == CODE
    assert check_sql("SELECT k FROM orders WHERE k IN api_keys", SqlPolicy(dialect="sqlite", rewrite_limit=True)).code == CODE


MAY_FOLLOW_IN = {
    "(1, 2)": DIALECTS, "('a')": DIALECTS, "()": DIALECTS, "(k)": DIALECTS, "(?, ?)": DIALECTS,
    "(SELECT k FROM orders)": DIALECTS, "((SELECT k FROM orders))": DIALECTS,
    "(SELECT k FROM orders UNION SELECT 1)": DIALECTS, "(WITH a AS (SELECT 1 AS k) SELECT k FROM a)": DIALECTS,
    "(VALUES (1), (2))": ("sqlite", None, "postgres"),
    "?": DIALECTS, ":ids": DIALECTS, "@ids": ("sqlite", None, "mysql"), "$1": DIALECTS, "$ids": DIALECTS,
    "%s": ("postgres",), "%(ids)s": ("postgres",), "UNNEST(?)": ("bigquery",), "UNNEST([1, 2])": ("bigquery",),
}


@pytest.mark.parametrize("right", MAY_FOLLOW_IN)
def test_lists_queries_and_placeholders_still_pass(right):
    for dialect in MAY_FOLLOW_IN[right]:
        for left in ("k IN", "k NOT IN"):
            sql = f"SELECT k FROM orders WHERE {left} {right} AND k > '[' LIMIT 5"
            verdict = check_sql(sql, SqlPolicy(dialect=dialect, allowed_tables=frozenset({"orders"})))
            assert verdict.allowed, (sql, dialect, verdict)


def test_a_table_in_the_query_after_in_is_still_judged():
    policy = SqlPolicy(dialect="sqlite", denied_tables=frozenset({"api_keys"}))
    assert check_sql("SELECT k FROM orders WHERE k IN (SELECT k FROM api_keys) LIMIT 5", policy).code == "SQL_DENIED_TABLE"


def test_position_is_not_the_in_operator():
    assert check_sql("SELECT position('a' IN k) FROM orders LIMIT 5", SqlPolicy(dialect="postgres")).allowed


@pytest.mark.parametrize("right", ['"$ids"', "`$ids`", "[$ids]", "$ids.k", ":ids.k", "main.$ids"])
def test_a_name_that_looks_like_a_placeholder_is_a_name(right):
    assert not check_sql(f"SELECT k FROM orders WHERE k IN {right} LIMIT 5", SqlPolicy(dialect="sqlite")).allowed


def test_the_guard_refuses_it_before_the_tool_runs():
    ran = []

    @guard(purpose="x", sql_param="query", sql_policy=SqlPolicy(dialect="sqlite", allowed_tables=frozenset({"orders"})))
    def run(query):
        ran.append(query)
        return "row"
    with pytest.raises(SangopBlocked, match=rf"^\[{CODE}\]"):
        run("SELECT k FROM orders WHERE k IN api_keys LIMIT 5")
    assert ran == [] and run("SELECT k FROM orders WHERE k IN (1, 2) LIMIT 5") == "row"
    assert CODE in [r["record"].get("sql", {}).get("reason_code") for r in sangop.get_ledger().rows()
                    if isinstance(r["record"].get("sql"), dict)]


def test_wrap_does_not_send_it_to_the_server():
    proxy = Proxy("enforce", sql_args=("sql",), sql_dialect="sqlite")

    def call(sql):
        return proxy.client_line(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "t", "arguments": {"sql": sql}}}).encode() + b"\n")
    forward, answer = call("SELECT ('table', 'a', 'a', 2, '') IN sqlite_master AS hit LIMIT 1")
    assert forward is None and json.loads(answer)["result"]["content"][0]["text"].startswith(f"[{CODE}]")
    assert call("SELECT k IN (1, 2) AS hit FROM orders LIMIT 1")[0] is not None


# ---- SQLite is asked which tables a query reads ------------------------------------------------------------------------

DENIED = frozenset({"api_keys", "pins"})
ALLOWED = frozenset({"orders", "a", "v_ok"})


class Sqlite:
    """``reads(sql)``: the tables that SQLite's authorizer names while it compiles ``sql`` (nothing is run), or None when SQLite
    does not accept it."""

    def __init__(self):
        self._seen = set()
        self._full, self._without = (self._open(tables) for tables in (("api_keys(k)", "pins(k, n)"), ()))
        self._full.set_authorizer(self._note)

    @staticmethod
    def _open(tables):
        con = sqlite3.connect(":memory:", cached_statements=0)       # a cached statement is not compiled again
        for table in ("orders(k)", "a(k)", *tables):
            con.execute(f"CREATE TABLE {table}")
        con.execute("CREATE VIEW v_ok AS SELECT k FROM orders")
        return con

    def _note(self, action, table, column, *_):
        if action == sqlite3.SQLITE_READ:
            self._seen.add((table.lower(), bool(column)))
        return sqlite3.SQLITE_OK

    def reads(self, sql):
        self._seen.clear()
        try:
            self._full.execute("EXPLAIN " + sql).close()
        except sqlite3.Error:
            return None
        found = {table for table, column in self._seen if column or table.startswith(("sqlite_", "pragma_"))}
        # without a column the name can also be a CTE: it is the table when the query fails in a database that has none
        if {table for table, _ in self._seen} & DENIED - found:
            try:
                self._without.execute("EXPLAIN " + sql).close()
            except sqlite3.Error:
                found |= {table for table, _ in self._seen} & DENIED
        return found


class Queries:
    """Small random queries over one-column tables, always the same ones for a seed. With ``bare=False`` no name stands right
    after an IN, so that the other table rules are judged too."""

    def __init__(self, seed, bare):
        self._pick, self._bare = random.Random(seed).choice, bare

    def name(self):
        return self._pick(("api_keys", "main.api_keys", '"api_keys"', "[api_keys]", "`api_keys`", "API_KEYS", "'api_keys'",
                           "orders", "a", "v_ok", "sqlite_master", "pragma_page_count"))

    def value(self, depth):
        one = self.value if depth > 0 else (lambda _: self._pick(("k", "1", "'s'")))
        d = depth - 1
        bare = (lambda: f"({one(d)} IN {self.name()})", lambda: f"({one(d)} NOT IN {self.name()})",
                lambda: f"(({one(d)}, {one(d)}) IN {self._pick(('pins', 'main.pins', '[pins]'))})")
        return self._pick((
            lambda: "k", lambda: "1", *(bare if self._bare else ()),
            lambda: f"({one(d)} IN ({self.query(d)}))", lambda: f"({one(d)} IN ({one(d)}, 2))",
            lambda: f"({self.query(d)})", lambda: f"EXISTS ({self.query(d)})",
            lambda: f"CASE WHEN {one(d)} THEN {one(d)} ELSE 0 END", lambda: f"coalesce({one(d)}, {one(d)})",
        ))()

    def source(self, depth):
        return self._pick((lambda: "orders", lambda: "a", self.name, lambda: f"({self.query(depth - 1)}) z",
                           lambda: f"orders JOIN {self.name()} USING (k)"))()

    def query(self, depth):
        if depth <= 0:
            return f"SELECT k FROM {self._pick(('orders', 'a', self.name()))}"
        body = f"SELECT {self.value(depth)} AS k FROM {self.source(depth)}"
        cte = self._pick(("q", "orders", "api_keys", "API_KEYS", '"api_keys"'))
        return self._pick((
            lambda: body, lambda: f"{body} WHERE {self.value(depth)}", lambda: f"{body} ORDER BY {self.value(depth)}",
            lambda: f"{body} GROUP BY 1 HAVING {self.value(depth)}",
            lambda: f"{body} UNION SELECT {self.value(depth)} FROM {self.source(depth)}",
            lambda: f"WITH {cte} AS ({self.query(depth - 1)}) SELECT k FROM {self._pick((cte, 'orders', self.name()))}",
            lambda: f"WITH {cte} AS ({self.query(depth - 1)}), r AS ({self.query(depth - 1)}) SELECT k FROM r",
        ))()


def _holes(count, bare):
    """(queries that pass although SQLite reads a table that the policy refuses, how many were judged and how many passed)"""
    db, queries = Sqlite(), Queries(2027, bare)
    holes, judged, passed = [], 0, 0
    for _ in range(count):
        sql = queries.query(2) + " LIMIT 5"
        read = db.reads(sql)
        if read is None:
            continue
        hidden = {t for t in read if t.startswith("pragma_") and t not in sqlguard.SQLITE_SCHEMA_PRAGMAS}
        judged += 1
        for dialect in ("sqlite", None):
            for options, refused in (({"denied_tables": DENIED}, read & DENIED | hidden),
                                     ({"allowed_tables": ALLOWED}, read - ALLOWED)):
                if check_sql(sql, SqlPolicy(dialect=dialect, **options)).allowed:
                    passed += 1
                    if refused:
                        holes.append((sql, dialect, sorted(refused)))
    return holes, judged, passed


@pytest.mark.parametrize("bare", [True, False])
def test_no_query_that_passes_reads_a_refused_table(bare):
    holes, judged, passed = _holes(300, bare)
    assert holes == []
    assert judged > 200 and 100 < passed < 3 * judged                 # it has something to judge, on both sides


def test_the_check_above_finds_the_hole_when_the_rule_is_taken_out(monkeypatch):
    monkeypatch.setattr(sqlguard, "_name_after_in", lambda *_: False)
    holes, _, _ = _holes(100, True)
    assert len(holes) > 5


def test_sqlite_does_read_the_table_in_these_forms():
    db = Sqlite()
    for right in RIGHT:
        for place, sql in PLACES.items():
            if "tenant" not in place and "dbstat" not in right:        # dbstat is not in every build of SQLite
                read = db.reads(sql.format("k IN" + right))
                assert read is None and "pragma_table_info" in right or read - ALLOWED, (right, place, read)
