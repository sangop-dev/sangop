"""A name in FROM is a CTE only where that CTE can be seen. Everywhere else it is the real table, and the table rules
(denied_tables, allowed_tables, the system tables) apply to it."""
import sqlite3

import pytest

from sangop import SqlPolicy, check_sql

DIALECTS = ("postgres", "sqlite", "mysql", None)
# {t}: the real table; every one of these reads it (or may, in one of the databases)
READS_THE_TABLE = {
    "plain": "SELECT * FROM {t} LIMIT 5",
    "own body": "WITH {t} AS (SELECT * FROM {t}) SELECT * FROM {t} LIMIT 5",
    "own body, inner limit": "WITH {t} AS (SELECT * FROM {t} LIMIT 5) SELECT * FROM {t} LIMIT 5",
    "earlier cte": "WITH a AS (SELECT * FROM {t}), {t} AS (SELECT 1 AS x) SELECT * FROM a LIMIT 5",
    "outer query": "SELECT k.* FROM {t} k, (WITH {t} AS (SELECT 1 AS x) SELECT x FROM {t}) z LIMIT 5",
    "scalar subquery in where": "SELECT * FROM {t} WHERE 1=(WITH {t} AS (SELECT 1 AS x) SELECT x FROM {t} LIMIT 1) LIMIT 5",
    "other union arm": "SELECT * FROM {t} UNION ALL (WITH {t} AS (SELECT 1 AS id, 'x' AS k) SELECT * FROM {t}) LIMIT 5",
    "exists": "SELECT * FROM {t} WHERE EXISTS (WITH {t} AS (SELECT 1 AS x) SELECT x FROM {t}) LIMIT 5",
    "other case, quoted": 'WITH "{T}" AS (SELECT 1 AS x) SELECT * FROM {t} LIMIT 5',
    "other case": "WITH {T} AS (SELECT 1 AS x) SELECT * FROM {t} LIMIT 5",
    "quoted, own body": 'WITH "{t}" AS (SELECT * FROM {t}) SELECT * FROM {t} LIMIT 5',
    "with a schema": "WITH {t} AS (SELECT 1 AS x) SELECT * FROM main.{t} LIMIT 5",
    "first union arm has it": "(WITH {t} AS (SELECT 1 AS x) SELECT x FROM {t} LIMIT 1) UNION ALL (SELECT k FROM {t} LIMIT 1) LIMIT 5",
    "lateral": "SELECT * FROM {t} a, LATERAL (WITH {t} AS (SELECT 1 AS x) SELECT x FROM {t}) z LIMIT 5",
    "scalar subquery in select": "SELECT (WITH {t} AS (SELECT 1 AS x) SELECT x FROM {t}), k FROM {t} LIMIT 5",
    "order by": "SELECT k FROM {t} ORDER BY (WITH {t} AS (SELECT 1 AS x) SELECT x FROM {t}) LIMIT 5",
    "join": "SELECT * FROM {t} JOIN (WITH {t} AS (SELECT 1 AS x) SELECT x FROM {t}) z ON 1=1 LIMIT 5",
    "body of a nested cte": "WITH a AS (WITH {t} AS (SELECT 1 AS x) SELECT x FROM {t}) SELECT * FROM a, {t} LIMIT 5",
    "nested in the own body": "WITH {t} AS (WITH b AS (SELECT * FROM {t}) SELECT * FROM b) SELECT * FROM {t} LIMIT 5",
}
POLICIES = {
    "denied": ("api_keys", {"denied_tables": frozenset({"api_keys"})}, "SQL_DENIED_TABLE"),
    "allowed": ("api_keys", {"allowed_tables": frozenset({"orders"})}, "SQL_TABLE_NOT_ALLOWED"),
    "pg_shadow": ("pg_shadow", {}, "SQL_DENIED_TABLE"),
    "pg_stat_activity": ("pg_stat_activity", {}, "SQL_DENIED_TABLE"),
    "sqlite_master": ("sqlite_master", {"denied_tables": frozenset({"sqlite_master"})}, "SQL_DENIED_TABLE"),
}


def _query(form, table):
    return READS_THE_TABLE[form].format(t=table, T=table.upper())


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("rule", POLICIES)
@pytest.mark.parametrize("form", READS_THE_TABLE)
def test_a_cte_of_the_same_name_does_not_hide_the_table(form, rule, dialect):
    table, options, code = POLICIES[rule]
    verdict = check_sql(_query(form, table), SqlPolicy(dialect=dialect, **options))
    assert not verdict.allowed
    # MySQL has no double-quoted names, and some forms are not SQL in every dialect: then another rule may answer
    assert verdict.code in (code, "SQL_PARSE_ERROR"), verdict


def test_the_forms_do_read_the_table_in_a_real_database():
    con = sqlite3.connect(":memory:")
    con.executescript("create table api_keys(id, k); insert into api_keys values (1, 'ROW')")
    got = 0
    for form in READS_THE_TABLE:
        try:
            got += "ROW" in str(con.execute(_query(form, "api_keys")).fetchall())
        except sqlite3.Error:                                       # LATERAL, brackets around a union arm, ...
            pass
    assert got >= 8


ORDINARY = {
    "one": "WITH recent AS (SELECT id FROM orders) SELECT * FROM recent LIMIT 5",
    "two, the second reads the first": "WITH a AS (SELECT id FROM orders), b AS (SELECT id FROM a) SELECT * FROM b LIMIT 5",
    "used twice": "WITH a AS (SELECT id FROM orders) SELECT x.id FROM a x JOIN a y ON x.id = y.id LIMIT 5",
    "seen in a subquery": "WITH a AS (SELECT id FROM orders) SELECT id FROM orders WHERE id IN (SELECT id FROM a) LIMIT 5",
    "seen in a derived table": "WITH a AS (SELECT id FROM orders) SELECT * FROM (SELECT * FROM a) z LIMIT 5",
    "nested": "WITH a AS (WITH b AS (SELECT id FROM orders) SELECT id FROM b) SELECT * FROM a LIMIT 5",
    "outer one seen in a nested one": "WITH a AS (SELECT id FROM orders), c AS (WITH b AS (SELECT id FROM a) SELECT id FROM b) "
                                      "SELECT * FROM c LIMIT 5",
    "both union arms": "WITH a AS (SELECT id FROM orders) SELECT id FROM a UNION ALL SELECT id FROM a LIMIT 5",
    "in a derived table": "SELECT * FROM (WITH a AS (SELECT id FROM orders) SELECT id FROM a) z LIMIT 5",
    "scalar subquery": "WITH a AS (SELECT id FROM orders) SELECT (SELECT max(id) FROM a), id FROM orders LIMIT 5",
    "order by": "WITH a AS (SELECT id FROM orders) SELECT id FROM orders ORDER BY (SELECT max(id) FROM a) LIMIT 5",
    "capitals": "WITH Recent AS (SELECT id FROM orders) SELECT * FROM Recent LIMIT 5",
}


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("form", ORDINARY)
def test_ordinary_ctes_pass_an_allow_list_that_does_not_name_them(form, dialect):
    verdict = check_sql(ORDINARY[form], SqlPolicy(dialect=dialect, allowed_tables=frozenset({"orders"})))
    assert verdict.allowed, verdict


@pytest.mark.parametrize("dialect", ("postgres", "sqlite", None))
def test_a_quoted_cte_is_seen_under_the_same_quoted_name(dialect):
    policy = SqlPolicy(dialect=dialect, allowed_tables=frozenset({"orders"}))
    assert check_sql('WITH "Recent" AS (SELECT id FROM orders) SELECT * FROM "Recent" LIMIT 5', policy).allowed


@pytest.mark.parametrize("cte, name, dialect, seen", [
    ("recent", '"recent"', "postgres", True), ('"recent"', "recent", "postgres", True),
    ("recent", '"recent"', "sqlite", True), ("recent", "`recent`", "mysql", True),
    ("recent", '"recent"', None, False),                             # some databases store it as RECENT
    ("RECENT", '"RECENT"', "postgres", False),                       # PostgreSQL stores the first one as recent
])
def test_quoted_and_plain_names_match_only_where_the_database_says_so(cte, name, dialect, seen):
    verdict = check_sql(f"WITH {cte} AS (SELECT id FROM orders) SELECT * FROM {name} LIMIT 5",
                        SqlPolicy(dialect=dialect, allowed_tables=frozenset({"orders"})))
    assert verdict.allowed is seen, verdict


RECURSIVE = "WITH RECURSIVE {0} AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM {0} WHERE n < 5) SELECT n FROM {0} LIMIT 5"


@pytest.mark.parametrize("dialect", DIALECTS)
def test_a_recursive_cte_sees_itself(dialect):
    policy = SqlPolicy(dialect=dialect, allow_recursive=True, allowed_tables=frozenset({"orders"}))
    assert check_sql(RECURSIVE.format("t"), policy).allowed
    assert not check_sql(RECURSIVE.format("t"), SqlPolicy(dialect=dialect)).allowed


@pytest.mark.parametrize("dialect", ("duckdb", None))
@pytest.mark.parametrize("body", ["SELECT * FROM api_keys", "SELECT * FROM api_keys UNION ALL SELECT 1"])
def test_recursive_without_a_recursive_part_reads_the_table(body, dialect):
    """Some databases read such a CTE as an ordinary one, and then the name inside it is the table."""
    policy = SqlPolicy(dialect=dialect, allow_recursive=True, denied_tables=frozenset({"api_keys"}))
    assert not check_sql(f"WITH RECURSIVE api_keys AS ({body}) SELECT * FROM api_keys LIMIT 5", policy).allowed


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("statement", [
    "WITH api_keys AS (SELECT 1 AS x) DELETE FROM api_keys",
    "WITH api_keys AS (SELECT 1 AS x) UPDATE api_keys SET k = 1",
    "WITH api_keys AS (SELECT 1 AS x) INSERT INTO api_keys SELECT x FROM api_keys",
    "WITH api_keys AS (SELECT 1 AS x) INSERT INTO api_keys (id) SELECT x FROM api_keys",
])
def test_the_target_of_a_write_is_always_the_table(statement, dialect):
    policy = SqlPolicy(dialect=dialect, read_only=False, denied_tables=frozenset({"api_keys"}))
    assert not check_sql(statement, policy).allowed


def test_many_ctes_and_many_names_stay_fast():
    import timing
    ctes = ", ".join(f"c{i} AS (SELECT 1)" for i in range(1500))
    sql = f"WITH {ctes} SELECT * FROM " + ", ".join(f"c{i}" for i in range(1500)) + " LIMIT 5"
    policy = SqlPolicy(dialect="postgres", allowed_tables=frozenset({"orders"}))
    assert check_sql(sql, policy).allowed

    def measure():
        seconds = timing.cpu(lambda s: check_sql(s, policy), sql, 1)
        return "" if seconds < 6 else f"{seconds:.1f} s"
    assert not timing.too_slow(measure)
