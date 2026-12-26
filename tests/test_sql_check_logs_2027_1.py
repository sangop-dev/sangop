"""``check_sql`` leaves nothing of a query in the application's logs.

The SQL parser logs a warning for statements it does not fully know (SHOW, CALL, VACUUM, GRANT, EXPLAIN, ...) and the
warning quotes the whole query, values included. Those records are held back, but only while a check runs and only for
the thread that runs it: the application's own use of the parser's logger is left alone. Synthetic values only.
"""
import logging
import subprocess
import sys
import threading
from pathlib import Path

import pytest
import sqlglot
from conftest import PHONE

import sangop
from sangop.cli import main as cli_main
from sangop.sqlguard import check_sql

LOG = logging.getLogger("sqlglot")
QUERIES = [
    f"SHOW TABLES LIKE '{PHONE}'", f"CALL zebra('{PHONE}')", f"VACUUM zebra_{PHONE}",
    f"GRANT SELECT ON zebra TO u{PHONE}", f"EXPLAIN SELECT * FROM zebra WHERE phone = '{PHONE}'",
    f"ALTER TABLE zebra ALTER COLUMN x SET zebra '{PHONE}'", f"EXEC zebra '{PHONE}'", f"LOAD zebra '{PHONE}'",
]
WARNS = f"CALL zebra('{PHONE}')"


class _Keep(logging.Handler):
    def __init__(self):
        super().__init__(0)
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


@pytest.fixture
def seen():
    """The text of every record that reaches the parser's logger or the root logger."""
    keep, root = _Keep(), logging.getLogger()
    before = (LOG.level, LOG.disabled, root.level)
    LOG.addHandler(keep)
    root.addHandler(keep)
    LOG.setLevel(logging.DEBUG)
    root.setLevel(logging.DEBUG)
    LOG.disabled = False
    yield keep.messages
    LOG.removeHandler(keep)
    root.removeHandler(keep)
    LOG.setLevel(before[0])
    LOG.disabled = before[1]
    root.setLevel(before[2])


def _clean(text):
    return "zebra" not in text.lower() and PHONE not in text


def test_the_parser_really_logs_the_query(seen):
    """The tests below would mean nothing if it did not."""
    sqlglot.parse(WARNS)
    assert any(not _clean(m) for m in seen)


@pytest.mark.parametrize("dialect", [None, "postgres", "sqlite", "mysql"])
@pytest.mark.parametrize("sql", QUERIES)
def test_check_sql_logs_nothing_of_the_query(seen, capfd, sql, dialect):
    assert check_sql(sql, sangop.SqlPolicy(dialect=dialect)).allowed is False
    out, err = capfd.readouterr()
    assert all(map(_clean, seen)) and _clean(out) and _clean(err)


def test_a_guarded_tool_logs_nothing_of_the_query(seen, capfd):
    @sangop.guard(purpose="t", sql_param="query")
    def run(query):
        return "ran"

    for sql in QUERIES:
        with pytest.raises(sangop.SangopBlocked):
            run(sql)
    out, err = capfd.readouterr()
    assert all(map(_clean, seen)) and _clean(out) and _clean(err)


def test_sql_check_on_the_command_line_writes_nothing_to_stderr():
    code = "import sys; sys.path.insert(0, sys.argv.pop(1)); from sangop.cli import main; sys.exit(main(sys.argv[1:]))"
    src = str(Path(sangop.__file__).resolve().parent.parent)
    done = subprocess.run([sys.executable, "-c", code, src, "sql-check", WARNS], capture_output=True, timeout=120)
    assert done.returncode == 2 and done.stderr == b""


def test_sql_check_in_process(seen, capfd):
    assert cli_main(["sql-check", WARNS]) == 2
    assert _clean(capfd.readouterr().err) and all(map(_clean, seen))


def _settings():
    return LOG.level, LOG.disabled, LOG.propagate, list(LOG.filters), list(LOG.handlers)


def test_nothing_of_the_logger_stays_changed(seen):
    def mine(record):
        return True

    LOG.addFilter(mine)
    try:
        before = _settings()
        check_sql(WARNS)
        check_sql("SELECT (((")                                       # a query that cannot be parsed
        assert _settings() == before
    finally:
        LOG.removeFilter(mine)
    assert not seen
    sqlglot.parse(WARNS)                                               # the application's own parsing logs as before
    assert len(seen) >= 1


def test_the_logger_is_restored_when_the_check_fails(monkeypatch):
    before = _settings()

    def fail(*args, **kwargs):
        raise RecursionError

    monkeypatch.setattr("sangop.sqlguard._check_sql", fail)
    assert check_sql("SELECT 1").code == "SQL_TOO_COMPLEX"
    assert _settings() == before


def test_another_thread_keeps_its_own_records(seen):
    """Several threads check while others log through the parser's logger: every one of their records arrives."""
    stop, errors, before = threading.Event(), [], _settings()

    def check():
        try:
            while not stop.is_set():
                check_sql(WARNS)
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    def application(name):
        for i in range(300):
            LOG.warning("application %s %d", name, i)

    checkers = [threading.Thread(target=check) for _ in range(3)]
    apps = [threading.Thread(target=application, args=(n,)) for n in "ab"]
    for t in checkers + apps:
        t.start()
    for t in apps:
        t.join()
    stop.set()
    for t in checkers:
        t.join()
    assert not errors and _settings() == before
    assert {f"application {n} {i}" for n in "ab" for i in range(300)} <= set(seen)
    assert all(map(_clean, seen))
