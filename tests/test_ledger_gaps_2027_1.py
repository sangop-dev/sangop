"""A ledger row that could not be written must not go missing without a word.

A writer that somebody can stop for a while (a trigger that is added and removed again, a lock, a full disk) used to go
on afterwards as if nothing had happened, and ``sangop wrap`` ended with exit code 0. Now the number of missing events is
written before the next row (``ledger_gap``), in the same transaction. Synthetic values only; no network.
"""
import io
import json
import multiprocessing
import os
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from conftest import EMAIL, wrap_cli

import sangop
from sangop.audit import KEY_ENV, AuditLedger, LedgerError
from sangop.cli import main as cli_main
from sangop.proxy import LEDGER_FAILED_CODE, Proxy, _pump_client, _pump_server

ROOT = Path(__file__).resolve().parent.parent
KEY = "Tn6" + "b9Wq4Zr7" + "Gd2Yx5Vk8Hs3" + "Pc1Jm0Lf" + "Eo"     # synthetic test key, not used anywhere else
STOP = "CREATE TRIGGER stop BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'zebra'); END"


@pytest.fixture(autouse=True)
def _no_key_in_the_environment(monkeypatch):
    monkeypatch.delenv(KEY_ENV, raising=False)


def _sql(path, *statements):
    con = sqlite3.connect(str(path), isolation_level=None)
    try:
        for s in statements:
            con.execute(s)
    finally:
        con.close()


def _rows(path, key=None):
    led = AuditLedger(str(path), key=key, read_only=True)
    try:
        return [(r["event"], r["record"]) for r in led.rows()]
    finally:
        led.close()


@pytest.fixture
def ledger(tmp_path):
    led = AuditLedger(str(tmp_path / "l.db"), key=KEY)
    led.append("tool_call", {"n": 0})
    yield led
    led.close()


def _fails(led, n=1):
    for i in range(n):
        with pytest.raises(LedgerError) as e:
            led.append("tool_call", {"lost": i, "text": "giraffe"})
        assert "zebra" not in str(e.value) and "giraffe" not in str(e.value)
    return e.value


# ---- AuditLedger ------------------------------------------------------------------------------------------------------

def test_the_next_row_comes_after_the_number_of_missing_ones(ledger):
    _sql(ledger.path, STOP)
    _fails(ledger, 3)
    _sql(ledger.path, "DROP TRIGGER stop")
    assert _rows(ledger.path, KEY) == [("tool_call", {"n": 0})]
    ledger.append("tool_call", {"n": 1})
    ledger.append("tool_call", {"n": 2})                             # one gap row, not one before every row
    assert _rows(ledger.path, KEY) == [("tool_call", {"n": 0}), ("ledger_gap", {"missed": 3}),
                                       ("tool_call", {"n": 1}), ("tool_call", {"n": 2})]
    assert ledger.failed == 3
    rep = ledger.verify_report()
    assert rep["ok"] is True and rep["rows"] == 4 and rep["missed"] == 3
    assert "3 event(s) could NOT be written" in rep["message"]
    _sql(ledger.path, STOP)
    _fails(ledger, 2)
    _sql(ledger.path, "DROP TRIGGER stop")
    ledger.append("tool_call", {"n": 3})
    assert _rows(ledger.path, KEY)[4:] == [("ledger_gap", {"missed": 2}), ("tool_call", {"n": 3})]
    assert ledger.verify_report()["missed"] == 5


def test_an_sqlite_error_is_a_ledger_error_with_its_cause(ledger):
    ledger._conn.execute("PRAGMA query_only = ON")                   # like a file that became read-only
    e = _fails(ledger)
    assert isinstance(e.__cause__, sqlite3.OperationalError) and "OperationalError" in str(e)
    ledger._conn.execute("PRAGMA query_only = OFF")
    ledger.append("tool_call", {"n": 1})
    assert [n for n, _ in _rows(ledger.path, KEY)] == ["tool_call", "ledger_gap", "tool_call"]


def test_a_lock_that_is_held_too_long(ledger):
    ledger._conn.execute("PRAGMA busy_timeout = 50")
    other = sqlite3.connect(ledger.path, isolation_level=None)
    try:
        other.execute("BEGIN IMMEDIATE")
        assert "locked" in str(_fails(ledger, 2).__cause__)
        other.execute("ROLLBACK")
    finally:
        other.close()
    ledger.append("tool_call", {"n": 1})
    assert _rows(ledger.path, KEY)[1:] == [("ledger_gap", {"missed": 2}), ("tool_call", {"n": 1})]


def test_a_short_lock_is_waited_for_as_before(ledger):
    other = sqlite3.connect(ledger.path, isolation_level=None, check_same_thread=False)
    try:
        other.execute("BEGIN IMMEDIATE")
        release = threading.Timer(0.4, other.execute, ("ROLLBACK",))
        release.start()
        ledger.append("tool_call", {"n": 1})
        release.join()
    finally:
        other.close()
    assert ledger.failed == 0 and _rows(ledger.path, KEY) == [("tool_call", {"n": 0}), ("tool_call", {"n": 1})]


@pytest.mark.parametrize("args", [("a|b", {}), ("", {}), (None, {}), ("x", []), ("x", None)])
def test_a_wrong_argument_is_not_counted(ledger, args):
    with pytest.raises(ValueError):
        ledger.append(*args)
    ledger.append("tool_call", {"n": 1})
    assert ledger.failed == 0 and [n for n, _ in _rows(ledger.path, KEY)] == ["tool_call", "tool_call"]


@pytest.mark.parametrize("how", ["ABORT, 'zebra'", "IGNORE"])
def test_blocking_the_gap_row_stops_everything(ledger, monkeypatch, how):
    """The check of the structure is switched off, so that the attack reaches the gap row at all."""
    monkeypatch.setattr("sangop.audit._structure_problem", lambda con: None)
    _sql(ledger.path, STOP)
    _fails(ledger)
    _sql(ledger.path, "DROP TRIGGER stop", "CREATE TRIGGER stop BEFORE INSERT ON events WHEN NEW.event = 'ledger_gap' "
                                           f"BEGIN SELECT RAISE({how}); END")
    _fails(ledger, 3)                                                # no row goes in without the number before it
    assert _rows(ledger.path, KEY) == [("tool_call", {"n": 0})] and not ledger._conn.in_transaction
    _sql(ledger.path, "DROP TRIGGER stop")
    ledger.append("tool_call", {"n": 1})
    assert _rows(ledger.path, KEY)[1:] == [("ledger_gap", {"missed": 4}), ("tool_call", {"n": 1})]


def test_the_gap_row_is_not_left_alone_when_the_row_after_it_fails(ledger, monkeypatch):
    monkeypatch.setattr("sangop.audit._structure_problem", lambda con: None)
    _sql(ledger.path, STOP)
    _fails(ledger)
    _sql(ledger.path, "DROP TRIGGER stop", "CREATE TRIGGER stop BEFORE INSERT ON events WHEN NEW.event = 'tool_call' "
                                           "BEGIN SELECT RAISE(ABORT, 'zebra'); END")
    _fails(ledger)
    assert _rows(ledger.path, KEY) == [("tool_call", {"n": 0})]
    ledger.append("other", {})
    assert _rows(ledger.path, KEY)[1:] == [("ledger_gap", {"missed": 2}), ("other", {})]


def test_threads_on_one_ledger_lose_no_count(ledger):
    _sql(ledger.path, STOP)

    def work():
        for _ in range(25):
            try:
                ledger.append("tool_call", {"text": "giraffe"})
            except LedgerError:
                pass

    threads = [threading.Thread(target=work) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    _sql(ledger.path, "DROP TRIGGER stop")
    ledger.append("tool_call", {"n": 1})
    assert ledger.failed == 200 and _rows(ledger.path, KEY)[1] == ("ledger_gap", {"missed": 200})


def _writer(path, n, ready, blocked, free, results):
    led = AuditLedger(path, key=KEY)
    led.append("tool_call", {"pid": n})
    ready.release()
    blocked.wait(120)
    lost = 0
    for i in range(5):
        try:
            led.append("tool_call", {"pid": n, "i": i})
        except LedgerError:
            lost += 1
    results.put(lost)
    free.wait(120)
    led.append("tool_call", {"pid": n, "last": True})
    led.close()


def test_eight_writers_at_once(tmp_path):
    db = str(tmp_path / "l.db")
    ctx = multiprocessing.get_context("spawn")
    ready, blocked, free, results = ctx.Semaphore(0), ctx.Event(), ctx.Event(), ctx.Queue()
    procs = [ctx.Process(target=_writer, args=(db, i, ready, blocked, free, results)) for i in range(8)]
    for p in procs:
        p.start()
    for _ in procs:
        assert ready.acquire(timeout=120)
    _sql(db, STOP)
    blocked.set()
    assert [results.get(timeout=120) for _ in procs] == [5] * 8
    _sql(db, "DROP TRIGGER stop")
    free.set()
    for p in procs:
        p.join(120)
    assert [p.exitcode for p in procs] == [0] * 8
    rows = _rows(db, KEY)
    assert len(rows) == 24 and [r for n, r in rows if n == "ledger_gap"] == [{"missed": 5}] * 8
    for (n, _), (after, record) in zip(rows[8:], rows[9:]):          # each number stands right before its writer's row
        assert n != "ledger_gap" or (after == "tool_call" and record["last"] is True)
    led = AuditLedger(db, key=KEY, read_only=True)
    try:
        rep = led.verify_report()
    finally:
        led.close()
    assert rep["ok"] is True and rep["missed"] == 40


# ---- verify and summary -----------------------------------------------------------------------------------------------

def test_verify_and_summary_say_it(ledger, capsys, monkeypatch):
    monkeypatch.setenv(KEY_ENV, KEY)
    for action in ("verify", "summary"):
        assert cli_main(["audit", action, "--db", ledger.path]) == 0
        assert "could NOT" not in capsys.readouterr().out             # nothing is missing, nothing is said
    _sql(ledger.path, STOP)
    _fails(ledger, 2)
    _sql(ledger.path, "DROP TRIGGER stop")
    ledger.append("tool_call", {"n": 1})
    assert cli_main(["audit", "verify", "--db", ledger.path]) == 0    # the chain is right: OK, as before
    out = capsys.readouterr().out
    assert out.startswith("OK (keyed)") and "2 event(s) could NOT be written" in out
    assert cli_main(["audit", "summary", "--db", ledger.path]) == 0
    assert "events that could NOT be written: 2 (1 ledger_gap row(s) show where)" in capsys.readouterr().out
    assert cli_main(["audit", "summary", "--json", "--db", ledger.path]) == 0
    assert json.loads(capsys.readouterr().out)["ledger_gaps"] == {"rows": 1, "missed": 2}


@pytest.mark.parametrize("record", [{}, {"missed": "3"}, {"missed": True}, {"missed": -4}, {"missed": None}])
def test_a_gap_row_without_a_number_breaks_nothing(ledger, record):
    ledger.append("ledger_gap", record)
    assert ledger.verify_report()["missed"] == 0 and ledger.summary()["ledger_gaps"] == {"rows": 1, "missed": 0}


# ---- @guard -----------------------------------------------------------------------------------------------------------

def test_the_guard_raises_ledger_error_and_the_gap_is_recorded(tmp_path):
    db = tmp_path / "g.db"
    sangop.configure(ledger_path=str(db))

    @sangop.guard(purpose="t")
    def lookup():
        return "row 1"

    sangop.get_ledger()._conn.execute("PRAGMA query_only = ON")
    with pytest.raises(LedgerError) as e:
        lookup()
    assert isinstance(e.value.__cause__, sqlite3.OperationalError)
    sangop.get_ledger()._conn.execute("PRAGMA query_only = OFF")
    assert lookup() == "row 1"
    events = [n for n, _ in _rows(db)]
    assert events[-2:] == ["ledger_gap", "tool_call"]


# ---- sangop wrap ------------------------------------------------------------------------------------------------------

def _call(rid, **arguments):
    return json.dumps({"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                       "params": {"name": "lookup", "arguments": arguments}}).encode() + b"\n"


def _answer(rid):
    return json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": [
        {"type": "text", "text": f"row {EMAIL}"}]}}).encode() + b"\n"


@pytest.mark.parametrize("mode", ["shadow", "enforce"])
def test_a_trigger_that_is_added_and_removed_while_the_proxy_runs(tmp_path, mode):
    db, said = tmp_path / "p.db", []
    sangop.configure(ledger_path=str(db))
    p = Proxy(mode, warn=said.append)

    def ask(*ids):
        out = io.BytesIO()
        for rid in ids:
            p.note_client_line(_call(rid))
        _pump_server(p, io.BytesIO(b"".join(map(_answer, ids))), out)
        return out.getvalue()

    ask(1)
    _sql(db, STOP)
    got = ask(2, 3)
    if mode == "shadow":
        assert got == _answer(2) + _answer(3)                        # shadow never changes an answer
    else:
        assert [json.loads(x)["error"]["code"] for x in got.splitlines()] == [LEDGER_FAILED_CODE] * 2
        assert EMAIL.encode() not in got
    _sql(db, "DROP TRIGGER stop")
    ask(4)
    rows = _rows(db)[-3:]
    assert [n for n, _ in rows] == ["proxy_tool_result", "ledger_gap", "proxy_tool_result"]
    assert rows[1][1]["missed"] >= 2 and p.ledger_failures() == rows[1][1]["missed"]
    assert len(said) == 1 and "ledger" in said[0] and "zebra" not in said[0]


@pytest.mark.parametrize("mode", ["shadow", "enforce"])
@pytest.mark.parametrize("line", [_call(7, sql="SELECT 1"), _call(7, sql="DROP TABLE t"), b'{"id": 7, "method": NaN}\n'],
                         ids=["allowed_sql", "refused_sql", "not_json"])
def test_rows_of_the_client_side_are_counted_too(tmp_path, mode, line):
    db, said = tmp_path / "p.db", []
    sangop.configure(ledger_path=str(db))
    p = Proxy(mode, sql_args=("sql",), sql_max_rows=0, warn=said.append)
    _sql(db, STOP)
    to_server, to_host = io.BytesIO(), io.BytesIO()
    to_server.close = lambda: None
    _pump_client(p, io.BytesIO(line), to_server, threading.Event(), to_host)
    if mode == "shadow":
        assert to_server.getvalue() == line and to_host.getvalue() == b""
    else:                                                            # nothing goes to the server without its row
        assert to_server.getvalue() == b"" and json.loads(to_host.getvalue())["id"] == 7
    assert p.stats["ledger_failed"] >= 1 and p.ledger_failures() == sangop.get_ledger().failed
    assert len(said) == 1 and p.stats["sql_failed"] <= p.stats["sql_checked"]


@pytest.mark.parametrize("mode", ["shadow", "enforce"])
def test_a_tools_list_answer_whose_row_cannot_be_written(tmp_path, mode):
    db = tmp_path / "p.db"
    sangop.configure(ledger_path=str(db))
    p = Proxy(mode, sql_args=("sql",))
    p.note_client_line(b'{"jsonrpc":"2.0","id":5,"method":"tools/list"}\n')
    _sql(db, STOP)
    answer, out = b'{"jsonrpc":"2.0","id":5,"result":{"tools":[{"name":"t","inputSchema":{}}]}}\n', io.BytesIO()
    _pump_server(p, io.BytesIO(answer), out)
    if mode == "shadow":
        assert out.getvalue() == answer
    else:
        assert json.loads(out.getvalue())["error"]["code"] == LEDGER_FAILED_CODE
    assert p.ledger_failures() >= 1


SERVER = """
import json, sqlite3, sys
db, what = sys.argv[1:3]
def sql(text):
    con = sqlite3.connect(db, isolation_level=None)
    con.execute(text)
    con.close()
for line in sys.stdin:
    rid = json.loads(line)["id"]
    if rid == 2 and what != "nothing":
        sql("CREATE TRIGGER stop BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'zebra'); END"
            if what != "index" else "CREATE INDEX h ON events (abs(-9223372036854775807 - 1)) WHERE record LIKE '%giraffe%'")
    if rid == 4 and what == "removed":
        sql("DROP TRIGGER stop")
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "row"}]}}), flush=True)
"""


def _wrap(tmp_path, mode, what):
    """One question after the other, as a host does."""
    db = tmp_path / "w.db"
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT / "src"), env.get("PYTHONPATH")]))
    p = subprocess.Popen(wrap_cli("--mode", mode, "--ledger", str(db), "--", sys.executable, "-c", SERVER, str(db), what),
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=tmp_path)
    try:
        answers = []
        for rid in (1, 2, 3, 4):
            p.stdin.write(_call(rid))
            p.stdin.flush()
            answers.append(json.loads(p.stdout.readline()))
        _, err = p.communicate(timeout=180)
    finally:
        if p.poll() is None:
            p.kill()
    return db, p.returncode, answers, err.decode("utf-8")


@pytest.mark.parametrize("mode", ["shadow", "enforce"])
def test_wrap_ends_with_an_error_and_the_number(tmp_path, mode):
    db, code, answers, err = _wrap(tmp_path, mode, "removed")
    assert [("error" in a) for a in answers] == [False, mode == "enforce", mode == "enforce", False]
    assert code != 0 and "Traceback" not in err and "zebra" not in err
    assert err.count("the audit ledger did not take an event") == 1  # said when it happens, not once per event
    rows = _rows(db)
    missed = next(r["missed"] for n, r in rows if n == "ledger_gap")
    last = [r for n, r in rows if n == "proxy_exit"]
    assert missed >= 2 and len(last) == 1 and last[0]["ledger_failed"] == missed
    assert (last[0]["exit_code"], last[0]["proxy_exit_code"]) == (0, code)


@pytest.mark.parametrize("what", ["stays", "index"])
def test_wrap_with_a_ledger_that_stays_blocked(tmp_path, what):
    db, code, answers, err = _wrap(tmp_path, "enforce", what)
    assert [("error" in a) for a in answers] == [False, True, True, True]
    assert code != 0 and "Traceback" not in err and "did not take" in err
    rep = AuditLedger(str(db), read_only=True)
    try:
        assert rep.verify_report()["status"] == "tampered"
    finally:
        rep.close()


def test_wrap_without_a_failure_ends_as_before(tmp_path):
    db, code, answers, err = _wrap(tmp_path, "enforce", "nothing")
    assert code == 0 and not any("error" in a for a in answers) and "did not take" not in err
    assert [r["ledger_failed"] for n, r in _rows(db) if n == "proxy_exit"] == [0]
