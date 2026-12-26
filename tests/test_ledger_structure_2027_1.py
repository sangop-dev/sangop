"""Two ways to hide rows of a ledger from someone who checks it with the key AND the anchor.

1. The hash covers ``prev|ts|event|record`` as one text. A record that holds ``|`` (SQL has ``||``) let someone without
   the key move the border between ``event`` and ``record``: the hash stayed right and the row was no longer counted as
   a blocked call.
2. The ledger is an SQLite file. A trigger, a view called ``events`` or a generated column made the real writer (with
   the key) drop rows without an error, so there was never a row to miss. An index on an expression made only the rows
   of blocked calls fail.

The writer now refuses such a file and ``verify`` / ``summary`` call it TAMPERED. Synthetic values only; no network.
"""
import io
import json
import multiprocessing
import os
import sqlite3
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from conftest import wrap_cli

import sangop
from sangop.audit import ALG_KEYED, ALG_PLAIN, GENESIS, KEY_ENV, AuditLedger, LedgerError, _hash, _trigger_table
from sangop.cli import main as cli_main
from sangop.proxy import LEDGER_FAILED_CODE, UNREADABLE_CODE, Proxy, _pump_server

ROOT = Path(__file__).resolve().parent.parent
KEY = "Wd4" + "n7Kq2Xs9" + "Lb5Vt8Zc1Mf6" + "Rj3Hy0Pg" + "Ua"     # synthetic test key, not used anywhere else
BLOCKED_SQL = "SELECT first_name || last_name FROM customers"

OLD_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc    TEXT NOT NULL,
    event     TEXT NOT NULL,
    record    TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
);
"""


@pytest.fixture(autouse=True)
def _no_key_in_the_environment(monkeypatch):
    monkeypatch.delenv(KEY_ENV, raising=False)


def _blocked(n=0):
    return {"tool": "run_query", "n": n, "outcome": "blocked", "sql": {
        "allowed": False, "mode": "enforce", "reason_code": "SQL_LIMIT_REQUIRED", "text": BLOCKED_SQL}}


def _fill(path, key):
    """Three rows; the second one is a blocked call. Returns the anchor."""
    led = AuditLedger(str(path), key=key)
    try:
        led.append("tool_call", {"tool": "run_query", "outcome": "ok"})
        led.append("tool_call", _blocked())
        led.append("tool_call", {"tool": "run_query", "outcome": "ok"})
        return led.anchor()
    finally:
        led.close()


def _sql(path, *statements):
    con = sqlite3.connect(str(path), isolation_level=None)
    try:
        for s in statements:
            con.execute(*s) if isinstance(s, tuple) else con.execute(s)
    finally:
        con.close()


def _row(path, rid):
    con = sqlite3.connect(str(path))
    try:
        return con.execute("SELECT ts_utc, event, record FROM events WHERE id = ?", (rid,)).fetchone()
    finally:
        con.close()


def _report(path, key, **kw):
    led = AuditLedger(str(path), key=key, read_only=True)
    try:
        return led.verify_report(**kw)
    finally:
        led.close()


def _cli(capsys, monkeypatch, *args, key=None):
    if key is not None:
        monkeypatch.setenv(KEY_ENV, key)
    rc = cli_main(["audit", *args])
    got = capsys.readouterr()
    return rc, got.out, got.err


def _is_tampered(path, key, anchor, capsys, monkeypatch):
    rep = _report(path, key, anchor=anchor)
    assert rep["ok"] is False and rep["status"] == "tampered", rep
    assert "run_query" not in rep["message"] and "customers" not in rep["message"]     # no value of a record
    for action in ("verify", "summary"):
        rc, out, err = _cli(capsys, monkeypatch, action, "--db", str(path), "--anchor", anchor, key=key)
        assert rc == 3 and "TAMPERED" in out and "Traceback" not in out + err, out + err
    for action in ("export", "tail"):                       # a broken row is shown or named in one line, no traceback
        rc, out, err = _cli(capsys, monkeypatch, action, "--db", str(path), key=key)
        assert "Traceback" not in out + err and (rc == 0 or len(err.strip().splitlines()) == 1)
    return rep


# ---- 1. the border between the columns -----------------------------------------------------------------------------

def _move_event_border(path, rid):
    ts, event, record = _row(path, rid)
    k = record.index("|")
    _sql(path, ("UPDATE events SET event = ?, record = ? WHERE id = ?",
                (event + "|" + record[:k], record[k + 1:], rid)))


def _move_ts_border(path, rid):
    """The same with ``ts_utc``: the time takes the event name, the event takes the start of the record."""
    ts, event, record = _row(path, rid)
    k = record.index("|")
    _sql(path, ("UPDATE events SET ts_utc = ?, event = ?, record = ? WHERE id = ?",
                (ts + "|" + event, record[:k], record[k + 1:], rid)))


def _move_all_into_ts(path, rid):
    ts, event, record = _row(path, rid)
    a = record.index("|")
    b = record.index("|", a + 1)
    _sql(path, ("UPDATE events SET ts_utc = ?, event = ?, record = ? WHERE id = ?",
                (ts + "|" + event + "|" + record[:a], record[a + 1:b] or "tool_call", record[b + 1:], rid)))


@pytest.mark.parametrize("key", [KEY, None], ids=["keyed", "unkeyed"])
@pytest.mark.parametrize("move", [_move_event_border, _move_ts_border])
def test_a_moved_border_is_tampered(tmp_path, capsys, monkeypatch, key, move):
    db = tmp_path / "l.db"
    anchor = _fill(db, key)
    assert _report(db, key, anchor=anchor)["ok"] is True
    move(db, 2)
    ts, event, record = _row(db, 2)                         # the attack is real: the hash still fits
    con = sqlite3.connect(str(db))
    prev, h = con.execute("SELECT prev_hash, hash FROM events WHERE id = 2").fetchone()
    con.close()
    assert _hash(prev, ts, event, record, key.encode() if key else None) == h
    assert _is_tampered(db, key, anchor, capsys, monkeypatch)["first_bad_id"] == 2


def test_a_border_moved_into_the_time_is_tampered(tmp_path, capsys, monkeypatch):
    db = tmp_path / "l.db"
    anchor = _fill(db, KEY)
    _move_all_into_ts(db, 2)
    _is_tampered(db, KEY, anchor, capsys, monkeypatch)


def _forge(path, key, rid=2, **columns):
    """Change columns of a row and write every hash from there on again: what someone WITH the key could do, so that
    only the form of the row can give it away."""
    con = sqlite3.connect(str(path), isolation_level=None)
    for name, value in columns.items():
        con.execute(f"UPDATE events SET {name} = ? WHERE id = ?", (value, rid))  # nosec B608 # fixed names
    prev = GENESIS
    for i, ts, event, record in con.execute("SELECT id, ts_utc, event, record FROM events ORDER BY id").fetchall():
        def text(v):
            return v.decode("utf-8", "replace") if isinstance(v, bytes) else v
        h = _hash(prev, text(ts), text(event), text(record), key.encode() if key else None)
        con.execute("UPDATE events SET prev_hash = ?, hash = ? WHERE id = ?", (prev, h, i))
        prev = h
    last = con.execute("SELECT id, hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
    con.close()
    return f"{last[0]}:{last[1]}"


@pytest.mark.parametrize("key", [KEY, None], ids=["keyed", "unkeyed"])
@pytest.mark.parametrize("columns", [
    {"record": "[]"}, {"record": "7"}, {"record": '"text"'}, {"record": "null"}, {"record": "not json"},
    {"record": ""}, {"record": '{"a":1} '  "x"}, {"record": b'{"a":1}'}, {"record": b"\xff\xfe"},
    {"event": ""}, {"event": "tool|call"}, {"event": b"tool_call"}, {"event": b"\xff"},
    {"ts_utc": ""}, {"ts_utc": "2026-12-23"}, {"ts_utc": "2026-12-23T10:00:00+00:00"},
    {"ts_utc": "2026-12-23T10:00:00.000000Z"}, {"ts_utc": "2026-12-23T10:00:00.000000+05:30"},
    {"ts_utc": "2026-13-45T10:00:00.000000+00:00"}, {"ts_utc": " 2026-12-23T10:00:00.000000+00:00"},
    {"ts_utc": "2026-12-23T10:00:00.000000+00:00\n"}, {"ts_utc": b"2026-12-23T10:00:00.000000+00:00"},
    {"ts_utc": "\u0968026-12-23T10:00:00.000000+00:00"},
], ids=lambda c: "-".join(f"{k}={v!r}" for k, v in c.items())[:60])
def test_a_row_in_another_form_is_tampered_even_when_every_hash_fits(tmp_path, capsys, monkeypatch, key, columns):
    db = tmp_path / "l.db"
    _fill(db, key)
    anchor = _forge(db, key, **columns)
    assert _is_tampered(db, key, anchor, capsys, monkeypatch)["first_bad_id"] == 2


@pytest.mark.parametrize("column", ["prev_hash", "hash", "alg"])
def test_a_blob_in_another_column_is_tampered(tmp_path, capsys, monkeypatch, column):
    db = tmp_path / "l.db"
    anchor = _fill(db, KEY)
    _sql(db, f"UPDATE events SET {column} = CAST({column} AS BLOB) WHERE id = 2")  # nosec B608 # fixed names
    _is_tampered(db, KEY, anchor, capsys, monkeypatch)


def test_ids_below_one_are_tampered(tmp_path, capsys, monkeypatch):
    """``export`` and ``summary`` read ids from 1 up; rows moved below that were checked but never shown."""
    db = tmp_path / "l.db"
    anchor = _fill(db, KEY)
    _sql(db, "UPDATE events SET id = id - 2 WHERE id < 3")
    _is_tampered(db, KEY, anchor, capsys, monkeypatch)
    led = AuditLedger(str(db), key=KEY, read_only=True)
    try:
        assert [r["id"] for r in led.rows()] == [-1, 0, 3]           # nothing is left out of an export
        assert led.summary()["sql_blocked"] == {"SQL_LIMIT_REQUIRED": 1}
    finally:
        led.close()


@pytest.mark.parametrize("event", ["", "a|b", "|", None, 7, b"tool_call", ["x"]])
def test_append_refuses_an_event_name_that_verify_could_not_read(tmp_path, event):
    led = AuditLedger(str(tmp_path / "l.db"))
    try:
        led.append("tool_call", {"n": 1})
        with pytest.raises(ValueError):
            led.append(event, {"n": 2})
        led.append("tool_call", {"n": 3})                            # the ledger goes on
        assert led.verify() == (True, 2, None)
    finally:
        led.close()


@pytest.mark.parametrize("record", [[1], "text", 7, None])
def test_append_refuses_a_record_that_is_not_an_object(tmp_path, record):
    led = AuditLedger(str(tmp_path / "l.db"))
    try:
        with pytest.raises(ValueError):
            led.append("tool_call", record)
        assert led.verify()[:2] == (True, 0)
    finally:
        led.close()


def test_every_event_name_of_sangop_is_accepted(tmp_path):
    import re
    names = set()
    for f in (ROOT / "src" / "sangop").glob("*.py"):
        names |= set(re.findall(r'(?:_log|append|\blog)\(\s*"([^"]+)"', f.read_text(encoding="utf-8")))
    names |= {"media_blocked", "media_unscanned"}
    assert {"tool_call", "detokenize", "selftest", "proxy_start", "proxy_sql_check", "vault_full"} <= names
    led = AuditLedger(str(tmp_path / "l.db"))
    try:
        for name in sorted(names):
            led.append(name, {"sql": "a || b"})
        assert led.verify()[:2] == (True, len(names))
    finally:
        led.close()


# ---- ledgers of earlier releases ------------------------------------------------------------------------------------

def _old_ledger(path, n=3):
    """A ledger as releases before 0.1.4 wrote it: no ``alg`` column, plain SHA-256."""
    con = sqlite3.connect(str(path))
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(OLD_SCHEMA)
    prev = GENESIS
    for i in range(n):
        ts = (datetime(2026, 10, 23, tzinfo=timezone.utc) + timedelta(minutes=i)).isoformat(timespec="microseconds")
        body = json.dumps(_blocked(i), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        h = _hash(prev, ts, "tool_call", body)
        con.execute("INSERT INTO events (ts_utc, event, record, prev_hash, hash) VALUES (?,?,?,?,?)",
                    (ts, "tool_call", body, prev, h))
        prev = h
    con.commit()
    con.close()


def test_a_clean_old_ledger_stays_ok_and_can_be_continued(tmp_path):
    db = tmp_path / "l.db"
    _old_ledger(db)
    assert _report(db, None)["ok"] is True                           # read-only, still without the column
    led = AuditLedger(str(db), key=KEY)                              # the writer adds the column, as before
    led.append("tool_call", _blocked(3))
    led.close()
    rep = _report(db, KEY, allow_unkeyed=True)
    assert rep["ok"] is True and rep["mode"] == "mixed" and rep["rows"] == 4
    led = AuditLedger(str(db), key=KEY)                              # opened again after the ALTER
    led.append("tool_call", _blocked(4))
    assert led.summary(allow_unkeyed=True)["sql_blocked"] == {"SQL_LIMIT_REQUIRED": 5}
    led.close()


# ---- 2. the structure of the file ------------------------------------------------------------------------------------

_COLUMNS = "ts_utc, event, record, prev_hash, hash, alg"
_IS_BLOCKED = "NEW.record LIKE '%\"blocked\"%'"


def _before_insert(db):
    _sql(db, f"CREATE TRIGGER t BEFORE INSERT ON events WHEN {_IS_BLOCKED} BEGIN SELECT RAISE(IGNORE); END")


def _after_insert(db):
    _sql(db, f"CREATE TRIGGER t AFTER INSERT ON events WHEN {_IS_BLOCKED} BEGIN DELETE FROM events WHERE id = NEW.id; END")


def _view(db):
    _sql(db, "ALTER TABLE events RENAME TO kept", "CREATE VIEW events AS SELECT * FROM kept",
         f"CREATE TRIGGER t INSTEAD OF INSERT ON events WHEN NOT {_IS_BLOCKED} BEGIN INSERT INTO kept ({_COLUMNS}) "
         "VALUES (NEW.ts_utc, NEW.event, NEW.record, NEW.prev_hash, NEW.hash, coalesce(NEW.alg, 'sha256')); END")


def _generated_column(db):
    _sql(db, "ALTER TABLE events RENAME TO kept",
         "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_utc TEXT NOT NULL, event TEXT NOT NULL, "
         "record TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL, alg TEXT NOT NULL DEFAULT 'sha256', "
         "seen INTEGER GENERATED ALWAYS AS (CASE WHEN record LIKE '%\"blocked\"%' THEN NULL ELSE 1 END) STORED "
         "NOT NULL ON CONFLICT IGNORE)",
         f"INSERT INTO events (id, {_COLUMNS}) SELECT id, {_COLUMNS} FROM kept WHERE record NOT LIKE '%\"blocked\"%'",
         "DROP TABLE kept")


HIDING = {"before_insert": _before_insert, "after_insert": _after_insert, "view": _view,
          "generated_column": _generated_column}


def _unique_index(db):
    _sql(db, "CREATE UNIQUE INDEX u ON events (hash)")


def _extra_column(db):
    _sql(db, "ALTER TABLE events ADD COLUMN note TEXT")


def _conflict_clause(db):
    _sql(db, "ALTER TABLE events RENAME TO kept",
         "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_utc TEXT NOT NULL, event TEXT NOT NULL, "
         "record TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL UNIQUE ON CONFLICT REPLACE, "
         "alg TEXT NOT NULL DEFAULT 'sha256')",
         f"INSERT INTO events (id, {_COLUMNS}) SELECT id, {_COLUMNS} FROM kept", "DROP TABLE kept")


def _check_constraint(db):
    _sql(db, "ALTER TABLE events RENAME TO kept",
         "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_utc TEXT NOT NULL, event TEXT NOT NULL, "
         "record TEXT NOT NULL CHECK (length(record) > 0), prev_hash TEXT NOT NULL, hash TEXT NOT NULL, "
         "alg TEXT NOT NULL DEFAULT 'sha256')",
         f"INSERT INTO events (id, {_COLUMNS}) SELECT id, {_COLUMNS} FROM kept", "DROP TABLE kept")


def _update_trigger(db):
    _sql(db, "CREATE TRIGGER t AFTER DELETE ON events BEGIN SELECT 1; END")


def _odd_spelling(db):
    _sql(db, "CREATE TABLE other (x)",
         f"CREATE TRIGGER t /* ON other */ BEFORE INSERT ON main . \"eVents\" WHEN {_IS_BLOCKED} "
         "BEGIN SELECT RAISE(IGNORE); END")


def _plain_index(db):
    _sql(db, "CREATE INDEX by_time ON events (ts_utc)")


def _index_with_analyze(db):
    _sql(db, "CREATE INDEX by_event ON events (event, ts_utc)", "ANALYZE")


# an index on an expression that cannot be computed for some rows: SQLite refuses these INSERTs and takes the others
_FAILS_WHEN = "CREATE INDEX h ON events ((CASE WHEN {} THEN abs(-9223372036854775807 - 1) ELSE 0 END))"


def _failing_index(db):
    _sql(db, _FAILS_WHEN.format("instr(record, '\"allowed\":false')"))


def _failing_json_index(db):
    _sql(db, _FAILS_WHEN.format("json_extract(record, '$.outcome') = 'blocked'"))


def _failing_partial_index(db):
    _sql(db, "CREATE INDEX h ON events (abs(-9223372036854775807 - 1)) WHERE record LIKE '%\"blocked\"%'")


OTHER = {"plain_index": _plain_index, "index_with_analyze": _index_with_analyze, "failing_index": _failing_index,
         "failing_json_index": _failing_json_index, "failing_partial_index": _failing_partial_index,
         "unique_index": _unique_index, "extra_column": _extra_column, "conflict_clause": _conflict_clause,
         "check_constraint": _check_constraint, "delete_trigger": _update_trigger,
         "trigger_in_an_odd_spelling": _odd_spelling}
ALL = {**HIDING, **OTHER}


@pytest.mark.parametrize("key", [KEY, None], ids=["keyed", "unkeyed"])
@pytest.mark.parametrize("name", sorted(ALL))
def test_the_writer_does_not_open_such_a_file_and_verify_says_tampered(tmp_path, capsys, monkeypatch, name, key):
    db = tmp_path / "l.db"
    led = AuditLedger(str(db), key=key)
    led.append("tool_call", {"tool": "run_query", "outcome": "ok"})
    anchor = led.anchor()
    led.close()
    ALL[name](db)
    with pytest.raises(LedgerError, match="structure"):
        AuditLedger(str(db), key=key)
    rep = _is_tampered(db, key, anchor, capsys, monkeypatch)
    assert "structure of the ledger file is not Sangop's" in rep["message"]


@pytest.mark.parametrize("name", sorted(ALL))
def test_a_running_writer_refuses_once_the_file_is_changed(tmp_path, capsys, monkeypatch, name):
    db = tmp_path / "l.db"
    led = AuditLedger(str(db), key=KEY)
    try:
        led.append("tool_call", {"tool": "run_query", "outcome": "ok"})
        anchor = led.anchor()
        ALL[name](db)
        for record in (_blocked(), {"tool": "run_query", "outcome": "ok"}):
            with pytest.raises(sqlite3.Error) as e:
                led.append("tool_call", record)
            assert "customers" not in str(e.value) and "run_query" not in str(e.value)
        assert not led._conn.in_transaction                          # no lock is left behind
        assert led.verify_report(anchor=anchor)["status"] == "tampered"
    finally:
        led.close()
    _is_tampered(db, KEY, anchor, capsys, monkeypatch)


@pytest.mark.parametrize("name", sorted(HIDING))
def test_reading_the_row_back_stops_it_as_well(tmp_path, monkeypatch, name):
    """The second layer on its own: the check of the structure is switched off here."""
    db = tmp_path / "l.db"
    led = AuditLedger(str(db), key=KEY)
    try:
        led.append("tool_call", {"tool": "run_query", "outcome": "ok"})
        HIDING[name](db)
        monkeypatch.setattr("sangop.audit._structure_problem", lambda con: None)
        with pytest.raises(sqlite3.Error):
            led.append("tool_call", _blocked())
        assert not led._conn.in_transaction
    finally:
        led.close()


def test_a_changed_value_is_noticed_when_the_row_is_read_back(tmp_path, monkeypatch):
    db = tmp_path / "l.db"
    led = AuditLedger(str(db), key=KEY)
    try:
        _sql(db, "CREATE TRIGGER t AFTER INSERT ON events BEGIN "
                 "UPDATE events SET record = '{}' WHERE id = NEW.id; END")
        monkeypatch.setattr("sangop.audit._structure_problem", lambda con: None)
        with pytest.raises(LedgerError):
            led.append("tool_call", _blocked())
        assert led._conn.execute("SELECT count(*) FROM events").fetchone() == (0,)
    finally:
        led.close()


def test_the_guard_gives_no_result_when_the_row_cannot_be_written(tmp_path):
    db = tmp_path / "g.db"
    sangop.configure(ledger_path=str(db), ledger_key=KEY)
    ran = []

    @sangop.guard(purpose="t", sql_param="query")
    def run(query):
        ran.append(query)
        return [{"id": 1}]

    run("SELECT id FROM t LIMIT 1")
    _before_insert(db)
    with pytest.raises(LedgerError):
        run(BLOCKED_SQL)
    assert len(ran) == 1                                             # the blocked query did not run
    with pytest.raises(LedgerError):
        run("SELECT id FROM t LIMIT 1")


@pytest.mark.parametrize("column,value", [("tbl_name", "other"), ("type", "index"), ("name", "other"), ("type", "")])
def test_a_trigger_entry_edited_to_look_like_something_else(tmp_path, capsys, monkeypatch, column, value):
    """The other columns of sqlite_master can be edited. SQLite 3.49 then refuses the whole file; whatever a version
    does, nothing is written and nothing is called OK."""
    db = tmp_path / "l.db"
    _fill(db, KEY)
    _sql(db, "CREATE TABLE other (x)")
    _before_insert(db)
    con = sqlite3.connect(str(db), isolation_level=None)
    con.execute("PRAGMA writable_schema = ON")
    con.execute(f"UPDATE sqlite_master SET {column} = ? WHERE name = 't'", (value,))  # nosec B608 # fixed names
    con.execute(f"PRAGMA schema_version = {con.execute('PRAGMA schema_version').fetchone()[0] + 1}")
    con.close()
    with pytest.raises(sqlite3.Error):
        AuditLedger(str(db), key=KEY)
    for action in ("verify", "summary"):
        rc, out, err = _cli(capsys, monkeypatch, action, "--db", str(db), key=KEY)
        assert rc != 0 and "OK (" not in out and "Traceback" not in out + err


@pytest.mark.parametrize("sql,table", [
    ("CREATE TRIGGER t AFTER INSERT ON events BEGIN SELECT 1; END", "events"),
    ("create temp trigger if not exists [on] after update of record on\t[Events] begin select 1; end", "events"),
    ("CREATE TRIGGER main.t DELETE ON `events` BEGIN SELECT 1; END", "events"),
    ("CREATE/**/TRIGGER t INSERT ON--x\n'events' BEGIN SELECT 1; END", "events"),
    ("CREATE TRIGGER \"a\"\" ON events\" AFTER INSERT ON notes BEGIN DELETE FROM events; END", "notes"),
    ("CREATE TRIGGER t AFTER INSERT ON my_events BEGIN SELECT 1; END", "my_events"),
    ("CREATE TRIGGER t AFTER INSERT", "events"),                     # cannot be read: counts as ours
    ("CREATE TABLE events (trigger_name TEXT)", None),
    ("CREATE INDEX trigger_on ON events (event)", None),
])
def test_which_table_a_trigger_text_is_on(sql, table):
    assert _trigger_table(sql) == table


@pytest.mark.parametrize("name", ["failing_index", "failing_json_index", "failing_partial_index"])
def test_the_index_attack_is_real(tmp_path, monkeypatch, name):
    """Without the check of the structure SQLite refuses the blocked call's row and takes the rows around it. The count
    of the missing row is then written before the next row that goes in."""
    db = tmp_path / "l.db"
    led = AuditLedger(str(db), key=KEY)
    try:
        led.append("tool_call", {"tool": "run_query", "outcome": "ok"})
        ALL[name](db)
        monkeypatch.setattr("sangop.audit._structure_problem", lambda con: None)
        with pytest.raises(sqlite3.Error):
            led.append("tool_call", _blocked())
        led.append("tool_call", {"tool": "run_query", "outcome": "ok"})
        assert [r["event"] for r in led.rows()] == ["tool_call", "ledger_gap", "tool_call"]
    finally:
        led.close()


def test_the_message_says_what_to_do_about_your_own_index(tmp_path):
    db = tmp_path / "l.db"
    anchor = _fill(db, KEY)
    _plain_index(db)
    with pytest.raises(LedgerError, match="DROP INDEX"):
        AuditLedger(str(db), key=KEY)
    assert "DROP INDEX" in _report(db, KEY)["message"]
    _sql(db, "DROP INDEX by_time")                                   # and then everything is as before
    assert _report(db, KEY, anchor=anchor)["ok"] is True
    _fill(db, KEY)


# ---- what must stay as it was --------------------------------------------------------------------------------------

@pytest.mark.parametrize("statements", [
    ("ANALYZE",),
    ("CREATE TABLE notes (x UNIQUE)", "CREATE TABLE log (x)",
     "CREATE TRIGGER events AFTER INSERT ON notes BEGIN INSERT INTO log VALUES ('ON events'); END"),
    ("CREATE VIEW blocked AS SELECT * FROM events WHERE record LIKE '%blocked%'",),
    ("CREATE TABLE copies (record TEXT)", "CREATE INDEX events_copy ON copies (record)"),
    ("CREATE TABLE my_events (id INTEGER PRIMARY KEY, a TEXT GENERATED ALWAYS AS ('x') STORED)",),
], ids=["analyze", "trigger_elsewhere", "view_on_top", "index_elsewhere", "another_table"])
def test_other_tables_and_their_indexes_are_fine(tmp_path, statements):
    db = tmp_path / "l.db"
    led = AuditLedger(str(db), key=KEY)
    try:
        led.append("tool_call", _blocked(1))
        _sql(db, *statements)
        led.append("tool_call", _blocked(2))
    finally:
        led.close()
    _fill(db, KEY)
    rep = _report(db, KEY)
    assert rep["ok"] is True and rep["rows"] == 5


def _write_many(path, key, n):
    led = AuditLedger(path, key=key)
    for i in range(n):
        led.append("tool_call", {"pid": os.getpid(), "i": i, "sql": "a || b"})
    led.close()


@pytest.mark.parametrize("old", [False, True], ids=["new_file", "old_ledger"])
def test_several_processes_at_once(tmp_path, old):
    db = tmp_path / "l.db"
    if old:
        _old_ledger(db)                                              # they also race to add the missing column
    ctx = multiprocessing.get_context("spawn")
    procs = [ctx.Process(target=_write_many, args=(str(db), None, 40)) for _ in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(180)
    assert [p.exitcode for p in procs] == [0, 0, 0, 0]
    rep = _report(db, None)
    assert rep["ok"] is True and rep["rows"] == 160 + (3 if old else 0)


def test_threads_that_open_the_same_new_file(tmp_path):
    db, errors = str(tmp_path / "l.db"), []

    def work():
        try:
            _write_many(db, KEY, 20)
        except Exception as e:  # noqa: BLE001 - reported below
            errors.append(e)

    threads = [threading.Thread(target=work) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors and _report(db, KEY)["rows"] == 120 and _report(db, KEY)["ok"] is True


def test_verify_writes_nothing_next_to_the_file(tmp_path):
    db = tmp_path / "l.db"
    _fill(db, KEY)
    before = db.read_bytes()
    assert _report(db, KEY)["ok"] is True
    assert db.read_bytes() == before and [p.name for p in tmp_path.glob("l.db*")] == ["l.db"]


# ---- sangop wrap -----------------------------------------------------------------------------------------------------

def _env(**extra):
    env = dict(os.environ, PYTHONIOENCODING="utf-8", **extra)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT / "src"), env.get("PYTHONPATH")]))
    return env


@pytest.mark.parametrize("name", sorted(HIDING))
def test_wrap_does_not_start_the_server_with_such_a_ledger(tmp_path, name):
    db, started = tmp_path / "p.db", tmp_path / "started.txt"
    AuditLedger(str(db)).close()
    HIDING[name](db)
    done = subprocess.run(wrap_cli("--mode", "enforce", "--ledger", str(db), "--", sys.executable, "-c",
                                   f"open({str(started)!r}, 'w').close()"),
                          input=b"", capture_output=True, env=_env(), cwd=tmp_path, timeout=180)
    err = done.stderr.decode("utf-8")
    assert done.returncode not in (0, None) and "Traceback" not in err and "structure" in err
    assert len(err.strip().splitlines()) == 1 and not started.exists()


def _request(rid, method="tools/call", **params):
    return json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}).encode() + b"\n"


ANSWERS = {
    "tool_result": b'{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"row 1"}]}}\n',
    "not_json": b'{"jsonrpc":"2.0","id":%d,"result":{"x":NaN}}\n',
    "error": b'{"jsonrpc":"2.0","id":%d,"error":{"code":1,"message":"row 1"}}\n',
}


@pytest.mark.parametrize("answer", sorted(ANSWERS))
def test_the_host_gets_an_error_and_never_waits_when_the_ledger_is_changed_while_running(tmp_path, answer):
    db = tmp_path / "p.db"
    sangop.configure(ledger_path=str(db))
    _before_insert(db)
    p = Proxy("enforce")
    lines = b""
    for rid in (1, 2, 3):                                            # the pump goes on after the first failure
        p.note_client_line(_request(rid, name="lookup", arguments={}))
        lines += ANSWERS[answer] % rid
    _sql(db, "DROP TRIGGER t", "CREATE TRIGGER t BEFORE INSERT ON events BEGIN SELECT RAISE(IGNORE); END")
    out = io.BytesIO()
    _pump_server(p, io.BytesIO(lines), out)
    replies = [json.loads(x) for x in out.getvalue().splitlines()]
    assert [r["id"] for r in replies] == [1, 2, 3]
    code = UNREADABLE_CODE if answer == "not_json" else LEDGER_FAILED_CODE
    assert all(r["error"]["code"] == code and "result" not in r for r in replies)
    assert b"row 1" not in out.getvalue() and not p._pending


def test_a_too_long_answer_is_an_error_too(tmp_path, monkeypatch):
    db = tmp_path / "p.db"
    sangop.configure(ledger_path=str(db))
    _before_insert(db)
    _sql(db, "DROP TRIGGER t", "CREATE TRIGGER t BEFORE INSERT ON events BEGIN SELECT RAISE(IGNORE); END")
    monkeypatch.setattr("sangop.proxy.MAX_LINE", 200)
    p = Proxy("enforce")
    for rid in (1, 2):
        p.note_client_line(_request(rid, name="lookup", arguments={}))
    lines = b"".join(b'{"jsonrpc":"2.0","id":%d,"result":{"x":"%s"}}\n' % (rid, b"y" * 400) for rid in (1, 2))
    out = io.BytesIO()
    _pump_server(p, io.BytesIO(lines), out)
    assert [json.loads(x)["id"] for x in out.getvalue().splitlines()] == [1, 2] and b"yyy" not in out.getvalue()


def test_a_sql_call_is_refused_with_an_answer_when_the_ledger_is_changed_while_running(tmp_path):
    db = tmp_path / "p.db"
    sangop.configure(ledger_path=str(db))
    p = Proxy("enforce", sql_args=("sql",), sql_dialect="sqlite")
    good = _request(1, name="run_sql", arguments={"sql": "SELECT id FROM t LIMIT 1"})
    assert p.client_line(good)[1] is None
    _before_insert(db)
    for rid, sql in ((2, "SELECT id FROM t LIMIT 1"), (3, "DROP TABLE t")):
        forward, reply = p.client_line(_request(rid, name="run_sql", arguments={"sql": sql}))
        assert forward is None and json.loads(reply)["id"] == rid
        assert json.loads(reply)["result"]["isError"] is True


def test_wrap_ends_normally_when_the_ledger_is_changed_while_running(tmp_path):
    """The real command: the call is answered, the exit is not a traceback, and the exit code is not 0."""
    db = tmp_path / "p.db"
    server = ("import json, sqlite3, sys\n"
              "for line in sys.stdin:\n"
              "    m = json.loads(line)\n"
              f"    con = sqlite3.connect({str(db)!r})\n"
              "    con.execute('CREATE TRIGGER IF NOT EXISTS t BEFORE INSERT ON events BEGIN SELECT RAISE(IGNORE); END')\n"
              "    con.commit(); con.close()\n"
              "    r = {'content': [{'type': 'text', 'text': 'row 1'}]}\n"
              "    print(json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'result': r}), flush=True)\n")
    done = subprocess.run(wrap_cli("--mode", "enforce", "--ledger", str(db), "--", sys.executable, "-c", server),
                          input=_request(1, name="x") + _request(2, name="x"), capture_output=True, env=_env(),
                          cwd=tmp_path, timeout=180)
    err = done.stderr.decode("utf-8")
    replies = [json.loads(x) for x in done.stdout.splitlines()]
    assert [r["id"] for r in replies] == [1, 2] and all("error" in r for r in replies)
    assert "Traceback" not in err and "audit ledger" in err and done.returncode != 0


# ---- the constants the tests above rely on ---------------------------------------------------------------------------

def test_the_hash_has_not_changed(tmp_path):
    """Ledgers of earlier releases must keep their hashes: same input text, same two algorithms."""
    import hashlib
    import hmac
    data = b"p|t|e|r"
    assert _hash("p", "t", "e", "r") == hashlib.sha256(data).hexdigest()
    assert _hash("p", "t", "e", "r", b"k" * 16) == hmac.new(b"k" * 16, data, hashlib.sha256).hexdigest()
    assert (ALG_PLAIN, ALG_KEYED) == ("sha256", "hmac-sha256")
