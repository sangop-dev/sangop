"""A keyed ledger that was rewritten without the key must not pass ``verify`` when the key is present.

Someone who can write the ledger file, but does not have the key, can delete rows and rebuild the whole chain with
plain SHA-256. Every hash then fits, so the only sign is that the rows are not keyed although a key is set. These
tests also cover the honest case that looks the same (rows written before the key was set, ``--allow-unkeyed``), an
empty ledger, and files that are not a readable ledger. Synthetic values only; no network.
"""
import json
import sqlite3

import pytest

from sangop.audit import ALG_PLAIN, GENESIS, KEY_ENV, AuditLedger, _hash
from sangop.cli import main as cli_main

KEY = "kJ8" + "x2Qm9Zt4" + "Rv7Lp1Wn6Bc3" + "Hs5Df0Gy" + "Tq"     # synthetic test key, not used anywhere else


@pytest.fixture(autouse=True)
def _no_key_in_the_environment(monkeypatch):
    monkeypatch.delenv(KEY_ENV, raising=False)


def _fill(path, key, n):
    led = AuditLedger(str(path), key=key)
    try:
        for i in range(n):
            led.append("tool_call", {"tool": "t", "n": i})
        return led.anchor()
    finally:
        led.close()


def _rewrite_plain(path, drop=()):
    """What a writer without the key can do: delete rows and rebuild every hash as plain SHA-256."""
    con = sqlite3.connect(str(path))
    for rid in drop:
        con.execute("DELETE FROM events WHERE id = ?", (rid,))
    prev = GENESIS
    for rid, ts, event, record in con.execute("SELECT id, ts_utc, event, record FROM events ORDER BY id").fetchall():
        h = _hash(prev, ts, event, record)
        con.execute("UPDATE events SET prev_hash = ?, hash = ?, alg = ? WHERE id = ?", (prev, h, ALG_PLAIN, rid))
        prev = h
    con.commit()
    con.close()


def _report(path, key=KEY, **kw):
    led = AuditLedger(str(path), key=key, read_only=True)
    try:
        return led.verify_report(**kw)
    finally:
        led.close()


def _cli(capsys, monkeypatch, *args, key=KEY):
    if key is not None:
        monkeypatch.setenv(KEY_ENV, key)
    rc = cli_main(["audit", *args])
    got = capsys.readouterr()
    return rc, got.out, got.err


# ---- a) b) the ledger was rewritten without the key ----------------------------------------------------------------

def test_rewritten_without_the_key_is_not_ok(tmp_path, capsys, monkeypatch):
    db = tmp_path / "l.db"
    _fill(db, KEY, 5)
    _rewrite_plain(db, drop=(3,))
    rep = _report(db)
    assert rep["ok"] is False and rep["mode"] == "unkeyed" and rep["first_bad_id"] == 1
    assert "4 row(s) are not keyed" in rep["message"] and "--allow-unkeyed" in rep["message"]
    led = AuditLedger(str(db), key=KEY, read_only=True)
    try:
        assert led.verify()[0] is False
    finally:
        led.close()
    rc, out, _ = _cli(capsys, monkeypatch, "verify", "--db", str(db))
    assert rc == 3 and not out.startswith("OK") and "--allow-unkeyed" in out
    assert "TAMPERED" not in out                         # it may also be an old ledger: say what is known, no verdict


def test_rewritten_then_the_real_writer_adds_a_keyed_row_is_not_ok(tmp_path, capsys, monkeypatch):
    db = tmp_path / "l.db"
    _fill(db, KEY, 5)
    _rewrite_plain(db, drop=(3,))
    _fill(db, KEY, 1)
    rep = _report(db)
    assert rep["ok"] is False and rep["mode"] == "mixed" and "4 row(s) are not keyed" in rep["message"]
    rc, out, _ = _cli(capsys, monkeypatch, "verify", "--db", str(db))
    assert rc == 3 and out.startswith("NOT VERIFIED (mixed)")


def test_an_anchor_shows_the_rewrite_even_with_allow_unkeyed(tmp_path, capsys, monkeypatch):
    db = tmp_path / "l.db"
    anchor = _fill(db, KEY, 5)
    _rewrite_plain(db, drop=(3,))
    rep = _report(db, anchor=anchor, allow_unkeyed=True)
    assert rep["ok"] is False and "anchor check failed" in rep["message"]
    rc, out, _ = _cli(capsys, monkeypatch, "verify", "--db", str(db), "--anchor", anchor, "--allow-unkeyed")
    assert rc == 3 and out.startswith("TAMPERED")


def test_plain_row_after_keyed_rows_stays_refused_even_with_allow_unkeyed(tmp_path):
    db = tmp_path / "l.db"
    _fill(db, KEY, 2)
    _fill(db, None, 1)
    for allow in (False, True):
        rep = _report(db, allow_unkeyed=allow)
        assert rep["ok"] is False and rep["first_bad_id"] == 3 and "downgrade" in rep["message"]


# ---- c) really older rows, then a key ------------------------------------------------------------------------------

def test_older_unkeyed_rows_need_allow_unkeyed_and_the_message_says_so(tmp_path, capsys, monkeypatch):
    db = tmp_path / "l.db"
    _fill(db, None, 3)
    _fill(db, KEY, 2)
    rep = _report(db)
    assert rep["ok"] is False and rep["mode"] == "mixed" and rep["rows"] == 5
    assert "before the key was set" in rep["message"] and "--allow-unkeyed" in rep["message"]
    rep = _report(db, allow_unkeyed=True)
    assert rep["ok"] is True and rep["mode"] == "mixed" and rep["first_bad_id"] is None
    assert "3 row(s) are not keyed" in rep["message"]    # accepted, but still said
    rc, out, _ = _cli(capsys, monkeypatch, "verify", "--db", str(db))
    assert rc == 3 and "--allow-unkeyed" in out
    rc, out, _ = _cli(capsys, monkeypatch, "verify", "--db", str(db), "--allow-unkeyed")
    assert rc == 0 and out.startswith("OK (mixed)")


# ---- d) e) unchanged cases -----------------------------------------------------------------------------------------

def test_no_key_and_a_plain_ledger_is_as_before(tmp_path, capsys, monkeypatch):
    db = tmp_path / "l.db"
    _fill(db, None, 3)
    rep = _report(db, key=None)
    assert rep["ok"] is True and rep["mode"] == "unkeyed" and "UNKEYED" in rep["message"]
    rc, out, _ = _cli(capsys, monkeypatch, "verify", "--db", str(db), key=None)
    assert rc == 0 and out.startswith("OK (unkeyed)") and "SANGOP_LEDGER_KEY" in out


def test_a_fully_keyed_ledger_is_as_before(tmp_path, capsys, monkeypatch):
    db = tmp_path / "l.db"
    anchor = _fill(db, KEY, 5)
    rep = _report(db)
    assert rep["ok"] is True and rep["mode"] == "keyed" and "compare an anchor" in rep["message"]
    assert _report(db, anchor=anchor)["ok"] is True
    rc, out, _ = _cli(capsys, monkeypatch, "verify", "--db", str(db))
    assert rc == 0 and out.startswith("OK (keyed)")


# ---- f) summary gives the same result ------------------------------------------------------------------------------

@pytest.mark.parametrize("case", ["rewritten", "older_rows"])
def test_summary_gives_the_same_result(tmp_path, capsys, monkeypatch, case):
    db = tmp_path / "l.db"
    if case == "rewritten":
        _fill(db, KEY, 5)
        _rewrite_plain(db, drop=(3,))
    else:
        _fill(db, None, 3)
    _fill(db, KEY, 1)
    rc, out, _ = _cli(capsys, monkeypatch, "summary", "--db", str(db))
    assert rc == 3 and "verify (whole ledger): NOT VERIFIED (mixed)" in out and "--allow-unkeyed" in out
    rc, out, _ = _cli(capsys, monkeypatch, "summary", "--db", str(db), "--json")
    assert rc == 3
    v = json.loads(out)["verify"]
    assert v["ok"] is False and v["mode"] == "mixed" and "--allow-unkeyed" in v["message"]
    rc, out, _ = _cli(capsys, monkeypatch, "summary", "--db", str(db), "--allow-unkeyed")
    assert rc == 0 and "verify (whole ledger): OK (mixed)" in out
    rc, out, _ = _cli(capsys, monkeypatch, "summary", "--db", str(db), "--allow-unkeyed", "--json")
    assert rc == 0 and json.loads(out)["verify"]["ok"] is True


# ---- g) the mode label ---------------------------------------------------------------------------------------------

def test_mode_label_of_a_keyed_ledger_with_its_first_rows_cut(tmp_path, capsys, monkeypatch):
    db = tmp_path / "l.db"
    _fill(db, KEY, 5)
    con = sqlite3.connect(str(db))
    con.execute("DELETE FROM events WHERE id < 3")
    con.commit()
    con.close()
    rep = _report(db)
    assert rep["ok"] is False and rep["mode"] == "keyed" and rep["first_bad_id"] == 3
    rc, out, _ = _cli(capsys, monkeypatch, "verify", "--db", str(db))
    assert rc == 3 and out.startswith("TAMPERED (keyed)")
    assert _report(db, key=None)["mode"] == "keyed"      # also when no key was given to check it


# ---- an empty ledger with a key ------------------------------------------------------------------------------------

def test_empty_ledger_with_a_key(tmp_path, capsys, monkeypatch):
    db = tmp_path / "l.db"
    anchor = _fill(db, KEY, 2)
    con = sqlite3.connect(str(db))
    con.execute("DELETE FROM events")
    con.commit()
    con.close()
    rc, out, _ = _cli(capsys, monkeypatch, "verify", "--db", str(db))
    assert rc == 0
    assert "0 events: a new ledger, or every row was removed; compare an anchor" in out
    assert "UNKEYED" not in out and "no SANGOP_LEDGER_KEY" not in out and "unkeyed" not in out
    rc, out, _ = _cli(capsys, monkeypatch, "summary", "--db", str(db))
    assert rc == 0 and "0 events: a new ledger, or every row was removed" in out
    rc, out, _ = _cli(capsys, monkeypatch, "verify", "--db", str(db), "--anchor", anchor)
    assert rc == 3


# ---- files that are not a readable ledger --------------------------------------------------------------------------

def _broken(tmp_path, kind):
    db = tmp_path / "bad.db"
    if kind == "text":
        db.write_bytes(b"this is not a database\n" * 200)
    elif kind == "empty":
        db.write_bytes(b"")
    elif kind == "other_database":
        con = sqlite3.connect(str(db))
        con.execute("CREATE TABLE notes (x)")
        con.commit()
        con.close()
    elif kind == "damaged":
        _fill(db, None, 400)
        data = bytearray(db.read_bytes())
        data[4096:] = b"\xa5" * (len(data) - 4096)       # the header page stays, every other page is overwritten
        db.write_bytes(bytes(data))
    elif kind == "odd_types":
        _fill(db, None, 3)
        con = sqlite3.connect(str(db))
        con.execute("UPDATE events SET hash = x'ff00', record = x'fffe' WHERE id = 2")
        con.commit()
        con.close()
    return db


@pytest.mark.parametrize("kind", ["text", "empty", "other_database", "damaged"])
@pytest.mark.parametrize("action", ["verify", "summary", "export", "tail"])
def test_a_file_that_is_not_a_readable_ledger_gives_one_line(tmp_path, capsys, monkeypatch, kind, action):
    db = _broken(tmp_path, kind)
    before = db.read_bytes()
    rc, out, err = _cli(capsys, monkeypatch, action, "--db", str(db), key=None)
    assert rc not in (0, None)
    lines = err.strip().splitlines()
    assert len(lines) == 1 and lines[0].startswith("cannot read the ledger"), err
    assert "OK" not in out and "Traceback" not in out + err
    assert db.read_bytes() == before                     # looking at a file never changes it


@pytest.mark.parametrize("action", ["verify", "summary"])
def test_a_row_with_the_wrong_column_type_is_never_ok(tmp_path, capsys, monkeypatch, action):
    db = _broken(tmp_path, "odd_types")
    rc, out, err = _cli(capsys, monkeypatch, action, "--db", str(db), key=None)
    assert rc not in (0, None) and "OK (" not in out and "Traceback" not in out + err


def test_verify_and_tail_do_not_change_the_ledger_file(tmp_path, capsys, monkeypatch):
    db = tmp_path / "l.db"
    _fill(db, KEY, 3)
    before = db.read_bytes()
    assert _cli(capsys, monkeypatch, "verify", "--db", str(db))[0] == 0
    assert _cli(capsys, monkeypatch, "tail", "--db", str(db))[0] == 0
    assert db.read_bytes() == before and sorted(p.name for p in tmp_path.glob("l.db*")) == ["l.db"]


def test_a_short_key_gives_one_line_and_no_ok(tmp_path, capsys, monkeypatch):
    db = tmp_path / "l.db"
    _fill(db, None, 1)
    rc, out, err = _cli(capsys, monkeypatch, "verify", "--db", str(db), key="short")
    assert rc == 1 and out == "" and "at least 16 characters" in err
