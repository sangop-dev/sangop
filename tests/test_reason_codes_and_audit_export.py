"""Block reason codes and the read-only ledger tools.

* Every place the SQL guard blocks carries a stable code (SqlVerdict.code); SangopBlocked messages start with
  "[CODE] " and keep the old text after it; the ledger stores the code as ``reason_code`` (enforce and shadow).
* ``sangop audit export`` writes every row as one JSON object per line; ``sangop audit summary`` counts them. Both
  open the ledger read-only: the file is not changed and no side file is created.
Synthetic values only (built at run time in conftest.py).
"""
import ast
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import sangop
from sangop import SangopBlocked, SqlPolicy
from sangop import audit as audit_mod
from sangop.audit import GENESIS, AuditLedger, _canonical, _hash, parse_utc
from sangop.cli import main as cli_main
from sangop.sqlguard import REASON_CODES, check_sql

from conftest import EMAIL

SRC = Path(sangop.__file__).resolve().parent
F = frozenset

# one case for every block branch of check_sql: (sql, policy, expected code)
BLOCK_CASES = [
    ("SELECT 1 " + " " * (100 * 1024), SqlPolicy(), "SQL_TOO_LONG"),
    ("SELECT /*! SLEEP(1) */ 1 LIMIT 1", SqlPolicy(), "SQL_EXECUTABLE_COMMENT"),
    ("SELECT U&'d\\0061t' FROM t LIMIT 1", SqlPolicy(dialect="postgres"), "SQL_UNICODE_ESCAPE"),
    ("SELECT 1 --x\n LIMIT 1", SqlPolicy(dialect="mysql"), "SQL_DASH_COMMENT"),
    ("SELECT /* a /* b */ c */ 1 LIMIT 1", SqlPolicy(), "SQL_NESTED_COMMENT"),
    ("this is not sql at all ((", SqlPolicy(), "SQL_PARSE_ERROR"),
    ("SELECT 1 LIMIT 1; DROP TABLE users", SqlPolicy(), "SQL_MULTI_STATEMENT"),
    ("", SqlPolicy(), "SQL_MULTI_STATEMENT"),
    ("DELETE FROM users", SqlPolicy(), "SQL_WRITE_BLOCKED"),
    ("SELECT * INTO backup FROM users", SqlPolicy(dialect="postgres"), "SQL_WRITE_BLOCKED"),
    ("SHOW TABLES", SqlPolicy(dialect="mysql"), "SQL_NOT_SELECT"),
    ("SELECT * FROM t LIMIT 1 FOR UPDATE", SqlPolicy(dialect="postgres"), "SQL_ROW_LOCK"),
    ("SELECT TOP 1 * FROM t WITH (UPDLOCK)", SqlPolicy(dialect="tsql"), "SQL_ROW_LOCK"),
    ("SELECT TOP 1 * FROM t (UPDLOCK)", SqlPolicy(dialect="tsql"), "SQL_ROW_LOCK"),
    ("SELECT string_agg(name, ',') FROM users", SqlPolicy(dialect="postgres"), "SQL_ROW_FOLDING"),
    ("SELECT pg_sleep(1) LIMIT 1", SqlPolicy(dialect="postgres"), "SQL_DENIED_FUNCTION"),
    ("SELECT future_runner('SELECT email FROM users') LIMIT 1", SqlPolicy(dialect="postgres"), "SQL_TEXT_QUERY"),
    ("SELECT lpad('a', 100000) LIMIT 1", SqlPolicy(dialect="postgres"), "SQL_VALUE_TOO_LARGE"),
    ("SELECT format('%1000000s', 'a') LIMIT 1", SqlPolicy(dialect="postgres"), "SQL_VALUE_TOO_LARGE"),
    ("SELECT foo_bar(id) FROM t LIMIT 1", SqlPolicy(dialect="postgres"), "SQL_FUNCTION_NOT_ALLOWED"),
    ("SELECT lower(x) FROM t LIMIT 1", SqlPolicy(allowed_functions=F({"count"})), "SQL_FUNCTION_NOT_ALLOWED"),
    ("WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r) SELECT n FROM r LIMIT 5",
     SqlPolicy(dialect="postgres"), "SQL_RECURSIVE"),
    ("SELECT id FROM orders WHERE id IN recent LIMIT 1", SqlPolicy(), "SQL_IN_TABLE"),
    ("SELECT * FROM 'data/x.csv' LIMIT 1", SqlPolicy(dialect="duckdb"), "SQL_FILE_PATH_TABLE"),
    ("SELECT * FROM secrets LIMIT 1", SqlPolicy(denied_tables=F({"secrets"})), "SQL_DENIED_TABLE"),
    ("SELECT * FROM users LIMIT 1", SqlPolicy(allowed_tables=F({"orders"})), "SQL_TABLE_NOT_ALLOWED"),
    ("SELECT * FROM orders WHERE id = 9 LIMIT 5", SqlPolicy(require_filter_column="tenant_id"), "SQL_FILTER_REQUIRED"),
    ("SELECT * FROM users", SqlPolicy(), "SQL_LIMIT_REQUIRED"),
    ("SELECT * FROM users LIMIT 10000", SqlPolicy(), "SQL_LIMIT_TOO_HIGH"),
]

# the block cases of tests/test_sqlguard.py (policy P there)
P = SqlPolicy(max_rows=50, dialect="postgres")
EXISTING_BLOCK_CASES = [
    "DELETE FROM users", "DROP TABLE users", "UPDATE users SET name = 'x'", "INSERT INTO users (name) VALUES ('x')",
    "TRUNCATE users", "ALTER TABLE users ADD COLUMN x INT", "SELECT * INTO backup FROM users",
    "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d LIMIT 1", "SELECT 1 LIMIT 1; DROP TABLE users",
    "this is not sql at all ((", "SELECT * FROM users", "SELECT * FROM users LIMIT 10000",
    "SELECT city, COUNT(*) FROM users GROUP BY city",
]


# ---- reason codes -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("sql,policy,code", BLOCK_CASES, ids=[c[2] + "-" + str(i) for i, c in enumerate(BLOCK_CASES)])
def test_every_block_branch_has_its_code(sql, policy, code):
    v = check_sql(sql, policy)
    assert v.allowed is False
    assert v.code == code
    assert code in REASON_CODES


@pytest.mark.parametrize("sql", EXISTING_BLOCK_CASES)
def test_existing_block_cases_all_have_a_known_code(sql):
    v = check_sql(sql, P)
    assert v.allowed is False and v.code in REASON_CODES


def test_guard_failure_has_its_code(monkeypatch):
    from sangop import sqlguard

    def explode(*a, **k):
        raise RecursionError("deep")
    monkeypatch.setattr(sqlguard.sqlglot, "parse", explode)
    v = check_sql("SELECT 1 LIMIT 1", SqlPolicy())
    assert (v.allowed, v.code, v.reason) == (False, "SQL_TOO_COMPLEX", "query too complex (blocked, fail-closed)")


def test_allowed_verdicts_have_no_code():
    assert check_sql("SELECT name FROM users WHERE id = 3 LIMIT 5", P).code == ""
    v = check_sql("SELECT * FROM users", SqlPolicy(max_rows=50, rewrite_limit=True))
    assert v.allowed and v.code == ""


def _verdict_calls(path: Path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "SqlVerdict":
            yield node


def _constants(node):
    if isinstance(node, ast.Constant):
        return [node.value]
    if isinstance(node, ast.IfExp):
        return _constants(node.body) + _constants(node.orelse)
    raise AssertionError(f"code must be a literal (line {node.lineno})")


def test_every_blocking_verdict_in_the_source_names_a_listed_code():
    """Static check: a new block branch without a code (or with an unlisted one) fails here."""
    seen = set()
    blocking = 0
    for call in _verdict_calls(SRC / "sqlguard.py"):
        first = call.args[0] if call.args else None
        if isinstance(first, ast.Constant) and first.value is True:
            continue
        blocking += 1
        kw = {k.arg: k.value for k in call.keywords}
        assert "code" in kw, f"SqlVerdict(False, ...) without code= at line {call.lineno}"
        for c in _constants(kw["code"]):
            assert c in REASON_CODES, c
            seen.add(c)
    assert blocking >= 25
    guard_src = (SRC / "guard.py").read_text(encoding="utf-8")
    for c in ("SQL_NOT_STRING", "SQL_AFTER_REVEAL"):
        assert c in guard_src and c in REASON_CODES
    assert seen | {"SQL_TOO_COMPLEX", "SQL_NOT_STRING", "SQL_AFTER_REVEAL"} == set(REASON_CODES)
    assert seen >= {c for _, _, c in BLOCK_CASES}


def test_codes_are_short_upper_case_names():
    for c in REASON_CODES:
        assert c.startswith("SQL_") and c.replace("_", "").isalnum() and c.upper() == c and len(c) <= 32


def _rows(event=None):
    led = sangop.get_ledger()
    rows = [r for r in led.rows() if event is None or r["event"] == event]
    return rows


def test_enforce_message_starts_with_the_code_and_keeps_the_old_text():
    @sangop.guard(purpose="t", sql_param="q")
    def run(q):
        return "ran"

    with pytest.raises(SangopBlocked) as e:
        run("DELETE FROM users")
    assert str(e.value) == ("[SQL_WRITE_BLOCKED] Sangop blocked this query: "
                            "write/DDL statement blocked by read-only policy (DELETE)")
    with pytest.raises(SangopBlocked, match=r"^\[SQL_MULTI_STATEMENT\] Sangop blocked this query: expected exactly 1"):
        run("SELECT 1 LIMIT 1; SELECT 2 LIMIT 1")
    blocked = [r["record"]["sql"] for r in _rows("tool_call") if r["record"].get("outcome") == "blocked"]
    assert [(b["reason_code"], b["mode"]) for b in blocked] == [("SQL_WRITE_BLOCKED", "enforce"),
                                                               ("SQL_MULTI_STATEMENT", "enforce")]


def test_shadow_would_block_records_the_code_and_runs():
    @sangop.guard(purpose="t", sql_param="q", sql_mode="shadow")
    def run(q):
        return "ran"

    assert run("SELECT * FROM users") == "ran"
    entry = [r["record"]["sql"] for r in _rows("tool_call")][-1]
    assert entry["allowed"] is False and entry["mode"] == "shadow" and entry["reason_code"] == "SQL_LIMIT_REQUIRED"


def test_allowed_sql_has_no_reason_code_in_the_ledger():
    @sangop.guard(purpose="t", sql_param="q")
    def run(q):
        return "ran"

    run("SELECT id FROM users LIMIT 1")
    assert "reason_code" not in _rows("tool_call")[-1]["record"]["sql"]


def test_not_a_string_has_its_code():
    @sangop.guard(purpose="t", sql_param="q")
    def run(q):
        return "ran"

    with pytest.raises(SangopBlocked, match=r"^\[SQL_NOT_STRING\] Sangop blocked this query: .*not a string"):
        run(b"SELECT 1")
    assert _rows("tool_call")[-1]["record"]["sql"]["reason_code"] == "SQL_NOT_STRING"


def test_after_reveal_message_names_no_detail_but_the_ledger_has_the_code():
    tok = sangop.get_vault().token_for("SECRET_JWT", "x'; DROP TABLE users; --")

    @sangop.guard(purpose="t", sql_param="q", detokenize_params=("q",), detokenize_kinds="*")
    def run(q):
        return "ran"

    with pytest.raises(SangopBlocked) as e:
        run(f"SELECT name FROM people WHERE note = '{tok}' LIMIT 5")
    assert str(e.value).startswith("[SQL_AFTER_REVEAL] Sangop blocked this query: with its tokens revealed")
    rec = [r["record"] for r in _rows("tool_call") if r["record"].get("outcome") == "blocked"][-1]
    assert rec["sql"]["allowed"] is True
    real = check_sql("SELECT name FROM people WHERE note = 'x'; DROP TABLE users; --' LIMIT 5", SqlPolicy())
    assert real.allowed is False and real.code in REASON_CODES
    assert rec["sql_after_detokenize"]["reason_code"] == real.code != "SQL_AFTER_REVEAL"
    assert "DROP TABLE users" not in json.dumps(rec)


def test_sql_check_cli_prints_the_code(capsys):
    assert cli_main(["sql-check", "DROP TABLE users"]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["code"] == "SQL_WRITE_BLOCKED" and out["reason"].startswith("write/DDL statement")
    assert cli_main(["sql-check", "SELECT id FROM t LIMIT 1"]) == 0
    assert json.loads(capsys.readouterr().out)["code"] is None


# ---- a synthetic ledger --------------------------------------------------------------------------------------------

T0 = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def clock(monkeypatch):
    """Rows written through it get ts_utc T0, T0 + 1 h, T0 + 2 h, ..."""
    ticks = []

    class FakeDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            ticks.append(1)
            return T0 + timedelta(hours=len(ticks) - 1)

    monkeypatch.setattr(audit_mod, "datetime", FakeDatetime)
    return ticks


def _make_ledger(path: Path, n: int) -> None:
    led = AuditLedger(str(path))
    try:
        for i in range(n):
            led.append("tool_call", {"tool": f"t{i}", "pii_found": {"EMAIL": i}, "outcome": "ok"})
    finally:
        led.close()


def _side_files(folder: Path):
    return sorted(p.name for p in folder.iterdir())


def test_export_round_trip(tmp_path, clock, capsys):
    db = tmp_path / "led" / "a.db"
    _make_ledger(db, 5)
    assert cli_main(["audit", "export", "--db", str(db)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 5
    rows = [json.loads(ln) for ln in lines]
    assert [r["id"] for r in rows] == [1, 2, 3, 4, 5]
    prev = GENESIS
    for r in rows:
        assert set(r) == {"id", "ts_utc", "event", "record", "prev_hash", "hash", "alg"}
        assert r["alg"] == "sha256" and r["prev_hash"] == prev
        # the exported fields are enough to check the chain outside Sangop
        assert _hash(prev, r["ts_utc"], r["event"], _canonical(r["record"])) == r["hash"]
        prev = r["hash"]
    assert rows[2]["record"] == {"tool": "t2", "pii_found": {"EMAIL": 2}, "outcome": "ok"}


@pytest.mark.parametrize("since,ids", [
    ("2026-12-01T10:00:00Z", [3, 4, 5]),
    ("2026-12-01T10:00:00+00:00", [3, 4, 5]),
    ("2026-12-01T15:30:00+05:30", [3, 4, 5]),      # 10:00 UTC
    ("2026-12-01T10:00:01", [4, 5]),                # no offset = UTC
    ("2026-12-01", [1, 2, 3, 4, 5]),
    ("2026-12-02", []),
])
def test_export_since_filters(tmp_path, clock, capsys, since, ids):
    db = tmp_path / "a.db"
    _make_ledger(db, 5)
    out = tmp_path / "out.jsonl"
    assert cli_main(["audit", "export", "--db", str(db), "--since", since, "--out", str(out)]) == 0
    got = [json.loads(ln)["id"] for ln in out.read_text(encoding="utf-8").splitlines()]
    assert got == ids
    assert f"{len(ids)} row(s) written" in capsys.readouterr().err


def test_bad_since_and_out_on_the_ledger_are_refused(tmp_path, capsys):
    db = tmp_path / "a.db"
    _make_ledger(db, 1)
    assert cli_main(["audit", "export", "--db", str(db), "--since", "yesterday"]) == 2
    assert cli_main(["audit", "summary", "--db", str(db), "--since", "2026-13-01"]) == 2
    before = db.read_bytes()
    assert cli_main(["audit", "export", "--db", str(db), "--out", str(db)]) == 2
    assert db.read_bytes() == before
    assert cli_main(["audit", "export", "--db", str(tmp_path / "missing.db")]) == 1
    assert "must not be the ledger file" in capsys.readouterr().err


def _synthetic_guard_ledger():
    """tokenize + shadow + block + detokenize through @guard, into the conftest ledger."""
    @sangop.guard(purpose="t")
    def lookup():
        return {"email": EMAIL, "note": "twice " + EMAIL}

    @sangop.guard(purpose="t", sql_param="q", sql_mode="shadow")
    def shadow(q):
        return "ran"

    @sangop.guard(purpose="t", sql_param="q")
    def enforce(q):
        return "ran"

    @sangop.guard(purpose="t", detokenize_params=("to",), detokenize_kinds=("EMAIL",))
    def send(to):
        return "sent"

    lookup()
    shadow("SELECT * FROM users")
    shadow("SELECT * FROM users LIMIT 5000")
    for q in ("DROP TABLE users", "DELETE FROM users", "SELECT 1 LIMIT 1; SELECT 2 LIMIT 1"):
        with pytest.raises(SangopBlocked):
            enforce(q)
    tok = sangop.get_vault().token_for("EMAIL", EMAIL)
    send(tok)
    return sangop.get_ledger().path


def test_summary_counts(capsys):
    path = _synthetic_guard_ledger()
    led = AuditLedger(path, read_only=True)
    try:
        s = led.summary()
    finally:
        led.close()
    assert s["events"] == {"detokenize": 1, "selftest": 1, "tool_call": 7}
    assert s["rows"] == 9
    assert s["pii_found"] == {"EMAIL": 2}
    assert s["sql_blocked"] == {"SQL_MULTI_STATEMENT": 1, "SQL_WRITE_BLOCKED": 2}
    assert s["sql_would_block"] == {"SQL_LIMIT_REQUIRED": 1, "SQL_LIMIT_TOO_HIGH": 1}
    assert s["detokenize"] == {"events": 1, "events_by_kind": {"EMAIL": 1}, "values_by_kind": {"EMAIL": 1}}
    assert s["verify"]["ok"] is True and s["verify"]["rows"] == 9
    assert s["first_ts_utc"] <= s["last_ts_utc"]
    assert EMAIL not in json.dumps(s)

    assert cli_main(["audit", "summary", "--db", path]) == 0
    text = capsys.readouterr().out
    for line in ("rows: 9 (all)", "SQL_WRITE_BLOCKED", "SQL_LIMIT_TOO_HIGH", "detokenize events: 1",
                 "verify (whole ledger): OK"):
        assert line in text
    assert EMAIL not in text
    assert cli_main(["audit", "summary", "--db", path, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["sql_blocked"] == s["sql_blocked"]


def test_summary_exit_code_follows_verify(tmp_path, capsys):
    db = tmp_path / "a.db"
    _make_ledger(db, 3)
    con = sqlite3.connect(str(db))
    con.execute("UPDATE events SET record = '{\"tool\":\"edited\"}' WHERE id = 2")
    con.commit()
    con.close()
    assert cli_main(["audit", "summary", "--db", str(db)]) == 3
    assert "TAMPERED" in capsys.readouterr().out


def test_summary_since(tmp_path, clock):
    db = tmp_path / "a.db"
    _make_ledger(db, 4)
    led = AuditLedger(str(db), read_only=True)
    try:
        s = led.summary(since=parse_utc("2026-12-01T10:00:00Z"))
    finally:
        led.close()
    assert s["rows"] == 2 and s["pii_found"] == {"EMAIL": 5}
    assert s["first_ts_utc"].startswith("2026-12-01T10:00:00") and s["verify"]["rows"] == 4


# ---- read-only ----------------------------------------------------------------------------------------------------

def test_export_and_summary_do_not_change_a_closed_ledger(tmp_path, capsys):
    folder = tmp_path / "ledgers"
    db = folder / "a.db"
    _make_ledger(db, 3)
    names, data, mtime = _side_files(folder), db.read_bytes(), os.stat(db).st_mtime_ns
    assert names == ["a.db"]
    assert cli_main(["audit", "export", "--db", str(db)]) == 0
    assert cli_main(["audit", "summary", "--db", str(db)]) == 0
    assert cli_main(["audit", "summary", "--db", str(db), "--json"]) == 0
    assert _side_files(folder) == names, "no -wal / -shm / journal file may be created"
    assert db.read_bytes() == data and os.stat(db).st_mtime_ns == mtime


def test_read_only_ledger_refuses_to_append(tmp_path):
    db = tmp_path / "a.db"
    _make_ledger(db, 1)
    led = AuditLedger(str(db), read_only=True)
    try:
        with pytest.raises(PermissionError):
            led.append("x", {})
    finally:
        led.close()
    with pytest.raises(FileNotFoundError):
        AuditLedger(str(tmp_path / "missing.db"), read_only=True)
    other = tmp_path / "other.db"
    sqlite3.connect(str(other)).execute("CREATE TABLE notes (x)").connection.close()
    with pytest.raises(ValueError):
        AuditLedger(str(other), read_only=True)


def test_export_reads_a_ledger_that_a_writer_has_open(tmp_path, capsys):
    db = tmp_path / "a.db"
    writer = AuditLedger(str(db))
    try:
        writer.append("tool_call", {"outcome": "ok"})
        writer.append("tool_call", {"outcome": "ok"})
        mtime = os.stat(db).st_mtime_ns
        assert cli_main(["audit", "export", "--db", str(db)]) == 0
        assert len(capsys.readouterr().out.splitlines()) == 2
        assert os.stat(db).st_mtime_ns == mtime
        writer.append("tool_call", {"outcome": "ok"})          # the writer still works afterwards
    finally:
        writer.close()


# ---- ledgers written by earlier releases ----------------------------------------------------------------------------

# the table exactly as 2026.12.0 creates it
SCHEMA_2026_12_0 = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc    TEXT NOT NULL,
    event     TEXT NOT NULL,
    record    TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL,
    alg       TEXT NOT NULL DEFAULT 'sha256'
);
"""
# record shapes as 2026.12.0 writes them: a blocked or shadow SQL entry has no reason_code
RECORDS_2026_12_0 = [
    ("selftest", {"ok": True, "pii_kinds": ["AADHAAR", "EMAIL", "PAN"], "rules": "basic", "sql_drop_blocked": True}),
    ("tool_call", {"tool": "run", "purpose": "t", "pii_mode": "tokenize", "outcome": "blocked",
                   "sql": {"allowed": False, "reason": "write/DDL statement blocked by read-only policy (DROP)",
                           "type": "DROP", "text": "DROP TABLE users", "mode": "enforce"}}),
    ("tool_call", {"tool": "run", "purpose": "t", "pii_mode": "tokenize", "outcome": "ok", "pii_found": {"PAN": 2},
                   "sql": {"allowed": False, "reason": "query must have a plain integer LIMIT <= 100 (bulk "
                           "extraction guard)", "type": "SELECT", "text": "SELECT * FROM users", "mode": "shadow"},
                   "duration_ms": 1.0, "overhead_note": "duration includes tool runtime"}),
    ("detokenize", {"tool": "send", "purpose": "t", "params": ["to"], "kinds_allowed": ["EMAIL"],
                    "unrestricted": False, "revealed": {"EMAIL": 1}}),
]


def _old_ledger(path: Path, with_alg: bool = True) -> None:
    schema = SCHEMA_2026_12_0 if with_alg else SCHEMA_2026_12_0.replace(
        ",\n    alg       TEXT NOT NULL DEFAULT 'sha256'", "")
    con = sqlite3.connect(str(path))
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(schema)
    prev = GENESIS
    for i, (event, record) in enumerate(RECORDS_2026_12_0):
        ts = (T0 + timedelta(minutes=i)).isoformat(timespec="microseconds")
        body = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        h = _hash(prev, ts, event, body)
        cols = "ts_utc, event, record, prev_hash, hash" + (", alg" if with_alg else "")
        vals = (ts, event, body, prev, h) + (("sha256",) if with_alg else ())
        con.execute(f"INSERT INTO events ({cols}) VALUES ({', '.join('?' * len(vals))})", vals)  # nosec B608
        prev = h
    con.commit()
    con.close()


@pytest.mark.parametrize("with_alg", [True, False], ids=["2026.12.0", "before-0.1.4"])
def test_export_and_summary_read_ledgers_of_earlier_releases(tmp_path, capsys, with_alg):
    folder = tmp_path / "old"
    folder.mkdir()
    db = folder / "old.db"
    _old_ledger(db, with_alg)
    data, mtime = db.read_bytes(), os.stat(db).st_mtime_ns
    assert cli_main(["audit", "export", "--db", str(db)]) == 0
    rows = [json.loads(ln) for ln in capsys.readouterr().out.splitlines()]
    assert [r["event"] for r in rows] == [e for e, _ in RECORDS_2026_12_0]
    assert all(r["alg"] == "sha256" for r in rows)
    assert cli_main(["audit", "summary", "--db", str(db), "--json"]) == 0
    s = json.loads(capsys.readouterr().out)
    assert s["verify"]["ok"] is True and s["rows"] == 4
    assert s["sql_blocked"] == {"(no code)": 1} and s["sql_would_block"] == {"(no code)": 1}
    assert s["pii_found"] == {"PAN": 2} and s["detokenize"]["events"] == 1
    assert db.read_bytes() == data and os.stat(db).st_mtime_ns == mtime
    assert _side_files(folder) == ["old.db"]
