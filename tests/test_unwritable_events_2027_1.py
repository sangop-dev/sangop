"""An event is written to the ledger, or counted; and a ledger that takes no rows costs one wait, not two.

Half of an emoji (a lone surrogate, "\\ud800") is a character that UTF-8 cannot hold. In a record or a tool name it used to
end in a raw UnicodeEncodeError: no row, no count, and with ``sangop wrap`` no answer for the host. Synthetic values only.
"""
import hashlib
import io
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from conftest import EMAIL, wrap_cli

import sangop
from sangop import SangopBlocked, SqlPolicy, check_sql, guard, scrub_text
from sangop.audit import AuditLedger, LedgerError
from sangop.cli import main as cli_main
from sangop.proxy import LEDGER_FAILED, LEDGER_FAILED_CODE, Proxy, _pump_client, _pump_server
from sangop.tokenizer import Vault

ROOT = Path(__file__).resolve().parent.parent
HALF = "\ud800"
SQL = f"DELETE FROM t WHERE a='{HALF}'"


def rows(path):
    led = AuditLedger(str(path), read_only=True)
    try:
        assert led.verify_report()["ok"] is True
        return [(r["event"], r["record"]) for r in led.rows()]
    finally:
        led.close()


# ---- the ledger ---------------------------------------------------------------------------------------------------------
@pytest.fixture
def ledger(tmp_path):
    led = AuditLedger(str(tmp_path / "l.db"))
    yield led
    led.close()


@pytest.mark.parametrize("record,read", [
    ({"a": HALF}, {"a": "\\ud800"}), ({"a": "x\udfffy"}, {"a": "x\\udfffy"}), ({HALF: 1, "z": 2}, {"\\ud800": 1, "z": 2}),
    ({"a": [{"b": ["\ud83d", "ok"]}]}, {"a": [{"b": ["\\ud83d", "ok"]}]}), ({"a": "\\" + HALF}, {"a": "\\\\ud800"}),
    ({"a": '"' + HALF + '"', "b": "हाँ 😀"}, {"a": '"\\ud800"', "b": "हाँ 😀"})])
def test_half_of_an_emoji_is_written_as_an_escape(ledger, record, read):
    ledger.append("tool_call", record)
    assert rows(ledger.path) == [("tool_call", read)] and ledger.failed == 0


def test_a_tool_name_and_an_event_name(ledger):
    ledger.append("tool" + HALF, {"tool": "look" + HALF})
    assert rows(ledger.path) == [("tool\\ud800", {"tool": "look\\ud800"})]


def test_the_hash_of_such_a_row_can_be_checked_from_the_export(ledger):
    """docs/AUDIT_LEDGER.md: the hash covers the record with sorted keys, no spaces and ensure_ascii=False."""
    ledger.append("e", {HALF: [HALF], "Z": 1, "a": "\\ud800"})
    (r,) = ledger.rows()
    body = json.dumps(r["record"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert hashlib.sha256(f"{r['prev_hash']}|{r['ts_utc']}|{r['event']}|{body}".encode()).hexdigest() == r["hash"]


def test_clean_text_is_written_as_before(ledger):
    records = [{"b": 1, "a": "हाँ 😀 é"}, {"x": "\\ud800", "y": ["\\\\ud800", '\\"ud800']}, {}, {"n": None, "f": 1.5, "t": True, "z": "\u2028\x00"}]
    for record in records:
        ledger.append("tool_call", record)
    stored = [r[0] for r in ledger._conn.execute("SELECT record FROM events ORDER BY id")]
    assert stored == [json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False) for r in records]


class NoText:
    def __str__(self):
        raise RuntimeError("no text")


def circle():
    record = {}
    record["me"] = record
    return record


@pytest.mark.parametrize("record", [{"a": NoText()}, circle(), {1: "a", "b": 2}, {(1, 2): 3}], ids=["str", "circle", "keys", "key"])
def test_a_record_that_cannot_be_written_is_counted(ledger, record):
    with pytest.raises((RuntimeError, ValueError, TypeError)):
        ledger.append("tool_call", record)
    assert ledger.failed == 1
    ledger.append("tool_call", {"n": 1})
    assert [(n, r) for n, r in rows(ledger.path)] == [("ledger_gap", {"missed": 1}), ("tool_call", {"n": 1})]


def test_export_and_tail_can_show_it(ledger, tmp_path, capsys):
    ledger.append("tool_call", {"a": HALF})
    for args in (["audit", "tail"], ["audit", "export", "--out", str(tmp_path / "e.jsonl")], ["audit", "verify"]):
        assert cli_main([*args, "--db", ledger.path]) == 0
        capsys.readouterr().out.encode("utf-8")
    assert "\\\\ud800" in (tmp_path / "e.jsonl").read_text(encoding="utf-8")


# ---- @guard -------------------------------------------------------------------------------------------------------------
def test_the_guard_blocks_the_query_and_writes_the_row(tmp_path):
    db, ran = tmp_path / "g.db", []
    sangop.configure(ledger_path=str(db))

    @guard(purpose="t", sql_param="q")
    def run(q):
        ran.append(q)

    with pytest.raises(SangopBlocked):
        run(SQL)
    assert ran == []
    event, record = rows(db)[-1]
    assert record["sql"]["allowed"] is False and record["sql"]["reason_code"]


def test_the_guard_with_a_tool_name_and_a_result(tmp_path):
    db = tmp_path / "g.db"
    sangop.configure(ledger_path=str(db))

    def tool():
        return f"{HALF} {EMAIL}"

    tool.__name__ = tool.__qualname__ = "look" + HALF
    out = guard(purpose="t")(tool)()
    assert out.startswith(HALF) and EMAIL not in out
    assert "look\\ud800" in json.dumps(rows(db)[-1][1]).replace("\\\\", "\\")


def test_the_sql_check_and_a_token_for_such_a_text():
    assert check_sql(SQL, SqlPolicy()).allowed is False
    key = "-----BEGIN " + "PRIVATE KEY-----\n" + "A" * 40 + HALF + "\n-----END " + "PRIVATE KEY-----"
    text, counts = scrub_text(key, Vault())
    assert counts == {"SECRET_PRIVATE_KEY": 1} and HALF not in text


# ---- sangop wrap --------------------------------------------------------------------------------------------------------
def call(rid, name="lookup", method="tools/call", **arguments):
    return json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": {"name": name, "arguments": arguments}}).encode() + b"\n"


def answer(rid, text="row"):
    return json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": text}]}}).encode() + b"\n"


def ask_client(proxy, line):
    to_server, to_host = io.BytesIO(), io.BytesIO()
    to_server.close = lambda: None
    _pump_client(proxy, io.BytesIO(line), to_server, threading.Event(), to_host)
    return to_server.getvalue(), to_host.getvalue()


@pytest.mark.parametrize("rid", [7, "seven", "x" + HALF])
def test_wrap_answers_the_id_of_a_refused_query(tmp_path, rid):
    db = tmp_path / "p.db"
    sangop.configure(ledger_path=str(db))
    proxy = Proxy("enforce", sql_args=("sql",))
    server, host = ask_client(proxy, call(rid, name="run" + HALF, sql=SQL))
    reply = json.loads(host)
    assert server == b"" and reply["id"] == rid and reply["result"]["isError"] is True
    code = rows(db)[-1][1]["code"]
    assert code not in (None, "SQL_CHECK_FAILED", "LEDGER_FAILED") and f"[{code}]" in reply["result"]["content"][0]["text"]
    assert proxy.ledger_failures() == 0


@pytest.mark.parametrize("mode", ["shadow", "enforce"])
@pytest.mark.parametrize("rid", [7, "x" + HALF])
def test_wrap_passes_an_answer_with_such_a_character_on(tmp_path, mode, rid):
    db, out = tmp_path / "p.db", io.BytesIO()
    sangop.configure(ledger_path=str(db))
    proxy = Proxy(mode)
    proxy.note_client_line(call(rid, name="look" + HALF))
    _pump_server(proxy, io.BytesIO(answer(rid, f"{HALF} {EMAIL}")), out)
    got = json.loads(out.getvalue())
    assert got["id"] == rid and got["result"]["content"][0]["text"].startswith(HALF)
    assert (EMAIL in out.getvalue().decode()) == (mode == "shadow")
    assert rows(db)[-1] == ("proxy_tool_result", {**rows(db)[-1][1], "tool": "look\\ud800", "pii_found": {"EMAIL": 1}})


@pytest.fixture
def broken_ledger(tmp_path, monkeypatch):
    """A ledger that takes no rows; every try is counted (each one may wait 30 seconds for a lock)."""
    sangop.configure(ledger_path=str(tmp_path / "b.db"))
    tries = []

    def append(self, event, record):
        tries.append(event)
        raise LedgerError("the audit ledger did not take the row (OperationalError); nothing was added")

    monkeypatch.setattr(AuditLedger, "append", append)
    return tries


@pytest.mark.parametrize("sql", ["SELECT 1 LIMIT 1", "DROP TABLE t"])
def test_a_ledger_that_fails_is_tried_once_for_a_query(broken_ledger, sql):
    said = []
    proxy = Proxy("enforce", sql_args=("sql",), warn=said.append)
    server, host = ask_client(proxy, call(7, sql=sql))
    text = json.loads(host)["result"]["content"][0]["text"]
    assert server == b"" and text.startswith("[LEDGER_FAILED] ") and "ledger" in text[16:]
    assert broken_ledger == ["proxy_sql_check"] and len(said) == 1
    server, host = ask_client(proxy, call(8, method="other/call", sql=sql))
    assert server == b"" and "[LEDGER_FAILED]" in json.loads(host)["error"]["message"]
    assert len(broken_ledger) == 2 and proxy.ledger_failures() == 2


def test_a_ledger_that_fails_is_tried_once_for_an_answer(broken_ledger):
    said, out = [], io.BytesIO()
    proxy = Proxy("enforce", warn=said.append)
    proxy.note_client_line(call(7))
    _pump_server(proxy, io.BytesIO(answer(7, EMAIL)), out)
    assert json.loads(out.getvalue()) == {"jsonrpc": "2.0", "id": 7, "error": {"code": LEDGER_FAILED_CODE, "message": LEDGER_FAILED}}
    assert "ledger" in LEDGER_FAILED and broken_ledger == ["proxy_tool_result"] and len(said) == 1


def test_a_ledger_that_fails_for_the_tool_list(broken_ledger):
    out = io.BytesIO()
    proxy = Proxy("enforce", sql_args=("sql",))
    proxy.note_client_line(b'{"jsonrpc":"2.0","id":5,"method":"tools/list"}\n')
    _pump_server(proxy, io.BytesIO(b'{"jsonrpc":"2.0","id":5,"result":{"tools":[{"name":"t","inputSchema":{}}]}}\n'), out)
    assert json.loads(out.getvalue())["error"]["code"] == LEDGER_FAILED_CODE and len(broken_ledger) == 1


def test_shadow_mode_still_passes_everything_on(broken_ledger):
    out = io.BytesIO()
    proxy = Proxy("shadow", sql_args=("sql",))
    line = call(7, sql="DROP TABLE t")
    assert ask_client(proxy, line) == (line, b"")
    _pump_server(proxy, io.BytesIO(answer(7)), out)
    assert out.getvalue() == answer(7) and broken_ledger == ["proxy_sql_check", "proxy_tool_result"]


def test_a_ledger_error_from_inside_the_scrubber(broken_ledger):
    """The "vault is full" event is not written by the proxy itself."""
    sangop.configure(ledger_path=None, vault_max_entries=1)
    out, said = io.BytesIO(), []
    proxy = Proxy("enforce", warn=said.append)
    proxy._scrub = lambda *a: (_ for _ in ()).throw(LedgerError("no"))
    proxy.note_client_line(call(7))
    _pump_server(proxy, io.BytesIO(answer(7)), out)
    assert json.loads(out.getvalue())["error"]["code"] == LEDGER_FAILED_CODE and len(said) == 1


SERVER = """
import json, sqlite3, sys
db, code = sys.argv[1], int(sys.argv[2])
for line in sys.stdin:
    rid = json.loads(line)["id"]
    if rid == 1 and db != "-":
        con = sqlite3.connect(db, isolation_level=None)
        con.execute("CREATE TRIGGER stop BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'x'); END")
        con.close()
    if rid == 2 and db != "-":
        con = sqlite3.connect(db, isolation_level=None)
        con.execute("DROP TRIGGER stop")
        con.close()
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": []}}), flush=True)
sys.exit(code)
"""


@pytest.mark.parametrize("server_code,ledger_fails,proxy_code", [(0, False, 0), (5, False, 5), (0, True, 1), (5, True, 5)])
def test_the_exit_code_of_the_server_and_of_the_proxy(tmp_path, server_code, ledger_fails, proxy_code):
    db = tmp_path / "w.db"
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT / "src"), env.get("PYTHONPATH")]))
    p = subprocess.Popen(wrap_cli("--ledger", str(db), "--", sys.executable, "-c", SERVER, str(db) if ledger_fails else "-", str(server_code)),
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=tmp_path)
    try:
        for rid in (1, 2):
            p.stdin.write(call(rid))
            p.stdin.flush()
            p.stdout.readline()
        _, err = p.communicate(timeout=180)
    finally:
        if p.poll() is None:
            p.kill()
    (record,) = [r for n, r in rows(db) if n == "proxy_exit"]
    assert p.returncode == proxy_code and (record["exit_code"], record["proxy_exit_code"]) == (server_code, proxy_code)
    assert f"server exit code {server_code}, sangop wrap exit code {proxy_code}" in err.decode("utf-8")
