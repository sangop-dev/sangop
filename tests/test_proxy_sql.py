"""``sangop wrap --sql-arg NAME``: SQL in a tool call is checked before the server gets it (experimental, opt-in).

The message logic is driven directly (``Proxy.client_line``); the last part starts the real command with a small server
over an SQLite file (tests/fixtures/sql_mcp_server.py) and looks at what the server really received. Synthetic values
only; no network.
"""
import io
import json
import os
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from conftest import AADHAAR, PHONE, wrap_cli

import sangop
import sangop.proxy as proxy_module
from sangop.audit import AuditLedger
from sangop.cli import main as cli_main
from sangop.proxy import MAX_LINE, Proxy, _pump_client

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "tests" / "fixtures" / "sql_mcp_server.py"
GOOD = "SELECT id FROM customers LIMIT 5"
DROP = "DROP TABLE customers"


def proxy(mode="enforce", names=("sql",), dialect="sqlite", max_rows=100, warnings=None):
    return Proxy(mode, sql_args=names, sql_dialect=dialect, sql_max_rows=max_rows,
                 warn=warnings.append if warnings is not None else None)


def call(rid, sql=GOOD, tool="run_sql", **more):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
            "params": {"name": tool, "arguments": {"sql": sql, **more}}}


def raw(msg):
    return msg if isinstance(msg, bytes) else json.dumps(msg).encode() + b"\n"


def send(p, msg):
    """(what goes to the server, the answer to the host), parsed; None where nothing is sent."""
    forward, reply = p.client_line(raw(msg))
    return (None if forward is None else json.loads(forward)), (None if reply is None else json.loads(reply))


def events(name="proxy_sql_check"):
    return [r["record"] for r in sangop.get_ledger().rows() if r["event"] == name]


def refused(p, msg, code):
    forward, reply = send(p, msg)
    assert forward is None, "a refused call reached the server"
    assert reply["id"] == msg["id"] and reply["result"]["isError"] is True
    text = reply["result"]["content"][0]["text"]
    assert text.startswith(f"[{code}]"), text
    return text


# ---- a) where the SQL is looked for ----------------------------------------------------------------------------------

def test_a_good_query_goes_through_and_a_bad_one_does_not():
    p = proxy()
    assert send(p, call(1)) == (call(1), None)
    refused(p, call(2, DROP), "SQL_WRITE_BLOCKED")
    assert [(e["allowed"], e["code"]) for e in events()] == [(True, None), (False, "SQL_WRITE_BLOCKED")]


@pytest.mark.parametrize("params", [
    {"name": "t", "arguments": {"SQL": DROP}},
    {"name": "t", "arguments": {"Sql": DROP}},
    {"name": "t", "arguments": {"\u017fql": DROP}},                        # long s: some JSON readers fold it to "s"
    {"name": "t", "arguments": {"request": {"steps": [{"x": 1}, {"sql": DROP}]}}},
    {"name": "t", "arguments": {"sql": [GOOD, DROP]}},
    {"name": "t", "arguments": {"request": json.dumps({"sql": DROP})}},   # an object given as JSON text
    {"name": "t", "arguments": json.dumps({"a": [{"sql": DROP}]})},
    {"sql": DROP},
])
def test_the_argument_is_found_at_any_depth_and_in_any_case(params):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    refused(proxy(), msg, "SQL_WRITE_BLOCKED")


@pytest.mark.parametrize("key", ["params", "Params", "PARAMS"])
def test_any_method_and_any_spelling_of_params_is_checked(key):
    msg = {"jsonrpc": "2.0", "id": 5, "method": "custom/run", key: {"sql": DROP}}
    forward, reply = send(proxy(), msg)
    assert forward is None and reply["id"] == 5 and "[SQL_WRITE_BLOCKED]" in reply["error"]["message"]
    assert "result" not in reply


@pytest.mark.parametrize("value", [7, True, 1.5, {"text": GOOD}, [GOOD, 7], [GOOD, None], [[GOOD]]])
def test_a_value_that_is_not_text_is_refused(value):
    refused(proxy(), call(1, value), "SQL_NOT_STRING")


@pytest.mark.parametrize("value", [None, []])
def test_no_query_is_fine(value):
    assert send(proxy(), call(1, value)) == (call(1, value), None)


def test_several_names():
    p = proxy(names=("sql", "query"))
    refused(p, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "t", "arguments": {"sql": GOOD, "query": DROP}}}, "SQL_WRITE_BLOCKED")
    assert [e["argument"] for e in events()] == ["sql", "query"]


# ---- the queries -----------------------------------------------------------------------------------------------------

BAD = [
    ("DROP TABLE customers", "SQL_WRITE_BLOCKED"),
    ("DELETE FROM customers", "SQL_WRITE_BLOCKED"),
    ("UPDATE customers SET phone = ''", "SQL_WRITE_BLOCKED"),
    ("SELECT id FROM customers LIMIT 5; DROP TABLE customers", "SQL_MULTI_STATEMENT"),
    ("COMMIT; DROP SCHEMA public CASCADE", "SQL_MULTI_STATEMENT"),
    ("SELECT id FROM customers /* ; */ LIMIT 5; DROP TABLE customers --", "SQL_MULTI_STATEMENT"),
    ("SELECT 1 /*! ; DROP TABLE customers */ LIMIT 1", "SQL_EXECUTABLE_COMMENT"),
    ("SELECT id FROM customers", "SQL_LIMIT_REQUIRED"),
    ("SELECT id FROM customers LIMIT 100000", "SQL_LIMIT_TOO_HIGH"),
    ("SELECT FROM WHERE ((", "SQL_PARSE_ERROR"),
    ("SELECT load_extension('x') LIMIT 1", "SQL_DENIED_FUNCTION"),
]


@pytest.mark.parametrize("sql,code", BAD)
def test_dangerous_queries_are_refused(sql, code):
    refused(proxy(), call(1, sql), code)


@pytest.mark.parametrize("sql,code", [
    ("WITH gone AS (DELETE FROM customers RETURNING id) SELECT id FROM gone LIMIT 5", "SQL_WRITE_BLOCKED"),
    ("SELECT U&'\\0061' LIMIT 1", "SQL_UNICODE_ESCAPE"),
    ('SELECT U&"d\\0061t\\+000061" FROM customers LIMIT 1', "SQL_UNICODE_ESCAPE"),
    ("SELECT id INTO copy_of FROM customers LIMIT 5", "SQL_WRITE_BLOCKED"),
])
def test_dangerous_postgres_queries_are_refused(sql, code):
    refused(proxy(dialect="postgres"), call(1, sql), code)


def test_json_escapes_do_not_hide_the_query():
    line = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"s\\u0071l":"\\u0044ROP TABLE x"}}}'
    forward, reply = proxy().client_line(line + b"\n")
    assert forward is None and b"[SQL_WRITE_BLOCKED]" in reply


def test_max_rows():
    refused(proxy(max_rows=3), call(1, "SELECT id FROM customers LIMIT 4"), "SQL_LIMIT_TOO_HIGH")
    text = refused(proxy(max_rows=3), call(1, "SELECT id FROM customers"), "SQL_LIMIT_REQUIRED")
    assert "3" in text                                                    # the agent can correct its query
    no_limit = call(1, "SELECT id FROM customers")
    assert send(proxy(max_rows=0), no_limit) == (no_limit, None)
    refused(proxy(max_rows=0), call(1, DROP), "SQL_WRITE_BLOCKED")


# ---- b) and c) what is sent is what was checked ----------------------------------------------------------------------

def test_the_query_is_never_changed():
    sql = "select  ID  from customers -- note\n limit 5"
    assert send(proxy(), call(1, sql))[0]["params"]["arguments"]["sql"] == sql


def test_enforce_sends_the_checked_object_and_not_the_original_bytes():
    line = b'{ "jsonrpc" : "2.0",\r "id" : 1, "method":"tools/call", "params":{"name":"\\u0074","arguments":{"n":12}} }\r\n'
    forward, _ = proxy().client_line(line)
    assert forward == b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"n":12}}}\n'


def test_text_that_utf_8_cannot_hold_is_kept():
    msg = call(1, GOOD, note="\ud83d")                                    # half of an emoji
    assert send(proxy(), msg)[0] == msg


@pytest.mark.parametrize("arguments", [
    b'{"sql":"SELECT 1 LIMIT 1","sql":"DROP TABLE x"}',
    b'{"sql":"DROP TABLE x","sql":"SELECT 1 LIMIT 1"}',
    b'{"sql":"SELECT 1 LIMIT 1","SQL":"SELECT 1 LIMIT 1"}',
    b'{"other":1,"other":2}',
    b'{"deep":{"x":1,"x":1}}',
])
def test_a_repeated_key_is_refused(arguments):
    line = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":' + arguments + b"}}\n"
    forward, reply = proxy().client_line(line)
    assert forward is None and "[SQL_DUPLICATE_KEY]" in json.loads(reply)["result"]["content"][0]["text"]


def test_a_repeated_key_at_the_top_is_refused():
    line = (b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"sql":"DROP TABLE x"}},'
            b'"params":{"name":"t","arguments":{}}}\n')
    assert proxy().client_line(line)[0] is None


def test_keys_that_differ_in_case_are_fine_when_they_are_not_the_sql_argument():
    msg = call(1, GOOD, Note="a", note="b")
    assert send(proxy(), msg) == (msg, None)


# ---- d) lines that cannot be read ------------------------------------------------------------------------------------

DEEP = b'{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"a":' + b"[" * 100_000 + b"]" * 100_000 + b"}}\n"


@pytest.mark.parametrize("line,rid", [
    (b'{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"arguments":{"sql":"DROP TABLE x"}\n', 4),
    (b'{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"arguments":{"n":NaN}}}\n', 4),
    (b'{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"arguments":{"n":1e999}}}\n', 4),
    (b'{"method":"tools/call","params":{"n":"\xff"},"jsonrpc":"2.0","id":"q"}\n', "q"),
    (DEEP, 4),
    (b"hello\n", None),
    (b"7\n", None),
    (b'{"jsonrpc":"2.0","method":"notifications/x","params":{"n":NaN}}\n', None),
])
def test_an_unreadable_line_is_not_sent(line, rid):
    forward, reply = proxy().client_line(line)
    assert forward is None
    if rid is None:
        assert reply is None
    else:
        got = json.loads(reply)
        assert got["id"] == rid and got["error"]["code"] and "DROP" not in reply.decode()
    assert events("proxy_client_line")[0]["blocked"] is True


def test_a_line_over_the_limit_is_not_sent(monkeypatch):
    monkeypatch.setattr(proxy_module, "MAX_LINE", 500)
    big = call(1, DROP, note="x" * 2000)
    src, child, out = io.BytesIO(raw(big) + raw(call(2))), _Pipe(), io.BytesIO()
    _pump_client(proxy(), src, child, threading.Event(), out)
    assert [json.loads(x)["id"] for x in child.data.splitlines()] == [2]
    got = json.loads(out.getvalue())
    assert got["id"] == 1 and got["error"]["code"] == proxy_module.TOO_LARGE_CODE
    assert MAX_LINE == 16 * 1024 * 1024


def test_a_line_over_the_limit_goes_through_in_shadow_and_without_the_flag(monkeypatch):
    monkeypatch.setattr(proxy_module, "MAX_LINE", 500)
    big = raw(call(1, DROP, note="x" * 2000))
    for p in (proxy("shadow"), Proxy("enforce"), Proxy("shadow")):
        child, out = _Pipe(), io.BytesIO()
        _pump_client(p, io.BytesIO(big), child, threading.Event(), out)
        assert child.data == big and out.getvalue() == b""
    assert [(e["reason"], e["blocked"]) for e in events("proxy_client_line")] == [("too_large", False)]


# ---- e) batches ------------------------------------------------------------------------------------------------------

def test_a_batch_is_checked_message_by_message():
    batch = [call(1), call(2, DROP), {"jsonrpc": "2.0", "method": "tools/call", "params": {"sql": DROP}}, call("3"),
             {"jsonrpc": "2.0", "id": 4, "method": "x/y", "params": {"sql": DROP}}]
    forward, reply = send(proxy(), batch)
    assert forward == [call(1), call("3")]
    assert [m["id"] for m in reply] == [2, 4] and "result" in reply[0] and "error" in reply[1]
    assert send(proxy(), [call(1, DROP)])[0] is None


# ---- f) the answer to the host ---------------------------------------------------------------------------------------

def test_a_notification_is_only_dropped():
    msg = {"jsonrpc": "2.0", "method": "notifications/x", "params": {"sql": DROP}}
    assert send(proxy(), msg) == (None, None)
    answer = {"jsonrpc": "2.0", "id": 5, "result": {"sql": DROP}}        # an answer to the server: no "method"
    assert send(proxy(), {**answer, "params": {"sql": DROP}}) == (None, None)


@pytest.mark.parametrize("rid", [None, True, False, {"a": 1}, [1]])
@pytest.mark.parametrize("method", ["tools/call", "custom/run"])
def test_an_id_no_client_can_wait_on_gets_an_error_with_id_null(rid, method):
    msg = {"jsonrpc": "2.0", "id": rid, "method": method, "params": {"name": "t", "arguments": {"sql": DROP}, "sql": DROP}}
    forward, reply = send(proxy(), msg)
    assert forward is None and reply["id"] is None and "result" not in reply
    assert reply["error"]["message"].startswith("[SQL_WRITE_BLOCKED]")
    good = {"jsonrpc": "2.0", "id": rid, "method": method, "params": {"name": "t", "arguments": {"sql": GOOD}}}
    assert send(proxy(), good) == (good, None)                           # an allowed one goes on as before


def test_a_refused_call_says_that_the_result_is_complete():
    """Protocol 2026-07-28 wants a resultType in every result; a client of that version drops one without it."""
    _, reply = send(proxy(), call(1, DROP))
    assert reply["result"]["resultType"] == "complete" and reply["result"]["isError"] is True


@pytest.mark.parametrize("dialect,warned", [((), True), (("--sql-dialect", "sqlite"), False)])
def test_a_missing_dialect_gives_one_warning_at_the_start(tmp_path, dialect, warned):
    done, answers, _ = run_wrap(tmp_path / "d", [call(1)], "--mode", "enforce", "--sql-arg", "sql", *dialect)
    lines = [x for x in done.stderr.decode("utf-8").splitlines() if "--sql-dialect" in x]
    assert len(lines) == (1 if warned else 0) and 1 in answers
    if warned:
        assert "warning" in lines[0] and "postgres" in lines[0]


@pytest.mark.parametrize("sql", [
    f"SELECT ((( '{AADHAAR}' zebra_table",
    f"DELETE FROM zebra_table WHERE phone = '{PHONE}'",
    f"SELECT zebra_fn('{AADHAAR}') FROM zebra_table LIMIT 1",
    "SELECT * FROM 'zebra_table/x.csv' LIMIT 1",
    "SELECT id FROM pg_zebra_table LIMIT 1",
    "SELECT id FROM t LIMIT 'zebra'",
])
@pytest.mark.parametrize("dialect", [None, "sqlite", "postgres", "mysql"])
def test_the_answer_and_the_ledger_hold_nothing_of_the_query(sql, dialect):
    forward, reply = proxy(dialect=dialect).client_line(raw(call(1, sql)))
    # which queries pass depends on the dialect (docs/SQL_GUARD.md); without one all of these are refused
    assert forward is None or dialect is not None
    everything = (reply or b"").decode() + json.dumps(events())
    assert not [w for w in ("zebra", AADHAAR, PHONE) if w in everything]


# ---- g) two threads write to the host --------------------------------------------------------------------------------

def test_a_refused_id_is_not_pending():
    p = proxy()
    send(p, call(1, DROP))
    send(p, call(2))
    assert list(p._pending) == ["n:2"]


class _Pipe:
    """Where the client pump writes; keeps its bytes after close()."""

    def __init__(self):
        self.data = b""

    def write(self, data):
        self.data += data

    def flush(self):
        pass

    def close(self):
        pass


class _SlowOut:
    """A host pipe that takes every line in small pieces, so that two unlocked writers would mix their lines."""

    def __init__(self):
        self.parts = []

    def write(self, data):
        for i in range(0, len(data), 40):
            self.parts.append(data[i:i + 40])
            threading.Event().wait(0.0001)

    def flush(self):
        pass


def test_two_writers_never_mix_their_lines():
    p, out = proxy(), _SlowOut()
    answers = b"".join(raw({"jsonrpc": "2.0", "id": 1000 + i, "result": {"content": [{"type": "text", "text": "y" * 90}]}})
                       for i in range(100))
    calls = b"".join(raw(call(i, DROP)) for i in range(100))
    threads = [threading.Thread(target=proxy_module._pump_server, args=(p, io.BytesIO(answers), out)),
               threading.Thread(target=_pump_client, args=(p, io.BytesIO(calls), _Pipe(), threading.Event(), out))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    ids = [json.loads(line)["id"] for line in b"".join(out.parts).splitlines()]
    assert sorted(ids) == list(range(100)) + list(range(1000, 1100))


# ---- h) an error in the check ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("where", ["check_sql", "_log"])
def test_an_error_in_the_check_refuses_the_call(monkeypatch, where):
    def broken(*a, **k):
        raise RuntimeError("zebra")
    p = proxy()
    monkeypatch.setattr(proxy_module, where, broken)
    text = refused(p, call(1), "SQL_CHECK_FAILED" if where == "check_sql" else "LEDGER_FAILED")
    assert "zebra" not in text
    forward, reply = send(p, [call(1), call(2)])
    assert forward is None and [m["id"] for m in reply] == [1, 2]


def test_an_error_in_the_check_stops_nothing_in_shadow(monkeypatch):
    p = proxy("shadow")
    monkeypatch.setattr(proxy_module, "check_sql", lambda *a: 1 / 0)
    assert p.client_line(raw(call(1))) == (raw(call(1)), None)


# ---- i) the ledger ---------------------------------------------------------------------------------------------------

def test_the_ledger_event(tmp_path):
    p = proxy()
    refused(p, call(1, f"DELETE FROM customers WHERE aadhaar = '{AADHAAR}'", tool=f"tool {AADHAAR}"), "SQL_WRITE_BLOCKED")
    event = events()[0]
    assert event == {"mode": "enforce", "method": "tools/call", "tool": event["tool"], "argument": "sql",
                     "allowed": False, "code": "SQL_WRITE_BLOCKED", "statement_type": "DELETE"}
    assert AADHAAR not in event["tool"]
    led = sangop.get_ledger()
    led._conn.execute("PRAGMA wal_checkpoint(FULL)")
    data = b"".join(Path(led.path + s).read_bytes() for s in ("", "-wal") if Path(led.path + s).exists())
    assert b"proxy_sql_check" in data and AADHAAR.encode() not in data and b"DELETE FROM" not in data


# ---- j) warnings -----------------------------------------------------------------------------------------------------

def _tools(rid, *properties, cursor=None):
    tools = [{"name": f"t{i}", "inputSchema": {"type": "object", "properties": {p: {"type": "string"} for p in names}}}
             for i, names in enumerate(properties)]
    return raw({"jsonrpc": "2.0", "id": rid, "result": {"tools": tools, **({"nextCursor": cursor} if cursor else {})}})


def _list(p, rid):
    p.client_line(raw({"jsonrpc": "2.0", "id": rid, "method": "tools/list"}))


@pytest.mark.parametrize("mode", ["shadow", "enforce"])
def test_a_name_no_tool_has_gives_one_warning(mode):
    said = []
    p = proxy(mode, names=("sql", "qury"), warnings=said)
    for rid in (1, 2):
        _list(p, rid)
        line = _tools(rid, ("SQL", "note"), ("query",))
        assert json.loads(p.server_line(line)) == json.loads(line)          # the list itself is not changed
    assert len(said) == 1 and "qury" in said[0]
    assert events("proxy_sql_arg_not_found") == [{"argument": "qury", "mode": mode}]


def test_a_name_on_a_later_page_or_deeper_in_a_schema_is_found():
    said = []
    p = proxy(warnings=said)
    _list(p, 1)
    p.server_line(_tools(1, ("a",), cursor="next"))
    _list(p, 2)
    p.server_line(_tools(2, ("sql",)))
    assert said == []
    p = proxy(warnings=said)
    _list(p, 1)
    p.server_line(raw({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "t", "inputSchema": {
        "type": "object", "properties": {"q": {"$ref": "#/$defs/Q"}},
        "$defs": {"Q": {"type": "object", "properties": {"sql": {"type": "string"}}}}}}]}}))
    assert said == []


@pytest.mark.parametrize("result", [{"tools": 5}, {"tools": [7, {"inputSchema": 3}]}, {"tools": None}, {}, [], None])
def test_an_odd_tool_list_does_not_stop_the_proxy(result):
    p = proxy(warnings=[])
    _list(p, 1)
    line = raw({"jsonrpc": "2.0", "id": 1, "result": result})
    assert json.loads(p.server_line(line))["result"] == result


def test_sql_in_another_argument_is_named_once_and_not_stopped():
    said = []
    p = proxy(warnings=said)
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t", "arguments": {
        "statement": "/* x */ DELETE FROM zebra", "note": "update me from Delhi", "sql": GOOD}}}
    for _ in range(3):
        assert send(p, msg) == (msg, None)
    assert len(said) == 1 and "statement" in said[0] and "zebra" not in said[0]
    assert events("proxy_sql_other_argument") == [{"mode": "enforce", "tool": "t", "argument": "statement"}]


def test_a_warning_is_one_plain_line():
    said = []
    p = proxy(warnings=said)
    send(p, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": f"t\n\x1b[31m {AADHAAR}", "arguments": {"a\nb": DROP}}})
    assert len(said) == 1 and AADHAAR not in said[0] and said[0].isprintable()


# ---- shadow, and no flag at all --------------------------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    raw(call(1, DROP)), b'{ "id":1 , "method":"tools/call","params":{"sql":"DROP TABLE x","sql":"x"}}\r\n', b"hello\n",
    b"\n", b'{"a":NaN}\n', raw([call(1, DROP), call(2)]), DEEP,
])
def test_shadow_sends_the_original_bytes(line):
    assert proxy("shadow").client_line(line) == (line, None)


def test_shadow_counts_what_it_would_refuse():
    p = proxy("shadow")
    p.client_line(raw(call(1, DROP)))
    p.client_line(raw(call(2)))
    assert [(e["allowed"], e["code"], e["mode"]) for e in events()] == [
        (False, "SQL_WRITE_BLOCKED", "shadow"), (True, None, "shadow")]
    assert sorted(p._pending) == ["n:1", "n:2"]


@pytest.mark.parametrize("mode", ["shadow", "enforce"])
@pytest.mark.parametrize("line", [raw(call(1, DROP)), b"hello\n", b"\n", b'{"a":NaN}\r\n', DEEP])
def test_without_the_flag_nothing_changes(mode, line):
    p = Proxy(mode)
    assert p.client_line(line) == (line, None)
    assert events() == [] and events("proxy_client_line") == []


# ---- the command line ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("options,word", [
    (["--sql-dialect", "sqlite"], "--sql-arg"),
    (["--sql-max-rows", "5"], "--sql-arg"),
    (["--sql-arg", "sql", "--sql-dialect", "sqlit"], "sqlit"),
    (["--sql-arg", "sql", "--sql-dialect", "mysql, normalization_strategy=lowercase"], "dialect"),
    (["--sql-arg", " "], "--sql-arg"),
    (["--sql-arg", "sql", "--sql-max-rows", "-1"], "--sql-max-rows"),
    (["--sql-arg", "sql", "--sql-max-rows", "many"], "--sql-max-rows"),
])
def test_wrong_options_are_an_error(options, word, capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    try:
        code = cli_main(["wrap", *options, "--", "no-such-server"])
    except SystemExit as e:
        code = e.code
    assert code == 2 and word in capsys.readouterr().err
    assert not (tmp_path / ".sangop").exists()


def test_dry_run_shows_the_settings(capsys):
    assert cli_main(["wrap", "--dry-run", "--sql-arg", "sql", "--sql-arg", "query", "--sql-dialect", "Postgres", "--",
                     "x"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert (out["sql_args"], out["sql_dialect"], out["sql_max_rows"]) == (["sql", "query"], "postgres", 100)
    assert cli_main(["wrap", "--dry-run", "--sql-arg", "sql", "--sql-max-rows", "0", "--", "x"]) == 0
    assert json.loads(capsys.readouterr().out)["sql_max_rows"] == "no limit"
    assert cli_main(["wrap", "--dry-run", "--", "x"]) == 0
    assert json.loads(capsys.readouterr().out)["sql_args"] == "not checked"


# ---- the real command with a real server -----------------------------------------------------------------------------

def _env():
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    env.pop("SANGOP_LEDGER_KEY", None)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT / "src"), env.get("PYTHONPATH")]))
    return env


def run_wrap(folder, messages, *options):
    folder.mkdir(exist_ok=True)
    cmd = wrap_cli("--ledger", str(folder / "ledger.db"), *options, "--", sys.executable, str(SERVER),
                   str(folder / "shop.db"), str(folder / "seen.txt"))
    done = subprocess.run(cmd, input=b"".join(map(raw, messages)), capture_output=True, env=_env(), cwd=folder,
                          timeout=240)
    assert done.returncode == 0, done.stderr
    answers = {}
    for line in done.stdout.splitlines():
        msg = json.loads(line)
        for m in msg if isinstance(msg, list) else [msg]:
            assert m["id"] not in answers, "two answers for one id"
            answers[m["id"]] = m
    return done, answers, (folder / "seen.txt").read_bytes()


def tables(folder):
    con = sqlite3.connect(str(folder / "shop.db"))
    try:
        return [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    finally:
        con.close()


SESSION = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}},
           {"jsonrpc": "2.0", "method": "notifications/initialized"},
           {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
           call(2, "SELECT id, phone, aadhaar FROM customers LIMIT 5"), call(3, DROP),
           call(4, f"UPDATE customers SET phone = '{AADHAAR}'"), call(5, GOOD), call(6, f"VACUUM zebra '{AADHAAR}'")]


def test_end_to_end_enforce(tmp_path, capsys):
    done, answers, seen = run_wrap(tmp_path / "e", SESSION, "--mode", "enforce", "--sql-arg", "sql", "--sql-dialect", "sqlite")
    assert tables(tmp_path / "e") == ["customers"]                       # the table is still there
    assert b"DROP" not in seen and b"UPDATE" not in seen                 # and the server never saw the calls
    assert sorted(answers) == [0, 1, 2, 3, 4, 5, 6]
    assert b"zebra" not in done.stderr and AADHAAR.encode() not in done.stderr       # the SQL parser logs a VACUUM
    assert answers[3]["result"]["isError"] and "[SQL_WRITE_BLOCKED]" in answers[3]["result"]["content"][0]["text"]
    text = answers[2]["result"]["content"][0]["text"]
    assert "[PII_PHONE_IN_" in text and PHONE not in text and AADHAAR not in text
    assert b"sql_args=sql" in done.stderr
    db = tmp_path / "e" / "ledger.db"
    data = b"".join(Path(str(db) + s).read_bytes() for s in ("", "-wal") if Path(str(db) + s).exists())
    for piece in (AADHAAR, PHONE, "DROP TABLE", "UPDATE customers", "FROM customers"):
        assert piece.encode() not in data
    assert cli_main(["audit", "summary", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    assert "SQL checked by sangop wrap: 5 (2 allowed)" in out and "SQL_WRITE_BLOCKED" in out
    led = AuditLedger(str(db), read_only=True)
    try:
        s = led.summary()["proxy_sql"]
    finally:
        led.close()
    assert s == {"runs": 1, "runs_with_sql_check": 1, "checked": 5, "allowed": 2, "blocked": {"SQL_WRITE_BLOCKED": 3},
                 "would_block": {}}


def test_end_to_end_shadow_changes_nothing(tmp_path):
    _, _, seen = run_wrap(tmp_path / "s", SESSION, "--sql-arg", "sql", "--sql-dialect", "sqlite")
    assert seen == b"".join(map(raw, SESSION))
    assert tables(tmp_path / "s") == []                                  # shadow only counts: the DROP ran


def test_end_to_end_without_the_flag(tmp_path, capsys):
    done, _, seen = run_wrap(tmp_path / "n", SESSION, "--mode", "enforce")
    assert seen == b"".join(map(raw, SESSION)) and b"sql_args" not in done.stderr
    assert cli_main(["audit", "summary", "--db", str(tmp_path / "n" / "ledger.db")]) == 0
    assert "SQL checked by sangop wrap: not checked" in capsys.readouterr().out


def test_two_hundred_calls_at_once(tmp_path):
    messages = [call(i, DROP if i % 2 else GOOD) for i in range(200)]
    _, answers, seen = run_wrap(tmp_path / "m", messages, "--mode", "enforce", "--sql-arg", "sql", "--sql-dialect", "sqlite")
    assert sorted(answers) == list(range(200))
    assert all(bool(answers[i]["result"]["isError"]) == bool(i % 2) for i in answers)
    assert len(seen.splitlines()) == 100 and b"DROP" not in seen
