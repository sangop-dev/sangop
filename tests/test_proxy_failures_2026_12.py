"""`sangop wrap`: a ledger that cannot be opened, a server line that cannot be read, and a tool result sent as the
answer to a list request. Synthetic values only; no network.

* the ledger cannot be opened: one clear line on stderr, a non-zero exit code, and the server is never started;
* enforce mode, a line that is not valid JSON (broken JSON, bytes that are not UTF-8, NaN): when it is clearly the
  answer to a pending request, the host gets a JSON-RPC error for that id instead of waiting; nothing of the line is in
  that error. When the id cannot be trusted, the line is dropped as before;
* an answer to ``tools/list`` that looks like a tool result is masked; real lists are not changed.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import AADHAAR, EMAIL, PAN, wrap_cli

import sangop
from sangop.proxy import UNREADABLE, UNREADABLE_CODE, Proxy

ROOT = Path(__file__).resolve().parent.parent
RAW = (AADHAAR, EMAIL, PAN)


def _env(**extra):
    env = dict(os.environ, PYTHONIOENCODING="utf-8", **extra)
    if "SANGOP_LEDGER_KEY" not in extra:
        env.pop("SANGOP_LEDGER_KEY", None)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT / "src"), env.get("PYTHONPATH")]))
    return env


def ask(p, rid, method, **params):
    p.note_client_line(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}).encode() + b"\n")


# ---- the ledger cannot be opened -----------------------------------------------------------------------------------

def _wrap_with_ledger(tmp_path, ledger, *options, **env):
    started = tmp_path / "server-started.txt"
    server = f"open({str(started)!r}, 'w').close()"
    done = subprocess.run(wrap_cli(*options, "--ledger", str(ledger), "--", sys.executable, "-c", server), input=b"",
                          capture_output=True, env=_env(**env), cwd=tmp_path, timeout=180)
    return done, started


@pytest.mark.parametrize("mode", ["shadow", "enforce"])
@pytest.mark.parametrize("case", ["folder_is_a_file", "ledger_is_a_folder", "not_a_database"])
def test_a_ledger_that_cannot_be_opened_is_one_clear_message(tmp_path, mode, case):
    if case == "folder_is_a_file":
        (tmp_path / "notes").write_text("a file, not a folder", encoding="utf-8")
        ledger = tmp_path / "notes" / "proxy.db"
    elif case == "ledger_is_a_folder":
        ledger = tmp_path / "folder.db"
        ledger.mkdir()
    else:
        ledger = tmp_path / "text.db"
        ledger.write_bytes(b"not a database\n" * 100)
    done, started = _wrap_with_ledger(tmp_path, ledger, "--mode", mode)
    err = done.stderr.decode("utf-8")
    assert done.returncode not in (0, None) and done.stdout == b""
    assert "Traceback" not in err and len(err.strip().splitlines()) == 1
    assert str(ledger) in err and "--ledger PATH" in err and "not started" in err
    assert not started.exists()


def test_a_key_that_is_too_short_is_one_clear_message(tmp_path):
    done, started = _wrap_with_ledger(tmp_path, tmp_path / "l.db", SANGOP_LEDGER_KEY="short")
    err = done.stderr.decode("utf-8")
    assert done.returncode not in (0, None) and "Traceback" not in err and "at least 16 characters" in err
    assert not started.exists()


# ---- a server line that cannot be read -----------------------------------------------------------------------------

BODY = f'"result":{{"content":[{{"type":"text","text":"{AADHAAR} {EMAIL}"}}]'.encode()
UNREADABLE_LINES = {
    "broken_json": b'{"jsonrpc":"2.0","id":7,' + BODY + b"\n",
    "broken_json_id_last": b"{" + BODY + b',,},"jsonrpc":"2.0","id":7}\n',
    "not_utf8": b'{"jsonrpc":"2.0","id":7,' + BODY + b',"x":"\xe9\xff"}}\n',
    "not_utf8_id_last": b"{" + BODY + b',"x":"\xe9\xff"},"jsonrpc":"2.0","id":7}\n',
    "nan": b'{"jsonrpc":"2.0","id":7,' + BODY + b',"structuredContent":{"score":NaN}}}\n',
    "nan_id_in_the_middle": b"{" + BODY + b',"score":NaN},"id":7,"jsonrpc":"2.0"}\n',
    "infinity": b'{"jsonrpc":"2.0","id":7,"error":{"code":1,"message":"x","data":-Infinity}}\n',
}


@pytest.mark.parametrize("name", sorted(UNREADABLE_LINES))
def test_an_unreadable_answer_becomes_an_error_for_its_id(name):
    p = Proxy("enforce")
    ask(p, 7, "tools/call", name="lookup", arguments={})
    out = p.server_line(UNREADABLE_LINES[name])
    assert json.loads(out) == {"jsonrpc": "2.0", "id": 7, "error": {"code": UNREADABLE_CODE, "message": UNREADABLE}}
    assert out.endswith(b"\n") and not any(v.encode() in out for v in RAW)
    assert not p._pending                                       # answered: not pending any more
    rec = [r["record"] for r in sangop.get_ledger().rows() if r["event"] == "proxy_non_json"]
    assert len(rec) == 1 and rec[0]["answered"] is True and not any(v in json.dumps(rec) for v in RAW)


def test_a_string_id_and_a_batch():
    p = Proxy("enforce")
    ask(p, "a-1", "tools/call", name="x")
    out = p.server_line(b'{"jsonrpc":"2.0","id":"a-1","result":{"x":NaN}}\n')
    assert json.loads(out)["id"] == "a-1"
    ask(p, 1, "tools/call", name="x")
    ask(p, 2, "tools/call", name="x")
    out = p.server_line(b'[{"jsonrpc":"2.0","id":1,"result":{"x":NaN}},{"jsonrpc":"2.0","id":2,"result":{}},'
                        b'{"jsonrpc":"2.0","id":99,"result":{}}]\n')
    assert [m["id"] for m in json.loads(out)] == [1, 2] and all("error" in m for m in json.loads(out))


@pytest.mark.parametrize("raw", [
    b"debug: customer 7 loaded\n",                                    # no JSON at all
    b'{"jsonrpc":"2.0","id":8,"result":{"x":NaN}}\n',                 # an id nobody is waiting for
    b'{"jsonrpc":"2.0","id":"' + EMAIL.encode() + b'","result":{\n',   # the "id" is data, not a pending request
    b'{"id":7,"level":"debug","seconds":NaN}\n',                      # a log line, not an answer
    b'{"log":{"result":1},"row":{"x":1,"id":7}\n',                    # the id belongs to something nested
    b'{"jsonrpc":"2.0","id":7,"result":{"rows":[1,"jsonrpc":"2.0","id":9}\n',   # two different ids
    b"\xff\xfe\x00garbage\n",
])
def test_an_id_that_cannot_be_trusted_is_dropped_as_before(raw):
    p = Proxy("enforce")
    ask(p, 7, "tools/call", name="lookup", arguments={})
    if b'"id":9' in raw:
        ask(p, 9, "tools/call", name="lookup", arguments={})
    pending = dict(p._pending)
    assert p.server_line(raw) is None and p._pending == pending


@pytest.mark.parametrize("name", sorted(UNREADABLE_LINES))
def test_shadow_still_forwards_the_original_bytes(name):
    p = Proxy("shadow")
    ask(p, 7, "tools/call", name="lookup", arguments={})
    assert p.server_line(UNREADABLE_LINES[name]) == UNREADABLE_LINES[name]


@pytest.mark.parametrize("part", ["_message", "_scrub"])
def test_the_host_is_answered_when_the_check_itself_fails(monkeypatch, part):
    import io

    from sangop import proxy as proxy_mod
    p = Proxy("enforce")
    ask(p, 7, "tools/call", name="lookup", arguments={})
    monkeypatch.setattr(p, part, lambda *a: 1 / 0)
    out = io.BytesIO()
    proxy_mod._pump_server(p, io.BytesIO(b'{"jsonrpc":"2.0","id":7,"result":{"t":"' + EMAIL.encode() + b'"}}\n'), out)
    assert json.loads(out.getvalue()) == {"jsonrpc": "2.0", "id": 7,
                                          "error": {"code": UNREADABLE_CODE, "message": UNREADABLE}}


# ---- a tool result as the answer to a list request -----------------------------------------------------------------

RESULT_SHAPES = {
    "content": {"content": [{"type": "text", "text": f"PAN {PAN}"}]},
    "structuredContent": {"structuredContent": {"email": EMAIL}},
    "contents": {"contents": [{"uri": "mem://1", "text": f"Aadhaar {AADHAAR}"}]},
    "messages": {"messages": [{"role": "user", "content": {"type": "text", "text": EMAIL}}]},
    "tools_and_content": {"tools": [], "content": [{"type": "text", "text": EMAIL}]},
}
LISTS = ["initialize", "ping", "tools/list", "prompts/list", "resources/list", "resources/templates/list"]


@pytest.mark.parametrize("method", LISTS)
@pytest.mark.parametrize("shape", sorted(RESULT_SHAPES))
def test_a_tool_result_as_the_answer_to_a_list_request_is_masked(method, shape):
    p = Proxy("enforce")
    ask(p, 1, method)
    out = p.server_line(json.dumps({"jsonrpc": "2.0", "id": 1, "result": RESULT_SHAPES[shape]}).encode() + b"\n")
    assert not any(v.encode() in out for v in RAW) and b"[PII_" in out
    rec = [r["record"] for r in sangop.get_ledger().rows() if r["event"] == "proxy_tool_result"]
    assert len(rec) == 1 and rec[0]["method"] == method and sum(rec[0]["pii_found"].values()) == 1


@pytest.mark.parametrize("method,result", [
    ("tools/list", {"tools": [{"name": "t", "description": f"e.g. {EMAIL}",
                               "inputSchema": {"type": "object", "properties": {"content": {"type": "string"}}}}],
                    "nextCursor": "c"}),
    ("prompts/list", {"prompts": [{"name": "p", "description": EMAIL}]}),
    ("resources/list", {"resources": [{"uri": f"mem://{EMAIL}", "name": "r"}]}),
    ("resources/templates/list", {"resourceTemplates": [{"uriTemplate": "mem://{id}", "name": EMAIL}]}),
    ("initialize", {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": EMAIL},
                    "instructions": EMAIL}),
    ("ping", {}),
])
def test_real_lists_are_not_changed(method, result):
    p = Proxy("enforce")
    ask(p, 1, method)
    msg = {"jsonrpc": "2.0", "id": 1, "result": result}
    assert json.loads(p.server_line(json.dumps(msg).encode() + b"\n")) == msg
