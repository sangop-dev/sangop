"""`sangop wrap` (experimental basic stdio proxy). Synthetic values only; no network (pipes to a local child only).

The fake server is tests/fixtures/fake_mcp_server.py. Every run goes through the real CLI in a subprocess, the way a
host (Claude Desktop, Cursor) would start it.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import AADHAAR, EMAIL, GITHUB_TOKEN, wrap_cli

from sangop.audit import AuditLedger
from sangop.cli import main as cli_main
from sangop.proxy import MAX_LINE, TOO_LARGE, Proxy

ROOT = Path(__file__).resolve().parent.parent
FAKE = ROOT / "tests" / "fixtures" / "fake_mcp_server.py"
RAW = (AADHAAR, EMAIL, GITHUB_TOKEN)


def _env():
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    env.pop("SANGOP_LEDGER_KEY", None)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT / "src"), env.get("PYTHONPATH")]))
    return env


def call(rid, name):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": name, "arguments": {}}}


def req(rid, method, **params):
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}


def _input(messages):
    return b"".join(m if isinstance(m, bytes) else json.dumps(m).encode() + b"\n" for m in messages)


def wrap(tmp_path, messages, *options, mode="shadow"):
    db = tmp_path / f"proxy_{mode}.db"
    cmd = wrap_cli("--mode", mode, "--ledger", str(db), *options,
           "--", sys.executable, str(FAKE))
    done = subprocess.run(cmd, input=_input(messages), capture_output=True, env=_env(), cwd=tmp_path, timeout=180)
    return done, db


def direct(tmp_path, messages):
    done = subprocess.run([sys.executable, str(FAKE)], input=_input(messages), capture_output=True, env=_env(),
                          cwd=tmp_path, timeout=180)
    assert done.returncode == 0, done.stderr
    return done.stdout


def by_id(stdout):
    out = {}
    for line in stdout.splitlines():
        msg = json.loads(line)
        for m in msg if isinstance(msg, list) else [msg]:
            out[json.dumps(m.get("id"))] = m
    return out


def rows(db):
    led = AuditLedger(str(db), read_only=True)
    try:
        return list(led.rows())
    finally:
        led.close()


SESSION = [req(1, "initialize"), req(2, "tools/list"), call("a", "lookup"), call(3, "fail"), call(4, "image"),
           req(5, "resources/read", uri="mem://customer/1"), call(6, "notify"),
           {"jsonrpc": "2.0", "method": "notifications/initialized"}]


def test_shadow_forwards_byte_identical_and_counts(tmp_path):
    done, db = wrap(tmp_path, SESSION)
    assert done.returncode == 0, done.stderr
    assert done.stdout == direct(tmp_path, SESSION)            # nothing changed, CRLF and spacing included
    results = [r["record"] for r in rows(db) if r["event"] == "proxy_tool_result"]
    assert len(results) == 5 and {r["mode"] for r in results} == {"shadow"}
    lookup = next(r for r in results if r["tool"] == "lookup")
    assert lookup["pii_found"] == {"AADHAAR": 2, "EMAIL": 2, "SECRET_GITHUB": 1}
    media = [r["record"] for r in rows(db) if r["event"] == "media_blocked"]
    assert media and media[0]["shadow"] is True and media[0]["kind"] == "png"
    assert b"mode=shadow" in done.stderr and b"would mask" in done.stderr


def test_enforce_masks_results_errors_and_media(tmp_path):
    done, db = wrap(tmp_path, SESSION, mode="enforce")
    assert done.returncode == 0, done.stderr
    got = by_id(done.stdout)
    for rid in ('"a"', "3", "4", "5"):
        text = json.dumps(got[rid])
        assert not any(v in text for v in RAW), rid
    assert "[PII_AADHAAR_" in got['"a"']["result"]["content"][0]["text"]
    assert got['"a"']["result"]["structuredContent"]["email"].startswith("[PII_EMAIL_")
    err = got["3"]["error"]
    assert err["code"] == -32000 and "[PII_EMAIL_" in err["message"] and "[PII_AADHAAR_" in err["data"]["aadhaar"]
    assert got["4"]["result"]["content"][0] == {"type": "text", "text": "[SANGOP_BLOCKED: media png not scanned]"}
    # one Vault for the proxy's lifetime: the same value gets the same token in every result
    token = got['"a"']["result"]["structuredContent"]["email"]
    assert token in err["message"] and token in got["5"]["result"]["contents"][0]["text"]
    assert [r["record"]["kind"] for r in rows(db) if r["event"] == "media_blocked"] == ["png"]


def test_other_messages_pass_unchanged_in_enforce(tmp_path):
    done, _ = wrap(tmp_path, SESSION, mode="enforce")
    plain = direct(tmp_path, SESSION).splitlines()
    proxied = [json.loads(line) for line in done.stdout.splitlines()]
    for line in plain:
        msg = json.loads(line)
        if msg.get("id") in (1, 2) or msg.get("method") == "notifications/message":
            assert msg in proxied            # initialize, tools/list, notification: same content (enforce re-serializes)
    assert EMAIL in by_id(done.stdout)["2"]["result"]["tools"][0]["description"]


def test_string_and_integer_ids_are_different_requests(tmp_path):
    done, _ = wrap(tmp_path, [req(8, "tools/list"), call("8", "lookup"), call(9, "lookup"), call("x", "lookup")],
                   mode="enforce")
    got = by_id(done.stdout)
    assert EMAIL in json.dumps(got["8"])                         # tools/list id 8: unchanged
    for rid in ('"8"', "9", '"x"'):
        assert not any(v in json.dumps(got[rid]) for v in RAW), rid
    assert got['"8"']["id"] == "8" and got["9"]["id"] == 9


def test_batch_is_handled_element_wise(tmp_path):
    done, _ = wrap(tmp_path, [[call(10, "lookup"), req(11, "tools/list")]], mode="enforce")
    batch = json.loads(done.stdout.splitlines()[0])
    assert isinstance(batch, list) and [m["id"] for m in batch] == [10, 11]
    assert not any(v in json.dumps(batch[0]) for v in RAW)
    assert EMAIL in json.dumps(batch[1])


@pytest.mark.parametrize("mode", ["enforce", "shadow"])
def test_non_json_line(tmp_path, mode):
    done, db = wrap(tmp_path, [call(12, "garbage")], mode=mode)
    assert done.returncode == 0, done.stderr
    forwarded = b"debug print" in done.stdout
    assert forwarded is (mode == "shadow")
    assert json.loads(done.stdout.splitlines()[-1])["id"] == 12
    ev = [r["record"] for r in rows(db) if r["event"] == "proxy_non_json"]
    assert ev and set(ev[0]) == {"mode", "length"} and ev[0]["length"] > 0


def test_size_limit_enforce_and_shadow(tmp_path):
    done, db = wrap(tmp_path, [call(20, "huge"), call("t", "huge_tail"), call(22, "lookup")], mode="enforce")
    assert done.returncode == 0, done.stderr
    got = by_id(done.stdout)
    for rid in ("20", '"t"'):
        assert got[rid]["error"]["message"] == TOO_LARGE
    assert "result" in got["22"] and len(done.stdout) < 1024 * 1024
    ev = [r["record"] for r in rows(db) if r["event"] == "proxy_too_large"]
    assert len(ev) == 2 and all(e["id_found"] and e["length"] > MAX_LINE for e in ev)
    done, _ = wrap(tmp_path, [call(23, "huge")])
    assert len(done.stdout) > MAX_LINE and json.loads(done.stdout)["id"] == 23


def test_media_allow_passes_image_unscanned(tmp_path):
    done, db = wrap(tmp_path, [call(30, "image")], "--media-mode", "allow", mode="enforce")
    content = by_id(done.stdout)["30"]["result"]["content"]
    assert content[0]["type"] == "image" and content[0]["data"].startswith("iVBORw0KGgo")
    assert "[PII_EMAIL_" in content[1]["text"]
    names = [r["event"] for r in rows(db)]
    assert "media_unscanned" in names and "media_allow_default" in names and "media_blocked" not in names


def test_kinds_filter(tmp_path):
    done, _ = wrap(tmp_path, [call(31, "lookup")], "--kinds", "EMAIL", mode="enforce")
    text = by_id(done.stdout)["31"]["result"]["content"][0]["text"]
    assert EMAIL not in text and AADHAAR in text


def test_child_exit_code_propagates_while_client_is_open(tmp_path):
    cmd = wrap_cli("--ledger", str(tmp_path / "q.db"),
           "--", sys.executable, str(FAKE))
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_env(),
                         cwd=tmp_path)
    try:
        p.stdin.write(_input([call(40, "quit")]))
        p.stdin.flush()
        assert p.wait(timeout=120) == 3                          # stdin still open: the child's exit ends the proxy
        assert json.loads(p.stdout.read().splitlines()[0])["id"] == 40
    finally:
        if p.poll() is None:
            p.kill()
        p.stdin.close()
        p.stdout.close()
        p.stderr.close()
    rec = [r["record"] for r in rows(tmp_path / "q.db") if r["event"] == "proxy_exit"]
    assert rec[0]["exit_code"] == 3 and rec[0]["reason"] == "child_exit"


def test_missing_server_command_exits_127(tmp_path):
    cmd = wrap_cli("--ledger", str(tmp_path / "m.db"), "--",
           str(tmp_path / "no-such-server"))
    done = subprocess.run(cmd, input=b"", capture_output=True, env=_env(), cwd=tmp_path, timeout=120)
    assert done.returncode == 127 and b"cannot start the server" in done.stderr and done.stdout == b""


def test_dry_run_starts_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli_main(["wrap", "--dry-run", "--mode", "enforce", "--kinds", "EMAIL", "--",
                     "no-such-server", "--flag"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["command"] == ["no-such-server", "--flag"] and out["mode"] == "enforce" and out["kinds"] == ["EMAIL"]
    assert out["ledger"].endswith("proxy_audit.db") and not (tmp_path / ".sangop").exists()
    assert cli_main(["wrap", "--dry-run", "--kinds", "NO_SUCH_KIND", "--", "x"]) == 2
    assert cli_main(["wrap", "--mode", "enforce"]) == 2


def test_ledger_never_holds_raw_values(tmp_path):
    for mode in ("enforce", "shadow"):
        _, db = wrap(tmp_path, SESSION + [call(50, "garbage")], mode=mode)
        all_rows = rows(db)
        assert any(r["event"] == "proxy_tool_result" for r in all_rows)
        dumped = json.dumps(all_rows)
        assert not any(v in dumped for v in RAW), mode
        for suffix in ("", "-wal"):
            f = Path(str(db) + suffix)
            if f.exists():
                assert not any(v.encode() in f.read_bytes() for v in RAW)
        led = AuditLedger(str(db))
        try:
            assert led.verify()[0]
        finally:
            led.close()


def test_startup_line_on_stderr_never_stdout(tmp_path):
    done, _ = wrap(tmp_path, [req(1, "initialize")])
    assert b"sangop wrap (experimental): mode=shadow" in done.stderr
    assert b"sangop wrap" not in done.stdout and json.loads(done.stdout)["id"] == 1
    assert b"--" not in done.stderr.split(b"server=")[1].split(b" ")[0]    # program name only, no arguments


def test_default_exit_grace_is_unchanged_and_tests_use_a_longer_one():
    """The proxy still stops the server 5 s after the client closes stdin; the tests alone wait longer (slow CI)."""
    import sangop.proxy
    from conftest import TEST_EXIT_GRACE_S

    assert sangop.proxy.EXIT_GRACE_S == 5.0
    assert TEST_EXIT_GRACE_S > sangop.proxy.EXIT_GRACE_S
    cmd = wrap_cli("--dry-run", "--", "no-such-server")
    assert cmd[cmd.index("wrap") - 1] == str(TEST_EXIT_GRACE_S)


def test_proxy_object_without_pipes():
    """The message logic directly. Since the review of 14 Dec 2026 (M-P1) unknown ids and second answers are checked too."""
    p = Proxy("enforce")
    line = json.dumps({"jsonrpc": "2.0", "id": 99, "result": {"text": EMAIL}}).encode() + b"\n"
    assert EMAIL.encode() not in p.server_line(line)             # no matching client request: checked (fail closed)
    p.note_client_line(json.dumps(call(1, "lookup")).encode())
    out = p.server_line(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"text": EMAIL}}).encode() + b"\n")
    assert EMAIL.encode() not in out and out.endswith(b"\n")
    assert EMAIL.encode() not in p.server_line(line.replace(b"99", b"1"))      # id 1 is answered already: checked
    assert p.server_line(b"\n") == b"\n" and p.server_line(b"NaN\n") is None
    p.note_client_line(b"not json")
    p.note_client_line(json.dumps(call(2, "x")).encode())
    head = b'{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"xxxx'
    assert json.loads(p.too_large(head, b'xxxx"}]}}\n', MAX_LINE + 1))["error"]["message"] == TOO_LARGE
    assert p.too_large(b'{"result":{"x":"', b'yyy"}}\n', MAX_LINE + 1) is None      # no id found: nothing sent
    with pytest.raises(ValueError):
        Proxy("redact")


@pytest.mark.parametrize("mode", ["enforce", "shadow"])
def test_an_error_while_checking_a_line_fails_closed_in_enforce(mode, monkeypatch):
    import io

    import sangop
    from sangop import proxy as proxy_mod

    p = Proxy(mode)

    def boom(line):
        raise RuntimeError("checker failed")
    monkeypatch.setattr(p, "server_line", boom)
    out = io.BytesIO()
    line = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"text": EMAIL}}).encode() + b"\n"
    proxy_mod._pump_server(p, io.BytesIO(line + line), out)          # the pump keeps going after the error
    assert out.getvalue() == (b"" if mode == "enforce" else line + line)
    ev = [r["record"] for r in sangop.get_ledger().rows() if r["event"] == "proxy_error"]
    assert len(ev) == 2 and ev[0] == {"mode": mode, "error_type": "RuntimeError", "length": len(line)}
