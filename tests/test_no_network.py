"""Legal-safety proof: Sangop must never open a network connection."""

import socket

import pytest
from conftest import AADHAAR, GITHUB_TOKEN, PAN

import sangop
from sangop.cli import main as cli_main


@pytest.fixture
def no_network(monkeypatch):
    def _blocked(*a, **k):
        raise AssertionError("Sangop attempted a network connection")
    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


def test_everything_works_offline(no_network, tmp_path):
    sangop.configure(ledger_path=str(tmp_path / "a.db"))

    @sangop.guard(purpose="t", sql_param="q")
    def tool(q: str):
        return {"pan": PAN, "aadhaar": AADHAAR}

    tool("SELECT 1 FROM t LIMIT 1")
    assert sangop.get_ledger().verify()[0]
    (tmp_path / "f.env").write_text(f"TOKEN={GITHUB_TOKEN}\n")
    assert cli_main(["scan", str(tmp_path), "--fail-on", "none"]) == 0


def test_proxy_works_offline(no_network, tmp_path, monkeypatch):
    """`sangop wrap` in this process with sockets blocked: only pipes to the local child (the fake MCP server)."""
    import io

    import sangop.proxy
    from conftest import TEST_EXIT_GRACE_S

    # stdin ends at once here; a slow runner may need more than the 5 s default to start the child (test-only)
    monkeypatch.setattr(sangop.proxy, "EXIT_GRACE_S", TEST_EXIT_GRACE_S)
    import json
    import sys
    from pathlib import Path

    from sangop.proxy import run

    fake = Path(__file__).resolve().parent / "fixtures" / "fake_mcp_server.py"
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lookup", "arguments": {}}}
    out, err = io.BytesIO(), io.StringIO()
    code = run([sys.executable, str(fake)], mode="enforce", ledger=str(tmp_path / "p.db"),
               stdin=io.BytesIO(json.dumps(call).encode() + b"\n"), stdout=out, stderr=err)
    assert code == 0, err.getvalue()
    text = out.getvalue().decode("utf-8")
    assert "[PII_AADHAAR_" in text and AADHAAR not in text and GITHUB_TOKEN not in text
    assert sangop.get_ledger().verify()[0]
