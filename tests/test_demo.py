"""`sangop demo` (TASK-061): runs offline, masks every synthetic value in what the model receives, blocks the three
queries, verifies its temporary ledger and leaves no file behind."""
import os
import socket
import tempfile

import pytest

import sangop.demo as demo
from sangop.cli import main as cli_main


@pytest.fixture
def run(monkeypatch, tmp_path, capsys):
    def _blocked(*a, **k):
        raise AssertionError("sangop demo attempted a network connection")
    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)
    monkeypatch.delenv("SANGOP_LEDGER_KEY", raising=False)

    made_rows, made_dirs = [], []
    real_rows, real_tmp = demo.synthetic_rows, tempfile.TemporaryDirectory

    def rows():
        made_rows.extend(real_rows())
        return made_rows

    def tmpdir(*a, **k):
        t = real_tmp(*a, **k)
        made_dirs.append(t.name)
        return t

    monkeypatch.setattr(demo, "synthetic_rows", rows)
    monkeypatch.setattr(demo.tempfile, "TemporaryDirectory", tmpdir)
    cwd = tmp_path / "cwd"          # tmp_path itself holds the ledger of the autouse fixture in conftest.py
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    code = cli_main(["demo"])
    return code, capsys.readouterr().out, made_rows, made_dirs, cwd


def _model_section(out: str) -> str:
    start = out.index("-- what the model receives:")
    return out[start:out.index("-- end of what the model receives", start)]


def test_exit_code_zero_and_tokens_shown(run):
    code, out, rows, _, _ = run
    assert code == 0
    assert "[PII_AADHAAR_" in _model_section(out)
    assert out.rstrip().splitlines()[-1] in ("Next: README → 'Try it in 10 minutes'",
                                             "Next: README -> 'Try it in 10 minutes'")


def test_three_queries_are_blocked(run):
    _, out, _, _, _ = run
    blocked = [ln for ln in out.splitlines() if ln.strip().startswith("BLOCKED:")]
    assert [ln.split("BLOCKED:", 1)[1].strip() for ln in blocked] == list(demo.BLOCKED_QUERIES)
    assert "NOT BLOCKED" not in out
    assert "queries that reached the database: 1 of 4" in out


def test_model_section_has_no_raw_synthetic_value(run):
    _, out, rows, _, _ = run
    assert len(rows) == 2
    section = _model_section(out)
    raw = [str(v) for r in rows for k, v in r.items() if k in ("aadhaar", "pan", "email", "api_key")]
    assert len(raw) == 8
    assert [v for v in raw if v in section] == []
    for kind in ("AADHAAR", "PAN", "EMAIL", "SECRET_GITHUB"):
        assert section.count(f"[PII_{kind}_") == 2


def test_ledger_verified_unkeyed_without_a_key(run):
    _, out, _, _, _ = run
    assert "OK (unkeyed):" in out and "UNKEYED" in out and "SANGOP_LEDGER_KEY" in out


def test_no_file_left_behind(run):
    _, out, _, dirs, cwd = run
    assert len(dirs) == 1 and not os.path.exists(dirs[0])
    assert list(cwd.iterdir()) == []
    assert "were deleted" in out
