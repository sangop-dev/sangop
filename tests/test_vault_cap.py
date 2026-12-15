"""Optional cap on the in-memory token vault (configure(vault_max_entries=...), sangop wrap --vault-max-entries).

Synthetic values only; no network.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import AADHAAR, EMAIL, PAN, wrap_cli

import sangop
from sangop.audit import AuditLedger
from sangop.cli import main as cli_main
from sangop.tokenizer import Vault, detokenize_text, scrub_text

ROOT = Path(__file__).resolve().parent.parent
FAKE = ROOT / "tests" / "fixtures" / "fake_mcp_server.py"


def _events(db, name):
    led = AuditLedger(str(db), read_only=True)
    try:
        return [r["record"] for r in led.rows() if r["event"] == name]
    finally:
        led.close()


@pytest.fixture
def ledger(tmp_path):
    db = tmp_path / "vault.db"
    yield db
    sangop.configure(ledger_path=None, run_selftest=False)


def test_default_has_no_cap_and_writes_no_event(ledger):
    sangop.configure(ledger_path=str(ledger))
    assert sangop.get_vault().max_entries is None

    @sangop.guard(purpose="test")
    def tool():
        return {"a": AADHAAR, "p": PAN, "e": EMAIL}

    out = tool()
    assert all(v.startswith("[PII_") for v in out.values())
    assert len(sangop.get_vault()) == 3 and not sangop.get_vault().is_full
    assert _events(ledger, "vault_full") == []


def test_cap_reached_redacts_new_values_and_writes_one_event(ledger):
    sangop.configure(ledger_path=str(ledger), vault_max_entries=1)

    @sangop.guard(purpose="test")
    def tool():
        return {"a": AADHAAR, "p": PAN, "e": EMAIL}

    first = tool()
    second = tool()
    assert first["a"].startswith("[PII_AADHAAR_")                 # the first value still gets a token
    assert first["p"] == "[REDACTED_PAN]" and first["e"] == "[REDACTED_EMAIL]"
    assert second == first                                         # known value keeps its token; new ones stay redacted
    assert len(sangop.get_vault()) == 1 and sangop.get_vault().is_full
    assert sangop.get_vault().reveal("[REDACTED_PAN]") is None
    full = _events(ledger, "vault_full")
    assert len(full) == 1 and full[0]["max_entries"] == 1
    assert not any(v in json.dumps(full) for v in (AADHAAR, PAN, EMAIL))


def test_clear_resets_the_vault_and_the_event(ledger):
    sangop.configure(ledger_path=str(ledger), vault_max_entries=1)
    vault = sangop.get_vault()
    old, _ = scrub_text(f"aadhaar {AADHAAR}", vault)
    assert scrub_text(f"pan {PAN}", vault)[0] == "pan [REDACTED_PAN]"
    vault.clear()
    assert len(vault) == 0 and not vault.is_full
    assert detokenize_text(old, vault) == old                      # tokens from before clear() cannot be revealed
    new, _ = scrub_text(f"pan {PAN}", vault)
    assert new.startswith("pan [PII_PAN_") and detokenize_text(new, vault) == f"pan {PAN}"
    assert scrub_text(f"aadhaar {AADHAAR}", vault)[0] == "aadhaar [REDACTED_AADHAAR]"
    assert len(_events(ledger, "vault_full")) == 2                 # once per fill


@pytest.mark.parametrize("bad", [0, -1, 1.5, "10", True])
def test_bad_cap_is_refused(bad):
    with pytest.raises(ValueError):
        Vault(max_entries=bad)
    with pytest.raises(ValueError):
        sangop.configure(ledger_path=None, run_selftest=False, vault_max_entries=bad)


def test_vault_on_full_called_once_outside_configure():
    calls = []
    v = Vault(max_entries=2, on_full=calls.append)
    out, _ = scrub_text(f"{AADHAAR} {PAN} {EMAIL} {EMAIL}", v)
    assert out.count("[PII_") == 2 and out.count("[REDACTED_EMAIL]") == 2
    scrub_text(f"other {EMAIL}", v)
    assert calls == [2]


def test_wrap_dry_run_shows_the_cap(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli_main(["wrap", "--dry-run", "--vault-max-entries", "5", "--", "no-such-server"]) == 0
    assert json.loads(capsys.readouterr().out)["vault_max_entries"] == 5
    assert cli_main(["wrap", "--dry-run", "--", "no-such-server"]) == 0
    assert json.loads(capsys.readouterr().out)["vault_max_entries"] is None
    for bad in ("0", "x"):
        with pytest.raises(SystemExit):
            cli_main(["wrap", "--dry-run", "--vault-max-entries", bad, "--", "no-such-server"])


def test_wrap_enforce_with_cap_redacts_and_logs_once(tmp_path):
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    env.pop("SANGOP_LEDGER_KEY", None)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT / "src"), env.get("PYTHONPATH")]))
    db = tmp_path / "wrap.db"
    msgs = [{"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "lookup", "arguments": {}}}
            for i in (1, 2)]
    cmd = wrap_cli("--mode", "enforce", "--ledger", str(db),
           "--vault-max-entries", "1", "--", sys.executable, str(FAKE))
    done = subprocess.run(cmd, input=b"".join(json.dumps(m).encode() + b"\n" for m in msgs), capture_output=True,
                          env=env, cwd=tmp_path, timeout=180)
    assert done.returncode == 0, done.stderr
    assert not any(v.encode() in done.stdout for v in (AADHAAR, EMAIL))
    assert b"[REDACTED_" in done.stdout and b"[PII_" in done.stdout
    assert b"vault_max_entries=1" in done.stderr
    assert len(_events(db, "vault_full")) == 1
    assert _events(db, "proxy_start")[0]["vault_max_entries"] == 1
