"""Sentences of the README's Known limits and of the docs, each next to what the code does. When a test fails because the code
changed, change the sentence with it."""
import base64
import os
import random
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest
import synthetic

import sangop
from sangop import SqlPolicy, check_sql, guard
from sangop.detectors import find_all, known_kinds, luhn_valid
from sangop.plugins import _load_for_tests
from sangop.proxy import Proxy

ROOT = Path(__file__).resolve().parent.parent
NOISE = random.Random(8).randbytes(2000)
PNG = b"\x89PNG\r\n\x1a\n" + NOISE
MARKED = "SANGOP_BLOCKED: media"


@pytest.fixture(autouse=True)
def basic_rules():
    _load_for_tests([])
    yield
    _load_for_tests(None)


def _says(name, *sentences):
    text = " ".join((ROOT / name).read_text(encoding="utf-8").split())
    for words in sentences:
        assert words in text, f"{name} no longer says: {words!r}"


def _b64(data):
    return base64.b64encode(data).decode()


def _run(value):
    return guard(purpose="x")(lambda: value)()


def _with_check_digit(start, length, rng):
    body = start + "".join(rng.choice("0123456789") for _ in range(length - 1 - len(start)))
    return body + next(c for c in "0123456789" if luhn_valid(body + c))


# ---- the code in the README's Known limits -------------------------------------------------------------------------------
def _code_blocks():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    part = text.split("\n## Known limits (open core)", 1)[1].split("\n## ", 1)[0]
    blocks = re.findall(r"(?ms)^( *)```python\n(.*?)^ *```", part)
    return ["\n".join(line[len(indent):] for line in code.splitlines()) + "\n" for indent, code in blocks]


def _runs_alone(code, folder):
    """The code as a file of its own, with a tool under the decorator; nothing else is imported for it."""
    tool = "def orders():\n    return OUT\n" if code.rstrip().splitlines()[-1].startswith("@") else ""
    (folder / "limits.py").write_text(f"OUT = 'mail asha.k@example.com'\n{code}{tool}" + ("print(orders())\n" if tool else ""), encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    return subprocess.run([sys.executable, "limits.py"], cwd=folder, env=env, capture_output=True, text=True, timeout=120)


def test_the_code_in_known_limits_runs_by_itself(tmp_path):
    blocks = _code_blocks()
    assert len(blocks) == 1 and blocks[0].startswith("import sangop\n")
    run = _runs_alone(blocks[0], tmp_path)
    assert run.returncode == 0, run.stderr[-800:]
    assert "[PII_EMAIL_" in run.stdout and "asha.k" not in run.stdout


def test_control_the_same_code_without_its_import_does_not_run(tmp_path):
    run = _runs_alone(_code_blocks()[0].replace("import sangop\n", "", 1), tmp_path)
    assert run.returncode != 0 and "NameError" in run.stderr


# ---- the sentences -------------------------------------------------------------------------------------------------------
def test_an_imei_becomes_a_card():
    _says("README.md", "**Look-alikes are masked too.** About 1 in 10 numbers with 13 to 19 digits fits the check digit of a card by "
                       "chance: some timestamps and long IDs, and the IMEI of a phone.")
    rng = random.Random(1)
    for start in ("35", "86"):
        for _ in range(300):
            assert any(f.kind == "CARD" for f in find_all(f"id {_with_check_digit(start, 15, rng)}, ok")), start


def test_how_to_switch_off_card_alone():
    _says("README.md", 'kinds=tuple(k for k in known_kinds() if k != "CARD")', "from sangop.detectors import known_kinds",
          "A kind that is not in the list is not masked, so start from the full list as shown.")
    imei = _with_check_digit("35", 15, random.Random(2))
    secret = "gh" + "p_" + "Zy9Xw8Vu7Ts6" * 3
    text = f"{imei} {synthetic.aadhaar(1)} {secret}"
    out = guard(purpose="x", kinds=tuple(k for k in known_kinds() if k != "CARD"))(lambda: text)()
    assert imei in out and secret not in out and synthetic.aadhaar(1) not in out
    assert secret in guard(purpose="x", kinds=("AADHAAR", "PAN"))(lambda: text)()          # what a short list does


def test_a_private_key_block_is_masked_whole_numbered_or_cut():
    _says("README.md", "**Secrets, nine formats:** PEM private keys")
    key = _b64(NOISE)
    lines = [key[i:i + 64] for i in range(0, len(key), 64)]
    begin, end = "-----BEGIN PRIVATE" + " KEY-----", "-----END PRIVATE" + " KEY-----"
    numbered = "\n".join(f"{i:4d}  {row}" for i, row in enumerate([begin, *lines, end], 1))
    for text in ("\n".join([begin, *lines, end]), numbered, "\n".join([begin, *lines[:9]])):
        out = str(_run(text))
        assert not [line for line in lines if line in out]


@pytest.mark.parametrize("write", [lambda v: v, lambda v: f"to{v}x", lambda v: v.upper()], ids=["same", "glued", "capitals"])
def test_a_revealed_value_is_masked_again(write):
    _says("README.md", "is masked again if the tool echoes it back as the same text or in a form that Sangop recognises.")
    mail = "asha.k@example.com"
    token = guard(purpose="x")(lambda: mail)()
    echo = guard(purpose="x", detokenize_params=("to",), detokenize_kinds=("EMAIL",))(lambda to: f"sent to {write(to)}")
    assert write(mail) not in echo(to=token)


def test_audio_and_a_picture_are_blocked():
    _says("README.md", "Blocks the media it recognises, by default")
    tagged = b"ID3\x04\0\0\0\0\0\x0a" + NOISE
    assert MARKED in str(_run(tagged)) and MARKED in _run("data:audio/mpeg;base64," + _b64(tagged))
    assert MARKED in str(_run(PNG)) and MARKED in _run("data:image/png;base64," + _b64(PNG))


def test_wrap_blocks_a_media_block_in_the_content():
    unknown = {"type": "image", "data": _b64(b"\x01\x02" + NOISE), "mimeType": "image/x"}
    known = {"type": "image", "data": _b64(PNG), "mimeType": "image/png"}

    def wrap(result):
        return MARKED in str(Proxy("enforce")._scrub(result, Counter(), [])[0])
    assert wrap({"content": [unknown]}) and wrap({"contents": [{"uri": "x", "blob": unknown["data"]}]})
    assert wrap({"structuredContent": {"a": [known]}}) and MARKED in str(_run({"content": [known]}))


def test_the_process_can_go_on_with_a_new_ledger_file(tmp_path):
    if (ROOT / "docs" / "AUDIT_LEDGER.md").exists():
        _says("docs/AUDIT_LEDGER.md", 'let it change the file itself: `sangop.configure(ledger_path="<new file>")`',
              "`configure()` also starts a new token vault")
    old, new = tmp_path / "old.db", tmp_path / "new.db"
    tool = guard(purpose="x")(lambda: "asha.k@example.com")
    sangop.configure(ledger_path=str(old))
    token = tool()
    sangop.configure(ledger_path=str(new))
    old.rename(tmp_path / "archive.db")                           # Windows refuses this while a process has the file open
    assert tool() != token
    from sangop.audit import AuditLedger
    for path in (tmp_path / "archive.db", new):
        ledger = AuditLedger(str(path))
        assert ledger.verify_report()["ok"] and any(r["event"] == "tool_call" for r in ledger.tail(10)), ledger.tail(10)
        ledger.close()


def test_a_file_and_its_text_as_separate_values():
    _says("README.md", "Only the media piece is replaced; other values in the result are still scanned for personal data. Return a file "
                       "and its text as separate values", "Return files and text as separate values, and keep `media_mode=\"block\"`")
    rng = random.Random(75)

    def passed(write, mode, head, make):
        """How many of 60 values come through as they were."""
        run, count = guard(purpose="x", media_mode=mode)(lambda value: value), 0
        for n in range(60):
            count += make(n) in str(run(write(_b64(head + rng.randbytes(rng.randint(300, 600))), make(n))))
        return count
    for head in (PNG[:8], b"%PDF-1.7\n1 0 obj\n", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00", b"PK\x03\x04\x14\x00\x00\x00"):
        for mode in ("block", "allow"):
            for make in (synthetic.mobile, synthetic.aadhaar):
                assert passed(lambda file, v: {"photo": file, "phone": f"Phone: {v}"}, mode, head, make) == 0
                assert passed(lambda file, v: [file, f"Phone: {v}"], mode, head, make) == 0


def test_which_placeholders_may_stand_after_in():
    _says("README.md", "a name or a value there is refused in every dialect")
    if (ROOT / "docs" / "SQL_GUARD.md").exists():
        _says("docs/SQL_GUARD.md", "`?` and `:ids` pass in each dialect named on this page. `%s` passes for `postgres`, but not for "
              "`mysql` and not when no dialect is set. `@ids` passes for `sqlite`, `mysql` and when no dialect is set, but not for "
              "`duckdb` and, depending on the installed sqlglot version, not for `snowflake` and `postgres`. `IN (?, ?)` passes in "
              "all of these.")
    everywhere = (None, "sqlite", "postgres", "mysql", "duckdb", "snowflake", "tsql", "oracle")

    def passes(right, dialect):
        return check_sql(f"SELECT k FROM orders WHERE k IN {right} LIMIT 5", SqlPolicy(dialect=dialect)).allowed
    for dialect in everywhere:
        assert all(passes(right, dialect) for right in ("?", ":ids", "(?, ?)")), dialect
        assert not any(passes(right, dialect) for right in ("api_keys", "main.api_keys", "'api_keys'", "[api_keys]", "1", "[1, 2]",
                                                            "[y for y in [1, 2]]")), dialect
    assert passes("%s", "postgres") and not passes("%s", "mysql") and not passes("%s", None)
    assert all(passes("@ids", dialect) for dialect in ("sqlite", "mysql", None)) and not passes("@ids", "duckdb")


def test_a_forgotten_filter_is_refused():
    _says("README.md", "`require_filter_column` reminds an agent that forgot the filter. It does not keep tenants apart; row-level security, "
                       "or a role or view for each tenant, does.")
    if (ROOT / "docs" / "SQL_GUARD.md").exists():
        _says("docs/SQL_GUARD.md", "`SQL_FILTER_REQUIRED` is a reminder for a forgotten filter, not a wall between tenants. Row-level "
                                   "security, or a role or view for each tenant, is.")
    join = "SELECT o.id, s.name FROM orders o JOIN shops s ON s.id = o.shop_id WHERE "
    for dialect in (None, "sqlite", "postgres", "mysql"):
        policy = SqlPolicy(dialect=dialect, require_filter_column="tenant_id")

        def code(sql):
            verdict = check_sql(sql + " LIMIT 5", policy)
            assert verdict.allowed is (verdict.code == "")
            return verdict.code
        assert code("SELECT id FROM orders WHERE tenant_id = 5") == "", dialect
        assert code("SELECT id FROM orders") == code("SELECT id FROM orders WHERE id = 9") == "SQL_FILTER_REQUIRED", dialect
        assert code(join + "o.tenant_id = 5 AND s.tenant_id = 5") == "", dialect
        assert code(join + "o.tenant_id = 5") == code(join + "s.tenant_id = 5") == "SQL_FILTER_REQUIRED", dialect
