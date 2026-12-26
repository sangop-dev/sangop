"""Sentences of the README's Known limits that were added for 2027.1.0, each next to what the code does. When a test fails
because a limit is gone, change the sentence with it."""
import base64
import random
import re
from collections import Counter
from pathlib import Path

import pytest
import synthetic

import sangop
from sangop import SqlPolicy, check_sql, guard
from sangop.detectors import BASIC_DETECTORS, find_all, known_kinds, luhn_valid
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


def test_an_imei_and_a_19_digit_sim_number_become_a_card():
    _says("README.md", "The IMEI of a phone and a 19-digit SIM number (ICCID) end in the same check digit as a card, so they are "
                       "masked as `CARD` each time** (a 20-digit ICCID is not).")
    rng = random.Random(1)
    for start, length, found in (("35", 15, True), ("86", 15, True), ("8991", 19, True), ("8991", 20, False)):
        for _ in range(300):
            number = _with_check_digit(start, length, rng)
            assert any(f.kind == "CARD" for f in find_all(f"id {number}, ok")) is found, (start, length)


def test_how_to_switch_off_card_alone():
    _says("README.md", 'kinds=tuple(k for k in known_kinds() if k != "CARD")', "from sangop.detectors import known_kinds")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    listed = re.search(r"sangop wrap --kinds (AADHAAR,[A-Z_,]+)`", readme).group(1).split(",")
    assert sorted(listed) == sorted({d.kind for d in BASIC_DETECTORS} - {"CARD"})
    imei = _with_check_digit("35", 15, random.Random(2))
    secret = "gh" + "p_" + "Zy9Xw8Vu7Ts6" * 3
    text = f"{imei} {synthetic.aadhaar(1)} {secret}"
    out = guard(purpose="x", kinds=tuple(k for k in known_kinds() if k != "CARD"))(lambda: text)()
    assert imei in out and secret not in out and synthetic.aadhaar(1) not in out
    assert secret in guard(purpose="x", kinds=("AADHAAR", "PAN"))(lambda: text)()          # what a short list does


def test_which_private_keys_are_not_masked():
    _says("README.md", "a cut block with a line number or another mark in front of each line, key lines without the `BEGIN` line, "
                       "and a key that a tool returns as a list of lines")
    key = _b64(NOISE)
    lines = [key[i:i + 64] for i in range(0, len(key), 64)]
    begin, end = "-----BEGIN PRIVATE" + " KEY-----", "-----END PRIVATE" + " KEY-----"

    def numbered(rows):
        return "\n".join(f"{i:4d}  {row}" for i, row in enumerate(rows, 1))

    def seen(value):
        out = str(_run(value))
        return sum(line in out for line in lines)
    assert seen("\n".join([begin, *lines, end])) == seen(numbered([begin, *lines, end])) == seen("\n".join([begin, *lines[:9]])) == 0
    assert seen(numbered([begin, *lines[:9]])) == 9
    assert seen([begin, *lines, end]) == seen("\n".join([*lines, end])) == len(lines)


def test_in_which_forms_a_revealed_value_is_masked_again():
    _says("README.md", "is masked again if the tool echoes it back as the same text or in a form that Sangop recognises. A "
                       "URL-encoded (`%40` for the `@`) or base64 copy of it is not masked.")
    mail, forms = "asha.k@example.com", {
        "same": lambda v: v, "glued": lambda v: f"to{v}x", "capitals": lambda v: v.upper(),
        "url": lambda v: v.replace("@", "%40"), "base64": lambda v: _b64(v.encode())}
    token = guard(purpose="x")(lambda: mail)()
    for form, write in forms.items():
        echo = guard(purpose="x", detokenize_params=("to",), detokenize_kinds=("EMAIL",))(lambda to: f"sent to {write(to)}")
        assert (write(mail) in echo(to=token)) is (form in ("url", "base64")), form


def test_which_media_is_not_recognised():
    _says("README.md", "an MP3 file without an ID3 tag, unless a `data:audio/...` URI or an MCP audio block says what it is; an "
                       "image that was turned into text as Latin-1; a `data:` URI whose bytes are percent-encoded instead of "
                       "base64; and a `data:` URI or base64 inside `bytes` or in an error message")
    tagged, bare = b"ID3\x04\0\0\0\0\0\x0a" + NOISE, b"\xff\xfb\x90\x64" + NOISE
    assert MARKED in str(_run(tagged)) and _run(bare) == bare and _run(_b64(bare)) == _b64(bare)
    assert MARKED in _run("data:audio/mpeg;base64," + _b64(bare))
    uri = "data:image/png;base64," + _b64(PNG)
    assert MARKED in str(_run(PNG)) and MARKED in _run(uri)
    percent = "data:image/png," + "".join(f"%{b:02X}" for b in PNG)
    for value in (PNG.decode("latin-1"), percent, uri.encode()):
        assert MARKED not in str(_run(value))

    def fails():
        raise ValueError(uri)
    with pytest.raises(Exception, match="ValueError") as error:
        guard(purpose="x")(fails)()
    assert MARKED not in str(error.value)


def test_where_wrap_blocks_a_media_block_whatever_its_data_is():
    _says("README.md", "an MCP image, audio or blob block in `content` or `contents` is blocked whatever its data is, but anywhere "
                       "else, `structuredContent` for example, only when the data is recognised.",
          "and the same block as a plain dict only when it is recognised.")
    unknown = {"type": "image", "data": _b64(b"\x01\x02" + NOISE), "mimeType": "image/x"}
    known = {"type": "image", "data": _b64(PNG), "mimeType": "image/png"}

    def wrap(result):
        return MARKED in str(Proxy("enforce")._scrub(result, Counter(), [])[0])
    assert wrap({"content": [unknown]}) and wrap({"contents": [{"uri": "x", "blob": unknown["data"]}]})
    assert not wrap({"structuredContent": {"a": [unknown]}}) and wrap({"structuredContent": {"a": [known]}})
    assert MARKED not in str(_run({"content": [unknown]})) and MARKED in str(_run({"content": [known]}))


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


def test_text_in_the_same_string_as_a_base64_file_is_not_checked_reliably_but_a_separate_value_is():
    _says("README.md", "Only the media piece is replaced; other values in the result are still scanned for personal data. Text in "
                       "the same string as a base64 file is a special case: return it as a separate value",
          "**Text in the same string as a base64 file is not checked reliably** (measured 25 Dec 2026). With `media_mode=\"allow\"` "
          "such text can be taken for part of the file; it then passes unscanned, like the file. With the default (`block`) it can "
          "be removed together with the file, and an Aadhaar or mobile number joined to the file by a `+` "
          "(`photo=<base64>+98XXXXXX10` in a form-encoded URL) can stay visible. Return the file and the text as separate values "
          "(`{\"photo\": ..., \"phone\": ...}`); each is then checked on its own.",
          "A `+` after another character (`hi.+98XXXXXX10`), or directly after a base64 file, is not")
    rng = random.Random(75)
    png, pdf = PNG[:8], b"%PDF-1.7\n1 0 obj\n"

    def passed(write, mode, head, make=synthetic.mobile):
        """How many of 60 values come through as they were."""
        run, count = guard(purpose="x", media_mode=mode)(lambda value: value), 0
        for n in range(60):
            count += make(n) in str(run(write(_b64(head + rng.randbytes(rng.randint(300, 600))), make(n))))
        return count
    assert passed(lambda file, v: f"Phone: {v}/{file}", "allow", pdf) and passed(lambda file, v: f"{file} {v}", "allow", png)
    for make in (synthetic.mobile, synthetic.aadhaar):
        assert passed(lambda file, v: f"photo={file}+{v}", "block", png, make)
    assert _run(f"{_b64(PNG)} {synthetic.mobile()}") == "[SANGOP_BLOCKED: media png not scanned]"       # the text goes with it
    # The advice: as separate values nothing comes through, whatever the file and the mode.
    for head in (png, pdf, b"\xff\xd8\xff\xe0\x00\x10JFIF\x00", b"PK\x03\x04\x14\x00\x00\x00"):
        for mode in ("block", "allow"):
            for make in (synthetic.mobile, synthetic.aadhaar):
                assert passed(lambda file, v: {"photo": file, "phone": f"Phone: {v}"}, mode, head, make) == 0
                assert passed(lambda file, v: [file, f"Phone: {v}"], mode, head, make) == 0


def test_the_table_rules_do_not_see_a_table_in_brackets_after_in_on_clickhouse():
    """ClickHouse itself is not run here, only the guard: the name in brackets passes, the other two forms do not."""
    _says("README.md", "It reads `x IN (name)`, round brackets included, as the whole table `name`, and the table rules, "
                       "`allowed_tables` and `denied_tables` included, do not see that.")
    for options, code in (({"denied_tables": frozenset({"api_keys"})}, "SQL_DENIED_TABLE"),
                          ({"allowed_tables": frozenset({"orders"})}, "SQL_TABLE_NOT_ALLOWED")):
        policy = SqlPolicy(dialect="clickhouse", **options)
        for right, answer in (("(api_keys)", ""), ("api_keys", "SQL_IN_TABLE"), ("(SELECT k FROM api_keys)", code)):
            verdict = check_sql(f"SELECT k FROM orders WHERE k IN {right} LIMIT 5", policy)
            assert (verdict.allowed, verdict.code) == (answer == "", answer), (right, options)


def test_which_placeholders_may_stand_after_in():
    _says("README.md", "a name or a value there is refused in every dialect", "Which placeholders pass depends on the dialect")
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


def test_the_required_filter_is_a_reminder_and_not_a_wall_between_tenants():
    _says("README.md", "are blocked (`SangopBlocked`). With `require_filter_column`, a plain query that forgot its tenant filter is "
                       "refused too; this is a reminder, not a wall between tenants (see [Known limits](#known-limits-open-core)).",
          "**`require_filter_column` is a reminder, not a wall between tenants.** It refuses a plain query that forgot the filter. "
          "It does not check which value the query asks for (`tenant_id = 9` passes just as `tenant_id = 5` does), and a query can "
          "be written so that the filter does not apply to every table it reads. Keep tenants apart in the database: row-level "
          "security, or a role or view for each tenant. For direct joins, each table needs its own qualified filter "
          "(`o.tenant_id = 5 AND s.tenant_id = 5`).")
    if (ROOT / "docs" / "SQL_GUARD.md").exists():
        _says("docs/SQL_GUARD.md", "`SQL_FILTER_REQUIRED` is a reminder for a forgotten filter, not a wall between tenants: the "
                                   "value in the filter is not checked.")
    join = "SELECT o.id, s.name FROM orders o JOIN shops s ON s.id = o.shop_id WHERE "
    for dialect in (None, "sqlite", "postgres", "mysql"):
        policy = SqlPolicy(dialect=dialect, require_filter_column="tenant_id")

        def code(sql):
            verdict = check_sql(sql + " LIMIT 5", policy)
            assert verdict.allowed is (verdict.code == "")
            return verdict.code
        for value in (5, 9):
            assert code(f"SELECT id FROM orders WHERE tenant_id = {value}") == "", (dialect, value)
        assert code("SELECT id FROM orders") == code("SELECT id FROM orders WHERE id = 9") == "SQL_FILTER_REQUIRED", dialect
        assert code(join + "o.tenant_id = 5 AND s.tenant_id = 5") == "", dialect
        assert code(join + "o.tenant_id = 5") == code(join + "s.tenant_id = 5") == "SQL_FILTER_REQUIRED", dialect
