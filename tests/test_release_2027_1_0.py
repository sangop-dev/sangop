"""Release 2027.1.0 checks: the README's own FastMCP example runs, its links work on PyPI, the known limits about
timestamps are true, ``sangop --version``, and what the docs say about the ledger's ``id``. Synthetic values only; no
network."""
import asyncio
import datetime
import random
import re
import sqlite3
from pathlib import Path

import pytest
from test_examples_run import offline  # noqa: F401  (fixture: loopback allowed, every other host blocked)

import sangop
from sangop.audit import AuditLedger
from sangop.cli import main as cli_main
from sangop.detectors import find_all

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/sangop-dev/sangop/"


def _readme():
    return (ROOT / "README.md").read_text(encoding="utf-8")


# ---- the "Protect an MCP tool" example -----------------------------------------------------------------------------

def test_the_readme_mcp_example_runs_as_it_is(offline, tmp_path, monkeypatch):  # noqa: F811
    pytest.importorskip("fastmcp")
    from fastmcp import Client
    from fastmcp.exceptions import ToolError
    m = re.search(r"<!-- readme-mcp-example:code -->\s*```python\n(.*?)```", _readme(), re.S)
    assert m and "\n    ...\n" not in m.group(1)
    monkeypatch.chdir(tmp_path)                                 # the example's ledger path is relative
    space = {}
    exec(compile(m.group(1), "readme-example", "exec"), space)  # noqa: S102 - our own README text

    async def go(query):
        async with Client(space["mcp"]) as client:
            return await client.call_tool("run_query", {"query": query})

    row = asyncio.run(go("SELECT id, aadhaar FROM customers WHERE tenant_id = 5 LIMIT 1")).structured_content["result"][0]
    assert row["id"] == 7 and row["aadhaar"].startswith("[PII_AADHAAR_")
    for bad in ("DROP TABLE customers", "SELECT id FROM customers LIMIT 1"):
        with pytest.raises(ToolError, match=r"\[SQL_"):
            asyncio.run(go(bad))
    assert (tmp_path / ".sangop" / "audit.db").is_file()


# ---- links -----------------------------------------------------------------------------------------------------------

def test_readme_links_work_without_the_repository_next_to_them():
    """PyPI shows the README alone: every link is absolute or points inside the page, and a link to a file of this
    repository names one that exists."""
    links = re.findall(r"\]\(([^)\s]+)\)", _readme())
    assert len(links) > 20
    assert not [t for t in links if not t.startswith(("https://", "#"))]
    here = [t for t in links if t.startswith(REPO)]
    assert len(here) > 10
    for t in here:
        kind, _, path = t[len(REPO):].partition("/main/")
        if kind not in ("blob", "tree"):
            continue                                             # for example the issues page
        path = path.split("#")[0]
        target = ROOT / path
        if path.startswith(".github/workflows/") and not (ROOT / ".github").is_dir():
            target = ROOT / "github_drafts" / "workflows" / (Path(path).name + ".disabled")   # not switched on here
        assert target.is_file() if kind == "blob" else target.is_dir(), t


# ---- known limits: numbers that look like cards ----------------------------------------------------------------------

def _share(make, n):
    return sum(bool(find_all(make())) for _ in range(n)) / n


def test_timestamps_look_like_cards_about_one_time_in_ten():
    rnd = random.Random(20270101)
    start = datetime.datetime(2025, 1, 1)

    def epoch_ms():
        return str(rnd.randrange(1_735_689_600_000, 1_830_297_600_000))

    def compact():
        return (start + datetime.timedelta(seconds=rnd.randrange(3 * 365 * 86400))).strftime("%Y%m%d%H%M%S")

    assert 0.08 < _share(epoch_ms, 5000) < 0.12 and 0.08 < _share(compact, 5000) < 0.12
    for digits in range(13, 20):
        assert 0.07 < _share(lambda: str(rnd.randrange(10 ** (digits - 1), 10 ** digits)), 3000) < 0.13  # noqa: B023
    text = " ".join(_readme().split())
    assert ("About 1 in 10 numbers with 13 to 19 digits fits the check digit of a card by chance: some timestamps and long IDs, "
            "and the IMEI of a phone.") in text


def test_the_advice_in_the_known_limit_helps(offline):  # noqa: F811
    """A typed FastMCP result fails its validation when a number becomes a token; leaving CARD out of ``kinds``, or
    shadow mode, does not change the number."""
    pytest.importorskip("fastmcp")
    from typing import TypedDict

    from fastmcp import Client, FastMCP
    rnd = random.Random(5)
    stamp = next(n for n in iter(lambda: rnd.randrange(1_735_689_600_000, 1_830_297_600_000), None) if find_all(str(n)))
    if __import__("sys").version_info < (3, 12):
        from typing_extensions import TypedDict  # noqa: F811 - pydantic asks for it before 3.12
    Row = TypedDict("Row", {"id": int, "created_ms": int})
    from sangop.detectors import known_kinds
    text = " ".join(_readme().split())
    assert '@sangop.guard(purpose="orders", kinds=tuple(k for k in known_kinds() if k != "CARD"))' in text
    assert "A masked integer becomes text, so a tool with a typed result can then fail its output check." in text
    named = tuple(k for k in known_kinds() if k != "CARD")
    assert "CARD" not in named and len(named) >= 16
    mcp = FastMCP("t")
    options = {"default": {}, "named_kinds": {"kinds": named}, "shadow": {"pii_mode": "shadow"}}
    for name, extra in options.items():
        def tool():
            return [{"id": 1, "created_ms": stamp}]
        tool.__name__, tool.__annotations__ = name, {"return": list[Row]}
        mcp.tool(sangop.guard(purpose="t", **extra)(tool))

    async def go(name):
        async with Client(mcp) as client:
            return (await client.call_tool(name, {})).structured_content["result"][0]["created_ms"]

    assert asyncio.run(go("named_kinds")) == stamp and asyncio.run(go("shadow")) == stamp
    with pytest.raises(Exception, match="integer"):
        asyncio.run(go("default"))


# ---- version, docstrings, stability ----------------------------------------------------------------------------------

def test_version_flag_prints_what_the_version_command_prints(capsys):
    assert cli_main(["version"]) == 0
    said = capsys.readouterr().out
    with pytest.raises(SystemExit) as info:
        cli_main(["--version"])
    assert info.value.code == 0 and capsys.readouterr().out == said == sangop.__version__ + "\n"


def test_docstrings_name_the_key_and_the_anchor():
    import sangop.audit
    for doc in (sangop.__doc__, sangop.audit.__doc__):
        assert "tamper-evident with a key and anchor" in " ".join(doc.split())


def test_stability_section_matches_what_is_done():
    part = " ".join(_readme().split("## Stability and versioning", 1)[1].split("\n## ", 1)[0].split())
    assert "a monthly release can add new features" in part
    assert "only for a security fix or an install that does not work" in part


# ---- docs/AUDIT_LEDGER.md: what the anchor adds ------------------------------------------------------------------------

def test_the_anchor_shows_a_row_with_another_id(tmp_path):
    key = "Zq7" + "Lm2Xc9Vb4" + "Nn8Aa1Ss6Dd3" + "Ff5Gg0Hh" + "Jk"
    db = tmp_path / "l.db"
    led = AuditLedger(str(db), key=key)
    for i in range(4):
        led.append("tool_call", {"n": i})
    anchor = led.anchor()
    led.close()
    con = sqlite3.connect(str(db))
    con.execute("UPDATE events SET id = id + 1000")
    con.commit()
    con.close()
    led = AuditLedger(str(db), key=key, read_only=True)
    try:
        assert led.verify_report(anchor=anchor)["ok"] is False
    finally:
        led.close()
    text = " ".join((ROOT / "docs" / "AUDIT_LEDGER.md").read_text(encoding="utf-8").split())
    assert "an anchor names it" in text and "older copy of the file was put back" in text
