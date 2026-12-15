"""The recipes in docs/recipes/ are checked: their Python is in examples/recipes/ word for word, those files compile,
their `sangop` commands are accepted by the CLI, their SQL parses, and the FastMCP recipe runs end-to-end in-process
(an in-memory MCP client, no network). The PostgreSQL and MySQL recipes need no database server here: their drivers
are imported inside the tool, after the guard, so a refused query never reaches them. Synthetic values only.
"""
import asyncio
import importlib.util
import re
import shlex
import sys
import uuid
from pathlib import Path

import pytest
import sqlglot
from conftest import PHONE
from test_examples_run import offline  # noqa: F401  (fixture: loopback allowed, every other host blocked)

import sangop
from sangop import SangopBlocked
from sangop.guard import SangopToolError

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs" / "recipes"
EXAMPLES = ROOT / "examples" / "recipes"
RECIPES = ["fastmcp.md", "postgres.md", "mysql.md", "third-party-and-typescript-servers.md"]
BLOCK = re.compile(r"^```(\w*)\n(.*?)^```", re.M | re.S)


def _blocks(lang: str):
    for page in sorted(DOCS.glob("*.md")):
        for m in BLOCK.finditer(page.read_text(encoding="utf-8")):
            if m.group(1) == lang:
                yield page.name, m.group(2)


def _load(name: str, monkeypatch=None, mode=None):
    if monkeypatch is not None and mode is not None:
        monkeypatch.setenv("SANGOP_MODE", mode)
    spec = importlib.util.spec_from_file_location(f"_recipe_{name}_{uuid.uuid4().hex}", EXAMPLES / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---- the pages ----------------------------------------------------------------------------------------------------

def test_every_recipe_page_exists_and_says_what_it_covers_and_what_not():
    for name in RECIPES:
        text = (DOCS / name).read_text(encoding="utf-8")
        assert "## What this covers" in text and "## What it does not cover" in text, name
        assert re.search(r"^Status: ", text, re.M), name
    assert (DOCS / "README.md").is_file()


def test_untested_third_party_setups_say_so():
    for name in ("postgres.md", "mysql.md"):
        assert "pattern, not yet tested against a live" in (DOCS / name).read_text(encoding="utf-8"), name
    assert "not yet tested against Postgres MCP Pro" in (DOCS / "postgres.md").read_text(encoding="utf-8")
    assert "experimental" in (DOCS / "mysql.md").read_text(encoding="utf-8").split("\n", 1)[0].lower()


def test_proxy_mentions_sit_inside_marked_paragraphs_that_are_easy_to_cut():
    """The proxy is experimental; every mention of it is inside one marked paragraph per page that says so."""
    begin, end = "<!-- proxy paragraph: begin -->", "<!-- proxy paragraph: end -->"
    for page in sorted(DOCS.glob("*.md")):
        text = page.read_text(encoding="utf-8")
        outside = re.sub(re.escape(begin) + ".*?" + re.escape(end), "", text, flags=re.S)
        assert "sangop wrap" not in outside and "proxy" not in outside.lower(), page.name
        if "sangop wrap" in text:
            assert text.count(begin) == text.count(end) == 1, page.name
            inside = text.split(begin, 1)[1].split(end, 1)[0]
            assert "experimental" in inside.lower() and "not in the current release" not in inside, page.name


def test_readme_links_the_recipes():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    top = readme.split("## Try it in 10 minutes", 1)[1].split("\n## ", 1)[0]
    assert "docs/recipes/" in top


# ---- the code blocks ----------------------------------------------------------------------------------------------

def test_recipe_example_files_compile():
    files = sorted(EXAMPLES.glob("*.py"))
    assert len(files) == 3
    for f in files:
        compile(f.read_text(encoding="utf-8"), str(f), "exec")


def test_every_python_block_is_in_an_example_file_word_for_word():
    sources = [f.read_text(encoding="utf-8") for f in EXAMPLES.glob("*.py")]
    blocks = list(_blocks("python"))
    assert len(blocks) >= 6
    for page, code in blocks:
        assert any(code in src for src in sources), f"{page}: a Python block is not in examples/recipes/:\n{code}"


def test_every_sangop_command_in_the_recipes_is_accepted_by_the_cli(monkeypatch):
    from sangop import cli
    seen = []
    for name in [n for n in dir(cli) if n.startswith("cmd_")]:
        monkeypatch.setattr(cli, name, lambda args, _n=name: seen.append(_n) or 0)
    commands = [line for _, code in _blocks("bash") for line in code.splitlines() if line.startswith("sangop ")]
    assert commands
    for line in commands:
        argv = shlex.split(line.split("#", 1)[0])[1:]
        assert cli.main(argv) == 0, line                # argparse exits (SystemExit) on an unknown option
    assert len(seen) == len(commands)


@pytest.mark.parametrize("page,dialect", [("postgres.md", "postgres"), ("mysql.md", "mysql")])
def test_the_sql_in_the_recipes_parses(page, dialect):
    text = (DOCS / page).read_text(encoding="utf-8")
    blocks = [m.group(2) for m in BLOCK.finditer(text) if m.group(1) == "sql"]
    assert len(blocks) == 1
    statements = [s for s in blocks[0].split(";\n") if s.strip()]
    parsed = sqlglot.parse(blocks[0], read=dialect)
    assert len([p for p in parsed if p is not None]) == len(statements) >= 4


# ---- the FastMCP recipe, end-to-end in-process --------------------------------------------------------------------

def _call(mcp, query: str):
    from fastmcp import Client

    async def go():
        async with Client(mcp) as client:
            return await client.call_tool("run_query", {"query": query})
    return asyncio.run(go())


GOOD = "SELECT id, phone FROM orders WHERE tenant_id = 7 LIMIT 5"
NO_FILTER = "SELECT id, phone FROM orders LIMIT 5"


def test_fastmcp_recipe_shadow_mode_changes_nothing_and_counts_would_blocks(offline, monkeypatch):  # noqa: F811
    pytest.importorskip("fastmcp")
    mod = _load("fastmcp_shadow_then_enforce", monkeypatch, "shadow")
    assert _call(mod.mcp, GOOD).structured_content["result"][0]["phone"] == PHONE   # shadow: unchanged
    assert _call(mod.mcp, NO_FILTER).structured_content["result"][0]["id"] == "ORD-2026-000123"  # ran, logged
    s = sangop.get_ledger().summary()
    assert s["sql_would_block"] == {"SQL_FILTER_REQUIRED": 1} and s["sql_blocked"] == {}
    assert s["pii_found"].get("PHONE_IN") == 2 and s["verify"]["ok"] is True


def test_fastmcp_recipe_enforce_mode_masks_and_blocks(offline, monkeypatch):  # noqa: F811
    pytest.importorskip("fastmcp")
    from fastmcp.exceptions import ToolError
    mod = _load("fastmcp_shadow_then_enforce", monkeypatch, "enforce")
    row = _call(mod.mcp, GOOD).structured_content["result"][0]
    assert row["phone"].startswith("[PII_PHONE_IN_") and PHONE not in repr(row)
    assert row["id"] == "ORD-2026-000123"
    with pytest.raises(ToolError, match=r"\[SQL_FILTER_REQUIRED\]"):
        _call(mod.mcp, NO_FILTER)
    with pytest.raises(ToolError, match=r"\[SQL_MULTI_STATEMENT\]"):
        _call(mod.mcp, GOOD + "; DROP TABLE orders")
    s = sangop.get_ledger().summary()
    assert s["sql_blocked"] == {"SQL_FILTER_REQUIRED": 1, "SQL_MULTI_STATEMENT": 1} and s["verify"]["ok"] is True


# ---- the PostgreSQL and MySQL recipes: the guard, without a database ----------------------------------------------

@pytest.mark.parametrize("name,driver", [("postgres_server", "psycopg"), ("mysql_server", "pymysql")])
def test_db_recipes_import_without_their_driver_and_block_before_it(name, driver, monkeypatch):
    pytest.importorskip("fastmcp")
    monkeypatch.setitem(sys.modules, driver, None)       # importing the driver would fail: it must not be reached
    mod = _load(name)
    tool = mod.run_query
    fn = getattr(tool, "fn", tool)                       # older FastMCP returns a tool object with .fn
    for bad, code in [("COMMIT; DROP SCHEMA public CASCADE;", "SQL_MULTI_STATEMENT"),
                      ("SELECT id FROM orders WHERE tenant_id = 7", "SQL_LIMIT_REQUIRED"),
                      ("SELECT id FROM orders WHERE tenant_id = 7 LIMIT 500", "SQL_LIMIT_TOO_HIGH"),
                      ("SELECT id FROM orders LIMIT 5", "SQL_FILTER_REQUIRED"),
                      ("SELECT id FROM staff WHERE tenant_id = 7 LIMIT 5", "SQL_TABLE_NOT_ALLOWED"),
                      ("DELETE FROM orders WHERE tenant_id = 7", None)]:
        with pytest.raises(SangopBlocked) as info:
            fn(bad)
        if code:
            assert str(info.value).startswith(f"[{code}]"), (bad, str(info.value))
    with pytest.raises(SangopToolError, match="ModuleNotFoundError"):   # a query that passes reaches the driver
        fn("SELECT id FROM orders WHERE tenant_id = 7 LIMIT 5")
    assert mod.POLICY.dialect == ("postgres" if driver == "psycopg" else "mysql")


def test_mysql_recipe_refuses_mysql_comment_tricks(monkeypatch):
    pytest.importorskip("fastmcp")
    monkeypatch.setitem(sys.modules, "pymysql", None)
    tool = _load("mysql_server").run_query
    fn = getattr(tool, "fn", tool)
    for bad, code in [("SELECT id FROM orders WHERE tenant_id = 7 /*!50000 OR 1=1 */ LIMIT 5", "SQL_EXECUTABLE_COMMENT"),
                      ("SELECT id FROM orders WHERE tenant_id = 7 LIMIT 5 --x", "SQL_DASH_COMMENT"),
                      ("SELECT load_file('/etc/hosts') FROM orders WHERE tenant_id = 7 LIMIT 5", None)]:
        with pytest.raises(SangopBlocked) as info:
            fn(bad)
        if code:
            assert str(info.value).startswith(f"[{code}]"), (bad, str(info.value))
