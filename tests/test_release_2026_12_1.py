"""Release 2026.12.1 checks. All values are synthetic and built at run time; no network.

* an exception group subclass that overrides ``exceptions`` cannot keep raw sub-exceptions behind the guard;
* SQL with a write hidden in a comment or a string, that another parser could read as a second statement, is
  blocked;
* a secret in a format Sangop does not know passes unchanged (a documented known limit, pinned here so the
  README stays honest);
* Sangop's own log records and warnings never carry a raw recognised value;
* ``sangop audit export | head``: a reader that closes the pipe early ends the CLI quietly with exit code 1.
"""
import asyncio
import errno
import logging
import os
import subprocess
import sys
import traceback
import warnings
from pathlib import Path

import pytest
from conftest import AADHAAR, EMAIL, GITHUB_TOKEN, PAN, PHONE

import sangop
from sangop.audit import AuditLedger
from sangop.cli import _stdout_reader_gone

ROOT = Path(__file__).resolve().parent.parent
RAW = (AADHAAR, EMAIL, GITHUB_TOKEN, PAN, PHONE)


# ---- exception group subclass that hides its parts ----------------------------------------------------------------

needs_groups = pytest.mark.skipif(sys.version_info < (3, 11), reason="exception groups are built in from 3.11")


def _shadowed_group_type():
    class Shadowed(BaseExceptionGroup):  # noqa: F821 - built in on 3.11+
        """Shows a different tuple through ``exceptions``; derive() keeps the raw stored parts."""

        @property
        def exceptions(self):
            return self.__dict__.get("_shown", ())

        @property
        def message(self):
            return "harmless"

        def derive(self, excs):
            real = BaseExceptionGroup.exceptions.__get__(self)  # noqa: F821
            g = Shadowed(BaseExceptionGroup.message.__get__(self), list(real))  # noqa: F821
            g._shown = tuple(excs)
            return g

    return Shadowed


@needs_groups
def test_group_subclass_overriding_exceptions_leaks_nothing():
    Shadowed = _shadowed_group_type()

    @sangop.guard(purpose="t")
    def tool():
        raise Shadowed(f"outer {EMAIL}", [ValueError(f"aadhaar {AADHAAR}"), KeyError(f"pan {PAN}")])

    with pytest.raises(BaseExceptionGroup) as ei:  # noqa: F821
        tool()
    group = ei.value
    real = BaseExceptionGroup.exceptions.__get__(group)  # noqa: F821
    stored_message = BaseExceptionGroup.message.__get__(group)  # noqa: F821
    match, rest = group.split(Exception)
    views = [repr(group), str(group), stored_message, *map(str, real), *map(repr, real),
             "".join(traceback.format_exception(group)), repr(match), repr(rest)]
    for parts in (match, rest):
        if parts is not None:
            views += [repr(e) for e in BaseExceptionGroup.exceptions.__get__(parts)]  # noqa: F821
    text = "\n".join(views)
    assert not [v for v in RAW if v in text]
    assert len(real) == 2 and all(isinstance(e, sangop.SangopToolError) for e in real)


@needs_groups
def test_plain_base_exception_group_still_keeps_its_type():
    """Control: a group whose stored parts are reachable normally keeps working as before."""

    @sangop.guard(purpose="t")
    def tool():
        raise BaseExceptionGroup(f"g {EMAIL}", [KeyboardInterrupt(f"k {AADHAAR}")])  # noqa: F821

    with pytest.raises(BaseExceptionGroup) as ei:  # noqa: F821
        tool()
    text = repr(ei.value) + "".join(traceback.format_exception(ei.value))
    assert EMAIL not in text and AADHAAR not in text
    assert isinstance(ei.value.exceptions[0], KeyboardInterrupt)


# ---- SQL: a write hidden from one parser, visible to another -------------------------------------------------------

# Each query is harmless to one reading and holds a second statement (a write) to another one: MySQL executable
# comments, backslash escapes in strings, PostgreSQL dollar quotes and nested comments, and a line comment ended by
# a carriage return.
HIDDEN_WRITES = {
    "mysql_executable_comment": "SELECT a FROM t /*!50000 ; DROP TABLE t */ LIMIT 5",
    "mysql_executable_comment_plain": "SELECT a FROM t /*! DELETE FROM t */ LIMIT 5",
    "backslash_in_string": "SELECT 'a\\'; DROP TABLE t; --' AS x LIMIT 5",
    "backslash_in_string_two_writes": "SELECT 'a\\'; DELETE FROM t WHERE 1=1; SELECT '' AS x LIMIT 5",
    "escape_string": "SELECT E'a\\'; DROP TABLE t; --' AS x LIMIT 5",
    "dollar_quote": "SELECT $$ ; DROP TABLE t; $$ AS x LIMIT 5",
    "tagged_dollar_quote": "SELECT $q$ ; UPDATE t SET a = 1; $q$ AS x LIMIT 5",
    "nested_block_comment": "SELECT a FROM t /* x /* ; */ DROP TABLE t; */ LIMIT 5",
    "carriage_return_ends_line_comment": "SELECT a FROM t LIMIT 5 -- c\r; DROP TABLE t",
    "hash_comment": "SELECT a FROM t LIMIT 5 # ; DROP TABLE t",
    "double_quote_identifier": "SELECT \"a\"\"; DROP TABLE t; --\" FROM t LIMIT 5",
}


@pytest.mark.parametrize("name", sorted(HIDDEN_WRITES))
def test_write_hidden_in_comment_or_string_stays_blocked_without_a_dialect(name):
    v = sangop.check_sql(HIDDEN_WRITES[name], sangop.SqlPolicy(max_rows=10))
    assert not v.allowed, name
    assert v.code and v.code != "SQL_LIMIT_REQUIRED", (name, v.code)


# With a dialect set, the guard reads the query the way that database does; the forms that database itself would
# run as a second statement stay blocked.
DIALECT_CASES = [
    ("postgres", "backslash_in_string"), ("postgres", "carriage_return_ends_line_comment"),
    ("mysql", "mysql_executable_comment"), ("mysql", "mysql_executable_comment_plain"),
    ("mysql", "backslash_in_string_two_writes"),
    ("sqlite", "backslash_in_string_two_writes"), ("sqlite", "nested_block_comment"),
]


@pytest.mark.parametrize("dialect,name", DIALECT_CASES, ids=[f"{d}-{n}" for d, n in DIALECT_CASES])
def test_write_hidden_from_another_parser_stays_blocked_for_the_dialect(dialect, name):
    v = sangop.check_sql(HIDDEN_WRITES[name], sangop.SqlPolicy(max_rows=10, dialect=dialect))
    assert not v.allowed, (dialect, name)


def test_the_guard_still_runs_nothing_when_it_blocks():
    ran = []

    @sangop.guard(purpose="t", sql_param="q", sql_policy=sangop.SqlPolicy(max_rows=10))
    def tool(q):
        ran.append(q)
        return []

    for q in HIDDEN_WRITES.values():
        with pytest.raises(sangop.SangopBlocked):
            tool(q)
    assert ran == []


# ---- a secret in an unknown format: passes unchanged (known limit) -------------------------------------------------

def _unknown_secret() -> str:
    # an in-house token format Sangop has no rule for, assembled here (no scanner-shaped literal in the file)
    return "acme" + "_live_" + "Zx9Qw7Er" + "Ty3Ui1Op" + "As6Df4Gh"


def test_secret_without_a_known_pattern_passes_unchanged_documented():
    secret = _unknown_secret()
    assert sangop.scrub_text(f"token={secret}", sangop.Vault())[0] == f"token={secret}"

    @sangop.guard(purpose="t")
    def tool():
        return {"config": f"token={secret}", "contact": EMAIL}

    out = tool()
    assert out["config"] == f"token={secret}"           # not recognised, so not masked
    assert EMAIL not in out["contact"]                   # known kinds next to it are still masked
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "**Anything else is not recognised as a secret**" in readme
    assert "reaches the model unchanged" in readme


# ---- Sangop's own log records and warnings ------------------------------------------------------------------------

def test_log_records_and_warnings_never_hold_a_raw_value(caplog, tmp_path):
    sangop.configure(ledger_path=str(tmp_path / "a.db"))
    pan_query = f"SELECT name FROM customers WHERE pan = '{PAN}' AND email = '{EMAIL}'"

    @sangop.guard(purpose="t")
    def result_tool():
        return {"aadhaar": AADHAAR, "note": f"mail {EMAIL} phone {PHONE} token {GITHUB_TOKEN}"}

    @sangop.guard(purpose="t", pii_mode="shadow")
    def shadow_tool():
        return {"pan": PAN}

    @sangop.guard(purpose="t")
    def failing_tool():
        raise ValueError(f"lookup failed for {AADHAAR} / {EMAIL}")

    @sangop.guard(purpose="t", sql_param="q", sql_policy=sangop.SqlPolicy(max_rows=10))
    def sql_tool(q):
        return []

    @sangop.guard(purpose="t")
    async def async_tool():
        return f"{PAN} {PHONE}"

    @sangop.guard(purpose="t")
    def gen_tool():
        yield {"e": EMAIL}
        raise RuntimeError(f"stream broke at {AADHAAR}")

    caplog.set_level(logging.DEBUG)                      # every logger, Sangop's and its libraries' (sqlglot)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        result_tool()
        shadow_tool()
        with pytest.raises(sangop.SangopToolError):
            failing_tool()
        for q in (pan_query + "; DROP TABLE customers", pan_query, f"SELECT ;;; '{AADHAAR}' FROM",
                  f"UPDATE customers SET email = '{EMAIL}'"):
            with pytest.raises(sangop.SangopBlocked):
                sql_tool(q)
        asyncio.run(async_tool())
        with pytest.raises(sangop.SangopToolError):
            list(gen_tool())
        sangop.scrub_text(f"{AADHAAR} {EMAIL}", sangop.Vault())
    texts = []
    for rec in caplog.records:
        texts.append(rec.getMessage())
        texts.append(repr(rec.args))
        if rec.exc_info:
            texts.append("".join(traceback.format_exception(*rec.exc_info)))
    texts += [str(w.message) for w in caught]
    blob = "\n".join(texts)
    assert not [v for v in RAW if v in blob]


# ---- CLI output into a pipe that closes early ---------------------------------------------------------------------

def test_reader_gone_detection():
    assert _stdout_reader_gone(BrokenPipeError(errno.EPIPE, "broken pipe"))
    assert not _stdout_reader_gone(OSError(errno.ENOENT, "missing"))
    if sys.platform != "win32":
        assert not _stdout_reader_gone(OSError(errno.EINVAL, "invalid"))


def test_audit_export_into_a_pipe_closed_after_the_first_line(tmp_path):
    db = tmp_path / "big.db"
    led = AuditLedger(str(db))
    try:
        for i in range(3000):                            # far more than any pipe buffer holds
            led.append("tool_call", {"tool": "t", "n": i, "note": "x" * 200})
    finally:
        led.close()
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    env.pop("SANGOP_LEDGER_KEY", None)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT / "src"), env.get("PYTHONPATH")]))
    p = subprocess.Popen([sys.executable, "-m", "sangop.cli", "audit", "export", "--db", str(db)],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=tmp_path)
    try:
        first = p.stdout.readline()
        p.stdout.close()                                 # like `| head -n 1`
        err = p.stderr.read()
        rc = p.wait(timeout=120)
    finally:
        if p.poll() is None:
            p.kill()
        p.stderr.close()
    assert first.startswith(b"{")
    assert rc == 1
    assert b"Traceback" not in err and b"BrokenPipe" not in err and b"Errno" not in err, err[-2000:]
