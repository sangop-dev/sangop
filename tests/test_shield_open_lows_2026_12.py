"""Open LOW findings closed for 2026.12.0. All values are synthetic and built at run time.

* data: URIs are recognised in any letter case, also in strings shorter than 256 characters;
* a rules plugin that installs a list gets a snapshot (later changes to the list have no effect);
* a custom exception group whose ``derive`` copies its own fields or notes is scrubbed too;
* inside a pg_catalog.-qualified call, the names of the inner calls are checked as written;
* the self-test canary also covers e-mail addresses.
"""
import asyncio
import base64
import builtins
import re
import traceback

import pytest

import sangop
from sangop import detectors as D
from sangop import plugins
from sangop.detectors import find_all
from sangop.sqlguard import SqlPolicy, check_sql
from sangop.tokenizer import Vault, scrub_obj

EMAIL = "meera.iyer" + "@" + "example" + ".net"           # synthetic, built at run time
HAS_GROUPS = hasattr(builtins, "BaseExceptionGroup")
needs_groups = pytest.mark.skipif(not HAS_GROUPS, reason="BaseExceptionGroup exists from Python 3.11")


# ---- 1. data: URIs in any letter case ------------------------------------------------------------------------------

_PNG_SHORT = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 40).decode("ascii")


@pytest.mark.parametrize("scheme", ["data", "DATA", "Data", "DaTa", "dAtA", "daTA"])
def test_data_uri_any_case_is_blocked(scheme):
    uri = f"{scheme}:image/png;base64,{_PNG_SHORT}"
    assert len(uri) < 256                       # the short-string path, not the long base64 path
    out, _ = scrub_obj({"img": uri}, Vault(), "tokenize")
    assert out == {"img": "[SANGOP_BLOCKED: media png not scanned]"}


@pytest.mark.parametrize("scheme", ["DaTa", "dAtA"])
def test_data_uri_any_case_inside_text_is_blocked(scheme):
    text = f"see {scheme}:image/png;base64,{_PNG_SHORT} here"
    out, _ = scrub_obj({"note": text}, Vault(), "tokenize")
    assert out == {"note": "see [SANGOP_BLOCKED: media png not scanned] here"}


@pytest.mark.parametrize("text", ["metadata: ok", "update: done", "META DATA: none", "DaTa: plain words"])
def test_plain_text_with_data_word_is_unchanged(text):
    out, _ = scrub_obj({"t": text}, Vault(), "tokenize")
    assert out == {"t": text}


# ---- 2. a rules plugin that installs a list ------------------------------------------------------------------------

def _extra():
    return D.Detector("TICKET", "pii", re.compile(r"\bTKT-[0-9]{6}\b"), priority=40)


@pytest.fixture
def list_plugin():
    held = {}

    def register(api):
        lst = list(D.BASIC_DETECTORS)
        held["list"] = lst
        api.set_detectors(lst, name="list_rules", version="1")

    plugins._load_for_tests([("listy", register)])
    yield held
    plugins._load_for_tests(None)
    sangop.configure(ledger_path=None, run_selftest=False)


def _kinds(text, kinds=None):
    return {f.kind for f in find_all(text, kinds)}


def test_list_source_is_copied_when_installed(list_plugin):
    assert isinstance(D._RULES["source"], tuple)
    assert D._RULES["source"] == tuple(D.BASIC_DETECTORS)


def test_list_append_before_first_use_has_no_effect(list_plugin):
    list_plugin["list"].append(_extra())
    assert "TICKET" not in _kinds("ref TKT-123456 to " + EMAIL)
    assert "TICKET" not in _kinds("ref TKT-123456", kinds=("TICKET",))
    assert "TICKET" not in D.known_kinds()


def test_list_append_after_use_has_no_effect(list_plugin):
    assert _kinds("ref TKT-123456 to " + EMAIL) == {"EMAIL"}
    list_plugin["list"].append(_extra())
    assert _kinds("ref TKT-123456 to " + EMAIL) == {"EMAIL"}
    assert _kinds("ref TKT-123456 to " + EMAIL, kinds=("TICKET", "EMAIL")) == {"EMAIL"}


def test_callable_source_is_still_read_on_every_call():
    current = [D.BASIC_DETECTORS]

    def register(api):
        api.set_detectors(lambda: current[0], name="callable_rules", version="1")

    plugins._load_for_tests([("callable", register)])
    try:
        assert "TICKET" not in _kinds("ref TKT-123456")
        current[0] = D.BASIC_DETECTORS + (_extra(),)
        assert "TICKET" in _kinds("ref TKT-123456")
    finally:
        plugins._load_for_tests(None)
        sangop.configure(ledger_path=None, run_selftest=False)


def test_tuple_source_is_kept_as_it_is():
    rules = D.BASIC_DETECTORS + (_extra(),)

    def register(api):
        api.set_detectors(rules, name="tuple_rules", version="1")

    plugins._load_for_tests([("tuple", register)])
    try:
        assert D._RULES["source"] is rules
        assert "TICKET" in _kinds("ref TKT-123456")
    finally:
        plugins._load_for_tests(None)
        sangop.configure(ledger_path=None, run_selftest=False)


# ---- 3. custom exception groups that copy fields or notes ----------------------------------------------------------

class Stop(BaseException):
    pass


if HAS_GROUPS:
    class MyGroup(builtins.BaseExceptionGroup):
        """Stores an extra field and copies it in ``derive`` (``__init__`` is not overridden, so ``args`` also
        holds it)."""

        def __new__(cls, message, excs, query=""):
            self = super().__new__(cls, message, excs)
            self.query = query
            return self

        def derive(self, excs):
            return MyGroup(self.message, excs, self.query)

    class NoteGroup(builtins.BaseExceptionGroup):
        """Copies its notes in ``derive``."""

        def derive(self, excs):
            g = NoteGroup(self.message, excs)
            for note in getattr(self, "__notes__", ()):
                g.add_note(note)
            return g


def _query_group():
    return MyGroup("db", [Stop("x")], "SELECT * FROM users WHERE email = '" + EMAIL + "'")


def _note_group():
    g = NoteGroup("db", [Stop("x")])
    g.add_note("row " + EMAIL)
    return g


def _assert_clean(e):
    assert isinstance(e, builtins.BaseExceptionGroup)
    for value in vars(e).values():
        assert EMAIL not in repr(value)
    assert EMAIL not in repr(getattr(e, "__notes__", None))
    assert EMAIL not in repr(e.args)
    assert EMAIL not in repr(e)
    assert EMAIL not in "".join(traceback.format_exception(type(e), e, e.__traceback__))
    for sub in e.exceptions:
        assert EMAIL not in repr(sub)


def _run_sync(make):
    @sangop.guard(purpose="t")
    def tool():
        raise make()

    with pytest.raises(builtins.BaseExceptionGroup) as ei:
        tool()
    return ei.value


def _run_async(make):
    @sangop.guard(purpose="t")
    async def tool():
        await asyncio.sleep(0)
        raise make()

    async def main():
        try:
            await tool()
        except builtins.BaseExceptionGroup as e:
            return e
        return None

    return asyncio.run(main())


def _run_gen(make):
    @sangop.guard(purpose="t")
    def tool():
        yield {"n": 1}
        raise make()

    got = []
    with pytest.raises(builtins.BaseExceptionGroup) as ei:
        for item in tool():
            got.append(item)
    assert got == [{"n": 1}]
    return ei.value


@needs_groups
@pytest.mark.parametrize("run", [_run_sync, _run_async, _run_gen], ids=["sync", "async", "generator"])
@pytest.mark.parametrize("make", [_query_group, _note_group], ids=["field", "notes"])
def test_custom_group_fields_and_notes_are_scrubbed(run, make):
    sangop.configure(ledger_path=None, run_selftest=False)
    raw = make()
    assert EMAIL in repr(vars(raw)) + repr(getattr(raw, "__notes__", None))     # the raw group does carry it
    e = run(make)
    assert e is not None
    _assert_clean(e)
    assert type(e) is type(raw)                       # derive still decides the type
    assert e.message == "db"
    assert len(e.exceptions) == 1 and isinstance(e.exceptions[0], Stop)


@needs_groups
def test_custom_group_field_is_masked_not_dropped():
    sangop.configure(ledger_path=None, run_selftest=False)
    e = _run_sync(_query_group)
    assert e.query.startswith("SELECT * FROM users WHERE email = '")
    assert "[" in e.query or "<" in e.query            # a token or mask stands where the address was


@needs_groups
def test_derive_that_returns_the_raw_group_falls_back_to_a_plain_group():
    sangop.configure(ledger_path=None, run_selftest=False)

    class SelfGroup(builtins.BaseExceptionGroup):
        def derive(self, excs):
            return self                                 # ignores the scrubbed parts

    def make():
        return SelfGroup("db", [Stop("to " + EMAIL), ValueError("to " + EMAIL)])

    e = _run_sync(make)
    _assert_clean(e)
    assert len(e.exceptions) == 2


# ---- 4. names inside a pg_catalog.-qualified call are checked as written ------------------------------------------

BLOCKED_SQL = [
    "SELECT pg_catalog.lower(ucase(email)) FROM users LIMIT 5",
    "SELECT pg_catalog.lower(array_join(tags, ',')) FROM users LIMIT 5",
    "SELECT pg_catalog.abs(year(created_at)) FROM users LIMIT 5",
    "SELECT pg_catalog.lower(pg_catalog.lower(lcase(email))) FROM users LIMIT 5",
]
ALLOWED_SQL = [
    "SELECT pg_catalog.lower(upper(email)) FROM users LIMIT 5",
    "SELECT pg_catalog.lpad(name, 5, '0') FROM users LIMIT 5",
    "SELECT pg_catalog.encode(pg_catalog.sha256(email::bytea), 'hex') FROM users LIMIT 5",
]


@pytest.mark.parametrize("dialect", ["postgres", None])
@pytest.mark.parametrize("sql", BLOCKED_SQL)
def test_inner_name_in_qualified_call_is_checked_as_written(sql, dialect):
    v = check_sql(sql, SqlPolicy(dialect=dialect))
    assert v.allowed is False, v.reason
    inner = re.search(r"(ucase|array_join|year|lcase)\(", sql).group(1)
    assert inner in v.reason


@pytest.mark.parametrize("dialect", ["postgres", None])
@pytest.mark.parametrize("sql", ALLOWED_SQL)
def test_qualified_calls_with_allowed_names_stay_allowed(sql, dialect):
    v = check_sql(sql, SqlPolicy(dialect=dialect))
    assert v.allowed is True, v.reason


@pytest.mark.parametrize("dialect", ["postgres", None])
def test_qualified_lpad_length_limit_still_applies(dialect):
    v = check_sql("SELECT pg_catalog.lpad(name, 260000000, '0') FROM users LIMIT 5", SqlPolicy(dialect=dialect))
    assert v.allowed is False
    assert "lpad" in v.reason


# ---- 5. the self-test canary covers e-mail addresses ---------------------------------------------------------------

def test_selftest_canary_covers_email():
    sangop.configure(ledger_path=None, run_selftest=False)
    result = sangop.selftest()
    assert result["ok"] is True
    assert "EMAIL" in result["pii_kinds"]


def test_selftest_fails_when_email_detector_is_broken():
    broken = tuple(d for d in D.BASIC_DETECTORS if d.kind != "EMAIL")

    def register(api):
        api.set_detectors(broken, name="no_email_rules", version="1")

    plugins._load_for_tests([("broken_email", register)])
    try:
        with pytest.raises(RuntimeError, match="selftest FAILED"):
            sangop.selftest()
    finally:
        plugins._load_for_tests(None)
        sangop.configure(ledger_path=None, run_selftest=False)


# ---- 6. and 7. workflows: release timing noise, actions on Node 24 -------------------------------------------------

def _workflow(name):
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    for p in (root / ".github" / "workflows" / f"{name}.yml",
              root / "github_drafts" / "workflows" / f"{name}.yml.disabled"):
        if p.is_file():
            return p
    pytest.skip(f"{name} workflow not found")


def _step_run(path, job, name):
    yaml = pytest.importorskip("yaml")
    steps = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"][job]["steps"]
    return next(s["run"] for s in steps if s.get("name", "").startswith(name))


CALIBRATED = "tests/test_media_m0_followups.py::test_20_mb_within_the_machine_calibrated_budget"


def test_release_tests_leave_out_only_the_machine_calibrated_timing_test():
    run = _step_run(_workflow("release"), "build", "Test before building")
    pytest_lines = [ln.strip() for ln in run.splitlines() if "-m pytest" in ln]
    assert pytest_lines == ["python -m pytest -q --deselect " + CALIBRATED]


def test_ci_still_runs_the_machine_calibrated_timing_test():
    run = _step_run(_workflow("ci"), "test", "Tests")
    assert run.strip() == "python -m pytest -q"


NODE24 = {"actions/checkout": (7, 0, 1), "actions/setup-python": (7, 1, 0)}


@pytest.mark.parametrize("name", ["ci", "release"])
def test_checkout_and_setup_python_are_node24_releases(name):
    text = _workflow(name).read_text(encoding="utf-8")
    found = re.findall(r"uses:\s*(actions/(?:checkout|setup-python))@([0-9a-f]{40})\s*#\s*v(\d+)\.(\d+)\.(\d+)", text)
    assert {f[0] for f in found} == set(NODE24)
    for action, _sha, *ver in found:
        assert tuple(int(v) for v in ver) >= NODE24[action], (action, ver)
    assert "11d5960a326750d5838078e36cf38b85af677262" not in text      # checkout v4.4.0 (Node 20)
    assert "a26af69be951a213d495a4c3e4e4022e16d87065" not in text      # setup-python v5.6.0 (Node 20)


def test_no_internal_task_ids_in_detectors_comments():
    import inspect
    src = inspect.getsource(D)
    assert re.search(r"TASK-\d", src) is None
