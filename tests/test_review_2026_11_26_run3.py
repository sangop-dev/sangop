"""Review of 26 Nov 2026, run 3.

H-C: a guarded tool that is not an ``async def`` but RETURNS an awaitable (an object with an async ``__call__``, a
plain decorator around an ``async def`` tool, a function that returns a coroutine) must have the awaited result
masked, its errors scrubbed and its ledger record right.
L-C: a frame removed from a traceback because it is live must not stay reachable through ``f_back`` of a helper
frame below it.
L-D: a traceback or frame inside a list/tuple/dict/set attribute of a re-raised exception is dropped.
All values are synthetic."""
import asyncio
import functools
import inspect
import sys
import traceback

import pytest

import sangop
from sangop.guard import SangopToolError

EMAIL = "meera.iyer@example.net"
PAN = "ABCPE1234F"
PHONE = "9876543210"
RAW = (EMAIL, PAN, PHONE)


class Abort(BaseException):
    pass


def _token():
    tok = sangop.scrub_text(EMAIL, sangop.get_vault(), "tokenize")[0]
    assert EMAIL not in tok
    return tok


def _guard():
    return sangop.guard(purpose="t", pii_mode="tokenize", detokenize_params=("owner",), detokenize_kinds=("EMAIL",))


def _rows(owner):
    return {"rows": [{"email": owner, "pan": PAN, "phone": PHONE, "note": "ok"}]}


def _locals_text(exc):
    out = []
    tb = exc.__traceback__
    while tb is not None:
        out.append(repr(tb.tb_frame.f_locals))
        tb = tb.tb_next
    te = traceback.TracebackException.from_exception(exc, capture_locals=True)
    out.append("".join(te.format()))
    return "\n".join(out)


def _back_chain_text(exc):
    """Locals of every frame reachable from the traceback, through tb_next and through f_back."""
    out, seen = [], set()
    tb = exc.__traceback__
    while tb is not None:
        f = tb.tb_frame
        while f is not None and id(f) not in seen:
            seen.add(id(f))
            out.append(repr(f.f_locals))
            f = f.f_back
        tb = tb.tb_next
    return "\n".join(out)


def _no_raw(text):
    return not any(v in text for v in RAW)


def _tool_calls():
    return [e["record"] for e in sangop.get_ledger().tail(50) if e["event"] == "tool_call"]


# --- the three forms --------------------------------------------------------------------------------------------

def _form_a(fail=False):
    class Lookup:
        __name__ = "lookup_a"

        async def __call__(self, owner):
            await asyncio.sleep(0)
            if fail:
                raise ValueError(f"bad {owner} {PAN} {PHONE}")
            return _rows(owner)

    return Lookup()


def _form_b(fail=False):
    def plain(f):
        @functools.wraps(f)
        def inner(*a, **k):
            return f(*a, **k)
        return inner

    @plain
    async def lookup_b(owner):
        await asyncio.sleep(0)
        if fail:
            raise ValueError(f"bad {owner} {PAN} {PHONE}")
        return _rows(owner)

    return lookup_b


def _form_c(fail=False):
    async def fetch(owner):
        await asyncio.sleep(0)
        if fail:
            raise ValueError(f"bad {owner} {PAN} {PHONE}")
        return _rows(owner)

    def lookup_c(owner):
        return fetch(owner)

    return lookup_c


FORMS = [pytest.param(_form_a, id="A-async-call"), pytest.param(_form_b, id="B-plain-decorator"),
         pytest.param(_form_c, id="C-returns-coroutine")]


async def _call(tool, tok):
    out = tool(tok)
    assert inspect.isawaitable(out)
    return await out


@pytest.mark.parametrize("form", FORMS)
def test_awaitable_result_is_masked(form):
    tok = _token()
    tool = _guard()(form())
    out = asyncio.run(_call(tool, tok))
    text = repr(out)
    assert _no_raw(text), text
    assert "[PII_EMAIL_" in text and "[PII_PAN_" in text and "[PII_PHONE_IN_" in text


@pytest.mark.parametrize("form", FORMS)
def test_awaitable_error_is_scrubbed(form):
    tok = _token()
    tool = _guard()(form(fail=True))

    async def main():
        try:
            await _call(tool, tok)
        except BaseException as e:  # noqa: BLE001 - checked below
            return e
        return None

    e = asyncio.run(main())
    assert isinstance(e, SangopToolError), repr(e)
    assert e.error_type == "ValueError"
    assert _no_raw(str(e)), str(e)
    assert _no_raw(_locals_text(e))


@pytest.mark.parametrize("form", FORMS)
def test_awaitable_ledger_record_is_right(form):
    tok = _token()
    tool = _guard()(form())
    before = len(_tool_calls())
    asyncio.run(_call(tool, tok))
    calls = _tool_calls()
    assert len(calls) == before + 1
    rec = calls[0]
    assert rec["outcome"] == "ok"
    assert rec["pii_found"].get("EMAIL") == 1 and rec["pii_found"].get("PAN") == 1
    assert rec["pii_found"].get("PHONE_IN") == 1

    bad = _guard()(form(fail=True))

    async def main():
        try:
            await _call(bad, tok)
        except SangopToolError:
            pass

    asyncio.run(main())
    rec = _tool_calls()[0]
    assert rec["outcome"] == "error" and rec["error_type"] == "ValueError"


def test_awaitable_base_exception_keeps_type_and_holds_no_raw_value():
    tok = _token()

    def plain(f):
        @functools.wraps(f)
        def inner(*a, **k):
            return f(*a, **k)
        return inner

    @_guard()
    @plain
    async def tool(owner):
        rows = _rows(owner)
        await asyncio.sleep(0)
        raise Abort(f"stop {rows['rows'][0]['email']}")

    async def main():
        try:
            await tool(tok)
        except Abort as e:
            return e
        return None

    e = asyncio.run(main())
    assert type(e) is Abort
    assert _no_raw(str(e))
    assert _no_raw(_locals_text(e))


def test_fastmcp_end_to_end_form_b():
    pytest.importorskip("fastmcp")
    from fastmcp import Client, FastMCP

    mcp = FastMCP("demo")
    tok = _token()
    mcp.tool(_guard()(_form_b()))

    async def go():
        async with Client(mcp) as c:
            res = await c.call_tool("lookup_b", {"owner": tok})
            return " ".join(getattr(b, "text", "") for b in res.content)

    text = asyncio.run(go())
    assert _no_raw(text), text
    assert "[PII_EMAIL_" in text


# --- controls -----------------------------------------------------------------------------------------------------

def test_control_sync_tool_returns_a_plain_value_synchronously():
    tok = _token()

    @_guard()
    def tool(owner):
        return _rows(owner)

    out = tool(tok)
    assert not inspect.isawaitable(out) and isinstance(out, dict)
    assert _no_raw(repr(out)) and "[PII_EMAIL_" in repr(out)
    assert _tool_calls()[0]["outcome"] == "ok"


def test_control_async_tool():
    tok = _token()

    @_guard()
    async def tool(owner):
        return _rows(owner)

    assert inspect.iscoroutinefunction(tool)
    out = asyncio.run(tool(tok))
    assert isinstance(out, dict) and _no_raw(repr(out)) and "[PII_PAN_" in repr(out)


def test_control_generator_tool():
    tok = _token()

    @_guard()
    def tool(owner):
        yield _rows(owner)
        yield "end"

    out = list(tool(tok))
    assert len(out) == 2 and out[1] == "end" and _no_raw(repr(out))


def test_control_async_generator_tool():
    tok = _token()

    @_guard()
    async def tool(owner):
        yield _rows(owner)
        yield "end"

    async def main():
        return [x async for x in tool(tok)]

    out = asyncio.run(main())
    assert len(out) == 2 and out[1] == "end" and _no_raw(repr(out))


def test_async_tool_returning_a_coroutine_is_awaited_one_level():
    tok = _token()

    async def fetch(owner):
        return _rows(owner)

    @_guard()
    async def tool(owner):
        return fetch(owner)

    out = asyncio.run(tool(tok))
    assert isinstance(out, dict) and _no_raw(repr(out)) and "[PII_EMAIL_" in repr(out)


def test_awaitable_nested_too_deep_is_blocked_not_passed_through():
    tok = _token()

    async def level3(owner):
        return _rows(owner)

    async def level2(owner):
        return level3(owner)

    async def level1(owner):
        return level2(owner)

    @_guard()
    def tool(owner):
        return level1(owner)

    async def main():
        try:
            out = await tool(tok)
        except sangop.SangopBlocked as e:
            return e
        return out

    out = asyncio.run(main())
    assert isinstance(out, sangop.SangopBlocked), repr(out)
    assert _no_raw(str(out))
    assert _tool_calls()[0]["outcome"] == "blocked"


# --- L-C: no live frame reachable through f_back of a helper frame ------------------------------------------------

def test_worker_coroutine_helper_frame_does_not_lead_back_to_the_worker():
    tok = _token()

    def helper(v):
        if "@" in v:
            raise Abort("job failed")
        return v.upper()

    async def worker(q):
        while True:
            fut, v = await q.get()
            last = v
            try:
                fut.set_result(helper(last))
            except BaseException as e:  # noqa: BLE001 - hand every failure to the caller
                fut.set_exception(e)

    async def main():
        loop = asyncio.get_running_loop()
        q = asyncio.Queue()
        worker_task = asyncio.ensure_future(worker(q))

        @_guard()
        async def tool(owner):
            fut = loop.create_future()
            await q.put((fut, owner))
            return await fut

        err, leaked = None, None
        try:
            await tool(tok)
        except Abort as e:
            err = e
            leaked = not _no_raw(_back_chain_text(e))
        await asyncio.sleep(0)
        fut = loop.create_future()
        await q.put((fut, "second job"))
        second = await asyncio.wait_for(fut, 2)
        alive = not worker_task.done()
        worker_task.cancel()
        await asyncio.gather(worker_task, return_exceptions=True)
        return err, leaked, second, alive

    err, leaked, second, alive = asyncio.run(main())
    assert type(err) is Abort
    assert leaked is False
    assert second == "SECOND JOB" and alive


def test_live_generator_helper_frame_does_not_lead_back_to_the_generator():
    tok = _token()
    kept = []

    def helper(v):
        raise Abort("kept " + str(len(v)))

    def keeper(v):
        s = v
        try:
            helper(s)
        except Abort as e:
            stored = e
        yield stored
        yield "more" if s else "less"

    @_guard()
    def tool(owner):
        k = keeper(owner)
        kept.append(k)
        raise next(k)

    with pytest.raises(Abort) as ei:
        tool(tok)
    assert type(ei.value) is Abort
    assert _no_raw(_back_chain_text(ei.value))
    assert next(kept[0]) == "more"


# --- L-D: tracebacks and frames inside container attributes -------------------------------------------------------

def test_traceback_or_frame_inside_a_container_attribute_is_dropped():
    tok = _token()

    def helper(owner):
        secret = owner
        raise ValueError("earlier " + secret)

    @_guard()
    def tool(owner):
        a = Abort("stop")
        try:
            helper(owner)
        except ValueError:
            tb = sys.exc_info()[2]
            a.saved = [tb]
            a.meta = {"f": tb.tb_next.tb_frame, "n": 1}
            a.pair = (tb, "x")
            a.bag = {tb, "y"}
        raise a

    with pytest.raises(Abort) as ei:
        tool(tok)
    e = ei.value

    def has_frames(v):
        if isinstance(v, (type(e.__traceback__), type(sys._getframe()))):
            return True
        if isinstance(v, dict):
            return any(has_frames(x) for x in v.values()) or any(has_frames(x) for x in v)
        if isinstance(v, (list, tuple, set, frozenset)):
            return any(has_frames(x) for x in v)
        return False

    for name in ("saved", "meta", "pair", "bag"):
        assert not has_frames(getattr(e, name, None)), name
    assert getattr(e, "meta", {}).get("n") == 1
    assert "y" in getattr(e, "bag", set())
    assert _no_raw(_locals_text(e))
