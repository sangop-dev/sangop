"""Security review of 26 Nov 2026 (M-A): a BaseException that keeps its type (asyncio.CancelledError,
KeyboardInterrupt, a library's own BaseException, a BaseExceptionGroup) must not carry the tool's own frame locals
(the revealed argument, the rows the tool read) in its traceback. All values are synthetic."""
import asyncio
import builtins
import traceback

import pytest

import sangop
from sangop.guard import SangopToolError

EMAIL = "meera.iyer@example.net"
HAS_GROUPS = hasattr(builtins, "BaseExceptionGroup")
needs_groups = pytest.mark.skipif(not HAS_GROUPS, reason="BaseExceptionGroup exists from Python 3.11")


class Abort(BaseException):
    pass


def _token():
    sangop.configure(ledger_path=None)
    tok = sangop.scrub_text(EMAIL, sangop.get_vault(), "tokenize")[0]
    assert EMAIL not in tok
    return tok


def _locals_text(exc):
    out = []
    tb = exc.__traceback__
    while tb is not None:
        out.append(repr(tb.tb_frame.f_locals))
        tb = tb.tb_next
    te = traceback.TracebackException.from_exception(exc, capture_locals=True)
    out.append("".join(te.format()))
    return "\n".join(out)


def _tb_lines(exc):
    return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))


def _guard():
    return sangop.guard(purpose="t", detokenize_params=("to",), detokenize_kinds=("EMAIL",))


def test_cancelled_error_traceback_holds_no_revealed_value():
    tok = _token()
    seen = []

    @_guard()
    async def tool(to):
        rows = [{"email": to}]
        seen.append(rows[0]["email"] == EMAIL)
        await asyncio.sleep(10)
        return rows

    async def main():
        task = asyncio.ensure_future(tool(tok))
        await asyncio.sleep(0.05)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError as e:
            return e
        return None

    e = asyncio.run(main())
    assert seen == [True]
    assert isinstance(e, asyncio.CancelledError)
    assert EMAIL not in _locals_text(e)


@needs_groups
def test_base_exception_group_traceback_holds_no_revealed_value():
    tok = _token()

    @_guard()
    def tool(to):
        rows = [{"email": to}]
        assert rows[0]["email"] == EMAIL
        raise BaseExceptionGroup("batch", [Abort("stop")])  # noqa: F821

    with pytest.raises(BaseExceptionGroup) as ei:  # noqa: F821
        tool(tok)
    assert EMAIL not in _locals_text(ei.value)
    for sub in ei.value.exceptions:
        assert EMAIL not in _locals_text(sub)
    assert "raise BaseExceptionGroup" in _tb_lines(ei.value)      # lines stay, only locals go


def test_generator_base_exception_traceback_holds_no_revealed_value():
    tok = _token()

    @_guard()
    def tool(to):
        rows = [{"email": to}]
        assert rows[0]["email"] == EMAIL
        yield "a"
        raise Abort("x")

    with pytest.raises(Abort) as ei:
        list(tool(tok))
    assert type(ei.value) is Abort
    assert EMAIL not in _locals_text(ei.value)
    assert 'raise Abort("x")' in _tb_lines(ei.value)


@needs_groups
def test_group_sub_exception_traceback_holds_no_revealed_value():
    tok = _token()

    def helper(to):
        secret = to
        raise Abort("h")

    @_guard()
    def tool(to):
        try:
            helper(to)
        except Abort as a:
            raise BaseExceptionGroup("g", [a])  # noqa: F821

    with pytest.raises(BaseExceptionGroup) as ei:  # noqa: F821
        tool(tok)
    assert EMAIL not in _locals_text(ei.value)
    subs = ei.value.exceptions
    assert len(subs) == 1 and type(subs[0]) is Abort
    assert subs[0].__traceback__ is not None
    assert EMAIL not in _locals_text(subs[0])
    assert "helper" in _tb_lines(subs[0])


def test_keyboard_interrupt_keeps_type_and_holds_no_revealed_value():
    tok = _token()

    @_guard()
    def tool(to):
        rows = [{"email": to}]
        assert rows[0]["email"] == EMAIL
        raise KeyboardInterrupt("stop")

    with pytest.raises(KeyboardInterrupt) as ei:
        tool(tok)
    assert type(ei.value) is KeyboardInterrupt
    assert EMAIL not in _locals_text(ei.value)


def test_control_value_error_is_still_a_clean_tool_error():
    tok = _token()

    @_guard()
    def tool(to):
        rows = [{"email": to}]
        assert rows[0]["email"] == EMAIL
        raise ValueError("bad " + to)

    with pytest.raises(SangopToolError) as ei:
        tool(tok)
    assert EMAIL not in repr(ei.value)
    assert EMAIL not in _locals_text(ei.value)


def test_control_cancelled_error_keeps_type_when_not_detokenized():
    sangop.configure(ledger_path=None)

    @sangop.guard(purpose="t")
    async def tool():
        await asyncio.sleep(10)

    async def main():
        task = asyncio.ensure_future(tool())
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
