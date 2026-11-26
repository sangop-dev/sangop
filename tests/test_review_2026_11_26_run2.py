"""Review of 26 Nov 2026, run 2: clearing the traceback locals of a BaseException that keeps its type must never close
or change a live frame of the app (a suspended coroutine or generator, a frame still running in another thread), and
no raw value may stay in any frame of the re-raised traceback. An attribute that holds a traceback or a frame is
dropped. All values are synthetic."""
import asyncio
import sys
import threading
import traceback

import pytest

import sangop

EMAIL = "meera.iyer@example.net"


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


def test_worker_coroutine_keeps_running_and_holds_no_revealed_value():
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
        async def tool(to):
            fut = loop.create_future()
            await q.put((fut, to))
            return await fut

        err, leaked = None, None
        try:
            await tool(tok)
        except Abort as e:
            err = e
            # checked now: the next job would overwrite the worker's locals
            leaked = EMAIL in _locals_text(e)
        await asyncio.sleep(0)
        alive_after_error = not worker_task.done()
        fut = loop.create_future()
        await q.put((fut, "second job"))
        try:
            second = await asyncio.wait_for(fut, 2)
        except BaseException as e:  # noqa: BLE001 - recorded and checked below
            second = repr(e)
        alive_at_end = not worker_task.done()
        worker_task.cancel()
        await asyncio.gather(worker_task, return_exceptions=True)
        return err, leaked, alive_after_error, second, alive_at_end

    err, leaked, alive_after_error, second, alive_at_end = asyncio.run(main())
    assert type(err) is Abort
    assert leaked is False
    assert alive_after_error
    assert second == "SECOND JOB"
    assert alive_at_end
    assert EMAIL not in _locals_text(err)


def test_kept_generator_is_not_closed_and_holds_no_revealed_value():
    tok = _token()
    kept = []

    def keeper(v):
        s = v
        try:
            raise Abort("kept")
        except Abort as e:
            stored = e
        yield stored
        yield "more" if s else "less"

    @_guard()
    def tool(to):
        k = keeper(to)
        kept.append(k)
        raise next(k)

    with pytest.raises(Abort) as ei:
        tool(tok)
    assert type(ei.value) is Abort
    assert EMAIL not in _locals_text(ei.value)
    assert next(kept[0]) == "more"


def test_running_thread_frame_is_not_touched_and_holds_no_revealed_value():
    tok = _token()
    box, out, threads = [], [], []
    started, release = threading.Event(), threading.Event()

    def work(v):
        s = v
        try:
            raise Abort("in thread")
        except Abort as e:
            box.append(e)
        started.set()
        release.wait(5)
        out.append(s == EMAIL)

    @_guard()
    def tool(to):
        t = threading.Thread(target=work, args=(to,))
        threads.append(t)
        t.start()
        assert started.wait(5)
        raise box[0]

    try:
        with pytest.raises(Abort) as ei:
            tool(tok)
        assert threads[0].is_alive()
        assert type(ei.value) is Abort
        assert EMAIL not in _locals_text(ei.value)
    finally:
        release.set()
        threads[0].join(5)
    assert out == [True]


def test_attribute_holding_a_traceback_or_frame_is_dropped():
    tok = _token()

    def helper(to):
        secret = to
        raise ValueError("earlier " + secret)

    @_guard()
    def tool(to):
        a = Abort("stop")
        try:
            helper(to)
        except ValueError:
            tb = sys.exc_info()[2]
            a.saved_tb = tb
            a.saved_frame = tb.tb_next.tb_frame
        raise a

    with pytest.raises(Abort) as ei:
        tool(tok)
    assert type(ei.value) is Abort
    assert getattr(ei.value, "saved_tb", None) is None
    assert getattr(ei.value, "saved_frame", None) is None
    assert EMAIL not in _locals_text(ei.value)


def test_control_finished_async_tool_keeps_its_traceback_lines():
    tok = _token()

    @_guard()
    async def tool(to):
        rows = [{"email": to}]
        assert rows[0]["email"] == EMAIL
        await asyncio.sleep(0)
        raise Abort("async")

    async def main():
        try:
            await tool(tok)
        except Abort as e:
            return e
        return None

    e = asyncio.run(main())
    assert type(e) is Abort
    assert EMAIL not in _locals_text(e)
    assert 'raise Abort("async")' in _tb_lines(e)


def test_control_finished_async_generator_tool_keeps_its_traceback_lines():
    tok = _token()

    @_guard()
    async def tool(to):
        rows = [{"email": to}]
        assert rows[0]["email"] == EMAIL
        yield "a"
        raise Abort("agen")

    async def main():
        try:
            async for _ in tool(tok):
                pass
        except Abort as e:
            return e
        return None

    e = asyncio.run(main())
    assert type(e) is Abort
    assert EMAIL not in _locals_text(e)
    assert 'raise Abort("agen")' in _tb_lines(e)


def test_control_finished_sync_tool_and_helper_keep_their_traceback_lines():
    tok = _token()

    def helper(to):
        secret = to
        raise Abort("helper " + str(len(secret)))

    @_guard()
    def tool(to):
        rows = [{"email": to}]
        helper(rows[0]["email"])

    with pytest.raises(Abort) as ei:
        tool(tok)
    assert type(ei.value) is Abort
    assert EMAIL not in _locals_text(ei.value)
    text = _tb_lines(ei.value)
    assert "helper(rows[0][\"email\"])" in text and 'raise Abort("helper "' in text
