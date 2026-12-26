"""A value that a call reveals to its tool does not come back as it is: not in the result, not in an error, not in an item of
a generator, whatever the ``kinds`` filter says and also when no rule would recognise it where it stands."""
import asyncio
import builtins
import itertools
import json
import re
import sys

import pytest
import synthetic

import sangop
from sangop import SangopToolError, SqlPolicy, guard

PHONE = synthetic.mobile(3, start="98")
AADHAAR = synthetic.aadhaar(3)
UPI = "asha.k@" + "zqbank"                                      # a handle that is on no list: found only after "UPI"
SQL = "SELECT 1 FROM t LIMIT 1"


def _token(text):
    out = guard(purpose="t")(lambda: text)()
    return re.search(r"\[PII_\w+\]", out).group()


def _everything(e, seen=()):
    """All text an exception shows, with the exceptions inside and behind it."""
    if e is None or any(e is s for s in seen):
        return ""
    seen = (*seen, e)
    parts = [str(e), repr(e), repr(e.args), repr(vars(e)), repr(getattr(e, "__notes__", ""))]
    parts += [_everything(x, seen) for x in (e.__cause__, e.__context__, *getattr(e, "exceptions", ()))]
    return " ".join(parts)


class Stop(BaseException):
    pass


def _raise(how, p):
    group = getattr(builtins, "BaseExceptionGroup", None)
    if how == "error":
        raise ValueError(f"no delivery to {p}, {AADHAAR}")
    if how == "error, glued":
        raise ValueError(f"to{p}")
    if how == "arguments":
        raise ValueError(p, {"a": AADHAAR})
    if how == "a number":
        raise Stop(int(p) if p.isdigit() else p)
    if how == "exit code":
        raise SystemExit(int(p) if p.isdigit() else p)
    if how == "chained":
        try:
            raise OSError(p)
        except OSError as e:
            raise RuntimeError("outer") from e
    if how == "attribute":
        e = Stop("x")
        e.number, e.more = p, [{"n": f"to{p}"}]
        raise e
    if how == "base":
        raise Stop(f"no delivery to {p}")
    if how == "base, glued":
        raise KeyboardInterrupt(f"to{p}x", {"k": p})
    if how == "note" and sys.version_info >= (3, 11):
        e = Stop("x")
        e.add_note(f"to{p} {AADHAAR}")
        raise e
    if how == "group" and group is not None:
        raise group(f"g{p}", [ValueError(p), TypeError(f"to{p}"), Stop(AADHAAR + " " + p)])
    raise ValueError(p)


RAISES = ("error", "error, glued", "arguments", "a number", "exit code", "chained", "attribute", "base", "base, glued", "note",
          "group")
RETURNS = {
    "value": lambda p: p,
    "in a dict": lambda p: {"paid_to": p, "a": AADHAAR},
    "glued": lambda p: "to" + p,
    "glued on both sides": lambda p: f"ref{p}x",
    "a sentence": lambda p: f"sent to {p}.",
    "a number": lambda p: {"p": int(p) if p.isdigit() else p},
    "a key": lambda p: {p: 1},
    "bytes": lambda p: f"to{p}".encode(),
    "utf-16": lambda p: f"to{p}".encode("utf-16"),
    "json text": lambda p: json.dumps({"to": "x" + p}),
    "twice": lambda p: [p + p, (p, {p})],
}


def _calls(body, **options):
    """The four kinds of tools, each as a function that takes a token and gives back all that the caller sees."""
    @guard(**options)
    def plain(p, q=SQL):
        return body(p)

    @guard(**options)
    async def coroutine(p, q=SQL):
        return body(p)

    @guard(**options)
    def generator(p, q=SQL):
        yield "x"
        yield body(p)

    @guard(**options)
    async def async_generator(p, q=SQL):
        yield "x"
        yield body(p)

    async def drained(p):
        return [x async for x in async_generator(p)]

    return {"sync": plain, "async": lambda p: asyncio.run(coroutine(p)), "generator": lambda p: list(generator(p)),
            "async generator": lambda p: asyncio.run(drained(p))}


def _seen(call, token):
    try:
        out = call(token)
    except BaseException as e:                                  # noqa: B902
        return _everything(e)
    return repr(out) + "".join(str(x.decode("utf-16")) for x in ([out] if isinstance(out, bytes) else out if isinstance(out, list) else [])
                               if isinstance(x, bytes) and x[:2] in (b"\xff\xfe", b"\xfe\xff"))


OPTIONS = [dict(kinds=k, pii_mode=m, sql_param=s) for k, m, s in itertools.product(
    (None, ("AADHAAR",), ("EMAIL", "AADHAAR")), ("tokenize", "redact"), (None, "q"))]


@pytest.mark.parametrize("value, context, kind", [(PHONE, "{}", "PHONE_IN"), (UPI, "UPI: {}", "UPI")])
@pytest.mark.parametrize("tool", ("sync", "async", "generator", "async generator"))
@pytest.mark.parametrize("how", [*RETURNS, *RAISES])
def test_a_revealed_value_never_comes_back(how, tool, value, context, kind):
    token = _token(context.format(value))
    body = RETURNS.get(how) or (lambda p: _raise(how, p))
    for options in OPTIONS:
        call = _calls(body, purpose="x", detokenize_params=("p",), detokenize_kinds=(kind,), **options)[tool]
        seen = _seen(call, token)
        assert value not in seen, (options, synthetic.hidden(seen)[:300])
        assert AADHAAR not in seen, options


@pytest.mark.parametrize("how", RETURNS)
def test_the_ledger_never_holds_it(how, tmp_path):
    path = tmp_path / "ledger.db"
    sangop.configure(ledger_path=str(path))
    token = _token(f"UPI: {UPI}")
    for call in _calls(RETURNS[how], purpose="x", detokenize_params=("p",), detokenize_kinds=("UPI",)).values():
        _seen(call, token)
    raw = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.name.startswith("ledger.db"))
    assert b"tool_call" in raw and UPI.encode() not in raw


def test_the_same_token_comes_back():
    token = _token(PHONE)

    @guard(purpose="x", detokenize_params=("p",), detokenize_kinds=("PHONE_IN",))
    def tool(p):
        assert p == PHONE
        return ["to" + p, p]
    assert tool(token) == ["to" + token, token]
    assert sangop.get_ledger().tail(1)[0]["record"]["pii_found"] == {"PHONE_IN": 2}


def test_a_short_value_is_replaced_only_where_it_stands_alone():
    short = "ab@" + "zq"
    token = _token(f"UPI: {short}")

    @guard(purpose="x", detokenize_params=("p",), detokenize_kinds=("UPI",))
    def tool(p):
        return [p, f"id {p}, done", "c" + p, p + "rr"]
    assert tool(token) == [token, f"id {token}, done", "c" + short, short + "rr"]


def test_a_longer_value_around_it_is_masked_whole():
    """The revealed value is a part of another one: the other one is masked as before, not only the part."""
    token = _token(f"UPI: {UPI}")

    @guard(purpose="x", detokenize_params=("p",), detokenize_kinds=("UPI",))
    def tool(p):
        return f"UPI: ravi.{p}"
    out = tool(token)
    assert re.fullmatch(r"UPI: \[PII_UPI_\w+\]", out) and token not in out


def test_a_value_of_another_call_is_not_looked_for():
    _token(f"UPI: {UPI}")
    assert guard(purpose="x")(lambda: f"{UPI} x")() == f"{UPI} x"


def test_many_revealed_values():
    values = [synthetic.mobile(n) for n in range(400)]
    tokens = guard(purpose="t")(lambda: values)()

    @guard(purpose="x", detokenize_params=("p",), detokenize_kinds=("PHONE_IN",))
    def tool(p):
        return [f"to{v}" for v in p]
    assert tool(tokens) == [f"to{t}" for t in tokens]


def test_an_error_of_a_guarded_tool_inside_does_not_carry_it():
    """The tool inside masks e-mail addresses only, so its error can hold the number that the outer call revealed."""
    @guard(purpose="inner", kinds=("EMAIL",))
    def inner(p):
        raise ValueError(f"no delivery to {p}")

    @guard(purpose="outer", detokenize_params=("p",), detokenize_kinds=("PHONE_IN",))
    def outer(p):
        return inner(p)
    with pytest.raises(SangopToolError) as info:
        outer(_token(PHONE))
    assert PHONE not in _everything(info.value)


def _locals_of(e):
    out, tb = [], e.__traceback__
    while tb is not None:
        if tb.tb_frame.f_code.co_filename.replace("\\", "/").endswith("sangop/guard.py"):
            for v in tb.tb_frame.f_locals.values():
                out.append(repr(v) + repr(getattr(v, "opened", "")) + repr(getattr(v, "arguments", "")))
        tb = tb.tb_next
    return " ".join(out)


def test_no_frame_of_the_guard_keeps_it_after_an_error():
    @guard(purpose="x", detokenize_params=("p",), detokenize_kinds=("PHONE_IN",))
    def tool(p):
        raise ValueError("x")

    @guard(purpose="x", detokenize_params=("q",), detokenize_kinds=("PHONE_IN",), sql_param="q",
           sql_policy=SqlPolicy(allowed_tables=frozenset({"orders"})))
    def query(q):
        return []
    token = _token(PHONE)
    for call in (lambda: tool(token), lambda: query(f'SELECT * FROM "{token}" LIMIT 1')):
        with pytest.raises((SangopToolError, sangop.SangopBlocked)) as info:
            call()
        assert PHONE not in _locals_of(info.value) and PHONE not in _everything(info.value)
