"""Security review of 19 Nov 2026: bounded e-mail / UPI matching (H1), exception groups (M1), traceback locals (M2),
unusual exception attributes (L1). All values are synthetic."""
import asyncio
import builtins
import sys
import time
import traceback

import pytest
import synthetic

import sangop
from sangop import find_all
from sangop.detectors import rules_info
from sangop.guard import SangopToolError

EMAIL = "asha.rao@example.org"
HAS_GROUPS = hasattr(builtins, "BaseExceptionGroup")
needs_groups = pytest.mark.skipif(not HAS_GROUPS, reason="BaseExceptionGroup exists from Python 3.11")

# Windows CI and laptops are slower; the Linux limits stay the real gate (same rule as test_find_all_speed.py).
_SLOW = 3 if sys.platform == "win32" else 1


@pytest.fixture
def core_rules():
    """These checks are about the open core's own patterns. With another rule set installed (the private add-on
    replaces the whole list, see scripts/private_checks.py) they must still measure the core: load no plugins for
    the test (the test-only loader), then put the installed ones back."""
    from sangop import plugins
    plugins._load_for_tests([])
    assert rules_info()["name"] == "basic"
    yield
    plugins._load_for_tests(None)


def _best_of_3(text, kinds=None):
    best = None
    for _ in range(3):
        t0 = time.perf_counter()
        find_all(text, kinds)
        dt = time.perf_counter() - t0
        best = dt if best is None else min(best, dt)
    return best


# ---------------- H1: denial of service through long dotted text ----------------

_LONG_LOCAL = "a" * 100_000 + "@example.com"                 # TASK-046b: local part of 100,000 characters
_MANY_LABELS = "x@" + ".".join(["ab"] * 30_000) + ".com"      # TASK-046b: 30,000 labels before the TLD

_DOS = [
    ("ab." * 33_334 + "@", 1.0),
    ("x@" + "a." * 50_000, 1.0),
    ("a." * 500_000 + "@", 2.0),
    (_LONG_LOCAL, 1.0),
    (_MANY_LABELS, 1.0),
    ("a@b." * 25_000, 1.0),                                   # 25,000 "@" in a row: no text is scanned twice
]
_DOS_IDS = ["ab_x33334_at", "x_at_a_x50000", "a_x500000_at", "local_100000", "labels_30000", "a_at_b_x25000"]


@pytest.mark.parametrize("kinds", [("EMAIL",), ("UPI",)])
@pytest.mark.parametrize("text,limit", _DOS, ids=_DOS_IDS)
def test_dotted_text_is_fast(core_rules, text, limit, kinds):
    secs = _best_of_3(text, kinds)
    assert secs <= limit * 1.5 * _SLOW, f"{kinds}: {secs:.2f}s (limit {limit}s)"


@pytest.mark.parametrize("text,limit", _DOS, ids=_DOS_IDS)
def test_dotted_text_is_fast_all_detectors(core_rules, text, limit):
    secs = _best_of_3(text)
    assert secs <= limit * 1.5 * _SLOW, f"{secs:.2f}s (limit {limit}s)"


# ---------------- TASK-046b: the e-mail detector must not fail open ----------------

_FAIL_OPEN = [
    "a" * 70 + "@example.com",                  # local part longer than 64
    "x@" + ".".join(["a"] * 12) + ".com",       # 12 labels
    "a." * 40 + "b@example.com",                # long dotted local part
    "aaaa@" + "sub." * 11 + "example.co.in",    # many sub-domains
    _LONG_LOCAL,
    _MANY_LABELS,
]
_FAIL_OPEN_IDS = ["local_70", "labels_12", "dotted_local_81", "subdomains_11", "local_100000", "labels_30000"]


@pytest.mark.parametrize("addr", _FAIL_OPEN, ids=_FAIL_OPEN_IDS)
def test_unusual_email_is_one_whole_span(core_rules, addr):
    text = f"mail: {addr} end"
    assert [(f.kind, f.start, f.end) for f in find_all(text, ("EMAIL",))] == [("EMAIL", 6, 6 + len(addr))]
    # with every detector on, the whole address is still one EMAIL span
    assert [(f.kind, f.start, f.end) for f in find_all(text)] == [("EMAIL", 6, 6 + len(addr))]


@pytest.mark.parametrize("addr", _FAIL_OPEN, ids=_FAIL_OPEN_IDS)
def test_unusual_email_leaves_no_part_visible(core_rules, addr):
    out, counts = sangop.scrub_text(f"mail: {addr} end", sangop.Vault(), "redact")
    assert counts == {"EMAIL": 1}
    assert out.startswith("mail: ") and out.endswith(" end")
    middle = out[len("mail: "):-len(" end")]
    for piece in ("@", "example", "aaaa", "a.a", "sub.", ".com", "ab.ab"):
        assert piece not in middle


def test_email_span_is_only_the_address(core_rules):
    text = "mail: user@x.com end"
    assert [(f.kind, text[f.start:f.end]) for f in find_all(text)] == [("EMAIL", "user@x.com")]
    out, _ = sangop.scrub_text(text, sangop.Vault(), "redact")
    assert out.startswith("mail: ") and out.endswith(" end") and "user" not in out and "x.com" not in out


@pytest.mark.parametrize("addr", [
    "a@b.co", "asha.rao@example.org", "first.last+tag@mail.sub.example.co.in", "A_B%C-D@x-y.example.com",
    "x" * 64 + "@example.org", "u@" + "d" * 63 + ".org", "u@a.b.c.d.e.f.g.h.example.org",
])
def test_old_email_samples_still_masked(core_rules, addr):
    text = f"mail {addr} now"
    got = [(f.kind, text[f.start:f.end]) for f in find_all(text, ("EMAIL",))]
    assert ("EMAIL", addr) in got


def test_email_with_url_encoded_and_plain_forms_still_masked(core_rules):
    for addr in ("a.b@c.d.example.com", "user+x@sub.example.in"):
        out, counts = sangop.scrub_text(f"({addr})", sangop.Vault(), "redact")
        assert addr not in out and counts.get("EMAIL") == 1


def test_upi_samples_still_masked(core_rules):
    known, new = synthetic.upi(), synthetic.upi(1, handle="newbank").replace("asha.test", "some.name-")
    text = f"pay to {known} or upi: {new}"
    got = [text[f.start:f.end] for f in find_all(text, ("UPI",))]
    assert got == [known, new]


# ---------------- M1: BaseExceptionGroup ----------------

def _all_text(exc):
    parts = [repr(exc), "".join(traceback.format_exception(exc))]
    stack = [exc]
    while stack:
        e = stack.pop()
        parts.append(repr(e))
        parts.append(repr(getattr(e, "args", ())))
        stack.extend(getattr(e, "exceptions", ()))
    return "\n".join(parts)


class CustomBase(BaseException):
    pass


def _group_cases():
    return [
        lambda: BaseExceptionGroup("g", [KeyboardInterrupt("x " + EMAIL)]),
        lambda: BaseExceptionGroup("g", [ValueError(EMAIL), CustomBase("x")]),
        lambda: ExceptionGroup("g " + EMAIL, [ValueError("v " + EMAIL), OSError(EMAIL)]),
    ]


@needs_groups
@pytest.mark.parametrize("idx", [0, 1, 2])
@pytest.mark.parametrize("flavour", ["sync", "async", "gen", "agen"])
def test_exception_group_is_scrubbed(idx, flavour):
    make = _group_cases()[idx]
    sangop.configure(ledger_path=None)

    if flavour == "sync":
        @sangop.guard(purpose="t")
        def tool():
            raise make()
        run = tool
    elif flavour == "async":
        @sangop.guard(purpose="t")
        async def tool():
            raise make()
        run = lambda: asyncio.run(tool())  # noqa: E731
    elif flavour == "gen":
        @sangop.guard(purpose="t")
        def tool():
            yield 1
            raise make()
        run = lambda: list(tool())  # noqa: E731
    else:
        @sangop.guard(purpose="t")
        async def tool():
            yield 1
            raise make()

        async def _drain():
            return [x async for x in tool()]
        run = lambda: asyncio.run(_drain())  # noqa: E731

    with pytest.raises(BaseException) as ei:  # noqa: PT011
        run()
    assert EMAIL not in _all_text(ei.value)


# ---------------- M2: raw values in traceback locals ----------------

def _frame_locals_text(exc):
    out = []
    tb = exc.__traceback__
    while tb is not None:
        out.append(repr(tb.tb_frame.f_locals))
        tb = tb.tb_next
    te = traceback.TracebackException.from_exception(exc, capture_locals=True)
    out.append("".join(te.format()))
    return "\n".join(out)


def _locals_flavours():
    def sync():
        @sangop.guard(purpose="t")
        def tool():
            raise ValueError("x " + EMAIL)
        return tool

    def asyn():
        @sangop.guard(purpose="t")
        async def tool():
            raise ValueError("x " + EMAIL)
        return lambda: asyncio.run(tool())

    def gen():
        @sangop.guard(purpose="t")
        def tool():
            yield 1
            raise ValueError("x " + EMAIL)
        return lambda: list(tool())

    def agen():
        @sangop.guard(purpose="t")
        async def tool():
            yield 1
            raise ValueError("x " + EMAIL)

        async def _drain():
            return [x async for x in tool()]
        return lambda: asyncio.run(_drain())
    return {"sync": sync, "async": asyn, "gen": gen, "agen": agen}


@pytest.mark.parametrize("flavour", ["sync", "async", "gen", "agen"])
def test_traceback_locals_hold_no_raw_value(flavour):
    sangop.configure(ledger_path=None)
    run = _locals_flavours()[flavour]()
    with pytest.raises(SangopToolError) as ei:
        run()
    assert EMAIL not in _frame_locals_text(ei.value)
    assert EMAIL not in repr(ei.value)


def test_traceback_locals_hold_no_revealed_value():
    """``bound`` holds the real values after detokenize; it must not stay in the wrapper frame."""
    sangop.configure(ledger_path=None)
    tok = sangop.scrub_text(EMAIL, sangop.get_vault(), "tokenize")[0]
    assert EMAIL not in tok

    @sangop.guard(purpose="t", detokenize_params=("q",), detokenize_kinds=("EMAIL",))
    def tool(q):
        assert q == EMAIL
        raise ValueError("boom")

    with pytest.raises(SangopToolError) as ei:
        tool(tok)
    assert EMAIL not in _frame_locals_text(ei.value)


# ---------------- L1: slots, silent __setattr__, no-op property ----------------

class SlotErr(BaseException):
    __slots__ = ("secret",)

    def __init__(self, v):
        super().__init__("x")
        self.secret = v


class QuietErr(BaseException):
    def __init__(self, v):
        super().__init__("x")
        self.__dict__["secret"] = v

    def __setattr__(self, name, value):          # silently refuses every change
        pass


class PropErr(BaseException):
    def __init__(self, v):
        super().__init__("x")
        self.__dict__["secret"] = v

    @property
    def secret(self):
        return self.__dict__.get("secret")

    @secret.setter
    def secret(self, value):                      # no-op setter
        pass


@pytest.mark.parametrize("cls", [SlotErr, QuietErr, PropErr])
def test_unusual_exception_attributes_are_scrubbed(cls):
    sangop.configure(ledger_path=None)

    @sangop.guard(purpose="t")
    def tool():
        raise cls(EMAIL)

    with pytest.raises(cls) as ei:
        tool()
    e = ei.value
    assert EMAIL not in repr(getattr(e, "__dict__", {}))
    assert EMAIL not in repr(getattr(e, "secret", ""))
    for klass in type(e).__mro__:
        for slot in getattr(klass, "__slots__", ()):
            assert EMAIL not in repr(getattr(e, slot, ""))
