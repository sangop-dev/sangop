"""The @guard decorator: one line to protect an MCP tool (or any function).

    from fastmcp import FastMCP
    import sangop

    mcp = FastMCP("support")

    @mcp.tool
    @sangop.guard(purpose="support", sql_param="query")
    def run_query(query: str) -> list[dict]:
        ...

Flow per call:
  1. SQL argument (if any) is checked by the AST guard -> blocked = SangopBlocked. A SQL argument that is not a
     string or None is blocked too (F6); None means "no SQL" and is not checked.
  2. Arguments named in ``detokenize_params`` get real values back (JIT). If that changed the SQL argument, it is
     checked again with the real values before the tool sees it (F3).
  3. The function runs.
  4. Its output is scrubbed (tokenize / redact / shadow) before the model sees it.
  5. One audit event is appended (no raw PII).
"""

from __future__ import annotations

import builtins
import collections.abc
import functools
import inspect
import secrets as _secrets
import string
import sys as _sys
import threading
import time
from collections import Counter
from dataclasses import dataclass
from types import FrameType, TracebackType
from typing import Any, Callable, Iterable, Optional, Union

from .audit import AuditLedger, LedgerError
from . import plugins as _plugins
from .detectors import find_all, known_kinds, rules_info
from .sqlguard import SqlPolicy, check_sql
from .tokenizer import (MEDIA_MODES, MODES, OpenedVault, Vault, check_max_entries, detokenize_obj, redact_values, scrub_obj,
                        scrub_text)


class SangopBlocked(Exception):
    """Raised when a call is blocked by policy. The message is safe to show the model."""


class SangopToolError(Exception):
    """Raised instead of the original exception when a guarded tool fails (audit finding H2).

    Database and library errors often quote the offending row ("duplicate key ... (email)=(<the e-mail address>)"). The text
    here has been scrubbed with the guard's own PII mode and the original exception is NOT chained, so neither
    message nor traceback can carry the raw value to the model. The original exception type name is in
    ``error_type`` and in the audit ledger. In ``pii_mode="shadow"`` (observe only) the original exception is
    re-raised unchanged.
    """

    def __init__(self, message: str, error_type: str = "Exception") -> None:
        super().__init__(message)
        self.error_type = error_type


@dataclass
class _State:
    vault: Vault
    ledger: Optional[AuditLedger]
    selftest_done: bool = False
    media_mode: str = "block"


_STATE = _State(vault=Vault(), ledger=None)
_CONFIGURE_LOCK = threading.Lock()
_MISSING = object()
# BaseException subclasses that are control flow of the interpreter itself: re-raised untouched.
_PASS_THROUGH = (GeneratorExit,)


def configure(
    ledger_path: Optional[str] = ".sangop/audit.db",
    session_key: Optional[bytes] = None,
    run_selftest: bool = True,
    ledger_key: Optional[bytes] = None,
    media_mode: str = "block",
    vault_max_entries: Optional[int] = None,
    **plugin_options: Any,
) -> None:
    """Set the audit ledger location and (optionally) a session key.

    ledger_path=None disables the ledger (not recommended).

    ledger_key (or the SANGOP_LEDGER_KEY environment variable, >= 16 characters, stored OUTSIDE the ledger) makes the
    ledger an HMAC chain; without it the chain is unkeyed and ``verify`` says so.

    media_mode is the default for every ``@guard`` that does not set its own: ``"block"`` (default) replaces
    images, PDFs, Office files, archives and audio in a tool result with ``[SANGOP_BLOCKED: media <kind> not
    scanned]`` and writes ``media_blocked``; ``"allow"`` passes them on UNSCANNED and writes ``media_unscanned``
    (Sangop does not read the content of media). Choosing "allow" is written to the ledger (``media_allow_default``).

    vault_max_entries (default None: no cap, as before) limits the in-memory token vault, which otherwise grows by one
    entry for each new distinct value. Once it holds that many entries, values not yet in it are REDACTED (not
    tokenized, so they cannot be revealed) until ``get_vault().clear()``, and one ``vault_full`` event is written.

    Any other keyword is an option of an installed rules plugin (see ``sangop.plugins``); a keyword that no installed
    plugin accepts raises ``TypeError``. Plugins receive their options on every ``configure()`` call, so an option
    that is not passed goes back to the plugin's default.
    """
    if media_mode not in MEDIA_MODES:
        raise ValueError(f"media_mode must be one of {MEDIA_MODES}")
    vault_max_entries = check_max_entries(vault_max_entries)
    unknown = sorted(set(plugin_options) - _plugins.accepted_configure_keys())
    if unknown:
        raise TypeError(f"configure() got an unexpected keyword argument {unknown[0]!r} "
                        f"(no installed Sangop rules plugin accepts it; active rules: {rules_info()['name']})")
    # the new ledger first: when it cannot be opened, everything stays as it was
    ledger = AuditLedger(ledger_path, key=ledger_key) if ledger_path else None
    vault = Vault(session_key, max_entries=vault_max_entries, on_full=_vault_full)
    with _CONFIGURE_LOCK:
        old = _STATE.ledger
        # one step, so that a call in another thread does not see half of it
        _STATE.__dict__.update(vault=vault, ledger=ledger, selftest_done=False, media_mode=media_mode)
    if old is not None:
        old.close()                                  # waits for a row that is being written; see _log
    if media_mode == "allow":
        _log("media_allow_default", {
            "media_mode": "allow",
            "warning": "images, PDFs, Office files and audio pass through UNSCANNED unless a tool sets media_mode='block'",
        })
    _plugins.run_configure_hooks(plugin_options, _log)
    if run_selftest:
        selftest()


def _vault_full(max_entries: int) -> None:
    _log("vault_full", {"max_entries": max_entries,
                        "action": "values not yet in the vault are redacted until get_vault().clear()"})


def get_vault() -> Vault:
    return _STATE.vault


def get_ledger() -> Optional[AuditLedger]:
    return _STATE.ledger


_GEN_FLAGS = (inspect.CO_GENERATOR | inspect.CO_COROUTINE | inspect.CO_ASYNC_GENERATOR
              | inspect.CO_ITERABLE_COROUTINE)
_OWN_RUNNING = frozenset({"wrapper", "async_wrapper", "_iter_scrub", "_aiter_scrub", "_await_scrub"})
_FRAME_TYPES = (TracebackType, FrameType)
_MAX_DROP_DEPTH = 100
# Built-in result types that are never awaitable: skips the slower ABC check of inspect.isawaitable on the usual
# results (exact types only; a subclass goes through the full check).
_NOT_AWAITABLE = frozenset({dict, list, tuple, str, bytes, bytearray, int, float, bool, type(None), set, frozenset})


def _is_awaitable(obj: Any) -> bool:
    return type(obj) not in _NOT_AWAITABLE and inspect.isawaitable(obj)


def _own_frame(obj: Any) -> Any:
    """The frame of a coroutine/generator/async generator object, read before it runs (None for other awaitables)."""
    for attr in ("cr_frame", "gi_frame", "ag_frame"):
        if hasattr(obj, attr):
            return getattr(obj, attr)
    return None


def _group_parts(group: BaseException, group_type: type) -> tuple:
    """The sub-exceptions a BaseExceptionGroup really stores, read through the built-in descriptor, so a subclass
    that overrides the ``exceptions`` property cannot hide raw ones; the plain attribute if that read fails."""
    try:
        return tuple(group_type.__dict__["exceptions"].__get__(group, type(group)))
    except Exception:  # noqa: BLE001 - not a real group: the scrubbed result becomes a plain group anyway
        return tuple(getattr(group, "exceptions", ()) or ())


def _group_message(group: BaseException, group_type: type) -> Any:
    """The message a BaseExceptionGroup really stores (a subclass may override the ``message`` property)."""
    try:
        return group_type.__dict__["message"].__get__(group, type(group))
    except Exception:  # noqa: BLE001
        return getattr(group, "message", "")


def _drop_frames(v: Any, depth: int = 0) -> Any:
    """Review of 26 Nov 2026 (L-D): a traceback or frame inside a list, tuple, dict, set or frozenset (at any depth)
    becomes None, or is left out of a set; a container nested deeper than ``_MAX_DROP_DEPTH`` becomes None (fail
    closed). A container with nothing to drop is returned as it is."""
    if isinstance(v, _FRAME_TYPES):
        return None
    if not isinstance(v, (list, tuple, dict, set, frozenset)):
        return v
    if depth >= _MAX_DROP_DEPTH:
        return None
    d = depth + 1
    if isinstance(v, dict):
        pairs = list(v.items())
        items = [(_drop_frames(k, d), _drop_frames(x, d)) for k, x in pairs]
        if all(a is k and b is x for (a, b), (k, x) in zip(items, pairs)):
            return v
        # an entry whose key is a traceback or frame is left out
        return {a: b for (a, b), (k, _) in zip(items, pairs) if not isinstance(k, _FRAME_TYPES)}
    new = [_drop_frames(x, d) for x in v]
    if all(a is b for a, b in zip(new, v)):
        return v
    if isinstance(v, (set, frozenset)):
        kept = [a for a, b in zip(new, v) if not isinstance(b, _FRAME_TYPES)]
        return type(v)(kept) if type(v) in (set, frozenset) else set(kept)
    if isinstance(v, list):
        return new
    return tuple(new)


def _done_frame(obj: Any, frame: Any) -> tuple:
    """The tool's own coroutine/generator frame, captured before it ran, if the object is now finished."""
    if frame is None:
        return ()
    for attr in ("cr_frame", "gi_frame", "ag_frame"):
        if hasattr(obj, attr):
            return (frame,) if getattr(obj, attr) is None else ()
    return ()


def _reaches(frame: Any, live: set, running: set) -> bool:
    """True if a frame in ``live`` is on ``frame``'s ``f_back`` chain (the walk stops at this thread's stack)."""
    f = frame.f_back
    while f is not None and id(f) not in running:
        if id(f) in live:
            return True
        f = f.f_back
    return False


def _clear_locals(exc: BaseException, done: tuple = ()) -> None:
    """Review of 26 Nov 2026: an exception that keeps its type keeps its traceback, and the frames in it can hold the
    revealed arguments and the rows the tool read. Walk the traceback once:

    * a finished frame is cleared with ``frame.clear()``; its traceback line stays;
    * a frame that is live (still running in any thread, or a coroutine/generator frame not shown to be finished)
      or that cannot be cleared is removed from the traceback, never cleared, so the app's own suspended
      coroutines, generators and threads are not closed or changed;
    * a coroutine/generator frame counts as finished only if it is in ``done`` (the tool's own frame, captured
      by the wrapper before it ran, whose object is now finished);
    * the guard wrapper's own running frame stays; the wrapper sets its raw locals to None before it raises;
    * L-C (run 3): a later entry whose frame reaches a removed live frame through its ``f_back`` chain (a helper the
      live coroutine/generator/thread called) is removed too, so the live frame's locals cannot be reached from the
      traceback through it. Frames running on this thread above the guard are the caller's and do not count."""
    tb = getattr(exc, "__traceback__", None)
    if tb is None:
        return
    running = set()
    f = _sys._getframe(1)
    while f is not None:
        running.add(id(f))
        f = f.f_back
    finished = {id(x) for x in done if x is not None}
    live: set = set()
    prev = None
    while tb is not None:
        frame, nxt = tb.tb_frame, tb.tb_next
        code = frame.f_code
        if id(frame) in running:
            keep = code.co_filename == __file__ and code.co_name in _OWN_RUNNING
        elif code.co_flags & _GEN_FLAGS and id(frame) not in finished:
            keep = False
            live.add(id(frame))
        elif live and _reaches(frame, live, running):
            keep = False
        else:
            try:
                frame.clear()
                keep = True
            except RuntimeError:
                keep = False
                live.add(id(frame))
        if keep:
            prev = tb
        elif prev is None:
            exc.__traceback__ = nxt
        else:
            prev.tb_next = nxt
        tb = nxt


def _holds_bytes(v: Any) -> bool:
    """Bytes in ``v`` or in the built-in containers inside it; each container is looked into once, so a loop ends."""
    stack, seen = [v], set()
    while stack:
        x = stack.pop()
        if isinstance(x, (bytes, bytearray)):
            return True
        if isinstance(x, (list, tuple, dict, set, frozenset)) and id(x) not in seen:
            seen.add(id(x))
            stack.extend(x)
            if isinstance(x, dict):
                stack.extend(x.values())
    return False


def _message_of(exc: Exception, scrub: Callable[[Any], Any]) -> str:
    """``str(exc)``. Bytes among its arguments are scrubbed as bytes first: ``str()`` writes them as ``b'...'``, and in
    UTF-16 that has a ``\\x00`` after every character, so no value in it would be recognised any more."""
    args = exc.args
    if not _holds_bytes(args):
        return f"{exc}"
    try:
        exc.args = tuple(scrub(a) if _holds_bytes(a) else a for a in args)
        return f"{exc}"
    finally:
        exc.args = args


class _Record(dict):
    """The ledger record of one call. ``opened``: the ``(kind, value)`` pairs that this call revealed to its tool. They are an
    attribute and not a key, so they never get into the ledger, and they are dropped when the call ends with an error."""
    opened: tuple = ()


def _effective_kinds(kinds: Optional[tuple]) -> Optional[tuple]:
    """Apply the installed plugins' kinds filters to a guard's ``kinds`` filter (read at call time)."""
    return _plugins.filter_kinds(kinds)


def _log(event: str, record: dict) -> None:
    while True:
        ledger = _STATE.ledger
        if ledger is None:
            return
        try:
            ledger.append(event, record)
            return
        except LedgerError:
            if not ledger.closed or _STATE.ledger is ledger:
                raise
            # configure() closed it a moment ago in another thread: the event belongs into the new one


def selftest() -> dict:
    """Canary test: proves the filters are live. Uses synthetic values only.

    The kinds filters of installed plugins apply here too, as they do to a guarded call: every canary whose kind they
    leave on must be masked, and at least one must be left on. ``plugins`` names the loaded plugins, ``pii_kinds_off``
    the canary kinds that a plugin switched off. Raises RuntimeError when the test fails."""
    canary_aadhaar = "999941057058"           # UIDAI's published test UID, not a person's number
    az = string.ascii_uppercase               # PAN-shaped canary is made at run time, never written in the file
    canary_pan = (_secrets.choice(az) + _secrets.choice(az) + _secrets.choice(az) + "P" + _secrets.choice(az)
                  + str(_secrets.randbelow(9000) + 1000) + _secrets.choice(az))
    canary_email = "canary." + str(_secrets.randbelow(9000) + 1000) + "@" + "example.org"   # reserved domain
    probe = f"canary {canary_aadhaar} {canary_pan} {canary_email}"
    tmp = Vault()
    names = _plugins.loaded_plugins()
    kinds = _effective_kinds(None)
    out, counts = scrub_text(probe, tmp, "tokenize", kinds)
    canaries = {"AADHAAR": canary_aadhaar, "PAN": canary_pan, "EMAIL": canary_email}
    on = [k for k in canaries if kinds is None or k in kinds]
    sql_blocked = not check_sql("DROP TABLE users").allowed
    ok = bool(on) and all(canaries[k] not in out for k in on) and sql_blocked
    result = {"ok": ok, "pii_kinds": sorted(counts), "sql_drop_blocked": sql_blocked, "rules": rules_info()["name"],
              "plugins": names}
    if len(on) < len(canaries):
        result["pii_kinds_off"] = sorted(set(canaries) - set(on))
    _log("selftest", result)
    _STATE.selftest_done = True
    if not ok:
        raise RuntimeError("Sangop selftest FAILED - filters are not working; refusing to continue")
    return result


def guard(
    purpose: str,
    pii_mode: str = "tokenize",
    sql_param: Optional[str] = None,
    sql_policy: SqlPolicy = SqlPolicy(),
    sql_mode: str = "enforce",
    detokenize_params: Iterable[str] = (),
    kinds: Optional[Iterable[str]] = None,
    detokenize_kinds: Union[None, str, Iterable[str]] = None,
    media_mode: Optional[str] = None,
) -> Callable:
    """Wrap a tool function with PII scrubbing, SQL guarding and audit logging.

    pii_mode : "tokenize" (reversible, default) | "redact" | "shadow" (log only)
    sql_mode : "enforce" (block, default) | "shadow" (log only)
    detokenize_params : names of arguments whose tokens get their real value back inside this trusted tool.
    detokenize_kinds : REQUIRED with ``detokenize_params``: the token kinds that may be revealed, e.g.
        ``("PHONE_IN",)``; other tokens stay tokens. ``"*"`` reveals every kind and is marked in the ledger.
        Every reveal writes a ``detokenize`` event (counts by kind, never the values). The exact text of a revealed value
        is replaced again in everything the tool gives back (results, items, errors).
    kinds : the kinds to mask, e.g. ``("PAN", "EMAIL")`` (default None: all of them). An empty list, or a name that no active
        rule has, raises ValueError.
    media_mode : "block" | "allow" | None (default: the ``configure(media_mode=...)`` value, itself "block").
        Media (images, PDFs, Office files, archives, audio) is never scanned for personal data. "block"
        replaces it and writes ``media_blocked``; "allow" passes it unchanged and writes ``media_unscanned``.
    """
    if media_mode is not None and media_mode not in MEDIA_MODES:
        raise ValueError(f"media_mode must be one of {MEDIA_MODES} or None")
    if pii_mode not in MODES:
        raise ValueError(f"pii_mode must be one of {MODES}")
    if sql_mode not in ("enforce", "shadow"):
        raise ValueError("sql_mode must be 'enforce' or 'shadow'")
    detok = tuple(detokenize_params)
    detok_all = detokenize_kinds == "*"
    if detok:
        if detokenize_kinds is None or (not detok_all and isinstance(detokenize_kinds, str)):
            raise ValueError("detokenize_params needs detokenize_kinds=(...) naming the token kinds that may be "
                             "revealed, or detokenize_kinds='*' for all kinds (not recommended)")
        detok_kinds = None if detok_all else tuple(detokenize_kinds)
        if detok_kinds is not None:
            known = known_kinds()
            bad = [k for k in detok_kinds if k not in known]
            if bad or not detok_kinds:
                raise ValueError(f"detokenize_kinds must be a non-empty subset of the known kinds; got {list(detokenize_kinds)}")
    else:
        detok_kinds = None
    kinds_t = None
    if kinds is not None:
        kinds_t = (kinds,) if isinstance(kinds, str) else tuple(kinds)
        known = known_kinds()
        if isinstance(kinds, str) or not kinds_t or any(k not in known for k in kinds_t):
            raise ValueError(f"kinds must be a non-empty tuple or list of known kinds (written as in {sorted(known)}); got "
                             f"{kinds if isinstance(kinds, str) else list(kinds_t)!r}")

    def decorator(fn: Callable) -> Callable:
        sig = inspect.signature(fn)
        tool = fn.__name__
        varkw = next((p.name for p in sig.parameters.values() if p.kind is inspect.Parameter.VAR_KEYWORD), None)
        if sql_param is not None and sql_param not in sig.parameters and varkw is None:
            # F6: a misspelt sql_param used to switch the SQL check off silently
            raise ValueError(f"sql_param={sql_param!r} is not a parameter of {tool}{sig}")

        def _sql_get(bound: inspect.BoundArguments) -> Any:
            if sql_param in sig.parameters:
                return bound.arguments.get(sql_param, _MISSING)
            return bound.arguments.get(varkw, {}).get(sql_param, _MISSING)

        def _sql_set(bound: inspect.BoundArguments, value: str) -> None:
            if sql_param in sig.parameters:
                bound.arguments[sql_param] = value
            else:
                bound.arguments[varkw][sql_param] = value

        def _sql_gate(bound: inspect.BoundArguments, record: _Record, revealed: bool) -> None:
            """Check the SQL argument; block (enforce) or log (shadow). ``revealed``: tokens in it were just turned
            back into real values, so its text is not logged and the message to the model names no detail."""
            value = _sql_get(bound)
            if value is _MISSING:
                return
            if value is None:
                # R-1 (11 Nov 2026): None (not given, default None, or passed as None) means "no SQL": nothing to
                # check, the tool runs as before F6; the ledger says so
                record["sql_after_detokenize" if revealed else "sql"] = {"present": False, "note": "no SQL given (None)"}
                return
            if isinstance(value, str):
                verdict = check_sql(value, sql_policy)
                allowed, reason, stype, sql_out = verdict.allowed, verdict.reason, verdict.statement_type, verdict.sql
                code = verdict.code
            else:                                                        # F6: fail closed on bytes, lists, numbers ...
                allowed, stype, sql_out = False, None, None
                reason = f"the SQL argument {sql_param!r} is not a string ({type(value).__name__})"
                code = "SQL_NOT_STRING"
            known: list = []
            if isinstance(value, str) and (not allowed or sql_out != value):
                # the reason names tables and functions in lower case, and a rewritten query has its own spelling: look for
                # the values that stand in the query itself
                known = [*((f.kind, f.value) for f in find_all(value)), *record.opened]
            reason = redact_values(reason, known)
            if revealed:
                entry = {"allowed": allowed, "reason": reason, "type": stype,
                         "text": "(not logged: contains revealed values)"}
                record["sql_after_detokenize"] = entry
            else:
                entry = {"allowed": allowed, "reason": reason, "type": stype,
                         "text": redact_values(sql_out, known)[:2000] if sql_out is not None else ""}
                record["sql"] = entry
            if not allowed:
                entry["mode"] = sql_mode
                entry["reason_code"] = code
                if sql_mode == "enforce":
                    record["outcome"] = "blocked"
                    _log("tool_call", record)
                    if revealed:
                        # no revealed value may stay in the locals of these frames (M2)
                        bound.arguments.clear()
                        record.opened = ()
                        value = verdict = sql_out = known = None  # type: ignore[assignment]
                        # the message names no detail of the revealed query: a fixed code; the real one is in the ledger
                        raise SangopBlocked("[SQL_AFTER_REVEAL] Sangop blocked this query: with its tokens revealed it "
                                            "does not pass the SQL check (details in the audit log)")
                    raise SangopBlocked(f"[{entry['reason_code']}] Sangop blocked this query: {reason}")
            elif sql_out is not None:
                _sql_set(bound, sql_out)

        def _before(args: tuple, kwargs: dict) -> tuple:
            if not _STATE.selftest_done:
                selftest()
            bound = sig.bind(*args, **kwargs)
            bound.apply_defaults()
            record = _Record(tool=tool, purpose=purpose, pii_mode=pii_mode)
            if sql_param:
                _sql_gate(bound, record, revealed=False)
            sql_before = _sql_get(bound) if sql_param else _MISSING
            revealed: Counter = Counter()
            opened: dict = {}
            for name in detok:
                if name in bound.arguments:
                    bound.arguments[name] = detokenize_obj(bound.arguments[name], _STATE.vault, detok_kinds, revealed, opened)
            record.opened = tuple(opened)
            opened = {}
            if sql_param and _sql_get(bound) is not sql_before and _sql_get(bound) != sql_before:
                # F3: the tool must never receive SQL the guard has not checked in that exact form
                _sql_gate(bound, record, revealed=True)
            if revealed:
                record["detokenized"] = dict(revealed)
                _log("detokenize", {"tool": tool, "purpose": purpose, "params": list(detok),
                                    "kinds_allowed": "*" if detok_all else list(detok_kinds or ()),
                                    "unrestricted": detok_all, "revealed": dict(revealed)})
            return bound, record

        def _finish(record: dict, counts: Counter, outcome: str, t0: float, error_type: Optional[str] = None,
                    items: Optional[int] = None) -> None:
            record["pii_found"] = dict(counts)
            _plugins.apply_record_hooks(record)
            record["outcome"] = outcome
            if error_type:
                record["error_type"] = error_type
            if items is not None:
                record["items"] = items
            record["overhead_note"] = "duration includes tool runtime"
            record["duration_ms"] = round((time.perf_counter() - t0) * 1000, 3)
            _log("tool_call", record)

        def _kinds_for(record: _Record) -> Optional[tuple]:
            """L1: a kind this call revealed must be masked again on the way out, whatever the ``kinds`` filter says."""
            k = _effective_kinds(kinds_t)
            if k is not None and record.get("detokenized"):
                k = tuple(sorted(set(k) | set(record["detokenized"])))
            return k

        def _vault_for(record: _Record) -> Any:
            return OpenedVault(_STATE.vault, record.opened) if record.opened else _STATE.vault

        def _scrub(value: Any, counts: Counter, record: _Record) -> Any:
            k = _kinds_for(record)
            events: list = []
            stats: dict = {}
            media_events: list = []
            mm = media_mode or _STATE.media_mode
            key = getattr(_STATE.ledger, "_key", None)
            scrubbed, c = scrub_obj(value, _vault_for(record), pii_mode, k, Counter(), _events=events, _stats=stats,
                                    media_mode=mm, _media_events=media_events, _media_key=key)
            counts.update(c)
            for ev in media_events:
                # one event per media item; kind, MIME types, size, never the content
                name = ev.pop("event")
                field = "media_blocked" if name == "media_blocked" else "media_unscanned"
                if record is not None:
                    record[field] = record.get(field, 0) + 1
                _log(name, {"tool": tool, "purpose": purpose, "pii_mode": pii_mode, "media_mode": mm, **ev})
            if record is not None:
                # F1: nested lazy iterables are read and scrubbed; blocked ones are logged, never their values
                if stats.get("lazy_iterables_read"):
                    record["lazy_iterables_read"] = record.get("lazy_iterables_read", 0) + stats["lazy_iterables_read"]
                if events:
                    record["nested_iterables_blocked"] = record.get("nested_iterables_blocked", 0) + len(events)
                    for ev in events:
                        _log("nested_iterable_blocked", {"tool": record.get("tool"), "purpose": record.get("purpose"),
                                                         "pii_mode": pii_mode, **ev})
            return scrubbed

        def _scrub_in_place(exc: BaseException, record: _Record, done: tuple = ()) -> BaseException:
            """F7: a BaseException that is not an Exception (KeyboardInterrupt, SystemExit, CancelledError, a library's
            own) keeps its type, so the interpreter still treats it the same way; its message, arguments and
            attributes are scrubbed and chained exceptions are dropped. A BaseExceptionGroup is rebuilt with
            ``derive`` and every exception inside it scrubbed the same way (review of 19 Nov 2026, M1). An attribute
            that holds a traceback or a frame, or a container holding one, has it dropped (its frames hold raw
            locals). ``done`` lists the tool's own
            coroutine/generator frames that are finished (see ``_clear_locals``)."""
            k, vault = _kinds_for(record), _vault_for(record)

            def s(v: Any) -> Any:
                v = _drop_frames(v)                  # L-D: also inside lists, tuples, dicts and sets
                if v is None:
                    return None
                if isinstance(v, str):
                    return scrub_text(v, vault, pii_mode, k)[0]
                return scrub_obj(v, vault, pii_mode, k, Counter())[0]     # a number can be a value too

            def differs(a: Any, b: Any) -> bool:
                try:
                    return not (a is b or a == b)
                except Exception:  # noqa: BLE001
                    return True

            def put(target: BaseException, name: str, value: Any, slot: Any = None) -> None:
                """Set an attribute and read it back (L1): a ``__setattr__`` that refuses silently, a property
                with a no-op setter or a slot must not leave the raw value; if nothing works, drop it."""
                writers = [lambda: setattr(target, name, value), lambda: object.__setattr__(target, name, value)]
                if slot is not None:
                    writers.append(lambda: slot.__set__(target, value))
                if name in getattr(target, "__dict__", {}):
                    writers.append(lambda: target.__dict__.__setitem__(name, value))
                for write in writers:
                    try:
                        write()
                        if not differs(getattr(target, name), value):
                            return
                    except Exception:  # noqa: BLE001  # nosec B112 # best-effort scrub, try the next way
                        continue
                for drop in (lambda: target.__dict__.pop(name, None), lambda: object.__delattr__(target, name),
                             lambda: slot.__delete__(target)):
                    try:
                        drop()
                    except Exception:  # noqa: BLE001  # nosec B112 # best-effort drop, try the next way
                        continue

            def scrub_fields(target: BaseException) -> None:
                """Every attribute in ``__dict__`` (``__notes__`` included) and every slot, scrubbed or dropped."""
                for name, value in list(getattr(target, "__dict__", {}).items()):
                    try:
                        new_value = s(value)
                    except Exception:  # noqa: BLE001
                        # a value that cannot be scrubbed: drop the raw value, fail closed
                        # (bandit B110, 16 Nov 2026: this `pass` used to leave the unscrubbed value in __dict__)
                        target.__dict__.pop(name, None)
                        continue
                    put(target, name, new_value)
                for klass in type(target).__mro__:
                    declared = klass.__dict__.get("__slots__", ())
                    for name in ([declared] if isinstance(declared, str) else declared):
                        if name in ("__dict__", "__weakref__"):
                            continue
                        descriptor = klass.__dict__.get(name)
                        try:
                            value = (descriptor.__get__(target, type(target)) if descriptor is not None
                                     else getattr(target, name))
                        except Exception:  # noqa: BLE001 - an empty slot  # nosec B112 # skip it, scrub the others
                            continue
                        try:
                            new_value = s(value)
                        except Exception:  # noqa: BLE001
                            new_value = None
                        put(target, name, new_value, descriptor)

            group_type = getattr(builtins, "BaseExceptionGroup", None)
            if group_type is not None and isinstance(exc, group_type):
                # a subclass may override the ``exceptions`` or ``message`` property; split(), repr and the
                # traceback printer read the tuple and text the group really stores, so read those (12/2026)
                # L-K, review of 14 Dec 2026: a GeneratorExit inside a group keeps its type but is scrubbed in place
                subs = [_scrub_in_place(e, record, done) if isinstance(e, _PASS_THROUGH) else _error_for(e, record, done)
                        for e in _group_parts(exc, group_type)]
                msg = s(_group_message(exc, group_type))

                def same_parts(parts: Any) -> bool:
                    parts = tuple(parts)
                    return len(parts) == len(subs) and all(a is b for a, b in zip(parts, subs))

                try:
                    new = exc.derive(subs)
                    # both what the group stores AND what its public ``exceptions`` / ``message`` show (the
                    # traceback printer reads the public property; review of 14 Dec 2026: a property reading a
                    # module-level dict of raw parts) must be the scrubbed ones, else a plain group
                    if (_group_message(new, group_type) != msg or not same_parts(_group_parts(new, group_type))
                            or differs(new.message, msg) or not same_parts(new.exceptions)):
                        new = group_type(msg, subs)      # derive kept a raw message or raw parts
                except Exception:  # noqa: BLE001 - a derive that fails: a plain group of the scrubbed parts
                    new = group_type(msg, subs)
                # review of 3 Dec 2026 (N1): derive() may copy the group's own fields or its notes; the new group is
                # scrubbed like any other exception (``args`` too, except the list of the already scrubbed parts)
                try:
                    new.args = tuple(a if isinstance(a, (list, tuple)) and len(a) == len(subs)
                                     and all(x is y for x, y in zip(a, subs)) else s(a) for a in new.args)
                except Exception:  # noqa: BLE001
                    new = group_type(msg, subs)
                scrub_fields(new)
                new.__traceback__ = exc.__traceback__
                _clear_locals(new, done)
                new.__cause__ = None
                new.__context__ = None
                new.__suppress_context__ = True
                return new

            try:
                exc.args = tuple(s(a) for a in exc.args)
            except Exception:  # noqa: BLE001
                exc.args = ()
            if isinstance(exc, SystemExit):
                exc.code = s(exc.code)
            scrub_fields(exc)
            exc.__cause__ = None
            exc.__context__ = None
            exc.__suppress_context__ = True
            _clear_locals(exc, done)
            return exc

        def _error_for(exc: BaseException, record: _Record, done: tuple = ()) -> BaseException:
            """The exception to raise to the caller: the original in shadow mode, else a scrubbed SangopToolError
            (or, for a BaseException that is not an Exception, the same exception scrubbed in place). An error of a
            guarded tool inside this one is passed on; when this call revealed a value it is scrubbed in place first,
            because the tool inside does not know that value."""
            if pii_mode == "shadow" or isinstance(exc, _PASS_THROUGH):
                return exc
            if isinstance(exc, (SangopBlocked, SangopToolError)):
                return _scrub_in_place(exc, record, done) if record.opened else exc
            if not isinstance(exc, Exception):
                return _scrub_in_place(exc, record, done)
            k, vault = _kinds_for(record), _vault_for(record)
            message = _message_of(exc, lambda v: scrub_obj(v, vault, pii_mode, k, Counter())[0])
            text, _ = scrub_text(message, vault, pii_mode, k)
            etype = type(exc).__name__
            return SangopToolError(f"tool '{tool}' failed ({etype}): {text}"[:2000], etype)

        def _fail(exc: BaseException, record: _Record, counts: Counter, t0: float, done: tuple = ()) -> BaseException:
            _finish(record, counts, "error", t0, error_type=type(exc).__name__)
            return _last_error(exc, record, done)

        def _last_error(exc: BaseException, record: _Record, done: tuple) -> BaseException:
            """``_error_for`` at the end of a call: the revealed values are not needed after it (M2)."""
            try:
                return _error_for(exc, record, done)
            finally:
                record.opened = ()

        def _iter_scrub(it: Any, record: _Record, t0: float):
            counts: Counter = Counter()
            outcome, err, n = "incomplete", None, 0
            own = getattr(it, "gi_frame", None)      # the tool's own generator frame, captured before it runs
            try:
                for item in it:
                    out = _scrub(item, counts, record)
                    n += 1
                    yield out
                outcome = "ok"
            except _PASS_THROUGH:
                raise
            except BaseException as e:               # noqa: BLE001 - re-raised below, outside the except block (F7)
                err = e
            finally:
                if err is not None:
                    _finish(record, counts, "error", t0, error_type=type(err).__name__, items=n)
                else:
                    _finish(record, counts, outcome, t0, items=n)
            if err is not None:
                # M2: no raw value may stay in this frame's locals (Sentry-style tools read them from the traceback)
                exc = _last_error(err, record, _done_frame(it, own))
                err = it = item = out = own = None
                raise exc

        async def _aiter_scrub(it: Any, record: _Record, t0: float):
            counts: Counter = Counter()
            outcome, err, n = "incomplete", None, 0
            own = getattr(it, "ag_frame", None)      # the tool's own async generator frame, captured before it runs
            try:
                async for item in it:
                    out = _scrub(item, counts, record)
                    n += 1
                    yield out
                outcome = "ok"
            except _PASS_THROUGH:
                raise
            except BaseException as e:               # noqa: BLE001 (F7)
                err = e
            finally:
                if err is not None:
                    _finish(record, counts, "error", t0, error_type=type(err).__name__, items=n)
                else:
                    _finish(record, counts, outcome, t0, items=n)
            if err is not None:
                # M2: no raw value may stay in this frame's locals (Sentry-style tools read them from the traceback)
                exc = _last_error(err, record, _done_frame(it, own))
                err = it = item = out = own = None
                raise exc

        async def _await_scrub(aw: Any, record: _Record, t0: float, levels: int) -> Any:
            """Review of 26 Nov 2026, run 3 (H-C): a tool that is not an ``async def`` can still return an awaitable
            (an async tool behind a plain decorator, an object with an async ``__call__``, a function returning a
            coroutine). The guard awaits it here and masks the result; an exception from it is handled like in
            ``async_wrapper``. At most ``levels`` awaitables in a row are awaited (the returned one plus one nested
            level from a sync wrapper, one nested level from ``async_wrapper``); a deeper one cannot be scrubbed
            safely, so it is closed and the call is blocked (fail closed)."""
            err: Optional[BaseException] = None
            owns: list = []
            result: Any = None
            deep: Any = None
            try:
                for _ in range(levels):
                    owns.append((aw, _own_frame(aw)))   # captured before it runs (see _clear_locals)
                    result = await aw
                    if not inspect.isawaitable(result):
                        break
                    aw = result
                else:
                    deep, result = result, None
            except BaseException as e:               # noqa: BLE001 - handled below, outside the except block (F7)
                err = e
            if err is not None:
                done = tuple(f for o, own in owns for f in _done_frame(o, own))
                exc = _fail(err, record, Counter(), t0, done)
                err = aw = owns = result = done = None   # M2: no raw value in the frame's locals
                raise exc
            aw = owns = None
            if deep is not None:
                close = getattr(deep, "close", None)
                if callable(close):
                    try:
                        close()
                    except Exception:  # noqa: BLE001  # nosec B110 # the call is blocked either way
                        pass
                deep = close = None
                _finish(record, Counter(), "blocked", t0, error_type="nested_awaitable")
                raise SangopBlocked(f"Sangop blocked the result of '{tool}': it is an awaitable nested more than "
                                    f"{levels} levels deep and cannot be masked")
            return _after(result, record, t0)

        def _after(result: Any, record: _Record, t0: float) -> Any:
            # Lazy results are wrapped so every item is scrubbed (audit finding H3).
            if isinstance(result, collections.abc.AsyncIterator):
                return _aiter_scrub(result, record, t0)
            if isinstance(result, collections.abc.Iterator):
                return _iter_scrub(result, record, t0)
            counts: Counter = Counter()
            scrubbed = _scrub(result, counts, record)
            _finish(record, counts, "ok", t0)
            return scrubbed

        if inspect.isasyncgenfunction(fn):
            @functools.wraps(fn)
            def asyncgen_wrapper(*args: Any, **kwargs: Any) -> Any:
                t0 = time.perf_counter()
                bound, record = _before(args, kwargs)
                return _aiter_scrub(fn(*bound.args, **bound.kwargs), record, t0)
            return asyncgen_wrapper

        if inspect.isgeneratorfunction(fn):
            @functools.wraps(fn)
            def gen_wrapper(*args: Any, **kwargs: Any) -> Any:
                t0 = time.perf_counter()
                bound, record = _before(args, kwargs)
                return _iter_scrub(fn(*bound.args, **bound.kwargs), record, t0)
            return gen_wrapper

        if inspect.iscoroutinefunction(fn) or inspect.iscoroutinefunction(getattr(fn, "__call__", None)):
            # H-C (run 3): an object whose ``__call__`` is ``async def`` is wrapped as an async tool too
            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                t0 = time.perf_counter()
                bound, record = _before(args, kwargs)
                err: Optional[BaseException] = None
                coro = own = None
                try:
                    coro = fn(*bound.args, **bound.kwargs)
                    own = getattr(coro, "cr_frame", None)   # the tool's own coroutine frame, captured before it runs
                    result = await coro
                except BaseException as e:           # noqa: BLE001 - handled below, outside the except block (F7)
                    err = e
                if err is not None:
                    exc = _fail(err, record, Counter(), t0, _done_frame(coro, own))
                    err = bound = coro = own = None  # M2: no raw value in the frame's locals
                    raise exc
                coro = own = None
                if _is_awaitable(result):            # H-C: an async tool that returns an awaitable (one level)
                    return await _await_scrub(result, record, t0, 1)
                return _after(result, record, t0)
            return async_wrapper

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            t0 = time.perf_counter()
            bound, record = _before(args, kwargs)
            err: Optional[BaseException] = None
            try:
                result = fn(*bound.args, **bound.kwargs)
            except BaseException as e:               # noqa: BLE001 (F7)
                err = e
            if err is not None:
                exc = _fail(err, record, Counter(), t0)
                err = bound = None                   # M2: no raw value in the frame's locals
                raise exc
            if _is_awaitable(result):                # H-C: awaited and masked by the coroutine returned here
                return _await_scrub(result, record, t0, 2)
            return _after(result, record, t0)
        return wrapper

    return decorator
