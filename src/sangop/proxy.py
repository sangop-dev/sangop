"""``sangop wrap``: an EXPERIMENTAL basic stdio proxy for ONE MCP server you did not write (open core).

    host (Claude Desktop, Cursor, ...)  <->  sangop wrap  <->  the MCP server (any language, started as a child)

    sangop wrap [--mode shadow|enforce] [--ledger PATH] [--kinds K1,K2] [--media-mode block|allow]
                [--vault-max-entries N] [--sql-arg NAME ... [--sql-dialect NAME] [--sql-max-rows N]]
                [--dry-run] -- <server command> [args...]

MCP stdio framing is one JSON-RPC message per line. Two threads copy lines (no ``select`` on pipes, so it runs on
Windows and Linux); the child's stderr goes straight through.

* Client -> server, without ``--sql-arg``: forwarded UNCHANGED. The proxy notes the method and id of each request.
* Client -> server, with ``--sql-arg NAME``: the text of every argument called NAME (any depth of ``params``, any
  letter case, any method; also inside an argument that is itself JSON text) is judged by ``check_sql`` with
  ``SqlPolicy(dialect, max_rows)``. The SQL is never changed. ``shadow`` counts and sends the original bytes.
  ``enforce`` sends the parsed message written out again (what was checked is what the server gets) or does not send
  it: a refused ``tools/call`` is answered with a tool result (``isError``, "[CODE] ..."), another request with a
  JSON-RPC error, a notification with nothing. Refused too: a repeated key, a line that is not strict JSON, is nested
  deeper than ``MAX_DEPTH`` or is over ``MAX_LINE``, and anything on which the check itself fails.
* Arguments are never scrubbed and never detokenized. SQL in an argument with another name is not checked (one
  warning per tool and argument when it looks like SQL).
* Server -> client, fail closed (review of 14 Dec 2026, M-P1/M-P2): every response (a message with ``result`` or
  ``error``) is checked with the open-core scrubber (``scrub_obj``: tokenize, media per ``--media-mode``) on
  ``result`` and on the whole ``error`` (an object or not) - unless its id matches a pending client request whose
  method is in ``SAFE_METHODS`` (initialize, ping and the four ``*/list`` methods) and the result is not shaped like
  a tool result (a key in ``_RESULT_SHAPE``). So the results of ``tools/call``,
  ``resources/read``, ``tasks/result``, ``tasks/get``, ``prompts/get``, an id the client never sent and a second
  answer to the same id are all checked. Numeric ids are compared as numbers (1 == 1.0); 1 and "1" differ.
  ``enforce`` always sends a copy rebuilt from the parsed message with only ``jsonrpc``, ``id``, ``result`` and
  ``error`` at the top (never the original bytes); ``shadow`` (default) sends the original bytes and counts the same
  responses. Each checked response writes one ``proxy_tool_result`` ledger event (counts by kind, never values).
  Requests and notifications from the server (a ``method`` and no ``result``/``error``) pass unchanged (enforce
  re-serializes them). A JSON value that is not an object (a bare string, say) is checked as a whole.
* A server line that is not valid JSON (NaN and bytes that are not UTF-8 included): shadow forwards it; enforce never
  does. If it is clearly the answer to a pending request, enforce sends a fixed JSON-RPC error for that id, so the
  host does not wait; otherwise nothing. Both write ``proxy_non_json`` (length, never content).
  A server line over ``MAX_LINE`` bytes: enforce answers the request with a JSON-RPC error instead (nothing is sent
  if its id cannot be found), shadow forwards it; both write ``proxy_too_large``.
* One ``Vault`` for the proxy's lifetime, so a value gets the same token in every result. ``--vault-max-entries N``
  caps it (default: no cap): after N distinct values, new values are redacted and one ``vault_full`` event is written.
* A ledger row that cannot be written: enforce answers the request with an error (LEDGER_FAILED), shadow passes the
  line on. The ledger is tried once per message. In both modes the first failure gives a line on stderr, ``proxy_exit``
  has the number (``ledger_failed``), the server's exit code (``exit_code``) and Sangop's own (``proxy_exit_code``), which
  is then not 0. The ledger itself says so too, with a ``ledger_gap`` row (see ``sangop.audit``).
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess  # nosec B404 # starts the user's own MCP server, never with a shell
import sys
import threading
import time
from collections import Counter
from typing import IO, Any, Callable, Dict, List, Optional, Sequence, Tuple

from sqlglot.dialects.dialect import Dialect

from .audit import LedgerError
from .guard import _effective_kinds, _log, configure, get_ledger, get_vault
from .detectors import known_kinds
from .sqlguard import REASON_CODES, SqlPolicy, check_sql
from .tokenizer import MEDIA_MODES, _Ctx, _media_b64, _media_placeholder, scrub_obj, scrub_text

MAX_LINE = 16 * 1024 * 1024
DEFAULT_LEDGER = os.path.join(".sangop", "proxy_audit.db")
# answers to these client requests are metadata the host needs as sent (tool schemas, capabilities): not checked.
# Kept small on purpose; everything else is checked (fail closed).
SAFE_METHODS = ("initialize", "ping", "tools/list", "prompts/list", "resources/list", "resources/templates/list")
_RESPONSE_KEYS = ("jsonrpc", "id", "result", "error")
TOO_LARGE = "response too large for Sangop proxy"
TOO_LARGE_CODE = -32001
UNREADABLE = "unreadable response from the server (Sangop proxy)"
UNREADABLE_CODE = -32003
# keys of a tool, resource or prompt result: an answer to a SAFE_METHODS request that has one is checked anyway
_RESULT_SHAPE = ("content", "structuredContent", "contents", "messages")
REFUSED_CODE = -32004
LEDGER_FAILED = ("LEDGER_FAILED: the audit ledger did not take the event, so the server's answer is not passed on (Sangop "
                 "proxy)")
LEDGER_FAILED_CODE = -32005
UNREADABLE_REQUEST = "the request is not valid JSON or is nested too deeply; not sent to the server (Sangop proxy)"
UNREADABLE_REQUEST_CODE = -32700
TOO_LARGE_REQUEST = "request too large for Sangop proxy; not sent to the server"
MAX_DEPTH = 200                         # nesting of a client message, only with --sql-arg
DEFAULT_SQL_MAX_ROWS = 100              # like SqlPolicy
# reason codes of the proxy itself, next to sqlguard.REASON_CODES
PROXY_SQL_CODES = {
    "SQL_DUPLICATE_KEY": "the same key twice in one object of the request",
    "SQL_CHECK_FAILED": "the check itself failed; blocked, fail-closed",
    "LEDGER_FAILED": "the audit ledger did not take the event about this query; blocked, fail-closed",
}
_WARNED_MAX = 1000                      # tool + argument pairs remembered for the "looks like SQL" warning
_SQL_LIKE = re.compile(r"(?:select\b.*\bfrom\b|insert\s+into\b|delete\s+from\b"
                       r"|update\s+\S+\s+set\b|(?:drop|alter|create|truncate)\s+(?:table|view|index|schema|database)\b"
                       r"|with\s+\w+\s+as\s*\()", re.I | re.S)
EXIT_GRACE_S = 5.0
_CHUNK = 64 * 1024
_EDGE = 4096
_ID = rb'(-?\d+|"(?:[^"\\]|\\.)*")'
_HEAD_ID = re.compile(rb'^\s*\{(?:\s*"jsonrpc"\s*:\s*"2\.0"\s*,)?\s*"id"\s*:\s*' + _ID)
_TAIL_ID = re.compile(rb'[,{]\s*"id"\s*:\s*' + _ID + rb'\s*\}\s*$')
# the same, stricter, for a line that is NOT valid JSON: "jsonrpc" must stand right next to the id
_BROKEN_TAIL_ID = re.compile(rb'[,{]\s*"jsonrpc"\s*:\s*"2\.0"\s*,\s*"id"\s*:\s*' + _ID + rb'\s*\}\s*$')
_ANSWER_KEY = re.compile(rb'"(?:result|error)"\s*:')
_REQUEST_KEY = re.compile(rb'"method"\s*:')
# where the base64 of an MCP media block sits, by block "type" (None: a bare resources/read blob entry)
_BLOB_PATH = {"image": ("data",), "audio": ("data",), "resource": ("resource", "blob"), None: ("blob",)}


def _id_key(v: Any) -> Optional[str]:
    """JSON-RPC ids are strings or numbers; 1 and "1" are different ids, 1 and 1.0 the same. None for anything else."""
    if isinstance(v, str):
        return "s:" + v
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        if isinstance(v, float) and v.is_integer():
            v = int(v)
        return "n:" + repr(v)
    return None


def _reject_constant(name: str) -> Any:
    raise ValueError(f"not JSON: {name}")


class _Repeated(dict):
    """A JSON object in which a key was written twice."""

    key = ""


def _pairs(pairs: List[Tuple[str, Any]]) -> dict:
    out = dict(pairs)
    if len(out) == len(pairs):
        return out
    marked = _Repeated(out)
    marked.key = next(k for k, n in Counter(k for k, _ in pairs).items() if n > 1)
    return marked


def _looks_like_sql(text: str) -> bool:
    """Only for a warning. Spaces, brackets and comments at the start are skipped; the first 2,000 characters count."""
    text = text[:2000]
    i, n = 0, len(text)
    while i < n:                                        # a linear scan, no regex backtracking over comments
        if text[i].isspace() or text[i] in "(;":
            i += 1
        elif text.startswith("--", i) or text.startswith("/*", i):
            mark = "\n" if text[i] == "-" else "*/"
            end = text.find(mark, i + 2)
            i = n if end < 0 else end + len(mark)
        else:
            break
    return bool(_SQL_LIKE.match(text, i))


def _dump_request(obj: Any) -> bytes:
    """Strict JSON (no NaN or Infinity). Text that UTF-8 cannot hold (half of an emoji) is written as an escape."""
    text = json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    try:
        return text.encode("utf-8") + b"\n"
    except UnicodeEncodeError:
        return json.dumps(obj, allow_nan=False, separators=(",", ":")).encode("ascii") + b"\n"


def _plain(text: str, limit: int = 100) -> str:
    """A name from the wire for the ledger or a warning: scrubbed, short, one printable line."""
    text = scrub_text(text[:200], get_vault(), "redact")[0][:limit]
    return "".join(c if c.isprintable() else "?" for c in text)


def _dump(obj: Any) -> bytes:
    text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    try:
        return text.encode("utf-8") + b"\n"
    except UnicodeEncodeError:                          # half of an emoji: as an escape, like _dump_request
        return json.dumps(obj, separators=(",", ":")).encode("ascii") + b"\n"


def _blob_path(item: Any) -> Optional[Tuple[str, ...]]:
    """The path of the base64 data if ``item`` is an MCP media block in JSON form, else None."""
    if not isinstance(item, dict):
        return None
    kind = item.get("type")
    if kind in ("image", "audio"):
        return _BLOB_PATH[kind]
    if kind == "resource":
        res = item.get("resource")
        return _BLOB_PATH["resource"] if isinstance(res, dict) and "blob" in res else None
    if kind is None and "blob" in item and "uri" in item:
        return _BLOB_PATH[None]
    return None


def _get(item: dict, path: Tuple[str, ...]) -> Any:
    for p in path[:-1]:
        item = item.get(p) if isinstance(item, dict) else None
    return item.get(path[-1]) if isinstance(item, dict) else None


def _without(item: dict, path: Tuple[str, ...]) -> dict:
    out = dict(item)
    if len(path) == 2:
        out[path[0]] = {k: v for k, v in item[path[0]].items() if k != path[1]}
    else:
        out.pop(path[0], None)
    return out


def _put(item: Any, path: Tuple[str, ...], value: Any) -> None:
    for p in path[:-1]:
        item = item.get(p) if isinstance(item, dict) else None
    if isinstance(item, dict):
        item[path[-1]] = value


class _NotLogged(Exception):
    """The ledger did not take an event; the cause is the ledger's own error."""


class Proxy:
    """The message logic, without threads or pipes (so tests can drive it directly)."""

    def __init__(self, mode: str = "shadow", media_mode: str = "block", kinds: Optional[tuple] = None,
                 sql_args: Sequence[str] = (), sql_dialect: Optional[str] = None,
                 sql_max_rows: int = DEFAULT_SQL_MAX_ROWS, warn: Optional[Callable[[str], Any]] = None) -> None:
        if mode not in ("shadow", "enforce"):
            raise ValueError("mode must be 'shadow' or 'enforce'")
        if media_mode not in MEDIA_MODES:
            raise ValueError(f"media_mode must be one of {MEDIA_MODES}")
        self.mode, self.media_mode, self.kinds = mode, media_mode, kinds
        self._pending: Dict[str, Tuple[str, Optional[str]]] = {}
        self._lock = threading.Lock()
        self.out_lock = threading.Lock()                # both threads write to the host: one line at a time
        self.stats: Counter = Counter()
        self.sql_names = {name.casefold(): name for name in sql_args}      # empty: client lines are not checked
        self.sql_max_rows = sql_max_rows
        self.sql_policy = SqlPolicy(dialect=sql_dialect, max_rows=sql_max_rows or None)
        self._warn = warn if warn is not None else (lambda text: None)
        self._names_in_schemas: set = set()
        self._warned: set = set()

    # ---- the ledger ----------------------------------------------------------------------------------------------
    def log(self, event: str, record: dict) -> None:
        """Write one ledger event. An error is counted, said once on stderr, and raised as _NotLogged."""
        try:
            _log(event, record)
        except Exception as e:
            self._ledger_failed(e)
            raise _NotLogged(event) from e

    def _ledger_failed(self, e: Exception) -> None:
        with self._lock:
            self.stats["ledger_failed"] += 1
            first_one = self.stats["ledger_failed"] == 1
        if first_one:
            with contextlib.suppress(Exception):         # a closed stderr must not change what happens to the message
                self._warn(f"the audit ledger did not take an event ({type(e).__name__}); the exit code will not "
                           "be 0. Look at it with: sangop audit verify")

    def is_ledger_error(self, e: Exception) -> bool:
        """Whether ``e`` says that the ledger did not take an event. Then nothing else is written about the message: a
        second try can wait 30 seconds for the same lock again."""
        if isinstance(e, LedgerError):                   # not written by this class (vault_full)
            self._ledger_failed(e)
        return isinstance(e, (_NotLogged, LedgerError))

    def try_log(self, event: str, record: dict) -> bool:
        """The same for an event about something that is not passed on anyway: a ledger that takes no rows (disk full,
        a changed file) must not leave the host without its answer. True when the row was written."""
        try:
            self.log(event, record)
            return True
        except Exception:  # noqa: BLE001 - counted by log()
            return False

    def ledger_failures(self) -> int:
        """Events that could not be written so far, also those that did not come from this class (``vault_full``)."""
        led = get_ledger()
        return max(self.stats["ledger_failed"], led.failed if led is not None else 0)

    # ---- client -> server ----------------------------------------------------------------------------------------
    def note_client_line(self, line: bytes) -> None:
        """Remember method and tool name of every client request (by id). The line itself is never changed."""
        try:
            msg = json.loads(line)
        except (ValueError, RecursionError):
            return
        for m in msg if isinstance(msg, list) else [msg]:
            if not isinstance(m, dict) or not isinstance(m.get("method"), str):
                continue
            key = _id_key(m.get("id"))
            if key is None:
                continue                                   # a notification
            params = m.get("params") if isinstance(m.get("params"), dict) else {}
            name = params.get("name") if m["method"] == "tools/call" else None
            with self._lock:
                old = self._pending.get(key)
                if old is None or old[0] in SAFE_METHODS:  # an id reused before its answer: keep the checked one
                    self._pending[key] = (m["method"], name if isinstance(name, str) else None)

    def client_line(self, line: bytes) -> Tuple[Optional[bytes], Optional[bytes]]:
        """(bytes for the server, bytes for the host) for one client line; None: send nothing there."""
        if not self.sql_names:
            self.note_client_line(line)
            return line, None
        if self.mode == "shadow":
            self.note_client_line(line)
            if len(line) > MAX_LINE:
                self._client_event("too_large", len(line))
            elif line.strip():
                try:
                    self._check_client_line(line)
                except Exception as e:  # noqa: BLE001 - shadow only counts, it never stops a line
                    self._client_event("unreadable", len(line), error_type=type(e).__name__)
            return line, None
        if not line.strip():
            return None, None
        try:
            forward, reply = self._check_client_line(line)
            data = _dump_request(forward) if forward is not None else None
        except Exception as e:  # noqa: BLE001 - not strict JSON, too deep, or an error in this code: not sent
            self._client_event("unreadable", len(line), error_type=type(e).__name__)
            return None, _request_error(line, UNREADABLE_REQUEST_CODE, UNREADABLE_REQUEST)
        if data is not None:
            self.note_client_line(data)                 # only what is sent can get an answer
        return data, (_dump(reply) if reply else None)

    def client_too_large(self, line_start: bytes, line_end: bytes, length: int) -> Optional[bytes]:
        """Enforce mode with --sql-arg, a client line over MAX_LINE: a JSON-RPC error for its id, None if not found."""
        self._client_event("too_large", length)
        m = _HEAD_ID.match(line_start) or _TAIL_ID.search(line_end)
        return _dump({"jsonrpc": "2.0", "id": json.loads(m.group(1)),
                      "error": {"code": TOO_LARGE_CODE, "message": TOO_LARGE_REQUEST}}) if m else None

    def _client_event(self, reason: str, length: int, **more: Any) -> None:
        self.stats["client_lines_refused"] += 1         # no ledger (disk full ...): the line is refused all the same
        self.try_log("proxy_client_line", {"mode": self.mode, "reason": reason, "length": length,
                                           "blocked": self.mode == "enforce", **more})

    def _check_client_line(self, line: bytes) -> Tuple[Any, Any]:
        """(what may go to the server, the answers for the host), both parsed; None for nothing."""
        msg = json.loads(line, parse_constant=_reject_constant, object_pairs_hook=_pairs)
        if not isinstance(msg, list):
            ok, reply = self._check_message(msg)
            return (msg if ok else None), reply
        checked = [(m, *self._check_message(m)) for m in msg]
        passed = [m for m, ok, _ in checked if ok]
        return (passed if passed or not msg else None), [r for _, _, r in checked if r is not None]

    def _check_message(self, m: Any) -> Tuple[bool, Any]:
        """(may go to the server, the answer for the host or None) for one JSON-RPC message."""
        if not isinstance(m, dict):
            raise ValueError("not a JSON-RPC message")
        try:
            refused = self._sql_problem(m)
        except _TooDeep:
            raise
        except Exception as e:  # noqa: BLE001 - fail closed
            self.stats["sql_checked"] += 1              # the argument it failed on was not counted yet
            self.stats["sql_failed"] += 1
            if self.is_ledger_error(e):
                refused = ("LEDGER_FAILED", None)
            else:
                refused = ("SQL_CHECK_FAILED", None)
                self.try_log("proxy_sql_check", {"mode": self.mode, "method": None, "tool": None, "argument": None,
                                                 "allowed": False, "code": "SQL_CHECK_FAILED", "statement_type": None,
                                                 "error_type": type(e).__name__})
        if refused is None or self.mode == "shadow":
            return True, None
        self.stats["sql_calls_refused"] += 1
        if "method" not in m or "id" not in m:
            return False, None                          # a notification, or an answer to the server: nobody waits
        code, argument = refused
        text = f"[{code}] {REASON_CODES.get(code) or PROXY_SQL_CODES.get(code, 'blocked')}."
        if code in ("SQL_LIMIT_REQUIRED", "SQL_LIMIT_TOO_HIGH"):
            text += f" End the query with LIMIT {self.sql_max_rows} or less."
        text += " Not sent to the server (Sangop proxy" + (f", argument {argument})." if argument else ").")
        text = scrub_text(text, get_vault(), "redact")[0]
        # an id that is not text or a number (null, true, an object) is not one a client can wait on: an error, id null
        usable = _id_key(m["id"]) is not None
        out: Dict[str, Any] = {"jsonrpc": "2.0", "id": m["id"] if usable else None}
        if usable and m["method"] == "tools/call":
            # resultType: every result of protocol 2026-07-28 needs one; earlier versions allow extra fields
            out["result"] = {"content": [{"type": "text", "text": text}], "isError": True, "resultType": "complete"}
        else:
            out["error"] = {"code": REFUSED_CODE, "message": text}
        return False, out

    def _sql_problem(self, m: dict) -> Optional[Tuple[str, Optional[str]]]:
        """Check every SQL argument of one message and write the ledger events. (code, argument) of the first refusal,
        or None. The fixed text of a code goes to the host, never check_sql's own text: that can quote the query."""
        method = m.get("method")
        params = m.get("params")
        tool = params.get("name") if method == "tools/call" and isinstance(params, dict) else None
        base = {"mode": self.mode, "method": _plain(method) if isinstance(method, str) else None,
                "tool": _plain(tool) if isinstance(tool, str) else None}
        found, others, repeated = _find_sql(m, self.sql_names)
        problem = None
        for name in repeated:
            self.log("proxy_sql_check", {**base, "argument": name, "allowed": False, "code": "SQL_DUPLICATE_KEY",
                                         "statement_type": None})
            self.stats["sql_checked"] += 1
            self.stats["sql_failed"] += 1
            problem = problem or ("SQL_DUPLICATE_KEY", name)
        for name, value in found:
            if isinstance(value, str):
                verdict = check_sql(value, self.sql_policy)
                allowed, code, kind = verdict.allowed, verdict.code or "SQL_CHECK_FAILED", verdict.statement_type
            else:
                allowed, code, kind = False, "SQL_NOT_STRING", None
            self.log("proxy_sql_check", {**base, "argument": name, "allowed": allowed,
                                         "code": None if allowed else code, "statement_type": kind or None})
            self.stats["sql_checked"] += 1
            if not allowed:
                self.stats["sql_failed"] += 1
                problem = problem or (code, name)
        for argument in others:
            argument = _plain(argument)
            pair = (base["tool"], argument)
            if pair in self._warned or len(self._warned) >= _WARNED_MAX:
                continue
            self._warned.add(pair)
            self.log("proxy_sql_other_argument", {"mode": self.mode, "tool": base["tool"], "argument": argument})
            self._warn(f"tool {base['tool']!r}: argument {argument!r} looks like SQL but is not checked; "
                       "add it with --sql-arg if it holds SQL")
        return problem

    def _look_at_schemas(self, result: Any) -> None:
        """A tools/list answer: warn once about a --sql-arg name in no inputSchema (after the last page)."""
        tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(tools, list):
            return
        stack = [t.get("inputSchema") for t in tools if isinstance(t, dict)]
        while stack:
            node = stack.pop()
            if isinstance(node, list):
                stack.extend(node)
            elif isinstance(node, dict):
                stack.extend(node.values())
                if isinstance(node.get("properties"), dict):
                    self._names_in_schemas.update(k.casefold() for k in node["properties"])
        if result.get("nextCursor"):
            return
        for key, name in self.sql_names.items():
            if key not in self._names_in_schemas and ("", key) not in self._warned:
                self._warned.add(("", key))
                self.log("proxy_sql_arg_not_found", {"argument": name, "mode": self.mode})
                self._warn(f"--sql-arg {name!r}: no tool of this server has an argument with this name, so no SQL is "
                           "checked for it; compare the names in the server's tool list")

    # ---- server -> client ----------------------------------------------------------------------------------------
    def server_line(self, line: bytes) -> Optional[bytes]:
        """The bytes to send to the client for one server line (None: send nothing)."""
        if not line.strip():
            return line
        try:
            msg = json.loads(line, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            self.stats["non_json"] += 1
            answer = self.unreadable(line) if self.mode == "enforce" else None
            self.try_log("proxy_non_json", {"mode": self.mode, "length": len(line),
                                            **({"answered": True} if answer else {})})
            return line if self.mode == "shadow" else answer
        outs = [self._message(m) for m in msg] if isinstance(msg, list) else self._message(msg)
        # enforce: always the parsed (and checked) object, never the original bytes (a duplicate key, extra spacing
        # or a field the parser dropped cannot carry a raw value past the check)
        return line if self.mode == "shadow" else _dump(outs)

    def _message(self, m: Any) -> Any:
        if isinstance(m, dict) and "method" in m and "result" not in m and "error" not in m:
            return m                                    # a request or notification from the server
        counts: Counter = Counter()
        media_events: list = []
        if not isinstance(m, dict):                     # not a JSON-RPC message at all: checked as a whole
            new, _ = self._scrub(m, counts, media_events)
            self._record(None, None, counts, media_events, is_error=False, matched=False)
            return new
        key = _id_key(m.get("id"))
        entry = None
        if key is not None:
            with self._lock:
                entry = self._pending.pop(key, None)
        new = {k: m[k] for k in _RESPONSE_KEYS if k in m}   # other top-level keys are dropped
        result = new.get("result")
        if self.sql_names and entry is not None and entry[0] == "tools/list":
            try:
                self._look_at_schemas(result)
            except Exception as e:  # noqa: BLE001 - only a warning depends on it
                failure = e if self.is_ledger_error(e) else None
                if failure is None:
                    try:
                        self.log("proxy_error", {"mode": self.mode, "error_type": type(e).__name__, "where": "tools/list"})
                    except _NotLogged as again:
                        failure = again
                if failure is not None and self.mode == "enforce":
                    with self._lock:                    # no row, no answer: the pump sends an error for this id
                        self._pending.setdefault(key, entry)
                    raise _NotLogged("tools/list") from failure
        if entry is not None and entry[0] in SAFE_METHODS and not (
                isinstance(result, dict) and any(k in result for k in _RESULT_SHAPE)):
            return new
        method, tool = entry if entry is not None else (None, None)
        try:
            for field in ("jsonrpc", "id"):             # the client's own id is left as it is
                if isinstance(new.get(field), str) and (field == "jsonrpc" or entry is None):
                    new[field], _ = self._scrub(new[field], counts, media_events)
            for field in ("result", "error"):           # error: an object or not, all of it
                if field in new:
                    new[field], _ = self._scrub(new[field], counts, media_events)
            self._record(method, tool, counts, media_events, is_error="error" in new, matched=entry is not None)
        except Exception:
            if entry is not None:                       # still unanswered: the pump sends an error for this id
                with self._lock:
                    self._pending.setdefault(key, entry)
            raise
        return new

    def _scrub(self, value: Any, counts: Counter, media_events: list) -> Tuple[Any, bool]:
        """Scrub one value. Returns (new value, a media block was replaced)."""
        pii_mode = "tokenize" if self.mode == "enforce" else "shadow"
        led = get_ledger()
        key = getattr(led, "_key", None) if led is not None else None
        kinds = _effective_kinds(self.kinds)
        ctx = _Ctx(self.media_mode, key)
        kept: List[Tuple[str, int, Tuple[str, ...], Any]] = []
        replaced = False
        if isinstance(value, dict):                     # MCP media blocks in JSON form: decided by the media rules
            value = dict(value)
            for field in ("content", "contents"):
                items = value.get(field)
                if not isinstance(items, list):
                    continue
                items = list(items)
                for i, item in enumerate(items):
                    path = _blob_path(item)
                    if path is None:
                        continue
                    data = _get(item, path)
                    claimed = _get(item, path[:-1] + ("mimeType",))
                    block, kind = _media_b64(data if isinstance(data, str) else "",
                                             claimed if isinstance(claimed, str) else None, pii_mode, ctx)
                    if block:
                        text = _media_placeholder(kind)
                        items[i] = ({"type": "text", "text": text} if path != _BLOB_PATH[None]
                                    else {"uri": item.get("uri"), "mimeType": "text/plain", "text": text})
                        replaced = True
                    else:                               # allowed (or shadow): never text-scanned, put back after
                        kept.append((field, i, path, data))
                        items[i] = _without(item, path)
                value[field] = items
        new, c = scrub_obj(value, get_vault(), pii_mode, kinds, Counter(),
                           media_mode=self.media_mode, _media_events=media_events, _media_key=key)
        counts.update(c)
        media_events[:0] = ctx.media_events
        for field, i, path, data in kept:
            if isinstance(new, dict) and isinstance(new.get(field), list) and i < len(new[field]):
                _put(new[field][i], path, data)
        replaced = replaced or any(ev.get("event") == "media_blocked" and not ev.get("shadow") for ev in media_events)
        return new, replaced

    def _record(self, method: Optional[str], tool: Optional[str], counts: Counter, media_events: list,
                is_error: bool, matched: bool = True) -> None:
        safe_tool = scrub_text(tool[:200], get_vault(), "redact")[0] if tool else None
        method = _plain(method) if method else method
        rec: Dict[str, Any] = {"method": method, "tool": safe_tool, "mode": self.mode, "media_mode": self.media_mode,
                               "pii_found": dict(counts), "is_error": is_error, "id_matched": matched}
        for ev in media_events:
            name = ev.pop("event")
            field = "media_blocked" if name == "media_blocked" else "media_unscanned"
            rec[field] = rec.get(field, 0) + 1
            self.stats[field] += 1
            self.log(name, {"method": method, "tool": safe_tool, "mode": self.mode,
                            "media_mode": self.media_mode, **ev})
        self.stats["results"] += 1
        self.stats["values"] += sum(counts.values())
        self.log("proxy_tool_result", rec)

    def unreadable(self, line: bytes, code: int = UNREADABLE_CODE, message: str = UNREADABLE) -> Optional[bytes]:
        """Enforce mode, a server line that cannot be checked (or whose event the ledger did not take): a fixed JSON-RPC
        error for each pending request it clearly answers, or None. No part of the line is used except an id the client
        itself is waiting on."""
        ids = _answer_ids(line)
        found = []
        with self._lock:
            for rid in ids:
                key = _id_key(rid)
                if key is not None and self._pending.pop(key, None) is not None:
                    found.append(rid)
        errors = [{"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}} for rid in found]
        if not errors:
            return None
        return _dump(errors if line.lstrip().startswith(b"[") else errors[0])

    def too_large(self, head: bytes, tail: bytes, length: int) -> Optional[bytes]:
        """Enforce mode, a server line over MAX_LINE: a JSON-RPC error for its id, or None if no id is found."""
        m = _HEAD_ID.match(head) or _TAIL_ID.search(tail)
        rid = json.loads(m.group(1)) if m else None
        key = _id_key(rid)
        with self._lock:
            entry = self._pending.pop(key, None) if key else None
        self.stats["too_large"] += 1
        self.try_log("proxy_too_large", {"mode": self.mode, "length": length, "id_found": key is not None,
                                         "method": _plain(entry[0]) if entry else None})
        if key is None:
            return None
        return _dump({"jsonrpc": "2.0", "id": rid, "error": {"code": TOO_LARGE_CODE, "message": TOO_LARGE}})


class _TooDeep(ValueError):
    pass


def _find_sql(message: dict, names: Dict[str, str]) -> Tuple[List[Tuple[str, Any]], List[str], List[Optional[str]]]:
    """Look through one client message, without recursion.

    Returns (SQL arguments in order as (name, text or a value of another type), names of other arguments whose text
    looks like SQL, repeated keys: the argument's name, or None for another key). Raises _TooDeep."""
    found: List[Tuple[str, Any]] = []
    others: List[str] = []
    repeated: List[Optional[str]] = []
    # (value, its key, depth, inside params); a stack, filled backwards so that the order of the message is kept
    stack: List[Tuple[Any, str, int, bool]] = [(message, "", 0, False)]
    while stack:
        value, key, depth, inside = stack.pop()
        if depth > MAX_DEPTH:
            raise _TooDeep("nested too deeply")
        if isinstance(value, str) and inside:
            text = value.lstrip()
            if text[:1] in ("{", "["):                  # some servers read an object given as JSON text
                try:
                    value = json.loads(text, object_pairs_hook=_pairs)
                except ValueError:
                    pass
            if isinstance(value, str) and _looks_like_sql(value):
                others.append(key)
        if isinstance(value, list):
            stack.extend((v, key, depth + 1, inside) for v in reversed(value) if isinstance(v, (str, list, dict)))
        elif isinstance(value, dict):
            if isinstance(value, _Repeated):
                repeated.append(names.get(value.key.casefold()) if inside else None)
            below = []
            seen = set()
            for k, v in value.items():
                folded = k.casefold()
                if inside and folded in names:
                    if folded in seen:                  # "sql" and "SQL": a server may read either
                        repeated.append(names[folded])
                    seen.add(folded)
                    if isinstance(v, list):
                        found.extend((names[folded], x) for x in v)
                    elif v is not None:
                        found.append((names[folded], v))
                elif isinstance(v, (str, list, dict)):
                    below.append((v, k, depth + 1, inside or (depth == 0 and folded == "params")))
            stack.extend(reversed(below))
    return found, others, repeated


def _request_error(line: bytes, code: int, message: str) -> Optional[bytes]:
    """A JSON-RPC error for each request in a line that is not sent, as far as its id can be trusted, else None."""
    errors = [{"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}
              for rid in _ids_in(line, _REQUEST_KEY, ("method",)) if _id_key(rid) is not None]
    return _dump(errors if line.lstrip().startswith(b"[") else errors[0]) if errors else None


def _answer_ids(line: bytes) -> list:
    """The ids an unreadable server line answers (see _ids_in)."""
    return _ids_in(line, _ANSWER_KEY, ("result", "error"))


def _ids_in(line: bytes, marker: "re.Pattern[bytes]", keys: Tuple[str, ...]) -> list:
    """The ids of a line that failed the strict JSON check, as far as they can be trusted.

    A line that only has NaN/Infinity or bad bytes in it still parses loosely: the top-level ids are used. For broken
    JSON the id must stand at the very start, or at the very end right after "jsonrpc", and the line must have one of
    ``keys`` ("result" or "error" for an answer, "method" for a request); two different ids are not trusted."""
    try:
        msg = json.loads(line.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        if not marker.search(line):
            return []
        head, tail = _HEAD_ID.match(line[:_EDGE]), _BROKEN_TAIL_ID.search(line[-_EDGE:])
        try:
            ids = [json.loads(m.group(1)) for m in (head, tail) if m]
        except ValueError:
            return []
        return ids[:1] if len({_id_key(i) for i in ids}) == 1 else []
    return [m.get("id") for m in (msg if isinstance(msg, list) else [msg])
            if isinstance(m, dict) and any(k in m for k in keys)]


def _write(out: IO[bytes], data: bytes) -> None:
    out.write(data)
    out.flush()


def _write_host(proxy: Proxy, out: IO[bytes], data: bytes) -> None:
    with proxy.out_lock:
        _write(out, data)


def _pump_server(proxy: Proxy, src: IO[bytes], out: IO[bytes]) -> None:
    try:
        while True:
            line = src.readline(MAX_LINE + 1)
            if not line:
                return
            if len(line) <= MAX_LINE:
                try:
                    data = proxy.server_line(line)
                except Exception as e:  # noqa: BLE001 - fail closed in enforce, keep the pump alive
                    why = ()
                    if proxy.is_ledger_error(e):
                        why = (LEDGER_FAILED_CODE, LEDGER_FAILED)
                    else:
                        proxy.try_log("proxy_error", {"mode": proxy.mode, "error_type": type(e).__name__,
                                                      "length": len(line)})
                    data = line if proxy.mode == "shadow" else proxy.unreadable(line, *why)
                if data is not None:
                    _write_host(proxy, out, data)
                continue
            head, tail, length = line[:_EDGE], line[-_EDGE:], len(line)
            if proxy.mode == "shadow":
                _write(out, line)
            while not line.endswith(b"\n"):
                line = src.readline(_CHUNK)
                if not line:
                    break
                length += len(line)
                tail = (tail + line)[-_EDGE:]
                if proxy.mode == "shadow":
                    _write(out, line)
            if proxy.mode == "shadow":
                proxy.stats["too_large"] += 1
                proxy.try_log("proxy_too_large", {"mode": "shadow", "length": length})
                continue
            data = proxy.too_large(head, tail, length)
            if data is not None:
                _write_host(proxy, out, data)
    except (OSError, ValueError):                       # client or child went away
        return


def _pump_client(proxy: Proxy, src: IO[bytes], child_in: IO[bytes], done: threading.Event,
                 out: Optional[IO[bytes]] = None) -> None:
    """``out``: the host, for the answers to requests that are not sent (enforce mode with --sql-arg)."""
    limit = MAX_LINE + 1 if proxy.sql_names and proxy.mode == "enforce" else -1
    try:
        while True:
            line = src.readline(limit)
            if not line:
                return
            if limit > 0 and len(line) > MAX_LINE:      # read to its end in pieces, never sent
                head, tail, length = line[:_EDGE], line[-_EDGE:], len(line)
                while not line.endswith(b"\n"):
                    line = src.readline(_CHUNK)
                    if not line:
                        break
                    length += len(line)
                    tail = (tail + line)[-_EDGE:]
                forward, reply = None, proxy.client_too_large(head, tail, length)
            else:
                forward, reply = proxy.client_line(line)            # noted BEFORE the server can answer it
            if reply is not None and out is not None:
                _write_host(proxy, out, reply)
            if forward is not None:
                _write(child_in, forward)
    except (OSError, ValueError):
        return
    finally:
        try:
            child_in.close()
        except OSError:
            pass
        done.set()


def _stop(child: "subprocess.Popen[bytes]") -> None:
    if child.poll() is not None:
        return
    child.terminate()
    try:
        child.wait(timeout=EXIT_GRACE_S)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def _on_term(signum: int, frame: Any) -> None:
    raise KeyboardInterrupt


def resolve_command(command: List[str]) -> List[str]:
    """The first word looked up on PATH (on Windows this finds ``npx.cmd`` for ``npx``); unchanged if not found."""
    found = shutil.which(command[0]) if command else None
    return [found] + command[1:] if found else list(command)


def run(command: List[str], mode: str = "shadow", ledger: Optional[str] = DEFAULT_LEDGER,
        kinds: Optional[tuple] = None, media_mode: str = "block", stdin: Optional[IO[bytes]] = None,
        stdout: Optional[IO[bytes]] = None, stderr: Optional[IO[str]] = None, hard_exit: bool = False,
        vault_max_entries: Optional[int] = None, sql_args: Sequence[str] = (), sql_dialect: Optional[str] = None,
        sql_max_rows: int = DEFAULT_SQL_MAX_ROWS) -> int:
    """Run the proxy until the child exits (or the client closes stdin). Returns the server's exit code; 1 when that is 0
    but the ledger did not take an event.

    hard_exit (the CLI): if the client's stdin is still open, end the process with ``os._exit`` once the ledger is
    closed; a thread blocked on reading stdin can crash a normal interpreter shutdown (seen on Windows)."""
    stdin = stdin if stdin is not None else sys.stdin.buffer
    stdout = stdout if stdout is not None else sys.stdout.buffer
    stderr = stderr if stderr is not None else sys.stderr
    proxy = Proxy(mode, media_mode, kinds, sql_args, sql_dialect, sql_max_rows,
                  warn=lambda text: print(f"sangop wrap: warning: {text}", file=stderr, flush=True))
    try:
        configure(ledger_path=ledger, media_mode=media_mode,       # selftest; SANGOP_LEDGER_KEY as configure()
                  vault_max_entries=vault_max_entries)
    except (OSError, sqlite3.Error, ValueError) as e:              # no ledger, no proxy: the server is not started
        why = e.strerror if isinstance(e, OSError) and e.strerror else str(e)
        print(f"sangop wrap: cannot open the audit ledger {os.path.abspath(ledger) if ledger else ledger}: {why}. "
              "The server was not started. Give a file in a folder this user can write to with --ledger PATH "
              "(a full path, because an MCP host may start this program in another folder).", file=stderr, flush=True)
        return 2
    led = get_ledger()
    keyed = bool(getattr(led, "_key", None)) if led is not None else False
    prog = os.path.basename(command[0]) if command else ""
    if sql_args and sql_dialect is None:
        print("sangop wrap: warning: --sql-arg without --sql-dialect: name the server's database (for example "
              "--sql-dialect postgres), because databases read quotes and comments in different ways", file=stderr,
              flush=True)
    sql: Dict[str, Any] = {}
    unchecked = "arguments and the server's stderr are not"
    if sql_args:
        sql = {"sql_args": list(sql_args), "sql_dialect": sql_dialect, "sql_max_rows": sql_max_rows}
        unchecked = ("SQL in the named arguments is checked; arguments are not scrubbed and the server's stderr is not "
                     "checked")
    shown = "".join(f" {k}={','.join(v) if isinstance(v, list) else v or 'none'}" for k, v in sql.items())
    print(f"sangop wrap (experimental): mode={mode} media={media_mode} kinds={','.join(kinds) if kinds else 'all'} "
          f"ledger={ledger or 'off'} ledger_key={'set' if keyed else 'unset'} "
          f"vault_max_entries={vault_max_entries if vault_max_entries is not None else 'none'} server={prog}{shown} "
          f"(every response is checked except answers to initialize, ping and */list; {unchecked})",
          file=stderr, flush=True)
    try:
        _log("proxy_start", {"mode": mode, "media_mode": media_mode, "kinds": list(kinds) if kinds else None,
                             "vault_max_entries": vault_max_entries, "server": _plain(prog), **sql})
    except Exception:  # noqa: BLE001 - whatever it is, nothing would be recorded
        print("sangop wrap: cannot write to the audit ledger. The server was not started.", file=stderr, flush=True)
        return 2
    try:
        child = subprocess.Popen(resolve_command(command), stdin=subprocess.PIPE,  # the user's own MCP server command,
                                 stdout=subprocess.PIPE, stderr=None, shell=False)  # nosec B603 # never a shell
    except OSError as e:
        print(f"sangop wrap: cannot start the server {prog!r}: {e.strerror or e}", file=stderr, flush=True)
        proxy.try_log("proxy_exit", {"exit_code": None, "proxy_exit_code": 127, "reason": "start_failed"})
        return 127
    client_done = threading.Event()
    t_out = threading.Thread(target=_pump_server, args=(proxy, child.stdout, stdout), daemon=True)
    t_in = threading.Thread(target=_pump_client, args=(proxy, stdin, child.stdin, client_done, stdout), daemon=True)
    old = {}
    if threading.current_thread() is threading.main_thread():
        for name in ("SIGTERM", "SIGBREAK"):
            if hasattr(signal, name):
                old[name] = signal.signal(getattr(signal, name), _on_term)
    reason = "child_exit"
    try:
        t_out.start()
        t_in.start()
        eof_at = None
        while True:
            try:
                child.wait(timeout=0.1)
                break
            except subprocess.TimeoutExpired:
                pass
            if client_done.is_set():
                reason = "client_eof"
                eof_at = eof_at or time.monotonic()
                if time.monotonic() - eof_at > EXIT_GRACE_S:
                    _stop(child)
                    break
    except KeyboardInterrupt:
        reason = "interrupted"
        _stop(child)
    finally:
        for name, handler in old.items():
            signal.signal(getattr(signal, name), handler)
    t_out.join(timeout=EXIT_GRACE_S)                    # send what the server wrote before it exited
    rc = child.returncode if child.returncode is not None else 1
    server_code = code = 128 - rc if rc < 0 else rc     # POSIX: killed by signal N -> 128 + N
    s, failed = proxy.stats, proxy.ledger_failures()
    if failed:
        code = code or 1
    proxy.try_log("proxy_exit", {"exit_code": server_code, "proxy_exit_code": code, "reason": reason,
                                 "results_checked": s["results"], "pii_found_total": s["values"],
                                 "media_blocked": s["media_blocked"], "non_json": s["non_json"], "too_large": s["too_large"],
                                 "ledger_failed": failed,
                                 **({"sql_checked": s["sql_checked"], "sql_failed": s["sql_failed"],
                                     "client_lines_refused": s["client_lines_refused"]} if sql_args else {})})
    failed = proxy.ledger_failures()
    if failed:
        print(f"sangop wrap: the audit ledger did not take {failed} event(s), so its rows may be incomplete; look at "
              "sangop audit verify", file=stderr, flush=True)
        code = code or 1
    verb = "masked" if mode == "enforce" else "would mask (shadow)"
    print(f"sangop wrap: {s['results']} result(s) checked, {s['values']} value(s) {verb}, "
          f"{s['media_blocked']} media item(s) blocked; server exit code {server_code}, "
          f"sangop wrap exit code {code}", file=stderr, flush=True)
    if sql_args:
        what = "refused" if mode == "enforce" else "would be refused (shadow)"
        print(f"sangop wrap: {s['sql_checked']} SQL argument(s) checked, {s['sql_failed']} {what}", file=stderr,
              flush=True)
    if hard_exit and t_in.is_alive():
        configure(ledger_path=None, run_selftest=False)              # closes the ledger
        stdout.flush()
        os._exit(code)
    return code


def _max_entries(text: str) -> int:
    try:
        n = int(text)
    except ValueError:
        n = 0
    if n < 1:
        raise argparse.ArgumentTypeError("must be a whole number >= 1")
    return n


def _sql_name(text: str) -> str:
    if not text.strip() or not text.isprintable():
        raise argparse.ArgumentTypeError("--sql-arg needs the name of a tool argument, for example sql")
    return text.strip()


def _sql_dialect(text: str) -> str:
    name = text.strip().lower()
    try:
        if not re.fullmatch(r"[a-z0-9_]+", name):
            raise ValueError
        Dialect.get_or_raise(name)
    except ValueError:
        raise argparse.ArgumentTypeError(f"unknown SQL dialect {text!r}; for example postgres, mysql, sqlite") from None
    return name


def _sql_rows(text: str) -> int:
    if not re.fullmatch(r"[0-9]{1,9}", text):
        raise argparse.ArgumentTypeError("must be a whole number >= 0 (0: no LIMIT needed)")
    return int(text)


def parse_args(argv: List[str]) -> Tuple[argparse.Namespace, List[str]]:
    """Options before ``--``, the server command after it."""
    if "--" in argv:
        i = argv.index("--")
        opts, command = argv[:i], argv[i + 1:]
    else:
        opts, command = argv, []
    p = argparse.ArgumentParser(prog="sangop wrap", description="EXPERIMENTAL: run one stdio MCP server behind "
                                "Sangop. Checks every server response except answers to initialize, ping and */list; with "
                                "--sql-arg also the SQL in the named arguments. Arguments are not scrubbed and the "
                                "server's stderr passes unchanged.")
    p.add_argument("--mode", choices=["shadow", "enforce"], default="shadow")
    p.add_argument("--ledger", default=DEFAULT_LEDGER, help=f"audit ledger path (default {DEFAULT_LEDGER})")
    p.add_argument("--kinds", default=None, help="comma-separated kinds to look for (default: all)")
    p.add_argument("--media-mode", choices=list(MEDIA_MODES), default="block")
    p.add_argument("--vault-max-entries", type=_max_entries, default=None, metavar="N",
                   help="cap the token vault at N distinct values; after that new values are redacted (default: no cap)")
    p.add_argument("--sql-arg", action="append", type=_sql_name, default=None, metavar="NAME",
                   help="tool argument that holds SQL, checked before the server gets it (repeat for more names)")
    p.add_argument("--sql-dialect", type=_sql_dialect, default=None, metavar="NAME",
                   help="database of the server, for example postgres, mysql, sqlite (needs --sql-arg)")
    p.add_argument("--sql-max-rows", type=_sql_rows, default=None, metavar="N",
                   help=f"highest LIMIT (default {DEFAULT_SQL_MAX_ROWS}; 0: no LIMIT needed; needs --sql-arg)")
    p.add_argument("--dry-run", action="store_true", help="print what would run and exit")
    return p.parse_args(opts), command


def main(argv: List[str]) -> int:
    args, command = parse_args(argv)
    if not command:
        print("sangop wrap: give the server command after --, e.g. sangop wrap -- python server.py", file=sys.stderr)
        return 2
    if not args.sql_arg and (args.sql_dialect is not None or args.sql_max_rows is not None):
        print("sangop wrap: --sql-dialect and --sql-max-rows do nothing without --sql-arg NAME (the tool argument that "
              "holds SQL)", file=sys.stderr)
        return 2
    sql_args = tuple({name.casefold(): name for name in args.sql_arg or ()}.values())
    sql_max_rows = DEFAULT_SQL_MAX_ROWS if args.sql_max_rows is None else args.sql_max_rows
    kinds = None
    if args.kinds:
        kinds = tuple(k.strip() for k in args.kinds.split(",") if k.strip())
        bad = sorted(set(kinds) - known_kinds())
        if bad or not kinds:
            print(f"sangop wrap: unknown kind(s) {bad}; known: {sorted(known_kinds())}", file=sys.stderr)
            return 2
    if args.dry_run:
        print(json.dumps({"command": resolve_command(command), "mode": args.mode, "media_mode": args.media_mode,
                          "ledger": args.ledger, "kinds": list(kinds) if kinds else "all",
                          "vault_max_entries": args.vault_max_entries,
                          "sql_args": list(sql_args) or "not checked",
                          **({"sql_dialect": args.sql_dialect, "sql_max_rows": sql_max_rows or "no limit"}
                             if sql_args else {})}, indent=2))
        return 0
    return run(command, args.mode, args.ledger, kinds, args.media_mode, hard_exit=True,
               vault_max_entries=args.vault_max_entries, sql_args=sql_args, sql_dialect=args.sql_dialect,
               sql_max_rows=sql_max_rows)
