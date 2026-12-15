"""``sangop wrap``: an EXPERIMENTAL basic stdio proxy for ONE MCP server you did not write (open core).

    host (Claude Desktop, Cursor, ...)  <->  sangop wrap  <->  the MCP server (any language, started as a child)

    sangop wrap [--mode shadow|enforce] [--ledger PATH] [--kinds K1,K2] [--media-mode block|allow]
                [--vault-max-entries N] [--dry-run] -- <server command> [args...]

MCP stdio framing is one JSON-RPC message per line. Two threads copy lines (no ``select`` on pipes, so it runs on
Windows and Linux); the child's stderr goes straight through.

* Client -> server: forwarded UNCHANGED. The proxy notes the method and id of each request. Arguments are NOT
  scrubbed and NOT detokenized, and there is no SQL guard in the proxy.
* Server -> client, fail closed (review of 14 Dec 2026, M-P1/M-P2): every response (a message with ``result`` or
  ``error``) is checked with the open-core scrubber (``scrub_obj``: tokenize, media per ``--media-mode``) on
  ``result`` and on the whole ``error`` (an object or not) - unless its id matches a pending client request whose
  method is in ``SAFE_METHODS`` (initialize, ping and the four ``*/list`` methods). So the results of ``tools/call``,
  ``resources/read``, ``tasks/result``, ``tasks/get``, ``prompts/get``, an id the client never sent and a second
  answer to the same id are all checked. Numeric ids are compared as numbers (1 == 1.0); 1 and "1" differ.
  ``enforce`` always sends a copy rebuilt from the parsed message with only ``jsonrpc``, ``id``, ``result`` and
  ``error`` at the top (never the original bytes); ``shadow`` (default) sends the original bytes and counts the same
  responses. Each checked response writes one ``proxy_tool_result`` ledger event (counts by kind, never values).
  Requests and notifications from the server (a ``method`` and no ``result``/``error``) pass unchanged (enforce
  re-serializes them). A JSON value that is not an object (a bare string, say) is checked as a whole.
* A server line that is not JSON: enforce drops it, shadow forwards it; both write ``proxy_non_json`` (length only).
  A server line over ``MAX_LINE`` bytes: enforce answers the request with a JSON-RPC error instead (nothing is sent
  if its id cannot be found), shadow forwards it; both write ``proxy_too_large``.
* One ``Vault`` for the proxy's lifetime, so a value gets the same token in every result. ``--vault-max-entries N``
  caps it (default: no cap): after N distinct values, new values are redacted and one ``vault_full`` event is written.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess  # nosec B404 # starts the user's own MCP server, never with a shell
import sys
import threading
import time
from collections import Counter
from typing import IO, Any, Dict, List, Optional, Tuple

from .guard import _effective_kinds, _log, configure, get_ledger, get_vault
from .detectors import known_kinds
from .tokenizer import MEDIA_MODES, _Ctx, _media_b64, _media_placeholder, scrub_obj, scrub_text

MAX_LINE = 16 * 1024 * 1024
DEFAULT_LEDGER = os.path.join(".sangop", "proxy_audit.db")
# answers to these client requests are metadata the host needs as sent (tool schemas, capabilities): not checked.
# Kept small on purpose; everything else is checked (fail closed).
SAFE_METHODS = ("initialize", "ping", "tools/list", "prompts/list", "resources/list", "resources/templates/list")
_RESPONSE_KEYS = ("jsonrpc", "id", "result", "error")
TOO_LARGE = "response too large for Sangop proxy"
TOO_LARGE_CODE = -32001
EXIT_GRACE_S = 5.0
_CHUNK = 64 * 1024
_EDGE = 4096
_ID = rb'(-?\d+|"(?:[^"\\]|\\.)*")'
_HEAD_ID = re.compile(rb'^\s*\{(?:\s*"jsonrpc"\s*:\s*"2\.0"\s*,)?\s*"id"\s*:\s*' + _ID)
_TAIL_ID = re.compile(rb'[,{]\s*"id"\s*:\s*' + _ID + rb'\s*\}\s*$')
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


def _dump(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"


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


class Proxy:
    """The message logic, without threads or pipes (so tests can drive it directly)."""

    def __init__(self, mode: str = "shadow", media_mode: str = "block", kinds: Optional[tuple] = None) -> None:
        if mode not in ("shadow", "enforce"):
            raise ValueError("mode must be 'shadow' or 'enforce'")
        if media_mode not in MEDIA_MODES:
            raise ValueError(f"media_mode must be one of {MEDIA_MODES}")
        self.mode, self.media_mode, self.kinds = mode, media_mode, kinds
        self._pending: Dict[str, Tuple[str, Optional[str]]] = {}
        self._lock = threading.Lock()
        self.stats: Counter = Counter()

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

    # ---- server -> client ----------------------------------------------------------------------------------------
    def server_line(self, line: bytes) -> Optional[bytes]:
        """The bytes to send to the client for one server line (None: send nothing)."""
        if not line.strip():
            return line
        try:
            msg = json.loads(line, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            self.stats["non_json"] += 1
            _log("proxy_non_json", {"mode": self.mode, "length": len(line)})
            return line if self.mode == "shadow" else None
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
        if entry is not None and entry[0] in SAFE_METHODS:
            return new
        method, tool = entry if entry is not None else (None, None)
        for field in ("jsonrpc", "id"):                 # the client's own id is left as it is
            if isinstance(new.get(field), str) and (field == "jsonrpc" or entry is None):
                new[field], _ = self._scrub(new[field], counts, media_events)
        for field in ("result", "error"):               # error: an object or not, all of it
            if field in new:
                new[field], _ = self._scrub(new[field], counts, media_events)
        self._record(method, tool, counts, media_events, is_error="error" in new, matched=entry is not None)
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
        rec: Dict[str, Any] = {"method": method, "tool": safe_tool, "mode": self.mode, "media_mode": self.media_mode,
                               "pii_found": dict(counts), "is_error": is_error, "id_matched": matched}
        for ev in media_events:
            name = ev.pop("event")
            field = "media_blocked" if name == "media_blocked" else "media_unscanned"
            rec[field] = rec.get(field, 0) + 1
            self.stats[field] += 1
            _log(name, {"method": method, "tool": safe_tool, "mode": self.mode,
                               "media_mode": self.media_mode, **ev})
        self.stats["results"] += 1
        self.stats["values"] += sum(counts.values())
        _log("proxy_tool_result", rec)

    def too_large(self, head: bytes, tail: bytes, length: int) -> Optional[bytes]:
        """Enforce mode, a server line over MAX_LINE: a JSON-RPC error for its id, or None if no id is found."""
        m = _HEAD_ID.match(head) or _TAIL_ID.search(tail)
        rid = json.loads(m.group(1)) if m else None
        key = _id_key(rid)
        with self._lock:
            entry = self._pending.pop(key, None) if key else None
        self.stats["too_large"] += 1
        _log("proxy_too_large", {"mode": self.mode, "length": length, "id_found": key is not None,
                                 "method": entry[0] if entry else None})
        if key is None:
            return None
        return _dump({"jsonrpc": "2.0", "id": rid, "error": {"code": TOO_LARGE_CODE, "message": TOO_LARGE}})


def _write(out: IO[bytes], data: bytes) -> None:
    out.write(data)
    out.flush()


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
                    _log("proxy_error", {"mode": proxy.mode, "error_type": type(e).__name__, "length": len(line)})
                    data = line if proxy.mode == "shadow" else None
                if data is not None:
                    _write(out, data)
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
                _log("proxy_too_large", {"mode": "shadow", "length": length})
                continue
            data = proxy.too_large(head, tail, length)
            if data is not None:
                _write(out, data)
    except (OSError, ValueError):                       # client or child went away
        return


def _pump_client(proxy: Proxy, src: IO[bytes], child_in: IO[bytes], done: threading.Event) -> None:
    try:
        while True:
            line = src.readline()
            if not line:
                return
            proxy.note_client_line(line)              # noted BEFORE the server can answer it
            child_in.write(line)
            child_in.flush()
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
        vault_max_entries: Optional[int] = None) -> int:
    """Run the proxy until the child exits (or the client closes stdin). Returns the child's exit code.

    hard_exit (the CLI): if the client's stdin is still open, end the process with ``os._exit`` once the ledger is
    closed; a thread blocked on reading stdin can crash a normal interpreter shutdown (seen on Windows)."""
    stdin = stdin if stdin is not None else sys.stdin.buffer
    stdout = stdout if stdout is not None else sys.stdout.buffer
    stderr = stderr if stderr is not None else sys.stderr
    proxy = Proxy(mode, media_mode, kinds)
    configure(ledger_path=ledger, media_mode=media_mode,       # selftest; SANGOP_LEDGER_KEY as configure()
              vault_max_entries=vault_max_entries)
    led = get_ledger()
    keyed = bool(getattr(led, "_key", None)) if led is not None else False
    prog = os.path.basename(command[0]) if command else ""
    print(f"sangop wrap (experimental): mode={mode} media={media_mode} kinds={','.join(kinds) if kinds else 'all'} "
          f"ledger={ledger or 'off'} ledger_key={'set' if keyed else 'unset'} "
          f"vault_max_entries={vault_max_entries if vault_max_entries is not None else 'none'} server={prog} "
          "(every response is checked except answers to initialize, ping and */list; arguments and the server's "
          "stderr are not)", file=stderr, flush=True)
    _log("proxy_start", {"mode": mode, "media_mode": media_mode, "kinds": list(kinds) if kinds else None,
                         "vault_max_entries": vault_max_entries, "server": prog})
    try:
        child = subprocess.Popen(resolve_command(command), stdin=subprocess.PIPE,  # the user's own MCP server command,
                                 stdout=subprocess.PIPE, stderr=None, shell=False)  # nosec B603 # never a shell
    except OSError as e:
        print(f"sangop wrap: cannot start the server {prog!r}: {e.strerror or e}", file=stderr, flush=True)
        _log("proxy_exit", {"exit_code": 127, "reason": "start_failed"})
        return 127
    client_done = threading.Event()
    t_out = threading.Thread(target=_pump_server, args=(proxy, child.stdout, stdout), daemon=True)
    t_in = threading.Thread(target=_pump_client, args=(proxy, stdin, child.stdin, client_done), daemon=True)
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
    code = 128 - rc if rc < 0 else rc                   # POSIX: killed by signal N -> 128 + N
    s = proxy.stats
    _log("proxy_exit", {"exit_code": code, "reason": reason, "results_checked": s["results"],
                        "pii_found_total": s["values"], "media_blocked": s["media_blocked"],
                        "non_json": s["non_json"], "too_large": s["too_large"]})
    verb = "masked" if mode == "enforce" else "would mask (shadow)"
    print(f"sangop wrap: {s['results']} result(s) checked, {s['values']} value(s) {verb}, "
          f"{s['media_blocked']} media item(s) blocked; server exit code {code}", file=stderr, flush=True)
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


def parse_args(argv: List[str]) -> Tuple[argparse.Namespace, List[str]]:
    """Options before ``--``, the server command after it."""
    if "--" in argv:
        i = argv.index("--")
        opts, command = argv[:i], argv[i + 1:]
    else:
        opts, command = argv, []
    p = argparse.ArgumentParser(prog="sangop wrap", description="EXPERIMENTAL: run one stdio MCP server behind "
                                "Sangop. Checks every server response except answers to initialize, ping and */list; arguments are not "
                                "scrubbed and the server's stderr passes unchanged.")
    p.add_argument("--mode", choices=["shadow", "enforce"], default="shadow")
    p.add_argument("--ledger", default=DEFAULT_LEDGER, help=f"audit ledger path (default {DEFAULT_LEDGER})")
    p.add_argument("--kinds", default=None, help="comma-separated kinds to look for (default: all)")
    p.add_argument("--media-mode", choices=list(MEDIA_MODES), default="block")
    p.add_argument("--vault-max-entries", type=_max_entries, default=None, metavar="N",
                   help="cap the token vault at N distinct values; after that new values are redacted (default: no cap)")
    p.add_argument("--dry-run", action="store_true", help="print what would run and exit")
    return p.parse_args(opts), command


def main(argv: List[str]) -> int:
    args, command = parse_args(argv)
    if not command:
        print("sangop wrap: give the server command after --, e.g. sangop wrap -- python server.py", file=sys.stderr)
        return 2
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
                          "vault_max_entries": args.vault_max_entries}, indent=2))
        return 0
    return run(command, args.mode, args.ledger, kinds, args.media_mode, hard_exit=True,
               vault_max_entries=args.vault_max_entries)
