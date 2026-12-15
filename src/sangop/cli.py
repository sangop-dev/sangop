"""sangop command line.

  sangop scan PATH [--fail-on secret|pii|any|none] [--json]
  sangop sql-check "SQL" [--max-rows N] [--dialect postgres] [--allow-write]
  sangop audit verify [--db .sangop/audit.db] [--anchor ID:HASH]   (key: env SANGOP_LEDGER_KEY)
  sangop audit tail   [--db .sangop/audit.db] [-n 20]
  sangop audit export [--db .sangop/audit.db] [--since ISO_UTC] [--out FILE]   (JSON Lines, read-only open)
  sangop audit summary [--db .sangop/audit.db] [--since ISO_UTC] [--anchor ID:HASH] [--json]   (read-only open)
  sangop keygen                       (prints a random ledger key; writes no file)
  sangop selftest
  sangop demo                         (one-command demo: synthetic values, temporary ledger, no network)
  sangop wrap [--mode shadow|enforce] [--ledger PATH] [--kinds K1,K2] [--media-mode block|allow] [--dry-run]
              -- <server command> [args...]   (EXPERIMENTAL stdio proxy for one MCP server; see sangop.proxy)
  sangop version

`scan` is meant for files YOU own or are authorised to inspect. It reads
local files only and never uploads anything. Values are always printed masked.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import secrets
import sqlite3
import sys
from typing import Iterator, List

from . import __version__
from .audit import AuditLedger, parse_utc
from .detectors import find_all
from .sqlguard import SqlPolicy, check_sql

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache",
             ".pytest_cache", "dist", "build", ".sangop", ".idea", ".tox"}
MAX_BYTES = 2 * 1024 * 1024


def _iter_files(root: str) -> Iterator[str]:
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            yield os.path.join(dirpath, name)


def _read_text(path: str) -> str | None:
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None                     # binary
    return data.decode("utf-8", errors="replace")


def cmd_scan(args: argparse.Namespace) -> int:
    results: List[dict] = []
    files = 0
    for path in _iter_files(args.path):
        text = _read_text(path)
        if text is None:
            continue
        files += 1
        for f in find_all(text):
            line = text.count("\n", 0, f.start) + 1
            results.append({"file": path, "line": line, "kind": f.kind,
                            "category": f.category, "preview": f.masked()})
    secrets_n = sum(r["category"] == "secret" for r in results)
    pii_n = sum(r["category"] == "pii" for r in results)
    if args.json:
        print(json.dumps({"files_scanned": files, "secrets": secrets_n, "pii": pii_n,
                          "findings": results}, indent=2))
    else:
        for r in results:
            tag = "SECRET" if r["category"] == "secret" else "PII   "
            print(f"[{tag}] {r['file']}:{r['line']}  {r['kind']:<22} {r['preview']}")
        print(f"\nScanned {files} file(s): {secrets_n} secret(s), {pii_n} PII value(s). "
              "Values shown masked. Local scan only - nothing was uploaded.")
    fail = {"secret": secrets_n > 0, "pii": pii_n > 0,
            "any": (secrets_n + pii_n) > 0, "none": False}[args.fail_on]
    return 1 if fail else 0


def cmd_sql_check(args: argparse.Namespace) -> int:
    policy = SqlPolicy(read_only=not args.allow_write, max_rows=args.max_rows,
                       rewrite_limit=args.rewrite_limit, dialect=args.dialect,
                       require_filter_column=args.require_filter)
    v = check_sql(args.sql, policy)
    print(json.dumps({"allowed": v.allowed, "code": v.code or None, "reason": v.reason, "type": v.statement_type,
                      "sql": v.sql}, indent=2))
    return 0 if v.allowed else 2


def _same_file(a: str, b: str) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def _audit_export(led: AuditLedger, args: argparse.Namespace, since) -> int:
    """One JSON object per row on stdout or in --out. The ledger is opened read-only."""
    if args.out:
        if any(_same_file(args.out, args.db + suffix) for suffix in ("", "-wal", "-shm", "-journal")):
            print(f"--out must not be the ledger file itself ({args.db})", file=sys.stderr)
            return 2
        n = 0
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
            for row in led.rows(since):
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                n += 1
        print(f"{n} row(s) written to {args.out}", file=sys.stderr)
        return 0
    for row in led.rows(since):
        print(json.dumps(row, ensure_ascii=True))
    return 0


def _print_counts(title: str, counts: dict, unit: str = "") -> None:
    print(f"{title}:")
    if not counts:
        print("  (none)")
    for name, n in counts.items():
        print(f"  {name:<28} {n}{unit}")


def _audit_summary(led: AuditLedger, args: argparse.Namespace, since) -> int:
    s = led.summary(since=since, anchor=args.anchor)
    if args.json:
        print(json.dumps(s, indent=2, ensure_ascii=True))
        return 0 if s["verify"]["ok"] else 3
    print(f"Sangop audit summary of {s['path']}")
    print(f"rows: {s['rows']}" + (f" (ts_utc at or after {s['since']})" if s["since"] else " (all)"))
    print(f"first ts_utc: {s['first_ts_utc'] or '-'}")
    print(f"last ts_utc:  {s['last_ts_utc'] or '-'}")
    _print_counts("events by type", s["events"])
    _print_counts("PII found by kind (counts, no values)", s["pii_found"])
    _print_counts("SQL blocked (enforce) by reason_code", s["sql_blocked"])
    _print_counts("SQL would-block (shadow) by reason_code", s["sql_would_block"])
    d = s["detokenize"]
    print(f"detokenize events: {d['events']}")
    for kind, n in d["events_by_kind"].items():
        print(f"  {kind:<28} {n} event(s), {d['values_by_kind'].get(kind, 0)} value(s)")
    v = s["verify"]
    print(f"verify (whole ledger): {'OK' if v['ok'] else 'TAMPERED'} ({v['mode']}): {v['message']}")
    return 0 if v["ok"] else 3


def cmd_audit(args: argparse.Namespace) -> int:
    if not os.path.exists(args.db):
        print(f"No ledger at {args.db}")
        return 1
    if args.action in ("export", "summary"):
        since = None
        if args.since:
            try:
                since = parse_utc(args.since)
            except ValueError:
                print(f"--since must be an ISO 8601 time such as 2026-12-01 or 2026-12-01T00:00:00Z, got {args.since!r}",
                      file=sys.stderr)
                return 2
        try:
            led = AuditLedger(args.db, read_only=True)
        except (ValueError, OSError, sqlite3.DatabaseError) as e:
            print(f"cannot read the ledger: {e}", file=sys.stderr)
            return 1
        try:
            return (_audit_export if args.action == "export" else _audit_summary)(led, args, since)
        finally:
            led.close()
    led = AuditLedger(args.db)
    try:
        if args.action == "verify":
            rep = led.verify_report(anchor=args.anchor)
            print(f"{'OK' if rep['ok'] else 'TAMPERED'} ({rep['mode']}): {rep['message']}")
            if rep["anchor"]:
                print(f"anchor: {rep['anchor']}")
                print("(keep a copy of the anchor where the ledger's writer cannot change it; pass it as --anchor next time)")
            return 0 if rep["ok"] else 3
        for row in led.tail(args.n):
            print(json.dumps(row, ensure_ascii=False))
        return 0
    finally:
        led.close()


KEYGEN_NOTE = ("Keep this key in a password manager. Never put it in git, chat or screenshots. "
               "Set it as SANGOP_LEDGER_KEY in the environment of the process that writes the ledger.")


def cmd_keygen(_: argparse.Namespace) -> int:
    """Print one random 32-byte key (64 hex characters) on stdout. Nothing is written to any file."""
    print(secrets.token_hex(32))
    print(KEYGEN_NOTE, file=sys.stderr)
    return 0


def cmd_selftest(_: argparse.Namespace) -> int:
    from .guard import _STATE, selftest
    _STATE.ledger = None
    print(json.dumps(selftest(), indent=2))
    return 0


def cmd_demo(_: argparse.Namespace) -> int:
    from .demo import run_demo
    return run_demo()


def _stdout_reader_gone(exc: OSError) -> bool:
    """True when ``exc`` means the program reading our stdout has closed it. POSIX raises BrokenPipeError; Windows
    raises OSError(EINVAL) instead, so there a zero-byte WriteFile on stdout tells whether the pipe is really closed
    (ERROR_NO_DATA / ERROR_BROKEN_PIPE); any other EINVAL is raised as before."""
    if isinstance(exc, BrokenPipeError):
        return True
    if sys.platform != "win32" or exc.errno != errno.EINVAL:
        return False
    try:
        import ctypes
        import msvcrt
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.DWORD,
                                       ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        written = wintypes.DWORD(0)
        handle = msvcrt.get_osfhandle(sys.stdout.fileno())
        if kernel32.WriteFile(handle, b"", 0, ctypes.byref(written), None):
            return False                 # stdout still takes writes: the error came from somewhere else
        return ctypes.get_last_error() in (232, 109)   # ERROR_NO_DATA, ERROR_BROKEN_PIPE
    except Exception:  # noqa: BLE001 - cannot tell: treat it as any other error
        return False


def main(argv: List[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sangop", description="Sangop local safety tools (no network).")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan your own files for secrets and PII (masked output)")
    s.add_argument("path")
    s.add_argument("--fail-on", choices=["secret", "pii", "any", "none"], default="secret")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_scan)

    q = sub.add_parser("sql-check", help="check one SQL statement against the policy")
    q.add_argument("sql")
    q.add_argument("--max-rows", type=int, default=100)
    q.add_argument("--rewrite-limit", action="store_true")
    q.add_argument("--dialect", default=None)
    q.add_argument("--require-filter", default=None, metavar="COLUMN")
    q.add_argument("--allow-write", action="store_true")
    q.set_defaults(func=cmd_sql_check)

    a = sub.add_parser("audit", help="verify, view, export or summarise the audit ledger")
    a.add_argument("action", choices=["verify", "tail", "export", "summary"])
    a.add_argument("--db", default=".sangop/audit.db")
    a.add_argument("--anchor", default=None, help="'<id>:<hash>' printed by an earlier verify; detects cut-off rows")
    a.add_argument("-n", type=int, default=20)
    a.add_argument("--since", default=None, metavar="ISO_UTC",
                   help="export/summary: only rows at or after this time (no offset = UTC)")
    a.add_argument("--out", default=None, metavar="FILE", help="export: write JSON Lines to FILE instead of stdout")
    a.add_argument("--json", action="store_true", help="summary: print JSON")
    a.set_defaults(func=cmd_audit)

    k = sub.add_parser("keygen", help="print a random ledger key for SANGOP_LEDGER_KEY (writes no file)")
    k.set_defaults(func=cmd_keygen)

    t = sub.add_parser("selftest", help="canary test with synthetic values")
    t.set_defaults(func=cmd_selftest)

    d = sub.add_parser("demo", help="see masking, SQL blocking and the audit ledger work (synthetic values, no network)")
    d.set_defaults(func=cmd_demo)

    w = sub.add_parser("wrap", help="EXPERIMENTAL: run one stdio MCP server behind Sangop (sangop wrap --help)",
                       add_help=False)
    w.set_defaults(func=None)

    v = sub.add_parser("version")
    v.set_defaults(func=lambda _: print(__version__) or 0)

    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["wrap"]:
        # parsed by sangop.proxy: everything after "--" is the server command and must not be read as options
        from .proxy import main as wrap_main
        return wrap_main(argv[1:])
    args = p.parse_args(argv)
    try:
        rc = args.func(args)
        sys.stdout.flush()               # a closed pipe shows up here, not at interpreter exit
        return rc
    except OSError as e:
        # the reader went away early (`sangop audit export | head`): no traceback, the usual Python recipe -
        # point stdout at devnull so the flush at exit does not fail again, and end with exit code 1
        if not _stdout_reader_gone(e):
            raise
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except (OSError, ValueError, AttributeError):
            pass                         # stdout has no file descriptor (for example when captured): nothing to do
        return 1


if __name__ == "__main__":
    sys.exit(main())
