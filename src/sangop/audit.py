"""Hash-chained audit ledger, tamper-evident with a key and anchor (SQLite WAL, optionally keyed with HMAC-SHA256).

Rule: raw PII or secrets are NEVER written here. Only event metadata,
PII *counts by kind*, verdicts, and already-scrubbed text.

Without a key the chain is a plain SHA-256 chain: it shows accidental damage and clumsy edits, but someone who can
write the file can edit rows and recompute every later hash. With a key (``AuditLedger(key=...)`` or the
``SANGOP_LEDGER_KEY`` environment variable, at least 16 characters, kept OUTSIDE the ledger file) every row is an
HMAC-SHA256, which cannot be recomputed without the key. A ledger rebuilt WITHOUT the key has plain rows, so with a
key set, plain rows are not OK unless you say that they are older rows (``verify_report(allow_unkeyed=True)``).
Neither mode can see that the LAST rows were cut off, or that an older copy of the file was put back: copy
``anchor()`` ("id:hash" of the newest row) somewhere the writer cannot reach and pass it to
``verify_report(anchor=...)`` for that. The hash does not cover ``id``, only the order and content of the rows.

The hash covers the text ``prev|ts|event|record``. So that this text can be read in one way only, the time has one
fixed form, an event name has no ``|`` in it, and a record is a JSON object: ``append`` writes nothing else and
``verify`` accepts nothing else. An SQLite file can also hold a trigger, a view or a generated column that drops rows
without an error, so the structure of the file must be exactly the one Sangop makes: the writer checks it when it opens
the file and before every row, reads each new row back before it commits, and raises ``LedgerError`` if anything
differs. ``verify`` and ``summary`` call such a file "tampered". An index counts as well, also a plain one: it can hold
an expression that fails for some rows and not for others, and Sangop makes none.

A row that could not be written (a full disk, a lock that was held too long, a changed file) is counted, and the next row
that can be written comes after a ``ledger_gap`` row with that number (``{"missed": N}``), in the same transaction. So a
ledger that did not take rows for a while says so itself. The count is kept in the memory of the writing process.

``AuditLedger(path, read_only=True)`` opens an existing ledger without writing to it (``sangop audit export`` and
``sangop audit summary`` use it): ``rows()`` gives every row as a dict, ``summary()`` counts them.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
import warnings
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

GENESIS = "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc    TEXT NOT NULL,
    event     TEXT NOT NULL,
    record    TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL,
    alg       TEXT NOT NULL DEFAULT 'sha256'
);
"""
ALG_PLAIN = "sha256"
ALG_KEYED = "hmac-sha256"
KEY_ENV = "SANGOP_LEDGER_KEY"
MIN_KEY_LEN = 16


# The structure an ``events`` table may have, as sqlite_master stores it and as PRAGMA table_xinfo reads it: the one
# above, and the one before 0.1.4 (no ``alg``). Adding the column with ALTER TABLE gives the text of the first one.
_CREATE_NEW = _SCHEMA.replace("IF NOT EXISTS ", "").strip().rstrip(";")
_ALG_COLUMN = "alg       TEXT NOT NULL DEFAULT 'sha256'"
_CREATE_OLD = re.sub(r",\s*" + re.escape(_ALG_COLUMN), "", _CREATE_NEW)
_XINFO_NEW = [("id", "INTEGER", 0, None, 1, 0)] + [
    (name, "TEXT", 1, None, 0, 0) for name in ("ts_utc", "event", "record", "prev_hash", "hash")] + [
    ("alg", "TEXT", 1, "'sha256'", 0, 0)]
_WRONG_STRUCTURE = ("the structure of the ledger file is not Sangop's (the events table was replaced or changed, or a "
                    "trigger or an index was added to it): rows may have been dropped or refused. If it is your own "
                    "index, remove it with DROP INDEX")
GAP_EVENT = "ledger_gap"
_NOT_AS_WRITTEN = "the ledger file did not keep the new row as it was written; the row was rolled back"
# SQLite's own tokens, as far as CREATE TRIGGER needs them (its white space is ASCII only)
_SQL_TOKEN = re.compile(r"""[ \t\n\f\r]+|--[^\n]*|/\*.*?(?:\*/|\Z)|("(?:[^"]|"")*"|'(?:[^']|'')*'|`(?:[^`]|``)*`"""
                        r"""|\[[^\]]*\]|[0-9A-Za-z_$\x80-\U0010ffff]+|.)""", re.S)
_TS_FORM = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}\+00:00")


class LedgerError(sqlite3.DatabaseError):
    """The ledger did not take a row: the file is not built the way Sangop builds it, it did not keep the row as it was
    written, or SQLite gave an error (then ``__cause__`` is that error). Nothing was added."""


def _text(raw: bytes) -> Any:
    """SQLite text as str; bytes that are not UTF-8 stay bytes, so that such a row can be named instead of failing."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw


@functools.lru_cache(maxsize=64)        # the same few texts before every row
def _plain_sql(sql: str) -> str:
    return re.sub(r"[ \t\n\f\r]+", " ", re.sub(r"[ \t\n\f\r]*([(),])[ \t\n\f\r]*", r"\1", sql))


_FORMS = {_plain_sql(_CREATE_NEW): "current", _plain_sql(_CREATE_OLD): "old"}


def _trigger_table(sql: str) -> Optional[str]:
    """The table a CREATE TRIGGER text puts its trigger on, in lower case; None when the text is not a trigger. A text
    that cannot be read counts as one on ``events``."""
    words = (m.group(1) for m in _SQL_TOKEN.finditer(sql) if m.group(1))
    head = [next(words, "").upper() for _ in range(2)]
    if head[1] in ("TEMP", "TEMPORARY"):
        head[1] = next(words, "").upper()
    if head != ["CREATE", "TRIGGER"]:
        return None
    for word in words:
        if word.upper() == "ON":
            name = next(words, "events")
            if next(words, "") == ".":
                name = next(words, "events")
            if name[0] in "\"'`":
                name = name[1:-1].replace(name[0] * 2, name[0])
            return name.strip("[]").lower()
    return "events"


def _structure(con: sqlite3.Connection) -> str:
    """"current", "old" (before 0.1.4, no ``alg`` column), "missing" (no ``events`` at all) or "changed".

    The text in sqlite_master is what SQLite itself builds the tables and triggers from; the other columns there can be
    edited to say something else, so a trigger is recognised by its text too."""
    form, named = [], False
    for kind, name, table, sql in con.execute("SELECT type, name, tbl_name, sql FROM sqlite_master").fetchall():
        kind, name, table, sql = (v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v or "")
                                  for v in (kind, name, table, sql))
        low = sql.lower()
        if kind == "trigger" or "trigger" in low:
            target = _trigger_table(sql)
            if target == "events" or (kind == "trigger" and table.lower() == "events"):
                return "changed"
            if target is not None:
                continue
        known = _FORMS.get(_plain_sql(sql)) if "events" in low else None
        if known:
            form.append(known)
        elif kind in ("table", "view") and name.lower() == "events":
            named = True
    columns = [tuple(r[1:7]) for r in con.execute("PRAGMA table_xinfo(events)").fetchall()]
    if not form:
        return "changed" if named or columns else "missing"
    if len(form) > 1 or named or columns != (_XINFO_NEW if form[0] == "current" else _XINFO_NEW[:-1]):
        return "changed"
    # any index: a unique one can drop rows, one on an expression or with WHERE can refuse the rows somebody picks
    if con.execute("PRAGMA index_list(events)").fetchall():
        return "changed"
    return form[0]


def _structure_problem(con: sqlite3.Connection) -> Optional[str]:
    return None if _structure(con) in ("current", "old") else _WRONG_STRUCTURE


def _row_problem(rid: Any, ts: Any, event: Any, record: Any) -> Optional[str]:
    """The first column of a row that is not in the one form Sangop writes, or None. Every release wrote the time as
    ``datetime.isoformat(timespec="microseconds")`` in UTC."""
    if not isinstance(rid, int) or rid < 1:
        return "id"
    if not isinstance(ts, str) or not _TS_FORM.fullmatch(ts):
        return "ts_utc"
    try:
        datetime.fromisoformat(ts)
    except ValueError:
        return "ts_utc"
    if not isinstance(event, str) or not event or "|" in event:
        return "event"
    try:
        ok = isinstance(record, str) and isinstance(json.loads(record), dict)
    except (ValueError, RecursionError):
        ok = False
    return None if ok else "record"


def _shown(value: Any) -> Any:
    """A column for export and tail: bytes (Sangop never writes them) as text that JSON can hold."""
    return "hex:" + value.hex() if isinstance(value, bytes) else value


def _parsed(record: Any) -> Any:
    """The JSON object of a record; a record that is not valid JSON as its text."""
    try:
        return json.loads(record) if isinstance(record, str) else _shown(record)
    except (ValueError, RecursionError):
        return record


_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def _writable(text: str) -> str:
    """``text`` with every lone surrogate (half of an emoji, which UTF-8 cannot hold) as the six characters ``\\ud800``."""
    return _LONE_SURROGATE.sub(lambda m: f"\\u{ord(m.group()):04x}", text)


def _canonical(obj: Dict[str, Any]) -> str:
    text = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    if _LONE_SURROGATE.search(text) is None:
        return text
    # "\\ud800" as text, not as a JSON escape: whoever reads the record gets text that can be written again, and the same
    # canonical form (and hash) from it. Read once more, because the keys may sort in another order now.
    text = _LONE_SURROGATE.sub(lambda m: f"\\\\u{ord(m.group()):04x}", text)
    return json.dumps(json.loads(text), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash(prev_hash: str, ts: str, event: str, record: str, key: Optional[bytes] = None) -> str:
    data = f"{prev_hash}|{ts}|{event}|{record}".encode()
    if key is not None:
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def _resolve_key(key: Any) -> Optional[bytes]:
    if key is None:
        key = os.environ.get(KEY_ENV) or None
    if key is None:
        return None
    raw = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    if len(raw) < MIN_KEY_LEN:
        raise ValueError(f"ledger key must be at least {MIN_KEY_LEN} characters (use a long random value)")
    return raw


WEAK_KEY_LEN = 32


def weak_key_reason(raw: bytes) -> Optional[str]:
    """Why a ledger key looks weak (short, few different characters, a repeated block, a simple sequence), or None.
    This is advice only: a key that meets MIN_KEY_LEN is still accepted. A random 32-byte value is a good key
    (for example ``python -c "import secrets; print(secrets.token_hex(32))"``)."""
    n = len(raw)
    if n < WEAK_KEY_LEN:
        return f"only {n} characters (use at least {WEAK_KEY_LEN}, random)"
    if len(set(raw)) < 8:
        return f"only {len(set(raw))} different characters"
    for p in range(1, n // 2 + 1):
        if n % p == 0 and raw[:p] * (n // p) == raw:
            return f"a block of {p} character(s) repeated"
    steps = sum(1 for a, b in zip(raw, raw[1:]) if abs(a - b) <= 1)
    if steps >= 0.7 * (n - 1):
        return "mostly a simple sequence (such as 1234... or abcd... or aaaa...)"
    return None


def parse_utc(text: str) -> datetime:
    """An ISO 8601 time (``2026-12-14``, ``2026-12-14T09:30:00Z``, ``...+05:30``) as an aware UTC datetime. A time
    without an offset is read as UTC. Raises ValueError for anything else."""
    t = str(text).strip()
    if t[-1:] in ("Z", "z"):
        t = t[:-1] + "+00:00"
    dt = datetime.fromisoformat(t)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        return dt.astimezone(timezone.utc)
    except OverflowError:                            # before year 1 or after year 9999 in UTC
        raise ValueError("the time is out of range") from None


_PAGE = 1000
_MIN_ID, _MAX_ID = -2**63, 2**63 - 1       # an edited file can hold any id; an export leaves none out
# fixed queries (whole ledger, one page): with the alg column, and for a ledger written before 0.1.4 without it
_ROWS_SQL = {
    "alg": ("SELECT id, ts_utc, event, record, prev_hash, hash, alg FROM events NOT INDEXED ORDER BY id",
            "SELECT id, ts_utc, event, record, prev_hash, hash, alg FROM events NOT INDEXED WHERE id >= ? ORDER BY id "
            "LIMIT ?"),
    "no_alg": ("SELECT id, ts_utc, event, record, prev_hash, hash, 'sha256' FROM events NOT INDEXED ORDER BY id",
               "SELECT id, ts_utc, event, record, prev_hash, hash, 'sha256' FROM events NOT INDEXED WHERE id >= ? "
               "ORDER BY id LIMIT ?"),
}


class AuditLedger:
    def __init__(self, path: str, key: Any = None, read_only: bool = False) -> None:
        self.path = path
        self.read_only = read_only
        self._rows_sql = _ROWS_SQL["alg"]
        self._key = _resolve_key(key)
        self.key_warning: Optional[str] = None
        if self._key is not None:
            self.key_warning = weak_key_reason(self._key)
            if self.key_warning:
                warnings.warn(
                    f"SANGOP_LEDGER_KEY / ledger key looks weak: {self.key_warning}. A weak key lets someone who can "
                    "read the ledger file guess it and rewrite rows undetected. Use a long random value kept outside "
                    "the ledger.", UserWarning, stacklevel=3)
        self._lock = threading.Lock()
        self.closed = False
        self._missed = 0                             # rows not written since the last one that was (see append)
        self._failed = 0                             # rows not written by this object at all
        if read_only:
            self._open_read_only(path)
            return
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        # timeout: other processes may hold the write lock for a moment (see append()).
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=30)
        self._conn.text_factory = _text
        try:
            self._init_db(path)
        except BaseException:
            self._conn.close()
            raise

    def _init_db(self, path: str) -> None:
        """Open-time setup that is safe when several processes/threads open the same new file at once.

        Switching to WAL and creating the table need a lock that SQLite's busy timeout does not always cover, so a
        locked database is retried for a few seconds (found by the thread test; it failed once in a full run)."""
        deadline = time.monotonic() + 30
        delay = 0.01
        while True:
            try:
                if path != ":memory:":
                    mode = self._conn.execute("PRAGMA journal_mode").fetchone()[0]
                    if str(mode).lower() != "wal":
                        self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA synchronous=NORMAL")
                with self._transaction("BEGIN"):
                    state = _structure(self._conn)
                if state != "current":
                    self._make_table()
                return
            except sqlite3.OperationalError as e:
                if "locked" not in str(e).lower() and "busy" not in str(e).lower():
                    raise
                if time.monotonic() > deadline:
                    raise
                time.sleep(delay)
                delay = min(delay * 2, 0.25)

    @contextlib.contextmanager
    def _transaction(self, begin: str) -> Iterator[None]:
        """Everything inside sees one state of the file; committed at the end, rolled back on any exception."""
        self._conn.execute(begin)
        try:
            yield
            self._conn.execute("COMMIT")
        except BaseException:
            if self._conn.in_transaction:            # SQLite may have ended it already; keep the first error
                self._conn.execute("ROLLBACK")
            raise

    def _make_table(self) -> None:
        """Create the table, or add the ``alg`` column to a ledger from before 0.1.4 (it has plain SHA-256 rows)."""
        with self._transaction("BEGIN IMMEDIATE"):
            state = _structure(self._conn)           # another process may have been faster
            if state == "missing":
                self._conn.execute(_SCHEMA)
            elif state == "old":
                self._conn.execute(f"ALTER TABLE events ADD COLUMN {_ALG_COLUMN}")
            if _structure(self._conn) != "current":
                raise LedgerError(_WRONG_STRUCTURE)

    def _open_read_only(self, path: str) -> None:
        """Open an existing ledger file with SQLite's read-only mode: no table, column, journal mode or row is
        created or changed. A ledger written before 0.1.4 (no ``alg`` column) is read as plain SHA-256 rows.
        While a writer has the ledger open, SQLite's own -wal / -shm files already exist and are shared."""
        if path == ":memory:" or not os.path.isfile(path):
            raise FileNotFoundError(f"no ledger file at {path}")
        uri = Path(os.path.abspath(path)).as_uri() + "?mode=ro"
        if not os.path.exists(path + "-wal"):
            # no writer has it open (a writer keeps a -wal file next to it): read it as an unchanging file, so not
            # even SQLite's -wal / -shm side files are created (works in a read-only folder too)
            uri += "&immutable=1"
        self._conn = sqlite3.connect(uri, uri=True, check_same_thread=False, isolation_level=None, timeout=30)
        self._conn.text_factory = _text
        try:
            state = _structure(self._conn)
            cols = [r[1] for r in self._conn.execute("PRAGMA table_xinfo(events)").fetchall()]
        except sqlite3.DatabaseError:
            self._conn.close()
            raise
        if state == "missing":                       # "changed" is opened: verify and summary then say what is wrong
            self._conn.close()
            raise ValueError(f"{path} is not a Sangop audit ledger (no events table)")
        if "alg" not in cols:
            self._rows_sql = _ROWS_SQL["no_alg"]

    def _check_readable(self) -> None:
        """Raise LedgerError unless ``events`` is a real table with the ledger's columns. A table with something added
        to it can still be read (an export for someone who looks into it); a view could compute anything."""
        if _structure(self._conn) in ("current", "old"):
            return
        text = [r[0] for r in self._conn.execute("SELECT sql FROM sqlite_master WHERE lower(name) = 'events' "
                                                 "AND type IN ('table', 'view')").fetchall()]
        cols = {r[1] for r in self._conn.execute("PRAGMA table_xinfo(events)").fetchall()}
        if not (len(text) == 1 and re.match(r"create\s+table\b", str(text[0]), re.I)
                and {c[0] for c in _XINFO_NEW[:-1]} <= cols):
            raise LedgerError(_WRONG_STRUCTURE)

    @property
    def failed(self) -> int:
        """How many rows this object could not write since it was opened."""
        return self._failed

    def append(self, event: str, record: Dict[str, Any]) -> str:
        """Add one row and return its hash. ``event``: a name without ``|``; ``record``: a dict (see the top of this
        file). Raises LedgerError, and adds nothing, when the row cannot be written. That row is counted: the next one
        writes a ``ledger_gap`` row with the count before itself, and when that is not possible it fails as well.
        A record that cannot be written as JSON is counted too (its own error is raised); an ``event`` or ``record`` of
        the wrong form (ValueError) is not. Half of an emoji is written as the text ``\\ud83d``."""
        if self.read_only:
            raise PermissionError("this ledger was opened read-only")
        if not isinstance(event, str) or not event or "|" in event:
            raise ValueError("a ledger event name must be non-empty text without '|'")
        if not isinstance(record, dict):
            raise ValueError("a ledger record must be a dict")
        try:
            event, body = _writable(event), _canonical(record)
        except BaseException:
            with self._lock:
                self._missed += 1
                self._failed += 1
            raise
        with self._lock:
            try:
                if self.closed:
                    raise LedgerError("this audit ledger is closed; nothing was added")
                # BEGIN IMMEDIATE takes SQLite's write lock BEFORE the last hash is read, so several processes (or
                # several AuditLedger objects) appending to the same file cannot both chain onto the same previous row.
                # The structure is checked under the same lock, so nobody can change it between the check and the row.
                with self._transaction("BEGIN IMMEDIATE"):
                    problem = _structure_problem(self._conn)
                    if problem:
                        raise LedgerError(problem)
                    if self._missed:
                        self._insert(GAP_EVENT, _canonical({"missed": self._missed}))
                    h = self._insert(event, body)
            except BaseException as e:
                self._missed += 1
                self._failed += 1
                if isinstance(e, sqlite3.Error) and not isinstance(e, LedgerError):
                    # SQLite's own text stays in __cause__: a trigger can put anything into it
                    raise LedgerError(f"the audit ledger did not take the row ({type(e).__name__}); nothing was "
                                      "added") from e
                raise
            self._missed = 0
        return h

    def _insert(self, event: str, body: str) -> str:
        """One row at the end of the chain, read back; inside the transaction of ``append``."""
        ts = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        alg = ALG_KEYED if self._key else ALG_PLAIN
        last = self._conn.execute("SELECT id, hash FROM events NOT INDEXED ORDER BY id DESC LIMIT 1").fetchone()
        prev = last[1] if last else GENESIS
        h = _hash(prev, ts, event, body, self._key)
        rid = self._conn.execute(
            "INSERT INTO events (ts_utc, event, record, prev_hash, hash, alg) VALUES (?,?,?,?,?,?)",
            (ts, event, body, prev, h, alg)).lastrowid
        newest = self._conn.execute("SELECT id, ts_utc, event, record, prev_hash, hash, alg FROM events NOT INDEXED "
                                    "ORDER BY id DESC LIMIT 1").fetchone()
        if newest != (rid, ts, event, body, prev, h, alg) or (last and rid <= last[0]):
            raise LedgerError(_NOT_AS_WRITTEN)
        return h

    def verify(self, allow_unkeyed: bool = False) -> Tuple[bool, int, Optional[int]]:
        """Return (ok, rows_checked, first_bad_id). Keyed rows cannot be checked without the key (not ok); with a key,
        plain rows are not ok unless ``allow_unkeyed`` (see ``verify_report``)."""
        rep = self.verify_report(allow_unkeyed=allow_unkeyed)
        return rep["ok"], rep["rows"], rep["first_bad_id"]

    def anchor(self) -> Optional[str]:
        """"id:hash" of the newest row. Store it where the ledger's writer cannot change it."""
        with self._lock:
            row = self._conn.execute("SELECT id, hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
        return f"{row[0]}:{row[1]}" if row else None

    def verify_report(self, anchor: Optional[str] = None, allow_unkeyed: bool = False) -> Dict[str, Any]:
        """Full check. Keys: ok, status, rows, first_bad_id, mode ("keyed" | "unkeyed" | "mixed"), message, anchor,
        missed.

        With a key, a row that is not keyed makes the result not ok: a ledger rebuilt without the key looks exactly
        like one that was started before the key was set. ``allow_unkeyed=True`` accepts such rows when they come
        before every keyed row (a plain row after a keyed one is never accepted).

        ``status``: "ok"; "tampered" (the chain, a hash, the anchor, the form of a row or the structure of the file does
        not fit); "not_verified" (the cause may be
        harmless: plain rows although a key is set, or keyed rows and no key to check them with).

        ``missed``: how many events the writer could not write, added up from the ``ledger_gap`` rows. The message says
        so when there are any; ``status`` does not change, because the chain itself is right."""
        with self._lock, self._transaction("BEGIN"):
            problem = _structure_problem(self._conn)
            rows = [] if problem else self._conn.execute(self._rows_sql[0]).fetchall()
        keyed_rows = sum(1 for r in rows if r[6] == ALG_KEYED)
        plain_rows = sum(1 for r in rows if r[6] == ALG_PLAIN)
        gaps, missed = _gaps(r[3] for r in rows if r[2] == GAP_EVENT)
        has_key = self._key is not None
        if keyed_rows and plain_rows:
            mode = "mixed"
        else:
            mode = "keyed" if keyed_rows or (has_key and not rows) else "unkeyed"
        n = 0

        def done(ok: bool, bad: Optional[int], msg: str, status: str = "tampered") -> Dict[str, Any]:
            if ok and mode == "unkeyed" and not has_key:
                msg += (" Ledger is UNKEYED (plain SHA-256 chain, no SANGOP_LEDGER_KEY): edits that recompute the "
                        "chain and cut-off last rows (truncation) are NOT detected.")
            elif ok and not anchor and rows:
                msg += " Chain alone cannot show that the newest rows were cut off: compare an anchor."
            if gaps:
                msg += (f" {missed} event(s) could NOT be written to this ledger when they happened ({gaps} ledger_gap "
                        "row(s) show where).")
            return {"ok": ok, "status": "ok" if ok else status, "rows": n, "first_bad_id": bad, "mode": mode,
                    "message": msg, "anchor": f"{rows[-1][0]}:{_shown(rows[-1][5])}" if rows else None,
                    "missed": missed}

        if problem:
            return done(False, None, problem)

        prev, seen_keyed = GENESIS, False
        first_plain: Optional[int] = None
        hashes: Dict[int, str] = {}
        for rid, ts, event, record, prev_hash, h, alg in rows:
            n += 1
            hashes[rid] = h
            column = _row_problem(rid, ts, event, record)
            if column:
                return done(False, rid, f"row id={rid} is not in the form Sangop writes (column {column})")
            if not isinstance(h, str) or not h.isascii():
                return done(False, rid, f"unreadable hash at id={rid}")
            if prev_hash != prev:
                return done(False, rid, f"chain broken at id={rid}")
            if alg == ALG_KEYED:
                if self._key is None:
                    return done(False, rid, f"row id={rid} is keyed but no key was given (set {KEY_ENV})",
                                "not_verified")
                ok_row = hmac.compare_digest(_hash(prev, ts, event, record, self._key), h)
                seen_keyed = True
            elif alg == ALG_PLAIN:
                if seen_keyed:
                    return done(False, rid, f"unkeyed row id={rid} after keyed rows (downgrade)")
                ok_row = _hash(prev, ts, event, record) == h
                if first_plain is None:
                    first_plain = rid
            else:
                return done(False, rid, f"unknown hash algorithm at id={rid}")
            if not ok_row:
                return done(False, rid, f"hash mismatch at id={rid}")
            prev = h
        if anchor:
            try:
                aid, ahash = anchor.split(":", 1)
                aid_i = int(aid)
            except ValueError:
                return done(False, None, "anchor must look like <id>:<hash>", "not_verified")
            if hashes.get(aid_i) != ahash:
                why = "row missing (truncated?)" if aid_i not in hashes else "hash differs (rewritten?)"
                return done(False, aid_i, f"anchor check failed: {why}")
        if has_key and plain_rows and not allow_unkeyed:
            return done(False, first_plain,
                        f"{n} event(s) checked. A ledger key is set, but {plain_rows} row(s) are not keyed: either they were "
                        "written before the key was set, or the ledger was rewritten without the key. If you know "
                        "they are older rows, compare an anchor and use --allow-unkeyed.", "not_verified")
        if has_key and not rows:
            return done(True, None, "0 events: a new ledger, or every row was removed; compare an anchor.")
        msg = f"{n} event(s) checked; anchor matches." if anchor else f"{n} event(s) checked."
        if has_key and plain_rows:
            msg += (f" {plain_rows} row(s) are not keyed (accepted with --allow-unkeyed): edits to them that recompute "
                    "the chain are not detected.")
        return done(True, None, msg)

    def tail(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            self._check_readable()
            rows = self._conn.execute(
                "SELECT id, ts_utc, event, record FROM events NOT INDEXED ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [{"id": r[0], "ts_utc": _shown(r[1]), "event": _shown(r[2]), "record": _parsed(r[3])} for r in rows]

    def rows(self, since: Optional[datetime] = None) -> Iterator[Dict[str, Any]]:
        """Every row, oldest first, as ``{id, ts_utc, event, record, prev_hash, hash, alg}``. ``record`` is the
        parsed JSON object (the hash covers it in canonical form: sorted keys, no spaces, ``ensure_ascii=False``);
        a record that is not valid JSON is given as its text, and bytes as "hex:...". ``since``: only rows with ``ts_utc``
        at or after it."""
        with self._lock:
            self._check_readable()
        start = _MIN_ID
        while start <= _MAX_ID:
            with self._lock:
                page = self._conn.execute(self._rows_sql[1], (start, _PAGE)).fetchall()
            if not page:
                return
            for rid, ts, event, record, prev_hash, h, alg in page:
                start = rid + 1
                if since is not None:
                    try:
                        if parse_utc(ts) < since:
                            continue
                    except ValueError:
                        pass                    # a row with an unreadable time is kept: an export leaves nothing out
                yield {"id": rid, "ts_utc": _shown(ts), "event": _shown(event), "record": _parsed(record),
                       "prev_hash": _shown(prev_hash), "hash": _shown(h), "alg": _shown(alg)}

    def summary(self, since: Optional[datetime] = None, anchor: Optional[str] = None,
                allow_unkeyed: bool = False) -> Dict[str, Any]:
        """Counts over ``rows(since)``: events by type, PII found by kind (the records' ``pii_found`` counts), SQL
        blocks (``enforce``) and would-blocks (``shadow``) by ``reason_code``, the same for the SQL arguments checked
        by ``sangop wrap --sql-arg`` (``proxy_sql``, None when nothing was checked), detokenize events by kind, first and
        last ``ts_utc``, the events that could not be written (``ledger_gaps``), and
        ``verify_report(anchor, allow_unkeyed)`` of the WHOLE ledger. No value from a record is
        copied. When ``events`` is not a table that can be read, every count is 0 and ``verify`` says "tampered"."""
        events: Counter = Counter()
        pii: Counter = Counter()
        blocked: Counter = Counter()
        would_block: Counter = Counter()
        detok_events: Counter = Counter()
        detok_values: Counter = Counter()
        proxy = {"runs": 0, "runs_with_sql_check": 0, "checked": 0, "allowed": 0}
        proxy_blocked: Counter = Counter()
        proxy_would_block: Counter = Counter()
        n_detok = gaps = missed = 0
        first = last = None
        n = 0
        rep = self.verify_report(anchor=anchor, allow_unkeyed=allow_unkeyed)
        rows = self.rows(since)
        try:
            with self._lock:
                self._check_readable()
        except LedgerError:
            rows = iter(())
        for row in rows:
            n += 1
            first = first or row["ts_utc"]
            last = row["ts_utc"]
            events[str(row["event"])] += 1
            rec = row["record"] if isinstance(row["record"], dict) else {}
            _add_counts(pii, rec.get("pii_found"))
            sql = _failed_sql_entry(rec)
            if sql is not None:
                code = str(sql.get("reason_code") or "(no code)")
                (would_block if sql.get("mode") == "shadow" else blocked)[code] += 1
            if row["event"] == GAP_EVENT:
                gaps += 1
                missed += _missed_in(rec)
            elif row["event"] == "proxy_start":
                proxy["runs"] += 1
                proxy["runs_with_sql_check"] += bool(rec.get("sql_args"))
            elif row["event"] == "proxy_sql_check":
                proxy["checked"] += 1
                if rec.get("allowed") is True:
                    proxy["allowed"] += 1
                else:
                    (proxy_would_block if rec.get("mode") == "shadow" else proxy_blocked)[
                        str(rec.get("code") or "(no code)")] += 1
            if row["event"] == "detokenize":
                n_detok += 1
                revealed = rec.get("revealed")
                _add_counts(detok_values, revealed)
                if isinstance(revealed, dict):
                    for kind, v in revealed.items():
                        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
                            detok_events[str(kind)] += 1
        return {
            "path": self.path, "since": since.isoformat() if since else None, "rows": n,
            "first_ts_utc": first, "last_ts_utc": last,
            "events": dict(sorted(events.items())),
            "pii_found": dict(sorted(pii.items())),
            "sql_blocked": dict(sorted(blocked.items())),
            "sql_would_block": dict(sorted(would_block.items())),
            # `sangop wrap`: None (not checked) when no run in this range had --sql-arg, never a zero
            "proxy_sql": ({**proxy, "blocked": dict(sorted(proxy_blocked.items())),
                           "would_block": dict(sorted(proxy_would_block.items()))}
                          if proxy["runs_with_sql_check"] or proxy["checked"] else None),
            "detokenize": {"events": n_detok, "events_by_kind": dict(sorted(detok_events.items())),
                           "values_by_kind": dict(sorted(detok_values.items()))},
            # events that could not be written when they happened, from the ledger_gap rows in this range
            "ledger_gaps": {"rows": gaps, "missed": missed},
            "verify": {k: rep[k] for k in ("ok", "status", "mode", "rows", "first_bad_id", "message")},
        }

    def close(self) -> None:
        """Waits for a row that another thread is writing: SQLite crashes the process when a connection is closed under it.
        ``append`` then raises LedgerError. A second call does nothing."""
        with self._lock:
            self.closed = True
            self._conn.close()


def _add_counts(into: Counter, counts: Any) -> None:
    if isinstance(counts, dict):
        for kind, v in counts.items():
            if isinstance(v, int) and not isinstance(v, bool):
                into[str(kind)] += v


def _missed_in(rec: Any) -> int:
    n = rec.get("missed") if isinstance(rec, dict) else None
    return n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else 0


def _gaps(records: Iterable[Any]) -> Tuple[int, int]:
    """(number of ledger_gap rows, events they stand for), from their record texts."""
    found = [_missed_in(_parsed(record)) for record in records]
    return len(found), sum(found)


def _failed_sql_entry(rec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The SQL check entry of a tool_call record that did not pass (the first check, else the one made after
    detokenize), or None. One per call, so a call is counted once."""
    for key in ("sql", "sql_after_detokenize"):
        entry = rec.get(key)
        if isinstance(entry, dict) and entry.get("allowed") is False:
            return entry
    return None
