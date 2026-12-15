"""``sangop demo``: see Sangop work in one command, offline.

Every value is synthetic and made at run time (nothing identifier-shaped is written in this file): UIDAI's published
test UID, a checksum-valid Aadhaar-shaped number, PAN-shaped values, ``example.com`` e-mail addresses and a fake
GitHub-style key. The customer table is an in-memory SQLite database; the audit ledger is written to a
``tempfile.TemporaryDirectory()`` that is deleted before the demo ends. No network.
"""

from __future__ import annotations

import os
import secrets
import sqlite3
import string
import sys
import tempfile
from typing import Callable, Dict, List

from .audit import KEY_ENV, AuditLedger
from .detectors import find_all, verhoeff_check_digit
from .guard import SangopBlocked, configure, guard
from .sqlguard import SqlPolicy

UIDAI_TEST_UID = "9999" + "4105" + "7058"      # UIDAI's published test UID, not a person's number
_UPPER, _DIGITS = string.ascii_uppercase, string.digits
_ALNUM = string.ascii_letters + string.digits
BLOCKED_QUERIES = ("COMMIT; DROP TABLE customers;", "SELECT * FROM customers", "DELETE FROM customers")
ALLOWED_QUERY = "SELECT * FROM customers LIMIT 5"


def _pick(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _aadhaar_shaped() -> str:
    """A synthetic 12-digit number with a valid Verhoeff check digit that the detector accepts."""
    for _ in range(100):
        base = secrets.choice("23456789") + _pick(_DIGITS, 10)
        value = base + verhoeff_check_digit(base)
        if any(f.kind == "AADHAAR" for f in find_all(value)):
            return value
    return UIDAI_TEST_UID                        # pragma: no cover - the detector accepts almost every such number


def _pan_shaped() -> str:
    return _pick(_UPPER, 3) + "P" + _pick(_UPPER, 1) + str(secrets.randbelow(9000) + 1000) + _pick(_UPPER, 1)


def _fake_github_key() -> str:
    return "gh" + "p_" + "DemoOnlyNotARealKey" + _pick(_ALNUM, 17)


def synthetic_rows() -> List[Dict[str, object]]:
    """Two invented customer rows (new values on every run)."""
    return [
        {"id": 1, "city": "Pune", "aadhaar": UIDAI_TEST_UID, "pan": _pan_shaped(),
         "email": "demo.customer1" + "@" + "example.com", "api_key": _fake_github_key()},
        {"id": 2, "city": "Indore", "aadhaar": _aadhaar_shaped(), "pan": _pan_shaped(),
         "email": "demo.customer2" + "@" + "example.com", "api_key": _fake_github_key()},
    ]


def _arrow() -> str:
    """'→' where the output can show it, '->' otherwise (a Windows pipe may use a code page without it)."""
    try:
        "→".encode(getattr(sys.stdout, "encoding", None) or "ascii")
        return "→"
    except (LookupError, UnicodeEncodeError):
        return "->"


def run_demo(out: Callable[[str], None] = print) -> int:
    rows = synthetic_rows()
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE customers (id, city, aadhaar, pan, email, api_key)")
    db.executemany("INSERT INTO customers VALUES (:id, :city, :aadhaar, :pan, :email, :api_key)", rows)
    reached: List[str] = []

    with tempfile.TemporaryDirectory(prefix="sangop-demo-") as folder:
        ledger_path = os.path.join(folder, "audit.db")
        configure(ledger_path=ledger_path)
        try:
            @guard(purpose="demo", sql_param="sql", sql_policy=SqlPolicy(max_rows=25))
            def run_sql(sql: str) -> List[Dict[str, object]]:
                reached.append(sql)
                cur = db.execute(sql)
                names = [d[0] for d in cur.description]
                return [dict(zip(names, r)) for r in cur.fetchall()]

            out("Sangop demo - every value is synthetic; no network.")
            out(f"Temporary folder for the audit ledger: {folder}")
            out("")
            out("== a. An in-memory SQLite table 'customers' with 2 synthetic rows, and a tool wrapped with")
            out('   @sangop.guard(purpose="demo", sql_param="sql", sql_policy=SqlPolicy(max_rows=25))')
            out("")
            out(f"== b. The agent asks: {ALLOWED_QUERY}")
            out("-- raw row in the database (synthetic):")
            out(f"   {rows[0]}")
            out("-- what the model receives:")
            for r in run_sql(sql=ALLOWED_QUERY):
                out(f"   {r}")
            out("-- end of what the model receives")
            out("")
            out("== c. Queries the guard blocks before they reach the database:")
            for q in BLOCKED_QUERIES:
                try:
                    run_sql(sql=q)
                    out(f"   NOT BLOCKED: {q}")
                except SangopBlocked as exc:
                    reason = str(exc).replace("Sangop blocked this query: ", "", 1)   # "[CODE] reason"
                    out(f"   BLOCKED: {q}")
                    out(f"      reason: {reason}")
            out(f"   queries that reached the database: {len(reached)} of {1 + len(BLOCKED_QUERIES)}")
            out("")
        finally:
            configure(ledger_path=None, run_selftest=False)   # closes the ledger before the folder is deleted
            db.close()

        ledger = AuditLedger(ledger_path)
        try:
            rep = ledger.verify_report()
        finally:
            ledger.close()
        out("== d. The audit ledger of this run")
        out(f"$ sangop audit verify --db {ledger_path}")
        out(f"{'OK' if rep['ok'] else 'TAMPERED'} ({rep['mode']}): {rep['message']}")
        if rep["mode"] == "unkeyed":
            out(f"   To make it an HMAC chain: run `sangop keygen` and set {KEY_ENV} in the environment of the")
            out("   process that writes the ledger (keep the key outside the ledger).")
        else:
            out(f"   ({KEY_ENV} is set in this environment, so this ledger is an HMAC chain.)")

    gone = not os.path.exists(folder)
    out(f"The temporary folder and its ledger were {'deleted' if gone else 'NOT deleted'}.")
    out("")
    out(f"Next: README {_arrow()} 'Try it in 10 minutes'")
    ok = rep["ok"] and gone and len(reached) == 1
    return 0 if ok else 1
