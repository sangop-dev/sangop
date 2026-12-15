"""Sangop in about 60 seconds: masking, SQL blocking and a tamper-evident audit ledger. Offline, no database server.
Run: python examples/demo_india.py          (needs only `pip install sangop`)

All data is invented and built at run time from a fixed seed, so every run prints the same text. Temporary files are
removed at the end.
"""
import json
import os
import random
import secrets
import shutil
import sqlite3
import string
import tempfile

import sangop

SEED = 53
UPPER, DIGITS = string.ascii_uppercase, string.digits


def fake_customer() -> dict:
    """An invented customer row. No value is written in this file: each one is assembled here."""
    rnd = random.Random(SEED)

    def pick(alphabet: str, n: int) -> str:
        return "".join(rnd.choice(alphabet) for _ in range(n))

    base = rnd.choice("23456789") + pick(DIGITS, 10)
    # the 12th digit of an Aadhaar-shaped number is a checksum: keep the one Sangop's detector accepts
    aadhaar = next(base + d for d in DIGITS if any(f.kind == "AADHAAR" for f in sangop.find_all(base + d)))
    return {
        "name": "Test User",
        "aadhaar": aadhaar,
        "pan": pick(UPPER, 3) + "P" + pick(UPPER, 1) + pick(DIGITS, 4) + pick(UPPER, 1),
        "phone": rnd.choice("6789") + pick(DIGITS, 9),
        "email": "test.user" + "@" + "example.com",
        "api_key": "sk-" + "proj-" + pick(string.ascii_letters + DIGITS, 40),
    }


def cut(field: str, value: str) -> str:
    return value if field == "name" else value[:4] + "..."


def scene_1(customer: dict) -> None:
    print("== 1. A tool returns a customer row. What does the AI model see?")

    @sangop.guard(purpose="support")
    def get_customer(customer_id: int) -> dict:          # stands in for an MCP tool that reads your database
        return dict(customer)

    seen = get_customer(7)
    print(f"{'field':<9}{'tool returned (cut)':<21}-> model sees")
    for field, value in customer.items():
        print(f"{field:<9}{cut(field, value):<21}-> {seen[field]}")
    print("(names have no pattern and are not detected: see Known limits)")


def scene_2() -> None:
    print("\n== 2. The agent sends SQL. What reaches the database?")
    reached = []

    @sangop.guard(purpose="support", sql_param="query", sql_policy=sangop.SqlPolicy(dialect="sqlite"))
    def run_sql(query: str) -> str:
        reached.append(query)
        return "ran on the database"

    for query in ("DROP TABLE customers;", "DELETE FROM customers;", "SELECT id, city FROM customers LIMIT 10"):
        print(f"agent: {query}")
        try:
            print(f"  PASSED: {run_sql(query)}")
        except sangop.SangopBlocked as exc:
            # the message is "[CODE] Sangop blocked this query: <reason>"; the demo shows the reason
            print(f"  BLOCKED: {str(exc).split('Sangop blocked this query: ', 1)[-1]}")
    print(f"queries that reached the database: {len(reached)} of 3")


def scene_3(folder: str, ledger_key: bytes) -> None:
    print("\n== 3. The audit ledger: every guarded call is recorded")
    ledger = sangop.get_ledger()
    report = ledger.verify_report()
    calls = sum(e["event"] == "tool_call" for e in ledger.tail(report["rows"]))
    print(f"events written: {report['rows']} ({calls} are the guarded calls above)")
    print(f"verify: {'OK' if report['ok'] else 'FAILED'} ({report['mode']})")
    ledger.close()

    copy = os.path.join(folder, "tampered_copy.db")
    shutil.copy(os.path.join(folder, "audit.db"), copy)
    db = sqlite3.connect(copy)
    with db:                                             # someone edits history: "blocked" becomes "ok"
        row_id = db.execute("SELECT id FROM events WHERE record LIKE '%\"blocked\"%' ORDER BY id").fetchone()[0]
        db.execute("UPDATE events SET record = replace(record, '\"blocked\"', '\"ok\"') WHERE id = ?", (row_id,))
    db.close()
    print(f"in a temporary copy, row {row_id} is edited: outcome 'blocked' -> 'ok'")
    edited = sangop.AuditLedger(copy, key=ledger_key)
    report = edited.verify_report()
    edited.close()
    print(f"verify: {'OK' if report['ok'] else 'TAMPERING DETECTED'} - {report['message']}")


def main() -> None:
    customer = fake_customer()
    values_out = os.environ.get("SANGOP_DEMO_VALUES_OUT")       # used by the test, to check nothing raw is printed
    if values_out:
        with open(values_out, "w", encoding="utf-8") as fh:
            json.dump(customer, fh)
    ledger_key = secrets.token_hex(32).encode()          # a real key stays outside the ledger (`sangop keygen`)
    with tempfile.TemporaryDirectory() as folder:
        # session_key is fixed here only so that the demo prints the same tokens each run; leave it out in real use
        sangop.configure(ledger_path=os.path.join(folder, "audit.db"), ledger_key=ledger_key,
                         session_key=b"demo-only-session-key-not-secret")
        try:
            scene_1(customer)
            scene_2()
            scene_3(folder, ledger_key)
        finally:
            sangop.configure(ledger_path=None, run_selftest=False)     # closes the ledger before the folder goes


if __name__ == "__main__":
    main()
