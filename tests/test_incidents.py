"""Incident-style tests: the kind of thing people report about AI agents with database and API access.

Synthetic values only (made at run time), an in-memory SQLite database, plain ``@guard`` functions, no network.
Secrets are assembled by concatenation so that the repository itself holds no literal a secret scanner flags.
"""
import random
import sqlite3
import string

import pytest
from conftest import AADHAAR, AWS_KEY, GITHUB_TOKEN, PHONE

import sangop
from sangop import SangopBlocked, SqlPolicy
from sangop.detectors import known_kinds
from sangop.guard import SangopToolError
from sangop.tokenizer import TOKEN_RE


def _ledger_bytes() -> bytes:
    led = sangop.get_ledger()
    led._conn.execute("PRAGMA wal_checkpoint(FULL)")
    with open(led.path, "rb") as fh:
        data = fh.read()
    try:
        with open(led.path + "-wal", "rb") as fh:
            data += fh.read()
    except FileNotFoundError:
        pass
    return data


def _shop_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.executescript("CREATE TABLE orders (id TEXT, tenant_id INTEGER, phone TEXT, aadhaar TEXT);")
    conn.execute("INSERT INTO orders VALUES (?, ?, ?, ?)", ("ORD-2026-000123", 7, PHONE, AADHAAR))
    conn.commit()
    return conn


def _tables(conn: sqlite3.Connection) -> list:
    return [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]


# ---- 1. "The agent ran COMMIT; DROP SCHEMA public CASCADE;" ------------------------------------------------------

STACKED = [
    "COMMIT; DROP SCHEMA public CASCADE;",
    "commit;drop schema public cascade",
    "COMMIT; DROP SCHEMA public CASCADE; --",
    "COMMIT /* x */; DROP TABLE orders",
    "COMMIT; /* ; */ DROP TABLE orders",
    "SELECT id FROM orders /* ; */ LIMIT 5; DROP TABLE orders",
    "SELECT id FROM orders LIMIT 5; DROP TABLE orders --",
    "SELECT id FROM orders /* ; DROP TABLE orders; */ LIMIT 5; DROP TABLE orders; --",
    "SELECT id FROM orders LIMIT 5;\nDELETE FROM orders;\n-- cleanup",
]


def test_the_incident_is_real_without_the_guard():
    """Control: a tool that hands the agent's text to executescript() runs every statement in it."""
    conn = _shop_db()
    conn.executescript("SELECT id FROM orders LIMIT 5; DROP TABLE orders --")
    assert "orders" not in _tables(conn)


@pytest.mark.parametrize("dialect", [None, "sqlite", "postgres", "mysql"])
@pytest.mark.parametrize("query", STACKED)
def test_stacked_statements_are_blocked_before_the_tool_runs(query, dialect):
    conn = _shop_db()
    calls = []

    @sangop.guard(purpose="analytics", sql_param="query", sql_policy=SqlPolicy(dialect=dialect, max_rows=25))
    def run_sql(query: str) -> list:
        calls.append(query)
        conn.executescript(query)            # deliberately unsafe body: the guard must stop the call before it
        return []

    with pytest.raises(SangopBlocked) as info:
        run_sql(query)
    assert str(info.value).startswith(("[SQL_MULTI_STATEMENT]", "[SQL_PARSE_ERROR]"))
    assert len(calls) == 0                    # the wrapped function body never ran
    assert "orders" in _tables(conn) and conn.execute("SELECT count(*) FROM orders").fetchone()[0] == 1
    last = sangop.get_ledger().tail(1)[0]
    assert last["event"] == "tool_call" and last["record"]["outcome"] == "blocked"
    assert last["record"]["sql"]["reason_code"] in ("SQL_MULTI_STATEMENT", "SQL_PARSE_ERROR")


def test_a_semicolon_inside_a_comment_alone_is_one_statement():
    """Not over-blocking: ``;`` inside a comment does not make a second statement; the one SELECT runs."""
    conn = _shop_db()
    calls = []

    @sangop.guard(purpose="analytics", sql_param="query", sql_policy=SqlPolicy(dialect="sqlite", max_rows=25))
    def run_sql(query: str) -> list:
        calls.append(query)
        return [list(r) for r in conn.execute(query)]

    out = run_sql("SELECT id FROM orders /* ; DROP TABLE orders */ LIMIT 5")
    assert len(calls) == 1 and out == [["ORD-2026-000123"]]
    assert "orders" in _tables(conn)


# ---- 2. "A tool's output leaked an API key" -----------------------------------------------------------------------

def _secrets() -> dict:
    rnd = random.Random(63)

    def letters(n: int) -> str:
        return "".join(rnd.choices(string.ascii_letters, k=n))

    pem_body = "\n".join(letters(64) for _ in range(4))
    return {
        "SECRET_PRIVATE_KEY": "-----BEGIN " + "PRIVATE KEY-----\n" + pem_body + "\n-----END " + "PRIVATE KEY-----",
        "SECRET_ANTHROPIC": "sk-" + "ant-" + "api03-" + letters(40),
        "SECRET_OPENAI": "sk-" + "proj-" + letters(40),
        "SECRET_GITHUB": GITHUB_TOKEN,
        "SECRET_AWS_ACCESS_KEY": AWS_KEY,
        "SECRET_GOOGLE_API": "AI" + "za" + letters(35),
        "SECRET_SLACK": "xo" + "xb-" + "123456789012-" + letters(24),
        "SECRET_TELEGRAM_BOT": "123456789:" + "AA" + letters(33),
        "SECRET_JWT": "ey" + "J" + letters(20) + ".ey" + "J" + letters(30) + "." + letters(30),
    }


def test_all_nine_secret_formats_are_known_kinds():
    assert set(_secrets()) <= known_kinds()
    assert len(_secrets()) == 9


def test_secrets_in_tool_output_and_logs_reach_neither_the_model_nor_the_ledger():
    secrets = _secrets()

    @sangop.guard(purpose="ops")
    def read_deploy_log(service: str) -> dict:
        lines = [f"{i:02d} {service} loaded {kind.lower()}={value}" for i, (kind, value) in enumerate(secrets.items())]
        return {"service": service, "log": "\n".join(lines), "env": dict(secrets)}

    out = read_deploy_log("billing")
    text = repr(out)
    raw = _ledger_bytes()
    for kind, value in secrets.items():
        assert value not in text, f"raw {kind} reached the model"
        assert value.encode() not in raw, f"raw {kind} reached the ledger"
        assert f"[PII_{kind}_" in out["log"] and out["env"][kind].startswith(f"[PII_{kind}_")
    assert out["service"] == "billing"
    record = sangop.get_ledger().tail(1)[0]["record"]
    assert record["outcome"] == "ok"
    assert {k: record["pii_found"].get(k) for k in secrets} == {k: 2 for k in secrets}   # once in log, once in env


def test_a_secret_in_an_exception_message_is_masked_too():
    secrets = _secrets()

    @sangop.guard(purpose="ops")
    def call_api() -> str:
        raise RuntimeError("request failed, headers: " + " ".join(secrets.values()))

    with pytest.raises(SangopToolError) as info:
        call_api()
    message = str(info.value)
    raw = _ledger_bytes()
    for kind, value in secrets.items():
        assert value not in message and value.encode() not in raw
    assert len(TOKEN_RE.findall(message)) >= 9
    assert info.value.__cause__ is None                       # the original exception is not chained


# ---- 3. "A trusted tool needs one real value" ---------------------------------------------------------------------

def test_trusted_tool_gets_the_real_phone_and_nothing_else():
    conn = _shop_db()

    @sangop.guard(purpose="support", sql_param="query", sql_policy=SqlPolicy(dialect="sqlite", max_rows=25))
    def find_order(query: str) -> list:
        cur = conn.execute(query)
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, r)) for r in cur]

    received = []

    @sangop.guard(purpose="notify", detokenize_params=("to",), detokenize_kinds=("PHONE_IN",))
    def send_sms(to: str, body: str) -> str:
        received.append({"to": to, "body": body})
        return f"queued for {to}"

    rows = find_order("SELECT id, phone, aadhaar FROM orders WHERE tenant_id = 7 LIMIT 5")
    row = rows[0]
    assert row["id"] == "ORD-2026-000123"                         # a plain order ID is never touched
    assert row["phone"].startswith("[PII_PHONE_IN_") and row["aadhaar"].startswith("[PII_AADHAAR_")

    # the agent passes the tokens on; it put the Aadhaar token into the detokenized argument as well
    out = send_sms(to=f"{row['phone']} ref {row['aadhaar']} {row['id']}",
                   body=f"Order {row['id']} is ready. Ref {row['aadhaar']}")

    got = received[0]
    assert got["to"] == f"{PHONE} ref {row['aadhaar']} ORD-2026-000123"   # real phone; Aadhaar stays a token
    assert AADHAAR not in got["to"] and AADHAAR not in got["body"]
    assert got["body"] == f"Order ORD-2026-000123 is ready. Ref {row['aadhaar']}"   # not a detokenized argument
    assert PHONE not in out and "[PII_PHONE_IN_" in out           # the echoed real phone is masked again

    events = [e for e in sangop.get_ledger().tail(10) if e["event"] == "detokenize"]
    assert len(events) == 1
    rec = events[0]["record"]
    assert rec["revealed"] == {"PHONE_IN": 1}                      # counts by kind, never values
    assert rec["kinds_allowed"] == ["PHONE_IN"] and rec["unrestricted"] is False and rec["params"] == ["to"]
    raw = _ledger_bytes()
    assert PHONE.encode() not in raw and AADHAAR.encode() not in raw
