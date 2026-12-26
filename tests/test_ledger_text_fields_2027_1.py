"""No text field of a ledger record holds a value that was in a query, a media type or a method name."""
import base64
import json

import pytest
import synthetic

import sangop
from sangop import SqlPolicy, guard
from sangop.proxy import Proxy

VALUES = {
    "AADHAAR": synthetic.aadhaar(7), "PAN": synthetic.pan(7), "PHONE_IN": synthetic.mobile(7), "EMAIL": "asha.seven@example.com",
    "UPI": synthetic.upi(7), "CARD": synthetic.card(7), "SECRET_GITHUB": "gh" + "p_" + "Ab1Cd2Ef3Gh4" * 3}
QUERIES = {
    "table": 'SELECT * FROM "{}" LIMIT 1',
    "table in a schema": 'SELECT * FROM a."{}" LIMIT 1',
    "function": 'SELECT "{}"(1) LIMIT 1',
    "function in a schema": 'SELECT "{}".f(1) LIMIT 1',
    "quoted path": "SELECT * FROM '/data/{}' LIMIT 1",
    "quoted name": "SELECT * FROM '{}' LIMIT 1",
    "text": "SELECT * FROM t WHERE x = '{}'",
    "not SQL": "SELECT FROM WHERE '{}' ,, ((",
    "call": "CALL {}()",
    "second statement": "SELECT * FROM t LIMIT 1; {}",
}
POLICIES = {
    "default": {}, "allowed_tables": {"allowed_tables": frozenset({"orders"})}, "denied_tables": {"denied_tables": frozenset({"x"})},
    "filter": {"require_filter_column": "tenant_id"}, "rewritten": {"rewrite_limit": True},
    "functions": {"allowed_functions": frozenset({"count"})}, "writes": {"read_only": False, "denied_tables": frozenset({"x"})},
}


def _ledger_bytes(folder):
    return b"".join(p.read_bytes() for p in folder.iterdir() if p.name.startswith("ledger.db")).lower()


@pytest.mark.parametrize("policy", POLICIES)
@pytest.mark.parametrize("kind", VALUES)
def test_the_reason_and_the_text_of_a_query(kind, policy, tmp_path):
    """Compared without regard to case: a reason names tables in lower case."""
    sangop.configure(ledger_path=str(tmp_path / "ledger.db"))
    value, queries, denied = VALUES[kind], 0, POLICIES[policy]
    if policy == "denied_tables":
        denied = {"denied_tables": frozenset({value})}
    for dialect in (None, "postgres", "sqlite", "mysql"):
        for mode in ("enforce", "shadow"):
            @guard(purpose="x", sql_param="q", sql_policy=SqlPolicy(dialect=dialect, **denied), sql_mode=mode)
            def tool(q):
                return 1
            for query in QUERIES.values():
                try:
                    tool(query.format(value))
                except sangop.SangopBlocked as e:
                    assert value.lower() not in str(e).lower()
                queries += 1
    raw = _ledger_bytes(tmp_path)
    assert raw.count(b"tool_call") >= queries / 2
    assert value.lower().encode() not in raw


def test_the_reason_still_says_what_was_wrong():
    @guard(purpose="x", sql_param="q", sql_policy=SqlPolicy(denied_tables=frozenset({"api_keys"})), sql_mode="shadow")
    def tool(q):
        return 1
    tool("SELECT * FROM api_keys LIMIT 1")
    assert sangop.get_ledger().tail(1)[0]["record"]["sql"]["reason"] == "denied table(s): api_keys"


def test_a_revealed_value_in_the_reason(tmp_path):
    sangop.configure(ledger_path=str(tmp_path / "ledger.db"))
    value = "asha.k@" + "zqbank"                                 # recognised only after the word UPI
    token = guard(purpose="t")(lambda: f"UPI: {value}")()[5:]

    @guard(purpose="x", sql_param="q", detokenize_params=("q",), detokenize_kinds=("UPI",))
    def tool(q):
        return 1
    with pytest.raises(sangop.SangopBlocked):
        tool(f'SELECT * FROM "{token}" LIMIT 1')
    assert value.encode() not in _ledger_bytes(tmp_path)


@pytest.mark.parametrize("kind", ["AADHAAR", "PAN", "PHONE_IN", "CARD"])
def test_the_media_type_that_a_result_claims(kind, tmp_path):
    sangop.configure(ledger_path=str(tmp_path / "ledger.db"))
    value = VALUES[kind]
    data = base64.b64encode(b"\x00\x01\x02" * 20).decode()

    class ImageContent:
        def __init__(self):
            self.type, self.data, self.mimeType = "image", data, f"image/{value}"
    out = guard(purpose="x")(lambda: [f"data:image/{value};base64,{data}", ImageContent()])()
    assert "SANGOP_BLOCKED" in str(out[0]) and value.lower() not in str(out).lower()
    raw = _ledger_bytes(tmp_path)
    assert raw.count(b"media_blocked") >= 2 and value.lower().encode() not in raw


def test_the_method_of_a_request_to_a_wrapped_server(tmp_path):
    sangop.configure(ledger_path=str(tmp_path / "ledger.db"))
    proxy = Proxy("enforce")
    proxy.note_client_line(json.dumps({"jsonrpc": "2.0", "id": 1, "method": f"get {VALUES['PHONE_IN']}"}).encode())
    proxy.server_line(b'{"jsonrpc":"2.0","id":1,"result":{"content":[]}}\n')
    raw = _ledger_bytes(tmp_path)
    assert b"proxy_tool_result" in raw and VALUES["PHONE_IN"].encode() not in raw
