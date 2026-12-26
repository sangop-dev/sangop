"""A tiny MCP server over an SQLite file, for tests/test_proxy_sql.py (stdio, newline-delimited JSON-RPC). Not a test
file. It runs any SQL it is given (executescript), so whatever reaches it really happens.

    python sql_mcp_server.py DATABASE SEEN

SEEN gets every line that arrived, byte for byte. Synthetic values only (built at run time). No network.
"""
import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from conftest import AADHAAR, PHONE  # noqa: E402

TOOLS = [
    {"name": "run_sql", "description": "Run SQL", "inputSchema": {
        "type": "object", "properties": {"sql": {"type": "string"}, "note": {"type": "string"}}}},
    {"name": "echo", "description": "Echo", "inputSchema": {
        "type": "object", "properties": {"text": {"type": "string"}}}},
]


def main(db, seen):
    fresh = not Path(db).exists()
    con = sqlite3.connect(db)
    if fresh:
        con.execute("CREATE TABLE customers (id INTEGER, phone TEXT, aadhaar TEXT)")
        con.execute("INSERT INTO customers VALUES (1, ?, ?)", (PHONE, AADHAAR))
        con.commit()

    def answer(msg):
        rid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
        if method == "initialize":
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "protocolVersion": params.get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
                "serverInfo": {"name": "sql-test", "version": "0"}}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
        if method == "ping":
            return {"jsonrpc": "2.0", "id": rid, "result": {}}
        if method != "tools/call":
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}}
        args = params.get("arguments") or {}
        if params.get("name") == "echo":
            text = str(args.get("text"))
        else:
            sql = str(args.get("sql"))
            try:
                if sql.lstrip().lower().startswith("select") and ";" not in sql:
                    text = json.dumps(con.execute(sql).fetchall())
                else:
                    con.executescript(sql)
                    text = "done"
            except sqlite3.Error as e:
                return {"jsonrpc": "2.0", "id": rid, "result": {
                    "content": [{"type": "text", "text": f"error: {e}"}], "isError": True}}
        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": text}], "isError": False}}

    with open(seen, "ab", buffering=0) as log:
        for line in sys.stdin.buffer:
            log.write(line)
            if not line.strip():
                continue
            msg = json.loads(line)
            if isinstance(msg, list):
                out = [answer(m) for m in msg if isinstance(m, dict) and "id" in m and "method" in m]
            else:
                out = answer(msg) if isinstance(msg, dict) and "id" in msg and "method" in msg else None
            if out:
                sys.stdout.buffer.write(json.dumps(out).encode() + b"\n")
                sys.stdout.buffer.flush()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
