"""A tiny fake MCP server for tests/test_proxy.py (stdio, newline-delimited JSON-RPC). Not a test file.

Synthetic values only (the same ones as tests/conftest.py, built at run time). No network.

tools/call names: "lookup" (text + structuredContent with a synthetic Aadhaar, e-mail and GitHub-style key),
"fail" (JSON-RPC error quoting the e-mail), "image" (an image content item), "notify" (a server notification first),
"garbage" (a line that is not JSON, then a normal answer), "huge" / "huge_tail" (an answer over 16 MiB, id first /
id last), "quit" (answers, then exits with code 3). Also: initialize, tools/list, resources/read, batches.
"""
import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from conftest import AADHAAR, EMAIL, GITHUB_TOKEN  # noqa: E402

PNG = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + bytes(40)).decode("ascii")
SECRET_TEXT = f"Customer Aadhaar {AADHAAR}, e-mail {EMAIL}, key {GITHUB_TOKEN}"


def answer(msg):
    rid, method = msg.get("id"), msg.get("method")
    params = msg.get("params") or {}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                                                         "serverInfo": {"name": "fake", "version": "0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": [
            {"name": "lookup", "description": f"Looks up a customer, e.g. {EMAIL}", "inputSchema": {"type": "object"}}]}}
    if method == "resources/read":
        return {"jsonrpc": "2.0", "id": rid, "result": {"contents": [
            {"uri": "mem://customer/1", "mimeType": "text/plain", "text": SECRET_TEXT}]}}
    if method != "tools/call":
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}}
    name = params.get("name")
    if name == "fail":
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": f"lookup failed for {EMAIL}",
                                                       "data": {"aadhaar": AADHAAR}}}
    if name == "image":
        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [
            {"type": "image", "data": PNG, "mimeType": "image/png"},
            {"type": "text", "text": f"photo of {EMAIL}"}], "isError": False}}
    if name in ("huge", "huge_tail"):
        result = {"content": [{"type": "text", "text": "x" * (17 * 1024 * 1024)}], "isError": False}
        if name == "huge":
            return {"jsonrpc": "2.0", "id": rid, "result": result}
        return {"result": result, "jsonrpc": "2.0", "id": rid}
    return {"jsonrpc": "2.0", "id": rid, "result": {
        "content": [{"type": "text", "text": SECRET_TEXT}],
        "structuredContent": {"aadhaar": AADHAAR, "email": EMAIL}, "isError": False}}


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        msg = json.loads(line)
        if isinstance(msg, list):
            send([answer(m) for m in msg if "id" in m])
            continue
        if "id" not in msg:
            continue                                      # a notification
        name = (msg.get("params") or {}).get("name")
        if name == "garbage":
            sys.stdout.write(f"debug print {EMAIL} that is not JSON\n")
        if name == "notify":
            send({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": EMAIL}})
        send(answer(msg))
        if name == "quit":
            sys.exit(3)


if __name__ == "__main__":
    main()
