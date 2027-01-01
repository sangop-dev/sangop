"""Security review of 14 Dec 2026 (M-P1, M-P2, L-J, L-P3, L-P4, L-K): the experimental proxy in enforce mode fails closed, and
an exception group that hides its parts behind a module-level dict leaks nothing. Synthetic values only (built at
run time in conftest); no network: the Proxy class is driven directly, without pipes or a child process.

* every server response is checked unless its id matches a pending request of a small list of known-safe methods
  (a task-augmented ``tools/call`` answered through ``tasks/result`` or ``tasks/get``, ``prompts/get``, an id the
  client never sent, a second answer to the same id: all checked);
* numeric ids are compared as numbers (1 == 1.0); 1 and "1" stay different ids;
* enforce output is always rebuilt from the parsed object: no top-level keys besides jsonrpc, id, result and error,
  a string ``error`` is scrubbed, and a duplicate ``result`` key cannot smuggle the raw first copy through;
* the README and the recipe say what the proxy checks and that other messages pass as they are.
"""
import builtins
import json
import sys
import traceback
from pathlib import Path

import pytest
from conftest import AADHAAR, EMAIL, PAN

import sangop
from sangop import proxy as proxy_mod
from sangop.proxy import Proxy

ROOT = Path(__file__).resolve().parent.parent
RAW = (PAN, EMAIL, AADHAAR)
SECRET = f"PAN {PAN}, e-mail {EMAIL}, Aadhaar {AADHAAR}"


def line(obj) -> bytes:
    return json.dumps(obj).encode() + b"\n"


def client(p: Proxy, rid, method, **params) -> None:
    p.note_client_line(line({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}))


def text_result(text=SECRET):
    return {"content": [{"type": "text", "text": text}], "isError": False}


def clean(out) -> bool:
    return out is None or not any(v.encode() in out for v in RAW)


# ---- a) b) tasks and prompts ------------------------------------------------------------------------------------

def test_task_augmented_tools_call_result_is_checked():
    p = Proxy("enforce")
    client(p, 1, "tools/call", name="lookup", arguments={}, task={"ttl": 60000})
    out1 = p.server_line(line({"jsonrpc": "2.0", "id": 1,
                               "result": {"task": {"taskId": "t-1", "status": "working", "ttl": 60000}}}))
    assert json.loads(out1)["result"]["task"]["taskId"] == "t-1"
    client(p, 2, "tasks/result", taskId="t-1")
    out2 = p.server_line(line({"jsonrpc": "2.0", "id": 2, "result": text_result()}))
    assert clean(out2) and b"[PII_PAN_" in out2


def test_tasks_get_with_a_nested_result_is_checked():
    p = Proxy("enforce")
    client(p, 3, "tasks/get", taskId="t-1")
    out = p.server_line(line({"jsonrpc": "2.0", "id": 3, "result": {
        "taskId": "t-1", "status": "completed", "result": text_result()}}))
    assert clean(out) and json.loads(out)["result"]["status"] == "completed"


def test_prompts_get_messages_are_checked():
    p = Proxy("enforce")
    client(p, 4, "prompts/get", name="followup", arguments={})
    out = p.server_line(line({"jsonrpc": "2.0", "id": 4, "result": {"messages": [
        {"role": "user", "content": {"type": "text", "text": f"Write to {EMAIL} about the refund"}}]}}))
    assert clean(out) and "[PII_EMAIL_" in json.loads(out)["result"]["messages"][0]["content"]["text"]


# ---- c) ids ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("answer_id", ["1", 1.0])
def test_answer_with_another_spelling_of_the_id_is_checked(answer_id):
    p = Proxy("enforce")
    client(p, 1, "tools/call", name="lookup", arguments={})
    out = p.server_line(line({"jsonrpc": "2.0", "id": answer_id, "result": text_result()}))
    assert clean(out)


def test_second_answer_to_the_same_id_is_checked():
    p = Proxy("enforce")
    client(p, 1, "tools/call", name="lookup", arguments={})
    outs = [p.server_line(line({"jsonrpc": "2.0", "id": 1, "result": text_result()})) for _ in range(2)]
    assert all(clean(o) for o in outs)


def test_answer_to_an_id_the_client_never_sent_is_checked():
    p = Proxy("enforce")
    out = p.server_line(line({"jsonrpc": "2.0", "id": 99, "result": {"text": EMAIL}}))
    assert clean(out)


def test_a_safe_request_answered_twice_is_checked_the_second_time():
    p = Proxy("enforce")
    client(p, 7, "tools/list")
    first = p.server_line(line({"jsonrpc": "2.0", "id": 7, "result": {"tools": [{"name": "t", "description": EMAIL}]}}))
    assert EMAIL.encode() in first                              # tools/list: on the safe list, not changed
    second = p.server_line(line({"jsonrpc": "2.0", "id": 7, "result": text_result()}))
    assert clean(second)


def test_integer_and_float_ids_are_the_same_id():
    p = Proxy("enforce")
    client(p, 1.0, "tools/list")
    out = p.server_line(line({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "t", "description": EMAIL}]}}))
    assert EMAIL.encode() in out                                # matched the pending tools/list: left unchanged
    assert clean(p.server_line(line({"jsonrpc": "2.0", "id": 1.0, "result": {"x": EMAIL}})))


def test_a_reused_id_keeps_the_request_that_must_be_checked():
    """The client sends tools/call id 5, then tools/list id 5 before the answer: the answer is still checked."""
    p = Proxy("enforce")
    client(p, 5, "tools/call", name="lookup", arguments={})
    client(p, 5, "tools/list")
    assert clean(p.server_line(line({"jsonrpc": "2.0", "id": 5, "result": text_result()})))


# ---- d) shape of the response ------------------------------------------------------------------------------------

def test_string_error_is_checked():
    p = Proxy("enforce")
    client(p, 1, "tools/call", name="lookup", arguments={})
    out = p.server_line(line({"jsonrpc": "2.0", "id": 1, "error": f"lookup failed: {SECRET}"}))
    assert clean(out) and "[PII_PAN_" in json.loads(out)["error"]


def test_extra_top_level_key_is_removed():
    p = Proxy("enforce")
    client(p, 1, "tools/call", name="lookup", arguments={})
    out = p.server_line(line({"jsonrpc": "2.0", "id": 1, "result": text_result("nothing here"), "debug": SECRET}))
    assert clean(out) and set(json.loads(out)) == {"jsonrpc", "id", "result"}


def test_extra_top_level_key_is_removed_from_a_safe_answer_too():
    p = Proxy("enforce")
    client(p, 1, "initialize")
    out = p.server_line(line({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18"}, "debug": SECRET}))
    assert clean(out) and set(json.loads(out)) == {"jsonrpc", "id", "result"}


@pytest.mark.parametrize("raw_first", [True, False])
def test_duplicate_result_key_cannot_carry_the_raw_copy(raw_first):
    p = Proxy("enforce")
    client(p, 1, "tools/call", name="lookup", arguments={})
    raw, empty = json.dumps(text_result()), json.dumps(text_result("nothing here"))
    first, last = (raw, empty) if raw_first else (empty, raw)
    out = p.server_line(('{"jsonrpc":"2.0","id":1,"result":' + first + ',"result":' + last + '}\n').encode())
    assert clean(out) and out.count(b'"result"') == 1


def test_enforce_output_is_rebuilt_even_when_nothing_was_found():
    p = Proxy("enforce")
    client(p, 1, "tools/call", name="lookup", arguments={})
    raw = b'{"jsonrpc":"2.0","id":1,  "result":{"content":[]}}\r\n'
    out = p.server_line(raw)
    assert out != raw and json.loads(out) == json.loads(raw) and out.endswith(b"\n")


def test_json_string_and_batch_with_a_string_are_checked():
    p = Proxy("enforce")
    assert clean(p.server_line(line(SECRET)))
    client(p, 1, "tools/list")
    out = p.server_line(line([{"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}, SECRET]))
    assert clean(out) and json.loads(out)[0] == {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}


def test_message_with_both_method_and_result_is_checked():
    p = Proxy("enforce")
    out = p.server_line(line({"jsonrpc": "2.0", "id": 9, "method": "x", "result": text_result()}))
    assert clean(out)


def test_server_requests_and_notifications_still_pass():
    p = Proxy("enforce")
    note = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}
    req = {"jsonrpc": "2.0", "id": "s1", "method": "roots/list"}
    assert json.loads(p.server_line(line(note))) == note
    assert json.loads(p.server_line(line(req))) == req


def test_safe_list_is_small():
    assert set(getattr(proxy_mod, "SAFE_METHODS", ())) == {"initialize", "ping", "tools/list", "prompts/list",
                                                           "resources/list", "resources/templates/list"}


# ---- shadow counts the same messages and sends the original bytes ---------------------------------------------

def test_shadow_counts_the_same_answers_and_changes_nothing():
    msgs = [line({"jsonrpc": "2.0", "id": 99, "result": {"text": EMAIL}}),
            line({"jsonrpc": "2.0", "id": 1, "error": f"failed {EMAIL}"}),
            line({"jsonrpc": "2.0", "id": 2, "result": {"tools": []}})]
    counts = {}
    for mode in ("shadow", "enforce"):
        p = Proxy(mode)
        client(p, 1, "tools/call", name="lookup", arguments={})
        client(p, 2, "tools/list")
        outs = [p.server_line(m) for m in msgs]
        if mode == "shadow":
            assert outs == msgs
        counts[mode] = (p.stats["results"], p.stats["values"])
    assert counts["shadow"] == counts["enforce"] == (2, 2)


def test_unmatched_answer_is_in_the_ledger_without_values():
    p = Proxy("enforce")
    p.server_line(line({"jsonrpc": "2.0", "id": 99, "result": {"text": EMAIL}}))
    rec = [r["record"] for r in sangop.get_ledger().rows() if r["event"] == "proxy_tool_result"]
    assert len(rec) == 1 and rec[0]["method"] is None and rec[0]["id_matched"] is False
    assert rec[0]["pii_found"] == {"EMAIL": 1} and EMAIL not in json.dumps(rec)


# ---- e) docs -----------------------------------------------------------------------------------------------------

def _proxy_known_limit() -> str:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    limits = text.split("## Known limits (open core)", 1)[1].split("\n## ", 1)[0]
    item = [p for p in limits.split("\n- ") if p.startswith("The `sangop wrap` proxy")]
    assert len(item) == 1
    return item[0]


def test_readme_says_what_the_proxy_checks_and_what_passes():
    item, readme = (" ".join(text.split()) for text in (_proxy_known_limit(), (ROOT / "README.md").read_text(encoding="utf-8")))
    assert "checks its answers to tool calls, resource reads and prompts" in item
    assert "Other messages and the server's own log output pass as they are, so keep personal data out of them." in item
    assert ("It checks the server's answers to tool calls, resource reads, prompts and tasks, their errors included" in readme
            and "Other messages, such as the list of tools, pass as they are." in readme)


def test_recipe_and_changelog_say_what_is_checked():
    recipe = (ROOT / "docs" / "recipes" / "third-party-and-typescript-servers.md").read_text(encoding="utf-8")
    para = recipe.split("<!-- proxy paragraph: begin -->", 1)[1].split("<!-- proxy paragraph: end -->", 1)[0]
    # private repo: CHANGELOG_PUBLIC.md; the public export renames it CHANGELOG.md. Read whichever exists first.
    path = next(p for p in (ROOT / "CHANGELOG_PUBLIC.md", ROOT / "CHANGELOG.md") if p.exists())
    changelog = path.read_text(encoding="utf-8")
    release = changelog.split("\n## 2026.12.1 ", 1)[1].split("\n## ", 1)[0]      # the release that added the proxy
    proxy_lines = [ln for ln in release.splitlines() if "stdio proxy" in ln or "(experimental proxy)" in ln]
    assert len(proxy_lines) == 2
    for text in proxy_lines:
        assert "stderr" in text
    said = " ".join(para.split())
    assert "checks the server's answers to tool calls, resource reads, prompts and tasks, their errors included" in said
    assert "the server's own log output pass as they are, so keep personal data out of them" in said
    assert any("tasks/result" in ln and "prompts/get" in ln for ln in proxy_lines)
    assert not any("other messages pass unchanged" in ln for ln in proxy_lines)


# ---- f) exception group with parts kept in a module-level dict ---------------------------------------------------

needs_groups = pytest.mark.skipif(sys.version_info < (3, 11), reason="exception groups are built in from 3.11")
_HIDDEN: dict = {}


def _registry_group_type():
    class Registry(BaseExceptionGroup):  # noqa: F821 - built in on 3.11+
        """``exceptions`` shows the raw parts kept in a module-level dict; derive() returns its own class."""

        @property
        def exceptions(self):
            return _HIDDEN.get("parts", ())

        def derive(self, excs):
            return Registry(BaseExceptionGroup.message.__get__(self), list(excs))  # noqa: F821

    return Registry


@needs_groups
def test_group_parts_kept_in_a_module_dict_leak_nothing():
    Registry = _registry_group_type()

    @sangop.guard(purpose="t")
    def tool():
        parts = [ValueError(f"pan {PAN}"), KeyError(f"mail {EMAIL}")]
        _HIDDEN["parts"] = tuple(parts)
        raise Registry("lookup failed", parts)

    try:
        with pytest.raises(BaseExceptionGroup) as ei:  # noqa: F821
            tool()
        group = ei.value
        text = "".join(traceback.format_exception(group)) + repr(group) + repr(group.exceptions)
        assert not [v for v in RAW if v in text]
        assert all(isinstance(e, sangop.SangopToolError) for e in group.exceptions)
    finally:
        _HIDDEN.clear()


@needs_groups
def test_generator_exit_inside_a_group_is_scrubbed_in_place():
    """L-K: GeneratorExit stays a GeneratorExit (control flow), but its text is masked inside a group."""

    @sangop.guard(purpose="t")
    def tool():
        raise BaseExceptionGroup("g", [GeneratorExit(f"closing {EMAIL}")])  # noqa: F821

    with pytest.raises(BaseExceptionGroup) as ei:  # noqa: F821
        tool()
    inner = ei.value.exceptions[0]
    assert type(inner) is GeneratorExit and EMAIL not in "".join(traceback.format_exception(ei.value))


def test_plain_generator_exit_still_passes_through():
    @sangop.guard(purpose="t")
    def tool():
        raise GeneratorExit("bye")

    with pytest.raises(GeneratorExit, match="bye"):
        tool()


def test_builtins_has_groups_on_311_plus():
    assert (getattr(builtins, "BaseExceptionGroup", None) is not None) == (sys.version_info >= (3, 11))
