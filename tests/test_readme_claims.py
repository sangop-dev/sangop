"""Every main safety claim in the README is tied to a test that attacks it.

``CLAIMS`` pairs a short word-for-word piece of the README with the attacks that try to break what it says. The attacks
are tests that already exist in this folder; they are run again from here. For each claim this file checks that

* the words are still in the README (change the sentence and this test fails, so the attack has to be looked at too);
* every attack really runs to its end and passes (a skipped attack does not count).

Synthetic values only; no network. When you add or change a safety claim in the README, add or change its entry here.
"""
import dataclasses
import importlib
import inspect
import io
import json
import random
import re
from pathlib import Path

import pytest
import synthetic
import test_escapes_2027_1 as escapes
import test_ledger_structure_2027_1 as ledger_structure
from test_ledger_gaps_2027_1 import ledger  # noqa: F401  (fixture used by an attack)
from test_neighbours_2027_1 import old_spans
from test_no_network import no_network  # noqa: F401  (fixture used by an attack)

import sangop
from sangop import SqlPolicy, check_sql, find_all
from sangop.audit import AuditLedger, LedgerError
from sangop.detectors import BASIC_DETECTORS
from sangop.plugins import _load_for_tests
from sangop.proxy import LEDGER_FAILED_CODE, Proxy, _pump_server

ROOT = Path(__file__).resolve().parent.parent


def attack(module, name, /, **params):
    """One existing test: its module, its function name and the values of its parametrized arguments."""
    return module, name, params


CLAIMS = {
    "ledger with key and anchor": (
        "tamper-evident when `SANGOP_LEDGER_KEY` is set and you keep the anchor", [
            attack("test_reaudit_regressions", "test_m4_anchor_detects_truncation_and_rewrite"),
            attack("test_reaudit_regressions", "test_m4_forged_keyed_rows_without_the_key_fail"),
            attack("test_ledger_downgrade_2026_12", "test_an_anchor_shows_the_rewrite_even_with_allow_unkeyed"),
            attack("test_ledger_structure_2027_1", "test_a_moved_border_is_tampered", key=ledger_structure.KEY,
                   move=ledger_structure._move_event_border),
            attack("test_ledger_structure_2027_1", "test_a_moved_border_is_tampered", key=ledger_structure.KEY,
                   move=ledger_structure._move_ts_border),
            *[attack("test_ledger_structure_2027_1", test, name=name, **more) for name in sorted(ledger_structure.HIDING)
              for test, more in (
                  ("test_the_writer_does_not_open_such_a_file_and_verify_says_tampered", {"key": ledger_structure.KEY}),
                  ("test_a_running_writer_refuses_once_the_file_is_changed", {}))],
        ]),
    "a changed ledger file": (
        "the writer refuses such a file too, and a guarded tool then raises an error instead of giving its result", [
            attack("test_ledger_structure_2027_1", "test_the_guard_gives_no_result_when_the_row_cannot_be_written"),
            *[attack("test_ledger_structure_2027_1", test, name=name, **more)
              for name in ("failing_index", "failing_json_index", "failing_partial_index")
              for test, more in (
                  ("test_the_writer_does_not_open_such_a_file_and_verify_says_tampered", {"key": ledger_structure.KEY}),
                  ("test_a_running_writer_refuses_once_the_file_is_changed", {}))],
        ]),
    "a missing ledger event": (
        "**An event that could not be written is counted**, and the number is written before the next row (`ledger_gap`)", [
            attack("test_ledger_gaps_2027_1", "test_verify_and_summary_say_it"),
            attack("test_ledger_gaps_2027_1", "test_blocking_the_gap_row_stops_everything", how="IGNORE"),
            attack("test_ledger_gaps_2027_1", "test_a_trigger_that_is_added_and_removed_while_the_proxy_runs",
                   mode="shadow"),
            attack("test_ledger_gaps_2027_1", "test_wrap_ends_with_an_error_and_the_number", mode="enforce"),
            attack("test_unwritable_events_2027_1", "test_the_guard_blocks_the_query_and_writes_the_row"),
        ]),
    "a value after an escape": (
        "is found like a value after a space", [
            attack("test_escapes_2027_1", "test_every_kind_after_every_escape_and_before_every_end", kind="PAN"),
            attack("test_escapes_2027_1", "test_every_kind_after_every_escape_and_before_every_end", kind="EMAIL"),
            attack("test_escapes_2027_1", "test_a_telegram_token_in_a_url",
                   text=f"https://api.telegram.org/bot{escapes.TELEGRAM}/getMe"),
            attack("test_escapes_2027_1", "test_masked_json_text_can_still_be_read", kind="PHONE_IN"),
        ]),
    "a value next to another number": (
        "**A card, Aadhaar or mobile number next to another number is found, with these exceptions.**", [
            *[attack("test_neighbours_2027_1", "test_every_value_next_to_every_neighbour", name=name)
              for name in ("card 16 space", "card 15 hyphen", "aadhaar solid", "aadhaar space", "mobile space")],
            attack("test_neighbours_2027_1", "test_a_chance_card_never_leaves_half_of_a_value_open"),
        ]),
    "a plus sign as a space": (
        "is read as a space right after a letter, a digit or `=`", [
            attack("test_neighbours_2027_1", "test_a_plus_sign_is_a_space_in_a_form", left="q=aadhaar+", name="aadhaar solid"),
            attack("test_neighbours_2027_1", "test_a_plus_sign_is_a_space_in_a_form", left="msg=call+on+", name="mobile solid"),
        ]),
    "ledger with a key only": (
        "With a key, a row edited or a chain rebuilt without the key is not accepted", [
            attack("test_ledger_downgrade_2026_12", "test_rewritten_without_the_key_is_not_ok"),
            attack("test_ledger_downgrade_2026_12",
                   "test_rewritten_then_the_real_writer_adds_a_keyed_row_is_not_ok"),
            attack("test_reaudit_regressions", "test_m4_downgrade_to_sha256_rows_after_keyed_rows_is_detected"),
        ]),
    "no recognised value in the ledger": (
        "Values Sangop detects as PII are not written in clear", [
            attack("test_guard_and_ledger", "test_output_is_tokenized_and_logged_without_raw_pii"),
            attack("test_guard_and_ledger", "test_sql_blocked_and_logged"),
            attack("test_proxy", "test_ledger_never_holds_raw_values"),
        ]),
    "return types and encodings": (
        "Strings, bytes (UTF-8, or UTF-16/UTF-32 with a byte order mark; bytes around a masked value stay as they are), "
        "dict keys and values, lists/tuples/sets, dataclasses, pydantic models, plain objects, generators", [
            attack("test_security_regressions", "test_h1_nested_frozen_dataclass_and_list"),
            attack("test_security_regressions", "test_h1_pydantic_model"),
            attack("test_security_regressions", "test_h1_dict_keys_are_scrubbed"),
            attack("test_security_regressions", "test_h1_plain_object_with_attributes"),
            attack("test_security_regressions", "test_h3_generator_function"),
            attack("test_bytes_encodings_2026_12", "test_the_plain_codec_names_a_tool_would_use", name="utf-16"),
            attack("test_bytes_encodings_2026_12", "test_the_plain_codec_names_a_tool_would_use", name="utf-32"),
            attack("test_bytes_encodings_2026_12", "test_only_the_masked_part_changes_in_latin_1_bytes", kind=bytes),
        ]),
    "exceptions": (
        "A tool that raises gets a `SangopToolError` with a scrubbed message", [
            attack("test_security_regressions", "test_h2_exception_message_is_scrubbed_and_audited"),
            attack("test_security_regressions", "test_h2_async_tool_error"),
            attack("test_hardening_2026_11", "test_f7_base_exception_keeps_its_type_and_loses_the_pii",
                   exc_type=KeyboardInterrupt),
        ]),
    "nine secret formats": (
        "Secrets: only these nine formats are detected", [
            attack("test_incidents", "test_all_nine_secret_formats_are_known_kinds"),
            attack("test_incidents", "test_secrets_in_tool_output_and_logs_reach_neither_the_model_nor_the_ledger"),
            attack("test_incidents", "test_a_secret_in_an_exception_message_is_masked_too"),
        ]),
    "writes and several statements": (
        "Writes/DDL, multiple statements, unparseable SQL", [
            attack("test_incidents", "test_stacked_statements_are_blocked_before_the_tool_runs",
                   query="COMMIT; DROP SCHEMA public CASCADE; --", dialect="postgres"),
            attack("test_incidents", "test_stacked_statements_are_blocked_before_the_tool_runs",
                   query="SELECT id FROM orders /* ; */ LIMIT 5; DROP TABLE orders", dialect="sqlite"),
            attack("test_release_2026_12_1", "test_the_guard_still_runs_nothing_when_it_blocks"),
        ]),
    "row limit": (
        "a missing or non-literal `LIMIT` (or one above `max_rows`, also on `UNION`/`INTERSECT`/`EXCEPT`)", [
            attack("test_security_regressions", "test_h4_sqlite_negative_limit_is_unlimited"),
            attack("test_security_regressions", "test_h4_unparseable_limit_forms_fail_closed"),
            attack("test_security_regressions", "test_h4_postgres_unbounded_or_oversized",
                   sql="SELECT id FROM t UNION SELECT id FROM u"),
        ]),
    "tenant filter": (
        "a plain query that forgot its tenant filter is refused too", [
            attack("test_security_regressions", "test_m1_union_branch_without_filter_is_blocked"),
            attack("test_security_regressions", "test_m1_bypasses_blocked",
                   sql="SELECT id FROM orders WHERE tenant_id = 5 OR 1 = 1 LIMIT 5"),
        ]),
    "function allow-list": (
        "it accepts only functions on a default allow-list", [
            attack("test_allowlist_2026_11_15", "test_unknown_function_is_refused_with_a_helpful_message",
                   dialect="postgres"),
            attack("test_allowlist_2026_11_15", "test_unknown_function_is_refused_with_a_helpful_message",
                   dialect="sqlite"),
            attack("test_allowlist_2026_11_15", "test_backstop_deny_list_wins_over_extra_allowed", dialect="postgres"),
        ]),
    "wrap in enforce mode": (
        "`--mode enforce` sends the masked results", [
            attack("test_proxy", "test_enforce_masks_results_errors_and_media"),
            attack("test_proxy_fail_closed_2026_12", "test_answer_to_an_id_the_client_never_sent_is_checked"),
            attack("test_proxy_failures_2026_12", "test_a_tool_result_as_the_answer_to_a_list_request_is_masked",
                   method="tools/list", shape="content"),
        ]),
    "SQL checked by wrap": (
        "In enforce mode a call whose SQL is refused is not sent to the server", [
            attack("test_proxy_sql", "test_end_to_end_enforce"),
            attack("test_proxy_sql", "test_a_repeated_key_is_refused",
                   arguments=b'{"sql":"SELECT 1 LIMIT 1","SQL":"SELECT 1 LIMIT 1"}'),
            attack("test_proxy_sql", "test_an_error_in_the_check_refuses_the_call", where="check_sql"),
        ]),
    "no network": (
        "It makes no network connections and sends no telemetry", [
            attack("test_no_network", "test_everything_works_offline"),
            attack("test_no_network", "test_proxy_works_offline"),
        ]),
    "media blocked by default": (
        "images, PDFs, Office files, archives and audio are **not read** by Sangop", [
            attack("test_media_guard", "test_raw_media_is_blocked_by_magic_bytes", name="png", wrap=bytes),
            attack("test_media_guard", "test_raw_media_is_blocked_by_magic_bytes", name="pdf", wrap=memoryview),
        ]),
}


def _flat(text):
    return " ".join(text.split())


def _readme():
    return _flat((ROOT / "README.md").read_text(encoding="utf-8"))


@pytest.mark.parametrize("claim", sorted(CLAIMS))
def test_the_claim_is_in_the_readme_word_for_word(claim):
    words, attacks = CLAIMS[claim]
    assert _flat(words) in _readme(), f"the README no longer says: {words!r}. Check its attacks, then update CLAIMS."
    assert attacks


ATTACKS = [(claim, *a) for claim, (_, attacks) in CLAIMS.items() for a in attacks]


@pytest.mark.parametrize("claim,module,name,params", ATTACKS,
                         ids=[re.sub(r"\W+", "_", f"{c}-{n}-{'_'.join(map(str, p.values()))}")[:120]
                              for c, _, n, p in ATTACKS])
def test_the_attack_on_the_claim_fails(claim, module, name, params, request):
    fn = getattr(importlib.import_module(module), name)
    args = {a: params[a] if a in params else request.getfixturevalue(a) for a in inspect.signature(fn).parameters}
    assert not set(params) - set(args), "an attack was given a value its test does not take"
    try:
        fn(**args)
    except pytest.skip.Exception as e:
        pytest.fail(f"the attack {name} was skipped ({e}); a claim needs an attack that runs")


def test_every_claim_we_promised_to_attack_is_listed():
    assert len(CLAIMS) >= 12 and all(attacks for _, attacks in CLAIMS.values())


def test_a_changed_sentence_is_noticed():
    """The check itself works: a README that says something else does not hold the claim."""
    words = _flat(CLAIMS["ledger with a key only"][0])
    assert words in _readme() and words not in _readme().replace("is not accepted", "is usually noticed")


# ---- known limits: the sentence and the behaviour stay together --------------------------------------------------------
def _says(name, *sentences):
    text = _flat((ROOT / name).read_text(encoding="utf-8"))
    for words in sentences:
        assert words in text, f"{name} no longer says: {words!r}. Look at the test, then change both."


def _changelog():
    return "CHANGELOG_PUBLIC.md" if (ROOT / "CHANGELOG_PUBLIC.md").exists() else "CHANGELOG.md"


@pytest.fixture
def basic_rules():
    _load_for_tests([])
    yield
    _load_for_tests(None)


def _number(rng, size):
    return str(rng.randint(1, 9)) + "".join(rng.choices("0123456789", k=size - 1))


def _reference(rng, groups, sep=" "):
    return sep.join(_number(rng, 4) for _ in range(groups))


def _share(make, kind=None, find=find_all, n=5000):
    """In how many of ``n`` texts something is found."""
    return sum(any(kind is None or f.kind == kind for f in find(make())) for _ in range(n)) / n


def test_how_often_a_long_reference_number_looks_like_a_card(basic_rules):
    """Measured on 20,000 numbers of each form: five groups 13% (before 10%), six groups 17% (before 10%). The limits are wide."""
    rng = random.Random(73)
    for sep in " -":
        five, six = (_share(lambda: _reference(rng, k, sep), "CARD") for k in (5, 6))                        # noqa: B023
        assert 0.10 < five < 0.16 and 0.14 < six < 0.21 and five < six, (sep, five, six)
        assert 0.07 < _share(lambda: _reference(rng, 5, sep), find=old_spans) < 0.13                         # noqa: B023
    _says(_changelog(), "a number in five groups of four digits is masked by chance in about 1 of 8 cases (before: 1 of 10), "
                        "in six groups about 1 of 6")
    _says("README.md", "about 1 in 8 with five groups, 1 in 6 with six")


@pytest.mark.parametrize("groups,sep,between,low,high", [
    (5, " ", " ref ", 1.2, 1.55), (5, "-", " ref ", 1.2, 1.55), (5, "-", " ", 1.45, 1.9), (5, " ", " ", 1.75, 2.3),
    (6, " ", " ref ", 1.6, 2.05), (6, " ", " ", 1.6, 2.2)])
def test_how_many_more_findings_in_lines_with_several_reference_numbers(basic_rules, groups, sep, between, low, high):
    """Three numbers in one line. With a word between them: +30% to +40% in five groups, +75% to +90% in six (measured on
    16,000 numbers of each form); with a space only about twice as many."""
    rng, now, before = random.Random(74), 0, 0
    for _ in range(5000):
        line = between.join(_reference(rng, groups, sep) for _ in range(3))
        now += len(find_all(line))
        before += len(old_spans(line))
    assert low < now / before < high, now / before
    _says(_changelog(), "In lines with several such numbers we measured about 30 to 40% more findings with five groups and about "
                        "75 to 90% more with six, and about twice as many when only a space stands between the numbers")


def test_how_often_twelve_digits_and_a_date_with_eight_digits_are_masked(basic_rules):
    rng = random.Random(75)
    for make in (lambda: _number(rng, 12), lambda: _reference(rng, 3)):
        assert 0.07 < _share(make, "AADHAAR") < 0.12
    with_date = with_year = 0
    for _ in range(5000):
        text = f"{rng.randint(1, 28):02d}-{rng.randint(1, 12):02d}-{rng.randint(2018, 2027)} {_number(rng, 8)}"
        spans = [(f.start, f.end) for f in find_all(text)]
        assert spans in ([], [(0, len(text))], [(6, len(text))])               # nothing, the whole date, or its year
        with_date += spans == [(0, len(text))]
        with_year += spans == [(6, len(text))]
    assert 0.15 < (with_date + with_year) / 5000 < 0.24 and min(with_date, with_year) > 250
    _says("README.md", "is masked as `AADHAAR` in about 1 of 10 to 12 cases",
          "are masked together with the date or its year in about 1 of 5")


def test_a_number_with_more_digits_next_to_it_can_become_a_card(basic_rules):
    """About 1 in 10; the value is masked in full all the same, and a tool that may see cards gets it back."""
    _says("README.md", "An Aadhaar number with one or two more digits next to it, or a mobile number with three or more (after "
                       "`+91` one is enough), becomes a `CARD` token in about 1 of 10 cases.")
    forms = {(synthetic.aadhaar, 1): True, (synthetic.aadhaar, 2): True, (synthetic.mobile, 2): False, (synthetic.mobile, 3): True,
             (lambda n: "+91 " + synthetic.mobile(n), 1): True}
    for (make, more), can in forms.items():
        cards = 0
        for n in range(1500):
            value = make(n)
            text = f"{value} {synthetic.digits(more, n)}"
            found = find_all(text)
            masked = found[0].start == 0 and found[0].end >= len(value)
            assert masked and len(found) == 1
            cards += found[0].kind == "CARD"
        assert 0.06 < cards / 1500 < 0.14 if can else cards == 0

    text = synthetic.first(lambda n: f"{synthetic.aadhaar(n)} 7", lambda t: find_all(t)[0].kind == "CARD")
    seen = []

    @sangop.guard(purpose="t", detokenize_params=("to",), detokenize_kinds=("CARD",))
    def tool(to):
        seen.append(to)
        return text

    token = tool("x")
    tool(token)
    assert token.startswith("[PII_CARD_") and seen[1] == text
    assert [r["record"]["pii_found"] for r in sangop.get_ledger().tail(20) if r["event"] == "tool_call"] == [{"CARD": 1}] * 2


def test_copies_of_the_basic_rules_in_a_plugin_mask_one_reading_only(basic_rules):
    _says("README.md", "This holds for the basic rules; with a rules plugin that brings its own copy of these rules one reading is "
                       "masked and the other digits can stay visible;",
          "only the basic rules of this package mask all of them; of a plugin's rules, copies of the basic ones included, one "
          "reading is masked and the other digits can stay visible.")
    three = synthetic.first(lambda n: "78429 " + synthetic.cut(synthetic.mobile(n, start="91"), (5, 5)),
                            lambda text: not synthetic.luhn_by_chance(text))
    assert [(f.start, f.end) for f in find_all(three)] == [(0, len(three))]
    copies = tuple(dataclasses.replace(d) for d in BASIC_DETECTORS)
    _load_for_tests([("copies", lambda api: api.set_detectors(copies, name="copies"))])
    (f,) = find_all(three)
    assert f.end - f.start == 11


def _found_8x(start, sep, text, n=400):
    """The share of cards that are masked in full in ``text``: "{}" is the card, every "#" a digit, "D-M-Y" a date and "H:N" a
    time. They change with the card: one number in front of all of them would fit the check digit always or never."""
    rng, found = random.Random(81), 0
    for k in range(n):
        number = synthetic.card(k, start=start)
        number = number if sep is None else synthetic.cut(number, (4, 4, 4, 4), sep)
        date = {"D": f"{rng.randint(1, 28):02d}", "M": f"{rng.randint(1, 12):02d}", "Y": str(rng.randint(2018, 2027)), "H": f"{rng.randint(0, 23):02d}", "N": f"{rng.randint(0, 59):02d}"}
        line = re.sub("[DMYHN]", lambda m: date[m.group()], text)                                               # noqa: B023
        line = re.sub("#", lambda m: str(rng.randint(1, 9)), line).format(number)
        at = line.index(number)
        found += any(f.start <= at and f.end >= at + len(number) for f in find_all(line))
    return found / n


@pytest.mark.parametrize("sep", [" ", "-", None])
@pytest.mark.parametrize("start", ["81", "82"])
def test_cards_that_start_with_81_or_82_alone(basic_rules, start, sep):
    _says("README.md", "Cards that start with 81 or 82 (some RuPay cards) are found when they stand alone.")
    assert _found_8x(start, sep, "card {}, ok") == _found_8x(start, sep, "{}") == 1


@pytest.mark.parametrize("start", ["81", "82"])
def test_cards_that_start_with_81_or_82_after_a_number_or_a_date(basic_rules, start):
    _says("README.md", "After one digit, a number of four or more digits or a date they are almost never found, after two or three "
                       "digits or a time in about 1 of 10 cases. Written without spaces or hyphens they are found after four or "
                       "more digits and after a date such as `24-12-2026`, but rarely after one such as `2026-12-24`.")
    assert _found_8x(start, None, "qty # {}") < 0.04 and _found_8x(start, None, "Y-M-D {}") < 0.17
    for sep in " -":
        for front in ("qty #", "####", "#####", "########", "D-M-Y", "D/M/Y", "Y-M-D"):
            assert _found_8x(start, sep, front + " {}") < 0.04, (sep, front)
    for sep in (" ", "-", None):
        for front in ("##", "###", "H:N", "Y-M-D H:N"):
            assert 0.04 < _found_8x(start, sep, front + " {}") < 0.17, (sep, front)
    for front in ("####", "#####", "########", "D-M-Y"):
        assert _found_8x(start, None, front + " {}") == 1, front


@pytest.mark.parametrize("start", ["81", "82"])
def test_cards_that_start_with_81_or_82_in_front_of_a_number_or_a_date(basic_rules, start):
    _says("README.md", "With one to three digits, a time or a date such as `24-12-2026` behind it, about 1 of 10 or fewer is found;")
    for sep in (" ", "-", None):
        for behind in ("#", "##", "###", "H:N", "D-M-Y"):
            assert _found_8x(start, sep, "{} " + behind) < 0.17, (sep, behind)


def test_a_batch_in_which_the_ledger_fails(monkeypatch):
    """The first answer of the line was already taken from the list of open requests when the ledger failed."""
    _says("README.md", "When the server answers several requests in one line (a JSON-RPC batch) and the ledger fails in the middle "
                       "of it, some of these requests may get no answer.")
    real, tries = AuditLedger.append, []

    def append(self, event, record):
        tries.append(event)
        if len(tries) == 2:
            raise LedgerError("no")
        return real(self, event, record)

    monkeypatch.setattr(AuditLedger, "append", append)
    proxy, out = Proxy("enforce", warn=lambda text: None), io.BytesIO()
    for rid in (1, 2, 3):
        proxy.note_client_line(json.dumps({"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": "t"}}).encode())
    line = json.dumps([{"jsonrpc": "2.0", "id": rid, "result": {"content": []}} for rid in (1, 2, 3)]).encode() + b"\n"
    _pump_server(proxy, io.BytesIO(line), out)
    answers = json.loads(out.getvalue())
    assert {a["id"]: a["error"]["code"] for a in answers} == {2: LEDGER_FAILED_CODE, 3: LEDGER_FAILED_CODE}


def test_half_of_an_emoji_in_sql_and_in_the_ledger(tmp_path):
    _says("README.md", "SQL text with half of an emoji in it is refused with the reason `SQL_TOO_COMPLEX`.")
    _says("docs/AUDIT_LEDGER.md", "it then looks the same as text that had these six characters from the start, and two keys of one "
                                  "record that differ only in this become one, with one of the two values.")
    for dialect in (None, "postgres", "sqlite", "mysql"):
        assert check_sql("SELECT id FROM t WHERE a = '\ud83d' LIMIT 1", SqlPolicy(dialect=dialect)).code == "SQL_TOO_COMPLEX"
    ledger = AuditLedger(str(tmp_path / "e.db"))
    for record in ({"a": "\ud83d"}, {"a": "\\ud83d"}, {"\ud83d": 1, "\\ud83d": 1}):
        ledger.append("e", record)
    assert [r["record"] for r in ledger.rows()] == [{"a": "\\ud83d"}, {"a": "\\ud83d"}, {"\\ud83d": 1}]
    ledger.close()
