"""Every main safety claim in the README is tied to a test that attacks it.

``CLAIMS`` pairs a short word-for-word piece of the README with the attacks that try to break what it says. The attacks
are tests that already exist in this folder; they are run again from here. For each claim this file checks that

* the words are still in the README (change the sentence and this test fails, so the attack has to be looked at too);
* every attack really runs to its end and passes (a skipped attack does not count).

Synthetic values only; no network. When you add or change a safety claim in the README, add or change its entry here.
"""
import importlib
import inspect
import random
import re
from pathlib import Path

import pytest
import test_escapes_2027_1 as escapes
import test_ledger_structure_2027_1 as ledger_structure
from test_ledger_gaps_2027_1 import ledger  # noqa: F401  (fixture used by an attack)
from test_neighbours_2027_1 import old_spans
from test_no_network import no_network  # noqa: F401  (fixture used by an attack)

from sangop import SqlPolicy, check_sql, find_all
from sangop.audit import AuditLedger
from sangop.plugins import _load_for_tests

ROOT = Path(__file__).resolve().parent.parent


def attack(module, name, /, **params):
    """One existing test: its module, its function name and the values of its parametrized arguments."""
    return module, name, params


LEDGER_DOC = "docs/AUDIT_LEDGER.md"
COMMON_FORMS = ("Aadhaar, PAN, GSTIN, IFSC, Indian mobile numbers, UPI IDs, e-mail addresses and payment cards, in the common written "
                "forms")

# claim: (words, attacks[, the document that says it, when it is not the README])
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
        "If something does not fit, it adds nothing and raises `sangop.audit.LedgerError`: a guarded tool gives no result", [
            attack("test_ledger_structure_2027_1", "test_the_guard_gives_no_result_when_the_row_cannot_be_written"),
            *[attack("test_ledger_structure_2027_1", test, name=name, **more)
              for name in ("failing_index", "failing_json_index", "failing_partial_index")
              for test, more in (
                  ("test_the_writer_does_not_open_such_a_file_and_verify_says_tampered", {"key": ledger_structure.KEY}),
                  ("test_a_running_writer_refuses_once_the_file_is_changed", {}))],
        ], LEDGER_DOC),
    "a missing ledger event": (
        "The next row it can write comes after a `ledger_gap` row with the number", [
            attack("test_ledger_gaps_2027_1", "test_verify_and_summary_say_it"),
            attack("test_ledger_gaps_2027_1", "test_blocking_the_gap_row_stops_everything", how="IGNORE"),
            attack("test_ledger_gaps_2027_1", "test_a_trigger_that_is_added_and_removed_while_the_proxy_runs",
                   mode="shadow"),
            attack("test_ledger_gaps_2027_1", "test_wrap_ends_with_an_error_and_the_number", mode="enforce"),
            attack("test_unwritable_events_2027_1", "test_the_guard_blocks_the_query_and_writes_the_row"),
        ], LEDGER_DOC),
    "a value after an escape": (
        COMMON_FORMS, [
            attack("test_escapes_2027_1", "test_every_kind_after_every_escape_and_before_every_end", kind="PAN"),
            attack("test_escapes_2027_1", "test_every_kind_after_every_escape_and_before_every_end", kind="EMAIL"),
            attack("test_escapes_2027_1", "test_a_telegram_token_in_a_url",
                   text=f"https://api.telegram.org/bot{escapes.TELEGRAM}/getMe"),
            attack("test_escapes_2027_1", "test_masked_json_text_can_still_be_read", kind="PHONE_IN"),
        ]),
    "a value next to another number": (
        COMMON_FORMS, [
            *[attack("test_neighbours_2027_1", "test_every_value_next_to_every_neighbour", name=name)
              for name in ("card 16 space", "card 15 hyphen", "aadhaar solid", "aadhaar space", "mobile space")],
            attack("test_neighbours_2027_1", "test_a_chance_card_never_leaves_half_of_a_value_open"),
        ]),
    "a plus sign as a space": (
        COMMON_FORMS, [
            attack("test_neighbours_2027_1", "test_a_plus_sign_is_a_space_in_a_form", left="q=aadhaar+", name="aadhaar solid"),
            attack("test_neighbours_2027_1", "test_a_plus_sign_is_a_space_in_a_form", left="msg=call+on+", name="mobile solid"),
        ]),
    "ledger with a key only": (
        "rebuilt without the key has rows that are not keyed, and `verify` does not accept those", [
            attack("test_ledger_downgrade_2026_12", "test_rewritten_without_the_key_is_not_ok"),
            attack("test_ledger_downgrade_2026_12",
                   "test_rewritten_then_the_real_writer_adds_a_keyed_row_is_not_ok"),
            attack("test_reaudit_regressions", "test_m4_downgrade_to_sha256_rows_after_keyed_rows_is_detected"),
        ], LEDGER_DOC),
    "no recognised value in the ledger": (
        "Values Sangop detects as PII are not written in clear", [
            attack("test_guard_and_ledger", "test_output_is_tokenized_and_logged_without_raw_pii"),
            attack("test_guard_and_ledger", "test_sql_blocked_and_logged"),
            attack("test_proxy", "test_ledger_never_holds_raw_values"),
        ]),
    "return types and encodings": (
        "Strings, text in bytes (bytes around a masked value stay as they are; return text as `str` where you can), "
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
        "**Secrets, nine formats:** PEM private keys, JWTs, AWS access key IDs, Anthropic, OpenAI and GitHub keys, Google API keys, "
        "Slack bot and user tokens, and Telegram bot tokens. **Anything else is not recognised as a secret**", [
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


def _text(claim):
    return _flat((ROOT / (CLAIMS[claim][2:] or ("README.md",))[0]).read_text(encoding="utf-8"))


@pytest.mark.parametrize("claim", sorted(CLAIMS))
def test_the_claim_is_in_the_readme_word_for_word(claim):
    words, attacks, *_ = CLAIMS[claim]
    assert _flat(words) in _text(claim), f"the README (or the document) no longer says: {words!r}. Check its attacks, then update CLAIMS."
    assert attacks


ATTACKS = [(claim, *a) for claim, (_, attacks, *_doc) in CLAIMS.items() for a in attacks]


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
    assert len(CLAIMS) == 19 and all(claim[1] for claim in CLAIMS.values())


def test_a_changed_sentence_is_noticed():
    """The check itself works: a text that says something else does not hold the claim."""
    words, text = _flat(CLAIMS["ledger with a key only"][0]), _text("ledger with a key only")
    assert words in text and words not in text.replace("does not accept those", "usually notices those")


# ---- look-alikes: the sentence and the behaviour stay together -----------------------------------------------------------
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


def test_how_often_twelve_digits_are_masked(basic_rules):
    rng = random.Random(75)
    for make in (lambda: _number(rng, 12), lambda: _reference(rng, 3)):
        assert 0.07 < _share(make, "AADHAAR") < 0.12
    _says("README.md", "A 12-digit number can look like an Aadhaar")


def test_half_of_an_emoji_in_sql_and_in_the_ledger(tmp_path):
    _says(LEDGER_DOC, "Text that UTF-8 cannot hold (half of an emoji) is not a reason to fail: it is written as an escape, the six "
                      "characters `\\ud83d` for example.")
    for dialect in (None, "postgres", "sqlite", "mysql"):
        assert check_sql("SELECT id FROM t WHERE a = '\ud83d' LIMIT 1", SqlPolicy(dialect=dialect)).code == "SQL_TOO_COMPLEX"
    ledger = AuditLedger(str(tmp_path / "e.db"))
    ledger.append("e", {"a": "\ud83d"})
    assert [r["record"] for r in ledger.rows()] == [{"a": "\\ud83d"}]
    ledger.close()
