"""A value that stands right after an escape in JSON text, a URL or ``repr()`` output is found like any other value.

In JSON text a new line is two characters, a backslash and the letter n, so the value after it used to look as if it were
glued to an "n" and was not masked. The same for ``\\t``, ``\\u0022``, ``%3D``, ``%20`` and for the word "bot" in front of
a Telegram token in a URL. Synthetic values only, built at run time.
"""
import json
import random
import re
import time
import warnings

import pytest
import synthetic
import timing
from conftest import (AADHAAR, AADHAAR_SPACED, AWS_KEY, CARD, EMAIL, GITHUB_TOKEN, GSTIN, IFSC, PAN, PHONE, UPI,
                      wrap_cli)

import sangop
from sangop import detectors, find_all, guard, scrub_text
from sangop.cli import main
from sangop.detectors import BASIC_DETECTORS, Detector
from sangop.plugins import _load_for_tests
from sangop.proxy import Proxy
from sangop.tokenizer import Vault, scrub_obj

_B62 = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0"
TELEGRAM = "123456789:" + "AA" + _B62[:33]
PEM_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + _B62
PEM = "-----BEGIN " + "PRIVATE KEY-----\n" + PEM_BODY + "\n" + PEM_BODY + "\n-----END " + "PRIVATE KEY-----"
# one value of every kind the open core knows; two written forms where the usual one is grouped
VALUES = {
    "AADHAAR": [AADHAAR, AADHAAR_SPACED], "PAN": [PAN], "GSTIN": [GSTIN], "IFSC": [IFSC], "PHONE_IN": [PHONE, synthetic.cut(PHONE, (5, 5))],
    "EMAIL": [EMAIL], "UPI": [UPI], "CARD": [CARD, CARD.replace(" ", "")],
    "SECRET_PRIVATE_KEY": [PEM], "SECRET_ANTHROPIC": ["sk-" + "ant-" + _B62], "SECRET_OPENAI": ["sk-" + "proj-" + _B62],
    "SECRET_GITHUB": [GITHUB_TOKEN], "SECRET_AWS_ACCESS_KEY": [AWS_KEY], "SECRET_GOOGLE_API": ["AI" + "za" + _B62[:35]],
    "SECRET_SLACK": ["xo" + "xb-" + _B62[:24]], "SECRET_TELEGRAM_BOT": [TELEGRAM],
    "SECRET_JWT": ["ey" + "J" + _B62[:20] + ".ey" + "J" + _B62[:30] + "." + _B62],
}
NEW_UPI = synthetic.upi(handle="newbank")                       # a handle that is not in the list
ESCAPES = ["\\n", "\\r", "\\t", "\\b", "\\f", '\\"', "\\\\", "\\/", "\\r\\n", "\\u0022", "\\u000a", "\\u003D", "\\x0a", "\\x1B",
           "\\\\n", "\\\\\\\\n", "\\\\u0022", "%3D", "%3d", "%20", "%0A", "%22", "%2F", "%0D%0A"]
LEFT = ["", " ", '"', "=", ":", "/", ",", "(", "<b>", "_", "\n", "\t", "?key=", "u:", *ESCAPES]
RIGHT = ["", " ", '"', ",", "/", "&", "\\n", '\\"', "%20", "</b>"]
USERINFO = ("u:", "@db.example.com/shop")       # https://u:<value>@host

# Known limits (README): (value, left, right) that is not masked in full. Anything not listed here must be found.
KNOWN_LIMITS = {
    (UPI, *USERINFO),            # "@" right after the value: the handle is read as part of an e-mail address
}


@pytest.fixture(autouse=True)
def core_rules():
    _load_for_tests([])
    yield
    _load_for_tests(None)


def covered(text, start, end, found=None):
    at = start
    for f in find_all(text) if found is None else found:
        if f.start <= at < f.end:
            at = f.end
    return at >= end


def masked(text, mode="redact"):
    return scrub_text(text, Vault(b"k" * 32), mode)[0]


# ---- the table ---------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("kind", sorted(VALUES))
def test_every_kind_after_every_escape_and_before_every_end(kind):
    """Every kind x everything that may stand on its left x everything that may stand on its right."""
    wrong = []
    pairs = [(a, b) for a in LEFT for b in RIGHT] + [USERINFO]
    for value in VALUES[kind]:
        for left, right in pairs:
            for front in ("", "note"):                          # the escape at the start, and after a word
                if front and left[:1] not in ("\\", "%", "\n", "\t", " ", "?"):
                    continue
                text = front + left + value + right
                start = len(front + left)
                ok = covered(text, start, start + len(value))
                if ok == ((value, left, right) in KNOWN_LIMITS):
                    wrong.append((front, left, right, "not masked" if not ok else "masked, but listed as a known limit"))
    assert not wrong, f"{kind}: {len(wrong)} of the table: {wrong[:8]}"


def test_the_table_has_every_kind():
    assert set(VALUES) == {d.kind for d in BASIC_DETECTORS}


@pytest.mark.parametrize("kind", sorted(set(VALUES) - {"SECRET_PRIVATE_KEY"}))
@pytest.mark.parametrize("left", ["\\n", "\\t", "\\r\\n", "\\u0022", "%3D", "%20"])
def test_the_value_keeps_its_kind_and_its_exact_place(kind, left):
    for value in VALUES[kind]:
        found = find_all(f"{left}{value} end")
        at = len(left)
        if kind in ("EMAIL", "UPI") and left[0] == "%":             # these may be a part of the address: "20asha@..."
            at = 0 if kind == "EMAIL" else 1
            value = left[at:] + value
        assert [(f.kind, f.value, f.start) for f in found] == [(kind, value, at)]


@pytest.mark.parametrize("text", [
    f"https://api.telegram.org/bot{TELEGRAM}/getMe", f"https://api.telegram.org/bot{TELEGRAM}",
    f"api.telegram.org%2Fbot{TELEGRAM}%2FgetMe", f'"bot{TELEGRAM}"', f"\\nbot{TELEGRAM}", f"bot{TELEGRAM}"])
def test_a_telegram_token_in_a_url(text):
    found = find_all(text)
    assert [(f.kind, f.value) for f in found] == [("SECRET_TELEGRAM_BOT", TELEGRAM)]


@pytest.mark.parametrize("text", [
    f"robot{TELEGRAM}", f"mybot{TELEGRAM}", f"9bot{TELEGRAM}", f"bots{TELEGRAM}", f"bot{PHONE}", f"/bot{PAN}", f"/bot{AADHAAR}"])
def test_bot_counts_only_as_a_word_before_a_telegram_token(text):
    assert find_all(text) == []


@pytest.mark.parametrize("text", [
    f"pan{PHONE}", f"token{AWS_KEY}", f"n{PAN}", f"x{AADHAAR}", f"INV{PHONE}", f"nn{GSTIN}", f"%n{PAN}", f"%2{PAN}Z", f"\\d{PHONE}"])
def test_a_value_glued_to_a_word_is_still_not_found(text):
    assert find_all(text) == []                                 # README, Known limits


# ---- what was masked before is still masked ----------------------------------------------------------------------------
def before(text):
    """The findings without the reading of escapes."""
    return detectors._scan(text, text, detectors._plan(None))


_BACKSLASH = r'\\(?:[nrtbf"\\/]|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2})'
_STRICT = re.compile(_BACKSLASH)
_READ_TWICE = re.compile(_BACKSLASH + r"|%[0-9A-Fa-f]{2}|[A-Za-z0-9=]\+")


def lost(text):
    """The characters that were masked before and are not now, except those of a backslash escape itself."""
    now, free = [False] * len(text), [False] * len(text)
    for f in find_all(text):
        now[f.start:f.end] = [True] * (f.end - f.start)
    for m in _STRICT.finditer(text):
        free[m.start():m.end()] = [True] * (m.end() - m.start())
    return [(f.kind, i) for f in before(text) for i in range(f.start, f.end) if not now[i] and not free[i]]


@pytest.mark.parametrize("text", [
    "a%20b@example.com", "foo%0Aasha@example.com", "x=1%2Casha@example.com", "%adam@example.com", "50%adam@example.com",
    f"100%{PHONE}", f"18%{GSTIN}", f"%{AADHAAR}", f"9%{CARD.replace(' ', '')}", "\\\\ravi@example.com", "\\\\n" + UPI,
    f"{PHONE}%0Aasha@example.com", f"{PAN}%20asha@example.com", "%41%42@example.com", "\\n@example.com", "\\u00e9t\\u00e9@example.com",
    f"{PEM}%20{PEM}", "%20asha@example.com", "Customer%" + synthetic.aadhaar(start="23"), "UPI%20id%20" + NEW_UPI, "UPI:\\n" + NEW_UPI, "a@example.com%2Cb@example.com",
])
def test_what_was_masked_before_is_still_masked(text):
    assert before(text) and lost(text) == []


def _random_text(rng, pieces):
    return "".join(rng.choice(pieces) for _ in range(rng.randint(2, 9)))


def test_random_texts_lose_nothing():
    rng = random.Random(20270101)
    pieces = ([v for vs in VALUES.values() for v in vs] + ESCAPES * 2 + ["%", "\\", "n", "bot", "u", "x4", "@", ".", " ", "-", "+91", "9", "41",
              "A", "\n", '"', "é", "BEGIN", "/", "ravi@example.com", "%91", "%27", "\\u12", "example.com", "1234", "5678 "])
    n = 0
    for _ in range(6000):
        text = _random_text(rng, pieces)
        assert lost(text) == [], text
        found = find_all(text)
        assert all(a.end <= b.start for a, b in zip(found, found[1:]))
        assert all(f.value == text[f.start:f.end] for f in found)
        n += len(found)
    assert n > 4000


def test_text_without_an_escape_is_read_as_before():
    rng = random.Random(7)
    pieces = [v for vs in VALUES.values() for v in vs] + ["%", "% ", "n", "u", "@", ".", " ", "-", "+91", "9", "robot", "bot ",
                                                          "\n", "\t", '"', ",", "é", "100%", "note", "=", "1234 "]
    for _ in range(3000):
        text = _random_text(rng, pieces)
        if not _READ_TWICE.search(text):
            assert find_all(text) == before(text), text


# ---- JSON text stays JSON text -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("kind", sorted(VALUES))
def test_masked_json_text_can_still_be_read(kind):
    for value in VALUES[kind]:
        for glue in ("\n", "\t", "\r\n", '"', "\\", "/", "\x1b", "é", "\b", "\f"):
            obj = {"note": f"Customer{glue}{value}{glue}{value}", "n": [f"{glue}{value}"]}
            for ascii_ in (True, False):
                back = json.loads(masked(json.dumps(obj, ensure_ascii=ascii_), "tokenize"))         # not broken
                assert value not in back["note"] and value not in back["n"][0]
                assert back["note"].startswith("Customer" + glue + "[PII_") and back["n"][0].startswith(glue + "[PII_")


def test_the_same_token_after_an_escape_as_alone():
    vault = Vault(b"k" * 32)
    alone = scrub_text(EMAIL, vault)[0]
    assert scrub_text("\\n" + EMAIL, vault)[0] == "\\n" + alone
    assert scrub_text(json.dumps({"t": "a\n" + EMAIL}), vault)[0] == json.dumps({"t": "a\n" + alone})
    assert scrub_text("q=%20" + PAN, vault)[0] == "q=%20" + scrub_text(PAN, vault)[0]


def test_the_note_of_the_report():
    text = json.dumps({"note": f"Customer\n{PAN}\n{PHONE}\n{AADHAAR}\n{CARD}\n{GITHUB_TOKEN}"})
    out = masked(text)
    assert json.loads(out)["note"].split("\n") == [
        "Customer", "[REDACTED_PAN]", "[REDACTED_PHONE_IN]", "[REDACTED_AADHAAR]", "[REDACTED_CARD]", "[REDACTED_SECRET_GITHUB]"]


# ---- private keys in JSON text -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("sep", ["\\n", "\\r\\n"])
@pytest.mark.parametrize("tail", ["", '"', '", "next": "word and more words"', "...", '\\n"}', "\\n plain words follow"])
def test_a_private_key_with_escaped_line_ends_is_masked_as_before(sep, tail):
    key = PEM.replace("\n", sep)
    for cut in (0, 10, 40, 70, 90, 120, 145):
        text = '{"key": "' + key[:len(key) - cut] + tail
        now, old = find_all(text), before(text)
        assert old and [(f.kind, f.start) for f in now] == [(f.kind, f.start) for f in old], cut
        assert now[0].end >= old[0].end and lost(text) == []
        assert "words" not in now[0].value and "next" not in now[0].value


# ---- every way in ------------------------------------------------------------------------------------------------------
NOTE = json.dumps({"note": f"Customer\n{PAN}\n{PHONE}"})


def _clean(text):
    assert PAN not in text and PHONE not in text, text


def test_bytes_containers_and_objects():
    vault = Vault()
    for obj in (NOTE, NOTE.encode(), bytearray(NOTE.encode()), NOTE.encode("utf-16"), {"a": [NOTE]}, (NOTE,), {NOTE: 1},
                [{"x": {"y": NOTE}}]):
        new, counts = scrub_obj(obj, vault)
        if isinstance(new, (bytes, bytearray)):
            new = new.decode("utf-16" if new[:1] in (b"\xff", b"\xfe") else "utf-8")
        _clean(str(new))
        assert counts["PAN"] == 1 and counts["PHONE_IN"] == 1


def test_a_tool_result_and_an_exception():
    @guard(purpose="t")
    def ok():
        return NOTE

    @guard(purpose="t")
    def fails():
        raise ValueError(NOTE)

    _clean(ok())
    with pytest.raises(sangop.SangopToolError) as e:
        fails()
    _clean(str(e.value))

    @guard(purpose="t")
    def stops():
        raise KeyboardInterrupt(NOTE, [NOTE])

    with pytest.raises(KeyboardInterrupt) as e2:
        stops()
    _clean(repr(e2.value.args))


def test_a_sql_literal_and_the_ledger_text(tmp_path):
    path = tmp_path / "led.db"
    sangop.configure(ledger_path=str(path))

    @guard(purpose="t", sql_param="q")
    def run(q):
        return []

    run(f"SELECT id FROM t WHERE note = 'x\\n{PAN}' AND url = 'q%3D{PHONE}' LIMIT 1")
    rows = sangop.get_ledger().tail(5)
    assert any("REDACTED_PAN" in json.dumps(r) and "REDACTED_PHONE_IN" in json.dumps(r) for r in rows)
    _clean(json.dumps(rows))


def test_scan_finds_it(tmp_path, capsys):
    (tmp_path / "dump.json").write_text(NOTE + f"\nhttps://api.telegram.org/bot{TELEGRAM}/getMe\n", encoding="utf-8")
    assert main(["scan", str(tmp_path), "--json"]) == 1
    kinds = sorted(f["kind"] for f in json.loads(capsys.readouterr().out)["findings"])
    assert kinds == ["PAN", "PHONE_IN", "SECRET_TELEGRAM_BOT"]


def test_wrap_masks_json_text_in_a_tool_result():
    proxy = Proxy("enforce")
    proxy.note_client_line(b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t"}}\n')
    line = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": NOTE}]}}).encode() + b"\n"
    out = proxy.server_line(line).decode()
    _clean(out)
    assert json.loads(json.loads(out)["result"]["content"][0]["text"])["note"].startswith("Customer\n[PII_PAN_")
    assert wrap_cli                                              # the command line is tested in test_proxy.py


def test_the_rules_of_a_plugin_get_it_too():
    rule = Detector("EMPLOYEE", "pii", re.compile(r"(?<![A-Za-z0-9])EMP-[0-9]{5}(?![0-9])"))

    def register(api):
        api.set_detectors((rule,), name="t")

    _load_for_tests([("t", register)])
    assert [(f.kind, f.value) for f in find_all("a\\nEMP-12345\\tEMP-54321%20EMP-11111")] == [
        ("EMPLOYEE", "EMP-12345"), ("EMPLOYEE", "EMP-54321"), ("EMPLOYEE", "EMP-11111")]


def test_no_warning_and_no_change_in_shadow_mode():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        text, counts = scrub_text(NOTE, Vault(), "shadow")
    assert text == NOTE and counts == {"PAN": 1, "PHONE_IN": 1}


# ---- time --------------------------------------------------------------------------------------------------------------
MB = 1_000_000
BAD_TEXTS = {
    "every second character a backslash": lambda n: "a\\" * (n // 2),
    "only backslashes": lambda n: "\\" * n,
    "new lines": lambda n: "\\n" * (n // 2),
    "backslashes then n": lambda n: ("\\" * 999 + "n") * (n // 1000),
    "half escapes": lambda n: "\\u12" * (n // 4),
    "percent signs": lambda n: "%" * n,
    "percent escapes": lambda n: "%3D" * (n // 3),
    "percent escapes of every kind": lambda n: "".join(f"x%{i % 256:02X}" for i in range(n // 4)),
    "unicode escapes": lambda n: "\\u0041" * (n // 6),
    "hex escapes": lambda n: "\\x41" * (n // 4),
    "bot": lambda n: "bot" * (n // 3),
    "bot with digits": lambda n: "/bot123456789:AA" * (n // 16),
    "one long local part": lambda n: "%20" * (n // 3) + "a@example.com",
    "one local part with letters": lambda n: "a%20" * (n // 4) + "a@example.com",
    "open private keys": lambda n: ("\\n-----BEGIN " + "PRIVATE KEY-----") * (n // 29),
    "e-mails after new lines": lambda n: "\\nasha@example.com" * (n // 18),
    "an address after many backslashes": lambda n: "\\" * n + "nasha@example.com",
    "PANs": lambda n: f" {PAN}" * (n // 11),
    "PANs and new lines": lambda n: (f" {PAN}" * 9 + "\\n") * (n // 101),
}


@pytest.mark.parametrize("name", sorted(BAD_TEXTS))
def test_one_megabyte_takes_linear_time(name):
    """Four times the text takes about four times as long (a quadratic step would take sixteen times), and reading the
    escapes costs less than 2.5 times the text as it is."""
    text, quarter = BAD_TEXTS[name](MB), BAD_TEXTS[name](MB // 4)

    def measure():
        whole, part, plain = timing.cpu(find_all, text), timing.cpu(find_all, quarter, 4), timing.cpu(before, text)
        fits = whole < 8 * part + timing.ROOM and whole < 2.5 * plain + timing.ROOM
        return "" if fits else f"{whole:.3f} s; a fourth of the text {part:.3f} s, without reading the escapes {plain:.3f} s"

    slow = timing.too_slow(measure)
    assert not slow, slow


def _takes(seconds):
    """A function that uses ``seconds(share)`` of CPU time, where ``share`` is 1 for the whole text and 0.25 for a fourth."""
    def fn(text):
        end = time.process_time() + seconds(len(text) / MB)
        while time.process_time() < end:
            pass
    return fn


def test_the_limit_still_catches_a_quadratic_step():
    """Measuring up to three times does not hide it: a function made to be slow is too slow each time."""
    text, quarter, tries = "x" * MB, "x" * (MB // 4), []

    def measure(fn):
        tries.append(fn)
        return timing.not_linear(fn, text, quarter, rounds=1)

    quadratic = _takes(lambda share: 1.5 * share ** 2)
    slow = timing.too_slow(lambda: measure(quadratic))
    assert slow.count("a fourth of the text") == len(tries) == timing.TRIES == 3
    assert timing.too_slow(lambda: measure(_takes(lambda share: 0.4 * share))) == "" and len(tries) == 4


def test_one_slow_measurement_is_made_again():
    said = ["too slow", "too slow", "", "not reached"]
    assert timing.too_slow(lambda: said.pop(0)) == "" and said == ["not reached"]
    assert timing.too_slow(lambda: "too slow") == "too slow; too slow; too slow"


@pytest.mark.parametrize("escape", ["%3D", "\\u0041", "\\x41"])
def test_blanking_one_kind_of_escape_is_cheap(escape):
    """The clock of the test above is too coarse for these: a pattern that stops at every escape took 0.1 s per MB,
    four times as long as reading the text itself."""
    def shortest(fn):
        times = []
        for _ in range(7):
            t = time.perf_counter()
            fn()
            times.append(time.perf_counter() - t)
        return min(times)

    text = escape * (MB // len(escape))
    assert detectors._without_escapes(text) == "\n" * len(text)
    assert shortest(lambda: detectors._without_escapes(text)) < 4 * shortest(
        lambda: text.replace(escape, "\n" * len(escape))) + 0.01


def test_the_fast_way_of_blanking_gives_the_same_text():
    rnd = random.Random(71)
    bits = ["\\", "u", "x", "0041", "4", "1", "%", "%%", "2", "0", "%3D", "%3d", "\\u0041", "\\x41", "n", " ", "a", "%2", "%25"]
    for _ in range(5000):
        text = "".join(rnd.choices(bits, k=rnd.randint(1, 14)))
        for pattern, n in ((detectors._U_ESCAPE, 6), (detectors._X_ESCAPE, 4), (detectors._PERCENT_ESCAPE, 3)):
            assert detectors._blanked(text, pattern, "\n" * n) == pattern.sub("\n" * n, text)


def test_many_values_after_new_lines_cost_about_as_much_as_after_real_ones():
    count = 25_000
    escaped, real = f"\\n{PAN}" * count, f" \n{PAN}" * count
    assert len(find_all(escaped)) == len(find_all(real)) == count

    def measure():
        after_escape, after_new_line = timing.cpu(find_all, escaped), timing.cpu(find_all, real)
        fits = after_escape < 2.5 * after_new_line + timing.ROOM
        return "" if fits else f"{after_escape:.3f} s, after real new lines {after_new_line:.3f} s"

    slow = timing.too_slow(measure)
    assert not slow, slow
