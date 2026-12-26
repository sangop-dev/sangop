"""A card, Aadhaar or mobile number is masked in full when another number, a date or a time stands one space or hyphen
away from it, or a "+" (a space in a form-encoded URL) in front of it. Synthetic values only, built at run time.
"""
import itertools
import random
import re

import pytest
import timing
from synthetic import aadhaar, card, cut, first, hidden, ifsc, luhn_by_chance, mobile, pan

from sangop import detectors, find_all
from sangop.detectors import luhn_valid, verhoeff_valid
from sangop.plugins import _load_for_tests


@pytest.fixture(autouse=True)
def core_rules():
    _load_for_tests([])
    yield
    _load_for_tests(None)


def one_reading(make, *texts):
    """The first value of ``make`` that gives, put into each of ``texts`` ("{}"), no card number by chance."""
    return first(make, lambda value: not any(luhn_by_chance(text.format(value)) for text in texts))


FOUR = "6175"                                                     # the neighbour "4 digits"
A = one_reading(lambda n: aadhaar(n, start="23"), FOUR + " {}", "{} " + FOUR)
A_4 = cut(A, (4, 4, 4))
MOBILE = mobile(start="91")                                       # looks as if it had its prefix already
MOBILE_5 = cut(MOBILE, (5, 5))
MOBILE_2, AADHAAR_2 = mobile(start="98"), aadhaar(start="56")
CARDS = {13: (card(size=13), (4, 4, 4, 1)), 15: (card(size=15, start="37"), (4, 6, 5)),
         16: (card(), (4, 4, 4, 4)), 19: (card(size=19, start="62"), (4, 4, 4, 4, 3))}
CARD_2 = card(start="55")
VALUES = {
    **{f"card {n} {name}": d if sep is None else cut(d, sizes, sep)
       for n, (d, sizes) in CARDS.items() for name, sep in (("solid", None), ("space", " "), ("hyphen", "-"))},
    "aadhaar solid": A, "aadhaar space": A_4, "aadhaar hyphen": cut(A, (4, 4, 4), "-"),
    **{f"mobile {name}{prefix and ' after ' + prefix}": prefix + number
       for name, number in (("solid", MOBILE), ("space", MOBILE_5), ("hyphen", cut(MOBILE, (5, 5), "-")))
       for prefix in ("", "+91", "+91 ", "+91-", "91", "91 ", "91-", "0")},
}
NEIGHBOURS = {
    "date Y-M-D": "2026-12-24", "date D-M-Y": "24-12-2026", "date D/M/Y": "24/12/2026", "date D.M.Y": "24.12.2026",
    "date YMD": "20261224", "date D Mon Y": "24 Dec 2026", "date D M Y": "24 12 2026", "date Y/M/D": "2026/12/24",
    "time": "10:30", "time with seconds": "10:30:59",
    **{f"{n} digits": "61750943"[:n] for n in range(1, 9)},
    "PIN code": "492001", "IFSC": ifsc(), "PAN": pan(),
    "mobile": MOBILE_2, "mobile 5-5": cut(MOBILE_2, (5, 5)), "mobile +91": "+91 " + cut(MOBILE_2, (5, 5)),
    "Aadhaar": AADHAAR_2, "Aadhaar 4-4-4": cut(AADHAAR_2, (4, 4, 4)),
    "card": CARD_2, "card 4-4-4-4": cut(CARD_2, (4, 4, 4, 4), "-"),
    "amount": "1500.00", "amount with comma": "1,500", "amount in full": "15000",
}
JOINS = {"space": " ", "hyphen": "-"}

# Known limits (README): (value, neighbour, join, side). Four digits joined to an Aadhaar the way its own groups are
# joined make a 4-4-4-4 number, which is a reference number far more often than an Aadhaar.
KNOWN_LIMITS = {(f"aadhaar {join}", "4 digits", join, side) for join in JOINS for side in ("before", "after")}


def spans_of(text):
    return [(f.start, f.end) for f in find_all(text)]


def shown(text, start, end, spans=None):
    """The letters and digits of ``text[start:end]`` that are not masked."""
    spans = spans_of(text) if spans is None else spans
    return [i for i in range(start, end) if text[i].isalnum() and not any(a <= i < b for a, b in spans)]


# ---- the examples of the report --------------------------------------------------------------------------------------
@pytest.mark.parametrize("before,value", [
    ("2026-12-24 ", VALUES["card 16 space"]), ("10:30 ", VALUES["card 16 solid"]), ("Qty 3 ", VALUES["card 16 hyphen"]),
    (MOBILE + " ", A_4), (ifsc() + " ", A_4), ("24-12-2026 ", A),
    (VALUES["card 16 space"] + " ", A_4), ("78429 ", MOBILE_5), ("492001-", VALUES["mobile hyphen"]),
], ids=hidden)
def test_the_examples(before, value):
    text = before + value
    assert shown(text, len(before), len(text)) == []


# ---- the table -------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", sorted(VALUES))
def test_every_value_next_to_every_neighbour(name):
    value, wrong = VALUES[name], []
    sides = {"before": lambda n, j: (n + j, ""), "after": lambda n, j: ("", j + n)}
    for (near, other), (join, sep), side in itertools.product(NEIGHBOURS.items(), JOINS.items(), sides):
        left, right = sides[side](other, sep)
        for start, end in (("", ""), ("ref ", " ok")):
            text = start + left + value + right + end
            at = len(start + left)
            masked = not shown(text, at, at + len(value))
            if masked == ((name, near, join, side) in KNOWN_LIMITS):
                wrong.append((hidden(text), "not masked" if not masked else "masked, but listed as a known limit"))
    assert not wrong, f"{len(wrong)}: {wrong[:6]}"


@pytest.mark.parametrize("name", sorted(VALUES))
def test_neighbours_on_both_sides(name):
    value, wrong = VALUES[name], []
    limits = {(near, join, side) for limit, near, join, side in KNOWN_LIMITS if limit == name}
    for (a, left), (b, right), (j1, s1), (j2, s2) in itertools.product(NEIGHBOURS.items(), NEIGHBOURS.items(), JOINS.items(), JOINS.items()):
        if (a, j1, "before") in limits or (b, j2, "after") in limits:
            continue
        text = left + s1 + value + s2 + right
        if shown(text, len(left + s1), len(left + s1 + value)):
            wrong.append(hidden(text))
    assert not wrong, f"{len(wrong)}: {wrong[:6]}"


def test_the_kind_and_the_place_are_exact_where_only_one_reading_fits():
    two = cut(MOBILE_2, (5, 5))
    a = one_reading(lambda n: cut(aadhaar(n, start="23"), (4, 4, 4)), MOBILE + " {}", "{0} {0} {0}")
    c = first(lambda n: cut(card(n), (4, 4, 4, 4)), lambda c: not luhn_by_chance("2026-12-24 " + c[:-5]) and not luhn_by_chance(c[5:] + " " + a))
    m = one_reading(lambda n: cut(mobile(n, start="91"), (5, 5)), "{} " + two, "492001 +91 {} 10:30")
    for text, expected in [
        (f"2026-12-24 {c}", [("CARD", c)]),
        (f"{MOBILE} {a}", [("PHONE_IN", MOBILE), ("AADHAAR", a)]),
        (f"{c} {a}", [("CARD", c), ("AADHAAR", a)]),
        (f"{a} {a} {a}", [("AADHAAR", a)] * 3),
        (f"{m} {two}", [("PHONE_IN", m), ("PHONE_IN", two)]),
        (f"492001 +91 {m} 10:30", [("PHONE_IN", f"+91 {m}")]),
    ]:
        found = [(f.kind, f.value) for f in find_all(text)]
        assert found == expected, hidden(text)


@pytest.mark.parametrize("text", ["{} 2026", "2026 {}", "{}-7788", "ref 1234 {} 5678"])
def test_an_aadhaar_that_is_part_of_a_longer_number_in_fours_is_not_reported(text):
    text = text.format(one_reading(lambda n: cut(aadhaar(n, start="23"), (4, 4, 4), "-" if "-" in text else " "), text))
    assert find_all(text) == []                                              # README, Known limits


@pytest.mark.parametrize("sizes,seps", [((4, 4, 4, 4), "-  "), ((8, 8), " "), ((6, 10), " ")])
def test_a_card_in_other_groups_next_to_a_number(sizes, seps):
    c = first(card, lambda c: c[6] < "6" and c[8] < "6")                    # no group looks like a mobile number
    grouped = "".join(g + s for g, s in zip(cut(c, sizes, "|").split("|"), [*seps, ""]))
    assert [f.kind for f in find_all(f"card {grouped}, 10:30")] == ["CARD"]
    assert find_all(f"10 {grouped}") == []                                   # README, Known limits


@pytest.mark.parametrize("start", ["81", "82"])
def test_a_card_next_to_a_number_starts_like_a_card(start):
    c = first(lambda n: cut(card(n, start=start), (4, 4, 4, 4)), lambda c: not luhn_by_chance("24 12 2026 " + c[:9]))
    assert [f.kind for f in find_all(f"card {c}, 10:30")] == ["CARD"]
    assert find_all(f"24 12 2026 {c}") == []                                 # README, Known limits


# ---- two values that share digits ---------------------------------------------------------------------------------------
def test_values_that_overlap_become_one_finding():
    three = "78429 " + one_reading(lambda n: cut(mobile(n, start="91"), (5, 5)), "78429 {}")
    (f,) = find_all(f"x {three} y")                                          # two mobile numbers fit: 1+2 and 2+3
    assert (f.kind, f.value) == ("PHONE_IN", three)
    address = cut(MOBILE_2, (5, 5)) + "@db.example.com"
    (f,) = find_all(address)
    assert (f.kind, f.value) == ("EMAIL", address)


def test_a_chance_card_never_leaves_half_of_a_value_open():
    """A card check digit fits one number in ten by chance, also over the end of one value and the start of the next."""
    chance = 0
    for n in range(4000):
        number, a = mobile(n), aadhaar(n)
        for text in (f"{number} {cut(a, (4, 4, 4), ' ')}", f"{cut(a, (4, 4, 4), '-')} {number}", f"{number[:5]} {number[5:]} {a}"):
            assert shown(text, 0, len(text)) == [], hidden(text)
            chance += luhn_valid(re.sub("[ -]", "", text)[:18])
    assert chance > 300


# ---- what was masked before is still masked ----------------------------------------------------------------------------
_OLD = [("CARD", 82, r"(?<![A-Za-z0-9])(?:[0-9][ \-]?){12,18}[0-9](?![A-Za-z0-9])", detectors._card_ok),
        ("AADHAAR", 80, r"(?<![A-Za-z0-9+])(?<![0-9]{4}[ \-])[0-9]{4}[ \-]?[0-9]{4}[ \-]?[0-9]{4}(?![A-Za-z0-9])"
                        r"(?![ \-][0-9]{4}(?![0-9]))", detectors._aadhaar_ok),
        ("PHONE_IN", 50, r"(?<![A-Za-z0-9+])(?:\+91[ \-]?|91[ \-]?|0)?[0-9]{5}[ \-]?[0-9]{5}(?![A-Za-z0-9])", detectors._phone_ok)]
_OLD = [(kind, priority, re.compile(pattern), ok) for kind, priority, pattern, ok in _OLD]


def old_spans(text):
    """What the rules of 2026.12.1 masked for these three kinds."""
    found = [(-priority, m.start() - m.end(), m.start(), m.end()) for _, priority, pattern, ok in _OLD
             for m in pattern.finditer(text) if ok(m.group())]
    taken = []
    for _, _, start, end in sorted(found):
        if all(end <= a or b <= start for a, b in taken):
            taken.append((start, end))
    return sorted(taken)


def random_line(rng):
    pieces = list(VALUES.values()) + list(NEIGHBOURS.values()) + ["+", "x", "INV", "₹", "@okaxis", "@example.com", ".", ",", "a7"]
    return "".join(rng.choice(pieces + ["".join(rng.choices("0123456789", k=rng.randint(1, 20)))] * 30)
                   + rng.choice(["  ", " ", " ", " ", "-", "-", "", ", ", "\n"]) for _ in range(rng.randint(1, 7)))


def test_every_digit_masked_before_is_still_masked():
    rng, n = random.Random(1), 0
    for _ in range(20000):
        text = random_line(rng)
        spans = spans_of(text)
        for start, end in old_spans(text):
            n += 1
            assert shown(text, start, end, spans) == [], hidden(text)
        assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    assert n > 10000


# ---- lines without personal data ----------------------------------------------------------------------------------------
def clean_pieces(rng):
    d = lambda n: str(rng.randint(1, 9)) + "".join(rng.choices("0123456789", k=n - 1))  # noqa: E731
    day, month, year = f"{rng.randint(1, 28):02d}", f"{rng.randint(1, 12):02d}", str(rng.randint(2018, 2027))
    clock = f"{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}"
    return [f"{year}-{month}-{day} {clock}", f"{day}-{month}-{year} {d(4)}", f"{day}/{month}/{year} {d(rng.randint(1, 9))}",
            f"{year}{month}{day}{clock.replace(':', '')}", d(10), d(13), f"{d(8)}-{d(4)}", d(6), f"{d(5)}.{d(2)}",
            f"{rng.randint(1, 20)}.{rng.randint(0, 30)}.{rng.randint(0, 9999)}", ".".join(str(rng.randint(0, 255)) for _ in range(4)),
            rng.choice(" -").join(d(4) for _ in range(5)), str(rng.randint(1, 500)), d(rng.randint(1, 8)), f"{d(3)}-{d(7)}"]


def clean_line(rng, word):
    """One to four numbers that are no personal data; ``word``: how often a word stands in front of one."""
    return " ".join((rng.choice(["ref ", "order ", "at ", "paid ", "qty ", "from "]) if rng.random() < word else "") + rng.choice(clean_pieces(rng))
                    for _ in range(rng.randint(1, 4)))


@pytest.mark.parametrize("word,limit,lines", [(0.8, 1.06, 12000), (0, 1.08, 12000)])
def test_lines_without_personal_data_are_flagged_about_as_often_as_before(word, limit, lines):
    """In lines like those of a log, 4.4% more findings, measured on 170,000 lines (the sample here is small, so 6% is allowed).
    When nothing but numbers stand next to each other, 5.9%: of a reference number in five groups of four, the last four
    groups are now tried as a card as well as the first four."""
    rng, now, before = random.Random(2027), 0, 0
    for _ in range(lines):
        text = clean_line(rng, word)
        now += len(find_all(text))
        before += len(old_spans(text))
    print(f"clean lines, a word in front of {word:.0%}: findings before {before}, now {now}, {now / before - 1:+.1%}")
    assert before > 1500 and now <= limit * before


# ---- the plus sign ------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("left", ["q=aadhaar+", "msg=call+on+", "q=+", "text=2+", "a=x%20+", "id=7&q=a+b+", "%2C+"])
@pytest.mark.parametrize("name", ["aadhaar solid", "aadhaar hyphen", "mobile solid", "mobile hyphen", "mobile solid after 91",
                                  "mobile solid after 0", "card 16 solid", "card 16 hyphen"])
def test_a_plus_sign_is_a_space_in_a_form(left, name):
    value = VALUES[name]
    for right in ("", "&x=1", "+now", " ", '"'):
        text = left + value + right
        assert shown(text, len(left), len(left + value)) == [], hidden(text)
        assert [f.value.lstrip("+") for f in find_all(text)] == [value]      # "+91..." belongs to the number


def mobile_that_is_an_aadhaar():
    return "91" + first(mobile, lambda number: verhoeff_valid("91" + number))


@pytest.mark.parametrize("left", ["", " ", "phone=", "call+", "q=a1", "tel:", "(", "to+on+", "%20", "x%3D"])
def test_a_plus_sign_in_front_of_91_is_part_of_a_mobile_number(left):
    n = mobile_that_is_an_aadhaar()
    for value in (f"+{n}", f"+91 {n[2:]}", f"+91-{n[2:7]}-{n[7:]}"):
        assert [(f.kind, f.value) for f in find_all(left + value)] == [("PHONE_IN", value)], hidden(left + value)


def test_an_aadhaar_that_starts_with_91_after_a_plus_sign():
    a = aadhaar(start="912")
    assert [(f.kind, f.value) for f in find_all(f"q=id+{a}")] == [("AADHAAR", a)]


def test_a_plus_sign_after_anything_else_is_not_a_space():
    for text in (f"+{A}", f" +{A}", f"(+{A}", f"++{A}", f"+{MOBILE}", f"tel:+{MOBILE}"):
        assert find_all(text) == [], hidden(text)


def test_a_plus_sign_that_is_not_read_as_a_space():
    for text in (cut(MOBILE_2, (5, 5), "+"), "id=" + cut(A, (4, 4, 4), "+"), "q=" + cut(CARDS[16][0], (4, 4, 4, 4), "+"), f"msg=hi.+{MOBILE}"):
        assert find_all(text) == [], hidden(text)                                    # README, Known limits


def test_an_address_with_a_plus_sign_is_masked_in_full():
    for text in (f"asha+{MOBILE}@example.com", "asha+2341x@example.com", "a+b+c@example.com"):
        assert [(f.kind, f.value) for f in find_all(text)] == [("EMAIL", text)]


def test_text_without_a_plus_sign_is_read_once(monkeypatch):
    calls = []
    real = detectors._scan
    monkeypatch.setattr(detectors, "_scan", lambda *a, **k: calls.append(1) or real(*a, **k))
    find_all(f"call {MOBILE}, id {A}")
    find_all(f"C++ and a + b, 1 + 2, a+b, +91 {MOBILE_5}")
    assert len(calls) == 2


# ---- the values after an escape -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("left", ["\\n", "\\t", "\\u0022", "%0A", "%3D", "a%20"])
def test_the_same_after_an_escape(left):
    for before in ("2026-12-24 ", "10:30 ", "Qty 3 ", MOBILE + " ", "24-12-2026-"):
        for name in ("card 16 space", "card 15 hyphen", "aadhaar space", "aadhaar solid", "mobile space"):
            text = f"note{left}{before}{VALUES[name]}\\nend"
            at = len("note" + left + before)
            assert shown(text, at, at + len(VALUES[name])) == [], hidden(text)


# ---- a value glued to a percent sign ----------------------------------------------------------------------------------
@pytest.mark.parametrize("value", [aadhaar(start=s) for s in ("23", "41", "56", "98")] + [MOBILE, CARDS[16][0], CARDS[15][0]],
                         ids=hidden)
def test_a_value_after_a_percent_sign_is_masked_in_full(value):
    for text in (f"Customer%{value}", f"50%{value} x", f"\\n5%{value}"):
        at = text.index(value)
        assert shown(text, at, at + len(value)) == [], hidden(text)


# ---- time --------------------------------------------------------------------------------------------------------------
def groups(sizes, seps):
    def make(n):
        rng, out, size = random.Random(3), [], 0
        while size < n:
            k = rng.choice(sizes)
            out.append("".join(rng.choices("0123456789", k=k)) + rng.choice(seps))
            size += k + 1
        return "".join(out)
    return make


LONG_TEXTS = {
    "groups of four": groups([4], " "), "groups of four, hyphens": groups([4], "-"), "groups of five": groups([5], " "),
    "groups of every size": groups(range(1, 20), " "), "short groups": groups(range(1, 7), " -"), "groups of one and four": groups([1, 1, 4], " "),
    "groups of twelve": groups([12], " "), "groups of sixteen": groups([16], " "), "one run": lambda n: "4" * n,
    "mobiles": lambda n: f"{cut(MOBILE_2, (5, 5))} " * (n // 12), "groups that all start a mobile": lambda n: "98765 " * (n // 6),
    "three groups each": lambda n: f"78429 {MOBILE_5} x " * (n // 20), "Aadhaar in groups": lambda n: f"{A_4} " * (n // 15),
    "cards in groups": lambda n: f"{VALUES['card 16 space']} " * (n // 20), "form": lambda n: f"a=call+on+{MOBILE}&b=x+y+z&" * (n // 29),
    "plus signs": lambda n: "a+" * (n // 2), "words": lambda n: "the customer wants a call 24 of 7 " * (n // 34),
}


@pytest.mark.parametrize("name", sorted(LONG_TEXTS))
def test_long_texts_take_linear_time(name):
    """Four times the text takes about four times as long; a quadratic step would take sixteen times."""
    text, quarter = LONG_TEXTS[name](400_000), LONG_TEXTS[name](100_000)
    slow = timing.too_slow(lambda: timing.not_linear(find_all, text, quarter, rounds=1))
    assert not slow, slow


def test_the_checksums_are_the_same_as_the_plain_ones():
    rng = random.Random(4)
    for _ in range(20000):
        n = rng.choice([12, 12, 13, 14, 15, 16, 17, 18, 19])
        d = "".join(rng.choices("0123456789", k=n))
        plain = sum(sum(divmod(int(c) * (1 + i % 2), 10)) for i, c in enumerate(reversed(d))) % 10 == 0
        assert luhn_valid(d) == plain
        if n == 12:
            assert detectors._aadhaar_ok(d) == (d[0] not in "01" and verhoeff_valid(d))
