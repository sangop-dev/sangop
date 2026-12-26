"""Deterministic detectors for Indian + global PII and secrets (open core).

Design rules (see README, Known limits):
- Pure Python, no network, no ML model in the hot path.
- Structured identifiers are validated with checksums where one exists
  (Aadhaar -> Verhoeff, GSTIN -> base-36 check char, cards -> Luhn) to keep
  false positives low.
- Detectors never store or print raw values; callers decide what to do.

The open core ships a basic rule set: ASCII digits (0-9) only, and the common written forms of each identifier.
An installed rules plugin (entry-point group ``sangop.plugins``, see ``sangop.plugins``) may replace the active rule
set; ``rules_info()`` and ``sangop.selftest()`` report which set is active.
"""

from __future__ import annotations

import re
import sys
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from operator import itemgetter
from typing import Callable, Iterable, List, Optional, Tuple, Union

# --------------------------------------------------------------------------
# Checksum helpers
# --------------------------------------------------------------------------

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_valid(digits: str) -> bool:
    """True if the digit string passes the Verhoeff checksum."""
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(digits: str) -> str:
    """Return the Verhoeff check digit to append to ``digits``.

    Used only to build *synthetic* test values at runtime.
    """
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def _checksum_tables() -> tuple:
    """Speed: what four digits in a row add to a checksum, for the numbers that come in groups of four. ``low`` and ``high``:
    Verhoeff, the digits at places 0 to 3 and 4 to 7 from the right (8 to 11 are as 0 to 3); ``luhn``: the Luhn sum."""
    pairs = [(f"{a}{b}", a, b) for a in range(10) for b in range(10)]
    d, p = _VERHOEFF_D, _VERHOEFF_P
    at = [{s: d[p[2 * k][b]][p[2 * k + 1][a]] for s, a, b in pairs} for k in range(4)]
    low = {x + y: d[at[0][y]][at[1][x]] for x in at[0] for y in at[0]}
    high = {x + y: d[at[2][y]][at[3][x]] for x in at[0] for y in at[0]}
    two = {s: (2 * a - 9 if a > 4 else 2 * a) + b for s, a, b in pairs}
    return low, high, {x + y: two[x] + two[y] for x in two for y in two}


_VERHOEFF_LOW, _VERHOEFF_HIGH, _LUHN_FOUR = _checksum_tables()


def _verhoeff_fours(a: str, b: str, c: str) -> bool:
    """``verhoeff_valid(a + b + c)`` for three times four ASCII digits."""
    return _VERHOEFF_D[_VERHOEFF_D[_VERHOEFF_LOW[c]][_VERHOEFF_HIGH[b]]][_VERHOEFF_LOW[a]] == 0


_LUHN_DOUBLED = bytes.maketrans(b"0123456789", b"0246813579")


def luhn_valid(digits: str) -> bool:
    d = digits.encode("ascii")
    return (sum(d[-1::-2]) + sum(d[-2::-2].translate(_LUHN_DOUBLED)) - 48 * len(d)) % 10 == 0


_B36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_check_char(first14: str) -> str:
    total = 0
    for i, ch in enumerate(first14):
        product = _B36.index(ch) * (1 if i % 2 == 0 else 2)
        total += product // 36 + product % 36
    return _B36[(36 - total % 36) % 36]


def gstin_valid(value: str) -> bool:
    v = value.upper()
    return len(v) == 15 and gstin_check_char(v[:14]) == v[14]


# --------------------------------------------------------------------------
# Detector types
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Detector:
    kind: str                      # e.g. "AADHAAR", "PAN", "SECRET_GITHUB"
    category: str                  # "pii" or "secret"
    pattern: "re.Pattern[str]"
    validator: Optional[Callable[[str], bool]] = None
    priority: int = 50             # higher wins when matches overlap
    hint: Optional[str] = None     # cheap pre-check: substring that must be present
    needs_digit: bool = False      # cheap pre-check: text must contain a run of 4 digits
    # optional check that also sees the surrounding text: (text, start, end) -> bool
    ctx_validator: Optional[Callable[[str, int, int], bool]] = None


@dataclass(frozen=True)
class Finding:
    kind: str
    category: str
    start: int
    end: int
    value: str                     # raw value: callers must never log it

    def masked(self) -> str:
        return mask_value(self.value)


def _finding(kind: str, category: str, start: int, end: int, value: str) -> Finding:
    """``Finding(...)``, made faster: the generated ``__init__`` of a frozen dataclass takes several times as long."""
    f = object.__new__(Finding)
    f.__dict__.update(kind=kind, category=category, start=start, end=end, value=value)
    return f


def mask_value(value: str) -> str:
    """Human-safe preview: keep at most 2 leading and 2 trailing chars."""
    v = value.strip()
    if len(v) <= 6:
        return "*" * len(v)
    return f"{v[:2]}{'*' * (len(v) - 4)}{v[-2:]}"


# --------------------------------------------------------------------------
# Basic rules (open core): ASCII digits only
# --------------------------------------------------------------------------


_NOT_DIGITS = re.compile(r"[^0-9]+")


def _digits(s: str) -> str:
    """The ASCII digits 0-9 of ``s``, in order."""
    if s.isdigit() and s.isascii():
        return s                                             # speed: the usual cases
    d = s.replace(" ", "").replace("-", "")
    if d.isdigit() and d.isascii():
        return d
    return _NOT_DIGITS.sub("", s)


def _aadhaar_ok(s: str) -> bool:
    d = _digits(s)
    return len(d) == 12 and d[0] not in "01" and _verhoeff_fours(d[:4], d[4:8], d[8:])


def _card_ok(s: str) -> bool:
    d = _digits(s)
    if len(d) == 13 and d[:3] in ("978", "979"):
        return False            # ISBN-13 ("Bookland" prefix); no payment card has this form
    return 13 <= len(d) <= 19 and luhn_valid(d)


def _phone_ok(s: str) -> bool:
    """Indian mobile: 10 digits starting 6-9, optionally with +91 / 91 / 0 in front."""
    d = _digits(s)
    if len(d) == 12 and d.startswith("91"):
        d = d[2:]
    elif len(d) == 11 and d[0] == "0":
        d = d[1:]
    return len(d) == 10 and d[0] in "6789"


# UPI handles (the part after "@"). The first group is taken from the NPCI-sourced list of approved
# handles that a public broker page republishes (data as of 2022-10-03); the second group are other
# widely used handles added from general knowledge and NOT verified against an official list. The list
# is not exhaustive and changes over time: a handle that is not here is still caught when the text
# just before it says "UPI" or "VPA" (see _upi_ok). Handles are matched case-insensitively.
UPI_HANDLES = frozenset({
    # from the republished NPCI list
    "barodampay", "rbl", "idbi", "upi", "aubank", "axisbank", "bandhan", "dlb", "indus", "kbl",
    "federal", "sbi", "uco", "yesbank", "citi", "citigold", "dbs", "freecharge", "okhdfcbank",
    "okaxis", "oksbi", "okicici", "hsbc", "icici", "indianbank", "allbank", "kotak", "ikwik",
    "unionbankofindia", "uboi", "unionbank", "paytm", "ybl", "axl", "ibl", "sib",
    # extras, unverified
    "apl", "fbl", "ptsbi", "pthdfc", "ptyes", "ptaxis", "airtel", "postbank", "pnb", "cnrb", "boi",
})
# Words after "@" that are hostnames / package tags, never a payment handle, even next to "UPI".
NOT_A_HANDLE = frozenset({"localhost", "local", "internal", "example", "test", "staging", "prod",
                          "dev", "host", "latest", "next", "stable", "beta", "canary", "main"})
_UPI_WORD = re.compile(r"\b(?:upi|vpa)\b", re.I | re.A)


def _upi_ok(text: str, start: int, end: int) -> bool:
    handle = text[start:end].rpartition("@")[2].lower()
    if handle in UPI_HANDLES:
        return True
    if handle in NOT_A_HANDLE:
        return False
    return _UPI_WORD.search(text, max(0, start - 40), start) is not None


# PEM private key blocks. A complete block: the body never contains "-----", so each header scans at most up to the
# next "-----" (linear time, also for many headers without END). A truncated block (no END line): the header plus
# the lines that look like key material - base64 runs of 16+ characters, or the legacy "Proc-Type:" / "DEK-Info:" /
# "Comment:" lines - separated by whitespace or escaped newlines (JSON text), plus a last short piece when the text
# ends (or a quote, bracket or "..." follows) right after it. Ordinary words after a header are never key lines.
_PEM_HEAD = r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
_PEM_SEP = r"(?:[ \t\r\n]|\\[rn])+"
_PEM_LINE = r"(?:[A-Za-z0-9+/=]{16,}|(?:Proc-Type|DEK-Info|Comment):[^\r\n\\]*)"
_PEM_KEY = re.compile(
    _PEM_HEAD + r"(?:"
    r"(?:[^-]|-(?!----))+-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
    r"|" + _PEM_SEP + _PEM_LINE + r"(?:" + _PEM_SEP + _PEM_LINE + r")*"
    r"(?:(?:" + _PEM_SEP + r")?[A-Za-z0-9+/=]{1,15}(?=\s*(?:\Z|[\"'\]}\\]|\.\.\.|\u2026)))?"
    r")"
)

# E-mail addresses. A regex with unbounded runs is quadratic on long dotted text without a valid address,
# and a bounded one (2026.11.2 first build) fails open: a local part over 64 characters or more than 10 labels was not
# masked, or only partly. This scanner finds the same spans as the regex in ``_EmailScanner.pattern`` in linear time:
# for each "@" it takes the run of local-part characters on its left and the run of domain characters on its right.
# Neither run contains "@", so the runs of different "@" never overlap and no character is scanned twice.
_EMAIL_LOCAL_RUN = re.compile(r"[A-Za-z0-9._%+\-]*")
_EMAIL_DOMAIN_RUN = re.compile(r"[A-Za-z0-9.\-]*")
_EMAIL_TLD_HEAD = re.compile(r"[A-Za-z]{2,}")
_ASCII_ALNUM = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")


def _email_domain_end(text: str, start: int, stop: int) -> int:
    """End of the longest ``label(.label)*.TLD`` at ``text[start:stop]`` (a run of domain characters), where the TLD
    is 2+ ASCII letters not followed by a letter or digit; 0 if there is none.

    The labels count up to the first empty one (".." or a final "."); of those after the first label, the last one
    that ends in a TLD gives the end. It is found from the right (``rfind``), so the usual address costs one regex
    call; every character is still looked at a bounded number of times (linear)."""
    if stop <= start or text[start] == ".":
        return 0                                     # no first label
    cut = text.find("..", start, stop)
    end = cut if cut >= 0 else stop
    if text[end - 1] == ".":
        end -= 1                                     # a final "." is an empty last label
    j = end
    while True:
        dot = text.rfind(".", start, j)
        if dot < 0:
            return 0                                 # only the first label is left: no TLD
        head = _EMAIL_TLD_HEAD.match(text, dot + 1, j)
        if head is not None:
            h = head.end()
            if h == j:
                return j
            if text[h] == "-":
                return h
        j = dot


class _SpanMatch:
    """The parts of ``re.Match`` that a caller of ``finditer`` uses."""
    __slots__ = ("_text", "_start", "_end")

    def __init__(self, text: str, start: int, end: int) -> None:
        self._text, self._start, self._end = text, start, end

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end

    def span(self) -> Tuple[int, int]:
        return self._start, self._end

    def group(self, index: int = 0) -> str:
        if index != 0:
            raise IndexError("no such group")
        return self._text[self._start:self._end]


class _Scanner:
    """Stands in for a compiled pattern (``finditer`` / ``search``); a subclass gives the ``spans``."""
    pattern = ""
    flags = 0

    def spans(self, text: str) -> List[Tuple[int, int]]:
        raise NotImplementedError

    def finditer(self, text: str) -> Iterable[_SpanMatch]:
        for s, e in self.spans(text):
            yield _SpanMatch(text, s, e)

    def search(self, text: str) -> Optional[_SpanMatch]:
        return next(iter(self.finditer(text)), None)


class _EmailScanner(_Scanner):
    """Stands in for a compiled pattern in the EMAIL detector (``finditer`` / ``search``). ``pattern`` is the regex
    whose matches it reproduces; it is a description only - compiled with ``re`` it is quadratic on long dotted text."""
    pattern = (r"(?<![A-Za-z0-9])[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}"
               r"(?![A-Za-z0-9])")

    def spans(self, text: str) -> List[Tuple[int, int]]:
        """``(start, end)`` of every address, left to right (what ``finditer`` yields, without match objects)."""
        at = text.find("@")
        if at < 0:
            return []
        out: List[Tuple[int, int]] = []
        n = len(text)
        rev = None
        prev_end = 0
        local_run = _EMAIL_LOCAL_RUN.match
        domain_run = _EMAIL_DOMAIN_RUN.match
        while at >= 0:
            end = _email_domain_end(text, at + 1, domain_run(text, at + 1).end())
            if end:
                # local-part run on the left: read on the reversed text, where text[at - 1] is rev[n - at]
                if rev is None:
                    rev = text[::-1]
                left = at - (local_run(rev, n - at).end() - (n - at))
                # the address starts at the first place in the run (and after the previous address) not preceded by
                # a letter or digit; normally that is the start of the run
                if left >= prev_end:
                    s = left      # text[left - 1] is not a local-part character, so not a letter or digit
                else:
                    s = prev_end
                    while s < at and s > 0 and text[s - 1] in _ASCII_ALNUM:
                        s += 1
                if s < at:
                    out.append((s, end))
                    prev_end = end
            at = text.find("@", at + 1)
        return out


class _JwtScanner(_Scanner):
    """Stands in for a compiled pattern in the SECRET_JWT detector. ``pattern`` is the regex whose matches it gives; compiled
    with ``re`` it is quadratic on "-eyJaaaaaaaa-eyJaaaaaaaa...", because the first part is read to its end again from
    every "eyJ" in it. All of these end at the same place, so one look at what follows is enough."""
    pattern = r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"
    _first = re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_\-]{8,}")
    _rest = re.compile(r"\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")

    def spans(self, text: str) -> List[Tuple[int, int]]:
        out: List[Tuple[int, int]] = []
        last = 0
        for m in self._first.finditer(text):
            if m.start() < last:
                continue                             # inside the token before
            rest = self._rest.match(text, m.end())
            if rest is not None:
                last = rest.end()
                out.append((m.start(), last))
        return out


_NB = r"(?<![A-Za-z0-9])"   # left boundary
_NA = r"(?![A-Za-z0-9])"    # right boundary
_G = r"[ \-]"               # one space or one hyphen between digit groups

# Card, Aadhaar and mobile numbers. Other numbers, dates and times often stand one space or hyphen away, so where one
# number ends and the next begins cannot be seen from the digits alone. These scanners therefore try a value at the start
# of every group of digits, not only after the previous match, and give every reading that fits. ``_scan`` keeps the
# findings apart where it can and joins them where they share digits, so that no digit of a value stays visible.


# The first two digits that card networks use, by the length of the number. Next to other numbers a check digit that fits by
# chance is common, so a card found there must also start like one: a time such as 20261224103059 does not.
_VISA = [f"4{i}" for i in range(10)]
_LONG_CARDS = ["50", "56", "57", "58", "60", *(f"6{i}" for i in range(2, 10))]
_CARD_STARTS = {
    13: frozenset(_VISA), 14: frozenset(["30", "36", "38", "39"]), 15: frozenset(["34", "37"]),
    16: frozenset([*(f"2{i}" for i in range(2, 8)), "35", *_VISA, *(f"5{i}" for i in range(9)), *_LONG_CARDS]),
    17: frozenset(_LONG_CARDS), 18: frozenset(_LONG_CARDS), 19: frozenset(_VISA + _LONG_CARDS)}


class _CardScanner(_Scanner):
    """13 to 19 digits with a valid check digit (Luhn).

    ``written``: the way cards are printed, from any group of digits on: one group, 4-4-4-(1 to 4), 4-4-4-4-(1 to 3), 4-6-5 or
    4-6-4, with the same separator throughout, that starts like a card (see ``_CARD_STARTS``). ``loose``: 13 to 19 digits in
    groups of any size, read from left to right (the pattern below, as before 2027.1.0). A loose match may be made
    of parts of two other numbers, so it comes last."""
    pattern = r"(?<![A-Za-z0-9])(?:[0-9]" + _G + r"?){12,18}[0-9](?![A-Za-z0-9])"
    _loose = re.compile(pattern)
    _written = re.compile(
        r"(?<![A-Za-z0-9])(?=((?:[3-6][0-9]|2[2-7])[0-9]{2}(?:[0-9]{9,15}|([ \-])(?:[0-9]{4}\2[0-9]{4}\2[0-9]{1,4}|[0-9]{6}\2[0-9]{4,5}))"
        + _NA + r")(\2[0-9]{1,3}" + _NA + r")?)")

    def read(self, text: str, shared: dict) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]]]:
        """``(written, loose)``, each from left to right. ``shared``: kept for one text, so that it is read once."""
        if "cards" not in shared:
            shared["cards"] = self._read(text)
        return shared["cards"]

    def _read(self, text: str) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]]]:
        some = False
        loose = []
        for m in self._loose.finditer(text):
            some = True
            if _card_ok(m.group()):
                loose.append(m.span())
        if not some:
            return [], []                                    # speed: every card has a loose match in its digits
        written = []
        for m in self._written.finditer(text):
            start, end = m.span(1)
            if m.end(3) < 0 and m.end(2) > 0 and end - start == 19:
                s = m.group(1)                               # speed: 4-4-4-4
                if s[:2] in _CARD_STARTS[16] and (_LUHN_FOUR[s[:4]] + _LUHN_FOUR[s[5:9]] + _LUHN_FOUR[s[10:14]]
                                                   + _LUHN_FOUR[s[15:]]) % 10 == 0:
                    written.append((start, end))
                continue
            if end - start == 19 and m.end(3) > 0:
                longer = _digits(text[start:m.end(3)])       # 4-4-4-4-(1 to 3)
                if longer[:2] in _CARD_STARTS[len(longer)] and luhn_valid(longer):
                    written.append((start, m.end(3)))
                    continue
            d = _digits(text[start:end])
            if d[:2] in _CARD_STARTS[len(d)] and luhn_valid(d):
                written.append((start, end))
        if written and loose:
            known = set(written)
            loose = [span for span in loose if span not in known]
        return written, loose

    def spans(self, text: str) -> List[Tuple[int, int]]:
        written, loose = self._read(text)
        return sorted(written + loose)


class _AadhaarScanner(_Scanner):
    """12 digits with a valid check digit (Verhoeff), in one group or as 4-4-4. It must not touch letters, digits or a
    leading "+" (+91... is a phone number).

    An Aadhaar in groups must not be a part of a longer number in groups of four (a reference number): it is left out when
    a group of exactly four digits is joined to it the way its own groups are joined, unless that group belongs to
    something else, namely a card, another Aadhaar, a date or a number with a point, comma, colon or slash in it. In groups
    of another size (8-4), or with a space and a hyphen, no group of four may stand next to it at all."""
    pattern = r"(?<![A-Za-z0-9+])[2-9][0-9]{3}" + _G + r"?[0-9]{4}" + _G + r"?[0-9]{4}(?![A-Za-z0-9])"
    _any = re.compile(r"(?<![A-Za-z0-9+])(?=([2-9][0-9]{3}" + _G + r"?[0-9]{4}" + _G + r"?[0-9]{4})(?![A-Za-z0-9]))")
    _four_before = re.compile(r"(?<![A-Za-z0-9])(?<![0-9][.,:/])[0-9]{4}[ \-]\Z")
    _four_after = re.compile(r"[ \-][0-9]{4}(?![A-Za-z0-9]|[.,:/][0-9])")
    _fours_before = re.compile(r"[0-9]{4}[ \-]\Z")
    _fours_after = re.compile(r"[ \-][0-9]{4}(?![0-9])")
    _date_before = re.compile(
        r"(?:(?<![0-9])[0-3]?[0-9]([ \-])[0-3]?[0-9]\1|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]{0,6}[ \-])"
        r"(?:19|20)[0-9]{2}[ \-]\Z")
    _date_after = re.compile(r"[ \-](?:19|20)[0-9]{2}([ \-])[01]?[0-9]\1[0-3]?[0-9](?![0-9])")
    _LOOK_BACK = 20                                          # longer than any date

    def spans(self, text: str) -> List[Tuple[int, int]]:
        return self.read(text, {})[0]

    def read(self, text: str, shared: dict) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]]]:
        fits = []
        for m in self._any.finditer(text):
            s = m.group(1)
            if _verhoeff_fours(s[:4], s[5:9], s[10:]) if len(s) == 14 else _aadhaar_ok(s):
                fits.append(m.span(1))
        out = []
        starts: Optional[frozenset] = None
        for start, end in fits:
            if end - start > 12:
                join = text[start + 4]
                if end - start == 13 or join not in " -" or text[start + 9] != join:
                    if not (self._fours_before.search(text[max(0, start - 5):start]) or self._fours_after.match(text, end)):
                        out.append((start, end))
                    continue
                before = text[start - 1:start] == join and self._four_before.search(
                    text[max(0, start - self._LOOK_BACK):start]) is not None
                after = text[end:end + 1] == join and self._four_after.match(text, end) is not None
                if before or after:
                    if starts is None:
                        starts, ends = frozenset(s for s, _ in fits), frozenset(e for _, e in fits)
                        written, loose = _CARDS.read(text, shared)
                        cards = _joined(sorted(written + loose))
                    if before and not (start - 1 in ends or _inside(start - 2, cards)
                                       or self._date_before.search(text[max(0, start - self._LOOK_BACK):start])):
                        continue
                    if after and not (end + 1 in starts or _inside(end + 1, cards) or self._date_after.match(text, end)):
                        continue
            out.append((start, end))
        return out, []


class _MobileScanner(_Scanner):
    """Indian mobile: 10 digits starting 6-9, in one group or as 5-5, optionally after +91, 91 or 0."""
    pattern = (r"(?<![A-Za-z0-9+])(?:\+91" + _G + r"?|91" + _G + r"?|0)?[6-9][0-9]{4}" + _G + r"?[0-9]{5}(?![A-Za-z0-9])")
    _any = re.compile(r"(?<![A-Za-z0-9+])(?=((?:\+91" + _G + r"?|91" + _G + r"?|0)?[6-9][0-9]{4}" + _G
                      + r"?[0-9]{5})(?![A-Za-z0-9]))")
    # in a form-encoded URL a space is a "+", so "+91" may stand right after a word
    _plus = re.compile(r"\+91" + _G + r"?[6-9][0-9]{4}" + _G + r"?[0-9]{5}(?![A-Za-z0-9])")

    def spans(self, text: str) -> List[Tuple[int, int]]:
        found = [m.span(1) for m in self._any.finditer(text)]
        if "+91" in text:
            found = sorted({*found, *(m.span() for m in self._plus.finditer(text))})
        if len(found) < 2:
            return found
        # speed: leave out what the span before and the span after cover together
        out = [found[0]]
        last = found[0][1]
        for i in range(1, len(found)):
            start, end = found[i]
            if start < last and (end <= last or (i + 1 < len(found) and found[i + 1][0] <= last + 1 and found[i + 1][1] >= end)):
                continue
            out.append(found[i])
            last = end
        return out


def _joined(spans: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """Sorted ``spans`` with those that overlap made one."""
    out: List[Tuple[int, int]] = []
    for start, end in spans:
        if out and start < out[-1][1]:
            out[-1] = (out[-1][0], max(end, out[-1][1]))
        else:
            out.append((start, end))
    return out


def _inside(at: int, spans: List[Tuple[int, int]]) -> bool:
    """Whether the position is in one of ``spans`` (sorted, none overlaps another)."""
    i = bisect_right(spans, (at, sys.maxsize)) - 1
    return i >= 0 and at < spans[i][1]


_CARDS = _CardScanner()

BASIC_DETECTORS: Tuple[Detector, ...] = (
    # ---- secrets (highest priority: a leaked key is the worst case) ----
    # PEM private key: a complete BEGIN ... END block, or (N1-PEM, 5 Nov 2026) a block cut off before its END line
    # (tool output limited in length, pagination), masked from the header to the end of its key lines.
    Detector("SECRET_PRIVATE_KEY", "secret", _PEM_KEY, hint="PRIVATE KEY-----", priority=100),
    Detector("SECRET_ANTHROPIC", "secret",
             re.compile(_NB + r"sk-ant-[A-Za-z0-9_\-]{20,}"), hint="sk-ant-", priority=95),
    Detector("SECRET_OPENAI", "secret",
             re.compile(_NB + r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}"), hint="sk-", priority=90),
    Detector("SECRET_GITHUB", "secret",
             re.compile(_NB + r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})"), hint="g", priority=95),
    Detector("SECRET_AWS_ACCESS_KEY", "secret",
             re.compile(_NB + r"(?:AKIA|ASIA)[0-9A-Z]{16}" + _NA), hint="A", priority=95),
    Detector("SECRET_GOOGLE_API", "secret",
             re.compile(_NB + r"AIza[0-9A-Za-z_\-]{35}" + _NA), hint="AIza", priority=95),
    Detector("SECRET_SLACK", "secret",
             re.compile(_NB + r"xox[abprs]-[A-Za-z0-9\-]{10,}"), hint="xox", priority=95),
    Detector("SECRET_TELEGRAM_BOT", "secret",
             re.compile(_NB + r"[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}" + _NA), hint=":AA", priority=95),
    Detector("SECRET_JWT", "secret",
             _JwtScanner(),  # type: ignore[arg-type]
             hint="eyJ", priority=85),
    # ---- Indian identifiers ----
    Detector("AADHAAR", "pii", _AadhaarScanner(),  # type: ignore[arg-type]
             validator=_aadhaar_ok, needs_digit=True, priority=80),
    Detector("GSTIN", "pii",
             re.compile(_NB + r"[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]" + _NA),
             validator=gstin_valid, needs_digit=True, priority=78),
    Detector("PAN", "pii",
             re.compile(_NB + r"[A-Z]{3}[ABCFGHJLPT][A-Z][0-9]{4}[A-Z]" + _NA), needs_digit=True, priority=75),
    Detector("IFSC", "pii",
             re.compile(_NB + r"[A-Z]{4}0[A-Z0-9]{6}" + _NA), hint="0", priority=60),
    Detector("CARD", "pii", _CARDS,  # type: ignore[arg-type]
             validator=_card_ok, needs_digit=True, priority=82),
    Detector("EMAIL", "pii",
             # linear scanner, no length limits: a long local part or many labels is masked in full
             _EmailScanner(),  # type: ignore[arg-type]
             hint="@", priority=65),
    Detector("UPI", "pii",
             re.compile(_NB + r"[A-Za-z0-9.\-_]{2,256}@[A-Za-z]{2,64}(?!\.[A-Za-z0-9]|[A-Za-z0-9@])"),
             ctx_validator=_upi_ok, hint="@", priority=55),
    Detector("PHONE_IN", "pii", _MobileScanner(),  # type: ignore[arg-type]
             validator=_phone_ok, needs_digit=True, priority=50),
)
_BASIC_DIGIT_RUN = re.compile(r"[0-9]{4}")
_BASIC_IDS = frozenset(id(d) for d in BASIC_DETECTORS)
_NUMBERS = frozenset({"AADHAAR", "CARD", "PHONE_IN"})
_LOOSE_PRIORITY = 49            # just below a mobile number: a loose card only takes what no other number explains


# --------------------------------------------------------------------------
# Active rule set (basic unless a plugin installs another one; see sangop.plugins)
# --------------------------------------------------------------------------

DetectorSource = Union[Tuple[Detector, ...], Callable[[], Iterable[Detector]]]

_RULES: dict = {}


def _install(source: DetectorSource, name: str, version: str, digit_run: "re.Pattern[str]") -> None:
    """A callable source is read on every call; any other source (a list, for example) is copied into a tuple
    here, so a later change to that list has no effect (the plans built from it are cached)."""
    if not callable(source):
        source = tuple(source)
    _RULES.clear()
    _RULES.update(source=source, name=name, version=version, digit_run=digit_run)


def _install_basic() -> None:
    _install(BASIC_DETECTORS, "basic", "", _BASIC_DIGIT_RUN)


_install_basic()
_PLUGINS = None


def _ensure_plugins() -> None:
    global _PLUGINS
    if _PLUGINS is None:
        from . import plugins as _p
        _PLUGINS = _p
    _PLUGINS.ensure_loaded()


def _active() -> Tuple[Detector, ...]:
    src = _RULES["source"]
    return tuple(src()) if callable(src) else src


def rules_info() -> dict:
    """Which rule set is active: ``{"name": "basic" | <plugin rule-set name>, "version": ...}``."""
    _ensure_plugins()
    return {"name": _RULES["name"], "version": _RULES["version"]}


def known_kinds() -> frozenset:
    """Every kind the active rule set can report."""
    _ensure_plugins()
    return frozenset(d.kind for d in _active())


def __getattr__(name: str):
    # ``DEFAULT_KINDS`` is kept as a module attribute for compatibility; it follows the active rule set.
    if name == "DEFAULT_KINDS":
        return known_kinds()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


_PLANS: dict = {}       # (id(rule tuple), wanted kinds or None) -> (rule tuple, plan); see _plan
_MAX_PLANS = 256
_ALL_PLAN: tuple = (None, ())   # (rule tuple, plan) for kinds=None, the usual call


def _make_plan(active: Tuple[Detector, ...], wanted: Optional[frozenset]) -> tuple:
    """The detectors of ``active`` whose kind is wanted, in order, as plain tuples (what ``find_all`` reads per
    detector). ``spans`` is set for a detector whose pattern gives plain ``(start, end)`` spans; the number scanners have
    already checked theirs. ``whole``: a value of this detector stays masked in full when another one takes a part of it."""
    plan = []
    for d in active:
        if wanted is not None and d.kind not in wanted:
            continue
        spans, validator = None, d.validator
        if isinstance(d.pattern, _Scanner):
            spans = d.pattern.spans
            if (type(d.pattern), validator) in ((_CardScanner, _card_ok), (_AadhaarScanner, _aadhaar_ok), (_MobileScanner, _phone_ok)):
                validator = None
        read = d.pattern.read if validator is None and isinstance(d.pattern, (_CardScanner, _AadhaarScanner)) else None
        plan.append((d.kind, d.category, d.priority, d.pattern, spans, read, validator, d.ctx_validator, d.needs_digit, d.hint,
                     id(d) in _BASIC_IDS))
    return tuple(plan)


def _plan(kinds: Optional[Iterable[str]]) -> tuple:
    """Speed: the plan for the active rule set and ``kinds``. A fixed rule tuple (the basic rules, or a plugin
    that installs a tuple) has its plans cached; a rule set given as a callable is read on every call, as before."""
    if isinstance(kinds, str):
        raise ValueError(f"kinds must be a tuple or a list of kinds, not text ({kinds!r})")
    wanted = None if kinds is None else frozenset(kinds)
    src = _RULES["source"]
    if callable(src):
        return _make_plan(tuple(src()), wanted)
    global _ALL_PLAN
    key = (id(src), wanted)
    hit = _PLANS.get(key)
    if hit is not None and hit[0] is src:
        return hit[1]
    plan = _make_plan(src, wanted)
    if len(_PLANS) >= _MAX_PLANS:
        _PLANS.clear()
    _PLANS[key] = (src, plan)       # keeps ``src`` alive, so its id cannot be reused while the entry exists
    if wanted is None:
        _ALL_PLAN = (src, plan)     # one tuple, swapped in one step: readers never see a mixed pair
    return plan


# --------------------------------------------------------------------------
# Escapes: JSON text, repr() output and URLs
# --------------------------------------------------------------------------
# In JSON text a new line is two characters, a backslash and "n", so the value after it looks as if it were glued to a
# letter, and every rule wants a value to stand alone. The same goes for "%3D" in a URL and for "bot" before a Telegram
# token. The rules therefore also read a second copy of the text (same length, so the positions fit) in which such an
# escape is blank. Blank is a new line, not a space: no rule joins two groups of digits, or two lines of a key, over a
# new line that it would not join over the escape itself. Nothing is decoded: a value that is itself written with
# escapes is not found.

_ESCAPE = re.compile(r'\\(?:[nrtbf"\\/]|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2})')      # the ones with a backslash
_ESCAPES = re.compile(rf"(?:{_ESCAPE.pattern}){{1,1000}}")
_ESCAPE_MAX = 6                                              # the longest one is \\uXXXX
_U_ESCAPE = re.compile(r"\\u[0-9A-Fa-f]{4}")
_X_ESCAPE = re.compile(r"\\x[0-9A-Fa-f]{2}")
_PERCENT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")
# In a form-encoded URL a space is a "+". Not the one of a mobile number: "+91..." is found as it is.
_PLUS = re.compile(r"\+(?<=[A-Za-z0-9=]\+)(?=\d{4})(?!91" + _G + r"?[6-9][0-9]{4}" + _G + r"?[0-9]{5}(?![A-Za-z0-9]))")
_TELEGRAM_BOT = re.compile(r"bot(?<![A-Za-z0-9]bot)(?=[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}(?![A-Za-z0-9]))")


def _blanked(text: str, escape: "re.Pattern[str]", blank: str) -> str:
    """``text`` with every match of ``escape`` replaced by ``blank``. A few kinds make up most escapes of a real text, and
    ``str.replace`` is about ten times faster than the pattern, so the kinds that come up in front go that way."""
    at = 0
    for _ in range(4):
        m = escape.search(text, at)
        if m is None:
            return text
        at = m.start()
        text = text.replace(m.group(), blank)
    return escape.sub(blank, text)


def _without_escapes(text: str) -> str:
    """``text`` with every escape (and the "+" of a form, the "bot" of a Telegram URL) blank, in the same length; ``text``
    itself when it has none. Two backslashes and an "n" (JSON text inside JSON text) count as a new line too."""
    view = text
    if "\\" in view:
        if "\\u" in view:
            view = _blanked(view, _U_ESCAPE, "\n" * 6)
        if "\\x" in view:
            view = _blanked(view, _X_ESCAPE, "\n" * 4)
        for escape in ("\\n", "\\r", "\\t", "\\b", "\\f"):
            view = view.replace(escape, "\n\n")
        view = view.replace("\\", "\n")                       # the others end in a character no value starts with
    if "+" in view:
        view = _PLUS.sub("\n", view)
    if "%" in view:
        view = _blanked(view, _PERCENT_ESCAPE, "\n\n\n")
    if ":AA" in view and "bot" in view:
        view = _TELEGRAM_BOT.sub("\n\n\n", view)
    return view


def _escape_around(text: str, at: int) -> Tuple[int, int]:
    """``(start, end)`` of the backslash escape that ``text[at]`` belongs to, or ``(at, at)``."""
    low = max(0, at - _ESCAPE_MAX + 1)
    start = at + 1
    while True:
        start = text.rfind("\\", low, start)
        if start < 0:
            return at, at
        first = start                                        # of a run of backslashes, every second one is escaped
        while text[max(0, first - 256):first] == "\\" * 256:
            first -= 256
        while first > 0 and text[first - 1] == "\\":
            first -= 1
        if (start - first) % 2 == 0:
            m = _ESCAPE.match(text, start)
            if m is not None and m.end() > at:
                return start, m.end()


def _all_covered(text: str, start: int, end: int, found: List[Finding], i: int) -> bool:
    """Whether ``found[i:]`` cover ``text[start:end]``, not counting the characters of backslash escapes."""
    at = _escape_around(text, start)[1]
    while at < end:
        if i < len(found) and found[i].start <= at:
            at = max(at, found[i].end)
            i += 1
            continue
        m = _ESCAPES.match(text, at)
        if m is None:
            return False
        at = m.end()
    return True


def _merged(text: str, plain: List[Finding], found: List[Finding]) -> List[Finding]:
    """The findings of the copy without escapes (``found``), and what only the text as it is shows (``plain``): a value
    with an escape inside it, for example. Whatever ``plain`` covers stays covered, except the characters of a backslash
    escape; a finding never starts or ends inside one, so masked JSON text is still JSON text. The two characters after a
    "%" may as well be the first two digits of a value ("Customer%23..."), so they stay covered."""
    out: List[Finding] = []
    i = 0
    for f in plain:
        start, end = f.start, f.end
        while i < len(found) and found[i].end <= start:
            out.append(found[i])
            i += 1
        if i < len(found) and end <= found[i].end:
            begin = found[i].start
            if begin <= start or (begin == start + 1 and start > 1 and text[start - 2] != "\\"
                                  and _ESCAPE.match(text, start - 1)):
                continue                                     # speed: also an address right after a \\n
        if _all_covered(text, start, end, found, i):
            continue
        first, after = _escape_around(text, start)
        if first < start:
            start = after
        first, after = _escape_around(text, end - 1)
        if first >= start and after > end:
            end = first
        if start >= end:
            continue
        kind, category, longest = f.kind, f.category, f.end - f.start
        j = i
        while j < len(found) and found[j].start < end:       # one finding for all that overlap
            g = found[j]
            if (g.start < start or g.end > end) and g.end - g.start > longest:
                kind, category, longest = g.kind, g.category, g.end - g.start
            start, end = min(start, g.start), max(end, g.end)
            j += 1
        whole = Finding(kind, category, start, end, text[start:end])
        if j > i:
            i = j - 1
            found[i] = whole                                 # the next plain finding may overlap it as well
        else:
            out.append(whole)
    out.extend(found[i:])
    return out


def find_all(text: str, kinds: Optional[Iterable[str]] = None) -> List[Finding]:
    """Return non-overlapping findings in ``text`` (left-to-right)."""
    if not text or len(text) < 6:
        return []
    p = _PLUGINS
    if p is None or not p._STATE["loaded"]:      # the same fast check ensure_loaded() makes first
        _ensure_plugins()
    cached = _ALL_PLAN
    plan = cached[1] if kinds is None and cached[0] is _RULES["source"] else _plan(kinds)
    if "\\" in text or "%" in text or "+" in text or "bot" in text:
        view = _without_escapes(text)
        if view != text:
            run = _RULES["digit_run"]
            if "\\" not in text and "%" not in text and "bot" not in text and _RULES["source"] is BASIC_DETECTORS:
                # speed: only the rules for numbers see a difference between a "+" and a blank
                return _merged(text, _scan(text, text, plan), _scan(view, text, tuple(p for p in plan if p[0] in _NUMBERS)))
            digits = run.search(text) is not None
            # speed: blanks only take digits away; of a plugin's own pattern we cannot say what it looks for
            in_view = False if not digits and run is _BASIC_DIGIT_RUN else None
            return _merged(text, _scan(text, text, plan, digits), _scan(view, text, plan, in_view))
    return _scan(text, text, plan)


_START = itemgetter(2)


def _scan(view: str, text: str, plan: tuple, has_digit: Optional[bool] = None) -> List[Finding]:
    """The findings in ``view``, with their values read from ``text`` (the same text, or the one ``view`` is a copy of).
    ``has_digit``: whether the rule set's ``digit_run`` is in ``view``; None: looked up, if a detector needs it."""
    candidates: List[tuple] = []        # (rank, length, start, end, kind, category, priority, whole)
    shared: dict = {}
    for kind, category, priority, pattern, spans, read, validator, ctx_validator, needs_digit, hint, whole in plan:
        if needs_digit:
            if has_digit is None:
                has_digit = _RULES["digit_run"].search(view) is not None
            if not has_digit:
                continue
        if hint is not None and hint not in view:
            continue
        if read is not None:
            found, loose = read(view, shared)
            for start, end in loose:
                if ctx_validator is None or ctx_validator(view, start, end):
                    candidates.append((min(priority, _LOOSE_PRIORITY), end - start, start, end, kind, category, priority, whole))
        elif spans is not None:
            found = spans(view)
        else:
            found = [m.span() for m in pattern.finditer(view)]
        for start, end in found:
            if validator is not None and not validator(view[start:end]):
                continue
            if ctx_validator is not None and not ctx_validator(view, start, end):
                continue
            candidates.append((priority, end - start, start, end, kind, category, priority, whole))
    if not candidates:
        return []
    # Speed: when nothing overlaps (the usual case) every candidate stays, whatever its priority.
    candidates.sort(key=_START)
    last = 0
    for c in candidates:
        if c[2] < last:
            break
        last = c[3]
    else:
        return [_finding(c[4], c[5], c[2], c[3], text[c[2]:c[3]]) for c in candidates]
    # Highest priority first, then longest; greedily keep non-overlapping.
    candidates.sort(key=lambda c: (-c[0], -c[1], c[2]))
    # The kept findings never overlap, so they stay sorted by start in ``starts``/``taken``; a new candidate can only
    # collide with its immediate left and right neighbours (bisect, O(log n) per candidate; the old "compare with
    # every kept finding" loop was O(n^2): ~9 s for 20,000 phone numbers).
    taken: List[tuple] = []
    starts: List[int] = []
    beaten: List[tuple] = []
    for c in candidates:
        start = c[2]
        i = bisect_left(starts, start)
        if (i > 0 and taken[i - 1][3] > start) or (i < len(taken) and taken[i][2] < c[3]):
            if c[7]:
                beaten.append(c)
            continue
        starts.insert(i, start)
        taken.insert(i, c)
    open_ = [c for c in beaten if _partly_open(view, c, starts, taken)]
    if open_:
        taken = _united(taken + open_)
    return [_finding(c[4], c[5], c[2], c[3], text[c[2]:c[3]]) for c in taken]


_ALNUM = re.compile(r"[A-Za-z0-9]")


def _partly_open(view: str, c: tuple, starts: List[int], taken: List[tuple]) -> bool:
    """Whether the kept findings leave a letter or digit of ``c`` visible (of an address: of the part before the "@")."""
    at, end = c[2], c[3]
    sign = view.rfind("@", at, end)
    if sign >= 0:
        end = sign
    i = max(0, bisect_right(starts, at) - 1)
    while at < end:
        if i < len(taken) and taken[i][2] <= at:
            at = max(at, taken[i][3])
            i += 1
            continue
        stop = min(end, taken[i][2]) if i < len(taken) else end
        if _ALNUM.search(view, at, stop):
            return True
        at = stop
    return False


def _united(items: List[tuple]) -> List[tuple]:
    """One item for all that overlap, with the kind of the highest priority among them."""
    items.sort(key=_START)
    out = [items[0]]
    for c in items[1:]:
        p = out[-1]
        if c[2] < p[3]:
            best = c if c[6] > p[6] else p
            out[-1] = (*best[:2], p[2], max(p[3], c[3]), *best[4:])
        else:
            out.append(c)
    return out
