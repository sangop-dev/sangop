"""Identifier-shaped values for the tests, made at run time from a fixed seed: the same on every run, and written in no
file. An invented number can turn out to be somebody's, so no public file shows a whole one
(``test_public_docs_no_identifiers.py`` checks it). Not a test file.

``n`` picks another value of the same kind. A test that needs a value with a certain property asks ``first`` for it.
"""
import itertools
import random
import re

from sangop.detectors import gstin_check_char, luhn_valid, verhoeff_check_digit

_DIGITS = "0123456789"
_LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _rng(*what):
    return random.Random("sangop tests " + " ".join(map(str, what)))


def _filled(rng, start, size):
    return start + "".join(rng.choices(_DIGITS, k=size - len(start)))


def digits(size, n=0):
    """A number of ``size`` digits that means nothing."""
    rng = _rng("digits", size, n)
    return _filled(rng, rng.choice("123456789"), size)


def mobile(n=0, start=""):
    """An Indian mobile number: 10 digits, the first one 6 to 9."""
    rng = _rng("mobile", n, start)
    return _filled(rng, start or rng.choice("6789"), 10)


def aadhaar(n=0, start=""):
    """12 digits with a valid check digit (Verhoeff), the first one 2 to 9."""
    rng = _rng("aadhaar", n, start)
    body = _filled(rng, start or rng.choice("23456789"), 11)
    return body + verhoeff_check_digit(body)


def card(n=0, size=16, start="4"):
    """``size`` digits with a valid check digit (Luhn)."""
    body = _filled(_rng("card", n, size, start), start, size - 1)
    return next(body + c for c in _DIGITS if luhn_valid(body + c))


def pan(n=0):
    rng = _rng("pan", n)
    return "".join(rng.choices(_LETTERS, k=3)) + "P" + rng.choice(_LETTERS) + _filled(rng, "", 4) + rng.choice(_LETTERS)


def gstin(n=0):
    body = "27" + pan(n) + "1Z"
    return body + gstin_check_char(body)


def ifsc(n=0):
    rng = _rng("ifsc", n)
    return "".join(rng.choices(_LETTERS, k=4)) + "0" + _filled(rng, "", 6)


def upi(n=0, handle="okaxis"):
    return f"asha.test{digits(3, n)}@{handle}"


def cut(value, sizes, sep=" "):
    """``value`` in groups: ``cut(number, (4, 4, 4))``."""
    out, at = [], 0
    for size in sizes:
        out.append(value[at:at + size])
        at += size
    return sep.join(out)


def first(make, fits):
    """The first of ``make(0)``, ``make(1)``, ... for which ``fits`` is true."""
    return next(value for value in map(make, range(100_000)) if fits(value))


def luhn_by_chance(text):
    """Whether 13 to 19 digits in neighbouring groups of ``text`` have a valid card check digit. For a text that should have
    one reading only; it looks at every run of groups, so it does not depend on how the rules read the text."""
    groups = re.findall("[0-9]+", text)
    joined = ("".join(groups[a:b]) for a, b in itertools.combinations(range(len(groups) + 1), 2))
    return any(13 <= len(d) <= 19 and luhn_valid(d) for d in joined)


def hidden(text):
    """``text`` for a message: of every group of letters and digits with a digit in it, the first two characters."""
    return re.sub(r"[A-Za-z0-9]*[0-9][A-Za-z0-9]*", lambda m: m.group()[:2] + "X" * (len(m.group()) - 2), str(text))
