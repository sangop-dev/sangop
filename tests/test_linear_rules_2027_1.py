"""The rules for data: URIs and JWTs read a text once: their time grows with its length, not with its square. They find
exactly what the regular expressions they replace find (``SLOW_URI`` and ``SLOW_JWT`` below, as they were before)."""
import base64

import json
import random
import re


import pytest
import timing

import sangop
from sangop import media
from sangop.detectors import BASIC_DETECTORS
from sangop.tokenizer import scrub_obj

SLOW_URI = re.compile(
    r"data:(?P<mime>[A-Za-z0-9.+\-]+/[A-Za-z0-9.+\-]+)?"
    r"(?P<params>(?:\s*;\s*[A-Za-z0-9.+\-]+=[^;,\s]+)*)\s*;\s*base64\s*,\s*(?P<b64>[^\s\"'<>()\[\]{},;]*)",
    re.IGNORECASE)
SLOW_JWT = re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")
JWT = next(d.pattern for d in BASIC_DETECTORS if d.kind == "SECRET_JWT")

MEGABYTE = 1_000_000
_J = "ey" + "J"
PNG = "data:image/png;base64," + base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(60))).decode()
FORMS = {
    "uri, a parameter": "data:;a=",
    "uri, a value with an @": "data:;UPI=@",
    "uri, a mime type": "data:text/x;charset=utf-8;",
    "uri, a long chain": "data:;a=1;b=2;c=data:",
    "uri, spaces": "data: ; a=b ",
    "uri, base64 as a name": "data:;base64=",
    "jwt, after a hyphen": "-" + _J + "aaaaaaaa",
    "jwt, short": "proj-" + _J,
    "jwt, after an underscore": "_" + _J,
    "jwt, two parts": "-" + _J + "aaaaaaaa." + _J + "aaaaaaaa",
    "jwt, a dot after each": _J + "aaaaaaaaa.",
    "small images": PNG + " ",
    "small images and long runs": (PNG + " ") * 4 + "A" * 256 + " ",
    "escaped slashes": "data:image\\/png;a=\\/",
}


def _repeated(unit, size=MEGABYTE):
    return (unit * (size // len(unit) + 1))[:size]


@pytest.mark.parametrize("form", FORMS)
def test_one_megabyte_takes_at_most_two_seconds(form):
    text = _repeated(FORMS[form])

    def measure():
        seconds = timing.cpu(lambda s: scrub_obj(s, sangop.Vault()), text, 1)
        return "" if seconds <= 2 else f"{seconds:.2f} s"
    assert not timing.too_slow(measure)


@pytest.mark.parametrize("form", ["uri, a parameter", "jwt, after a hyphen"])
def test_sangop_wrap_answers_a_megabyte_in_time(form):
    from sangop.proxy import Proxy
    text = _repeated(FORMS[form])
    line = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": text}]}}).encode() + b"\n"

    def measure():
        proxy = Proxy("enforce")
        proxy.note_client_line(b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t"}}\n')
        seconds = timing.cpu(proxy.server_line, line, 1)
        return "" if seconds <= 4 else f"{seconds:.2f} s"
    assert not timing.too_slow(measure)


_ATOMS = ["data:", "DATA:", "data", ":", ";", ",", "a", "=", "b=", "base64", ";base64,", "; base64 ,", "image/png", "text/", "/",
          "x.y+z-1", " ", "\n", "@", '"', "'", "\\", "\\/", "]", "}", "iVBORw0KGgo", "/9j/", "AAAA", "==", "\u017f", "\u212a", "é",
          _J, _J + "aaaaaaaa", "aaaaaaaa", "aaaaaaa", ".", "." + _J, "-", "_", "Z", "9", "...", "." + _J + "bbbbbbbb.cccccccc"]


def _uris(found):
    return [(m.start(), m.end(), m.group("mime"), m.group("b64")) for m in found]


def test_the_same_spans_as_before_on_a_hundred_thousand_texts():
    rng = random.Random("spans")
    uris = jwts = 0
    for _ in range(100_000):
        text = "".join(rng.choices(_ATOMS, k=rng.randint(1, 14)))
        old = _uris(SLOW_URI.finditer(text))
        assert _uris(media.data_uris(text)) == old, repr(text)
        uris += len(old)
        spans = [m.span() for m in SLOW_JWT.finditer(text)]
        assert [m.span() for m in JWT.finditer(text)] == spans, repr(text)
        jwts += len(spans)
    assert uris > 1_000 and jwts > 300


def test_likely_uris_and_tokens_give_the_same_spans():
    """The same with texts made of the parts in their usual order, so that most of them match."""
    rng = random.Random("likely")
    uris = jwts = 0
    for _ in range(20_000):
        text = "".join(rng.choice(["", " ", "data:", "x"]) + "data:" + rng.choice(["", "image/png", "a/b", "ab"])
                       + "".join(rng.choice([";a=1", " ; b=data:", ";c", ";d=x/y"]) for _ in range(rng.randint(0, 3)))
                       + rng.choice([";base64,", " ;\nBASE64 , ", ";base64", ","]) + rng.choice(["AAAA", "", "data:"])
                       for _ in range(rng.randint(1, 3)))
        old = _uris(SLOW_URI.finditer(text))
        assert _uris(media.data_uris(text)) == old, repr(text)
        uris += len(old)
        text = rng.choice(["", "-", "a", "_"]) + ".".join(
            rng.choice([_J, "x" + _J, "-" + _J, "", "aaa"]) + "a" * rng.randint(6, 10) for _ in range(rng.randint(2, 7)))
        spans = [m.span() for m in SLOW_JWT.finditer(text)]
        assert [m.span() for m in JWT.finditer(text)] == spans, repr(text)
        jwts += len(spans)
    assert uris > 5_000 and jwts > 1_000
