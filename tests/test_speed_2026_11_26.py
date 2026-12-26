"""Speed work of 26 Nov 2026: the faster paths must give the same results as before. The e-mail scanner still finds
exactly the spans of its reference pattern; the cached detector plan follows a change of rule set and of the
``kinds`` filter; plain dicts, lists and tuples are still rebuilt as new containers. All values are synthetic."""
import random
import re

import pytest
from conftest import PHONE

import sangop
from sangop import detectors as D
from sangop import plugins
from sangop.tokenizer import Vault, scrub_obj, scrub_text


@pytest.fixture
def core_rules():
    plugins._load_for_tests([])
    assert D.rules_info()["name"] == "basic"
    yield
    plugins._load_for_tests(None)


def test_email_scanner_matches_its_reference_pattern_on_random_short_text():
    ref = re.compile(D._EmailScanner.pattern)
    scanner = D._EmailScanner()
    rnd = random.Random(2611)
    alphabet = "aZ9._%+-@ !b.c-1@xé"
    for _ in range(30_000):
        s = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 60)))
        assert scanner.spans(s) == [m.span() for m in ref.finditer(s)], s
        assert [m.span() for m in scanner.finditer(s)] == scanner.spans(s)


@pytest.mark.parametrize("text", [
    "a@b.cd", "x@a..com", "x@a.com.", "x@.com", "x@com", "a@b.c1", "a@b.cd-ef", "a@b.cd1-x", "a@b.c-d.ef",
    "u.v@mail.example.co.in", "a@b.cd@e.fg", "-a@b.cd", "a1@b.cd x2@y.zz", "ab@b.cd.e", "a@b.cd.e-f.gh1",
])
def test_email_scanner_edge_forms(text):
    ref = re.compile(D._EmailScanner.pattern)
    assert D._EmailScanner().spans(text) == [m.span() for m in ref.finditer(text)]


def test_cached_plan_follows_kinds_and_rule_set(core_rules):
    text = f"mail meera.iyer@example.net phone {PHONE} ticket TKT-123456"
    assert {f.kind for f in D.find_all(text)} == {"EMAIL", "PHONE_IN"}
    assert {f.kind for f in D.find_all(text, ("EMAIL",))} == {"EMAIL"}
    assert {f.kind for f in D.find_all(text, ["PHONE_IN"])} == {"PHONE_IN"}
    assert D.find_all(text, ()) == []

    det = D.Detector("TICKET", "pii", re.compile(r"\bTKT-[0-9]{6}\b"), priority=40)

    def register(api):
        api.set_detectors(D.BASIC_DETECTORS + (det,), name="extra_rules")

    def register_callable(api):
        api.set_detectors(lambda: (det,), name="callable_rules")

    try:
        plugins._load_for_tests([("extra", register)])
        assert {f.kind for f in D.find_all(text)} == {"EMAIL", "PHONE_IN", "TICKET"}
        plugins._load_for_tests([("callable", register_callable)])
        assert {f.kind for f in D.find_all(text)} == {"TICKET"}
        plugins._load_for_tests([])
        assert {f.kind for f in D.find_all(text)} == {"EMAIL", "PHONE_IN"}
    finally:
        plugins._load_for_tests(None)


def test_plain_containers_are_new_objects_with_the_same_shape():
    sangop.configure(ledger_path=None, run_selftest=False)
    v = Vault(b"0" * 32)
    row = {"email": "meera.iyer@example.net", "n": 7, "tags": ["ok", ("x", PHONE)]}
    out, counts = scrub_obj(row, v, "tokenize")
    assert out is not row and out["tags"] is not row["tags"]
    assert type(out["tags"]) is list and type(out["tags"][1]) is tuple
    assert list(out) == ["email", "n", "tags"] and out["n"] == 7
    assert counts == {"EMAIL": 1, "PHONE_IN": 1}
    clean = {"a": [1, 2], "b": ("c",)}
    out2, _ = scrub_obj(clean, v, "tokenize")
    assert out2 == clean and out2 is not clean
    same, _ = scrub_obj(row, v, "shadow")
    assert same is row


def test_short_text_and_bad_mode():
    v = Vault(b"0" * 32)
    assert scrub_text("abc", v, "tokenize") == ("abc", {})
    with pytest.raises(ValueError):
        scrub_text("abc", v, "nope")
