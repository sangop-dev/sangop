"""Smaller fixes of 2027.1.0: UTF-32 bytes with a broken unit, repeated keys in a policy pack, complex numbers, what the
self-test shows, `sangop scan` on a path that does not exist, bytes in an exception, the last count of `sangop wrap`. Synthetic values only; no network.
"""
import codecs
import json
import shutil

import pytest
from conftest import AADHAAR, PAN, PHONE

import sangop
from sangop import plugins
from sangop.cli import main as cli_main
from sangop.policy import PolicyError, example_pack_path, load_pack
from sangop.proxy import Proxy
from sangop.tokenizer import Vault, scrub_obj

MARKS = {"utf-32-le": codecs.BOM_UTF32_LE, "utf-32-be": codecs.BOM_UTF32_BE}
BAD_UNITS = {"above_unicode": b"\xff\xff\xff\xff", "too_high": b"\x7f\x11\x22\x7f"}


# ---- UTF-32 bytes in which one unit is not a character ----------------------------------------------------------------

def _scrub(value, mode="tokenize"):
    return scrub_obj(value, Vault(b"k" * 32), mode)


@pytest.mark.parametrize("bad", sorted(BAD_UNITS))
@pytest.mark.parametrize("where", ["start", "middle", "end", "everywhere"])
@pytest.mark.parametrize("kind", [bytes, bytearray, memoryview])
@pytest.mark.parametrize("codec", sorted(MARKS))
def test_a_broken_utf_32_unit_does_not_hide_the_values(codec, kind, where, bad):
    unit = BAD_UNITS[bad]
    a, mid, b, tail = (t.encode(codec) for t in (f"Aadhaar {AADHAAR}", ", ", f"mobile {PHONE}", " x"))
    at = {"start": (0,), "middle": (1,), "end": (2,), "everywhere": (0, 1, 2)}[where]
    gaps = [unit if i in at else b"" for i in range(3)]
    raw = MARKS[codec] + gaps[0] + a + mid + gaps[1] + b + tail + gaps[2] + b"\x41"         # and half a unit at the end
    out, counts = _scrub(kind(raw))
    assert counts["AADHAAR"] == 1 and counts["PHONE_IN"] == 1
    assert type(out) is (bytearray if kind is bytearray else bytes)
    out = bytes(out)
    assert AADHAAR.encode(codec) not in out and PHONE.encode(codec) not in out
    token = [Vault(b"k" * 32).token_for(k, v).encode(codec) for k, v in (("AADHAAR", AADHAAR), ("PHONE_IN", PHONE))]
    want = raw.replace(AADHAAR.encode(codec), token[0]).replace(PHONE.encode(codec), token[1])
    assert out == want                                             # every other byte is where it was


def test_a_surrogate_in_utf_32_stays_as_it_was():
    raw = codecs.BOM_UTF32_LE + b"\x00\xd8\x00\x00" + f" PAN {PAN} ".encode("utf-32-le") + b"\xff\xff\xff\xff"
    out, counts = _scrub(raw)
    assert counts["PAN"] == 1 and out.startswith(raw[:8]) and out.endswith(b"\xff\xff\xff\xff")


@pytest.mark.parametrize("kind", [bytes, bytearray, memoryview])
def test_clean_or_shadow_utf_32_comes_back_as_the_same_object(kind):
    clean = kind(codecs.BOM_UTF32_LE + b"\xff\xff\xff\xff" + "nothing here".encode("utf-32-le"))
    out, counts = _scrub(clean)
    assert out is clean and not counts
    value = kind(codecs.BOM_UTF32_LE + b"\xff\xff\xff\xff" + f"PAN {PAN}".encode("utf-32-le"))
    out, counts = _scrub(value, "shadow")
    assert out is value and counts["PAN"] == 1


# ---- a policy pack in which a key is written twice ---------------------------------------------------------------------

@pytest.fixture
def pack(tmp_path):
    shutil.copytree(example_pack_path(), tmp_path / "pack")
    return tmp_path / "pack"


def _change(pack, name, old, new):
    f = pack / name
    text = f.read_text(encoding="utf-8")
    assert old in text
    f.write_text(text.replace(old, new, 1), encoding="utf-8")


def test_the_example_pack_still_loads(pack):
    assert load_pack(pack).purpose.purposes == load_pack(example_pack_path()).purpose.purposes


PURPOSES = """schema_version: 1
disclaimer: "Example only, not legal advice."
default: deny
illustrative: true
purposes:
  support:
    description: "Answer a question"
    allowed_kinds: [EMAIL]
"""


@pytest.mark.parametrize("extra,word", [
    ("    allowed_kinds: [EMAIL, AADHAAR, PAN]\n", "allowed_kinds"),
    ("    \"allowed_kinds\": [EMAIL, AADHAAR]\n", "allowed_kinds"),
    ("  support:\n    description: \"x\"\n    allowed_kinds: [AADHAAR]\n", "support"),
    ("purposes:\n  support:\n    description: \"x\"\n    allowed_kinds: [AADHAAR]\n", "purposes"),
    ("illustrative: true\n", "illustrative"),
    ("    <<: {allowed_kinds: [AADHAAR]}\n", "allowed_kinds"),
    ("    <<: [{description: \"x\"}, {allowed_kinds: [AADHAAR]}]\n", "twice"),
])
def test_a_repeated_key_is_an_error(pack, extra, word):
    (pack / "purpose.yaml").write_text(PURPOSES, encoding="utf-8")
    assert load_pack(pack).purpose.allowed_kinds("support") == {"EMAIL"}
    (pack / "purpose.yaml").write_text(PURPOSES + extra, encoding="utf-8")
    with pytest.raises(PolicyError, match=word) as e:
        load_pack(pack)
    assert "purpose.yaml" in str(e.value) and "twice" in str(e.value)


@pytest.mark.parametrize("name", ["retention.yaml", "purpose.yaml", "safeguards.yaml"])
def test_a_repeated_key_is_an_error_in_every_file(pack, name):
    _change(pack, name, "schema_version: 1\n", "schema_version: 1\nschema_version: 1\n")
    with pytest.raises(PolicyError, match="twice"):
        load_pack(pack)


@pytest.mark.parametrize("text", [
    "a: &x [1]\nb: *x\n",
    "a: &x 1\n",                                                     # an anchor that nothing uses
    "&x a: 1\n",
    "a: &a [x, *a]\n",                                               # it holds itself
    "a: &a {b: *a}\n",
    "base: &b {allowed_kinds: [EMAIL]}\npurposes: {<<: *b}\n",
    "a: &a [l,l,l,l,l,l,l,l,l]\n" + "".join(
        f"{c}: &{c} [{','.join(['*' + p] * 9)}]\n" for p, c in zip("abcdefghi", "bcdefghij")),
], ids=["alias", "anchor", "anchor_on_a_key", "list_in_itself", "map_in_itself", "merge", "bomb"])
def test_anchors_and_aliases_are_refused(pack, text):
    (pack / "purpose.yaml").write_text(text, encoding="utf-8")
    with pytest.raises(PolicyError, match="anchor"):
        load_pack(pack)


# ---- complex numbers ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("value", [complex(int(AADHAAR), 0), complex(1.5, int(AADHAAR)),
                                   complex(int(PHONE), int(AADHAAR))])
def test_a_value_inside_a_complex_number_is_masked(value):
    out, counts = _scrub({"row": [value]})
    text = repr(out)
    assert AADHAAR not in text and PHONE not in text and "[PII_AADHAAR_" in text and counts["AADHAAR"] == 1
    out, counts = _scrub(value, "shadow")
    assert out is value and counts["AADHAAR"] == 1


@pytest.mark.parametrize("value", [1 + 2j, complex("inf"), complex("nan"), 0j, complex(1e30, -1e30)])
def test_other_complex_numbers_stay(value):
    out, counts = _scrub([value])
    assert out[0] is value and not counts


# ---- selftest ----------------------------------------------------------------------------------------------------------

@pytest.fixture
def load_plugins():
    yield plugins._load_for_tests
    plugins._load_for_tests(None)


def _selftest(capsys):
    rc = cli_main(["selftest"])
    got = capsys.readouterr()
    assert "Traceback" not in got.out + got.err
    return rc, json.loads(got.out)


def test_selftest_names_the_loaded_plugins(load_plugins, capsys):
    load_plugins([])
    rc, out = _selftest(capsys)
    assert rc == 0 and out["ok"] is True and out["plugins"] == []
    load_plugins([("demo-rules", lambda api: None)])
    rc, out = _selftest(capsys)
    assert rc == 0 and out["plugins"] == ["demo-rules"]


def test_selftest_is_not_ok_when_a_plugin_switches_every_kind_off(load_plugins, capsys):
    load_plugins([("off", lambda api: api.add_kinds_filter(lambda kinds: ()))])
    rc, out = _selftest(capsys)
    assert rc == 1 and out["ok"] is False and out["plugins"] == ["off"] and "FAILED" in out["error"]
    with pytest.raises(RuntimeError):
        sangop.configure(ledger_path=None)


def test_selftest_checks_the_kinds_a_filter_leaves_on(load_plugins, capsys):
    load_plugins([("some", lambda api: api.add_kinds_filter(lambda kinds: ("AADHAAR", "EMAIL")))])
    rc, out = _selftest(capsys)
    assert rc == 0 and out["ok"] is True and out["pii_kinds"] == ["AADHAAR", "EMAIL"]
    assert out["pii_kinds_off"] == ["PAN"]


# ---- scan --------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("options", [[], ["--json"], ["--fail-on", "none"]])
def test_scan_of_a_path_that_does_not_exist(tmp_path, capsys, options):
    assert cli_main(["scan", str(tmp_path / "no-such-folder"), *options]) == 2
    got = capsys.readouterr()
    assert got.out == "" and len(got.err.strip().splitlines()) == 1 and "no-such-folder" in got.err


def test_scan_of_an_empty_folder_is_fine(tmp_path, capsys):
    assert cli_main(["scan", str(tmp_path)]) == 0 and "Scanned 0 file(s)" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["retention.yaml", "purpose.yaml", "safeguards.yaml"])
@pytest.mark.parametrize("version", ["true", "1.0", '"1"', "[1]"])
def test_a_schema_version_that_only_equals_one_is_refused(pack, name, version):
    _change(pack, name, "schema_version: 1\n", f"schema_version: {version}\n")
    with pytest.raises(PolicyError, match="schema_version"):
        load_pack(pack)


# ---- bytes among the arguments of an exception -------------------------------------------------------------------------

@pytest.mark.parametrize("codec", ["utf-16", "utf-32", "utf-8", "latin-1"])
@pytest.mark.parametrize("make", [
    lambda b: ValueError(b), lambda b: ValueError("row", bytearray(b)), lambda b: RuntimeError({"rows": [(b,)]}), KeyError,
], ids=["bytes", "bytearray", "nested", "key_error"])
def test_bytes_in_an_exception_are_masked(codec, make):
    exc = make(f"PAN {PAN} of a customer".encode(codec))
    args = exc.args

    @sangop.guard(purpose="t", pii_mode="redact")
    def broken():
        raise exc

    with pytest.raises(sangop.SangopToolError) as e:
        broken()
    text = str(e.value).replace("\\x00", "")                        # how str() shows the empty bytes of UTF-16
    assert PAN not in text and "[REDACTED_PAN]" in text and "of a customer" in text
    assert exc.args is args                                          # the tool's own exception is left as it was


def test_an_exception_whose_argument_holds_itself_ends_quickly():
    loop = [f"PAN {PAN}"]
    loop.extend([loop] * 9)

    @sangop.guard(purpose="t", pii_mode="redact")
    def broken():
        raise ValueError(loop)

    with pytest.raises(sangop.SangopToolError) as e:
        broken()
    assert PAN not in str(e.value) and "[REDACTED_PAN]" in str(e.value)


# ---- the last count of `sangop wrap` -----------------------------------------------------------------------------------

@pytest.mark.parametrize("mode", ["shadow", "enforce"])
@pytest.mark.parametrize("where", ["check_sql", "_log"])
def test_wrap_never_counts_more_refused_than_checked(monkeypatch, mode, where):
    def broken(*a, **k):
        raise RuntimeError("zebra")

    p = Proxy(mode, sql_args=("sql",))
    monkeypatch.setattr("sangop.proxy." + where, broken)
    for arguments in ({"sql": "SELECT 1 LIMIT 1"}, {"sql": ["DROP TABLE t", "SELECT 1 LIMIT 1"]}, {"sql": 7}):
        p.client_line(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                  "params": {"name": "q", "arguments": arguments}}).encode() + b"\n")
        assert p.stats["sql_failed"] <= p.stats["sql_checked"] and p.stats["sql_checked"] > 0
