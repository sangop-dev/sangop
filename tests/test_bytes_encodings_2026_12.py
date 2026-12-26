"""Tool results given as bytes in UTF-16 / UTF-32 with a byte order mark, or in an encoding that is not valid UTF-8.

* text with a byte order mark is read in that encoding, masked, and returned in the same encoding with the mark;
* nothing to mask: the original object comes back;
* bytes that are not valid UTF-8 (for example Latin-1) keep every byte around the masked value as it was, and what is
  found is the same as before (text decoded with U+FFFD in place of the bad bytes);
* recognised media is still decided first.
Synthetic values only (conftest builds them at run time); no network.
"""
import codecs

import pytest
from conftest import AADHAAR, AWS_KEY, CARD, EMAIL, PAN, PHONE

import sangop
from sangop.tokenizer import Vault, scrub_obj, scrub_text

MARKED = {
    "utf-16-le": codecs.BOM_UTF16_LE, "utf-16-be": codecs.BOM_UTF16_BE,
    "utf-32-le": codecs.BOM_UTF32_LE, "utf-32-be": codecs.BOM_UTF32_BE,
}
KINDS = [bytes, bytearray, memoryview]
TEXT = f"नाम José, Aadhaar {AADHAAR}, mobile {PHONE}, mail {EMAIL} \U0001f600"


def _marked(text, codec):
    return MARKED[codec] + text.encode(codec, "surrogatepass")


def _scrub(value, mode="tokenize"):
    return scrub_obj(value, Vault(b"k" * 32), mode)


def _expected(text):
    return scrub_text(text, Vault(b"k" * 32))[0]


@pytest.mark.parametrize("codec", sorted(MARKED))
@pytest.mark.parametrize("kind", KINDS)
def test_marked_text_is_masked_and_keeps_its_encoding(codec, kind):
    out, counts = _scrub(kind(_marked(TEXT, codec)))
    assert counts["AADHAAR"] == 1 and counts["PHONE_IN"] == 1 and counts["EMAIL"] == 1
    assert type(out) is (bytearray if kind is bytearray else bytes)
    assert bytes(out) == _marked(_expected(TEXT), codec)
    for value in (AADHAAR, PHONE, EMAIL):
        assert value.encode(codec) not in bytes(out)


@pytest.mark.parametrize("name", ["utf-16", "utf-32"])
def test_the_plain_codec_names_a_tool_would_use(name):
    @sangop.guard(purpose="t")
    def tool():
        return {"rows": [{"blob": f"Aadhaar {AADHAAR}".encode(name)}, (bytearray(f"mobile {PHONE}".encode(name)),
                                                                      memoryview(f"PAN {PAN}".encode(name)))]}

    rows = tool()["rows"]
    texts = [bytes(rows[0]["blob"]).decode(name), bytes(rows[1][0]).decode(name), bytes(rows[1][1]).decode(name)]
    assert "[PII_AADHAAR_" in texts[0] and "[PII_PHONE_IN_" in texts[1] and "[PII_PAN_" in texts[2]
    assert not any(v in t for v in (AADHAAR, PHONE, PAN) for t in texts)


@pytest.mark.parametrize("codec", sorted(MARKED))
@pytest.mark.parametrize("kind", KINDS)
def test_clean_marked_text_comes_back_as_the_same_object(codec, kind):
    value = kind(_marked("नमस्ते, nothing here \U0001f600", codec))
    out, counts = _scrub(value)
    assert out is value and not counts


@pytest.mark.parametrize("codec", sorted(MARKED))
def test_shadow_mode_counts_and_changes_nothing(codec):
    value = _marked(TEXT, codec)
    out, counts = _scrub(value, "shadow")
    assert out is value and counts["AADHAAR"] == 1


@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
def test_a_cut_last_character_does_not_switch_the_check_off(codec):
    value = _marked(f"Aadhaar {AADHAAR} end", codec) + b"\x41"        # cut in the middle of a character
    out, counts = _scrub(value)
    assert counts["AADHAAR"] == 1 and AADHAAR.encode(codec) not in out and out.endswith(b"\x41")


def test_a_lone_surrogate_does_not_switch_the_check_off():
    text = f"\ud83d Aadhaar {AADHAAR} \udc00"
    out, counts = _scrub(_marked(text, "utf-16-le"))
    assert counts["AADHAAR"] == 1
    assert out == _marked("\ud83d " + _expected(f"Aadhaar {AADHAAR}") + " \udc00", "utf-16-le")


def test_bytes_that_only_look_marked_take_the_ordinary_path():
    """FF FE in front of single-byte text (or 00 00 FE FF in front of junk) must not hide what was found before."""
    for prefix in (b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00"):
        value = prefix + f"mobile {PHONE}, PAN {PAN}.".encode()
        out, counts = _scrub(value)
        assert counts["PHONE_IN"] == 1 and counts["PAN"] == 1, prefix
        assert out.startswith(prefix) and PHONE.encode() not in out and PAN.encode() not in out


# ---- bytes that are not valid UTF-8 --------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", KINDS)
def test_only_the_masked_part_changes_in_latin_1_bytes(kind):
    raw = b"Jos\xe9 " + PHONE.encode() + b" caf\xe9\xff"
    out, counts = _scrub(kind(raw))
    token = _expected(PHONE).encode()
    assert counts == {"PHONE_IN": 1}
    assert bytes(out) == b"Jos\xe9 " + token + b" caf\xe9\xff"
    assert type(out) is (bytearray if kind is bytearray else bytes)


def test_nested_latin_1_bytes():
    out, _ = _scrub({"a": [b"\xe9 " + EMAIL.encode() + b" \xe9", {"b": bytearray(b"\xfc" + b" " + PAN.encode())}]})
    assert out["a"][0] == b"\xe9 " + _expected(EMAIL).encode() + b" \xe9"
    assert bytes(out["a"][1]["b"]) == b"\xfc " + _expected(PAN).encode()


# every kind of bad sequence the UTF-8 decoder reports: a stray byte, a cut 2/3/4-byte sequence, an encoded surrogate,
# an overlong form, a byte that is never valid; and a real U+FFFD, which is valid
BAD = [b"\xe9", b"\xc3", b"\xe0\xa4", b"\xf0\x9f\x98", b"\xed\xa0\x80", b"\xc0\xaf", b"\xff", b"\x80\x80", "\ufffd".encode()]
VALUES = [AADHAAR, PHONE, EMAIL, PAN, CARD, AWS_KEY]


@pytest.mark.parametrize("bad", BAD, ids=[b.hex() for b in BAD])
@pytest.mark.parametrize("glue", [b"", b" "], ids=["glued", "spaced"])
def test_what_is_found_is_the_same_as_before(bad, glue):
    """The earlier behaviour read the bytes as UTF-8 with U+FFFD for each bad sequence; the same values are found."""
    for value in VALUES:
        for raw in (bad + glue + value.encode() + glue + bad + b" x",
                    "é ".encode() + bad + glue + value.encode() + "नाम".encode() + bad + value.encode(),
                    b"UPI" + bad + b" asha@newapp " + bad + value.encode()[:4] + bad + value.encode()[4:]):
            before = scrub_text(raw.decode("utf-8", "replace"), Vault(b"k" * 32))
            out, counts = _scrub(raw)
            assert counts == before[1]
            assert out.decode("utf-8", "replace") == before[0]          # and the text around them reads the same
            if not counts:
                assert out is raw


def test_a_private_key_block_with_bad_bytes_inside_is_masked():
    raw = (b"\xe9 -----BEGIN " + b"PRIVATE KEY-----\n" + b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo" + b"\xe9\n"
           + b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo\n" + b"-----END " + b"PRIVATE KEY----- \xe9")
    before = scrub_text(raw.decode("utf-8", "replace"), Vault(b"k" * 32))
    out, counts = _scrub(raw)
    assert counts == before[1] and counts["SECRET_PRIVATE_KEY"] == 1
    assert out.startswith(b"\xe9 ") and out.decode("utf-8", "replace") == before[0]


def test_large_binary_with_many_bad_bytes_stays_quick():
    """1 MB with a bad byte in every second position: one pass, not one decode per bad byte."""
    import time
    raw = b"\xe9a" * 500_000 + b" " + PHONE.encode() + b" \xe9"
    t0 = time.process_time()
    out, counts = _scrub(raw)
    assert counts == {"PHONE_IN": 1} and out.startswith(b"\xe9a" * 500_000) and time.process_time() - t0 < 30


# ---- media first ---------------------------------------------------------------------------------------------------

def test_media_is_still_decided_before_any_text_reading():
    png = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + bytes(40) + f" {PHONE}".encode("utf-16")
    out, counts = _scrub(png)
    assert out == "[SANGOP_BLOCKED: media png not scanned]" and not counts
    pdf = b"\xff\xfe" + b"%PDF-1.7\n1 0 obj\n" + PHONE.encode()
    assert _scrub(pdf)[0] == "[SANGOP_BLOCKED: media pdf not scanned]"
