"""Base64 whose "/" and "+" are written as escapes: ``\\/`` (json_encode in PHP writes every "/" like this), ``\\u002f`` and,
in a URL, ``%2F`` and ``%2B``. It is the same picture."""
import base64
import json
import random

import pytest

import sangop
from sangop import guard
from sangop.media import escaped_view

BLOCKED = "[SANGOP_BLOCKED: media {} not scanned]"
_noise = random.Random(5).randbytes(3000)
FILES = {"jpeg": b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + _noise, "png": b"\x89PNG\r\n\x1a\n" + _noise,
         "pdf": b"%PDF-1.7\n1 0 obj\n" + _noise, "zip": b"PK\x03\x04" + _noise}
MIME = {"jpeg": "image/jpeg", "png": "image/png", "pdf": "application/pdf", "zip": "application/zip"}
WRITTEN = {
    "php": lambda s: s.replace("/", "\\/"), "php, twice": lambda s: s.replace("/", "\\\\\\/"),
    "unicode": lambda s: s.replace("/", "\\u002f").replace("+", "\\u002B"),
    "url": lambda s: s.replace("/", "%2F").replace("+", "%2B").replace("=", "%3D"),
    "url, small letters": lambda s: s.replace("/", "%2f").replace("+", "%2b"),
}


@pytest.mark.parametrize("written", WRITTEN)
@pytest.mark.parametrize("kind", FILES)
def test_a_file_with_escapes_in_its_base64_is_blocked(kind, written):
    raw = WRITTEN[written](base64.b64encode(FILES[kind]).decode())
    blocked = BLOCKED.format(kind)
    run = guard(purpose="x")(lambda text: text)
    assert run(raw) == blocked
    assert run(f'{{"photo":"{raw}","n":1}}') == f'{{"photo":"{blocked}","n":1}}'
    assert run({"photo": raw}) == {"photo": blocked}
    assert sangop.get_ledger().tail(1)[0]["record"]["media_blocked"] == 1


@pytest.mark.parametrize("written", ["php", "php, twice", "unicode"])
@pytest.mark.parametrize("kind", FILES)
def test_a_data_uri_with_escapes_is_blocked(kind, written):
    uri = WRITTEN[written](f"data:{MIME[kind]};base64," + base64.b64encode(FILES[kind]).decode())
    out = guard(purpose="x")(lambda: f'{{"photo":"{uri}","mail":"asha.k@example.com"}}')()
    assert out.startswith(f'{{"photo":"{BLOCKED.format(kind)}","mail":"[PII_EMAIL_') and out.endswith(']"}')
    event = [r for r in sangop.get_ledger().tail(3) if r["event"] == "media_blocked"][0]["record"]
    assert (event["kind"], event["claimed_mime"], event["size_bytes"]) == (kind, MIME[kind], len(FILES[kind]))


def test_a_small_image_as_json_encode_writes_it():
    uri = "data:image\\/jpeg;base64," + base64.b64encode(FILES["jpeg"][:40]).decode().replace("/", "\\/")
    assert guard(purpose="x")(lambda: f'{{"p":"{uri}"}}')() == f'{{"p":"{BLOCKED.format("jpeg")}"}}'


def test_allowed_media_stays_as_it_was_written():
    text = json.dumps({"p": "data:image/png;base64," + base64.b64encode(FILES["png"]).decode()}).replace("/", "\\/")
    assert guard(purpose="x", media_mode="allow")(lambda: text)() == text
    assert guard(purpose="x", pii_mode="shadow")(lambda: text)() == text


# ---- a path in front of the base64 --------------------------------------------------------------------------------------
# With the escapes read, "\\/img\\/" and the base64 after it are one piece that begins with "/img/". In the text itself the
# base64 stands alone, so both have to be looked at.

PLAIN = {"raw": lambda s: s, "esc": WRITTEN["php"], "url": WRITTEN["url"],
         "unicode": lambda s: s.replace("/", "\\u002f")}
IN_FRONT = ("", '"', "=", "?img=", "\\/", "%2F", "img:", "x ", "\\n", "data:image/png;base64,", "data:image\\/png;base64,",
            "\\/a data:;base64,", '{"p":"\\/x","b":"', "ab%2B", "\\\\/", "%3D")
A_PATH_IN_FRONT = ("\\/img\\/", "files\\/", "a%2Fb%2F", "path%2Fto%2F", "https:\\/\\/x.example\\/i\\/")
BEHIND = ("", '"', "\\/x", " end", "%2Fz")


@pytest.mark.parametrize("written, in_front", [(w, p) for w in PLAIN for p in IN_FRONT] + [("raw", p) for p in A_PATH_IN_FRONT])
def test_a_file_is_blocked_whatever_stands_around_it(written, in_front):
    for kind in ("png", "jpeg", "pdf"):
        for size in (700, 702):                                    # with and without "=" at the end
            photo = PLAIN[written](base64.b64encode(FILES[kind][:size]).decode())
            for behind in BEHIND:
                out = guard(purpose="x")(lambda: in_front + photo + behind)()
                assert photo[60:300] not in out and out.count("[SANGOP_BLOCKED: media ") == 1, (kind, size, behind)


@pytest.mark.parametrize("path", A_PATH_IN_FRONT)
def test_the_text_around_the_file_stays(path):
    data = FILES["png"][:702]                                      # a multiple of 3: no "=" at the end
    out = guard(purpose="x")(lambda: f'{{"p":"{path}{base64.b64encode(data).decode()}","mail":"asha.k@example.com"}}')()
    assert out.startswith(f'{{"p":"{path}{BLOCKED.format("png")}","mail":"[PII_EMAIL_') and out.endswith(']"}')
    events = [r["record"] for r in sangop.get_ledger().rows() if r["event"] == "media_blocked"]
    assert [(e["kind"], e["size_bytes"]) for e in events] == [("png", len(data))]


def test_the_rest_of_the_file_goes_with_its_first_part():
    """The base64 up to its first escape is long enough to be recognised; what follows belongs to the same file."""
    photo = base64.b64encode(FILES["png"][:8] + b"\x00" * 300 + b"\xff" * 60 + _noise).decode()
    assert photo.index("/") >= 256
    out = guard(purpose="x")(lambda: f'"\\/img\\/{WRITTEN["php"](photo)}" end')()
    assert out == f'"\\/img\\/{BLOCKED.format("png")}" end'


def test_two_files_side_by_side_are_both_blocked():
    photo = base64.b64encode(FILES["png"][:702]).decode()
    uri = "data:image/jpeg;base64," + base64.b64encode(FILES["jpeg"][:702]).decode()
    for between in ("\\/", "%2F", " "):
        out = guard(purpose="x")(lambda: f"see {photo}{between}{uri}")()
        assert photo[60:300] not in out and uri[60:300] not in out, between


def test_a_uri_right_after_an_escaped_one_is_blocked():
    """With the escapes read, the first URI takes the beginning of the second as its data."""
    photo = WRITTEN["php"](base64.b64encode(FILES["png"][:702]).decode())
    text = f"see data:image\\/png;base64,data:image/png;base64,abcd\\/{photo} end"
    out = guard(purpose="x")(lambda: text)()
    assert out == f"see {BLOCKED.format('png')} end"


def test_a_short_file_with_many_escapes_is_blocked():
    """At least 256 characters as written, fewer when the escapes are read."""
    raw = WRITTEN["url"](base64.b64encode(FILES["png"][:8] + b"\x00" * 90 + b"\xff" * 60).decode())
    assert len(raw) >= 256 > len(escaped_view(raw)[0])
    assert guard(purpose="x")(lambda: raw)() == BLOCKED.format("png")


def test_text_with_such_escapes_is_not_media():
    path = "https:\\/\\/example.com\\/" + "a\\/b%2Fc+d\\/" * 60
    assert guard(purpose="x")(lambda: path)() == path


def test_places_in_the_view_fit_the_text():
    rng = random.Random(9)
    for _ in range(3000):
        text = "".join(rng.choices(["\\/", "\\\\/", "\\u002F", "\\u002b", "%2F", "%2b", "%3D", "a", "/", "+", "\\", "%", "é"], k=12))
        view, place = escaped_view(text)
        cuts = [place(i) for i in range(len(view) + 1)]
        assert cuts[0] == 0 and cuts[-1] == len(text) and cuts == sorted(cuts)
        assert "".join(escaped_view(text[a:b])[0] for a, b in zip(cuts, cuts[1:])) == view
        for i, (a, b) in enumerate(zip(cuts, cuts[1:])):
            assert b - a == 1 or view[i] in "/+="


def test_a_megabyte_of_escapes_is_fast():
    import timing
    sangop.configure(ledger_path=None, run_selftest=False)     # one ledger row per blocked piece: thousands here
    run = guard(purpose="x")(lambda text: text)
    for unit in ("\\/", "%2F", "a\\/", "data:image\\/png;base64,\\/", "\\" * 7):
        text = unit * (1_000_000 // len(unit))

        def measure():
            seconds = timing.cpu(run, text, 1)
            return "" if seconds <= 4 else f"{unit!r}: {seconds:.1f} s"
        assert not timing.too_slow(measure)


def test_a_megabyte_behind_a_path_is_fast():
    import timing
    sangop.configure(ledger_path=None, run_selftest=False)
    run = guard(purpose="x")(lambda text: text)
    photo = base64.b64encode(FILES["png"][:700]).decode()
    long = base64.b64encode(FILES["png"] + random.Random(6).randbytes(700_000)).decode()
    for unit in (f"\\/img\\/{long}", "\\/img\\/" + WRITTEN["php"](long), f"\\/img\\/{photo} ", "\\/img\\/" + "A" * 256 + " ",
                 "A" * 256 + "\\/"):
        text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]

        def measure():
            seconds = timing.cpu(run, text, 1)
            return "" if seconds <= 2 else f"{unit[:20]!r}: {seconds:.1f} s"
        assert not timing.too_slow(measure)
