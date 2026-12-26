"""No public file (README, changelog, docs, examples, scripts, workflows, source, tests) shows a whole identifier number,
an invented one included: it may turn out to belong to somebody. That is a PAN, GSTIN, IFSC, Indian mobile, UPI ID,
checksum-valid Aadhaar or Luhn-valid card number. Show a masked form (first 2 and last 2 characters, X in between), a
Sangop token, or words instead; a test makes its values at run time (tests/synthetic.py). In Python files, text that is put
together from fixed pieces counts as written, and so does a number that lacks only its check digit. The one allowed
exception is UIDAI's own published test UID. E-mail addresses are not looked at.
"""
import ast
import functools
import importlib.util
import random
import re
import unicodedata
from pathlib import Path

import synthetic

from sangop.detectors import UPI_HANDLES, gstin_valid, luhn_valid, verhoeff_valid

ROOT = Path(__file__).resolve().parent.parent
UIDAI_TEST_UID = "999941057058"                    # UIDAI's published test UID, not a person's number
SEP = r"[ .\- \t]?"

_PAN = re.compile(r"(?<![A-Z0-9])[A-Z]{3}[ABCFGHJLPT][A-Z] ?[0-9]{4}[A-Z](?![A-Z0-9])")
_GSTIN = re.compile(r"(?<![A-Z0-9])[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z](?![A-Z0-9])")
_IFSC = re.compile(r"(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{2}[0-9]{4}(?![A-Za-z0-9])")
_MOBILE = re.compile(r"(?<![0-9])(?:(?:91|0)" + SEP + r")?[6-9](?:" + SEP + r"[0-9]){9}(?![0-9])")
_TWELVE = re.compile(r"(?<![0-9])[2-9](?:" + SEP + r"[0-9]){11}(?![0-9])")
_CARD = re.compile(r"(?<![0-9])[0-9](?:" + SEP + r"[0-9]){12,18}(?![0-9])")
_HANDLES = "|".join(sorted(UPI_HANDLES, key=len, reverse=True))
_UPI = re.compile(r"[A-Za-z0-9.\-_]{2,}@(?:" + _HANDLES + r")(?![A-Za-z0-9@]|\.[A-Za-z0-9])", re.I)
_UPI_BY_NAME = re.compile(r"\b(?:UPI|VPA)(?:[ :]| id)*([A-Za-z0-9.\-_]{2,}@[A-Za-z]{2,})(?![A-Za-z0-9@]|\.[A-Za-z0-9])", re.I)
_HASH = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9a-f]{64}|[0-9a-f]{40})(?![0-9A-Fa-f])")       # a sha256 or a git commit
_NO_CHECK_DIGIT = re.compile(r"[2-9][0-9]{10}|[3-6][0-9]{14}")
_NOT_TEXT = {".gif"}
SKIP_DIRS = {".git", ".venv", "dist", "build", "__pycache__", ".pytest_cache", ".sangop"}

_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
      [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
      [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
      [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
      [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
      [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def _verhoeff(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0 and len(set(digits)) > 1


@functools.lru_cache(maxsize=None)
def _public_files() -> list:
    """Every text file that is published. In the private repository: the files of the export plan (its other files stay
    private); in the exported copy: every file of the tree."""
    script = ROOT / "scripts" / "make_public_export.py"
    if script.is_file():
        spec = importlib.util.spec_from_file_location("_export_plan_for_identifiers", script)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        out = [ROOT / src for src, _ in mod.plan(ROOT)]
    else:
        out = [p for p in ROOT.rglob("*") if p.is_file() and not set(p.relative_to(ROOT).parts) & SKIP_DIRS]
    return sorted(p for p in out if p.suffix not in _NOT_TEXT | {".pyc", ".db"})


def _normalise(text: str) -> str:
    """Read text the way a person would: full-width forms, Indian-script digits and JSON \\u escapes become ASCII; pieces
    that SQL joins (``'98' || '76'``) become one."""
    text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)
    text = re.sub(r"' *\|\| *'", "", text)
    text = unicodedata.normalize("NFKC", text)
    return "".join(str(unicodedata.decimal(ch)) if ch.isdecimal() and not ch.isascii() else ch for ch in text)


def _found(text: str) -> list:
    text = _HASH.sub(" ", _normalise(text))
    hits = [("PAN", m.group(0)) for m in _PAN.finditer(text.upper())]
    hits += [("GSTIN", m.group(0)) for m in _GSTIN.finditer(text.upper())]
    hits += [("IFSC", m.group(0)) for m in _IFSC.finditer(text)]
    hits += [("MOBILE", m.group(0)) for m in _MOBILE.finditer(text)]
    hits += [("UPI", m.group(0)) for m in _UPI.finditer(text)] + [("UPI", m.group(1)) for m in _UPI_BY_NAME.finditer(text)]
    for m in _TWELVE.finditer(text):
        d = re.sub(r"\D", "", m.group(0))
        if _verhoeff(d) and d != UIDAI_TEST_UID:
            hits.append(("AADHAAR", m.group(0)))
    for m in _CARD.finditer(text):
        if _luhn(re.sub(r"\D", "", m.group(0))):
            hits.append(("CARD", m.group(0)))
    return hits


def _fixed(node):
    """The text an expression made of fixed pieces gives ("98" + "76", "11" * 7, f"98{'76'}", "".join([...])), or None."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = _fixed(node.left), _fixed(node.right)
        return None if a is None or b is None else a + b
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        a, b = _fixed(node.left), getattr(node.right, "value", None)
        return a * b if a is not None and type(b) is int and 0 <= b <= 40 else None
    if isinstance(node, ast.JoinedStr):
        parts = [_fixed(v.value if isinstance(v, ast.FormattedValue) else v) for v in node.values]
        return None if None in parts else "".join(parts)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join" and len(node.args) == 1
            and isinstance(node.args[0], (ast.List, ast.Tuple))):
        sep, parts = _fixed(node.func.value), [_fixed(e) for e in node.args[0].elts]
        return None if sep is None or None in parts else sep.join(parts)
    return None


def _found_in_python(source: str) -> list:
    """``(line, kind, value)`` for text that the code puts together from fixed pieces."""
    out = []
    for node in ast.walk(ast.parse(source)):
        text = _fixed(node)
        if text is not None:
            out += [(node.lineno, kind, value) for kind, value in _found(text)]
            if _NO_CHECK_DIGIT.fullmatch(text):
                out.append((node.lineno, "NUMBER WITHOUT ITS CHECK DIGIT", text))
    return out


def test_the_checksums_are_right():
    rng = random.Random(41)
    for _ in range(5000):
        d = "".join(rng.choices("0123456789", k=12))
        assert _verhoeff(d) == verhoeff_valid(d)
        assert _luhn(d) == (luhn_valid(d) and len(set(d)) > 1)


def test_the_made_values_are_what_they_should_be():
    """tests/synthetic.py: right form, right check digit, different from each other, the same on every run."""
    for n in range(50):
        for make, kind in ((synthetic.pan, "PAN"), (synthetic.gstin, "GSTIN"), (synthetic.ifsc, "IFSC"), (synthetic.mobile, "MOBILE"),
                           (synthetic.upi, "UPI"), (synthetic.aadhaar, "AADHAAR"), (synthetic.card, "CARD")):
            value = make(n)
            right = (kind, value) in _found(f"x {value} y") and value == make(n) != make(n + 1)
            assert right, (kind, n)
        assert gstin_valid(synthetic.gstin(n)) and synthetic.aadhaar(n, start="23").startswith("23")
        assert len(synthetic.card(n, size=15, start="37")) == 15


def test_the_checker_finds_what_it_should():
    pan, mobile, aadhaar, card = synthetic.pan(), synthetic.mobile(), synthetic.aadhaar(), synthetic.card()
    first = f"\\u003{mobile[0]}"
    sample = f"x {pan.lower()} y {synthetic.cut(mobile, (5, 5))} z {aadhaar} w {card} and {first}{mobile[1:]}"
    assert sorted({k for k, _ in _found(sample)}) == ["AADHAAR", "CARD", "MOBILE", "PAN"]
    for text in (mobile, "0" + mobile, "91" + mobile, f"+91-{mobile}", f"'{mobile[:2]}' || '{mobile[2:]}'"):
        assert [k for k, _ in _found(text)].count("MOBILE") == 1
    for text in (synthetic.upi(), f"{mobile}@ybl", f"UPI: {synthetic.upi(handle='newbank')}"):
        assert "UPI" in [k for k, _ in _found(text)]
    assert _found("masked: 98XXXXXX10 ABXXXXXX4F 99XXXXXXXX58 98XXXXXX10@newapp " + UIDAI_TEST_UID) == []
    assert _found("sha256 " + "ab" + mobile + "c" * 52) == [] == _found("uses: actions/x@" + "ab" + mobile + "c" * 28)
    assert _found("deploy@localhost asha@example.com asha@oksbi.example.com") == []


def test_the_checker_sees_a_number_written_in_pieces():
    m, a = synthetic.mobile(), synthetic.aadhaar()
    for code in (f"x = '{m[:4]}' + '{m[4:]}'", f"x = 'a {m[:4]}' '{m[4:]}'", f"x = f\"{m[:3]}{{'{m[3:]}'}}\"",
                 f"x = ''.join(['{m[:5]}', '{m[5:]}'])", f"x = '{a[:6]}' + '{a[6:]}'", "x = '4' + '1' * 15", f"x = '{a[:11]}'"):
        assert _found_in_python(code), "a number in pieces was not seen"
    assert _found_in_python(f"x = '{m[:4]}' + y; z = '12345678901'; u = '{UIDAI_TEST_UID}'") == []


def test_every_kind_of_public_file_is_read():
    names = {p.relative_to(ROOT).as_posix() for p in _public_files()}
    assert {"README.md", "SECURITY.md", "docs/AUDIT_LEDGER.md", "scripts/prepublish_check.py", "bench/bench.py", "pyproject.toml",
            "tests/conftest.py", "tests/synthetic.py", "examples/ledger_verify.py", "src/sangop/demo.py", "docs/assets/demo.txt",
            "scripts/make_demo_gif.py"} <= names
    assert names & {"CHANGELOG_PUBLIC.md", "CHANGELOG.md"} and len(names) > 100
    assert any(n.endswith((".yml", ".yml.disabled")) for n in names)


def test_public_docs_and_examples_show_no_identifier_shaped_value():
    bad = []
    for path in _public_files():
        name, text = path.relative_to(ROOT).as_posix(), path.read_text(encoding="utf-8")
        hits = [(n, kind, value) for n, line in enumerate(text.splitlines(), 1) for kind, value in _found(line)]
        if path.suffix == ".py":
            hits += _found_in_python(text)
        bad += sorted({f"{name}:{n}: {kind} {value[:2]}...{value[-2:]}" for n, kind, value in hits})
    assert not bad, f"{len(bad)} whole identifiers in public files:\n" + "\n".join(bad)
