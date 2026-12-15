"""Public Markdown files do not name another company's PII product or the company itself.

Scanned: README.md, SECURITY.md, SHARED_RESPONSIBILITY.md, CHANGELOG_PUBLIC.md (published as CHANGELOG.md),
docs/**/*.md (except the private *_HI.md files) and examples/**/*.md. src/ and tests/ are not scanned (MIME type names
of Office formats are fine there). Write "an NER-based PII tool" instead.
"""
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BANNED = ("pres" + "idio", "micro" + "soft")          # split, so this file does not trip a scan of its own text


def _public_markdown():
    files = [ROOT / n for n in ("README.md", "SECURITY.md", "SHARED_RESPONSIBILITY.md", "CHANGELOG_PUBLIC.md",
                                "CHANGELOG.md") if (ROOT / n).is_file()]
    files += [p for p in (ROOT / "docs").rglob("*.md") if not p.name.endswith("_HI.md")] if (ROOT / "docs").is_dir() else []
    files += sorted((ROOT / "examples").rglob("*.md")) if (ROOT / "examples").is_dir() else []
    return sorted(set(files))


def _scanned():
    # in the private repository CHANGELOG.md is the private history (not published); in the public copy it is the
    # published changelog
    private_repo = (ROOT / "CHANGELOG_PUBLIC.md").is_file()
    return [p for p in _public_markdown() if not (private_repo and p.name == "CHANGELOG.md" and p.parent == ROOT)]


def test_there_are_files_to_scan():
    names = {p.name for p in _scanned()}
    assert "README.md" in names and len(names) > 5


@pytest.mark.parametrize("path", _scanned(), ids=lambda p: p.relative_to(ROOT).as_posix())
def test_no_product_or_company_name(path):
    text = path.read_text(encoding="utf-8").lower()
    assert not [w for w in BANNED if w in text], path.relative_to(ROOT).as_posix()
