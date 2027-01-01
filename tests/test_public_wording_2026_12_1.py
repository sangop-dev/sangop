"""TASK-066b (outside review, 14 Dec 2026): the public text says no more than the default behaviour does.
Text checks only; no network, no personal data."""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def _flat(text: str) -> str:
    return " ".join(text.split())


def _slug(heading: str) -> str:
    """GitHub's anchor for a heading."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def _anchors(markdown: str) -> set:
    without_code = re.sub(r"(?ms)^```.*?^```", "", markdown)
    return {_slug(h) for h in re.findall(r"(?m)^#{1,6} +(.+)$", without_code)}


def test_every_readme_link_to_a_readme_section_finds_its_heading():
    text = _read("README.md")
    links = set(re.findall(r"\]\(#([^)\s]+)\)", text))
    assert "security-model-read-before-use" in links
    assert not links - _anchors(text)
    assert "read-this-first" not in text


def test_headline_and_description_claim_a_guard_not_a_boundary():
    readme, pyproject = _read("README.md"), _read("pyproject.toml")
    assert "trust boundary" not in readme.lower() and "trust boundary" not in pyproject.lower()
    description = re.search(r'(?m)^description = "([^"]+)"', pyproject).group(1)
    assert len(description) <= 200
    assert "tools you wrap" in description and "tamper-evident with a key and anchor" in description
    assert "counts and reason codes, not the masked values" in _flat(readme)


def test_tamper_evident_is_never_said_without_the_key_and_anchor():
    for name in ("README.md", "pyproject.toml", "docs/CERT_IN_AGENT_LOGGING.md",
                 "docs/CERTIN_CIAD_2026_0049_MAPPING.md"):
        text = _flat(_read(name)).replace("*", "")
        for m in re.finditer("tamper-evident", text):
            around = text[max(0, m.start() - 40):m.end() + 110]
            assert "key" in around.lower() and "anchor" in around, (name, around)


def test_old_versions_are_named_as_pre_release():
    flat = _flat(_read("README.md"))
    assert ("pre-release (private) versions 0.1.3 and 0.1.4, before the first public release 2026.11.0") in flat


def test_security_policy_states_known_limits():
    assert "an engineering aid with known limits" in _flat(_read("SECURITY.md"))


def test_test_count_in_readme_is_close_to_this_tree():
    """The README names how many test cases there are; a public export has exactly the public ones, the private
    repository has some more."""
    said = int(re.search(r"the full suite \(about ([\d,]+) test cases", _flat(_read("README.md"))).group(1).replace(",", ""))
    run = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", "tests"], cwd=ROOT,
                         capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    here = int(re.search(r"(?m)^(\d+)(?:/\d+)? tests collected", run.stdout).group(1))
    assert said <= here <= said * 1.4, (said, here)
