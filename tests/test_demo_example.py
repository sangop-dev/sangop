"""examples/demo_india.py does what the README's demo shows: it masks the invented values, blocks the destructive SQL,
detects the edited ledger row, prints no raw value and leaves nothing behind. docs/assets/demo.txt (the text the GIF
is made from) is that output and holds no whole identifier. Pillow is not needed here. Synthetic values only, built at
run time by the example.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from test_public_docs_no_identifiers import _found, _public_files

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "demo_india.py"
ASSETS = ROOT / "docs" / "assets"
SECRET_FIELDS = ("aadhaar", "pan", "phone", "email", "api_key")


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    work, temp = tmp_path_factory.mktemp("work"), tmp_path_factory.mktemp("temp")
    values = tmp_path_factory.mktemp("values") / "values.json"
    env = dict(os.environ, PYTHONIOENCODING="utf-8", SANGOP_DEMO_VALUES_OUT=str(values),
               TMPDIR=str(temp), TEMP=str(temp), TMP=str(temp))
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT / "src"), env.get("PYTHONPATH")]))
    done = subprocess.run([sys.executable, str(EXAMPLE)], cwd=work, env=env, capture_output=True, text=True,
                          encoding="utf-8", timeout=120)
    return done, json.loads(values.read_text(encoding="utf-8")), work, temp


def _scene(output: str, number: int) -> str:
    parts = {p[0]: p for p in output.split("== ")[1:]}
    return parts[str(number)]


def test_the_example_runs_and_leaves_nothing_behind(run):
    done, _, work, temp = run
    assert done.returncode == 0, done.stderr
    assert done.stderr == ""
    assert list(work.iterdir()) == [] and list(temp.iterdir()) == []


def test_scene_1_shows_a_token_for_every_value(run):
    scene = _scene(run[0].stdout, 1)
    for field, kind in (("aadhaar", "PII_AADHAAR"), ("pan", "PII_PAN"), ("phone", "PII_PHONE_IN"),
                        ("email", "PII_EMAIL"), ("api_key", "PII_SECRET_OPENAI")):
        line = next(ln for ln in scene.splitlines() if ln.startswith(field + " "))
        assert re.search(r"-> \[" + kind + r"_[0-9a-f]{16}\]$", line), field


def test_scene_2_blocks_drop_and_delete_without_where_and_passes_the_select(run):
    lines = _scene(run[0].stdout, 2).splitlines()
    verdict = {ln[len("agent: "):]: lines[i + 1].strip() for i, ln in enumerate(lines) if ln.startswith("agent: ")}
    assert verdict["DROP TABLE customers;"].startswith("BLOCKED:") and "(DROP)" in verdict["DROP TABLE customers;"]
    delete = verdict["DELETE FROM customers;"]
    assert delete.startswith("BLOCKED:") and "(DELETE)" in delete
    assert verdict["SELECT id, city FROM customers LIMIT 10"].startswith("PASSED")
    assert "queries that reached the database: 1 of 3" in lines


def test_scene_3_verifies_the_ledger_and_detects_the_edited_row(run):
    scene = _scene(run[0].stdout, 3)
    assert "verify: OK (keyed)" in scene
    assert re.search(r"verify: TAMPERING DETECTED - hash mismatch at id=\d+", scene)


def test_no_raw_value_of_the_run_is_in_the_output(run):
    done, values, _, _ = run
    printed = (done.stdout + done.stderr).replace("...", " ")     # the dots that mark a cut value
    assert set(SECRET_FIELDS) <= set(values)
    for field in SECRET_FIELDS:
        value = values[field]
        assert len(value) >= 10, field
        # not the whole value, and no more than its first four characters
        assert value[:5] not in printed and value[-5:] not in printed, field
    assert _found(printed) == []


def test_demo_txt_is_the_current_output_and_the_lines_fit_80_columns(run):
    text = (ASSETS / "demo.txt").read_text(encoding="utf-8")
    assert text == run[0].stdout, "run: python scripts/make_demo_gif.py"
    assert len(text.splitlines()) <= 40 and max(map(len, text.splitlines())) <= 80
    assert text.isascii()


def test_demo_txt_has_no_whole_identifier():
    path = ASSETS / "demo.txt"
    assert path in _public_files()                      # the public-docs identifier check reads it too
    text = path.read_text(encoding="utf-8")
    assert _found(text) == []
    assert not re.search(r"sk-(?:proj-)?[A-Za-z0-9]{16,}|[A-Za-z0-9._]+@[A-Za-z0-9.]+\.[a-z]{2,}", text)


def test_the_gif_is_small_and_the_readme_shows_it():
    data = (ASSETS / "demo.gif").read_bytes()
    assert data[:6] == b"GIF89a" and len(data) <= 1_500_000
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "](" + GIF_URL + ")" in readme and "python examples/demo_india.py" in readme


GIF_URL = "https://raw.githubusercontent.com/sangop-dev/sangop/main/docs/assets/demo.gif"


def test_readme_has_no_relative_image_links():
    """PyPI shows the README without the repository's files: every image must be an absolute https URL."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    images = re.findall(r"!\[[^\]]*\]\(\s*<?([^)\s>]+)", readme)
    images += re.findall(r"<img\b[^>]*\bsrc\s*=\s*[\"']?([^\"'\s>]+)", readme, flags=re.IGNORECASE)
    assert images, "no image found: the pattern is wrong"
    assert [u for u in images if not u.startswith("https://")] == []
