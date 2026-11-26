"""CI parity: src/ must pass bandit exactly as the CI security job runs it (`python -m bandit -r src -q`).
bandit comes with the dev extra; without it this test skips (scripts/prepublish_check.py reports a FAIL then)."""
import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.skipif(importlib.util.find_spec("bandit") is None, reason="bandit not installed (dev extra)")
def test_src_is_bandit_clean():
    out = subprocess.run([sys.executable, "-m", "bandit", "-r", str(ROOT / "src"), "-q"],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stdout + out.stderr
