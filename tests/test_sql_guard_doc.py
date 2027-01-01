"""docs/SQL_GUARD.md: every reason code is listed, and every example query in its table is blocked with that code."""
import ast
import re
from pathlib import Path

import pytest

from sangop.sqlguard import REASON_CODES, SqlPolicy, check_sql

DOC = Path(__file__).resolve().parent.parent / "docs" / "SQL_GUARD.md"
ROW = re.compile(r"^\| `(SQL_[A-Z_]+)` \|[^|]*\| (.*?) \| (.*?) \|$")


def _rows():
    return [m.groups() for m in map(ROW.match, DOC.read_text(encoding="utf-8").splitlines()) if m]


def _policy(text):
    if text in ("default", "any"):
        return SqlPolicy()
    key, _, value = text.strip("`").partition("=")
    value = ast.literal_eval(value)
    return SqlPolicy(**{key: frozenset(value) if isinstance(value, set) else value})


def test_every_reason_code_is_in_the_table():
    assert sorted(code for code, _, _ in _rows()) == sorted(REASON_CODES)


EXAMPLES = [(c, e[1:-1], p) for c, e, p in _rows() if e.startswith("`") and e.endswith("`") and e.count("`") == 2]


def test_most_codes_have_a_runnable_example():
    assert len(EXAMPLES) >= len(REASON_CODES) - 4


@pytest.mark.parametrize("code,sql,policy", EXAMPLES, ids=[e[0] for e in EXAMPLES])
def test_doc_example_is_blocked_with_its_code(code, sql, policy):
    v = check_sql(sql, _policy(policy))
    assert (v.allowed, v.code) == (False, code)


def test_doc_names_the_first_layer():
    text = DOC.read_text(encoding="utf-8")
    for needed in ("not a permission system", "read-only database role", "statement_timeout", "experimental",
                   "is up to the database, so its permissions stay the main defence"):
        assert needed in " ".join(text.split())
