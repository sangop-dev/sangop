"""``sangop scan`` says which files it did not read and why; a wrong argument gives one line and exit code 2, no traceback."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import synthetic

import sangop
from sangop import cli

ROOT = Path(__file__).resolve().parent.parent
KEY = "gh" + "p_" + "Zy9Xw8Vu7Ts6" * 3
TEXT = f"first line\ntoken = {KEY}\nनाम {synthetic.aadhaar(4)}\n"


def _cli(*args, cwd=None, **env):
    full = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT / "src"), os.environ.get("PYTHONPATH", "")]), **env}
    return subprocess.run([sys.executable, "-m", "sangop.cli", *args], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", stdin=subprocess.DEVNULL, timeout=60, cwd=cwd, env=full)


@pytest.fixture
def place(tmp_path):
    """An empty folder: the ledger of the tests lies in ``tmp_path``."""
    (tmp_path / "place").mkdir()
    return tmp_path / "place"


def _scan(capsys, *args):
    code = cli.main(["scan", *map(str, args)])
    return code, capsys.readouterr().out


@pytest.mark.parametrize("codec", ["utf-16", "utf-32", "utf-8-sig", "utf-16-be with a mark", "utf-32-be with a mark"])
def test_scan_reads_files_with_a_byte_order_mark(codec, place, capsys):
    name = codec.split()[0]
    (place / "a.txt").write_bytes((("\ufeff" if " " in codec else "") + TEXT).encode(name))
    code, out = _scan(capsys, place / "a.txt", "--json")
    got = json.loads(out)
    assert code == 1 and got["files_scanned"] == 1 and got["files_skipped"] == 0
    assert [(f["kind"], f["line"]) for f in got["findings"]] == [("SECRET_GITHUB", 2), ("AADHAAR", 3)]


def _folder(place):
    (place / "ok.txt").write_text(TEXT, encoding="utf-8")
    (place / "big.log").write_bytes(b"x\n" * (cli.MAX_BYTES // 2 + 1))
    (place / "picture.png").write_bytes(b"\x89PNG\0\0" + TEXT.encode())
    (place / "nomark.txt").write_bytes(TEXT.encode("utf-16-le"))
    (place / "dist").mkdir()
    (place / "dist" / "bundle.js").write_text(TEXT, encoding="utf-8")
    return place


def test_scan_says_what_it_left_out(place, capsys):
    code, out = _scan(capsys, _folder(place))
    assert code == 1
    assert "Scanned 1 file(s)" in out
    assert "NOT scanned: 3 file(s): 2 binary" in out and "1 larger than 2 MB" in out
    assert "NOT looked into: 1 folder(s): dist" in out


def _says_the_link(place, capsys):
    code, out = _scan(capsys, place)
    assert code == 0 and "Scanned 1 file(s)" in out and "NOT looked into: 1 folder(s): shared (link)" in out
    assert json.loads(_scan(capsys, place, "--json")[1])["folders_skipped"] == [str(place / "shared")]


def test_scan_says_that_it_did_not_follow_a_link_to_a_folder(place, capsys, monkeypatch):
    """Making a link needs a right that Windows users often do not have, so here the folder only says that it is one."""
    folder, real = place / "shared", os.path.islink
    folder.mkdir()
    (folder / "b.txt").write_text("x", encoding="utf-8")
    (place / "a.txt").write_text("x", encoding="utf-8")
    monkeypatch.setattr(os.path, "islink", lambda path: os.fspath(path) == str(folder) or real(path))
    _says_the_link(place, capsys)


def test_scan_says_that_it_did_not_follow_a_real_link(place, capsys, tmp_path_factory):
    target = tmp_path_factory.mktemp("elsewhere")
    (target / "b.txt").write_text("x", encoding="utf-8")
    (place / "a.txt").write_text("x", encoding="utf-8")
    try:
        os.symlink(target, place / "shared", target_is_directory=True)
    except OSError:
        pytest.skip("this user may not make links")
    _says_the_link(place, capsys)


def test_scan_says_it_in_json_too(place, capsys):
    code, out = _scan(capsys, _folder(place), "--json")
    got = json.loads(out)
    assert (code, got["files_scanned"], got["files_skipped"]) == (1, 1, 3)
    assert {(Path(s["file"]).name, s["reason"]) for s in got["skipped"]} == {
        ("big.log", "larger than 2 MB"), ("picture.png", "binary, or UTF-16/UTF-32 without a byte order mark"),
        ("nomark.txt", "binary, or UTF-16/UTF-32 without a byte order mark")}
    assert [Path(p).name for p in got["folders_skipped"]] == ["dist"]


def test_skipped_files_do_not_change_the_exit_code(place, capsys):
    (place / "picture.png").write_bytes(b"\0" + TEXT.encode())
    code, out = _scan(capsys, place)
    assert code == 0 and "Scanned 0 file(s)" in out and "NOT scanned: 1 file(s)" in out


def test_nothing_is_said_when_nothing_was_left_out(place, capsys):
    (place / "a.txt").write_text("hello", encoding="utf-8")
    assert "NOT" not in _scan(capsys, place)[1]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="this system has no FIFO files")
@pytest.mark.parametrize("direct", (True, False))
def test_scan_does_not_wait_for_a_fifo(direct, place):
    os.mkfifo(place / "pipe")
    done = _cli("scan", str(place / "pipe" if direct else place))
    assert done.returncode == 0 and "1 not a regular file" in done.stdout


def test_a_special_file_is_not_opened(place, capsys, monkeypatch):
    (place / "a.txt").write_text(TEXT, encoding="utf-8")
    monkeypatch.setattr(cli.stat, "S_ISREG", lambda mode: False)
    code, out = _scan(capsys, place)
    assert code == 0 and "1 not a regular file" in out


def test_a_file_that_cannot_be_read_is_named_as_such(place, capsys, monkeypatch):
    (place / "a.txt").write_text(TEXT, encoding="utf-8")

    def refuse(*a, **k):
        raise PermissionError(13, "no")
    monkeypatch.setattr("builtins.open", refuse)
    code, out = _scan(capsys, place)
    monkeypatch.undo()
    assert code == 0 and "1 could not be read" in out


def test_a_file_name_the_terminal_cannot_show(place):
    (place / "नाम.txt").write_text(TEXT, encoding="utf-8")
    done = _cli("scan", str(place), PYTHONIOENCODING="ascii")
    assert done.returncode == 1 and "Traceback" not in done.stderr and "SECRET_GITHUB" in done.stdout


@pytest.fixture
def ledger(tmp_path):
    path = tmp_path / "l.db"
    sangop.configure(ledger_path=str(path))
    sangop.guard(purpose="x")(lambda: 1)()
    sangop.configure(ledger_path=None, run_selftest=False)
    return path


WRONG = {
    "export to a folder that is not there": ["export", "--out", "no/such/folder/x.jsonl"],
    "export to a folder": ["export", "--out", "."],
    "a negative number of rows": ["tail", "-n", "-1"],
    "far too many rows": ["tail", "-n", "99999999999999999999"],
    "a time before year 1 in UTC": ["export", "--since", "0001-01-01T00:00:00+14:00"],
    "a time after year 9999 in UTC": ["summary", "--since", "9999-12-31T23:59:59-10:00"],
}


@pytest.mark.parametrize("wrong", WRONG)
def test_a_wrong_audit_argument_gives_one_line(wrong, ledger):
    done = _cli("audit", *WRONG[wrong], "--db", str(ledger), cwd=ledger.parent)
    assert (done.returncode, done.stdout) == (2, "")
    assert len(done.stderr.strip().splitlines()) == 1 and "Traceback" not in done.stderr, done.stderr


def test_rows_that_are_there(ledger):
    done = _cli("audit", "tail", "-n", "9223372036854775807", "--db", str(ledger))
    assert done.returncode == 0 and len(done.stdout.splitlines()) == 2
    assert _cli("audit", "tail", "-n", "0", "--db", str(ledger)).stdout == ""


@pytest.mark.parametrize("env", [{"SANGOP_LEDGER_KEY": "short"}, {"TMPDIR": "/no/such", "TEMP": "/no/such", "TMP": "/no/such"}])
def test_demo_with_a_setting_it_cannot_use(env, tmp_path):
    done = _cli("demo", cwd=tmp_path, **env)
    if "TMPDIR" in env and done.returncode == 0:
        return                                                   # Python found another temporary folder
    assert done.returncode == 2 and "Traceback" not in done.stderr
    assert len(done.stderr.strip().splitlines()) == 1 and done.stderr.startswith("sangop demo: ")


@pytest.mark.parametrize("encoding", ("ascii", "cp1252"))
def test_demo_on_a_terminal_with_few_characters(encoding, tmp_path):
    done = _cli("demo", cwd=tmp_path, PYTHONIOENCODING=encoding)
    assert done.returncode == 0 and "Traceback" not in done.stderr
