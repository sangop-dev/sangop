"""``configure()`` closes the ledger before; calls that run in other threads at that moment must not touch the closed
file (it crashed the interpreter), and must not lose their event."""
import subprocess
import sys
import threading

import pytest

import sangop
from sangop import AuditLedger, guard
from sangop.audit import LedgerError

SCRIPT = """
import sys, threading, time, sangop
folder, workers, files = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
sangop.configure(ledger_path=folder + "/0.db")
stop, raised, calls = [], [], []

@sangop.guard(purpose="x")
def tool():
    return {"a": 1}

def work():
    n = 0
    while not stop:
        try:
            tool()
            n += 1
        except BaseException as e:
            raised.append(repr(e))
    calls.append(n)

threads = [threading.Thread(target=work) for _ in range(workers)]
for t in threads:
    t.start()
for i in range(20):
    sangop.configure(ledger_path=f"{folder}/{i % files}.db")
    time.sleep(0.01)
stop.append(1)
for t in threads:
    t.join(60)
assert not any(t.is_alive() for t in threads), "a thread hangs"
sangop.configure(ledger_path=None)
rows = 0
for i in range(files):
    led = sangop.AuditLedger(f"{folder}/{i}.db", read_only=True)
    report = led.verify_report()
    assert report["ok"], report
    rows += led.summary()["events"].get("tool_call", 0)
    led.close()
assert not raised, raised[:3]
assert rows == sum(calls) > 0, (rows, calls)
print("alive")
"""


@pytest.mark.parametrize("files", (1, 2))
@pytest.mark.parametrize("workers", (2, 6))
def test_configure_again_and_again_while_tools_run(workers, files, tmp_path):
    done = subprocess.run([sys.executable, "-c", SCRIPT, str(tmp_path), str(workers), str(files)], capture_output=True, text=True,
                          timeout=300)
    assert (done.returncode, done.stdout.strip()) == (0, "alive"), done.stderr[-1500:]


def test_a_closed_ledger_takes_no_row(tmp_path):
    led = AuditLedger(str(tmp_path / "a.db"))
    led.append("x", {})
    led.close()
    with pytest.raises(LedgerError, match="closed"):
        led.append("x", {})
    led.close()                                                  # a second close is harmless


def test_close_waits_for_the_row_that_is_being_written(tmp_path):
    led = AuditLedger(str(tmp_path / "a.db"))
    closed = threading.Event()
    with led._lock:
        t = threading.Thread(target=lambda: (led.close(), closed.set()))
        t.start()
        assert not closed.wait(0.3)
    t.join(10)
    assert closed.is_set()


def test_a_ledger_that_cannot_be_opened_leaves_everything_as_it_was(tmp_path):
    sangop.configure(ledger_path=str(tmp_path / "a.db"))
    ledger, vault = sangop.get_ledger(), sangop.get_vault()
    (tmp_path / "folder").mkdir()
    with pytest.raises(Exception):
        sangop.configure(ledger_path=str(tmp_path / "folder"))
    assert sangop.get_ledger() is ledger and sangop.get_vault() is vault
    assert guard(purpose="x")(lambda: 1)() == 1                  # it still works, and still writes
    assert ledger.tail(1)[0]["event"] == "tool_call"


def test_a_call_that_began_before_writes_to_the_new_ledger(tmp_path):
    sangop.configure(ledger_path=str(tmp_path / "a.db"))

    @guard(purpose="x")
    def tool():
        sangop.configure(ledger_path=str(tmp_path / "b.db"))
        return 1
    assert tool() == 1
    assert sangop.get_ledger().tail(1)[0]["event"] == "tool_call"
