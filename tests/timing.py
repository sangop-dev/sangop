"""Speed checks that a busy machine does not fail by chance. Not a test file.

A limit stays as strict as it is; only a measurement that does not fit is made again, up to three times in all. A step that
is really quadratic is too slow every time (``test_escapes_2027_1.py`` shows it with a slow function made for that).
"""
import gc
import sys
import time

TRIES = 3
ROOM = 0.25 if sys.platform == "win32" else 0.1                 # seconds: the clock is coarse


def cpu(fn, text, rounds=2):
    """Mean CPU time of one call. Not the shortest: Windows counts CPU time in steps of 16 ms."""
    gc.collect()
    t = time.process_time()
    for _ in range(rounds):
        fn(text)
    return (time.process_time() - t) / rounds


def too_slow(measure):
    """``measure()`` returns "" when the time fits its limit, else what was too slow. Returns "" as soon as one of three
    measurements fits, else all three messages."""
    said = []
    for _ in range(TRIES):
        said.append(measure())
        if not said[-1]:
            return ""
    return "; ".join(said)


def not_linear(fn, text, quarter, rounds=2):
    """"" when ``text`` takes less than 8 times as long as ``quarter``, a fourth of it (linear: 4, quadratic: 16)."""
    whole, part = cpu(fn, text, rounds), cpu(fn, quarter, 4)
    return "" if whole < 8 * part + ROOM else f"{whole:.3f} s, and {part:.3f} s for a fourth of the text"
