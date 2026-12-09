#!/usr/bin/env python3
"""Make docs/assets/demo.gif (a terminal-style animation) and docs/assets/demo.txt from a real run of
examples/demo_india.py. Developer tool: needs Pillow (``pip install -e ".[demo]"``), which Sangop itself does not use.

    python scripts/make_demo_gif.py                 # -> docs/assets/demo.gif and docs/assets/demo.txt
    python scripts/make_demo_gif.py --out <folder>

The text in the frames is the command line and the captured output of that run, nothing else. The example builds its
invented values from a fixed seed, so the same code, Pillow version and font give the same GIF.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import Iterable, List, Tuple

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = "examples/demo_india.py"
COMMAND = "python " + EXAMPLE
PROMPT = "$ "

WIDTH, MARGIN, FONT_SIZE, LINE_HEIGHT = 800, 20, 15, 19
COLUMNS = 80
FONTS = ("DejaVuSansMono.ttf", "consola.ttf", "LiberationMono-Regular.ttf", "cour.ttf")
BACKGROUND, TEXT = (17, 20, 27), (214, 219, 228)
HEADING, BLOCKED, PASSED, PROMPT_COLOUR = (102, 204, 255), (255, 122, 122), (126, 211, 133), (150, 160, 175)

# milliseconds
KEY_MS, ENTER_MS, LINE_MS = 70, 900, 350
SCENE_HOLD_MS = (13000, 14000, 13000)           # time to read each scene before the next one starts


def run_example() -> str:
    """The real standard output of the example, run with this checkout's source."""
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT / "src"), env.get("PYTHONPATH")]))
    env.pop("SANGOP_DEMO_VALUES_OUT", None)
    done = subprocess.run([sys.executable, str(ROOT / EXAMPLE)], cwd=ROOT, env=env, capture_output=True, timeout=120)
    if done.returncode != 0:
        raise RuntimeError(f"{EXAMPLE} failed (exit {done.returncode}): {done.stderr.decode('utf-8', 'replace')}")
    return done.stdout.decode("utf-8").replace("\r\n", "\n")


def scenes(text: str) -> List[List[str]]:
    """The output lines, split before each "== " heading."""
    out: List[List[str]] = []
    for line in text.rstrip("\n").split("\n"):
        if not out or line.startswith("== "):
            out.append([])
        out[-1].append(line)
    return out


def load_font():
    for name in FONTS:
        try:
            return ImageFont.truetype(name, FONT_SIZE)
        except OSError:
            continue
    return ImageFont.load_default(FONT_SIZE)          # Pillow's own font; needs Pillow 10.1 or newer


def _colour(line: str):
    stripped = line.lstrip()
    if line.startswith("== "):
        return HEADING
    if stripped.startswith("BLOCKED") or "TAMPERING DETECTED" in line:
        return BLOCKED
    if stripped.startswith("PASSED") or line.startswith("verify: OK"):
        return PASSED
    return TEXT


def render(lines: List[str], rows: int, font, cell: float, cursor: bool) -> Image.Image:
    """One frame. lines[0] is the command line; characters sit on a fixed grid, also with a proportional font."""
    image = Image.new("RGB", (WIDTH, 2 * MARGIN + rows * LINE_HEIGHT), BACKGROUND)
    draw = ImageDraw.Draw(image)
    for row, line in enumerate(lines):
        colour = TEXT if row == 0 else _colour(line)
        y = MARGIN + row * LINE_HEIGHT
        for column, char in enumerate(line):
            fill = PROMPT_COLOUR if row == 0 and column < len(PROMPT) else colour
            draw.text((MARGIN + column * cell, y), char, font=font, fill=fill)
    if cursor:
        x = MARGIN + len(lines[-1]) * cell
        y = MARGIN + (len(lines) - 1) * LINE_HEIGHT
        draw.rectangle([x + 1, y + 1, x + cell - 1, y + FONT_SIZE + 1], fill=TEXT)
    return image


def frames(text: str) -> Tuple[List[Image.Image], List[int]]:
    parts = scenes(text)
    if len(parts) != len(SCENE_HOLD_MS):
        raise RuntimeError(f"expected {len(SCENE_HOLD_MS)} scenes in the output, found {len(parts)}")
    longest = max(len(line) for part in parts for line in part)
    if longest > COLUMNS:
        raise RuntimeError(f"an output line has {longest} characters; the limit is {COLUMNS}")
    font = load_font()
    cell = max(font.getlength(c) for c in "M0_")
    if 2 * MARGIN + COLUMNS * cell > WIDTH:
        raise RuntimeError("the font is too wide for the picture")
    rows = 1 + sum(len(part) for part in parts)
    images: List[Image.Image] = []
    times: List[int] = []

    def add(lines: List[str], ms: int, cursor: bool = False) -> None:
        images.append(render(lines, rows, font, cell, cursor))
        times.append(ms)

    for n in range(len(COMMAND) + 1):                          # the command being typed
        add([PROMPT + COMMAND[:n]], ENTER_MS if n == len(COMMAND) else KEY_MS, cursor=True)
    shown = [PROMPT + COMMAND]
    for part, hold in zip(parts, SCENE_HOLD_MS):               # the output, scene by scene
        for i, line in enumerate(part):
            shown.append(line)
            add(shown, hold if i == len(part) - 1 else LINE_MS)
    return images, times


def save_gif(images: List[Image.Image], times: List[int], path: Path) -> None:
    palette = images[-1].quantize(colors=64, dither=Image.Dither.NONE)   # the last frame shows every colour
    flat = [im.quantize(palette=palette, dither=Image.Dither.NONE) for im in images]
    flat[0].save(path, format="GIF", save_all=True, append_images=flat[1:], duration=times, loop=0,
                 optimize=True, disposal=1)


def main(argv: Iterable[str] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=ROOT / "docs" / "assets", help="folder for demo.gif and demo.txt")
    a = ap.parse_args(list(argv) if argv is not None else None)
    text = run_example()
    images, times = frames(text)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "demo.txt").write_bytes(text.encode("utf-8"))
    save_gif(images, times, a.out / "demo.gif")
    size = (a.out / "demo.gif").stat().st_size
    print(f"demo.gif: {size} bytes, {sum(times) / 1000:.1f} s, {images[0].width}x{images[0].height} px; demo.txt written")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
