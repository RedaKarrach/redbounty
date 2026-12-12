"""Draw a terminal GIF from ANSI-coloured output (the same helper as in mcpot and detforge).

    from termgif import Scene, build
    build([Scene(title, cmd, ansi_text, intro=None)], "out.gif")

Each scene: a blinking prompt, the command typed, the output revealed a few lines at
a time, then a hold. Colours come from the 16-colour SGR codes rich emits with
color_system="standard" (or FORCE_COLOR=1 on a pipe). Needs Pillow and a monospace TTF.
"""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

COLS = 86
FONT_SIZE = 14
LINE_H = 18
PAD_X, PAD_Y, BAR_H = 18, 14, 34
BG, BAR, TEXT, CURSOR = (12, 6, 8), (30, 14, 18), (236, 228, 222), (255, 90, 72)
PALETTE = {
    30: (60, 60, 64),
    31: (255, 107, 107),
    32: (79, 209, 161),
    33: (245, 196, 81),
    34: (130, 170, 255),
    35: (199, 146, 234),
    36: (127, 215, 255),
    37: (230, 225, 216),
    90: (124, 120, 115),
    91: (255, 130, 130),
    92: (110, 230, 180),
    93: (250, 210, 110),
    94: (150, 185, 255),
    95: (215, 170, 245),
    96: (160, 225, 255),
    97: (245, 242, 236),
}
SGR = re.compile(r"\x1b\[([0-9;]*)m")
OTHER_ESC = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

Seg = tuple[str, tuple[int, int, int], bool]


def _font(bold: bool = False) -> ImageFont.FreeTypeFont:
    # (regular, bold) monospace fonts with box-drawing characters, first found wins
    for regular, heavy in [
        ("C:/Windows/Fonts/CascadiaMono.ttf", None),
        ("C:/Windows/Fonts/consola.ttf", "C:/Windows/Fonts/consolab.ttf"),
        (
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        ),
        ("/System/Library/Fonts/Menlo.ttc", None),
    ]:
        if Path(regular).exists():
            if bold and heavy and Path(heavy).exists():
                return ImageFont.truetype(heavy, FONT_SIZE)
            f = ImageFont.truetype(regular, FONT_SIZE)
            if bold and "Cascadia" in regular:
                # not every build of the font is variable; regular weight is fine then
                with contextlib.suppress(OSError, ValueError):
                    f.set_variation_by_name("Bold")
            return f
    raise SystemExit("no monospace font found; install DejaVu Sans Mono")


FONT, FONT_B = _font(), _font(bold=True)
CHAR_W = FONT.getlength("M")


def xterm256(n: int) -> tuple[int, int, int]:
    """RGB of an xterm 256-colour index."""
    if n < 16:
        base = [30, 31, 32, 33, 34, 35, 36, 37, 90, 91, 92, 93, 94, 95, 96, 97]
        return PALETTE[base[n]]
    if n < 232:
        n -= 16
        steps = [0, 95, 135, 175, 215, 255]
        return (steps[n // 36], steps[n // 6 % 6], steps[n % 6])
    level = 8 + (n - 232) * 10
    return (level, level, level)


def parse_ansi(text: str) -> list[list[Seg]]:
    lines: list[list[Seg]] = []
    text = re.sub(r"\x1b\[\?25[lh]", "", text)  # cursor show/hide from a live status
    for line in text.replace("\r\n", "\n").split("\n"):
        line = OTHER_ESC.sub(lambda m: m.group(0) if m.group(0).endswith("m") else "", line)
        if "\r" in line:
            line = line.rsplit("\r", 1)[
                -1
            ]  # a live status overwrote itself; keep what was drawn last
        if re.match(r"^(\x1b\[[0-9;]*m)*\s*[⠀-⣿]", line):
            continue  # a spinner frame
        segs: list[Seg] = []
        color, bold, pos = TEXT, False, 0
        for m in SGR.finditer(line):
            if m.start() > pos:
                segs.append((line[pos : m.start()], color, bold))
            codes = [int(code or 0) for code in (m.group(1) or "0").split(";")]
            i = 0
            while i < len(codes):
                c = codes[i]
                if c == 0:
                    color, bold = TEXT, False
                elif c == 1:
                    bold = True
                elif c == 2:
                    color = PALETTE[90]
                elif c == 39:
                    color = TEXT
                elif c == 38 and codes[i + 1 : i + 2] == [2]:
                    color = (codes[i + 2], codes[i + 3], codes[i + 4])
                    i += 4
                elif c == 38 and codes[i + 1 : i + 2] == [5]:
                    color = xterm256(codes[i + 2])
                    i += 2
                elif c in PALETTE:
                    color = PALETTE[c]
                i += 1
            pos = m.end()
        if pos < len(line):
            segs.append((line[pos:], color, bold))
        lines.append(segs)
    while lines and not "".join(t for t, _, _ in lines[-1]).strip():
        lines.pop()
    return lines


def wrap_rows(rows: list[list[Seg]], cols: int) -> list[list[Seg]]:
    """Break rows longer than ``cols`` the way a terminal of that width wraps them."""
    out: list[list[Seg]] = []
    for row in rows:
        line: list[Seg] = []
        used = 0
        for text, color, bold in row:
            while text:
                room = cols - used
                if room == 0:
                    out.append(line)
                    line, used = [], 0
                    room = cols
                part, text = text[:room], text[room:]
                line.append((part, color, bold))
                used += len(part)
        out.append(line)
    return out


def plain(row: list[Seg]) -> str:
    return "".join(t for t, _, _ in row)


def draw_frame(
    rows: list[list[Seg]], height_lines: int, title: str, cols: int = COLS
) -> Image.Image:
    w = int(PAD_X * 2 + CHAR_W * cols)
    h = BAR_H + PAD_Y * 2 + LINE_H * height_lines
    img = Image.new("RGB", (w, h), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, w, BAR_H], fill=BAR)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([14 + i * 20, 11, 26 + i * 20, 23], fill=c)
    d.text((w / 2 - FONT.getlength(title) / 2, 8), title, font=FONT, fill=TEXT)
    y = BAR_H + PAD_Y
    visible = rows[-height_lines:] if len(rows) > height_lines else rows
    for segs in visible:
        x = PAD_X
        for text, color, bold in segs:
            d.text((x, y), text, font=FONT_B if bold else FONT, fill=color)
            x += FONT.getlength(text)
        y += LINE_H
    return img


def prompt_row(cmd: str, cursor: bool, user: str) -> list[Seg]:
    row: list[Seg] = [(user + " ", PALETTE[32], False), (cmd, TEXT, False)]
    if cursor:
        row.append(("█", CURSOR, False))
    return row


@dataclass
class Scene:
    title: str
    cmd: str
    ansi: str
    intro: str | None = None
    hold: int = 16
    user: str = "reda@laptop:~/demo$"


def build(
    scenes: list[Scene],
    out: str | Path,
    height: int | None = None,
    cols: int = COLS,
    wrap: int | None = None,
) -> None:
    parsed = [parse_ansi(s.ansi) for s in scenes]
    if wrap:
        parsed = [wrap_rows(rows, wrap) for rows in parsed]
    # never clip: widen the window to the longest line a scene actually produced
    longest = max((len(plain(r)) for rows in parsed for r in rows), default=0)
    cols = max(cols, longest + 1)
    if height is None:
        height = (
            max(len(rows) + (2 if s.intro else 1) for rows, s in zip(parsed, scenes, strict=True))
            + 1
        )
    frames: list[Image.Image] = []
    durations: list[int] = []
    for s, rows in zip(scenes, parsed, strict=True):
        base: list[list[Seg]] = [[(s.intro, PALETTE[90], False)]] if s.intro else []
        for cur in (True, False, True):
            frames.append(draw_frame([*base, prompt_row("", cur, s.user)], height, s.title, cols))
            durations.append(260)
        for i in range(1, len(s.cmd) + 1):
            frames.append(
                draw_frame([*base, prompt_row(s.cmd[:i], True, s.user)], height, s.title, cols)
            )
            durations.append(70 if len(s.cmd) > 30 else 110)
        frames.append(draw_frame([*base, prompt_row(s.cmd, False, s.user)], height, s.title, cols))
        durations.append(350)
        shown = [*base, prompt_row(s.cmd, False, s.user)]
        step = 3 if len(rows) > 24 else 2
        for i in range(0, len(rows), step):
            shown = [*base, prompt_row(s.cmd, False, s.user), *rows[: i + step]]
            frames.append(draw_frame(shown, height, s.title, cols))
            durations.append(55)
        for _ in range(s.hold):
            frames.append(draw_frame(shown, height, s.title, cols))
            durations.append(130)
    pal = [
        f.quantize(colors=96, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
        for f in frames
    ]
    out = Path(out)
    pal[0].save(
        out,
        save_all=True,
        append_images=pal[1:],
        duration=durations,
        loop=0,
        optimize=True,
        disposal=1,
    )
    width, height = frames[0].size
    size, seconds = out.stat().st_size / 1024, sum(durations) / 1000
    print(f"wrote {out}: {len(frames)} frames, {width}x{height}, {size:.0f} KB, {seconds:.1f} s")


def cut_before(ansi: str, marker: str) -> str:
    """Keep the output up to (not including) the first line containing `marker`."""
    lines = ansi.split("\n")
    for i, line in enumerate(lines):
        if marker in SGR.sub("", line):
            return "\n".join(lines[:i]).rstrip()
    return ansi


def first_lines(ansi: str, n: int) -> str:
    return "\n".join(ansi.split("\n")[:n])
