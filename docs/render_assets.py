"""Rebuild the PNG artwork in docs/assets from the SVG sources.

    python docs/render_assets.py

logo.svg is drawn by hand. This script writes banner.svg and
social-preview.svg around it, then rasterises all three with a headless
Chromium-based browser (Edge or Chrome), which is the one renderer that is
already on most machines and draws SVG gradients and filters correctly.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ASSETS = Path(__file__).resolve().parent / "assets"

TAGLINE = "Scope-gated recon for authorized bug bounty"
# Bahnschrift ships with Windows 10 and later; the others are close stand-ins.
DISPLAY = "Bahnschrift, 'DIN Condensed', 'Oswald', 'Arial Narrow', sans-serif"

BROWSERS = [
    "msedge",
    "chrome",
    "google-chrome",
    "chromium",
    "chromium-browser",
    "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
    "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]


def browser() -> str:
    for candidate in BROWSERS:
        found = shutil.which(candidate) or (candidate if Path(candidate).is_file() else None)
        if found:
            return found
    raise SystemExit("no Edge, Chrome or Chromium found to rasterise the SVG files")


def logo_body() -> str:
    """logo.svg without its outer <svg> element, to nest inside another drawing."""
    text = (ASSETS / "logo.svg").read_text(encoding="utf-8")
    return re.sub(r"^\s*<svg[^>]*>|</svg>\s*$", "", text.strip())


def frame(width: int, height: int, body: str, label: str) -> str:
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" aria-label="{label}">
  <defs>
    <linearGradient id="panel" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#1c070c"/>
      <stop offset="1" stop-color="#0b0406"/>
    </linearGradient>
    <pattern id="panel-grid" width="40" height="40" patternUnits="userSpaceOnUse">
      <path d="M40,0 H0 V40" fill="none" stroke="#ffffff" stroke-opacity=".03" stroke-width="1.5"/>
    </pattern>
    <radialGradient id="panel-glow" cx="18%" cy="50%" r="60%">
      <stop offset="0" stop-color="#ff3b3b" stop-opacity=".20"/>
      <stop offset="1" stop-color="#ff3b3b" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="word" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#ff6a55"/>
      <stop offset="1" stop-color="#e01e3c"/>
    </linearGradient>
  </defs>
  <rect width="{width}" height="{height}" rx="28" fill="url(#panel)"/>
  <rect width="{width}" height="{height}" rx="28" fill="url(#panel-grid)"/>
  <rect width="{width}" height="{height}" rx="28" fill="url(#panel-glow)"/>
  <rect x="1" y="1" width="{width - 2}" height="{height - 2}" rx="27" fill="none" stroke="#5c1522" stroke-width="2"/>
{body}
</svg>
"""


def nested_logo(x: int, y: int, size: int) -> str:
    return f'  <svg x="{x}" y="{y}" width="{size}" height="{size}" viewBox="0 0 512 512">{logo_body()}</svg>'


def banner() -> str:
    body = f"""{nested_logo(44, 35, 190)}
  <g transform="translate(262,150) skewX(-9)">
    <text font-family="{DISPLAY}" font-weight="700" font-stretch="75%" font-size="124" letter-spacing="3"><tspan fill="url(#word)">RED</tspan><tspan dx="20" fill="#fff4ef">BOUNTY</tspan></text>
  </g>
  <rect x="266" y="174" width="96" height="5" fill="url(#word)"/>
  <text x="266" y="214" font-family="{DISPLAY}" font-weight="400" font-stretch="87.5%" font-size="25" letter-spacing="5.5" fill="#e9b3a4">{TAGLINE.upper()}</text>"""
    return frame(1040, 260, body, f"Red Bounty: {TAGLINE.lower()}")


def chip_width(text: str) -> int:
    return 34 + round(len(text) * 13.4)


def chip(x: int, y: int, text: str) -> str:
    width = chip_width(text)
    return (
        f'  <rect x="{x}" y="{y}" width="{width}" height="44" rx="22" fill="#2a0b12" stroke="#7a1d2c" stroke-width="2"/>\n'
        f'  <text x="{x + width / 2}" y="{y + 30}" text-anchor="middle" font-family="{DISPLAY}" font-stretch="87.5%" font-size="21" letter-spacing="2.5" fill="#ffd9cf">{text.upper()}</text>'
    )


def social() -> str:
    chips = ["scope gate", "recon pipeline", "diff between scans", "finding tracker"]
    x, parts = 96, []
    for text in chips:
        parts.append(chip(x, 482, text))
        x += chip_width(text) + 16
    body = f"""{nested_logo(96, 138, 250)}
  <g transform="translate(384,280) skewX(-9)">
    <text font-family="{DISPLAY}" font-weight="700" font-stretch="75%" font-size="158" letter-spacing="4"><tspan fill="url(#word)">RED</tspan><tspan dx="26" fill="#fff4ef">BOUNTY</tspan></text>
  </g>
  <rect x="390" y="308" width="120" height="6" fill="url(#word)"/>
  <text x="390" y="358" font-family="{DISPLAY}" font-weight="400" font-stretch="87.5%" font-size="30" letter-spacing="6" fill="#e9b3a4">{TAGLINE.upper()}</text>
{chr(10).join(parts)}"""
    return frame(1280, 640, body, f"Red Bounty: {TAGLINE.lower()}")


def rasterise(svg: Path, png: Path, width: int, height: int, scale: int = 1) -> None:
    with tempfile.TemporaryDirectory() as profile:
        subprocess.run(
            [
                browser(),
                "--headless=new",
                "--disable-gpu",
                "--hide-scrollbars",
                f"--user-data-dir={profile}",
                "--default-background-color=00000000",
                f"--force-device-scale-factor={scale}",
                f"--window-size={width},{height}",
                f"--screenshot={png}",
                svg.resolve().as_uri(),
            ],
            check=True,
            capture_output=True,
            timeout=120,
        )
    print(f"wrote {png.relative_to(ASSETS.parent.parent)} ({png.stat().st_size / 1024:.0f} KB)")


def main() -> int:
    (ASSETS / "banner.svg").write_text(banner(), encoding="utf-8", newline="\n")
    (ASSETS / "social-preview.svg").write_text(social(), encoding="utf-8", newline="\n")
    rasterise(ASSETS / "logo.svg", ASSETS / "logo-512.png", 512, 512)
    rasterise(ASSETS / "banner.svg", ASSETS / "logo-wordmark.png", 1040, 260, scale=2)
    rasterise(ASSETS / "social-preview.svg", ASSETS / "social-preview.png", 1280, 640)
    return 0


if __name__ == "__main__":
    sys.exit(main())
