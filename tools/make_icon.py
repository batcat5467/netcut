#!/usr/bin/env python3
"""Generate the netcut application icon (assets/netcut.ico).

Run:  python tools/make_icon.py
Requires Pillow (pip install pillow). The .ico is committed so builds do not
need Pillow at package time.
"""

from __future__ import annotations

import os

from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "assets", "netcut.ico")

BG = (7, 11, 18, 255)
SHIELD = (34, 211, 238, 255)
SHIELD_DARK = (12, 38, 54, 255)
BOLT = (7, 11, 18, 255)
GLOW = (139, 92, 246, 255)

S = 256
SS = 4  # supersample factor


def shield_points(cx: float, cy: float, w: float, h: float) -> list[tuple[float, float]]:
    return [
        (cx, cy - h / 2),
        (cx + w / 2, cy - h * 0.32),
        (cx + w / 2 * 0.92, cy + h * 0.12),
        (cx, cy + h / 2),
        (cx - w / 2 * 0.92, cy + h * 0.12),
        (cx - w / 2, cy - h * 0.32),
    ]


def render() -> Image.Image:
    size = S * SS
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    # rounded dark tile
    pad = int(size * 0.04)
    d.rounded_rectangle((pad, pad, size - pad, size - pad),
                        radius=int(size * 0.22), fill=BG)

    cx = cy = size / 2

    # soft accent glow behind the shield
    for i in range(14, 0, -1):
        alpha = int(10 + i * 3)
        w = size * (0.44 + i * 0.018)
        h = size * (0.56 + i * 0.02)
        d.polygon(shield_points(cx, cy, w, h), fill=(34, 211, 238, alpha))

    # shield body
    d.polygon(shield_points(cx, cy, size * 0.52, size * 0.66), fill=SHIELD_DARK)

    # shield rim
    outer = shield_points(cx, cy, size * 0.56, size * 0.70)
    inner = shield_points(cx, cy, size * 0.47, size * 0.60)
    d.polygon(outer, fill=SHIELD)
    d.polygon(inner, fill=SHIELD_DARK)

    # lightning bolt
    bolt = [
        (cx + size * 0.075, cy - size * 0.225),
        (cx - size * 0.135, cy + size * 0.035),
        (cx - size * 0.015, cy + size * 0.035),
        (cx - size * 0.075, cy + size * 0.235),
        (cx + size * 0.145, cy - size * 0.045),
        (cx + size * 0.020, cy - size * 0.045),
    ]
    d.polygon(bolt, fill=SHIELD)

    return img.resize((S, S), Image.LANCZOS)


def main() -> None:
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    image = render()
    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64),
             (128, 128), (256, 256)]
    image.save(OUT, format="ICO", sizes=sizes)
    png = os.path.join(ROOT, "docs", "icon.png")
    image.save(png, format="PNG")
    print(f"wrote {OUT}")
    print(f"wrote {png}")


if __name__ == "__main__":
    main()
