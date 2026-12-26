#!/usr/bin/env python3
"""Make the Sentinel pictures of SOC from assets/brand/sentinel-card.webp, the picture in Sentinel's card on the HackNyang home page.

usage: python3 scripts/brand_crop.py        needs Pillow (system python3-pil is enough; not a runtime dependency of SOC)
  web/static/brand/sentinel-{96,384}.png    the card: Sentinel with the alarm lamp and the monitor in a pink ring, for the menu, the sign-in page, the dashboard and reports
  web/static/favicon.png                    the same picture, closer to the face, for the browser tab
  web/static/brand/apple-touch-icon.png     the picture without the ring, for the home screen of a phone (it rounds the corners itself)
  assets/brand/sentinel.png                 the card of the README
The ring has the measures of the home page (css/site.css, .ring). Where the picture comes from: NOTICE and assets/brand/PROVENANCE.md.
"""
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
RING, INK = "#ff4fa3", "#3b2519"        # --c of .c-sentinel and --ink of the home page
FACE = (46, -4, 250, 200)               # the whole head with both ears, centred, inside a circle
BIG = 1408                              # work size: every picture below is a downscale of it


def disc(margin):
    m = Image.new("L", (BIG, BIG), 0)
    ImageDraw.Draw(m).ellipse((margin, margin, BIG - 1 - margin, BIG - 1 - margin), fill=255)
    return m


def crop(picture, box):
    """picture.crop, with the top row of pixels stretched upwards where the box starts above the picture (it would be black)."""
    left, top, right, bottom = box
    if top >= 0:
        return picture.crop(box)
    out = Image.new("RGB", (right - left, bottom - top))
    out.paste(picture.crop((left, 0, right, bottom)), (0, -top))
    out.paste(picture.crop((left, 0, right, 1)).resize((right - left, -top)), (0, 0))
    return out


def card(picture, ink=2.5 / 124, ring=.045):
    """The picture in a ring; ink and ring are widths as a share of the whole."""
    ink, edge = BIG * ink, BIG * (ink + ring)
    side = round(BIG - 2 * edge)
    c = Image.new("RGBA", (BIG, BIG), RING)
    c.paste(picture.resize((side, side), Image.LANCZOS), (round(edge), round(edge)), disc(edge).crop((round(edge), round(edge), round(edge) + side, round(edge) + side)))
    out = Image.new("RGBA", (BIG, BIG), INK)
    out.paste(c, (0, 0), disc(ink))
    out.putalpha(disc(0))
    return out


def main() -> None:
    picture = Image.open(ROOT / "assets/brand/sentinel-card.webp").convert("RGB")
    whole, tab = card(picture), card(crop(picture, FACE), ink=0, ring=.06)
    static = ROOT / "web/static"
    for im, size, path in ((whole, 96, static / "brand/sentinel-96.png"), (whole, 384, static / "brand/sentinel-384.png"),
                           (tab, 64, static / "favicon.png"), (picture, 180, static / "brand/apple-touch-icon.png"),
                           (whole, 352, ROOT / "assets/brand/sentinel.png")):
        im.resize((size, size), Image.LANCZOS).save(path, optimize=True)
        print(path.relative_to(ROOT), size)


if __name__ == "__main__":
    main()
