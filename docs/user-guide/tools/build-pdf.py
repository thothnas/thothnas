#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
"""Build ThothNAS-User-Guide.pdf from the guide's Markdown chapters: one HTML
page with a cover and contents, printed by headless Chromium (Playwright).

Links between chapters become links inside the PDF. The screenshots are then
stored again as palette images, which halves the file. Needs the markdown-it-py,
playwright, pymupdf and pillow Python packages (the guide VM's ~/shots venv).

    python3 build-pdf.py [--guide DIR] [--out FILE] [--html FILE]
"""

import argparse
import datetime
import html
import re
import shutil
import struct
from pathlib import Path

from markdown_it import MarkdownIt
from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
# Reads lists and the code blocks in them as GitHub does, which python-markdown doesn't
MD = MarkdownIt("commonmark").enable("table")

CSS = """
@page { size: A4; margin: 18mm 16mm 18mm 16mm; }
body { font-family: "Noto Sans", "DejaVu Sans", sans-serif; font-size: 10.5pt; line-height: 1.5;
       color: #1f2328; }
h1 { font-size: 22pt; margin: 0 0 12pt; padding-bottom: 6pt; border-bottom: 2px solid #c9a227;
     break-before: page; }
h2 { font-size: 15pt; margin: 20pt 0 6pt; break-after: avoid; }
h3 { font-size: 12pt; margin: 14pt 0 4pt; break-after: avoid; }
p, li { orphans: 3; widows: 3; }
a { color: #8a6d0b; text-decoration: none; }
code { font-family: "DejaVu Sans Mono", monospace; font-size: 9pt; background: #f3f1ea;
       padding: 0 3px; border-radius: 3px; }
pre { background: #f3f1ea; padding: 8pt 10pt; border-radius: 4px; overflow-wrap: anywhere;
      white-space: pre-wrap; break-inside: avoid; }
pre code { background: none; padding: 0; }
/* max-width: one wider than its list item makes Chromium shrink every page */
img { display: block; margin: 8pt auto; max-width: 100%; box-sizing: border-box;
      border: 1px solid #d8d4c8; border-radius: 4px; break-inside: avoid; }
table { border-collapse: collapse; width: 100%; margin: 8pt 0; font-size: 9.5pt; break-inside: avoid; }
th, td { border: 1px solid #d8d4c8; padding: 4pt 6pt; text-align: left; vertical-align: top; }
th { background: #f3f1ea; }
blockquote { margin: 10pt 0; padding: 6pt 10pt; background: #fbf6e3; border-left: 4px solid #c9a227;
             break-inside: avoid; }
blockquote p { margin: 0; }
.cover { height: 250mm; display: flex; flex-direction: column; justify-content: center;
         align-items: center; text-align: center; }
.cover img { border: none; width: 45mm; max-height: none; }
.cover h1 { border: none; break-before: avoid; font-size: 30pt; margin-top: 10mm; }
.cover p { color: #57606a; font-size: 12pt; }
.toc { break-before: page; }
.toc h1 { break-before: avoid; }
.toc ol { list-style: none; padding-left: 0; }
.toc > ol > li { margin: 6pt 0; font-weight: 600; }
.toc ol ol { padding-left: 14pt; font-weight: normal; }
.toc ol ol li { margin: 1pt 0; }
"""


def slug(text):
    """GitHub's heading anchors, so the same links work on GitHub and here."""
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


def img(folder, alt, name):
    """A screenshot at a size that suits it: full width for whole pages, about half
    for dialogs, and never taller than a page (A4 text area: 178 x 245 mm)."""
    w, h = struct.unpack(">II", (folder / name).read_bytes()[16:24])
    mm = min(w * 0.16, 178, 235 * w / h)
    return f'<img alt="{alt}" src="{(folder / name).as_uri()}" style="width:{mm:.0f}mm"'


def chapter(path):
    """A chapter as HTML with ids prefixed by its file name, and its headings."""
    src = path.read_text()
    stem = path.stem

    def link(m):
        label, target = m.group(1), m.group(2)
        if re.match(r"[a-z]+:", target) or target.startswith("images/"):
            return m.group(0)
        file, _, frag = target.partition("#")
        other = Path(file).stem if file else stem
        return f"[{label}](#{other}--{frag})" if frag else f"[{label}](#{other}--top)"

    src = re.sub(r"(?<!!)\[([^\]]+)\]\(([^)]+)\)", link, src)
    tokens = MD.parse(src)
    seen, heads = {}, []
    for tok, inline in zip(tokens, tokens[1:]):
        if tok.type != "heading_open":
            continue
        text = inline.content
        base = slug(text)
        n = seen.get(base, 0)
        seen[base] = n + 1
        hid = f"{stem}--{base}" + (f"-{n}" if n else "")
        heads.append((int(tok.tag[1]), text, hid))
        tok.attrSet("id", hid)
    body = MD.renderer.render(tokens, MD.options, {})
    body = re.sub(r'<img src="images/([^"]+)" alt="([^"]*)"',
                  lambda m: img(path.parent / "images", m.group(2), m.group(1)), body)
    return f'<section id="{stem}--top">{body}</section>', heads


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--guide", type=Path, default=HERE.parent)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--html", type=Path, help="also keep the HTML, for checking the layout")
    a = ap.parse_args()
    out = a.out or a.guide / "ThothNAS-User-Guide.pdf"

    sections, toc = [], []
    for path in sorted(a.guide.glob("[0-9][0-9]-*.md")):
        body, heads = chapter(path)
        sections.append(body)
        subs = "".join(f'<li><a href="#{h}">{html.escape(t)}</a></li>' for lvl, t, h in heads if lvl == 2)
        top = next((t, h) for lvl, t, h in heads if lvl == 1)
        toc.append(f'<li><a href="#{top[1]}">{html.escape(top[0])}</a><ol>{subs}</ol></li>')

    intro, _ = chapter(a.guide / "README.md")
    intro = re.sub(r"<h2[^>]*>Contents</h2>.*?</ol>", "", intro, flags=re.S)   # the PDF has its own
    logo = next((p for p in (a.guide.parent.parent / "static/img/thothnas_128.png",
                              a.guide / "images/logo.png") if p.exists()), None)
    cover = (f'<div class="cover">{f"<img src={logo.as_uri()!r}>" if logo else ""}'
             f'<h1>ThothNAS User Guide</h1><p>Running your home NAS from the browser</p>'
             f'<p>{datetime.date.today():%B %Y}</p></div>')
    page = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>ThothNAS User Guide</title>'
            f'<style>{CSS}</style></head><body>{cover}{intro}'
            f'<nav class="toc"><h1>Contents</h1><ol>{"".join(toc)}</ol></nav>{"".join(sections)}</body></html>')
    tmp = out.with_suffix(".html")
    tmp.write_text(page)
    footer = ('<div style="font-size:8pt;color:#888;width:100%;text-align:center">'
              'ThothNAS User Guide · <span class="pageNumber"></span></div>')
    with sync_playwright() as p:
        browser = p.chromium.launch()
        pg = browser.new_page()
        pg.goto(tmp.as_uri(), wait_until="networkidle")
        pg.pdf(path=str(out), format="A4", print_background=True, display_header_footer=True,
               header_template="<span></span>", footer_template=footer,
               margin={"top": "18mm", "bottom": "18mm", "left": "16mm", "right": "16mm"})
        browser.close()
    if a.html:
        shutil.move(tmp, a.html)
    else:
        tmp.unlink()
    shrink_images(out)
    print(out)


def _png_parts(data):
    """IHDR, PLTE and the joined IDAT data of a PNG file."""
    pos, parts = 8, {b"IHDR": b"", b"PLTE": b"", b"IDAT": b""}
    while pos < len(data):
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        if kind in parts:
            parts[kind] += data[pos + 8:pos + 8 + length]
        pos += 12 + length
    return parts[b"IHDR"], parts[b"PLTE"], parts[b"IDAT"]


def shrink_images(path):
    """Chromium stores every screenshot as 24-bit RGB (with an opaque alpha
    mask), twice the size of the palette PNGs they came from. Put each one
    back as a palette image, losslessly: a PNG's IDAT is a Flate stream with
    PNG predictors, which PDF reads as it is. Images with more than 256
    colours or real transparency are left alone."""
    import io
    import pymupdf
    from PIL import Image

    doc = pymupdf.open(path)
    seen = set()
    for page in doc:
        for xref, smask, *_ in page.get_images(full=True):
            if xref in seen:
                continue
            seen.add(xref)
            pix = pymupdf.Pixmap(doc, xref)
            if pix.n != 3 or pix.alpha or (smask and set(pymupdf.Pixmap(doc, smask).samples) - {255}):
                continue
            img = Image.frombytes("RGB", (pix.width, pix.height), pix.samples)
            colours = img.getcolors(256)
            if not colours:
                continue
            pal = img.quantize(colors=len(colours), method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
            if pal.convert("RGB").tobytes() != img.tobytes():
                continue
            buf = io.BytesIO()
            pal.save(buf, "PNG", optimize=True)
            ihdr, plte, idat = _png_parts(buf.getvalue())
            bits, colour_type, interlace = ihdr[8], ihdr[9], ihdr[12]
            if colour_type != 3 or interlace:
                continue
            kind, value = doc.xref_get_key(xref, "ColorSpace")
            base = value if kind == "array" and "ICCBased" in value else "/DeviceRGB"
            # The stream first: setting it afterwards would reset the dictionary
            doc.update_stream(xref, idat, compress=False)
            doc.update_object(xref, (
                f"<< /Type /XObject /Subtype /Image /Width {pix.width} /Height {pix.height} "
                f"/ColorSpace [ /Indexed {base} {len(plte) // 3 - 1} <{plte.hex()}> ] "
                f"/BitsPerComponent {bits} /Filter /FlateDecode "
                f"/DecodeParms << /Predictor 15 /Colors 1 /BitsPerComponent {bits} /Columns {pix.width} >> >>"))
    tmp = path.with_suffix(".tmp.pdf")
    doc.save(tmp, garbage=4, deflate=True)
    doc.close()
    tmp.replace(path)


if __name__ == "__main__":
    main()
