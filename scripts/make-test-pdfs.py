#!/usr/bin/env python3
"""Generates the two test PDFs with guides: testdata/pdf/vertical.pdf and horizontal.pdf (A4).

    python3 -I scripts/make-test-pdfs.py      (or: make test/pdfs)

No dependencies: the PDF is written by hand (classic xref, uncompressed content so tests can
tamper with a known text). The guides use the same units as the API:

  - blue, dashed: `x`/`y` fractions of `placements` (from the TOP-LEFT corner), every 0.1
  - grey: PDF points every 50 pt (labels every 100 pt, origin bottom-left)
  - orange: 28 pt margin used by the automatic placement
  - green: the first automatic slots of a default stamp (190 pt wide), in the order they fill
"""
import os
import sys

A4 = (595, 842)
MARGIN = 28.0  # sign-stamp placement::MARGIN
GAP = 6.0  # sign-stamp placement::GAP
STAMP_W = 190.0  # [stamp] width
STAMP_H = 43.0  # approx. height of a default stamp (5 lines of 6.5 pt); it follows the text
MARKER = "TEXTO-ORIGINAL"  # tests replace it to prove tampering is detected


def text_bytes(s):
    out = bytearray(b"(")
    for b in s.encode("cp1252"):
        if b in b"()\\":
            out += b"\\" + bytes([b])
        elif 0x20 <= b < 0x7F:
            out.append(b)
        else:
            out += b"\\%03o" % b
    return bytes(out + b")")


def n(v):
    s = ("%.2f" % v).rstrip("0").rstrip(".")
    return s if s not in ("", "-0") else "0"


class Canvas:
    def __init__(self):
        self.ops = []

    def raw(self, s):
        self.ops.append(s.encode() if isinstance(s, str) else s)

    def color(self, r, g, b, stroke=True):
        self.raw(f"{n(r)} {n(g)} {n(b)} {'RG' if stroke else 'rg'}")

    def line(self, x1, y1, x2, y2):
        self.raw(f"{n(x1)} {n(y1)} m {n(x2)} {n(y2)} l S")

    def rect(self, x, y, w, h):
        self.raw(f"{n(x)} {n(y)} {n(w)} {n(h)} re S")

    def text(self, x, y, s, size=7, bold=False):
        font = "F2" if bold else "F1"
        self.raw(b"BT /%s %s Tf %s %s Td " % (font.encode(), n(size).encode(), n(x).encode(), n(y).encode())
                 + text_bytes(s) + b" Tj ET")

    def content(self):
        return b"\n".join(self.ops) + b"\n"


def auto_slots(w, h, count):
    """Same grid as sign-stamp placement::free_slot (display space, origin bottom-left)."""
    rows = int(max(0, (h - 2 * MARGIN - STAMP_H) // (STAMP_H + GAP))) + 1
    cols = int(max(0, (w - 2 * MARGIN - STAMP_W) // (STAMP_W + GAP))) + 1
    out = []
    for row in range(rows):
        for col in range(cols):
            if len(out) == count:
                return out, cols
            left = w - MARGIN - STAMP_W - col * (STAMP_W + GAP)
            out.append((left, MARGIN + row * (STAMP_H + GAP)))
    return out, cols


def page(w, h, title):
    c = Canvas()
    c.raw("0.5 w")
    # Point grid.
    c.color(0.85, 0.85, 0.85)
    for x in range(0, int(w) + 1, 50):
        c.line(x, 0, x, h)
    for y in range(0, int(h) + 1, 50):
        c.line(0, y, w, y)
    c.color(0.55, 0.55, 0.55, stroke=False)
    for x in range(100, int(w), 100):
        c.text(x + 2, 3, f"{x} pt", 5)
    for y in range(100, int(h), 100):
        c.text(3, y + 2, f"{y} pt", 5)

    # Fraction guides (API placements: from the top-left).
    c.raw("[3 3] 0 d")
    c.color(0.2, 0.45, 0.85)
    c.color(0.2, 0.45, 0.85, stroke=False)
    for i in range(1, 10):
        f = i / 10
        x, y = f * w, h - f * h
        c.line(x, 0, x, h)
        c.line(0, y, w, y)
        c.text(x + 2, h - 10, f"x {f:.1f}", 6, bold=True)
        c.text(2, y + 2, f"y {f:.1f}", 6, bold=True)

    # Automatic placement: margin and first slots.
    c.color(0.9, 0.5, 0.1)
    c.color(0.9, 0.5, 0.1, stroke=False)
    c.rect(MARGIN, MARGIN, w - 2 * MARGIN, h - 2 * MARGIN)
    c.text(MARGIN + 2, h - MARGIN - 8, "margen 28 pt (ubicación automática)", 6)
    slots, cols = auto_slots(w, h, 0)
    slots, cols = auto_slots(w, h, cols + 1)
    c.color(0.1, 0.6, 0.3)
    c.color(0.1, 0.6, 0.3, stroke=False)
    for i, (x, y) in enumerate(slots, 1):
        c.rect(x, y, STAMP_W, STAMP_H)
        c.text(x + 3, y + STAMP_H - 9, f"firma automática {i}", 7, bold=True)
        fx, fy = x / w, (h - y - STAMP_H) / h
        c.text(x + 3, y + 4, f"x {fx:.3f}  y {fy:.3f}  ({n(STAMP_W)} pt de ancho)", 5.5)
    c.raw("[] 0 d")

    # Explanation.
    c.color(0, 0, 0, stroke=False)
    top = h * 0.62 if h > w else h * 0.70
    left = w * 0.12
    lines = [
        (title, 13, True),
        ("PDF de prueba de stella-sign. Sin valor legal.", 8, False),
        (f"Página única, {n(w)} x {n(h)} pt.", 8, False),
        ("", 6, False),
        ("Guías:", 8, True),
        ("azul: x / y de \"placements\", fracción de la página desde ARRIBA a la izquierda", 7, False),
        ("gris: puntos PDF cada 50 pt (origen abajo a la izquierda)", 7, False),
        ("naranja: margen de la ubicación automática", 7, False),
        ("verde: lugares que van ocupando las firmas automáticas, en orden", 7, False),
        ("", 6, False),
        ("Ejemplo: {\"placements\": [{\"page\": 1, \"x\": 0.1, \"y\": 0.1}, {\"page\": \"last\"}]}", 7, False),
        ("", 6, False),
        (f"Contenido firmado: {MARKER}", 7, False),
    ]
    # White panel so the guides do not cross the text.
    width = max(len(s) * size * 0.5 for s, size, _ in lines) + 16
    height = sum(size * 1.5 for _, size, _ in lines) + 10
    c.raw("1 1 1 rg")
    c.raw(f"{n(left - 8)} {n(top - height + 8)} {n(width)} {n(height + 6)} re f")
    c.raw("0.6 0.6 0.6 RG")
    c.rect(left - 8, top - height + 8, width, height + 6)
    c.color(0, 0, 0, stroke=False)
    y = top
    for s, size, bold in lines:
        if s:
            c.text(left, y, s, size, bold)
        y -= size * 1.5
    return c.content()


def pdf(w, h, title):
    content = page(w, h, title)
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> /Contents 4 0 R >>"
        % (w, h),
        b"<< /Length %d >>\nstream\n" % len(content) + content + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
        b"<< /Title " + text_bytes(title) + b" /Producer (stella-sign scripts/make-test-pdfs.py) >>",
    ]
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root 1 0 R /Info 7 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1,
        xref,
    )
    return bytes(out)


def main():
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "testdata", "pdf")
    os.makedirs(root, exist_ok=True)
    w, h = A4
    for name, size, title in [
        ("vertical.pdf", (w, h), "A4 vertical"),
        ("horizontal.pdf", (h, w), "A4 horizontal"),
    ]:
        path = os.path.normpath(os.path.join(root, name))
        with open(path, "wb") as f:
            f.write(pdf(size[0], size[1], title))
        print(path)


if __name__ == "__main__":
    sys.exit(main())
