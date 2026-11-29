from io import BytesIO

import pytest

from pdfminer.high_level import extract_pages
from pdfminer.layout import LTChar, LTTextBox, LTTextLine


def type3_pdf(
    with_descriptor: bool, font_bbox: bytes, vertical_scale: bytes
) -> BytesIO:
    content = b"BT /F1 20 Tf 12 40 Td (A) Tj ET"
    glyph = b"500 0 0 -200 500 400 d1 0 -200 500 600 re f"
    descriptor = b" /FontDescriptor 8 0 R" if with_descriptor else b""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
        ),
        (
            b"<< /Type /Font /Subtype /Type3 /FontBBox [" + font_bbox + b"] "
            b"/FontMatrix [0.001 0 0 " + vertical_scale + b" 0 0] "
            b"/CharProcs << /A 6 0 R >> "
            b"/Encoding 7 0 R /FirstChar 65 /LastChar 65 /Widths [500] "
            b"/Resources << >>" + descriptor + b" >>"
        ),
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(content), content),
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(glyph), glyph),
        b"<< /Type /Encoding /Differences [65 /A] >>",
        (
            b"<< /Type /FontDescriptor /FontName /Example /Flags 4 "
            b"/FontFamily (Example) /FontWeight 400 /ItalicAngle 0 >>"
        ),
    ]
    pdf = BytesIO()
    pdf.write(b"%PDF-1.7\n")
    offsets = [0]
    for index, obj in enumerate(objects, 1):
        offsets.append(pdf.tell())
        pdf.write(b"%d 0 obj\n%s\nendobj\n" % (index, obj))

    xref_offset = pdf.tell()
    pdf.write(b"xref\n0 %d\n0000000000 65535 f \n" % len(offsets))
    for offset in offsets[1:]:
        pdf.write(b"%010d 00000 n \n" % offset)
    pdf.write(
        b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
        % (len(offsets), xref_offset),
    )
    pdf.seek(0)
    return pdf


@pytest.mark.parametrize("with_descriptor", [False, True])
@pytest.mark.parametrize(
    ("font_bbox", "vertical_scale", "expected_bbox"),
    [
        (b"0 -200 500 400", b"0.001", (12, 36, 22, 48)),
        (b"0 -200 500 400", b"-0.001", (12, 32, 22, 44)),
        (b"0 0 0 0", b"0.001", (12, 40, 22, 60)),
    ],
)
def test_type3_glyph_bbox_uses_font_dictionary(
    with_descriptor: bool,
    font_bbox: bytes,
    vertical_scale: bytes,
    expected_bbox: tuple[int, int, int, int],
) -> None:
    pdf = type3_pdf(with_descriptor, font_bbox, vertical_scale)
    page = next(extract_pages(pdf))
    characters = [
        char
        for box in page
        if isinstance(box, LTTextBox)
        for line in box
        if isinstance(line, LTTextLine)
        for char in line
        if isinstance(char, LTChar)
    ]

    assert [char.get_text() for char in characters] == ["A"]
    assert characters[0].bbox == pytest.approx(expected_bbox)
