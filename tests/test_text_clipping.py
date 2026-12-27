"""Text extraction with PDF path clipping operators."""

from pdfminer.converter import PDFPageAggregator
from pdfminer.layout import LAParams, LTChar, LTFigure, LTPage
from pdfminer.pdfinterp import PDFPageInterpreter, PDFResourceManager
from pdfminer.pdftypes import PDFStream
from pdfminer.psparser import LIT


def characters(
    contents: bytes, *, clip: bool = True, form: PDFStream | None = None
) -> list[LTChar]:
    """Run a page content stream with a six-unit-wide Courier glyph."""
    resources: dict[object, object] = {
        "Font": {"F1": {"Subtype": LIT("Type1"), "BaseFont": LIT("Courier")}},
        "XObject": {"Fm": form} if form is not None else {},
    }
    manager = PDFResourceManager()
    params = LAParams(clip_text=clip)
    device = PDFPageAggregator(manager, laparams=params)
    page = LTPage(1, (0, 0, 100, 100))
    device.cur_item = page
    stream = PDFStream({}, contents)
    stream.set_objid(1, 0)
    if form is not None:
        form.set_objid(2, 0)
    PDFPageInterpreter(manager, device).render_contents(resources, [stream])
    result = []
    for item in page:
        if isinstance(item, LTChar):
            result.append(item)
        elif isinstance(item, LTFigure):
            result.extend(char for char in item if isinstance(char, LTChar))
    return result


def test_partly_clipped_text_keeps_its_advance() -> None:
    """The clip cuts through B and excludes both neighbours."""
    stream = b"7 0 4 25 re W n BT /F1 10 Tf 0 10 Td (ABC) Tj ET"
    assert [c.get_text() for c in characters(stream, clip=False)] == list("ABC")
    visible = characters(stream)
    assert [c.get_text() for c in visible] == ["B"]
    assert visible[0].x0 == 6


def text(content: bytes) -> str:
    """Return the character sequence before layout grouping."""
    return "".join(c.get_text() for c in characters(content))


def test_clip_rules_and_open_subpaths() -> None:
    """Winding fills both nested rectangles. Parity leaves a hole."""
    path = b"0 0 50 40 re 10 5 15 20 re "
    letters = b" n BT /F1 10 Tf 12 10 Td (A) Tj 20 0 Td (B) Tj ET"
    assert text(path + b"W" + letters) == "AB"
    assert text(path + b"W*" + letters) == "B"
    assert text(b"0 0 50 40 re 25 5 -15 20 re W" + letters) == "B"
    # A triangle, implicitly closed. Both characters are in its bounds.
    assert text(b"0 0 m 40 0 l 0 40 l W" + letters) == "A"


def test_transform_intersection_and_restore() -> None:
    """Later changes of the CTM do not move an established clip."""
    content = (
        b"q 1 0 0 1 10 0 cm 0 0 10 20 re W n "
        b"1 0 0 1 -10 0 cm "
        b"q 25 0 10 20 re W n BT /F1 10 Tf 12 10 Td (A) Tj ET Q "
        b"BT /F1 10 Tf 12 10 Td (B) Tj 20 0 Td (C) Tj ET Q "
        b"BT /F1 10 Tf 32 10 Td (D) Tj ET"
    )
    assert text(content) == "BD"


def test_clip_is_applied_after_painting() -> None:
    """All painting operators end the current path, with or without a fill."""
    for op in (b"n", b"S", b"s", b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*"):
        assert text(b"0 0 5 20 re W " + op + b" BT /F1 10 Tf 0 10 Td (AB) Tj ET") == "A"


def test_form_inherits_clip_and_adds_its_own_bounds() -> None:
    """A form narrows the page clip without changing it for later text."""
    form = PDFStream(
        {"Subtype": LIT("Form"), "BBox": [0, 0, 12, 20], "Matrix": [1, 0, 0, 1, 10, 0]},
        b"BT /F1 10 Tf 0 10 Td (ABC) Tj ET",
    )
    content = b"16 0 20 30 re W n /Fm Do BT /F1 10 Tf 27 10 Td (D) Tj ET"
    assert [c.get_text() for c in characters(content, form=form)] == ["B", "D"]


def test_curves_and_empty_clips() -> None:
    """Control points enclose a curve, even if its endpoints are outside."""
    letters = b" W n BT /F1 10 Tf 7 10 Td (A) Tj 25 0 Td (B) Tj ET"
    assert text(b"0 0 m 0 30 20 30 20 0 c" + letters) == "A"
    assert text(b"20 0 0 20 re" + letters) == ""
    assert text(b"0 0 m 20 30 l" + letters) == ""


def test_zero_advance_glyph_inside_clip() -> None:
    """Zero horizontal scaling collapses the character box to a line."""
    letters = b" W n BT /F1 10 Tf 0 Tz 10 10 Td (A) Tj 20 0 Td (B) Tj ET"
    assert text(b"0 0 20 20 re" + letters) == "A"
    assert text(b"0 0 30 0 re" + letters) == ""


def test_rectangles_preserve_earlier_polygon() -> None:
    """Narrowing the bounds must keep the hole from an earlier clip."""
    content = (
        b"0 0 50 40 re 10 5 15 20 re W* n 0 0 38 25 re W n 2 0 48 35 re W n "
        b"BT /F1 10 Tf 12 10 Td (A) Tj 20 0 Td (B) Tj 7 0 Td (C) Tj ET"
    )
    assert text(content) == "B"
