import struct
from io import BytesIO
from typing import Any

import pytest

from pdfminer.converter import PDFPageAggregator
from pdfminer.layout import LAParams
from pdfminer.pdffont import PDFCIDFont, PDFFont, TrueTypeFont, get_widths
from pdfminer.pdfinterp import PDFPageInterpreter, PDFResourceManager
from pdfminer.pdftypes import PDFObjRef, PDFStream
from pdfminer.psparser import PSLiteral
from tests.helpers import absolute_sample_path


def test_get_cmap():
    """Test if cmap file is read from pdfminer/cmap

    Regression test for https://github.com/pdfminer/pdfminer.six/issues/391
    """
    cmap_name = "UniGB-UCS2-H"
    spec = {"Encoding": PSLiteral(cmap_name)}
    resource_manager = PDFResourceManager()
    font = PDFCIDFont(resource_manager, spec)

    cmap = font.get_cmap_from_spec(spec, False)

    assert cmap.attrs.get("CMapName") == cmap_name
    assert len(cmap.code2cid) > 0


class MockPdfFont(PDFFont):
    def to_unichr(self, cid: int) -> str:
        return str(cid)


@pytest.mark.parametrize(
    ("msg", "widths", "expected"),
    [
        ("No widths should use default", {}, 0.1),
        ("Int cid widths should be used", {0: 50.0}, 0.05),
        ("Str cid widths should be used", {"0": 200.0}, 0.2),
        ("Invalid cid widths should use default", {0: None}, 0.1),
        ("Invalid cid widths should use default", {"0": None}, 0.1),
    ],
)
def test_pdffont_char_width_defaults(
    msg: str, widths: dict[str | int, float], expected: float
) -> None:
    pdffont = MockPdfFont(descriptor={}, widths=widths, default_width=100.0)

    assert pdffont.char_width(0) == expected, msg


def test_pdffont_get_widths():
    assert get_widths([0, [1, 2, 3, 4]]) == {0: 1, 1: 2, 2: 3, 3: 4}
    assert get_widths([0, 4, 3]) == {0: 3, 1: 3, 2: 3, 3: 3, 4: 3}


def test_pdffont_get_widths_object_ref():
    """Regression test for https://github.com/pdfminer/pdfminer.six/issues/629"""

    class MockDoc:
        def getobj(self, objid: int) -> Any:
            return [1, 2, 3, 4]

    obj = PDFObjRef(doc=MockDoc(), objid=121)
    assert get_widths([0, obj]) == {0: 1, 1: 2, 2: 3, 3: 4}


def test_cmap_font_12():
    from collections.abc import Generator

    from pdfminer.pdfpage import PDFPage

    def pdf_to_pages(file_name: str) -> Generator[PDFPage, None, None]:
        from pdfminer.pdfpage import PDFPage

        with open(file_name, "rb") as fp:
            yield from PDFPage.get_pages(fp)

    pdf_rm = PDFResourceManager()
    pdf_param = LAParams(
        detect_vertical=True, char_margin=1, all_texts=True, boxes_flow=None
    )
    pdf_device = PDFPageAggregator(pdf_rm, laparams=pdf_param)
    pdf_interpreter = PDFPageInterpreter(pdf_rm, pdf_device)
    for pdf_page in pdf_to_pages(
        absolute_sample_path("contrib/issue-598-cmap-other-fonts.pdf")
    ):
        pdf_interpreter.process_page(pdf_page)

    assert pdf_device.get_result() is not None


def _make_ttf_with_cmap(cmap_data: bytes, cmap_offset: int | None = None) -> bytes:
    """Build a minimal TrueType font binary containing a single cmap table."""
    # sfnt header (12 bytes) + 1 table record (16 bytes) = 28 bytes
    offset = 28 if cmap_offset is None else cmap_offset
    header = b"\x00\x01\x00\x00" + struct.pack(">HHHH", 1, 0, 0, 0)
    table_record = struct.pack(">4sLLL", b"cmap", 0, offset, len(cmap_data))
    return header + table_record + cmap_data


@pytest.mark.parametrize(
    "ttf_data",
    [
        # cmap offset points past EOF (header read fails)
        _make_ttf_with_cmap(b"", cmap_offset=999),
        # cmap header truncated (< 4 bytes)
        _make_ttf_with_cmap(b"\x00\x00"),
        # cmap declares 2 subtables but only 4 bytes follow
        _make_ttf_with_cmap(struct.pack(">HH", 0, 2) + b"\x00\x03\x00\x01"),
        # cmap subtable offset points past EOF (fmttype read fails; issue #1330)
        _make_ttf_with_cmap(
            struct.pack(">HH", 0, 1) + struct.pack(">HHL", 3, 1, 9999),
        ),
        # cmap format 0 subtable truncated mid-body
        _make_ttf_with_cmap(
            struct.pack(">HH", 0, 1)
            + struct.pack(">HHL", 3, 1, 12)
            + struct.pack(">HHH", 0, 262, 0)
            + b"\x00" * 10,
        ),
        # cmap format 4 subtable truncated mid-body
        _make_ttf_with_cmap(
            struct.pack(">HH", 0, 1)
            + struct.pack(">HHL", 3, 1, 12)
            + struct.pack(">HHH", 4, 32, 0)
            + struct.pack(">HHHH", 4, 0, 0, 0),
        ),
    ],
    ids=[
        "offset-past-eof",
        "truncated-header",
        "truncated-subtable-directory",
        "subtable-offset-past-eof",
        "truncated-format-0",
        "truncated-format-4",
    ],
)
def test_truetype_create_unicode_map_truncated_cmap(ttf_data: bytes) -> None:
    """Regression test for https://github.com/pdfminer/pdfminer.six/issues/1330"""
    ttf = TrueTypeFont("MalformedFont", BytesIO(ttf_data))
    with pytest.raises(TrueTypeFont.CMapNotFound):
        ttf.create_unicode_map()


def test_truetype_create_unicode_map_skips_truncated_subtable() -> None:
    """Valid subtables are still used when another subtable is truncated."""
    # Subtable 0: Unicode subtable pointing past EOF (truncated)
    # Subtable 1: Valid format 6 subtable mapping U+0041 ('A') -> GID 5
    subtable_offset = 4 + 2 * 8
    format6 = struct.pack(">HHHHHH", 6, 12, 0, 0x41, 1, 5)
    cmap_data = (
        struct.pack(">HH", 0, 2)
        + struct.pack(">HHL", 3, 1, 9999)
        + struct.pack(">HHL", 0, 3, subtable_offset)
        + format6
    )
    ttf = TrueTypeFont("PartialFont", BytesIO(_make_ttf_with_cmap(cmap_data)))
    unicode_map = ttf.create_unicode_map()
    assert unicode_map.get_unichr(5) == "A"


def test_truetype_create_unicode_map_discards_partial_subtable() -> None:
    """Mappings from a subtable that fails mid-parse are discarded."""
    # Subtable 0: valid format 6 subtable mapping U+0041 ('A') -> GID 5
    # Subtable 1: format 12 subtable declaring 2 groups; group 1 writes
    # U+0041 -> GID 99 and U+0042 -> GID 100, then group 2 is truncated.
    subtable0_offset = 4 + 2 * 8
    format6 = struct.pack(">HHHHHH", 6, 12, 0, 0x41, 1, 5)
    subtable1_offset = subtable0_offset + len(format6)
    truncated_format12 = (
        struct.pack(">HHIII", 12, 0, 40, 0, 2)
        + struct.pack(">III", 0x41, 0x42, 99)
        + b"\x00" * 4  # truncated second group (< 12 bytes)
    )
    cmap_data = (
        struct.pack(">HH", 0, 2)
        + struct.pack(">HHL", 0, 3, subtable0_offset)
        + struct.pack(">HHL", 3, 10, subtable1_offset)
        + format6
        + truncated_format12
    )
    ttf = TrueTypeFont("PartialFormat12Font", BytesIO(_make_ttf_with_cmap(cmap_data)))
    unicode_map = ttf.create_unicode_map()
    assert unicode_map.get_unichr(5) == "A"
    assert 99 not in unicode_map.cid2unichr
    assert 100 not in unicode_map.cid2unichr


def test_pdfcidfont_malformed_truetype_cmap_does_not_crash() -> None:
    """PDFCIDFont falls back to unicode_map=None when TrueType cmap is truncated."""
    ttf_data = _make_ttf_with_cmap(
        struct.pack(">HH", 0, 1) + struct.pack(">HHL", 3, 1, 9999),
    )
    spec = {
        "BaseFont": PSLiteral("MalformedCID"),
        "Encoding": PSLiteral("Identity-H"),
        "CIDSystemInfo": {"Registry": b"Adobe", "Ordering": b"Identity"},
        "FontDescriptor": {"FontFile2": PDFStream({}, ttf_data)},
    }
    font = PDFCIDFont(PDFResourceManager(), spec)
    assert font.unicode_map is None
