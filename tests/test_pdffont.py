from typing import Any, cast

import pytest

from pdfminer.converter import PDFPageAggregator
from pdfminer.layout import LAParams
from pdfminer.pdfdocument import PDFDocument
from pdfminer.pdffont import PDFCIDFont, PDFFont, get_widths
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


def _build_minimal_opentype_cmap(mapping: dict[int, int]) -> bytes:
    """Build a minimal OTTO OpenType binary with a format 4 Unicode cmap."""
    import struct

    # Sort codepoints and build one segment per contiguous range.
    codes = sorted(mapping)
    segments: list[tuple[int, int, int]] = []
    start = end = codes[0]
    delta = (mapping[start] - start) & 0xFFFF
    for code in codes[1:]:
        code_delta = (mapping[code] - code) & 0xFFFF
        if code == end + 1 and code_delta == delta:
            end = code
        else:
            segments.append((start, end, delta))
            start = end = code
            delta = code_delta
    segments.append((start, end, delta))
    segments.append((0xFFFF, 0xFFFF, 1))

    seg_count = len(segments)
    seg_count_x2 = seg_count * 2
    end_codes = struct.pack(f">{seg_count}H", *(s[1] for s in segments))
    start_codes = struct.pack(f">{seg_count}H", *(s[0] for s in segments))
    id_deltas = struct.pack(
        f">{seg_count}h",
        *((s[2] - 0x10000) if s[2] >= 0x8000 else s[2] for s in segments),
    )
    id_range_offsets = struct.pack(f">{seg_count}H", *([0] * seg_count))
    fmt4_length = (
        14
        + 2
        + len(end_codes)
        + len(start_codes)
        + len(id_deltas)
        + len(id_range_offsets)
    )
    fmt4 = (
        struct.pack(">HHH", 4, fmt4_length, 0)
        + struct.pack(">HHHH", seg_count_x2, 0, 0, 0)
        + end_codes
        + b"\x00\x00"
        + start_codes
        + id_deltas
        + id_range_offsets
    )
    # cmap header (4 bytes) + 1 encoding record (8 bytes) + subtable
    cmap_table = struct.pack(">HH", 0, 1) + struct.pack(">HHL", 3, 1, 12) + fmt4
    # SFNT offset table (12 bytes) + 1 table record (16 bytes)
    cmap_offset = 28
    header = b"OTTO" + struct.pack(">HHHH", 1, 16, 0, 0)
    record = struct.pack(">4sLLL", b"cmap", 0, cmap_offset, len(cmap_table))
    return header + record + cmap_table


def _make_cid_font_spec(
    descriptor: dict[str, Any],
    encoding: str = "Identity-H",
    ordering: bytes = b"Identity",
) -> dict[str, Any]:
    return {
        "Type": PSLiteral("Font"),
        "Subtype": PSLiteral("CIDFontType0"),
        "BaseFont": PSLiteral("TestFont"),
        "Encoding": PSLiteral(encoding),
        "CIDSystemInfo": {"Registry": b"Adobe", "Ordering": ordering, "Supplement": 0},
        "FontDescriptor": descriptor,
    }


def test_cidfont_fontfile3_opentype_builds_unicode_map() -> None:
    """OpenType FontFile3 provides a cmap for Adobe-Identity CIDFonts (#748)."""
    otf_data = _build_minimal_opentype_cmap({ord("A"): 1, ord("B"): 2})
    fontfile = PDFStream({"Subtype": PSLiteral("OpenType")}, otf_data)
    spec = _make_cid_font_spec({"FontFile3": fontfile})

    font = PDFCIDFont(PDFResourceManager(), spec)

    assert font.fontfile is fontfile
    assert font.to_unichr(1) == "A"
    assert font.to_unichr(2) == "B"


def test_cidfont_fontfile3_indirect_subtype_opentype() -> None:
    """FontFile3 Subtype stored as an indirect PDFObjRef is resolved."""

    class MockDoc:
        def getobj(self, objid: int) -> Any:
            return PSLiteral("OpenType")

    otf_data = _build_minimal_opentype_cmap({ord("Z"): 5})
    fontfile = PDFStream(
        {"Subtype": PDFObjRef(doc=cast(PDFDocument, MockDoc()), objid=99)},
        otf_data,
    )
    spec = _make_cid_font_spec({"FontFile3": fontfile})

    font = PDFCIDFont(PDFResourceManager(), spec)

    assert font.fontfile is fontfile
    assert font.to_unichr(5) == "Z"


@pytest.mark.parametrize(
    ("attrs", "data"),
    [
        ({"Subtype": PSLiteral("CIDFontType0C")}, b"\x01\x00\x04\x03"),
        ({"Subtype": PSLiteral("Type1C")}, b"\x01\x00\x04\x02"),
        ({}, b"\x01\x00\x04\x03"),
    ],
)
def test_cidfont_fontfile3_non_opentype_stored_without_ttf_parse(
    attrs: dict[str, Any],
    data: bytes,
) -> None:
    """Non-OpenType FontFile3 streams are stored on fontfile without failing."""
    fontfile = PDFStream(attrs, data)
    spec = _make_cid_font_spec({"FontFile3": fontfile})

    font = PDFCIDFont(PDFResourceManager(), spec)

    assert font.fontfile is fontfile
    assert font.unicode_map is None


def test_cidfont_fontfile2_precedence_over_fontfile3() -> None:
    """FontFile2 takes precedence if both FontFile2 and FontFile3 are present."""
    otf_a = _build_minimal_opentype_cmap({ord("A"): 1})
    otf_b = _build_minimal_opentype_cmap({ord("B"): 1})
    ff2 = PDFStream({}, otf_a)
    ff3 = PDFStream({"Subtype": PSLiteral("OpenType")}, otf_b)
    spec = _make_cid_font_spec({"FontFile2": ff2, "FontFile3": ff3})

    font = PDFCIDFont(PDFResourceManager(), spec)

    assert font.fontfile is ff2
    assert font.to_unichr(1) == "A"
