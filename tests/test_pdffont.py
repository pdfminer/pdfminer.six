from typing import Any

import pytest

from pdfminer.converter import PDFPageAggregator
from pdfminer.layout import LAParams
from pdfminer.pdffont import PDFCIDFont, PDFFont, PDFType3Font, get_widths
from pdfminer.pdfinterp import PDFPageInterpreter, PDFResourceManager
from pdfminer.pdftypes import PDFObjRef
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


def test_type3_font_descriptor_without_font_bbox(caplog):
    """Regression test for https://github.com/pdfminer/pdfminer.six/issues/1162"""
    orig_descriptor: dict[str, Any] = {
        "Type": PSLiteral("FontDescriptor"),
        "FontName": PSLiteral("AAAAAA+SFUIText-Regular"),
        "Flags": 4,
        "ItalicAngle": 0,
    }

    class MockDoc:
        def getobj(self, objid: int) -> Any:
            return orig_descriptor

    spec = {
        "Type": PSLiteral("Font"),
        "Subtype": PSLiteral("Type3"),
        "FontBBox": [60, 367, 1201, -1477],
        "FontMatrix": [0.00048828125, 0, 0, -0.00048828125, 0, 0],
        "FontDescriptor": PDFObjRef(doc=MockDoc(), objid=15),
    }
    with caplog.at_level("WARNING", logger="pdfminer.pdffont"):
        font = PDFType3Font(PDFResourceManager(), spec)

    assert "Could not get FontBBox" not in caplog.text
    assert caplog.records == []
    assert font.bbox == (60.0, 367.0, 1201.0, -1477.0)
    assert font.fontname == "AAAAAA+SFUIText-Regular"
    assert "FontBBox" not in orig_descriptor


def test_type3_font_without_font_descriptor(caplog):
    spec = {
        "Type": PSLiteral("Font"),
        "Subtype": PSLiteral("Type3"),
        "FontBBox": [0, -200, 1000, 800],
        "FontMatrix": [0.001, 0, 0, 0.001, 0, 0],
    }
    with caplog.at_level("WARNING", logger="pdfminer.pdffont"):
        font = PDFType3Font(PDFResourceManager(), spec)

    assert caplog.records == []
    assert font.bbox == (0.0, -200.0, 1000.0, 800.0)


def test_type3_font_descriptor_with_font_bbox(caplog):
    orig_descriptor: dict[str, Any] = {
        "Type": PSLiteral("FontDescriptor"),
        "FontName": PSLiteral("CustomType3"),
        "FontBBox": [10, 20, 300, 400],
    }
    spec = {
        "Type": PSLiteral("Font"),
        "Subtype": PSLiteral("Type3"),
        "FontBBox": [0, -200, 1000, 800],
        "FontMatrix": [0.001, 0, 0, 0.001, 0, 0],
        "FontDescriptor": orig_descriptor,
    }
    with caplog.at_level("WARNING", logger="pdfminer.pdffont"):
        font = PDFType3Font(PDFResourceManager(), spec)

    assert caplog.records == []
    assert font.bbox == (10.0, 20.0, 300.0, 400.0)
    assert orig_descriptor["FontBBox"] == [10, 20, 300, 400]
