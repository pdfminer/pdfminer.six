import pytest

from pdfminer import settings
from pdfminer.converter import PDFLayoutAnalyzer
from pdfminer.layout import LTChar, LTPage
from pdfminer.pdfexceptions import PDFTypeError
from pdfminer.pdfinterp import PDFPageInterpreter, PDFResourceManager
from pdfminer.pdftypes import PDFStream
from pdfminer.psparser import LIT


def render_invalid_tj() -> LTPage:
    """Render an integer TJ operand between two valid text operators."""
    manager = PDFResourceManager()
    device = PDFLayoutAnalyzer(manager)
    page = LTPage(1, (0, 0, 100, 100))
    device.cur_item = page
    font = {"Type": LIT("Font"), "Subtype": LIT("Type1"), "BaseFont": LIT("Helvetica")}
    stream = PDFStream({}, b"BT /F1 10 Tf (A) Tj 42 TJ [-100 (B)] TJ ET")
    stream.set_objid(1, 0)
    interpreter = PDFPageInterpreter(manager, device)
    interpreter.render_contents({"Font": {"F1": font}}, [stream])
    return page


def test_invalid_tj_operand():
    """Ignore the invalid operand but apply adjustments inside arrays (#936)."""
    first, second = render_invalid_tj()
    assert isinstance(first, LTChar) and isinstance(second, LTChar)
    assert first.get_text() + second.get_text() == "AB"
    assert second.x0 == pytest.approx(first.x1 + 1)


def test_invalid_tj_operand_strict(monkeypatch):
    """Reject a non-array TJ operand in strict mode."""
    monkeypatch.setattr(settings, "STRICT", True)
    with pytest.raises(PDFTypeError, match="List required"):
        render_invalid_tj()
