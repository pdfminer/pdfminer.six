from pdfminer.converter import PDFPageAggregator
from pdfminer.layout import LTChar, LTPage
from pdfminer.pdfinterp import PDFPageInterpreter, PDFResourceManager
from pdfminer.pdftypes import PDFStream
from pdfminer.psparser import LIT


def test_double_quote_moves_to_next_line():
    """The double quote operator is equivalent to Tw, Tc and a single quote."""
    manager = PDFResourceManager()
    font = {"Subtype": LIT("Type1"), "BaseFont": LIT("Helvetica")}

    def positions(show):
        device = PDFPageAggregator(manager)
        device.cur_item = LTPage(1, (0, 0, 200, 200))
        stream = PDFStream({}, b"BT /F1 10 Tf 12 TL 20 150 Td (A) Tj " + show + b" ET")
        stream.set_objid(1, 0)
        PDFPageInterpreter(manager, device).render_contents(
            {"Font": {"F1": font}}, [stream]
        )
        return [c.bbox for c in device.cur_item if isinstance(c, LTChar)]

    actual = positions(b'3 1 (B C) "')
    assert len(actual) == 4
    assert actual == positions(b"3 Tw 1 Tc (B C) '")
