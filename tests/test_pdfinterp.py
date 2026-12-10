from io import BytesIO

from pdfminer.pdfdevice import PDFDevice
from pdfminer.pdfinterp import PDFPageInterpreter, PDFResourceManager
from pdfminer.pdfpage import PDFPage
from pdfminer.utils import Matrix, Rect


def nested_form_xobject_pdf(depth: int) -> bytes:
    """Build a one page PDF with a chain of `depth` nested Form XObjects.

    The page invokes the first form once and every form invokes the next one
    twice, so the page expands to ``2 ** depth - 1`` form invocations while the
    file itself stays a few kilobytes.
    """
    objs = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /XObject << /X 4 0 R >> >> "
        b"/Contents %d 0 R >>" % (4 + depth),
    }
    for i in range(depth):
        objid = 4 + i
        if i + 1 < depth:
            resources = b"/Resources << /XObject << /X %d 0 R >> >>" % (objid + 1)
            body = b"/X Do /X Do"
        else:
            resources = b"/Resources << >>"
            body = b""
        objs[objid] = (
            b"<< /Type /XObject /Subtype /Form /BBox [0 0 612 792] "
            b"%s /Length %d >>\nstream\n%s\nendstream" % (resources, len(body), body)
        )
    objs[4 + depth] = b"<< /Length 5 >>\nstream\n/X Do\nendstream"

    out = bytearray(b"%PDF-1.7\n")
    offsets = {}
    for objid in sorted(objs):
        offsets[objid] = len(out)
        out += b"%d 0 obj\n%s\nendobj\n" % (objid, objs[objid])
    startxref = len(out)
    size = max(objs) + 1
    out += b"xref\n0 %d\n0000000000 65535 f \n" % size
    for objid in range(1, size):
        out += b"%010d 00000 n \n" % offsets[objid]
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        size,
        startxref,
    )
    return bytes(out)


class FigureCounter(PDFDevice):
    """Device that counts the figures it is asked to render."""

    def __init__(self, rsrcmgr: PDFResourceManager) -> None:
        super().__init__(rsrcmgr)
        self.figures = 0

    def begin_figure(self, name: str, bbox: Rect, matrix: Matrix) -> None:
        self.figures += 1


def count_figures(data: bytes, repeat: int = 1) -> int:
    rsrcmgr = PDFResourceManager()
    device = FigureCounter(rsrcmgr)
    interpreter = PDFPageInterpreter(rsrcmgr, device)
    for _ in range(repeat):
        for page in PDFPage.get_pages(BytesIO(data)):
            interpreter.process_page(page)
    return device.figures


class TestFormXObjectLimit:
    def test_nested_forms_are_bounded(self):
        """A chain of 20 forms asks for 2 ** 20 - 1 invocations."""
        assert (
            count_figures(nested_form_xobject_pdf(20))
            == PDFPageInterpreter.MAX_FORM_XOBJECTS
        )

    def test_forms_under_the_limit_are_all_processed(self):
        assert count_figures(nested_form_xobject_pdf(10)) == 2**10 - 1

    def test_limit_applies_per_page(self):
        """Each page gets a fresh budget, also on a reused interpreter."""
        assert (
            count_figures(nested_form_xobject_pdf(20), repeat=2)
            == 2 * PDFPageInterpreter.MAX_FORM_XOBJECTS
        )
