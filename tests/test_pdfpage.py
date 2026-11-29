from io import BytesIO

from pdfminer.pdfdocument import PDFDocument
from pdfminer.pdfpage import PDFPage
from pdfminer.pdfparser import PDFParser
from tests.helpers import absolute_sample_path


class TestPdfPage:
    def test_page_labels(self):
        path = absolute_sample_path("contrib/pagelabels.pdf")
        expected_labels = ["iii", "iv", "1", "2", "1"]

        with open(path, "rb") as fp:
            parser = PDFParser(fp)
            doc = PDFDocument(parser)
            for i, page in enumerate(PDFPage.create_pages(doc)):
                assert page.label == expected_labels[i]


def _make_pdf(page_attrs: bytes, extra_objects: list[bytes]) -> bytes:
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R " + page_attrs + b" >>",
        *extra_objects,
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for objid, body in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf.extend(f"{objid} 0 obj\n".encode("ascii"))
        pdf.extend(body + b"\nendobj\n")
    xref_offset = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for offset in offsets:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return bytes(pdf)


def _first_page(data: bytes) -> PDFPage:
    doc = PDFDocument(PDFParser(BytesIO(data)))
    return next(PDFPage.create_pages(doc))


class TestPdfPageBoxes:
    def test_mediabox_indirect_reference_to_null(self):
        page = _first_page(_make_pdf(b"/MediaBox 4 0 R", [b"null"]))
        assert page.mediabox == (0.0, 0.0, 612.0, 792.0)

    def test_cropbox_indirect_reference_to_null(self):
        page = _first_page(
            _make_pdf(b"/MediaBox [0 0 200 300] /CropBox 4 0 R", [b"null"])
        )
        assert page.cropbox == (0.0, 0.0, 200.0, 300.0)

    def test_mediabox_indirect_reference_to_array(self):
        page = _first_page(_make_pdf(b"/MediaBox 4 0 R", [b"[0 0 200 300]"]))
        assert page.mediabox == (0.0, 0.0, 200.0, 300.0)
