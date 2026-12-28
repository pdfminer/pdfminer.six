import itertools
from io import BytesIO

import pytest

from pdfminer.pdfdocument import PDFDocument, PDFNoPageLabels
from pdfminer.pdfexceptions import PDFObjectNotFound
from pdfminer.pdfpage import PDFPage
from pdfminer.pdfparser import PDFParser
from pdfminer.pdftypes import dict_value, int_value
from tests.helpers import absolute_sample_path


class TestPdfDocument:
    @pytest.mark.parametrize(
        ("version", "length_delta", "leading_obj", "expected"),
        [
            (b"1", 0, b"", True),
            (b"1.0", 0, b"", True),
            (b"1", -1, b"", False),
            (b"true", 0, b"", False),
            (b"1", 0, b"3 0 obj 0 endobj\n", False),
            (b"1", 0, b"%" + b"x" * 1024 + b"\n", False),
        ],
    )
    def test_is_linearized(self, version, length_delta, leading_obj, expected):
        pdf = (
            b"%PDF-1.5\n"
            + leading_obj
            + b"1 0 obj << /Linearized "
            + version
            + b" /L LENGTH >> endobj\n"
            b"2 0 obj << /Type /Catalog >> endobj\n"
            b"trailer << /Root 2 0 R >>\n%%EOF\n"
        )
        fp = BytesIO(pdf.replace(b"LENGTH", b"%06d" % (len(pdf) + length_delta)))
        doc = PDFDocument(PDFParser(fp))
        position = fp.tell()
        assert doc.is_linearized is expected
        assert fp.tell() == position

    def test_get_zero_objid_raises_pdfobjectnotfound(self):
        with open(absolute_sample_path("simple1.pdf"), "rb") as in_file:
            parser = PDFParser(in_file)
            doc = PDFDocument(parser)
            with pytest.raises(PDFObjectNotFound):
                doc.getobj(0)

    def test_encrypted_no_id(self):
        # Some documents may be encrypted but not have an /ID key in
        # their trailer. Tests
        # https://github.com/pdfminer/pdfminer.six/issues/594
        path = absolute_sample_path("encryption/encrypted_doc_no_id.pdf")
        with open(path, "rb") as fp:
            parser = PDFParser(fp)
            doc = PDFDocument(parser)
            assert not doc.is_linearized
            assert doc.info == [{"Producer": b"European Patent Office"}]

    def test_page_labels(self):
        path = absolute_sample_path("contrib/pagelabels.pdf")
        with open(path, "rb") as fp:
            parser = PDFParser(fp)
            doc = PDFDocument(parser)
            total_pages = int_value(dict_value(doc.catalog["Pages"])["Count"])
            assert list(itertools.islice(doc.get_page_labels(), total_pages)) == [
                "iii",
                "iv",
                "1",
                "2",
                "1",
            ]

    def test_no_page_labels(self):
        path = absolute_sample_path("simple1.pdf")
        with open(path, "rb") as fp:
            parser = PDFParser(fp)
            doc = PDFDocument(parser)

            with pytest.raises(PDFNoPageLabels):
                doc.get_page_labels()

    def test_annotations(self):
        path = absolute_sample_path("contrib/issue-1082-annotations.pdf")
        with open(path, "rb") as fp:
            parser = PDFParser(fp)
            doc = PDFDocument(parser)
            for _i, page in enumerate(PDFPage.create_pages(doc)):
                print(page)
