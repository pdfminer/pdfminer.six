import io
import itertools

import pytest

from pdfminer.pdfdocument import PDFDocument, PDFNoPageLabels
from pdfminer.pdfexceptions import PDFObjectNotFound
from pdfminer.pdfpage import PDFPage
from pdfminer.pdfparser import PDFParser
from pdfminer.pdftypes import dict_value, int_value
from tests.helpers import absolute_sample_path


class TestPdfDocument:
    def test_get_zero_objid_raises_pdfobjectnotfound(self):
        with open(absolute_sample_path("simple1.pdf"), "rb") as in_file:
            parser = PDFParser(in_file)
            doc = PDFDocument(parser)
            with pytest.raises(PDFObjectNotFound):
                doc.getobj(0)

    def test_startxref_pointing_at_stream_with_indirect_length(self):
        # A wrong startxref offset can land on an ordinary stream object. Its
        # indirect /Length cannot be resolved without an xref, so the document
        # must fall back to scanning for objects. Tests
        # https://github.com/pdfminer/pdfminer.six/issues/946
        with open(absolute_sample_path("simple1.pdf"), "rb") as in_file:
            data = in_file.read()
        data = data.replace(b"<< /Length 86 >>", b"<< /Length 8 0 R >>")
        data = data.replace(b"trailer", b"8 0 obj\n86\nendobj\ntrailer")
        offset = data.index(b"5 0 obj")
        data += b"startxref\n%d\n%%%%EOF\n" % offset

        doc = PDFDocument(PDFParser(io.BytesIO(data)))

        assert dict_value(doc.catalog["Pages"])["Count"] == 1
        assert len(list(PDFPage.create_pages(doc))) == 1

    def test_encrypted_no_id(self):
        # Some documents may be encrypted but not have an /ID key in
        # their trailer. Tests
        # https://github.com/pdfminer/pdfminer.six/issues/594
        path = absolute_sample_path("encryption/encrypted_doc_no_id.pdf")
        with open(path, "rb") as fp:
            parser = PDFParser(fp)
            doc = PDFDocument(parser)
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
