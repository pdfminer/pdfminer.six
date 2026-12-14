import io
import itertools

import pytest

from pdfminer.high_level import extract_text_to_fp
from pdfminer.pdfdocument import (
    PDFDocument,
    PDFNoPageLabels,
    PDFXRef,
    PDFXRefFallback,
    PDFXRefStream,
)
from pdfminer.pdfexceptions import PDFKeyError, PDFObjectNotFound
from pdfminer.pdfpage import PDFPage
from pdfminer.pdfparser import PDFParser
from pdfminer.pdftypes import dict_value, int_value
from pdfminer.psparser import KWD
from tests.helpers import absolute_sample_path


class TestPdfDocument:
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

    def test_malformed_objstm_non_int_objid_in_fallback_xref(self):
        # Regression test for https://github.com/pdfminer/pdfminer.six/issues/1329
        # An XRef stream with a broken /Prev triggers PDFXRefFallback; an ObjStm
        # containing a PSKeyword in an object-ID slot must not pollute offsets
        # and cause TypeError when PDFPage.create_pages iterates xref.get_objids().
        body = (
            b"%PDF-1.6\n"
            b"1 0 obj\n<</Type/Catalog>>\nendobj\n"
            b"2 0 obj\n"
            b"<</Type/ObjStm/N 2/First 12/Length 16>>\n"
            b"stream\n"
            b"badkw 0 99 0 1 2\n"
            b"endstream\n"
            b"endobj\n"
        )
        xref_offset = len(body)
        # Single xref stream entry (type=1, offset=9, gen=0) covering object 1,
        # with an invalid /Prev so PDFDocument falls back to PDFXRefFallback.
        xref_data = bytes([1, 0, 9, 0])
        xref_obj = (
            b"3 0 obj\n"
            b"<</Type/XRef/Size 2/Index[1 1]/W[1 2 1]/Root 1 0 R"
            b"/Prev 999999/Length "
            + str(len(xref_data)).encode()
            + b">>\nstream\n"
            + xref_data
            + b"\nendstream\nendobj\n"
            b"startxref\n" + str(xref_offset).encode() + b"\n%%EOF\n"
        )
        pdf_bytes = body + xref_obj

        out = io.BytesIO()
        extract_text_to_fp(io.BytesIO(pdf_bytes), out)

        parser = PDFParser(io.BytesIO(pdf_bytes))
        doc = PDFDocument(parser)
        fallback_xrefs = [x for x in doc.xrefs if isinstance(x, PDFXRefFallback)]
        assert len(fallback_xrefs) == 1
        assert 99 in fallback_xrefs[0].offsets
        assert KWD(b"badkw") not in fallback_xrefs[0].offsets
        assert all(type(k) is int for k in fallback_xrefs[0].offsets)

    def test_fallback_xref_skips_invalid_objstm_entries_and_n(self):
        pdf_bytes = (
            b"%PDF-1.6\n"
            b"1 0 obj\n"
            b"<</Type/ObjStm/N 4/First 24/Length 28>>\n"
            b"stream\n"
            b"[1] 0 true 0 badkw 0 42 0 1\n"
            b"endstream\n"
            b"endobj\n"
            b"2 0 obj\n"
            b"<</Type/ObjStm/N /bad/First 0/Length 4>>\n"
            b"stream\n"
            b"10 0\n"
            b"endstream\n"
            b"endobj\n"
            b"3 0 obj\n<</Type/Catalog>>\nendobj\n"
            b"trailer\n<</Root 3 0 R>>\n"
        )
        parser = PDFParser(io.BytesIO(pdf_bytes))
        doc = PDFDocument(parser)
        fallback_xrefs = [x for x in doc.xrefs if isinstance(x, PDFXRefFallback)]
        assert len(fallback_xrefs) == 1
        assert 42 in fallback_xrefs[0].offsets
        assert 10 not in fallback_xrefs[0].offsets
        assert all(type(k) is int for k in fallback_xrefs[0].offsets)

    def test_getobj_and_xref_stream_reject_non_int_objid(self):
        body = b"%PDF-1.6\n1 0 obj\n<</Type/Catalog>>\nendobj\n"
        xref_offset = len(body)
        xref_data = bytes([1, 0, 9, 0])
        pdf_bytes = (
            body + b"2 0 obj\n"
            b"<</Type/XRef/Size 2/Index[1 1]/W[1 2 1]/Root 1 0 R/Length "
            + str(len(xref_data)).encode()
            + b">>\nstream\n"
            + xref_data
            + b"\nendstream\nendobj\n"
            b"startxref\n" + str(xref_offset).encode() + b"\n%%EOF\n"
        )
        parser = PDFParser(io.BytesIO(pdf_bytes))
        doc = PDFDocument(parser)
        xref_stream = doc.xrefs[0]
        assert isinstance(xref_stream, PDFXRefStream)

        plain_xref = PDFXRef()
        for bad_objid in (KWD(b"bad"), True, [1]):
            with pytest.raises(PDFKeyError):
                plain_xref.get_pos(bad_objid)  # type: ignore[arg-type]
            with pytest.raises(PDFKeyError):
                xref_stream.get_pos(bad_objid)  # type: ignore[arg-type]
            with pytest.raises(PDFObjectNotFound):
                doc.getobj(bad_objid)  # type: ignore[arg-type]
