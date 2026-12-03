import hashlib
import io
import itertools
import struct
import zlib

import pytest

from pdfminer.arcfour import Arcfour
from pdfminer.high_level import extract_text
from pdfminer.pdfdocument import (
    PDFDocument,
    PDFNoPageLabels,
    PDFStandardSecurityHandler,
    PDFXRefFallback,
)
from pdfminer.pdfexceptions import PDFObjectNotFound
from pdfminer.pdfpage import PDFPage
from pdfminer.pdfparser import PDFParser
from pdfminer.pdftypes import dict_value, int_value
from tests.helpers import absolute_sample_path


def _build_four_page_pdf(
    *,
    override_offsets: dict[int, int] | None = None,
    omit_xref_ids: set[int] | None = None,
    indirect_length_for_page1: bool = False,
) -> bytes:
    """Build a minimal 4-page PDF with two intermediate /Pages nodes (objs 3 and 4)."""
    buf = bytearray(b"%PDF-1.4\n")
    offsets: dict[int, int] = {}

    def add_obj(objid: int, body: bytes) -> None:
        offsets[objid] = len(buf)
        buf.extend(f"{objid} 0 obj\n".encode("ascii"))
        buf.extend(body)
        buf.extend(b"\nendobj\n")

    add_obj(1, b"<< /Type /Catalog /Pages 2 0 R >>")
    add_obj(2, b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 4 >>")
    add_obj(3, b"<< /Type /Pages /Parent 2 0 R /Kids [5 0 R 6 0 R] /Count 2 >>")
    add_obj(4, b"<< /Type /Pages /Parent 2 0 R /Kids [7 0 R 8 0 R] /Count 2 >>")
    add_obj(9, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    page_specs = [
        (5, 3, 10, b"BT /F1 12 Tf 72 720 Td (Page 1) Tj ET"),
        (6, 3, 11, b"BT /F1 12 Tf 72 720 Td (Page 2) Tj ET"),
        (7, 4, 12, b"BT /F1 12 Tf 72 720 Td (Page 3) Tj ET"),
        (8, 4, 13, b"BT /F1 12 Tf 72 720 Td (Page 4) Tj ET"),
    ]
    for page_id, parent_id, content_id, stream_data in page_specs:
        add_obj(
            page_id,
            (
                f"<< /Type /Page /Parent {parent_id} 0 R "
                f"/MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 9 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii"),
        )
        if indirect_length_for_page1 and content_id == 10:
            length_spec = b"14 0 R"
        else:
            length_spec = str(len(stream_data)).encode("ascii")
        add_obj(
            content_id,
            b"<< /Length "
            + length_spec
            + b" >>\nstream\n"
            + stream_data
            + b"\nendstream",
        )

    if indirect_length_for_page1:
        add_obj(14, str(len(page_specs[0][3])).encode("ascii"))

    max_id = max(offsets)
    xref_pos = len(buf)
    omit = omit_xref_ids or set()
    overrides = override_offsets or {}

    buf.extend(b"xref\n")
    # Build contiguous subsections excluding any omitted object IDs
    entries: list[tuple[int, bytes]] = [(0, b"0000000000 65535 f \n")]
    for objid in range(1, max_id + 1):
        if objid in omit:
            continue
        pos = overrides.get(objid, offsets[objid])
        entries.append((objid, f"{pos:010d} 00000 n \n".encode("ascii")))

    idx = 0
    while idx < len(entries):
        start_id = entries[idx][0]
        end = idx + 1
        while end < len(entries) and entries[end][0] == entries[end - 1][0] + 1:
            end += 1
        buf.extend(f"{start_id} {end - idx}\n".encode("ascii"))
        for _, line in entries[idx:end]:
            buf.extend(line)
        idx = end

    buf.extend(
        (
            f"trailer\n<< /Size {max_id + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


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

    def test_intact_pdf_does_not_load_fallback_xref(self):
        data = _build_four_page_pdf()
        doc = PDFDocument(PDFParser(io.BytesIO(data)))
        pages = list(PDFPage.create_pages(doc))
        assert len(pages) == 4
        assert not any(isinstance(x, PDFXRefFallback) for x in doc.xrefs)

    def test_misdirected_xref_recovers_all_pages_lazily(self):
        # Point intermediate /Pages node 3 at object 4's offset (objid mismatch)
        intact = _build_four_page_pdf()
        obj4_pos = intact.index(b"4 0 obj\n")
        misdirected = _build_four_page_pdf(override_offsets={3: obj4_pos})

        doc = PDFDocument(PDFParser(io.BytesIO(misdirected)))
        pages = list(PDFPage.create_pages(doc))
        assert len(pages) == 4
        assert sum(isinstance(x, PDFXRefFallback) for x in doc.xrefs) == 1
        text = extract_text(io.BytesIO(misdirected))
        for page_no in range(1, 5):
            assert f"Page {page_no}" in text

    def test_misdirected_xref_past_eof_recovers_all_pages(self):
        misdirected = _build_four_page_pdf(override_offsets={3: 999999})
        doc = PDFDocument(PDFParser(io.BytesIO(misdirected)))
        assert len(list(PDFPage.create_pages(doc))) == 4
        text = extract_text(io.BytesIO(misdirected))
        for page_no in range(1, 5):
            assert f"Page {page_no}" in text

    def test_missing_xref_entry_recovers_all_pages(self):
        missing = _build_four_page_pdf(omit_xref_ids={3})
        doc = PDFDocument(PDFParser(io.BytesIO(missing)))
        assert len(list(PDFPage.create_pages(doc))) == 4
        text = extract_text(io.BytesIO(missing))
        for page_no in range(1, 5):
            assert f"Page {page_no}" in text

    def test_misdirected_indirect_stream_length_recovers(self):
        # Point indirect /Length (obj 14) at obj 9's offset to test re-entrant getobj
        intact = _build_four_page_pdf(indirect_length_for_page1=True)
        obj9_pos = intact.index(b"9 0 obj\n")
        misdirected = _build_four_page_pdf(
            override_offsets={14: obj9_pos},
            indirect_length_for_page1=True,
        )
        text = extract_text(io.BytesIO(misdirected))
        for page_no in range(1, 5):
            assert f"Page {page_no}" in text

    def test_fallback_disabled_does_not_recover_misdirected_xref(self):
        intact = _build_four_page_pdf()
        obj4_pos = intact.index(b"4 0 obj\n")
        misdirected = _build_four_page_pdf(override_offsets={3: obj4_pos})

        doc = PDFDocument(PDFParser(io.BytesIO(misdirected)), fallback=False)
        with pytest.raises(PDFObjectNotFound):
            doc.getobj(3)
        assert not any(isinstance(x, PDFXRefFallback) for x in doc.xrefs)

    def test_missing_objid_scans_fallback_at_most_once(self, monkeypatch):
        data = _build_four_page_pdf()
        doc = PDFDocument(PDFParser(io.BytesIO(data)))
        calls = 0
        orig_load = PDFXRefFallback.load

        def counting_load(self, parser):
            nonlocal calls
            calls += 1
            return orig_load(self, parser)

        monkeypatch.setattr(PDFXRefFallback, "load", counting_load)

        with pytest.raises(PDFObjectNotFound):
            doc.getobj(99999)
        with pytest.raises(PDFObjectNotFound):
            doc.getobj(99998)
        assert calls == 1
        assert sum(isinstance(x, PDFXRefFallback) for x in doc.xrefs) == 1

    def test_lazy_fallback_preserves_parser_fallback_flag_on_encrypted_doc(self):
        path = absolute_sample_path("encryption/encrypted_doc_no_id.pdf")
        with open(path, "rb") as fp:
            parser = PDFParser(fp)
            doc = PDFDocument(parser)
            assert parser.fallback is False
            with pytest.raises(PDFObjectNotFound):
                doc.getobj(99999)
            assert parser.fallback is False

    def test_lazy_fallback_handles_encrypted_objstm(self):
        # Build a genuine RC4-40 encrypted PDF containing an encrypted /ObjStm
        # (obj 7) that holds the /Pages object (obj 2).
        pad = PDFStandardSecurityHandler.PASSWORD_PADDING
        o_val = Arcfour(hashlib.md5(pad).digest()[:5]).encrypt(pad)
        p_val = -4
        docid = b"0123456789abcdef"
        file_key = hashlib.md5(
            pad + o_val + struct.pack("<L", p_val & 0xFFFFFFFF) + docid
        ).digest()[:5]
        u_val = Arcfour(file_key).encrypt(pad)

        def rc4_obj(objid: int, data: bytes) -> bytes:
            obj_key = hashlib.md5(
                file_key + struct.pack("<L", objid)[:3] + b"\x00\x00"
            ).digest()[:10]
            return Arcfour(obj_key).encrypt(data)

        def build_encrypted_objstm_pdf(*, misdirect_obj2: bool) -> bytes:
            buf = bytearray(b"%PDF-1.5\n")
            offsets: dict[int, int] = {}

            def add_obj(objid: int, body: bytes) -> None:
                offsets[objid] = len(buf)
                buf.extend(f"{objid} 0 obj\n".encode("ascii"))
                buf.extend(body)
                buf.extend(b"\nendobj\n")

            add_obj(1, b"<< /Type /Catalog /Pages 2 0 R >>")
            add_obj(
                3,
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
            )
            add_obj(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

            content_plain = b"BT /F1 12 Tf 72 720 Td (Encrypted ObjStm Page) Tj ET"
            content_enc = rc4_obj(5, content_plain)
            add_obj(
                5,
                f"<< /Length {len(content_enc)} >>\nstream\n".encode("ascii")
                + content_enc
                + b"\nendstream",
            )

            add_obj(
                6,
                (
                    f"<< /Filter /Standard /V 1 /R 2 /P {p_val} "
                    f"/O <{o_val.hex()}> /U <{u_val.hex()}> >>"
                ).encode("ascii"),
            )

            # Object stream 7 holds object 2 (/Pages)
            obj2_body = b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"
            header = b"2 0 "
            objstm_plain = zlib.compress(header + obj2_body)
            objstm_enc = rc4_obj(7, objstm_plain)
            add_obj(
                7,
                (
                    f"<< /Type /ObjStm /N 1 /First {len(header)} "
                    f"/Filter /FlateDecode /Length {len(objstm_enc)} >>\nstream\n"
                ).encode("ascii")
                + objstm_enc
                + b"\nendstream",
            )

            xref_pos = len(buf)
            buf.extend(b"xref\n0 8\n")
            buf.extend(b"0000000000 65535 f \n")
            buf.extend(f"{offsets[1]:010d} 00000 n \n".encode("ascii"))
            if misdirect_obj2:
                # Point obj 2 to obj 4's offset (mismatch) so lazy fallback must
                # decrypt /ObjStm 7 to recover obj 2.
                buf.extend(f"{offsets[4]:010d} 00000 n \n".encode("ascii"))
            else:
                buf.extend(b"0000000000 65535 f \n")
            for oid in (3, 4, 5, 6, 7):
                buf.extend(f"{offsets[oid]:010d} 00000 n \n".encode("ascii"))
            buf.extend(
                (
                    f"trailer\n<< /Size 8 /Root 1 0 R /Encrypt 6 0 R "
                    f"/ID [<{docid.hex()}> <{docid.hex()}>] >>\n"
                    f"startxref\n{xref_pos}\n%%EOF\n"
                ).encode("ascii")
            )
            return bytes(buf)

        for misdirect in (False, True):
            pdf_bytes = build_encrypted_objstm_pdf(misdirect_obj2=misdirect)
            parser = PDFParser(io.BytesIO(pdf_bytes))
            doc = PDFDocument(parser, password="")
            assert parser.fallback is False
            # Nonexistent object must raise PDFObjectNotFound, not AssertionError
            with pytest.raises(PDFObjectNotFound):
                doc.getobj(99999)
            assert parser.fallback is False
            # Encrypted /ObjStm was decrypted and recovered /Pages (obj 2)
            assert len(list(PDFPage.create_pages(doc))) == 1
            assert "Encrypted ObjStm Page" in extract_text(
                io.BytesIO(pdf_bytes), password=""
            )

    @pytest.mark.parametrize(
        "bad_objstm_dict",
        [
            # Indirect /N (not directly an int during fallback scan)
            b"<< /Type /ObjStm /N 14 0 R /First 0 /Length 0 >>\nstream\n\nendstream",
            # Unsupported filter on /ObjStm
            (
                b"<< /Type /ObjStm /N 1 /First 0 /Filter /NoSuchFilter /Length 4 >>\n"
                b"stream\ndata\nendstream"
            ),
        ],
    )
    def test_lazy_fallback_isolates_malformed_objstm_and_recovers_direct_objects(
        self, bad_objstm_dict: bytes
    ) -> None:
        # Place a malformed /ObjStm BEFORE a misdirected /Pages node (obj 3).
        # The bad /ObjStm must neither leak TypeError/PDFNotImplementedError nor
        # abort discovery of direct object 3 later in the stream.
        buf = bytearray(b"%PDF-1.4\n")
        offsets: dict[int, int] = {}

        def add_obj(objid: int, body: bytes) -> None:
            offsets[objid] = len(buf)
            buf.extend(f"{objid} 0 obj\n".encode("ascii"))
            buf.extend(body)
            buf.extend(b"\nendobj\n")

        # Malformed /ObjStm appears first in the PDF body
        add_obj(14, b"1")
        add_obj(15, bad_objstm_dict)
        add_obj(1, b"<< /Type /Catalog /Pages 2 0 R >>")
        add_obj(2, b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 4 >>")
        add_obj(3, b"<< /Type /Pages /Parent 2 0 R /Kids [5 0 R 6 0 R] /Count 2 >>")
        add_obj(4, b"<< /Type /Pages /Parent 2 0 R /Kids [7 0 R 8 0 R] /Count 2 >>")
        add_obj(9, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        for page_id, parent_id, content_id, label in (
            (5, 3, 10, b"Page 1"),
            (6, 3, 11, b"Page 2"),
            (7, 4, 12, b"Page 3"),
            (8, 4, 13, b"Page 4"),
        ):
            stream_data = b"BT /F1 12 Tf 72 720 Td (" + label + b") Tj ET"
            add_obj(
                page_id,
                (
                    f"<< /Type /Page /Parent {parent_id} 0 R "
                    f"/MediaBox [0 0 612 792] "
                    f"/Resources << /Font << /F1 9 0 R >> >> "
                    f"/Contents {content_id} 0 R >>"
                ).encode("ascii"),
            )
            add_obj(
                content_id,
                (
                    f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
                    + stream_data
                    + b"\nendstream"
                ),
            )

        xref_pos = len(buf)
        buf.extend(b"xref\n0 16\n0000000000 65535 f \n")
        for oid in range(1, 16):
            # Misdirect obj 3 to obj 4's offset
            pos = offsets[4] if oid == 3 else offsets[oid]
            buf.extend(f"{pos:010d} 00000 n \n".encode("ascii"))
        trailer = f"trailer\n<< /Size 16 /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n"
        buf.extend(trailer.encode("ascii"))
        pdf_bytes = bytes(buf)

        doc = PDFDocument(PDFParser(io.BytesIO(pdf_bytes)))
        assert len(list(PDFPage.create_pages(doc))) == 4
        text = extract_text(io.BytesIO(pdf_bytes))
        for page_no in range(1, 5):
            assert f"Page {page_no}" in text
        with pytest.raises(PDFObjectNotFound):
            doc.getobj(99999)
