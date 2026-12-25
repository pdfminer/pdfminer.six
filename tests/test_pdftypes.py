from pdfminer.pdftypes import PDFObjRef


class FakeDoc:
    pass


def test_pdfobjref_equality_same_document_and_objid() -> None:
    doc = FakeDoc()
    assert PDFObjRef(doc, 1) == PDFObjRef(doc, 1)
    assert hash(PDFObjRef(doc, 1)) == hash(PDFObjRef(doc, 1))
    assert PDFObjRef(doc, 1) in {PDFObjRef(doc, 1)}


def test_pdfobjref_inequality() -> None:
    doc = FakeDoc()
    other_doc = FakeDoc()
    assert PDFObjRef(doc, 1) != PDFObjRef(doc, 2)
    assert PDFObjRef(doc, 1) != PDFObjRef(other_doc, 1)
    assert PDFObjRef(doc, 1) != 1
    assert PDFObjRef(None, 1) == PDFObjRef(None, 1)
