import logging
import threading
from collections.abc import Callable
from typing import Any, cast

import pytest

from pdfminer import settings
from pdfminer.high_level import extract_text
from pdfminer.pdfdocument import PDFDocument
from pdfminer.pdfparser import PDFParser, PDFSyntaxError
from pdfminer.pdftypes import PDFObjRef, resolve1, resolve_all
from tests.helpers import absolute_sample_path

SELF_REFERENCE_SAMPLE = "contrib/issue-1345-evil-self-reference.pdf"
FONT_BBOX_SAMPLE = "contrib/issue-1345-evil-self-reference-fontbbox.pdf"
TIMEOUT = 5


def call_with_timeout(func: Callable[[], Any]) -> Any:
    """Call func in a thread so that an endless loop fails the test.

    The thread is a daemon, so a loop that never ends does not keep the
    test process alive.
    """
    outcome: dict[str, Any] = {}

    def target() -> None:
        try:
            outcome["value"] = func()
        except BaseException as error:
            outcome["error"] = error

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(TIMEOUT)
    assert not thread.is_alive(), f"call did not return within {TIMEOUT} seconds"
    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]


class FakeDocument:
    """Document whose object n is a reference to the object given for n.

    An entry that is not an int is returned as the object itself.
    """

    def __init__(self, targets: dict[int, object]) -> None:
        self.targets = targets

    def getobj(self, objid: int) -> object:
        target = self.targets[objid]
        if isinstance(target, int):
            return PDFObjRef(cast(PDFDocument, self), target)
        return target


RESOLVERS = pytest.mark.parametrize(
    "resolve", [resolve1, resolve_all], ids=["resolve1", "resolve_all"]
)


@RESOLVERS
def test_self_reference_returns_default(resolve, caplog):
    with open(absolute_sample_path(SELF_REFERENCE_SAMPLE), "rb") as fp:
        doc = PDFDocument(PDFParser(fp))
        ref = PDFObjRef(doc, 5)
        with caplog.at_level(logging.WARNING, logger="pdfminer.pdftypes"):
            assert call_with_timeout(lambda: resolve(ref)) is None
            assert call_with_timeout(lambda: resolve(ref, "default")) == "default"
    assert "Circular reference to object 5" in caplog.text


@RESOLVERS
def test_self_reference_raises_in_strict_mode(resolve, monkeypatch):
    monkeypatch.setattr(settings, "STRICT", True)
    with open(absolute_sample_path(SELF_REFERENCE_SAMPLE), "rb") as fp:
        doc = PDFDocument(PDFParser(fp))
        ref = PDFObjRef(doc, 5)
        with pytest.raises(PDFSyntaxError):
            call_with_timeout(lambda: resolve(ref))


class TestResolve1:
    @pytest.mark.parametrize("strict", [False, True])
    def test_chain_of_two_references(self, monkeypatch, strict):
        monkeypatch.setattr(settings, "STRICT", strict)
        doc = cast(PDFDocument, FakeDocument({5: 6, 6: 5}))
        if strict:
            with pytest.raises(PDFSyntaxError):
                call_with_timeout(lambda: resolve1(PDFObjRef(doc, 5)))
        else:
            assert call_with_timeout(lambda: resolve1(PDFObjRef(doc, 5))) is None

    def test_chain_of_references_resolves(self):
        doc = cast(PDFDocument, FakeDocument({5: 6, 6: 7, 7: "value"}))
        assert resolve1(PDFObjRef(doc, 5)) == "value"

    def test_extraction_finishes_on_self_referencing_object(self):
        path = absolute_sample_path(SELF_REFERENCE_SAMPLE)
        text = call_with_timeout(lambda: extract_text(path))
        assert "Hello" in text


class TestResolveAll:
    def test_self_reference_inside_a_list(self):
        doc = cast(PDFDocument, FakeDocument({5: 5, 6: "value"}))
        refs = [PDFObjRef(doc, 6), PDFObjRef(doc, 5)]
        assert call_with_timeout(lambda: resolve_all(refs)) == ["value", None]

    def test_chain_of_references_resolves(self):
        fake = FakeDocument({5: 6, 7: "b"})
        doc = cast(PDFDocument, fake)
        fake.targets[6] = ["a", PDFObjRef(doc, 7)]
        assert resolve_all(PDFObjRef(doc, 5)) == ["a", "b"]

    def test_extraction_finishes_on_self_referencing_font_bbox(self):
        path = absolute_sample_path(FONT_BBOX_SAMPLE)
        text = call_with_timeout(lambda: extract_text(path))
        assert "Hello" in text
