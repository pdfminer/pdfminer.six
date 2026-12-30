"""Path operators are skipped if nobody uses the paths, and nothing else changes."""

import io

import pytest

from pdfminer.converter import TextConverter
from pdfminer.pdfdevice import PDFDevice
from pdfminer.pdfinterp import (
    PathSkippingContentParser,
    PDFPageInterpreter,
    PDFResourceManager,
)
from pdfminer.pdftypes import PDFStream
from pdfminer.psparser import LIT, PSEOF

FONT = {"Type": LIT("Font"), "Subtype": LIT("Type1"), "BaseFont": LIT("Helvetica")}
PATHS = b"10 20 m 30.5 -.4 l S 0 0 5 5 re f " * 10


class StringConverter(TextConverter):
    """Keeps every string, with its position and color."""

    def __init__(self, rsrcmgr):
        super().__init__(rsrcmgr, io.StringIO())
        self.strings = []

    def render_string(self, textstate, seq, ncs, graphicstate):
        state = self.ctm, textstate.matrix, textstate.fontsize, graphicstate.ncolor
        self.strings.append((seq, *state))


class PathConverter(StringConverter):
    """Uses the paths, so every operator is parsed."""

    n_paths = 0

    def paint_path(self, *args):
        self.n_paths += 1


class PathDevice:
    """Not a `PDFDevice`, but passes everything on to one."""

    n_paths = 0

    def __init__(self, rsrcmgr):
        self.device = StringConverter(rsrcmgr)

    def __getattr__(self, name):
        return getattr(self.device, name)

    def paint_path(self, *args):
        self.n_paths += 1


def make_streams(*contents):
    streams = [PDFStream({}, content) for content in contents]
    for objid, stream in enumerate(streams, start=1):
        stream.set_objid(objid, 0)
    return streams


def render(device_class, *contents, interpreter_class=PDFPageInterpreter):
    rsrcmgr = PDFResourceManager()
    device = device_class(rsrcmgr)
    interpreter = interpreter_class(rsrcmgr, device)
    interpreter.render_contents({"Font": {"F1": FONT}}, make_streams(*contents))
    return device


def assert_same_strings(*contents):
    strings = render(StringConverter, *contents).strings
    assert strings == render(PathConverter, *contents).strings, contents
    return strings


@pytest.mark.parametrize(
    ("operators", "n_operands"),
    [("m l", 2), ("v y re", 4), ("c", 6), ("h S s f F f* B B* b b* n W W*", 0)],
)
def test_operator_takes_its_own_operands(operators, n_operands):
    numbers = [b"12", b"-.5", b"+2.", b"3.25", b"0", b"-4", b"5", b"6", b"7"]
    for operator in operators.split():
        for n in range(len(numbers)):
            path = b" ".join([*numbers[:n], operator.encode(), b""])
            if n == n_operands:
                parser = PathSkippingContentParser(make_streams(path))
                with pytest.raises(PSEOF):
                    parser.nextobject()
            # `Td` moves the text by the last two operands that are left
            assert_same_strings(b"/F1 9 Tf 30 -40 50 -60 x " + path + b"Td (a) Tj")


@pytest.mark.parametrize(
    "contents",
    [
        [b"(0 0 m 5 5 l S) Tj"],
        [rb"(a\) 1 2 m \( (b 3 4 l S) \\) Tj 1 2 m"],
        [b"[(ab) 1 2 m 3 4 l S (cd)] TJ"],
        [b"<</K 1 2 m >> 0 0 m (a) Tj"],
        [b"BI /BPC 8 ID 1 2 m ( EI (a) Tj"],
        [b"% 1 2 m (\n(a) Tj 1 2 m % ) S\n(b) Tj"],
        # Split over two streams
        [b"(a 1 2 m ", b" 3 4 l S b) Tj"],
        [b"30 -40 1 2 m 7", b" 8 l S Td (a) Tj"],
        [b"30 -40 1 2 3 4 r", b"e f Td (a) Tj"],
        # Malformed numbers and operators, or no whitespace
        [b"30 -40 1 --2 m Td (a) Tj"],
        [b"30 -40 5 1.2.3 4 l Td (a) Tj"],
        [b"30 -40 1 2 mx 3 4 l\0 f*x S* Td (a) Tj"],
        [b"30 -40 1 2 m(a)Tj 1 2 m/F1 9 Tf 3 4 l[(b)]TJ"],
        # The matrix and the color are kept
        [b"q 1 0 0 1 9 9 cm 0 0 m 1 0 0 rg f (a) Tj Q 0 0 m (b) Tj"],
    ],
)
def test_text_is_kept(contents):
    assert assert_same_strings(b"/F1 9 Tf " + contents[0], *contents[1:])


def test_text_is_kept_at_buffer_boundary():
    content = b"0 0 m 1.5 -2 l S 1 2 3 4 re f* (1 2 m) Tj "
    for n in range(len(content)):
        start = b"/F1 9 Tf".ljust(PathSkippingContentParser.BUFSIZ - n)
        assert len(assert_same_strings(start + content)) == 1


@pytest.mark.parametrize("device_class", [StringConverter, PDFDevice])
def test_paths_are_skipped(device_class, monkeypatch):
    monkeypatch.setattr(PDFPageInterpreter, "push", lambda *args: pytest.fail())
    render(device_class, PATHS)


@pytest.mark.parametrize("device_class", [PathConverter, PathDevice])
def test_device_gets_paths(device_class):
    assert render(device_class, PATHS).n_paths == 20


def test_device_without_paint_path():
    class Device:
        def __init__(self, rsrcmgr):
            pass

        def set_ctm(self, ctm):
            pass

    render(Device, b"1 w ")


def test_interpreter_gets_paths():
    paths = []

    class PathInterpreter(PDFPageInterpreter):
        def do_re(self, x, y, w, h):
            paths.append((x, y, w, h))

    render(StringConverter, PATHS, interpreter_class=PathInterpreter)
    assert paths == [(0, 0, 5, 5)] * 10
