import subprocess
import sys
from base64 import a85decode, a85encode

import pytest

from pdfminer.ascii85 import ascii85decode, asciihexdecode
from pdfminer.pdftypes import PDFStream
from pdfminer.psparser import LIT


@pytest.mark.parametrize("prefix", [b"", b"<~", b"~", b" \t< \r~ \n"])
@pytest.mark.parametrize("suffix", [b"", b"~>", b"~", b" \n~ \t> \r"])
@pytest.mark.parametrize("data", [b"", b"hello", b"\x00" * 4, bytes(range(256))])
def test_ascii85_delimiters(prefix: bytes, suffix: bytes, data: bytes) -> None:
    """Optional and damaged Adobe delimiters remain supported."""
    assert ascii85decode(prefix + a85encode(data) + suffix) == data


@pytest.mark.parametrize("encoded", [b"<!!!>", b">!!!!", b"!!!!<", b"!! <\t>!"])
def test_ascii85_angle_brackets_are_digits(encoded: bytes) -> None:
    assert ascii85decode(encoded) == a85decode(encoded)


@pytest.mark.parametrize("encoded", [b"v", b"!z", b"!~!"])
def test_ascii85_invalid_data(encoded: bytes) -> None:
    with pytest.raises(ValueError):
        ascii85decode(encoded)


def test_ascii85_pdf_stream() -> None:
    data = b"PDF stream content"
    stream = PDFStream({"Filter": LIT("ASCII85Decode")}, a85encode(data, adobe=True))
    assert stream.get_data() == data


def test_ascii85_long_whitespace() -> None:
    """A whitespace-padded valid stream should not trigger regex backtracking.

    Use a subprocess with a generous deadline so a regression cannot stall
    the test process and the test does not rely on microbenchmark timings.
    """
    subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "from pdfminer.ascii85 import ascii85decode; "
                "from base64 import a85encode; "
                "data = b'PDF stream content'; "
                "padding = b' ' * 65536; "
                "encoded = a85encode(data); "
                "assert ascii85decode(padding + encoded) == data; "
                "assert ascii85decode(encoded + padding) == data; "
                "assert ascii85decode(padding) == b''"
            ),
        ],
        check=True,
        timeout=10,
    )


def test_asciihex_unchanged() -> None:
    assert asciihexdecode(b" 4 1 4 >") == b"A@"
