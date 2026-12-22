import logging
from io import BytesIO

import pytest

from pdfminer.lzw import CorruptDataError, LZWDecoder, lzwdecode
from pdfminer.pdftypes import PDFStream
from pdfminer.psparser import LIT


def pack_codes(codes: list[tuple[int, int]]) -> bytes:
    """Pack explicitly sized MSB-first PDF LZW codewords."""
    bits = "".join(f"{code:0{width}b}" for code, width in codes)
    bits = bits.ljust((len(bits) + 7) // 8 * 8, "0")
    return int(bits, 2).to_bytes(len(bits) // 8, "big")


def test_lzw_literals_and_next_code() -> None:
    encoded = pack_codes([(256, 9), (65, 9), (258, 9), (66, 9), (257, 9)])
    assert lzwdecode(encoded) == b"AAAB"


def test_lzw_full_dictionary_and_clear() -> None:
    decoder = LZWDecoder(BytesIO())
    assert decoder.feed(256) == b""
    for _ in range(3839):
        assert decoder.feed(65) == b"A"
    assert len(decoder.table) == 4096
    assert decoder.nbits == 12

    # Existing entries stay usable, but no new entries are added when full.
    for _ in range(100):
        assert decoder.feed(4095) == b"AA"
    assert len(decoder.table) == 4096
    assert decoder.nbits == 12

    with pytest.raises(CorruptDataError):
        decoder.feed(4096)

    assert decoder.feed(256) == b""
    assert len(decoder.table) == 258
    assert decoder.nbits == 9
    assert decoder.feed(66) == b"B"
    assert decoder.feed(258) == b"BB"


def test_lzw_width_transitions_and_pdf_stream() -> None:
    # PDF EarlyChange=1: these code counts exercise every width transition.
    codes = (
        [(256, 9)]
        + [(65, 9)] * 254
        + [(65, 10)] * 512
        + [(65, 11)] * 1024
        + [(65, 12)] * 2049
        + [(4095, 12), (4095, 12), (256, 12), (66, 9), (258, 9), (257, 9)]
    )
    encoded = pack_codes(codes)
    expected = b"A" * (3839 + 4) + b"BBB"
    assert lzwdecode(encoded) == expected
    assert PDFStream({"Filter": LIT("LZWDecode")}, encoded).get_data() == expected


def test_lzw_invalid_code_preserves_decoded_prefix() -> None:
    encoded = pack_codes([(256, 9), (65, 9), (300, 9)])
    assert lzwdecode(encoded) == b"A"


def test_lzw_debug_logging_is_bounded(caplog: pytest.LogCaptureFixture) -> None:
    encoded = pack_codes([(256, 9), (65, 9), (258, 9), (257, 9)])
    with caplog.at_level(logging.DEBUG, logger="pdfminer.lzw"):
        assert lzwdecode(encoded) == b"AAA"

    records = [record for record in caplog.records if record.name == "pdfminer.lzw"]
    assert records
    for record in records:
        # Keep scalar metadata rather than copying the dictionary or dumping
        # the decoded payload, even when debug logging is enabled.
        assert isinstance(record.args, tuple)
        assert len(record.args) == 4
        assert all(isinstance(arg, int) for arg in record.args)
