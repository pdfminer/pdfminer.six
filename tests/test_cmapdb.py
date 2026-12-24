"""Test cmapdb module, particularly IdentityCMap decoding."""

import struct

import pytest

from pdfminer.cmapdb import CMapDB, IdentityCMap, IdentityCMapByte


@pytest.mark.parametrize(
    ("name", "degree_cid"),
    [("UniJIS-UCS2-HW-H", 707), ("UniJIS-UCS2-HW-V", 8269)],
)
def test_unijis_halfwidth_cmap(name: str, degree_cid: int) -> None:
    """Keep inherited characters alongside half-width and vertical overrides (#621)."""
    cmap = CMapDB.get_cmap(name)
    # A and § share a leading byte, but only A has a half-width override.
    text = "装A§°箱".encode("utf-16-be")
    assert list(cmap.decode(text)) == [2807, 264, 720, degree_cid, 3382]


@pytest.mark.parametrize(
    ("name", "punctuation_cid"),
    [("ETenms-B5-H", 110), ("ETenms-B5-V", 13646)],
)
def test_etenms_b5_cmap(name: str, punctuation_cid: int) -> None:
    """Keep single-byte overrides alongside inherited Big Five characters."""
    cmap = CMapDB.get_cmap(name)
    # Both maps override A (41). Only the vertical map overrides A14B.
    text = bytes.fromhex("41 A140 A14B A440")
    assert list(cmap.decode(text)) == [34, 99, punctuation_cid, 595]


def test_identity_cmap_odd_length_buffer():
    """
    Test that IdentityCMap.decode() handles odd-length buffers correctly.

    Regression test for issues #668, #785, #193 where struct.unpack()
    would fail with "unpack requires a buffer of N bytes" when the
    code buffer length was not evenly divisible by 2.
    """
    cmap = IdentityCMap()

    # Test with odd-length buffer (21 bytes)
    # This would previously raise: struct.error: unpack requires a buffer of 20 bytes
    odd_buffer = struct.pack(">10H", *range(10)) + b"\x00"
    assert len(odd_buffer) == 21

    result = cmap.decode(odd_buffer)
    assert len(result) == 10  # Should decode 10 shorts
    assert result == tuple(range(10))


def test_identity_cmap_even_length_buffer():
    """
    Test that IdentityCMap.decode() still works correctly with even-length buffers.

    Ensures the fix doesn't break existing functionality.
    """
    cmap = IdentityCMap()

    # Test with even-length buffer (20 bytes)
    even_buffer = struct.pack(">10H", *range(10))
    assert len(even_buffer) == 20

    result = cmap.decode(even_buffer)
    assert len(result) == 10
    assert result == tuple(range(10))


def test_identity_cmap_empty_buffer():
    """Test that IdentityCMap.decode() handles empty buffers."""
    cmap = IdentityCMap()

    empty_buffer = b""
    result = cmap.decode(empty_buffer)
    assert result == ()


def test_identity_cmap_single_byte_buffer():
    """
    Test that IdentityCMap.decode() handles single-byte buffers.

    A 1-byte buffer should return an empty tuple since n = 1 // 2 = 0.
    """
    cmap = IdentityCMap()

    single_byte = b"\x00"
    result = cmap.decode(single_byte)
    assert result == ()


def test_identity_cmap_byte_odd_length():
    """Test that IdentityCMapByte.decode() handles any length correctly."""
    cmap_byte = IdentityCMapByte()

    # Test with various lengths
    for length in [1, 5, 11, 13, 21, 255]:
        test_buffer = bytes(range(min(length, 256)))[:length]
        result = cmap_byte.decode(test_buffer)
        assert len(result) == length
        assert result == tuple(range(min(length, 256)))[:length]


def test_identity_cmap_various_odd_lengths():
    """
    Test IdentityCMap with various odd-length buffers.

    Comprehensive test to ensure the fix works for all odd lengths.
    """
    cmap = IdentityCMap()

    # Test various odd lengths: 3, 5, 7, 9, 11, 13, 15, 17, 19, 21
    for num_shorts in range(1, 11):
        buffer_size = num_shorts * 2 + 1  # Add 1 to make it odd

        # Create buffer with num_shorts shorts + 1 extra byte
        buffer = struct.pack(f">{num_shorts}H", *range(num_shorts)) + b"\x00"
        assert len(buffer) == buffer_size

        result = cmap.decode(buffer)
        assert len(result) == num_shorts
        assert result == tuple(range(num_shorts))


def test_identity_cmap_max_values():
    """Test IdentityCMap with maximum unsigned short values."""
    cmap = IdentityCMap()

    # Test with max unsigned short values (65535)
    max_values = [65535, 65534, 65533, 65532, 65531]
    buffer = struct.pack(f">{len(max_values)}H", *max_values)

    result = cmap.decode(buffer)
    assert len(result) == len(max_values)
    assert result == tuple(max_values)
