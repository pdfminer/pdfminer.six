#
# RunLength decoder (Adobe version) implementation based on PDF Reference
# version 1.4 section 3.3.4.
#
#  * public domain *
#

from itertools import islice

from pdfminer.pdfexceptions import PDFEOFError


def rldecode(data: bytes) -> bytes:
    """RunLength decoder (Adobe version) implementation based on PDF Reference
    version 1.4 section 3.3.4:
        The RunLengthDecode filter decodes data that has been encoded in a
        simple byte-oriented format based on run length. The encoded data
        is a sequence of runs, where each run consists of a length byte
        followed by 1 to 128 bytes of data. If the length byte is in the
        range 0 to 127, the following length + 1 (1 to 128) bytes are
        copied literally during decompression. If length is in the range
        129 to 255, the following single byte is to be copied 257 - length
        (2 to 128) times during decompression. A length value of 128
        denotes EOD.
    """
    decoded_array: list[int] = []
    data_iter = iter(data)

    while True:
        length = next(data_iter, 128)
        if length == 128:
            break

        if 0 <= length < 128:
            literal = bytes(islice(data_iter, length + 1))
            if len(literal) != length + 1:
                raise PDFEOFError("Truncated literal run in RunLength data")
            decoded_array.extend(literal)

        if length > 128:
            byte = next(data_iter, None)
            if byte is None:
                raise PDFEOFError("Truncated repeat run in RunLength data")
            decoded_array.extend([byte] * (257 - length))
    return bytes(decoded_array)
