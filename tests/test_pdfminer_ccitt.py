from pdfminer.ccitt import CCITTFaxDecoder, CCITTG4Parser, ccittfaxdecode


class TestCCITTG4Parser:
    def get_parser(self, bits):
        parser = CCITTG4Parser(len(bits))
        parser._curline = [int(c) for c in bits]
        parser._reset_line()
        return parser

    def test_b1(self):
        parser = self.get_parser("00000")
        parser._do_vertical(0)
        assert parser._curpos == 0

    def test_b2(self):
        parser = self.get_parser("10000")
        parser._do_vertical(-1)
        assert parser._curpos == 0

    def test_b3(self):
        parser = self.get_parser("000111")
        parser._do_pass()
        assert parser._curpos == 3
        assert parser._get_bits() == "111"

    def test_b4(self):
        parser = self.get_parser("00000")
        parser._do_vertical(+2)
        assert parser._curpos == 2
        assert parser._get_bits() == "11"

    def test_b5(self):
        parser = self.get_parser("11111111100")
        parser._do_horizontal(0, 3)
        assert parser._curpos == 3
        parser._do_vertical(1)
        assert parser._curpos == 10
        assert parser._get_bits() == "0001111111"

    def test_e1(self):
        parser = self.get_parser("10000")
        parser._do_vertical(0)
        assert parser._curpos == 1
        parser._do_vertical(0)
        assert parser._curpos == 5
        assert parser._get_bits() == "10000"

    def test_e2(self):
        parser = self.get_parser("10011")
        parser._do_vertical(0)
        assert parser._curpos == 1
        parser._do_vertical(2)
        assert parser._curpos == 5
        assert parser._get_bits() == "10000"

    def test_e3(self):
        parser = self.get_parser("011111")
        parser._color = 0
        parser._do_vertical(0)
        assert parser._color == 1
        assert parser._curpos == 1
        parser._do_vertical(-2)
        assert parser._color == 0
        assert parser._curpos == 4
        parser._do_vertical(0)
        assert parser._curpos == 6
        assert parser._get_bits() == "011100"

    def test_e4(self):
        parser = self.get_parser("10000")
        parser._do_vertical(0)
        assert parser._curpos == 1
        parser._do_vertical(-2)
        assert parser._curpos == 3
        parser._do_vertical(0)
        assert parser._curpos == 5
        assert parser._get_bits() == "10011"

    def test_e5(self):
        parser = self.get_parser("011000")
        parser._color = 0
        parser._do_vertical(0)
        assert parser._curpos == 1
        parser._do_vertical(3)
        assert parser._curpos == 6
        assert parser._get_bits() == "011111"

    def test_e6(self):
        parser = self.get_parser("11001")
        parser._do_pass()
        assert parser._curpos == 4
        parser._do_vertical(0)
        assert parser._curpos == 5
        assert parser._get_bits() == "11111"

    def test_e7(self):
        parser = self.get_parser("0000000000")
        parser._curpos = 2
        parser._color = 1
        parser._do_horizontal(2, 6)
        assert parser._curpos == 10
        assert parser._get_bits() == "1111000000"

    def test_e8(self):
        parser = self.get_parser("001100000")
        parser._curpos = 1
        parser._color = 0
        parser._do_vertical(0)
        assert parser._curpos == 2
        parser._do_horizontal(7, 0)
        assert parser._curpos == 9
        assert parser._get_bits() == "101111111"

    def test_m1(self):
        parser = self.get_parser("10101")
        parser._do_pass()
        assert parser._curpos == 2
        parser._do_pass()
        assert parser._curpos == 4
        assert parser._get_bits() == "1111"

    def test_m2(self):
        parser = self.get_parser("101011")
        parser._do_vertical(-1)
        parser._do_vertical(-1)
        parser._do_vertical(1)
        parser._do_horizontal(1, 1)
        assert parser._get_bits() == "011101"

    def test_m3(self):
        parser = self.get_parser("10111011")
        parser._do_vertical(-1)
        parser._do_pass()
        parser._do_vertical(1)
        parser._do_vertical(1)
        assert parser._get_bits() == "00000001"


class TestCCITTFaxDecoder:
    def test_b1(self):
        decoder = CCITTFaxDecoder(5)
        decoder.output_line(0, b"0")
        assert decoder.close() == b"\x80"


class TestCCITTGroup3:
    # Run length codes from ITU-T T.4
    EOL = "000000000001"
    W0 = "00110101"
    W2 = "0111"
    W3 = "1000"
    W8 = "10011"
    B3 = "10"
    B5 = "0011"
    B8 = "000101"

    # Two lines of 8 pixels: 2 white, 3 black, 3 white; then all black
    LINE1 = W2 + B3 + W3
    LINE2 = W0 + B8
    ROWS = bytes([0b11000111, 0b00000000])

    @staticmethod
    def pack(bits: str) -> bytes:
        bits += "0" * (-len(bits) % 8)
        return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))

    def decode(self, bits: str, **params: object) -> bytes:
        return ccittfaxdecode(self.pack(bits), {"Columns": 8, **params})

    def test_one_dimensional(self):
        assert self.decode(self.LINE1 + self.LINE2, K=0) == self.ROWS

    def test_k_defaults_to_zero(self):
        assert self.decode(self.LINE1 + self.LINE2) == self.ROWS

    def test_end_of_line_and_return_to_control(self):
        bits = self.EOL + self.LINE1 + "000" + self.EOL + self.LINE2 + self.EOL * 6
        assert self.decode(bits + "1111", K=0, EndOfLine=True) == self.ROWS

    def test_byte_aligned_lines(self):
        line1 = self.LINE1 + "0" * (-len(self.LINE1) % 8)
        data = line1 + self.LINE2
        assert self.decode(data, K=0, EncodedByteAlign=True) == self.ROWS

    def test_rows_without_end_of_block(self):
        bits = self.LINE1 + self.LINE2 + "11111111"
        assert self.decode(bits, K=0, EndOfBlock=False, Rows=2) == self.ROWS

    def test_black_is_1(self):
        expected = bytes(b ^ 0xFF for b in self.ROWS)
        assert self.decode(self.LINE1 + self.LINE2, K=0, BlackIs1=True) == expected

    def test_makeup_code(self):
        white_64_8 = "11011" + self.W8
        data = ccittfaxdecode(self.pack(white_64_8), {"Columns": 72, "K": 0})
        assert data == b"\xff" * 9

    def test_unfinished_line_is_dropped(self):
        assert self.decode(self.LINE1 + self.W2, K=0) == self.ROWS[:1]

    def test_mixed_one_and_two_dimensional(self):
        # A 1D line followed by a 2D line equal to it (three V0 codes)
        bits = self.EOL + "1" + self.LINE1 + self.EOL + "0" + "111"
        data = self.decode(bits, K=4, EndOfLine=True)
        assert data == self.ROWS[:1] * 2
