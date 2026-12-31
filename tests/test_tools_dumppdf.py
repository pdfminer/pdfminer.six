import tempfile
import unittest
from io import StringIO
from xml.etree import ElementTree

import pytest

from tests.helpers import absolute_sample_path
from tests.tempfilepath import TemporaryFilePath
from tools import dumppdf


def run(filename, options=None):
    absolute_path = absolute_sample_path(filename)
    with TemporaryFilePath() as output_file_name:
        if options:
            s = f"dumppdf -o {output_file_name} {options} {absolute_path}"
        else:
            s = f"dumppdf -o {output_file_name} {absolute_path}"

        dumppdf.main(s.split(" ")[1:])


class TestDumpPDF(unittest.TestCase):
    def test_trailer_ids_parse_as_xml(self):
        # The first ID in this file contains a legal newline; the second contains
        # bytes (including 0x01) that cannot be represented in XML 1.0.
        with TemporaryFilePath() as output:
            dumppdf.main(["-o", output, absolute_sample_path("simple5.pdf")])
            original, modified = ElementTree.parse(output).findall(
                "dict/value/list/string"
            )

        self.assertEqual(original.attrib, {"size": "16"})
        self.assertEqual(
            original.text,
            bytes.fromhex("2f51f6a3b10a31934b814987b8cbf021").decode("latin-1"),
        )
        self.assertEqual(modified.attrib, {"size": "16", "encoding": "hex"})
        self.assertEqual(modified.text, "4489010a282f1677e54a1eaa6fd8b9a8")

    def test_xml_safe_byte_strings_keep_their_representation(self):
        out = StringIO()
        dumppdf.dumpxml(out, b'\t\n\r&<"\xff')
        self.assertEqual(
            out.getvalue(),
            '<string size="7">&#9;&#10;&#13;&#38;&#60;&#34;&#255;</string>',
        )

    def test_simple1(self):
        run("simple1.pdf", "-t -a")

    def test_simple2(self):
        run("simple2.pdf", "-t -a")

    def test_jo(self):
        run("jo.pdf", "-t -a")

    def test_simple3(self):
        run("simple3.pdf", "-t -a")

    def test_2(self):
        run("nonfree/dmca.pdf", "-t -a")

    def test_3(self):
        run("nonfree/f1040nr.pdf")

    def test_4(self):
        run("nonfree/i1040nr.pdf")

    def test_5(self):
        run("nonfree/kampo.pdf", "-t -a")

    def test_6(self):
        run("nonfree/naacl06-shinyama.pdf", "-t -a")

    def test_simple1_raw(self):
        """Known issue: crash in dumpxml writing binary to text stream."""
        with pytest.raises(TypeError):
            run("simple1.pdf", "-r -a")

    def test_simple1_binary(self):
        """Known issue: crash in dumpxml writing binary to text stream."""
        with pytest.raises(TypeError):
            run("simple1.pdf", "-b -a")

    def test_encryption_aes128(self):
        """Issue 1122: need to remove padding from AES-encrypted strings"""
        self.assert_de_DE("encryption/aes-128.pdf")

    def test_encryption_aes256(self):
        """Issue 1122: need to remove padding from AES-encrypted strings"""
        self.assert_de_DE("encryption/aes-256.pdf")

    def assert_de_DE(self, path):
        absolute_path = absolute_sample_path(path)
        with tempfile.NamedTemporaryFile("w+") as outfh:
            dumppdf.main(
                ["--password", "foo", "--objects", "1", "-o", outfh.name, absolute_path]
            )
            outfh.flush()
            outfh.seek(0, 0)
            for spam in outfh:
                if "de-DE" in spam:
                    self.assertEqual(
                        spam.strip(),
                        """<value><string size="5">de-DE</string></value>""",
                    )
