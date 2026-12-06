import os
import tempfile
import unittest

import pytest

from pdfminer.pdfexceptions import PDFIOError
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


def write_pdf_with_embedded_file(directory, name, payload):
    """Write a one page PDF with a single embedded file to `directory`.

    The Filespec is object 5, so `dumppdf -E` writes it as `000005-<name>`.
    """
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>",
        b"<< /Type /EmbeddedFile /Length %d >>\nstream\n%s\nendstream"
        % (len(payload), payload),
        b"<< /Type /Filespec /F (%s) /EF << /F 4 0 R >> >>" % name,
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for objid, body in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf += b"%d 0 obj\n%s\nendobj\n" % (objid, body)
    startxref = len(pdf)
    pdf += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for offset in offsets:
        pdf += b"%010d 00000 n \n" % offset
    pdf += b"trailer\n<< /Size %d /Root 1 0 R >>\n" % (len(objects) + 1)
    pdf += b"startxref\n%d\n%%%%EOF\n" % startxref

    path = os.path.join(directory, "embedded.pdf")
    with open(path, "wb") as fp:
        fp.write(pdf)
    return path


class TestExtractEmbedded(unittest.TestCase):
    def test_extracts_embedded_file(self):
        with tempfile.TemporaryDirectory() as workdir:
            pdf = write_pdf_with_embedded_file(workdir, b"notes.txt", b"hello\n")
            outdir = os.path.join(workdir, "out")

            dumppdf.extractembedded(pdf, password="", extractdir=outdir)

            self.assertEqual(os.listdir(outdir), ["000005-notes.txt"])
            with open(os.path.join(outdir, "000005-notes.txt"), "rb") as fp:
                self.assertEqual(fp.read(), b"hello\n")

    def test_does_not_write_through_symlink(self):
        """A symlink planted in the extraction directory must not be followed."""
        with tempfile.TemporaryDirectory() as workdir:
            pdf = write_pdf_with_embedded_file(workdir, b"notes.txt", b"hello\n")
            outdir = os.path.join(workdir, "out")
            os.mkdir(outdir)
            target = os.path.join(workdir, "target.txt")
            try:
                os.symlink(target, os.path.join(outdir, "000005-notes.txt"))
            except (AttributeError, NotImplementedError, OSError):
                self.skipTest("symlinks are not available")

            with pytest.raises(PDFIOError):
                dumppdf.extractembedded(pdf, password="", extractdir=outdir)

            self.assertFalse(os.path.exists(target))
