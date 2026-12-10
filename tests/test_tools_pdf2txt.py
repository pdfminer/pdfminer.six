import filecmp
import os
import re
from shutil import rmtree
from tempfile import mkdtemp

from tests.helpers import absolute_sample_path
from tests.tempfilepath import TemporaryFilePath
from tools import pdf2txt


def run(sample_path, options=None):
    absolute_path = absolute_sample_path(sample_path)
    with TemporaryFilePath() as output_file_name:
        if options:
            s = f"pdf2txt -o{output_file_name} {options} {absolute_path}"
        else:
            s = f"pdf2txt -o{output_file_name} {absolute_path}"

        pdf2txt.main(s.split(" ")[1:])


class TestPdf2Txt:
    def test_jo(self):
        run("jo.pdf")

    def test_simple1(self):
        run("simple1.pdf")

    def test_simple2(self):
        run("simple2.pdf")

    def test_simple3(self):
        run("simple3.pdf")

    def test_sample_one_byte_identity_encode(self):
        run("sampleOneByteIdentityEncode.pdf")

    def test_nonfree_175(self):
        """Regression test for:
        https://github.com/pdfminer/pdfminer.six/issues/65
        """
        run("nonfree/175.pdf")

    def test_nonfree_dmca(self):
        run("nonfree/dmca.pdf")

    def test_nonfree_f1040nr(self):
        run("nonfree/f1040nr.pdf", "-p 1")

    def test_nonfree_i1040nr(self):
        run("nonfree/i1040nr.pdf", "-p 1")

    def test_nonfree_kampo(self):
        run("nonfree/kampo.pdf")

    def test_nonfree_naacl06_shinyama(self):
        run("nonfree/naacl06-shinyama.pdf")

    def test_nlp2004slides(self):
        run("nonfree/nlp2004slides.pdf", "-p 1")

    def test_contrib_2b(self):
        run("contrib/2b.pdf", "-A -t xml")

    def test_contrib_issue_350(self):
        """Regression test for
        https://github.com/pdfminer/pdfminer.six/issues/350
        """
        run("contrib/issue-00352-asw-oct96-p41.pdf")

    def test_contrib_issue_1059_textseq(self):
        """Ensure that CMaps are robust to non-strings in text
        sequences
        (https://github.com/pdfminer/pdfminer.six/issues/1059)."""
        run("contrib/issue-1059-cmap-decode.pdf")

    def test_contrib_issue_1061_inline(self):
        """Ensure that colour spaces are saved on the graphics stack
        (https://github.com/pdfminer/pdfminer.six/issues/1061)"""
        run("contrib/issue-1061-colour-space-stack.pdf")

    def test_contrib_issue_1062_inline(self):
        """Ensure that filters are accepted as indirect objects
        (https://github.com/pdfminer/pdfminer.six/issues/1062)"""
        run("contrib/issue-1062-filters.pdf")

    def test_scancode_patchelf(self):
        """Regression test for https://github.com/euske/pdfminer/issues/96"""
        run("scancode/patchelf.pdf")

    def test_contrib_hash_two_complement(self):
        """Check that unsigned integer is added correctly to encryption hash.et

        See https://github.com/pdfminer/pdfminer.six/issues/186
        """
        run("contrib/issue-00352-hash-twos-complement.pdf")

    def test_contrib_excel(self):
        """Regression test for
        https://github.com/pdfminer/pdfminer.six/issues/369
        """
        run("contrib/issue-00369-excel.pdf", "-t html")

    def test_encryption_aes128(self):
        run("encryption/aes-128.pdf", "-P foo")

    def test_encryption_aes128m(self):
        run("encryption/aes-128-m.pdf", "-P foo")

    def test_encryption_aes256(self):
        run("encryption/aes-256.pdf", "-P foo")

    def test_encryption_aes256m(self):
        run("encryption/aes-256-m.pdf", "-P foo")

    def test_encryption_aes256_r6_user(self):
        run("encryption/aes-256-r6.pdf", "-P usersecret")

    def test_encryption_aes256_r6_owner(self):
        run("encryption/aes-256-r6.pdf", "-P ownersecret")

    def test_encryption_base(self):
        run("encryption/base.pdf", "-P foo")

    def test_encryption_rc4_40(self):
        run("encryption/rc4-40.pdf", "-P foo")

    def test_encryption_rc4_128(self):
        run("encryption/rc4-128.pdf", "-P foo")

    def test_html_simple1(self):
        run("simple1.pdf", "-t html")

    def test_hocr_simple1(self):
        run("simple1.pdf", "-t hocr")


class TestHtmlOutputDir:
    """Regression tests for
    https://github.com/pdfminer/pdfminer.six/issues/1060
    """

    FIGURE_IMG = re.compile(
        r'<div style="position:absolute; border: figure [^"]*'
        r"left:(?P<div_left>[\d.]+)px; top:(?P<div_top>[\d.]+)px; "
        r'width:(?P<div_width>[\d.]+)px; height:(?P<div_height>[\d.]+)px;">'
        r'<img [^>]*style="position:absolute; '
        r'left:(?P<img_left>[\d.]+)px; top:(?P<img_top>[\d.]+)px;"'
    )

    @staticmethod
    def convert(sample_path: str) -> tuple[str, list[str]]:
        workdir = mkdtemp()
        html_path = os.path.join(workdir, "page.htm")
        image_dir = os.path.join(workdir, "imgs")
        pdf2txt.main(
            [
                "-t",
                "html",
                "-o",
                html_path,
                "-O",
                image_dir,
                absolute_sample_path(sample_path),
            ]
        )
        with open(html_path, encoding="utf-8") as fp:
            html = fp.read()
        images = sorted(os.listdir(image_dir)) if os.path.isdir(image_dir) else []
        return html, images

    def test_image_src_includes_output_dir(self):
        html, images = self.convert("contrib/issue-1057-tiff-predictor.pdf")
        assert images, "the sample should produce at least one image file"
        assert f'src="imgs/{images[0]}"' in html

    def test_page_number_is_positioned_with_a_number(self):
        html, _ = self.convert("simple1.pdf")
        assert "%d" not in html
        assert re.search(
            r'<div style="position:absolute; top:[\d.]+px;">'
            r'<a name="1">Page 1</a></div>',
            html,
        )

    def test_image_is_positioned_relative_to_its_figure(self):
        html, images = self.convert("contrib/issue-1057-tiff-predictor.pdf")
        assert images
        matches = list(self.FIGURE_IMG.finditer(html))
        assert matches, "the sample should produce an image inside a figure"
        for match in matches:
            # The figure div is already positioned absolutely, so the image
            # inside it is positioned relative to the div. In this sample the
            # image fills its figure exactly, so relative to the div it sits at
            # the origin. Page coordinates here (left 0.0, top 242.0) mean the
            # offset is applied twice.
            assert float(match["img_left"]) == 0.0
            assert float(match["img_top"]) == 0.0


class TestDumpImages:
    @staticmethod
    def extract_images(input_file: str, *args: str) -> list[str]:
        output_dir = mkdtemp()
        with TemporaryFilePath() as output_file_name:
            commands = [
                "-o",
                output_file_name,
                "--output-dir",
                output_dir,
                input_file,
                *args,
            ]
            pdf2txt.main(commands)
        image_files = os.listdir(output_dir)
        rmtree(output_dir)
        return image_files

    def test_nonfree_dmca(self):
        """Extract images of pdf containing bmp images

        Regression test for:
        https://github.com/pdfminer/pdfminer.six/issues/131
        """
        filepath = absolute_sample_path("../samples/nonfree/dmca.pdf")
        image_files = self.extract_images(filepath, "-p", "1")
        assert image_files[0].endswith("bmp")

    def test_nonfree_175(self):
        """Extract images of pdf containing jpg images"""
        self.extract_images(absolute_sample_path("../samples/nonfree/175.pdf"))

    def test_jbig2_image_export(self):
        """Extract images of pdf containing jbig2 images

        Feature test for: https://github.com/pdfminer/pdfminer.six/pull/46
        """
        input_file = absolute_sample_path("../samples/contrib/pdf-with-jbig2.pdf")
        output_dir = mkdtemp()
        with TemporaryFilePath() as output_file_name:
            commands = ["-o", output_file_name, "--output-dir", output_dir, input_file]
            pdf2txt.main(commands)
        image_files = os.listdir(output_dir)
        try:
            assert image_files[0].endswith(".jb2")
            assert filecmp.cmp(
                output_dir + "/" + image_files[0],
                absolute_sample_path("../samples/contrib/XIPLAYER0.jb2"),
            )
        finally:
            rmtree(output_dir)

    def test_contrib_matplotlib(self):
        """Test a pdf with Type3 font"""
        run("contrib/matplotlib.pdf")

    def test_nonfree_cmp_itext_logo(self):
        """Test a pdf with Type3 font"""
        run("nonfree/cmp_itext_logo.pdf")

    def test_contrib_issue_495_pdfobjref(self):
        """Test for extracting a zipped pdf"""
        filepath = absolute_sample_path("contrib/issue_495_pdfobjref.pdf")
        image_files = self.extract_images(filepath)
        assert image_files[0].endswith("jpg")

    def test_contrib_issue_1008_inline(self):
        """Test for parsing and extracting inline images"""
        filepath = absolute_sample_path("contrib/issue-1008-inline-ascii85.pdf")
        image_files = self.extract_images(filepath)
        assert len(image_files) == 23
        assert all(x.endswith(".bmp") for x in image_files)

    def test_contrib_issue_1057_tiff_predictor(self) -> None:
        """Test for extracting tiff image"""
        filepath = absolute_sample_path("contrib/issue-1057-tiff-predictor.pdf")
        image_files = self.extract_images(filepath)
        assert len(image_files) == 1
        assert image_files[0].endswith(".bmp")

    def test_contrib_issue_1113_evil_xobjects(self):
        """Test for circular form xobjects"""
        run(absolute_sample_path("contrib/issue-1113-evil-xobjects.pdf"))

    def test_contrib_issue_1249_evil_xrefs(self):
        """Test for circular xref tables"""
        run(absolute_sample_path("contrib/issue-1249-evil-xrefs.pdf"))
