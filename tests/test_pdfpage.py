import pytest

from pdfminer.pdfdocument import PDFDocument
from pdfminer.pdfpage import PDFPage
from pdfminer.pdfparser import PDFParser
from tests.helpers import absolute_sample_path


class TestPdfPage:
    @pytest.mark.parametrize(
        ("page_numbers", "maxpages", "labels"),
        [
            ({1, 2, 4}, 2, ["iv", "1"]),
            ({2, 3, 4}, 2, ["1", "2"]),
            ({1, 2, 4}, 0, ["iv", "1", "1"]),
            (None, 2, ["iii", "iv"]),
        ],
    )
    def test_get_pages_limits_selected_pages(self, page_numbers, maxpages, labels):
        path = absolute_sample_path("contrib/pagelabels.pdf")
        with open(path, "rb") as fp:
            pages = PDFPage.get_pages(fp, pagenos=page_numbers, maxpages=maxpages)
            assert [page.label for page in pages] == labels

    def test_page_labels(self):
        path = absolute_sample_path("contrib/pagelabels.pdf")
        expected_labels = ["iii", "iv", "1", "2", "1"]

        with open(path, "rb") as fp:
            parser = PDFParser(fp)
            doc = PDFDocument(parser)
            for i, page in enumerate(PDFPage.create_pages(doc)):
                assert page.label == expected_labels[i]
