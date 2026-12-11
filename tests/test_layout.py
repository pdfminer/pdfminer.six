import unittest

from pdfminer.high_level import extract_pages
from pdfminer.layout import (
    LAParams,
    LTFigure,
    LTImage,
    LTLayoutContainer,
    LTTextBoxHorizontal,
    LTTextBoxVertical,
    LTTextLineHorizontal,
    LTTextLineVertical,
)
from pdfminer.pdfcolor import PREDEFINED_COLORSPACE, PDFColorSpace
from pdfminer.pdftypes import PDFObjRef, PDFStream
from pdfminer.psparser import LIT
from pdfminer.utils import Plane
from tests.helpers import absolute_sample_path


class TestGroupTextLines(unittest.TestCase):
    def test_parent_with_wrong_bbox_returns_non_empty_neighbour_list(self):
        """LTLayoutContainer.group_textlines() should return all the lines in a
        separate LTTextBoxes if they do not overlap. Even when the bounding box
        of the parent container does not contain all the lines.
        """
        laparams = LAParams()
        layout = LTLayoutContainer((0, 0, 50, 50))
        line1 = LTTextLineHorizontal(laparams.word_margin)
        line1.set_bbox((0, 0, 50, 5))
        line2 = LTTextLineHorizontal(laparams.word_margin)
        line2.set_bbox((0, 50, 50, 55))
        lines = [line1, line2]

        textboxes = list(layout.group_textlines(laparams, lines))

        self.assertEqual(len(textboxes), 2)


class TestFindNeigbors(unittest.TestCase):
    def test_find_neighbors_horizontal(self):
        laparams = LAParams()
        plane = Plane((0, 0, 50, 50))

        line = LTTextLineHorizontal(laparams.word_margin)
        line.set_bbox((10, 4, 20, 6))
        plane.add(line)

        left_aligned_above = LTTextLineHorizontal(laparams.word_margin)
        left_aligned_above.set_bbox((10, 6, 15, 8))
        plane.add(left_aligned_above)

        right_aligned_below = LTTextLineHorizontal(laparams.word_margin)
        right_aligned_below.set_bbox((15, 2, 20, 4))
        plane.add(right_aligned_below)

        centrally_aligned_overlapping = LTTextLineHorizontal(laparams.word_margin)
        centrally_aligned_overlapping.set_bbox((13, 5, 17, 7))
        plane.add(centrally_aligned_overlapping)

        not_aligned = LTTextLineHorizontal(laparams.word_margin)
        not_aligned.set_bbox((0, 6, 5, 8))
        plane.add(not_aligned)

        wrong_height = LTTextLineHorizontal(laparams.word_margin)
        wrong_height.set_bbox((10, 6, 15, 10))
        plane.add(wrong_height)

        neighbors = line.find_neighbors(plane, laparams.line_margin)
        self.assertCountEqual(
            neighbors,
            [
                line,
                left_aligned_above,
                right_aligned_below,
                centrally_aligned_overlapping,
            ],
        )

    def test_find_neighbors_vertical(self):
        laparams = LAParams()
        plane = Plane((0, 0, 50, 50))

        line = LTTextLineVertical(laparams.word_margin)
        line.set_bbox((4, 10, 6, 20))
        plane.add(line)

        bottom_aligned_right = LTTextLineVertical(laparams.word_margin)
        bottom_aligned_right.set_bbox((6, 10, 8, 15))
        plane.add(bottom_aligned_right)

        top_aligned_left = LTTextLineVertical(laparams.word_margin)
        top_aligned_left.set_bbox((2, 15, 4, 20))
        plane.add(top_aligned_left)

        centrally_aligned_overlapping = LTTextLineVertical(laparams.word_margin)
        centrally_aligned_overlapping.set_bbox((5, 13, 7, 17))
        plane.add(centrally_aligned_overlapping)

        not_aligned = LTTextLineVertical(laparams.word_margin)
        not_aligned.set_bbox((6, 0, 8, 5))
        plane.add(not_aligned)

        wrong_width = LTTextLineVertical(laparams.word_margin)
        wrong_width.set_bbox((6, 10, 10, 15))
        plane.add(wrong_width)

        neighbors = line.find_neighbors(plane, laparams.line_margin)
        self.assertCountEqual(
            neighbors,
            [
                line,
                bottom_aligned_right,
                top_aligned_left,
                centrally_aligned_overlapping,
            ],
        )


def test_pdf_with_empty_characters_horizontal():
    """Regression test for issue #449

    See: https://github.com/pdfminer/pdfminer.six/pull/689

    The page aggregator should separate the 3 horizontal lines in the
    sample PDF. The used PDF sample has multiple explicit space characters
    in between lines with text.
    """
    path = absolute_sample_path("contrib/issue-449-horizontal.pdf")
    pages = extract_pages(path)
    textboxes = [
        textbox for textbox in next(pages) if isinstance(textbox, LTTextBoxHorizontal)
    ]
    assert len(textboxes) == 3


def test_pdf_with_empty_characters_vertical():
    """Regression test for issue #449

    See: https://github.com/pdfminer/pdfminer.six/pull/689

    The page aggregator should separate the 3 horizontal lines in the
    sample PDF. The used PDF sample has multiple explicit space characters
    in between lines with text.
    """
    path = absolute_sample_path("contrib/issue-449-vertical.pdf")
    laparams = LAParams(detect_vertical=True)
    pages = extract_pages(path, laparams=laparams)
    textboxes = [
        textbox for textbox in next(pages) if isinstance(textbox, LTTextBoxVertical)
    ]
    assert len(textboxes) == 3


class _StubDoc:
    def __init__(self, objects: dict[int, object]) -> None:
        self._objects = objects

    def getobj(self, objid: int) -> object:
        return self._objects[objid]


class TestLTImageColorspace(unittest.TestCase):
    def _make_image(self, attrs: dict[str, object]) -> LTImage:
        base_attrs: dict[str, object] = {"Width": 10, "Height": 10}
        base_attrs.update(attrs)
        stream = PDFStream(base_attrs, b"")
        return LTImage("Im0", stream, (0, 0, 10, 10))

    def test_predefined_colorspaces(self) -> None:
        for name in ("DeviceGray", "DeviceRGB", "DeviceCMYK", "CalRGB", "Lab"):
            image = self._make_image({"ColorSpace": LIT(name)})
            assert isinstance(image.colorspace, PDFColorSpace)
            assert image.colorspace is PREDEFINED_COLORSPACE[name]

    def test_inline_image_colorspace_abbreviations(self) -> None:
        cases = [
            (LIT("G"), "DeviceGray", 1),
            (LIT("RGB"), "DeviceRGB", 3),
            (LIT("CMYK"), "DeviceCMYK", 4),
            ([LIT("I"), LIT("RGB"), 255, b""], "Indexed", 1),
        ]
        for spec, expected_name, expected_n in cases:
            image = self._make_image({"CS": spec})
            assert isinstance(image.colorspace, PDFColorSpace)
            assert image.colorspace.name == expected_name
            assert image.colorspace.ncomponents == expected_n

    def test_iccbased_colorspace(self) -> None:
        icc_stream = PDFStream({"N": 3}, b"")
        image = self._make_image({"ColorSpace": [LIT("ICCBased"), icc_stream]})
        assert isinstance(image.colorspace, PDFColorSpace)
        assert image.colorspace.name == "ICCBased"
        assert image.colorspace.ncomponents == 3

    def test_devicen_colorspace(self) -> None:
        spec = [LIT("DeviceN"), [LIT("Cyan"), LIT("Magenta")], LIT("DeviceCMYK"), None]
        image = self._make_image({"ColorSpace": spec})
        assert isinstance(image.colorspace, PDFColorSpace)
        assert image.colorspace.name == "DeviceN"
        assert image.colorspace.ncomponents == 2

    def test_indirect_colorspace_ref(self) -> None:
        doc = _StubDoc({1: [LIT("ICCBased"), PDFStream({"N": 4}, b"")]})
        ref = PDFObjRef(doc, 1)  # type: ignore[arg-type]
        image = self._make_image({"ColorSpace": ref})
        assert isinstance(image.colorspace, PDFColorSpace)
        assert image.colorspace.name == "ICCBased"
        assert image.colorspace.ncomponents == 4

    def test_missing_or_unknown_colorspace_is_none(self) -> None:
        mask_image = self._make_image({"ImageMask": True})
        assert mask_image.colorspace is None

        unknown_image = self._make_image({"ColorSpace": LIT("UnknownCS")})
        assert unknown_image.colorspace is None

        empty_list_image = self._make_image({"ColorSpace": []})
        assert empty_list_image.colorspace is None

    def test_extracted_images_have_pdfcolorspace(self) -> None:
        path = absolute_sample_path("contrib/issue-1008-inline-ascii85.pdf")
        images: list[LTImage] = []
        for page in extract_pages(path):
            for elem in page:
                if isinstance(elem, LTFigure):
                    for child in elem:
                        if isinstance(child, LTImage):
                            images.append(child)
        assert len(images) == 23
        assert all(
            isinstance(img.colorspace, PDFColorSpace)
            and img.colorspace.name == "DeviceRGB"
            and img.colorspace.ncomponents == 3
            for img in images
        )
