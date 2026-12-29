import random
import unittest

from pdfminer.high_level import extract_pages
from pdfminer.layout import (
    LAParams,
    LTLayoutContainer,
    LTTextBoxHorizontal,
    LTTextBoxVertical,
    LTTextGroup,
    LTTextLineHorizontal,
    LTTextLineVertical,
)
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


class TestGroupTextBoxes(unittest.TestCase):
    @staticmethod
    def _boxes(positions):
        boxes = []
        for x, y, width, height in positions:
            box = LTTextBoxHorizontal()
            box.set_bbox((x, y, x + width, y + height))
            boxes.append(box)
        return boxes

    @classmethod
    def _nested(cls, obj, boxes):
        """The groups as nested tuples of box numbers"""
        if isinstance(obj, LTTextGroup):
            return tuple(cls._nested(child, boxes) for child in obj)
        return next(i for i, box in enumerate(boxes) if box is obj)

    @staticmethod
    def _group_by_trying_all_pairs(boxes):
        """The same grouping, by looking at every remaining pair in every step"""
        # Bounding box and nested box numbers by sequence number. New groups get
        # the next number, and come first in their pairs with older objects.
        live = {i: (box.bbox, i) for i, box in enumerate(boxes)}
        blocked = set()

        def outline(pair):
            (ax0, ay0, ax1, ay1), (bx0, by0, bx1, by1) = (live[i][0] for i in pair)
            return min(ax0, bx0), min(ay0, by0), max(ax1, bx1), max(ay1, by1)

        def area(bbox):
            x0, y0, x1, y1 = bbox
            return (x1 - x0) * (y1 - y0)

        def rank(pair):
            distance = area(outline(pair)) - sum(area(live[i][0]) for i in pair)
            return pair in blocked, distance, pair

        for next_seq in range(len(boxes), 2 * len(boxes) - 1):
            pairs = [
                (j, i) if j >= len(boxes) else (i, j)
                for i in live
                for j in live
                if i < j
            ]
            while True:
                pair = min(pairs, key=rank)
                x0, y0, x1, y1 = bbox = outline(pair)
                between = any(
                    seq not in pair and ox0 < x1 and x0 < ox1 and oy0 < y1 and y0 < oy1
                    for seq, ((ox0, oy0, ox1, oy1), _) in live.items()
                )
                if pair in blocked or not between:
                    break
                blocked.add(pair)
            live[next_seq] = (bbox, tuple(live.pop(i)[1] for i in pair))
        [(_, nested)] = live.values()
        return nested

    def test_same_groups_as_trying_all_pairs(self):
        rng = random.Random(1)
        layout = LTLayoutContainer((0, 0, 200, 200))
        for n_boxes in range(2, 16):
            for step in (1, 20):  # 20 gives many equal distances and overlaps
                positions = [
                    (
                        rng.randrange(0, 160, step),
                        rng.randrange(0, 160, step),
                        rng.randrange(step, 41, step),
                        rng.randrange(step, 41, step),
                    )
                    for _ in range(n_boxes)
                ]
                boxes = self._boxes(positions)
                [group] = layout.group_textboxes(LAParams(), boxes)
                self.assertEqual(
                    self._nested(group, boxes), self._group_by_trying_all_pairs(boxes)
                )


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
