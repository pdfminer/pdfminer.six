"""Device-space clipping paths for text layout (ISO 32000-1:2008, §8.5.4)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from pdfminer.utils import Matrix, PathSegment, Point, Rect, apply_matrix_pt, get_bound

Edge = tuple[Point, Point]


def _intersection(a: Rect, b: Rect) -> Rect:
    """Return the common bounds, leaving disjoint intervals empty."""
    return max(a[0], b[0]), max(a[1], b[1]), min(a[2], b[2]), min(a[3], b[3])


@dataclass(frozen=True, slots=True)
class ClipPath:
    """A clip shared by graphics state copies, with cumulative bounds."""

    bounds: Rect
    edges: tuple[Edge, ...]
    evenodd: bool
    parent: ClipPath | None

    @classmethod
    def intersect(
        cls,
        parent: ClipPath | None,
        path: Sequence[PathSegment],
        ctm: Matrix,
        evenodd: bool,
    ) -> ClipPath:
        """Freeze the path in device space and implicitly close each subpath."""
        points: list[Point] = []
        edges: list[Edge] = []
        first = current = None
        curved = False
        for segment in path:
            op = segment[0]
            if op in ("m", "h") and current is not None and first is not None:
                if current != first:
                    edges.append((current, first))
                current = first
            if op == "h":
                continue
            for x, y in zip(segment[1::2], segment[2::2], strict=True):
                points.append(apply_matrix_pt(ctm, (float(x), float(y))))
            if op == "m":
                first = points[-1]
            elif current is not None:
                edges.append((current, points[-1]))
                curved |= op != "l"
            current = points[-1]
        if first is not None and current is not None and current != first:
            edges.append((current, first))

        bounds = get_bound(points)
        # Axis-aligned rectangles (including re) need only a bounds check.
        # For curves the control-point bounds conservatively enclose the path.
        if not curved and len(edges) < 3:
            bounds = (0, 0, 0, 0)
        elif curved or (
            len(edges) == 4
            and len(set(points)) == 4
            and sum(segment[0] == "m" for segment in path) == 1
            and all(a[0] == b[0] or a[1] == b[1] for a, b in edges)
        ):
            edges = []
        if parent is not None:
            bounds = _intersection(bounds, parent.bounds)
            if not parent.edges:
                parent = parent.parent
        return cls(bounds, tuple(edges), evenodd, parent)

    def overlaps(self, bbox: Rect) -> bool:
        """Keep characters that can be at least partly inside every clip."""
        left, bottom, right, top = self.bounds
        if left >= right or bottom >= top:
            return False
        # A glyph can have zero advance and still lie inside the clip.
        x0, y0, x1, y1 = bbox
        if x1 <= left or x0 >= right or y1 <= bottom or y0 >= top:
            return False
        common = _intersection(self.bounds, bbox)
        clip: ClipPath | None = self
        while clip is not None:
            if clip.edges and not clip._overlaps_polygon(common):
                return False
            clip = clip.parent
        return True

    def _overlaps_polygon(self, box: Rect) -> bool:
        """Check for a boundary in the box, otherwise test its winding number."""
        left, bottom, right, top = box
        middle = (bottom + top) / 2
        winding = 0
        for (x0, y0), (x1, y1) in self.edges:
            if y0 == y1:
                if bottom < y0 < top and min(x0, x1) < right and max(x0, x1) > left:
                    return True
                continue
            direction = 1
            if y1 < y0:
                x0, y0, x1, y1 = x1, y1, x0, y0
                direction = -1
            if y1 <= bottom or y0 >= top:
                continue

            # Restrict the edge to the character's vertical span.
            slope = (x1 - x0) / (y1 - y0)
            a = x0 + (max(bottom, y0) - y0) * slope
            b = x0 + (min(top, y1) - y0) * slope
            if min(a, b) < right and max(a, b) > left:
                return True
            # Count crossings of a ray to the left. Include only one end of
            # each edge so a vertex on the ray is counted just once.
            if y0 <= middle < y1 and max(a, b) <= left:
                winding += direction
        return winding % 2 != 0 if self.evenodd else winding != 0
