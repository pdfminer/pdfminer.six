"""Tests for the CMaps that tools/conv_cmap.py builds from cid2code.txt."""

import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from pdfminer.cmapdb import CMapDB
from tools import conv_cmap


def build(tmp_path: Path, rows: list[str]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return the horizontal and vertical code maps built from `rows`."""
    input_file = tmp_path / "cid2code.txt"
    input_file.write_text("CID\tUni\n" + "".join(f"{row}\n" for row in rows))
    conv_cmap.main(["conv_cmap", str(tmp_path), "test", str(input_file)])  # type: ignore[no-untyped-call]

    def load(name: str) -> dict[str, Any]:
        with gzip.open(tmp_path / f"{name}.json.gz", "rt", encoding="utf-8") as fp:
            code2cid: dict[str, Any] = json.load(fp)["CODE2CID"]
        return code2cid

    return load("Uni-H"), load("Uni-V")


def test_vertical_cmap_keeps_codes_of_a_cid_with_a_vertical_code(
    tmp_path: Path,
) -> None:
    """A vertical CMap is built on the horizontal one, as Adobe's -V CMaps
    are (usecmap). CID 1 is the vertical form of "(": the vertical CMap maps
    "(" to it, and must keep mapping the presentation form U+FE35 to it.
    """
    hmap, vmap = build(tmp_path, ["0\tff08", "1\tfe35,ff08v"])

    assert hmap == {"255": {"8": 0}, "254": {"53": 1}}
    assert vmap == {"255": {"8": 1}, "254": {"53": 1}}


@pytest.mark.parametrize(
    "rows",
    [
        ["0\t0041,0042v", "1\t0042"],
        ["1\t0042", "0\t0041,0042v"],
    ],
    ids=["vertical-first", "vertical-last"],
)
def test_vertical_code_wins_over_a_horizontal_code(
    tmp_path: Path, rows: list[str]
) -> None:
    """Whatever the order of the rows, a vertical code overrides the code
    the vertical CMap takes over from the horizontal one.
    """
    hmap, vmap = build(tmp_path, rows)

    assert hmap == {"0": {"65": 0, "66": 1}}
    assert vmap == {"0": {"65": 0, "66": 0}}


@pytest.mark.parametrize(
    ("name", "code", "cid"),
    [
        ("UniJIS-UCS2-V", b"\xfe\x35", 7899),  # U+FE35, vertical "("
        ("UniJIS-UCS2-V", b"\xff\x08", 7899),  # U+FF08 "(", turned
        ("UniGB-UTF16-V", b"\x20\x5d", 599),  # U+205D
        ("ETen-B5-V", b"\xa1\x5f", 130),
    ],
    ids=["UniJIS-UCS2-V-FE35", "UniJIS-UCS2-V-FF08", "UniGB-UTF16-V", "ETen-B5-V"],
)
def test_packaged_vertical_cmap(name: str, code: bytes, cid: int) -> None:
    assert tuple(CMapDB.get_cmap(name).decode(code)) == (cid,)
