import os
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from pdfminer.image import ImageWriter


class TestImageWriterName:
    def test_traversal_name_stays_in_outdir(self):
        with TemporaryDirectory() as outdir:
            writer = ImageWriter(outdir)
            image = SimpleNamespace(name="../../../etc/passwd")
            name, path = writer._create_unique_image_name(image, ".jpg")
            assert os.sep not in name
            resolved = os.path.realpath(path)
            root = os.path.realpath(outdir)
            assert resolved.startswith(root + os.sep)

    def test_backslash_and_nul_are_stripped(self):
        with TemporaryDirectory() as outdir:
            writer = ImageWriter(outdir)
            image = SimpleNamespace(name="..\\..\\evil\x00")
            name, path = writer._create_unique_image_name(image, ".jpg")
            assert "\\" not in name and "\x00" not in name
            assert os.path.dirname(os.path.realpath(path)) == os.path.realpath(outdir)

    def test_plain_name_is_preserved(self):
        with TemporaryDirectory() as outdir:
            writer = ImageWriter(outdir)
            image = SimpleNamespace(name="Im1")
            name, _path = writer._create_unique_image_name(image, ".jpg")
            assert name == "Im1.jpg"


class _FakeStream:
    """Minimal PDFStream stand-in that reaches the _save_raw branch."""

    def __init__(self, data: bytes = b"raw") -> None:
        self.data = data

    def get_filters(self):
        return [("/UnknownDecode", {})]

    def get_data(self) -> bytes:
        return self.data


class TestImageWriterExport:
    def test_hostile_extension_stays_in_outdir(self):
        # bits and srcsize are read from the PDF with get_any and are not
        # type checked, so they can carry separators into the extension.
        with TemporaryDirectory() as outdir:
            writer = ImageWriter(outdir)
            image = SimpleNamespace(
                name="Im1",
                bits="../../8",
                srcsize=("..", "../../etc/x"),
                colorspace=[],
                stream=_FakeStream(),
            )
            name = writer.export_image(image)
            assert os.sep not in name and "/" not in name
            written = os.path.realpath(os.path.join(outdir, name))
            assert os.path.dirname(written) == os.path.realpath(outdir)
            assert os.path.isfile(written)

    def test_hostile_name_and_extension_stay_in_outdir(self):
        with TemporaryDirectory() as outdir:
            writer = ImageWriter(outdir)
            image = SimpleNamespace(
                name="../../../tmp/pwned",
                bits="../8",
                srcsize=(4, 4),
                colorspace=[],
                stream=_FakeStream(),
            )
            name = writer.export_image(image)
            written = os.path.realpath(os.path.join(outdir, name))
            assert os.path.dirname(written) == os.path.realpath(outdir)
            assert os.path.isfile(written)
