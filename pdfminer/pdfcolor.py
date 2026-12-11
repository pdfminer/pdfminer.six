import collections

from pdfminer.pdftypes import int_value, list_value, resolve1, stream_value
from pdfminer.psparser import LIT, literal_name

LITERAL_DEVICE_GRAY = LIT("DeviceGray")
LITERAL_DEVICE_RGB = LIT("DeviceRGB")
LITERAL_DEVICE_CMYK = LIT("DeviceCMYK")
# Abbreviations for inline images
LITERAL_INLINE_DEVICE_GRAY = LIT("G")
LITERAL_INLINE_DEVICE_RGB = LIT("RGB")
LITERAL_INLINE_DEVICE_CMYK = LIT("CMYK")

INLINE_COLORSPACE_ABBREVS: dict[str, str] = {
    "G": "DeviceGray",
    "RGB": "DeviceRGB",
    "CMYK": "DeviceCMYK",
    "I": "Indexed",
}


class PDFColorSpace:
    def __init__(self, name: str, ncomponents: int) -> None:
        self.name = name
        self.ncomponents = ncomponents

    def __repr__(self) -> str:
        return f"<PDFColorSpace: {self.name}, ncomponents={self.ncomponents}>"


PREDEFINED_COLORSPACE: dict[str, PDFColorSpace] = collections.OrderedDict()

for name, n in [
    ("DeviceGray", 1),  # default value first
    ("CalRGB", 3),
    ("CalGray", 1),
    ("Lab", 3),
    ("DeviceRGB", 3),
    ("DeviceCMYK", 4),
    ("Separation", 1),
    ("Indexed", 1),
    ("Pattern", 1),
]:
    PREDEFINED_COLORSPACE[name] = PDFColorSpace(name, n)


def get_colorspace(spec: object) -> PDFColorSpace | None:
    """Resolve a PDF color space specification into a PDFColorSpace object."""
    spec = resolve1(spec)
    if spec is None:
        return None
    if isinstance(spec, list):
        if not spec:
            return None
        name = literal_name(resolve1(spec[0]))
    else:
        name = literal_name(spec)
    name = INLINE_COLORSPACE_ABBREVS.get(name, name)
    if name == "ICCBased" and isinstance(spec, list) and len(spec) >= 2:
        return PDFColorSpace(name, int_value(stream_value(spec[1])["N"]))
    elif name == "DeviceN" and isinstance(spec, list) and len(spec) >= 2:
        return PDFColorSpace(name, len(list_value(spec[1])))
    else:
        return PREDEFINED_COLORSPACE.get(name)
