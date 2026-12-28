.. _character_properties:

How to extract font names, sizes, and colors from PDFs
******************************************************

Before you start, make sure you have :ref:`installed pdfminer.six<install>`.

The following code sample shows how to extract the font name, size, and fill color for each character. This uses the
`simple1.pdf <https://raw.githubusercontent.com/pdfminer/pdfminer.six/master/samples/simple1.pdf>`_.

.. code-block:: python

    from pathlib import Path
    from typing import Iterable, Any

    from pdfminer.high_level import extract_pages


    def show_ltitem_hierarchy(o: Any, depth=0):
        """Show location and text of LTItem and all its descendants"""
        if depth == 0:
            print('element                        font                  fill color      text')
            print('------------------------------ --------------------- --------------  ----------')

        print(
            f'{get_indented_name(o, depth):<30.30s} '
            f'{get_optional_fontinfo(o):<20.20s} '
            f'{get_optional_color(o):<17.17s}'
            f'{get_optional_text(o)}'
        )

        if isinstance(o, Iterable):
            for i in o:
                show_ltitem_hierarchy(i, depth=depth + 1)


    def get_indented_name(o: Any, depth: int) -> str:
        """Indented name of class"""
        return '  ' * depth + o.__class__.__name__


    def get_optional_fontinfo(o: Any) -> str:
        """Font info of LTChar if available, otherwise empty string"""
        if hasattr(o, 'fontname') and hasattr(o, 'size'):
            return f'{o.fontname} {round(o.size)}pt'
        return ''

    def get_optional_color(o: Any) -> str:
        """Non-stroking color of LTChar if available, otherwise empty string."""
        if hasattr(o, 'graphicstate'):
            return f'{o.graphicstate.ncolor}'
        return ''


    def get_optional_text(o: Any) -> str:
        """Text of LTItem if available, otherwise empty string"""
        if hasattr(o, 'get_text'):
            return o.get_text().strip()
        return ''


    path = Path('samples/simple1.pdf').expanduser()
    pages = extract_pages(path)
    show_ltitem_hierarchy(pages)


The output looks like below. Note that it shows the hierarchical structure of the layout elements. The layout algorithm
groups characters into lines and lines into boxes. And boxes appear on a page. The pages, boxes and lines do not have
font information because this can change for each character.

``LTChar.graphicstate.ncolor`` is the non-stroking color used to fill text. Read it with its color space,
``LTChar.graphicstate.ncs.name``. In ``DeviceGray``, ``0`` means black and ``1`` means white.
The sample uses the default black fill. In older releases such as ``20231228``,
``ncolor`` could be ``None`` when the PDF did not specify a fill color.

For text drawn with an outline, ``LTChar.graphicstate.scolor``
stores the stroking color and ``LTChar.graphicstate.scs.name`` gives its color space.
Whether a glyph appears on the page also depends on how it is drawn and what is behind it.

.. code-block:: text

    element                        font                  fill color      text
    ------------------------------ --------------------- --------------  ----------
    generator
      LTPage
        LTTextBoxHorizontal                                              Hello
          LTTextLineHorizontal                                           Hello
            LTChar                 Helvetica 24pt       0                H
            LTChar                 Helvetica 24pt       0                e
            LTChar                 Helvetica 24pt       0                l
            LTChar                 Helvetica 24pt       0                l
            LTChar                 Helvetica 24pt       0                o
            LTChar                 Helvetica 24pt       0
            LTAnno
        LTTextBoxHorizontal                                              World
          LTTextLineHorizontal                                           World
            LTChar                 Helvetica 24pt       0                W
            LTChar                 Helvetica 24pt       0                o
            LTChar                 Helvetica 24pt       0                r
            LTChar                 Helvetica 24pt       0                l
            LTChar                 Helvetica 24pt       0                d
            LTAnno
        LTTextBoxHorizontal                                              Hello
          LTTextLineHorizontal                                           Hello
            LTChar                 Helvetica 24pt       0                H
            LTChar                 Helvetica 24pt       0                e
            LTChar                 Helvetica 24pt       0                l
            LTChar                 Helvetica 24pt       0                l
            LTChar                 Helvetica 24pt       0                o
            LTChar                 Helvetica 24pt       0
            LTAnno
        LTTextBoxHorizontal                                              World
          LTTextLineHorizontal                                           World
            LTChar                 Helvetica 24pt       0                W
            LTChar                 Helvetica 24pt       0                o
            LTChar                 Helvetica 24pt       0                r
            LTChar                 Helvetica 24pt       0                l
            LTChar                 Helvetica 24pt       0                d
            LTAnno
        LTTextBoxHorizontal                                              H e l l o
          LTTextLineHorizontal                                           H e l l o
            LTChar                 Helvetica 24pt       0                H
            LTAnno
            LTChar                 Helvetica 24pt       0                e
            LTAnno
            LTChar                 Helvetica 24pt       0                l
            LTAnno
            LTChar                 Helvetica 24pt       0                l
            LTAnno
            LTChar                 Helvetica 24pt       0                o
            LTAnno
            LTChar                 Helvetica 24pt       0
            LTAnno
        LTTextBoxHorizontal                                              W o r l d
          LTTextLineHorizontal                                           W o r l d
            LTChar                 Helvetica 24pt       0                W
            LTAnno
            LTChar                 Helvetica 24pt       0                o
            LTAnno
            LTChar                 Helvetica 24pt       0                r
            LTAnno
            LTChar                 Helvetica 24pt       0                l
            LTAnno
            LTChar                 Helvetica 24pt       0                d
            LTAnno
        LTTextBoxHorizontal                                              H e l l o
          LTTextLineHorizontal                                           H e l l o
            LTChar                 Helvetica 24pt       0                H
            LTAnno
            LTChar                 Helvetica 24pt       0                e
            LTAnno
            LTChar                 Helvetica 24pt       0                l
            LTAnno
            LTChar                 Helvetica 24pt       0                l
            LTAnno
            LTChar                 Helvetica 24pt       0                o
            LTAnno
            LTChar                 Helvetica 24pt       0
            LTAnno
        LTTextBoxHorizontal                                              W o r l d
          LTTextLineHorizontal                                           W o r l d
            LTChar                 Helvetica 24pt       0                W
            LTAnno
            LTChar                 Helvetica 24pt       0                o
            LTAnno
            LTChar                 Helvetica 24pt       0                r
            LTAnno
            LTChar                 Helvetica 24pt       0                l
            LTAnno
            LTChar                 Helvetica 24pt       0                d
            LTAnno
