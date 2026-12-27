.. _tutorial_highlevel:

Extract text from a PDF using Python
************************************

The high-level API can be used to do common tasks.

The most simple way to extract text from a PDF is to use
:ref:`api_extract_text`:

.. doctest::

    >>> from pdfminer.high_level import extract_text
    >>> text = extract_text('samples/simple1.pdf')
    >>> print(repr(text))
    'Hello \n\nWorld\n\nHello \n\nWorld\n\nH e l l o  \n\nW o r l d\n\nH e l l o  \n\nW o r l d\n\n\x0c'
    >>> print(text)
    ... # doctest: +NORMALIZE_WHITESPACE
    Hello
    <BLANKLINE>
    World
    <BLANKLINE>
    Hello
    <BLANKLINE>
    World
    <BLANKLINE>
    H e l l o
    <BLANKLINE>
    W o r l d
    <BLANKLINE>
    H e l l o
    <BLANKLINE>
    W o r l d
    <BLANKLINE>


To read text from a PDF and print it on the command line:

.. doctest::

    >>> from io import StringIO
    >>> from pdfminer.high_level import extract_text_to_fp
    >>> output_string = StringIO()
    >>> with open('samples/simple1.pdf', 'rb') as fin:
    ...     extract_text_to_fp(fin, output_string)
    >>> print(output_string.getvalue().strip())
    Hello WorldHello WorldHello WorldHello World

Or to convert it to html and use layout analysis:

.. doctest::

    >>> from io import StringIO
    >>> from pdfminer.high_level import extract_text_to_fp
    >>> from pdfminer.layout import LAParams
    >>> output_string = StringIO()
    >>> with open('samples/simple1.pdf', 'rb') as fin:
    ...     extract_text_to_fp(fin, output_string, laparams=LAParams(),
    ...                        output_type='html', codec=None)

Exclude text outside clipping paths
-----------------------------------

By default, pdfminer.six extracts text even when the document clips it out of
view. To apply path clipping during extraction, enable ``clip_text``.

.. doctest::

    >>> from pdfminer.high_level import extract_text
    >>> from pdfminer.layout import LAParams
    >>> text = extract_text('samples/simple1.pdf', laparams=LAParams(clip_text=True))
    >>> 'Hello' in text
    True

The command-line equivalent is ``pdf2txt.py --clip-text document.pdf``.
Like other layout options, it is ignored with ``--no-laparams``.
This option keeps partly visible characters and preserves the positions of
characters that follow them. It uses character bounding boxes and the PDF
operators ``W`` and ``W*``. Curves use the bounds of their control points.
Each path is checked separately, so some hidden text can remain when paths
overlap only part of a character. Text rendering modes and objects painted
over text are outside the scope of this option. Do not rely on it for redaction.
