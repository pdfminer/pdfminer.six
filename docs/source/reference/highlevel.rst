.. _api_highlevel:

High-level functions API
************************

.. _api_extract_text:

extract_text
============

.. currentmodule:: pdfminer.high_level
.. autofunction:: extract_text


.. _api_extract_text_to_fp:

extract_text_to_fp
==================

.. currentmodule:: pdfminer.high_level
.. autofunction:: extract_text_to_fp


.. _api_extract_pages:

extract_pages
=============

.. currentmodule:: pdfminer.high_level
.. autofunction:: extract_pages

The return value is an iterator that yields one
:class:`~pdfminer.layout.LTPage` per selected page. Each page is itself
iterable and contains layout objects. For example, to inspect the first and
third pages without collecting all page layouts in a list:

.. code-block:: python

    from pdfminer.high_level import extract_pages

    for page in extract_pages("example.pdf", page_numbers=[0, 2]):
        for element in page:
            print(type(element).__name__)

Page numbers are zero-based. See :ref:`tutorial_extract_pages` for examples
of working with the individual layout objects.
