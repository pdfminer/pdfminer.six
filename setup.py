from setuptools import Extension, setup

setup(
    ext_modules=[
        Extension("pdfminer._pslexer", ["pdfminer/_pslexer.c"], optional=True),
    ],
)
