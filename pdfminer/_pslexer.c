/* Scan complete, unescaped PostScript tokens within one parser buffer. */
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <string.h>

enum token_kind { INTEGER, REAL, STRING, KEYWORD, LITERAL };

static int
is_space(unsigned char c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

static int
is_digit(unsigned char c)
{
    return c >= '0' && c <= '9';
}

static int
is_delimiter(unsigned char c)
{
    return is_space(c) || strchr("#/%[]()<>{}", c) != NULL;
}

/* Returning zero leaves this token to the Python state machine. */
static int
scan_one(const unsigned char *data, Py_ssize_t length, Py_ssize_t offset,
         Py_ssize_t *start, Py_ssize_t *end, enum token_kind *kind)
{
    while (offset < length && is_space(data[offset])) {
        offset++;
    }
    *start = offset;
    if (offset == length) {
        return 0;
    }
    unsigned char first = data[offset];
    if (first == '/' || (first >= 'A' && first <= 'Z') ||
                        (first >= 'a' && first <= 'z')) {
        *kind = first == '/' ? LITERAL : KEYWORD;
        do {
            offset++;
        } while (offset < length && !is_delimiter(data[offset]));
        if (offset == length || data[offset] == 0 || data[offset] == '#') {
            return 0;
        }
    } else if (first == '(') {
        *kind = STRING;
        do {
            offset++;
        } while (offset < length && data[offset] != '(' &&
                 data[offset] != ')' && data[offset] != '\\');
        if (offset == length || data[offset] != ')') {
            return 0;
        }
        offset++;
    } else {
        *kind = INTEGER;
        if (first == '-' || first == '+') {
            offset++;
        }
        Py_ssize_t integral = offset;
        while (offset < length && is_digit(data[offset])) {
            offset++;
        }
        int has_digits = offset > integral;
        if (offset < length && data[offset] == '.') {
            *kind = REAL;
            Py_ssize_t fractional = ++offset;
            while (offset < length && is_digit(data[offset])) {
                offset++;
            }
            has_digits |= offset > fractional;
        }
        /* Let the original conversion handle unusually long or invalid numbers. */
        if (!has_digits || offset == length || offset - *start > 128) {
            return 0;
        }
    }
    *end = offset;
    return 1;
}

static PyObject *
scan(PyObject *self, PyObject *args)
{
    PyObject *buf;
    Py_ssize_t offset;
    if (!PyArg_ParseTuple(args, "Sn:scan", &buf, &offset)) {
        return NULL;
    }
    Py_ssize_t length = PyBytes_GET_SIZE(buf);
    if (offset < 0 || offset > length) {
        PyErr_SetString(PyExc_ValueError, "offset outside buffer");
        return NULL;
    }
    const unsigned char *data = (const unsigned char *)PyBytes_AS_STRING(buf);
    PyObject *tokens = PyList_New(0);
    if (!tokens) {
        return NULL;
    }
    for (int i = 0; i < 64; i++) {
        Py_ssize_t start, end;
        enum token_kind kind;
        if (!scan_one(data, length, offset, &start, &end, &kind)) {
            break;
        }
        Py_ssize_t payload = start + (kind == STRING || kind == LITERAL);
        Py_ssize_t size = end - payload - (kind == STRING);
        PyObject *item = Py_BuildValue("(nniy#)", start, end, (int)kind,
                                       data + payload, size);
        if (!item || PyList_Append(tokens, item) < 0) {
            Py_XDECREF(item);
            Py_DECREF(tokens);
            return NULL;
        }
        Py_DECREF(item);
        offset = end;
    }
    /* The caller consumes from the end without shifting the remaining items. */
    if (PyList_Reverse(tokens) < 0) {
        Py_DECREF(tokens);
        return NULL;
    }
    return tokens;
}

static PyMethodDef methods[] = {
    {"scan", scan, METH_VARARGS, "Scan a batch of complete tokens."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, "_pslexer", NULL, -1, methods
};

PyMODINIT_FUNC
PyInit__pslexer(void)
{
    return PyModule_Create(&module);
}
