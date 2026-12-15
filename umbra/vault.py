"""Protect the complete connection lists under the current Windows user."""
import base64
import ctypes as c
import json


class Blob(c.Structure):
    _fields_ = [("size", c.c_uint32), ("data", c.c_void_p)]


def _transform(raw, protect):
    buffer = c.create_string_buffer(raw)
    src = Blob(len(raw), c.addressof(buffer))
    dst = Blob()
    api = c.windll.crypt32
    operation = api.CryptProtectData if protect else api.CryptUnprotectData
    if not operation(c.byref(src), None, None, None, None, 1, c.byref(dst)):
        raise c.WinError()
    try:
        return c.string_at(dst.data, dst.size)
    finally:
        c.windll.kernel32.LocalFree(c.c_void_p(dst.data))


def encrypt(value):
    return base64.b64encode(_transform(json.dumps(value).encode(), True)).decode()


def decrypt(value):
    return json.loads(_transform(base64.b64decode(value, validate=True), False))
