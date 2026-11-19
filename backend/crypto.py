"""Windows DPAPI encryption for stored device credentials.

Uses ctypes against crypt32.dll (CryptProtectData / CryptUnprotectData)
with current-user scope (dwFlags=0) and zero external dependencies.
"""

import base64
import ctypes
import logging
from ctypes import wintypes

logger = logging.getLogger(__name__)

DPAPI_PREFIX = "dpapi:v1:"


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


_LP_DATA_BLOB = ctypes.POINTER(_DATA_BLOB)
_crypt32 = None
_kernel32 = None


def _get_win32_funcs():
    global _crypt32, _kernel32
    if _crypt32 is None:
        c32 = ctypes.windll.crypt32
        c32.CryptProtectData.argtypes = [
            _LP_DATA_BLOB,
            wintypes.LPCWSTR,
            _LP_DATA_BLOB,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            _LP_DATA_BLOB,
        ]
        c32.CryptProtectData.restype = wintypes.BOOL

        c32.CryptUnprotectData.argtypes = [
            _LP_DATA_BLOB,
            ctypes.c_void_p,
            _LP_DATA_BLOB,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            _LP_DATA_BLOB,
        ]
        c32.CryptUnprotectData.restype = wintypes.BOOL

        k32 = ctypes.windll.kernel32
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        k32.LocalFree.restype = ctypes.c_void_p

        _crypt32 = c32
        _kernel32 = k32
    return _crypt32, _kernel32


def is_encrypted(value: str) -> bool:
    return isinstance(value, str) and value.startswith(DPAPI_PREFIX)


def _bytes_to_blob(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array]:
    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    blob = _DATA_BLOB(len(data), buf)
    return blob, buf


def encrypt_secret(plaintext: str) -> str:
    """Encrypt a secret string using Windows DPAPI (current user scope)."""
    if not plaintext:
        return ""
    if is_encrypted(plaintext):
        return plaintext

    raw = plaintext.encode("utf-8")
    in_blob, _buf = _bytes_to_blob(raw)
    out_blob = _DATA_BLOB()

    crypt32, kernel32 = _get_win32_funcs()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        None,  # szDataDescr
        None,  # pOptionalEntropy
        None,  # pvReserved
        None,  # pPromptStruct
        0,     # dwFlags: current-user scope
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ctypes.WinError()

    try:
        cipher_bytes = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)

    return DPAPI_PREFIX + base64.b64encode(cipher_bytes).decode("ascii")


def decrypt_secret(value: str) -> str:
    """Decrypt a DPAPI-protected secret, passing through legacy plaintext."""
    if not value:
        return ""
    if not is_encrypted(value):
        return value

    token = value[len(DPAPI_PREFIX):]
    try:
        cipher_bytes = base64.b64decode(token.encode("ascii"))
    except Exception:
        return ""

    if not cipher_bytes:
        return ""

    in_blob, _buf = _bytes_to_blob(cipher_bytes)
    out_blob = _DATA_BLOB()

    crypt32, kernel32 = _get_win32_funcs()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    if not ok:
        logger.warning("DPAPI CryptUnprotectData failed (wrong Windows user context or corrupted blob)")
        return ""

    try:
        plain_bytes = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)

    return plain_bytes.decode("utf-8", errors="replace")
