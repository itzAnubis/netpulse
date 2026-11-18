"""Windows DPAPI encryption for stored device credentials.

Uses ctypes against crypt32.dll (CryptProtectData / CryptUnprotectData)
with current-user scope (dwFlags=0) and zero external dependencies.
"""

import base64
import ctypes
from ctypes import wintypes

DPAPI_PREFIX = "dpapi:v1:"


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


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

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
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

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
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
        return ""

    try:
        plain_bytes = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)

    return plain_bytes.decode("utf-8", errors="replace")
