"""Byte decoding with an exact character-index to byte-offset mapping.

Fixed-width encodings are decoded one code unit per character, so character
``i`` always starts at byte ``i * width``. UTF-8 is decoded with
``surrogateescape`` so undecodable bytes survive as one character each.
Nothing in this module raises anything but :class:`ParseError`.
"""

from __future__ import annotations

import re
import sys
from array import array
from collections.abc import Mapping
from types import MappingProxyType

from .errors import ParseError

__all__ = [
    "FIXED_WIDTH",
    "MAX_DECODE_BYTES",
    "SUPPORTED_ENCODINGS",
    "char_to_byte_offset",
    "decode_bytes",
    "guess_utf16_encoding",
    "guess_utf32_encoding",
    "join_surrogates",
]

SUPPORTED_ENCODINGS: tuple[str, ...] = (
    "latin-1",
    "utf-8",
    "utf-16-le",
    "utf-16-be",
    "utf-32-le",
    "utf-32-be",
)

#: Bytes per character for the fixed-width encodings.
FIXED_WIDTH: Mapping[str, int] = MappingProxyType(
    {
        "latin-1": 1,
        "utf-16-le": 2,
        "utf-16-be": 2,
        "utf-32-le": 4,
        "utf-32-be": 4,
    }
)

#: Hard cap on the size of a single decode.
MAX_DECODE_BYTES = 64 * 1024 * 1024

_ASCII_PROJECTION = bytes(b if b < 0x80 else 0 for b in range(256))
_ZERO_TO_FF = bytes(0xFF if b == 0 else 0 for b in range(256))
#: Per-byte flags for :func:`guess_utf16_encoding`: 1 for a zero byte, and 1
#: for a printable ASCII byte (tab to tilde).
_ZERO_FLAG = bytes(1 if b == 0 else 0 for b in range(256))
_TEXT_FLAG = bytes(1 if 0x09 <= b <= 0x7E else 0 for b in range(256))
_NON_ASCII_RE = re.compile("[^\x00-\x7f]")
_SURROGATE_RE = re.compile("[\ud800-\udfff]")
_UINT32_CODE = "I" if array("I").itemsize == 4 else "L"


def _as_bytes(data: object) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise ParseError(f"expected bytes-like data, got {type(data).__name__}")


def _check_encoding(encoding: object) -> str:
    if not isinstance(encoding, str) or encoding not in SUPPORTED_ENCODINGS:
        raise ParseError(f"unsupported encoding {encoding!r}")
    return encoding


def _units(raw: bytes, width: int, big_endian: bool) -> array:
    units = array("H" if width == 2 else _UINT32_CODE)
    units.frombytes(raw)
    if (sys.byteorder == "big") != big_endian:
        units.byteswap()
    return units


def _utf16_ascii_projection(raw: bytes, big_endian: bool) -> str:
    """One char per 16-bit unit: the ASCII char when the unit is < 0x80, else NUL."""
    if not raw:
        return ""
    high, low = (raw[0::2], raw[1::2]) if big_endian else (raw[1::2], raw[0::2])
    keep = int.from_bytes(high.translate(_ZERO_TO_FF), "big")
    chars = int.from_bytes(low.translate(_ASCII_PROJECTION), "big") & keep
    return chars.to_bytes(len(low), "big").decode("latin-1")


def decode_bytes(data: bytes, encoding: str, *, ascii_only: bool = False) -> str:
    """Decode ``data`` without ever raising a UnicodeError.

    ``ascii_only=True`` (fixed-width encodings only) replaces every non-ASCII
    character with NUL, which keeps the offset mapping while stopping matches
    from running into binary noise. A trailing partial code unit is dropped.
    """
    raw = _as_bytes(data)
    if len(raw) > MAX_DECODE_BYTES:
        raise ParseError(f"refusing to decode more than {MAX_DECODE_BYTES} bytes")
    enc = _check_encoding(encoding)
    if not isinstance(ascii_only, bool):
        raise ParseError("ascii_only must be a bool")
    if enc == "latin-1":
        if ascii_only:
            raw = raw.translate(_ASCII_PROJECTION)
        return raw.decode("latin-1")
    if enc == "utf-8":
        if ascii_only:
            raise ParseError("ascii_only is only supported for fixed-width encodings")
        return raw.decode("utf-8", "surrogateescape")
    width = FIXED_WIDTH[enc]
    raw = raw[: len(raw) - len(raw) % width]
    big_endian = enc.endswith("-be")
    if width == 2:
        if ascii_only:
            return _utf16_ascii_projection(raw, big_endian)
        return "".join(map(chr, _units(raw, 2, big_endian)))
    text = "".join(chr(u) if u <= 0x10FFFF else "�" for u in _units(raw, 4, big_endian))
    if ascii_only:
        text = _NON_ASCII_RE.sub("\x00", text)
    return text


def _utf8_length(text: str) -> int:
    try:
        return len(text.encode("utf-8", "surrogateescape"))
    except UnicodeEncodeError:
        pass
    # Text that did not come from decode_bytes() may hold other lone surrogates;
    # count those as their 3-byte "surrogatepass" form.
    total = 0
    for char in text:
        code = ord(char)
        if code < 0x80 or 0xDC80 <= code <= 0xDCFF:
            total += 1  # ASCII, or one undecodable byte kept by surrogateescape
        elif code < 0x800:
            total += 2
        elif code < 0x10000:
            total += 3
        else:
            total += 4
    return total


def char_to_byte_offset(text: str, index: int, encoding: str) -> int:
    """Byte offset of character ``index`` of a string produced by :func:`decode_bytes`."""
    if not isinstance(text, str):
        raise ParseError("text must be a str")
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index <= len(text):
        raise ParseError("index out of range")
    enc = _check_encoding(encoding)
    width = FIXED_WIDTH.get(enc)
    if width is not None:
        return index * width
    prefix = text[:index]
    if prefix.isascii():
        return index
    return _utf8_length(prefix)


def guess_utf16_encoding(data: bytes, default: str = "utf-16-le") -> str:
    """Pick UTF-16 byte order from where the zero bytes of ASCII text fall.

    Only a unit that reads as printable ASCII (0x09-0x7E) in one byte order
    counts as evidence for that order: a zero byte alone is not, since CJK
    units such as U+4E00 carry one too. The evidence decides only when one
    order wins and covers at least half of the non-zero units; otherwise the
    caller's ``default`` (normally the view's byte order) is kept.
    """
    raw = _as_bytes(data)
    if default not in ("utf-16-le", "utf-16-be"):
        raise ParseError("default must be a UTF-16 encoding name")
    count = len(raw) // 2
    first = raw[0 : 2 * count : 2]
    second = raw[1 : 2 * count : 2]
    # One flag byte per unit, combined as big integers: no per-byte Python loop.
    first_zero = int.from_bytes(first.translate(_ZERO_FLAG), "big")
    second_zero = int.from_bytes(second.translate(_ZERO_FLAG), "big")
    first_text = int.from_bytes(first.translate(_TEXT_FLAG), "big")
    second_text = int.from_bytes(second.translate(_TEXT_FLAG), "big")
    units = count - bin(first_zero & second_zero).count("1")
    votes_be = bin(first_zero & second_text).count("1")
    votes_le = bin(second_zero & first_text).count("1")
    if votes_be > votes_le and 2 * votes_be >= units:
        return "utf-16-be"
    if votes_le > votes_be and 2 * votes_le >= units:
        return "utf-16-le"
    return default


def guess_utf32_encoding(data: bytes, default: str = "utf-32-le") -> str:
    """Pick UTF-32 byte order by comparing zero counts of the first and last unit bytes."""
    raw = _as_bytes(data)
    if default not in ("utf-32-le", "utf-32-be"):
        raise ParseError("default must be a UTF-32 encoding name")
    zeros_first = raw[0::4].count(0)
    zeros_last = raw[3::4].count(0)
    if zeros_first > zeros_last:
        return "utf-32-be"
    if zeros_last > zeros_first:
        return "utf-32-le"
    return default


def join_surrogates(text: str) -> str:
    """Combine valid UTF-16 surrogate pairs into single characters; keep lone ones."""
    if not isinstance(text, str):
        raise ParseError("text must be a str")
    if not _SURROGATE_RE.search(text):
        return text
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")
