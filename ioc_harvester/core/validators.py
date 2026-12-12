"""Validation helpers: IP addresses, host names, TLDs and Bitcoin address encodings.

All parsers are bounds-checked and raise only :class:`ParseError`; the ``is_*``
predicates never raise and return False for malformed or non-string input.
Everything here is written from the public specifications named next to it;
no list of delegated top-level domains is bundled.
"""

from __future__ import annotations

import hashlib
import itertools
import re
from collections.abc import Iterable
from types import MappingProxyType

from .errors import ParseError
from .ip_render import int_to_ipv4

__all__ = [
    "BASE58_ALPHABET",
    "BECH32_CHARSET",
    "COMMON_TLDS",
    "FILE_EXTENSIONS",
    "MAX_BASE58_LENGTH",
    "NON_PUBLIC_IPV4_NETWORKS",
    "NON_PUBLIC_TLDS",
    "SPECIAL_USE_TLDS",
    "base58_decode",
    "base58_encode",
    "base58check_decode",
    "base58check_encode",
    "base58check_valid",
    "bech32_decode",
    "bech32_encode",
    "ipv4_category",
    "ipv4_to_int",
    "ipv6_compress",
    "ipv6_to_int",
    "is_btc_address",
    "is_common_tld",
    "is_plausible_tld",
    "is_public_ip",
    "is_public_ipv6_int",
    "is_valid_domain",
    "is_valid_hostname",
    "is_valid_ipv4",
    "is_valid_ipv6",
    "normalize_ipv6",
    "normalize_tlds",
    "segwit_decode",
    "segwit_encode",
    "sha256d",
]

# --------------------------------------------------------------------------
# Top-level domains: syntax rules, no bundled list of delegated TLDs
# --------------------------------------------------------------------------

#: A label that can end a public host name: 2-63 ASCII letters (RFC 1123
#: section 2.1 and RFC 3696 section 2: top-level domains are alphabetic) or an
#: IDNA A-label (RFC 5890: ``xn--`` followed by letters, digits and hyphens,
#: not ending in a hyphen, 63 characters at most).
_TLD_SYNTAX_RE = re.compile(r"[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?", re.ASCII)

#: Names that never resolve in the public DNS: RFC 6761 (``example``,
#: ``invalid``, ``localhost``, ``test``), RFC 6762 (``local``), RFC 9476
#: (``alt``), ``internal`` (reserved by ICANN for private use) and names that
#: private networks commonly use.
NON_PUBLIC_TLDS: frozenset[str] = frozenset(
    {
        "alt", "corp", "example", "home", "internal", "invalid", "lan", "local",
        "localdomain", "localhost", "test",
    }
)  # fmt: skip

#: Special-use names outside the public DNS that are still reported
#: (RFC 7686 onion services).
SPECIAL_USE_TLDS: frozenset[str] = frozenset({"onion"})

#: File name extensions that are not used as top-level domains. A name that
#: ends in one (``kernel32.dll``, ``setup.exe``, ``config.json``) is taken for
#: a file name, never for a domain. Hand-written for this plugin.
FILE_EXTENSIONS: frozenset[str] = frozenset(
    {
        "apk", "asp", "aspx", "bak", "bat", "bin", "bmp", "cer", "cfg", "cgi",
        "class", "cmd", "conf", "config", "cpl", "cpp", "crt", "cs", "css", "csv",
        "cxx", "dat", "db", "der", "dex", "dll", "dmp", "doc", "docx", "drv",
        "dylib", "efi", "elf", "etl", "evtx", "exe", "gif", "go", "gz", "hh",
        "hpp", "hta", "htm", "html", "hxx", "ico", "img", "inf", "ini", "iso",
        "jar", "jpeg", "jpg", "js", "jse", "json", "jsp", "ko", "lib", "lnk",
        "log", "manifest", "mdb", "msi", "msp", "mui", "nib", "obj", "ocx", "odt",
        "out", "pdb", "pdf", "pem", "pfx", "php", "plist", "png", "ppt", "pptx",
        "pyc", "pyd", "rb", "reg", "resx", "rst", "rtf", "scr", "sqlite", "svg",
        "sys", "tar", "tgz", "tif", "tiff", "tmp", "toml", "ts", "tsv", "txt",
        "vb", "vbe", "vbs", "vhd", "vmdk", "wav", "wsf", "xaml", "xls", "xlsx",
        "xml", "xz", "yaml", "yml",
    }
)  # fmt: skip

#: Generic TLDs that get the full domain confidence: the ones RFC 1591 and
#: RFC 3172 name, plus a short hand-picked set of widely used generic TLDs.
#: Two-letter TLDs (the country-code form of RFC 1591) and IDNA TLDs need no
#: list; any other syntactically valid TLD is reported with a lower confidence.
COMMON_TLDS: frozenset[str] = frozenset(
    {
        "arpa", "com", "edu", "gov", "int", "mil", "net", "org",
        "asia", "biz", "blog", "buzz", "cloud", "club", "cyou", "digital", "icu",
        "info", "mobi", "monster", "online", "pro", "shop", "site", "space", "tech",
        "top", "vip", "website", "xyz",
    }
)  # fmt: skip

MAX_TLD_ENTRIES = 100_000


def is_plausible_tld(label: object) -> bool:
    """True when ``label`` can end a public host name.

    It must be 2-63 ASCII letters or an IDNA A-label (``xn--...``), and must
    not be a non-public name (:data:`NON_PUBLIC_TLDS`) or a file name
    extension (:data:`FILE_EXTENSIONS`). ``onion`` is accepted. Any case.
    """
    if not isinstance(label, str):
        return False
    tld = label.lower()
    if tld in SPECIAL_USE_TLDS:
        return True
    if tld in NON_PUBLIC_TLDS or tld in FILE_EXTENSIONS:
        return False
    return _TLD_SYNTAX_RE.fullmatch(tld) is not None


def is_common_tld(label: object) -> bool:
    """True for a plausible TLD with two letters, an ``xn--`` form, ``onion`` or one of :data:`COMMON_TLDS`."""
    if not is_plausible_tld(label):
        return False
    tld = label.lower()  # type: ignore[union-attr]
    return len(tld) == 2 or tld.startswith("xn--") or tld in COMMON_TLDS or tld in SPECIAL_USE_TLDS


def _normalize_tld_items(items: tuple[object, ...]) -> frozenset[str]:
    if len(items) > MAX_TLD_ENTRIES:
        raise ParseError(f"more than {MAX_TLD_ENTRIES} TLD entries")
    result = set()
    for item in items:
        if not isinstance(item, str):
            raise ParseError("TLD entries must be str")
        tld = item.strip().lstrip(".").lower()
        if tld:
            result.add(tld)
    return frozenset(result)


def normalize_tlds(tlds: Iterable[str] | None = None) -> frozenset[str] | None:
    """Return a lowercase, dot-free frozenset of TLDs.

    ``None`` stays ``None``, which means the default rules of
    :func:`is_plausible_tld` instead of a fixed set.
    """
    if tlds is None:
        return None
    if isinstance(tlds, (str, bytes, bytearray, memoryview)):
        raise ParseError("tlds must be a collection of strings, not a single string")
    if isinstance(tlds, frozenset):
        return _normalize_tld_items(tuple(tlds))
    try:
        iterator = iter(tlds)
    except TypeError:
        raise ParseError("tlds must be an iterable of strings") from None
    return _normalize_tld_items(tuple(itertools.islice(iterator, MAX_TLD_ENTRIES + 1)))


# --------------------------------------------------------------------------
# IPv4
# --------------------------------------------------------------------------


def ipv4_to_int(text: str) -> int:
    """Parse a strict dotted-quad IPv4 address (no leading zeros, ASCII digits only)."""
    if not isinstance(text, str):
        raise ParseError("IPv4 address must be a str")
    if not 7 <= len(text) <= 15:
        raise ParseError("IPv4 address has an invalid length")
    parts = text.split(".")
    if len(parts) != 4:
        raise ParseError("IPv4 address must have exactly four octets")
    value = 0
    for part in parts:
        if not 1 <= len(part) <= 3 or not part.isascii() or not part.isdigit():
            raise ParseError(f"invalid IPv4 octet {part!r}")
        if len(part) > 1 and part[0] == "0":
            raise ParseError(f"IPv4 octet {part!r} has a leading zero")
        octet = int(part)
        if octet > 255:
            raise ParseError(f"IPv4 octet {part!r} exceeds 255")
        value = (value << 8) | octet
    return value


def is_valid_ipv4(text: object) -> bool:
    """True for a syntactically valid dotted-quad IPv4 address (``0.0.0.0`` included)."""
    try:
        ipv4_to_int(text)  # type: ignore[arg-type]
    except ParseError:
        return False
    return True


_NON_PUBLIC_IPV4_SPEC = (
    ("0.0.0.0", 8, "this network"),
    ("10.0.0.0", 8, "private-use"),
    ("100.64.0.0", 10, "shared address space"),
    ("127.0.0.0", 8, "loopback"),
    ("169.254.0.0", 16, "link-local"),
    ("172.16.0.0", 12, "private-use"),
    ("192.0.0.0", 24, "IETF protocol assignments"),
    ("192.0.2.0", 24, "documentation (TEST-NET-1)"),
    ("192.168.0.0", 16, "private-use"),
    ("198.18.0.0", 15, "benchmarking"),
    ("198.51.100.0", 24, "documentation (TEST-NET-2)"),
    ("203.0.113.0", 24, "documentation (TEST-NET-3)"),
    ("224.0.0.0", 4, "multicast"),
    ("240.0.0.0", 4, "reserved / limited broadcast"),
)

#: ``(network, prefix_length, label)`` for IPv4 ranges that are not public.
NON_PUBLIC_IPV4_NETWORKS: tuple[tuple[int, int, str], ...] = tuple(
    (ipv4_to_int(network), prefix, label) for network, prefix, label in _NON_PUBLIC_IPV4_SPEC
)


def ipv4_category(value: int) -> str | None:
    """Label of the special-purpose range containing ``value``; None when public."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
        raise ParseError("IPv4 value must be an int in [0, 2**32)")
    for network, prefix, label in NON_PUBLIC_IPV4_NETWORKS:
        shift = 32 - prefix
        if value >> shift == network >> shift:
            return label
    return None


# --------------------------------------------------------------------------
# IPv6
# --------------------------------------------------------------------------

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_IPV6_MAX_TEXT = 45
_ZERO_RUN_RE = re.compile("0{2,}")


def _parse_hextet(part: str) -> int:
    if not 1 <= len(part) <= 4 or not _HEX_DIGITS.issuperset(part):
        raise ParseError(f"invalid IPv6 group {part!r}")
    return int(part, 16)


def _hextets(side: str) -> list[int]:
    """The 16-bit groups of one side of ``::`` (an empty side has none)."""
    return [_parse_hextet(piece) for piece in side.split(":")] if side else []


def ipv6_to_int(text: str) -> int:
    """Parse an IPv6 address in one of the text forms of RFC 4291 section 2.2.

    Eight groups of 1-4 hex digits; one ``::`` standing for one or more zero
    groups; the last 32 bits optionally written as a dotted IPv4 address.
    Zone identifiers (``%eth0``) and prefix lengths are not accepted.
    """
    if not isinstance(text, str):
        raise ParseError("IPv6 address must be a str")
    if not 2 <= len(text) <= _IPV6_MAX_TEXT:
        raise ParseError("IPv6 address has an invalid length")
    before, gap, after = text.partition("::")
    if "::" in after:
        raise ParseError("IPv6 address has more than one '::'")
    tail_side = after if gap else before
    embedded: list[int] = []
    last_colon = tail_side.rfind(":")
    if "." in tail_side[last_colon + 1 :]:
        quad = ipv4_to_int(tail_side[last_colon + 1 :])
        embedded = [quad >> 16, quad & 0xFFFF]
        tail_side = tail_side[:last_colon] if last_colon >= 0 else ""
        if last_colon >= 0 and not tail_side:
            raise ParseError("IPv6 address has an empty group")
        if gap:
            after = tail_side
        else:
            before = tail_side
    head = _hextets(before)
    tail = _hextets(after) + embedded if gap else []
    if not gap:
        head += embedded
        if len(head) != 8:
            raise ParseError("IPv6 address without '::' needs exactly eight groups")
        zeros = 0
    else:
        zeros = 8 - len(head) - len(tail)
        if zeros < 1:
            raise ParseError("'::' must stand for at least one zero group")
    value = 0
    for group in head + [0] * zeros + tail:
        value = (value << 16) | group
    return value


def is_valid_ipv6(text: object) -> bool:
    """True for a syntactically valid IPv6 address (full or compressed form)."""
    try:
        ipv6_to_int(text)  # type: ignore[arg-type]
    except ParseError:
        return False
    return True


def ipv6_compress(value: int) -> str:
    """RFC 5952 text form: lowercase, no leading zeros, longest zero run as ``::``.

    IPv4-mapped addresses are rendered as ``::ffff:a.b.c.d``.
    """
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 1 << 128:
        raise ParseError("IPv6 value must be an int in [0, 2**128)")
    if value >> 32 == 0xFFFF:  # IPv4-mapped (RFC 5952 section 5)
        return "::ffff:" + int_to_ipv4(value & 0xFFFFFFFF)
    words = [f"{(value >> shift) & 0xFFFF:x}" for shift in range(112, -16, -16)]
    # RFC 5952 4.2: "::" replaces the longest run of two or more zero groups,
    # the first such run when two are equally long.
    pattern = "".join("0" if word == "0" else "x" for word in words)
    runs = list(_ZERO_RUN_RE.finditer(pattern))
    if not runs:
        return ":".join(words)
    longest = max(runs, key=lambda run: len(run.group()))
    return ":".join(words[: longest.start()]) + "::" + ":".join(words[longest.end() :])


def normalize_ipv6(text: str) -> str:
    """Parse and return the RFC 5952 form of an IPv6 address."""
    return ipv6_compress(ipv6_to_int(text))


def is_public_ipv6_int(value: int) -> bool:
    """Global unicast (2000::/3) minus the documentation prefixes 2001:db8::/32 and 3fff::/20."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 1 << 128:
        raise ParseError("IPv6 value must be an int in [0, 2**128)")
    if value >> 125 != 0b001:
        return False
    if value >> 96 == 0x20010DB8:
        return False
    if value >> 108 == 0x3FFF0:
        return False
    return True


def is_public_ip(ip: object) -> bool:
    """True when ``ip`` is a valid, publicly routable IPv4 or IPv6 address.

    IPv4 excludes 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24,
    192.0.2/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24, 224/4 and
    240/4 (which contains 255.255.255.255). IPv6 must be global unicast and not
    documentation space. Invalid input returns False.
    """
    if not isinstance(ip, str):
        return False
    if ":" in ip:
        try:
            return is_public_ipv6_int(ipv6_to_int(ip))
        except ParseError:
            return False
    try:
        return ipv4_category(ipv4_to_int(ip)) is None
    except ParseError:
        return False


# --------------------------------------------------------------------------
# Host names
# --------------------------------------------------------------------------

_HOST_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


def is_valid_hostname(name: object) -> bool:
    """RFC 1123 host name syntax (ASCII labels of 1-63 chars, 253 chars total).

    One trailing dot (fully-qualified form) is accepted.
    """
    if not isinstance(name, str) or not name or len(name) > 254:
        return False
    host = name[:-1] if name.endswith(".") else name
    if not host or len(host) > 253:
        return False
    return all(_HOST_LABEL_RE.fullmatch(label) for label in host.lower().split("."))


def is_valid_domain(name: object, tlds: Iterable[str] | None = None) -> bool:
    """Host name with at least two labels whose last label can be a public TLD.

    Without ``tlds`` the last label must pass :func:`is_plausible_tld`; with
    ``tlds`` it must be one of them.
    """
    if not is_valid_hostname(name):
        return False
    labels = name.lower().rstrip(".").split(".")  # type: ignore[union-attr]
    if len(labels) < 2:
        return False
    allowed = normalize_tlds(tlds)
    if allowed is None:
        return is_plausible_tld(labels[-1])
    return labels[-1] in allowed


# --------------------------------------------------------------------------
# Base58 / Base58Check
# --------------------------------------------------------------------------

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_VALUES = MappingProxyType({char: index for index, char in enumerate(BASE58_ALPHABET)})

#: Hard caps for Base58 input (characters) and output (bytes).
MAX_BASE58_LENGTH = 512
MAX_BASE58_BYTES = 384


def sha256d(data: bytes) -> bytes:
    """SHA256(SHA256(data))."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def base58_decode(s: str) -> bytes:
    """Decode a Base58 (Bitcoin alphabet) string. Leading ``1`` characters become zero bytes."""
    if not isinstance(s, str):
        raise ParseError("base58 input must be a str")
    if len(s) > MAX_BASE58_LENGTH:
        raise ParseError(f"base58 input longer than {MAX_BASE58_LENGTH} characters")
    number = 0
    for char in s:
        digit = _BASE58_VALUES.get(char)
        if digit is None:
            raise ParseError(f"invalid base58 character {char!r}")
        number = number * 58 + digit
    leading_zeros = len(s) - len(s.lstrip("1"))
    body = number.to_bytes((number.bit_length() + 7) // 8, "big")
    return b"\x00" * leading_zeros + body


def base58_encode(data: bytes) -> str:
    """Encode bytes with the Base58 (Bitcoin) alphabet."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ParseError("base58 input must be bytes-like")
    raw = bytes(data)
    if len(raw) > MAX_BASE58_BYTES:
        raise ParseError(f"base58 input longer than {MAX_BASE58_BYTES} bytes")
    leading_zeros = len(raw) - len(raw.lstrip(b"\x00"))
    number = int.from_bytes(raw, "big")
    digits = []
    while number:
        number, remainder = divmod(number, 58)
        digits.append(BASE58_ALPHABET[remainder])
    return "1" * leading_zeros + "".join(reversed(digits))


def base58check_encode(payload: bytes) -> str:
    """Append the 4-byte SHA256d checksum and Base58-encode a non-empty payload."""
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise ParseError("payload must be bytes-like")
    raw = bytes(payload)
    if not raw:
        raise ParseError("base58check payload must contain at least a version byte")
    return base58_encode(raw + sha256d(raw)[:4])


def base58check_decode(s: str) -> bytes:
    """Decode Base58Check and return the payload (checksum verified and removed)."""
    raw = base58_decode(s)
    if len(raw) < 5:
        raise ParseError("base58check data too short")
    payload, checksum = raw[:-4], raw[-4:]
    if sha256d(payload)[:4] != checksum:
        raise ParseError("base58check checksum mismatch")
    return payload


def base58check_valid(addr: object) -> bool:
    """True when ``addr`` decodes and ``SHA256(SHA256(payload))[:4]`` equals its checksum."""
    try:
        base58check_decode(addr)  # type: ignore[arg-type]
    except ParseError:
        return False
    return True


# --------------------------------------------------------------------------
# Bech32 / Bech32m (BIP 173 / BIP 350)
# --------------------------------------------------------------------------
#
# The checksum is a BCH code over GF(32). The values of the expanded
# human-readable part and of the data part are the coefficients of a
# polynomial with an extra leading coefficient 1, and the checksum is that
# polynomial modulo the degree-6 generator
#
#     g(x) = x^6 + 29 x^5 + 22 x^4 + 20 x^3 + 21 x^2 + 29 x + 18
#
# where each 5-bit value is an element of GF(32) = GF(2)[a] / (a^5 + a^3 + 1).
# A valid string leaves the remainder 1 (Bech32) or 0x2bc830a3 (Bech32m),
# both read as six 5-bit coefficients.

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_VALUES = MappingProxyType({char: index for index, char in enumerate(BECH32_CHARSET)})
MAX_BECH32_LENGTH = 90
_CHECKSUM_LENGTH = 6
_GF32_REDUCTION = 0b101001  # a^5 + a^3 + 1
#: g(x) without its x^6 term, highest power first.
_GENERATOR_LOW = (29, 22, 20, 21, 29, 18)
#: The remainder a valid string leaves, as coefficients (highest power first).
_RESIDUES = MappingProxyType({"bech32": (0, 0, 0, 0, 0, 1), "bech32m": (21, 28, 16, 12, 5, 3)})


def _gf32_multiply(a: int, b: int) -> int:
    """Product of two GF(32) elements: carry-less, then reduced by a^5 + a^3 + 1."""
    product = 0
    for bit in range(5):
        if b >> bit & 1:
            product ^= a << bit
    for bit in (8, 7, 6, 5):
        if product >> bit & 1:
            product ^= _GF32_REDUCTION << (bit - 5)
    return product


#: ``_SCALED_GENERATOR[k]``: the coefficients of ``k * (g(x) - x^6)``.
_SCALED_GENERATOR = tuple(tuple(_gf32_multiply(k, c) for c in _GENERATOR_LOW) for k in range(32))


def _bech32_remainder(values: Iterable[int]) -> tuple[int, ...]:
    """Coefficients (highest power first) of ``x^n + v1 x^(n-1) + ... + vn`` modulo g(x)."""
    remainder = [0, 0, 0, 0, 0, 1]
    for value in values:
        lead = remainder[0]
        remainder = remainder[1:] + [value]
        if lead:
            remainder = [mine ^ scaled for mine, scaled in zip(remainder, _SCALED_GENERATOR[lead])]
    return tuple(remainder)


def _hrp_values(hrp: str) -> list[int]:
    """The human-readable part as the checksum reads it: each character's high bits, 0, then the low bits."""
    codes = list(hrp.encode("ascii"))
    return [code // 32 for code in codes] + [0] + [code % 32 for code in codes]


def _printable_ascii(text: str) -> bool:
    return all(33 <= ord(char) <= 126 for char in text)


def bech32_decode(bech: str) -> tuple[str, list[int], str]:
    """Decode and checksum-verify a Bech32/Bech32m string.

    Returns ``(hrp, data_without_checksum, "bech32" | "bech32m")``.
    """
    if not isinstance(bech, str):
        raise ParseError("bech32 input must be a str")
    if len(bech) > MAX_BECH32_LENGTH:
        raise ParseError(f"bech32 input longer than {MAX_BECH32_LENGTH} characters")
    if not _printable_ascii(bech):
        raise ParseError("bech32 input contains invalid characters")
    lowered = bech.lower()
    if bech != lowered and bech != bech.upper():
        raise ParseError("bech32 input mixes upper and lower case")
    hrp, separator, data_part = lowered.rpartition("1")
    if not separator or not hrp or len(data_part) < _CHECKSUM_LENGTH:
        raise ParseError("bech32 separator missing or data part too short")
    data = []
    for char in data_part:
        value = _BECH32_VALUES.get(char)
        if value is None:
            raise ParseError(f"invalid bech32 character {char!r}")
        data.append(value)
    remainder = _bech32_remainder(_hrp_values(hrp) + data)
    for spec, residue in _RESIDUES.items():
        if remainder == residue:
            return hrp, data[:-_CHECKSUM_LENGTH], spec
    raise ParseError("bech32 checksum mismatch")


def bech32_encode(hrp: str, data: list[int], spec: str = "bech32") -> str:
    """Encode 5-bit groups with a Bech32 (``spec="bech32"``) or Bech32m checksum."""
    if not isinstance(hrp, str) or not hrp or not _printable_ascii(hrp):
        raise ParseError("invalid human-readable part")
    if spec not in _RESIDUES:
        raise ParseError("spec must be 'bech32' or 'bech32m'")
    if not isinstance(data, (list, tuple)) or any(
        isinstance(v, bool) or not isinstance(v, int) or not 0 <= v < 32 for v in data
    ):
        raise ParseError("data must be a sequence of 5-bit integers")
    hrp = hrp.lower()
    if len(hrp) + 1 + len(data) + _CHECKSUM_LENGTH > MAX_BECH32_LENGTH:
        raise ParseError("bech32 output would exceed 90 characters")
    # Six zero values multiply the polynomial by x^6; adding the difference
    # between the wanted residue and the remainder makes the string valid.
    remainder = _bech32_remainder(_hrp_values(hrp) + list(data) + [0] * _CHECKSUM_LENGTH)
    checksum = [have ^ want for have, want in zip(remainder, _RESIDUES[spec])]
    return hrp + "1" + "".join(BECH32_CHARSET[value] for value in [*data, *checksum])


def _five_bit_groups(data: bytes) -> list[int]:
    """Bytes as 5-bit groups, most significant bit first, zero-padded at the end."""
    bits = 8 * len(data)
    padding = -bits % 5
    number = int.from_bytes(data, "big") << padding
    count = (bits + padding) // 5
    return [number >> (5 * (count - 1 - index)) & 0x1F for index in range(count)]


def _bytes_from_groups(groups: list[int]) -> bytes:
    """5-bit groups back to bytes; BIP 173 allows at most 4 trailing padding bits, all zero."""
    number = 0
    for group in groups:
        if isinstance(group, bool) or not isinstance(group, int) or not 0 <= group < 32:
            raise ParseError("value out of range for bit conversion")
        number = number << 5 | group
    spare = 5 * len(groups) % 8
    if spare > 4 or number & ((1 << spare) - 1):
        raise ParseError("invalid padding in bech32 data")
    return (number >> spare).to_bytes(5 * len(groups) // 8, "big")


def segwit_decode(hrp: str, addr: str) -> tuple[int, bytes]:
    """Decode a SegWit address (BIP 173 for v0, BIP 350 for v1+).

    Returns ``(witness_version, witness_program)``.
    """
    if not isinstance(hrp, str):
        raise ParseError("hrp must be a str")
    got_hrp, data, spec = bech32_decode(addr)
    if got_hrp != hrp.lower():
        raise ParseError(f"unexpected human-readable part {got_hrp!r}")
    if not data:
        raise ParseError("missing witness version")
    version = data[0]
    if version > 16:
        raise ParseError("witness version above 16")
    program = _bytes_from_groups(data[1:])
    if not 2 <= len(program) <= 40:
        raise ParseError("witness program must be 2-40 bytes")
    if version == 0 and len(program) not in (20, 32):
        raise ParseError("v0 witness program must be 20 or 32 bytes")
    if spec != ("bech32" if version == 0 else "bech32m"):
        raise ParseError("wrong checksum variant for witness version")
    return version, program


def segwit_encode(hrp: str, version: int, program: bytes) -> str:
    """Encode a SegWit address (Bech32 for v0, Bech32m for v1-16)."""
    if isinstance(version, bool) or not isinstance(version, int) or not 0 <= version <= 16:
        raise ParseError("witness version must be 0-16")
    if not isinstance(program, (bytes, bytearray, memoryview)):
        raise ParseError("witness program must be bytes-like")
    raw = bytes(program)
    if not 2 <= len(raw) <= 40:
        raise ParseError("witness program must be 2-40 bytes")
    if version == 0 and len(raw) not in (20, 32):
        raise ParseError("v0 witness program must be 20 or 32 bytes")
    return bech32_encode(hrp, [version] + _five_bit_groups(raw), "bech32" if version == 0 else "bech32m")


def is_btc_address(addr: object) -> bool:
    """Mainnet Bitcoin address check.

    Legacy P2PKH (``1...``, version 0x00) and P2SH (``3...``, version 0x05)
    must pass the Base58Check SHA256d checksum; ``bc1`` SegWit addresses must
    pass the Bech32/Bech32m checksum and witness rules.
    """
    if not isinstance(addr, str):
        return False
    if addr[:3].lower() == "bc1":
        try:
            segwit_decode("bc", addr)
        except ParseError:
            return False
        return True
    if not 26 <= len(addr) <= 34 or addr[0] not in "13":
        return False
    try:
        payload = base58check_decode(addr)
    except ParseError:
        return False
    return len(payload) == 21 and payload[0] in (0x00, 0x05)
