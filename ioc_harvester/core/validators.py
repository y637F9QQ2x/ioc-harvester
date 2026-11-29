"""Validation helpers: IP addresses, host names, TLDs and Bitcoin address encodings.

All parsers are bounds-checked and raise only :class:`ParseError`; the ``is_*``
predicates never raise and return False for malformed or non-string input.
"""

from __future__ import annotations

import functools
import hashlib
import itertools
import re
from collections.abc import Iterable

from .errors import ParseError
from .ip_render import int_to_ipv4
from .tld_data import IANA_TLD_LIST_VERSION, IANA_TLDS

__all__ = [
    "BASE58_ALPHABET",
    "BECH32_CHARSET",
    "IANA_TLD_LIST_VERSION",
    "MAX_BASE58_LENGTH",
    "NON_PUBLIC_IPV4_NETWORKS",
    "SPECIAL_USE_TLDS",
    "TLD_SET",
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
# TLDs
# --------------------------------------------------------------------------

#: Special-use names outside the IANA root zone that routinely appear in
#: malware samples (RFC 7686 Tor onion services).
SPECIAL_USE_TLDS: frozenset[str] = frozenset({"onion"})

#: Bundled TLD set: the IANA root zone list plus :data:`SPECIAL_USE_TLDS`.
TLD_SET: frozenset[str] = IANA_TLDS | SPECIAL_USE_TLDS

MAX_TLD_ENTRIES = 100_000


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


@functools.lru_cache(maxsize=32)
def _normalize_frozen_tlds(tlds: frozenset[object]) -> frozenset[str]:
    return _normalize_tld_items(tuple(tlds))


def normalize_tlds(tlds: Iterable[str] | None = None) -> frozenset[str]:
    """Return a lowercase, dot-free frozenset of TLDs. ``None`` means :data:`TLD_SET`."""
    if tlds is None or tlds is TLD_SET:
        return TLD_SET
    if isinstance(tlds, (str, bytes, bytearray, memoryview)):
        raise ParseError("tlds must be a collection of strings, not a single string")
    if isinstance(tlds, frozenset):
        return _normalize_frozen_tlds(tlds)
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


def _parse_hextet(part: str) -> int:
    if not 1 <= len(part) <= 4 or not _HEX_DIGITS.issuperset(part):
        raise ParseError(f"invalid IPv6 group {part!r}")
    return int(part, 16)


def ipv6_to_int(text: str) -> int:
    """Parse a full or compressed IPv6 address (optionally with a dotted IPv4 tail).

    Zone identifiers (``%eth0``) and prefix lengths are not accepted.
    """
    if not isinstance(text, str):
        raise ParseError("IPv6 address must be a str")
    if not 2 <= len(text) <= _IPV6_MAX_TEXT:
        raise ParseError("IPv6 address has an invalid length")
    parts = text.split(":")
    if len(parts) < 3:
        raise ParseError("IPv6 address needs at least two colons")
    if "." in parts[-1]:
        tail = ipv4_to_int(parts.pop())
        parts.append(f"{(tail >> 16) & 0xFFFF:x}")
        parts.append(f"{tail & 0xFFFF:x}")
    if len(parts) > 9:
        raise ParseError("IPv6 address has too many groups")
    skip_index = None
    for index in range(1, len(parts) - 1):
        if not parts[index]:
            if skip_index is not None:
                raise ParseError("IPv6 address has more than one '::'")
            skip_index = index
    if skip_index is not None:
        parts_hi = skip_index
        parts_lo = len(parts) - skip_index - 1
        if not parts[0]:
            parts_hi -= 1
            if parts_hi:
                raise ParseError("leading ':' is only allowed as part of '::'")
        if not parts[-1]:
            parts_lo -= 1
            if parts_lo:
                raise ParseError("trailing ':' is only allowed as part of '::'")
        parts_skipped = 8 - (parts_hi + parts_lo)
        if parts_skipped < 1:
            raise ParseError("IPv6 address has too many groups for '::'")
    else:
        if len(parts) != 8:
            raise ParseError("IPv6 address without '::' needs exactly eight groups")
        parts_hi, parts_lo, parts_skipped = 8, 0, 0
    value = 0
    for index in range(parts_hi):
        value = (value << 16) | _parse_hextet(parts[index])
    value <<= 16 * parts_skipped
    for index in range(len(parts) - parts_lo, len(parts)):
        value = (value << 16) | _parse_hextet(parts[index])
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
    if value >> 32 == 0xFFFF:
        return "::ffff:" + int_to_ipv4(value & 0xFFFFFFFF)
    groups = [(value >> (112 - 16 * index)) & 0xFFFF for index in range(8)]
    best_start, best_len = -1, 0
    run_start, run_len = -1, 0
    for index, group in enumerate(groups):
        if group == 0:
            if run_len == 0:
                run_start = index
            run_len += 1
            if run_len > best_len:
                best_start, best_len = run_start, run_len
        else:
            run_len = 0
    hextets = [f"{group:x}" for group in groups]
    if best_len >= 2:
        head = ":".join(hextets[:best_start])
        tail = ":".join(hextets[best_start + best_len :])
        return f"{head}::{tail}"
    return ":".join(hextets)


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
    """Host name with at least two labels whose last label is a known TLD."""
    if not is_valid_hostname(name):
        return False
    labels = name.lower().rstrip(".").split(".")  # type: ignore[union-attr]
    if len(labels) < 2:
        return False
    return labels[-1] in normalize_tlds(tlds)


# --------------------------------------------------------------------------
# Base58 / Base58Check
# --------------------------------------------------------------------------

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_VALUES = {char: index for index, char in enumerate(BASE58_ALPHABET)}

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

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_VALUES = {char: index for index, char in enumerate(BECH32_CHARSET)}
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3
_BECH32_GENERATORS = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
MAX_BECH32_LENGTH = 90


def _bech32_polymod(values: Iterable[int]) -> int:
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for index, generator in enumerate(_BECH32_GENERATORS):
            if (top >> index) & 1:
                checksum ^= generator
    return checksum


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]


def bech32_decode(bech: str) -> tuple[str, list[int], str]:
    """Decode and checksum-verify a Bech32/Bech32m string.

    Returns ``(hrp, data_without_checksum, "bech32" | "bech32m")``.
    """
    if not isinstance(bech, str):
        raise ParseError("bech32 input must be a str")
    if len(bech) > MAX_BECH32_LENGTH:
        raise ParseError(f"bech32 input longer than {MAX_BECH32_LENGTH} characters")
    if any(ord(char) < 33 or ord(char) > 126 for char in bech):
        raise ParseError("bech32 input contains invalid characters")
    if bech.lower() != bech and bech.upper() != bech:
        raise ParseError("bech32 input mixes upper and lower case")
    bech = bech.lower()
    separator = bech.rfind("1")
    if separator < 1 or separator + 7 > len(bech):
        raise ParseError("bech32 separator missing or data part too short")
    hrp = bech[:separator]
    data = []
    for char in bech[separator + 1 :]:
        value = _BECH32_VALUES.get(char)
        if value is None:
            raise ParseError(f"invalid bech32 character {char!r}")
        data.append(value)
    constant = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    if constant == _BECH32_CONST:
        spec = "bech32"
    elif constant == _BECH32M_CONST:
        spec = "bech32m"
    else:
        raise ParseError("bech32 checksum mismatch")
    return hrp, data[:-6], spec


def bech32_encode(hrp: str, data: list[int], spec: str = "bech32") -> str:
    """Encode 5-bit groups with a Bech32 (``spec="bech32"``) or Bech32m checksum."""
    if not isinstance(hrp, str) or not hrp or any(ord(c) < 33 or ord(c) > 126 for c in hrp):
        raise ParseError("invalid human-readable part")
    if spec not in ("bech32", "bech32m"):
        raise ParseError("spec must be 'bech32' or 'bech32m'")
    hrp = hrp.lower()
    if not isinstance(data, (list, tuple)) or any(
        isinstance(v, bool) or not isinstance(v, int) or not 0 <= v < 32 for v in data
    ):
        raise ParseError("data must be a sequence of 5-bit integers")
    if len(hrp) + 1 + len(data) + 6 > MAX_BECH32_LENGTH:
        raise ParseError("bech32 output would exceed 90 characters")
    constant = _BECH32_CONST if spec == "bech32" else _BECH32M_CONST
    values = _bech32_hrp_expand(hrp) + list(data)
    polymod = _bech32_polymod(values + [0] * 6) ^ constant
    checksum = [(polymod >> 5 * (5 - index)) & 31 for index in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in list(data) + checksum)


def _convert_bits(data: Iterable[int], from_bits: int, to_bits: int, pad: bool) -> list[int]:
    accumulator = 0
    bits = 0
    result = []
    max_value = (1 << to_bits) - 1
    max_accumulator = (1 << (from_bits + to_bits - 1)) - 1
    for value in data:
        if value < 0 or value >> from_bits:
            raise ParseError("value out of range for bit conversion")
        accumulator = ((accumulator << from_bits) | value) & max_accumulator
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            result.append((accumulator >> bits) & max_value)
    if pad:
        if bits:
            result.append((accumulator << (to_bits - bits)) & max_value)
    elif bits >= from_bits or ((accumulator << (to_bits - bits)) & max_value):
        raise ParseError("invalid padding in bech32 data")
    return result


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
    program = _convert_bits(data[1:], 5, 8, False)
    if not 2 <= len(program) <= 40:
        raise ParseError("witness program must be 2-40 bytes")
    if version > 16:
        raise ParseError("witness version above 16")
    if version == 0 and len(program) not in (20, 32):
        raise ParseError("v0 witness program must be 20 or 32 bytes")
    if (version == 0) != (spec == "bech32"):
        raise ParseError("wrong checksum variant for witness version")
    return version, bytes(program)


def segwit_encode(hrp: str, version: int, program: bytes) -> str:
    """Encode a SegWit address and verify it decodes back."""
    if isinstance(version, bool) or not isinstance(version, int) or not 0 <= version <= 16:
        raise ParseError("witness version must be 0-16")
    if not isinstance(program, (bytes, bytearray, memoryview)):
        raise ParseError("witness program must be bytes-like")
    spec = "bech32" if version == 0 else "bech32m"
    address = bech32_encode(hrp, [version] + _convert_bits(bytes(program), 8, 5, True), spec)
    segwit_decode(hrp, address)
    return address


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
