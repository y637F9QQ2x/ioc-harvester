"""Render integers (for example code constants) as IPv4 addresses and ports."""

from __future__ import annotations

from .errors import ParseError

__all__ = [
    "IPV4_MAX",
    "bswap32",
    "describe_ipv4_bytes",
    "describe_ipv4_value",
    "htonl",
    "htons",
    "int_to_ipv4",
    "is_plausible_ip",
    "ntohl",
    "ntohs",
]

IPV4_MAX = 0xFFFFFFFF


def _require_uint(value: object, bits: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError(f"expected an int, got {type(value).__name__}")
    if value < 0 or value >> bits:
        raise ParseError(f"value {value:#x} does not fit in {bits} unsigned bits")
    return value


def bswap32(val: int) -> int:
    """Reverse the byte order of a 32-bit value."""
    value = _require_uint(val, 32)
    return int.from_bytes(value.to_bytes(4, "little"), "big")


def int_to_ipv4(val: int, *, little_endian: bool = False) -> str:
    """Render a 32-bit integer as a dotted quad.

    By default the most significant byte is the first octet (network byte
    order): ``0x7F000001`` renders as ``127.0.0.1``. With
    ``little_endian=True`` the value is byte-swapped first, which matches a
    network-order address loaded into a register on a little-endian CPU
    (``0x0100007F`` renders as ``127.0.0.1``).
    """
    value = _require_uint(val, 32)
    if little_endian:
        value = bswap32(value)
    return f"{(value >> 24) & 0xFF}.{(value >> 16) & 0xFF}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def is_plausible_ip(val: int) -> bool:
    """Heuristic: not 0, not 255.255.255.255 and first octet in 1..223.

    Values that are not 32-bit unsigned integers return False.
    """
    if isinstance(val, bool) or not isinstance(val, int) or not 0 <= val <= IPV4_MAX:
        return False
    if val == 0 or val == IPV4_MAX:
        return False
    return 1 <= (val >> 24) <= 223


def htons(val: int) -> int:
    """Byte-swap a 16-bit value: ``((val >> 8) | (val << 8)) & 0xFFFF``.

    ``htons(0x5000) == 80``. Values outside 0..0xFFFF raise ParseError.
    """
    value = _require_uint(val, 16)
    return ((value >> 8) | (value << 8)) & 0xFFFF


def ntohs(val: int) -> int:
    """Inverse of :func:`htons` (the same byte swap)."""
    return htons(val)


def htonl(val: int) -> int:
    """32-bit byte swap, i.e. ``htonl`` on a little-endian host."""
    return bswap32(val)


def ntohl(val: int) -> int:
    """Inverse of :func:`htonl` (the same byte swap)."""
    return bswap32(val)


def _plausible_suffix(value: int) -> str:
    return "" if is_plausible_ip(value) else "  (implausible host address)"


def describe_ipv4_value(val: int) -> list[str]:
    """Human-readable interpretations of a 32-bit constant as IPv4/port."""
    value = _require_uint(val, 32)
    lines = [
        f"Value: {value:#010x} ({value})",
        f"IPv4, value in network byte order:    {int_to_ipv4(value)}{_plausible_suffix(value)}",
        f"IPv4, value in little-endian (bswap): {int_to_ipv4(value, little_endian=True)}"
        f"{_plausible_suffix(bswap32(value))}",
    ]
    if value <= 0xFFFF:
        lines.append(f"As 16-bit port: {value} (after htons: {htons(value)})")
    return lines


def describe_ipv4_bytes(data: bytes, address: int | None = None) -> list[str]:
    """Interpret 4 bytes from memory as an in-memory IPv4 address and 2 as a port.

    A ``struct in_addr`` / ``sin_port`` is stored in network byte order, so the
    first byte is the first octet and the port is big-endian.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ParseError("data must be bytes-like")
    raw = bytes(data)
    if len(raw) < 4:
        raise ParseError(f"need 4 bytes, got {len(raw)}")
    raw = raw[:4]
    big = int.from_bytes(raw, "big")
    lines = []
    if address is not None:
        start = _require_uint(address, 64)
        lines.append(f"Bytes at {start:#x}: {raw.hex(' ')}")
    else:
        lines.append(f"Bytes: {raw.hex(' ')}")
    lines.append(f"IPv4 stored in network byte order: {int_to_ipv4(big)}{_plausible_suffix(big)}")
    lines.append(
        f"IPv4 if the dword was stored little-endian: {int_to_ipv4(big, little_endian=True)}"
        f"{_plausible_suffix(bswap32(big))}"
    )
    lines.append(f"First two bytes as a network-order port: {int.from_bytes(raw[:2], 'big')}")
    return lines
