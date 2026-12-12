"""Data model for extracted indicators of compromise."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from .errors import ParseError

__all__ = [
    "IOC",
    "IOC_TYPES",
    "MAX_FIELD_LENGTH",
    "TYPE_LABELS",
    "TYPE_ORDER",
    "dedupe_iocs",
    "normalize_types",
    "sort_iocs",
    "validate_confidence",
]

#: Every IOC type the extractors can produce, in report order.
IOC_TYPES: tuple[str, ...] = (
    "url",
    "domain",
    "ipv4",
    "ipv6",
    "email",
    "btc_address",
    "md5",
    "sha1",
    "sha256",
    "registry_key",
    "file_path",
)

TYPE_ORDER: Mapping[str, int] = MappingProxyType({name: index for index, name in enumerate(IOC_TYPES)})

TYPE_LABELS: Mapping[str, str] = MappingProxyType(
    {
        "url": "URL",
        "domain": "Domain",
        "ipv4": "IPv4 address",
        "ipv6": "IPv6 address",
        "email": "E-mail address",
        "btc_address": "Bitcoin address",
        "md5": "MD5 hash",
        "sha1": "SHA-1 hash",
        "sha256": "SHA-256 hash",
        "registry_key": "Registry key",
        "file_path": "File path",
    }
)

#: Hard cap for the ``value`` and ``raw`` fields of a single IOC.
MAX_FIELD_LENGTH = 65536

_FIELDS = ("type", "value", "offset", "confidence", "raw")


def validate_confidence(value: object) -> float:
    """Return ``value`` as a float in [0.0, 1.0] or raise :class:`ParseError`."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ParseError("confidence must be a number")
    try:
        result = float(value)
    except OverflowError:  # an int beyond the float range
        raise ParseError("confidence must be between 0.0 and 1.0") from None
    if not math.isfinite(result) or not 0.0 <= result <= 1.0:
        raise ParseError("confidence must be between 0.0 and 1.0")
    return result


def normalize_types(types: Iterable[str] | None) -> frozenset[str]:
    """Validate a collection of IOC type names. ``None`` means all types."""
    if types is None:
        return frozenset(IOC_TYPES)
    if isinstance(types, (str, bytes, bytearray, memoryview)):
        raise ParseError("types must be a collection of type names, not a single string")
    try:
        items = list(types)
    except TypeError:
        raise ParseError("types must be an iterable of type names") from None
    if len(items) > 4 * len(IOC_TYPES):
        raise ParseError("too many entries in types")
    result = set()
    for item in items:
        if not isinstance(item, str) or item not in TYPE_ORDER:
            raise ParseError(f"unknown IOC type {item!r}")
        result.add(item)
    return frozenset(result)


def _check_text_field(name: str, value: object, *, allow_empty: bool) -> str:
    if not isinstance(value, str):
        raise ParseError(f"IOC.{name} must be a str")
    if not value and not allow_empty:
        raise ParseError(f"IOC.{name} must not be empty")
    if len(value) > MAX_FIELD_LENGTH:
        raise ParseError(f"IOC.{name} exceeds {MAX_FIELD_LENGTH} characters")
    return value


@dataclass(frozen=True)
class IOC:
    """One extracted indicator.

    ``offset`` is a character index into the scanned text for the extractor
    functions, and an absolute address once results pass through
    :func:`ioc_harvester.core.harvest.harvest`. ``raw`` is the exact matched
    text; ``value`` is the normalized form (lowercased host names and hashes,
    canonical registry hive names, compressed IPv6, ...).
    """

    type: str
    value: str
    offset: int
    confidence: float
    raw: str

    def __post_init__(self) -> None:
        if not isinstance(self.type, str) or self.type not in TYPE_ORDER:
            raise ParseError(f"unknown IOC type {self.type!r}")
        _check_text_field("value", self.value, allow_empty=False)
        _check_text_field("raw", self.raw, allow_empty=True)
        if isinstance(self.offset, bool) or not isinstance(self.offset, int):
            raise ParseError("IOC.offset must be an int")
        if self.offset < 0:
            raise ParseError("IOC.offset must not be negative")
        object.__setattr__(self, "confidence", validate_confidence(self.confidence))

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable dict with the five IOC fields."""
        return {
            "type": self.type,
            "value": self.value,
            "offset": self.offset,
            "confidence": self.confidence,
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> IOC:
        """Build an IOC from a mapping produced by :meth:`to_dict`."""
        if not isinstance(data, Mapping):
            raise ParseError("IOC data must be a mapping")
        missing = [name for name in _FIELDS if name not in data]
        if missing:
            raise ParseError(f"IOC data is missing fields: {', '.join(missing)}")
        return cls(
            type=data["type"],  # type: ignore[arg-type]
            value=data["value"],  # type: ignore[arg-type]
            offset=data["offset"],  # type: ignore[arg-type]
            confidence=data["confidence"],  # type: ignore[arg-type]
            raw=data["raw"],  # type: ignore[arg-type]
        )


def sort_iocs(iocs: Iterable[IOC]) -> list[IOC]:
    """Sort by offset, then report type order, then value."""
    return sorted(iocs, key=lambda ioc: (ioc.offset, TYPE_ORDER[ioc.type], ioc.value))


def dedupe_iocs(iocs: Iterable[IOC]) -> list[IOC]:
    """Keep the first occurrence of every ``(type, value)`` pair, preserving order."""
    seen: set[tuple[str, str]] = set()
    result: list[IOC] = []
    for ioc in iocs:
        key = (ioc.type, ioc.value)
        if key not in seen:
            seen.add(key)
            result.append(ioc)
    return result
