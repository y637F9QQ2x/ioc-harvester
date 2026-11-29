"""Error types for the IOC Harvester core."""

from __future__ import annotations

__all__ = ["ParseError"]


class ParseError(ValueError):
    """Malformed input or an exceeded hard limit.

    Core parsers and validators raise only this exception type for bad input.
    They never leak ``IndexError``, ``struct.error`` or ``UnicodeError`` to
    callers. Extractors raise it only for invalid *arguments* (wrong type,
    oversized text, bad limits), never because of the text they scan.
    """
