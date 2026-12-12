"""Error types for the IOC Harvester core."""

from __future__ import annotations

__all__ = ["HarvestCancelled", "ParseError"]


class ParseError(ValueError):
    """Malformed input or an exceeded hard limit.

    Core parsers and validators raise only this exception type for bad input.
    They never leak ``IndexError``, ``struct.error`` or ``UnicodeError`` to
    callers. Extractors raise it only for invalid *arguments* (wrong type,
    oversized text, bad limits), never because of the text they scan.
    """


class HarvestCancelled(Exception):
    """The caller's ``should_cancel`` callback returned True during a scan.

    It is raised only in that case, never because of the input, and
    :func:`ioc_harvester.core.harvest.harvest` turns it into
    ``HarvestResult.cancelled``.
    """
