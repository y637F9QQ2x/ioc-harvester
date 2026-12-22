"""Harvest IOCs from many decoded strings and map them to absolute addresses."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .decoding import FIXED_WIDTH, SUPPORTED_ENCODINGS, char_to_byte_offset, decode_bytes, join_surrogates
from .errors import HarvestCancelled, ParseError
from .extractors import MAX_RESULTS, MAX_TEXT_LENGTH, extract_all
from .models import IOC, IOC_TYPES, normalize_types, sort_iocs, validate_confidence

__all__ = [
    "HarvestOptions",
    "HarvestResult",
    "StringBlob",
    "blob_from_bytes",
    "harvest",
]

_MAX_ADDRESS = (1 << 64) - 1


@dataclass(frozen=True)
class StringBlob:
    """Decoded text located at ``address``; ``encoding`` maps characters back to bytes."""

    address: int
    text: str
    encoding: str = "latin-1"

    def __post_init__(self) -> None:
        if isinstance(self.address, bool) or not isinstance(self.address, int):
            raise ParseError("StringBlob.address must be an int")
        if not 0 <= self.address <= _MAX_ADDRESS:
            raise ParseError("StringBlob.address must fit in 64 unsigned bits")
        if not isinstance(self.text, str):
            raise ParseError("StringBlob.text must be a str")
        if len(self.text) > MAX_TEXT_LENGTH:
            raise ParseError(f"StringBlob.text longer than {MAX_TEXT_LENGTH} characters")
        if self.encoding not in SUPPORTED_ENCODINGS:
            raise ParseError(f"unsupported encoding {self.encoding!r}")


def blob_from_bytes(address: int, data: bytes, encoding: str, *, ascii_only: bool = False) -> StringBlob:
    """Decode ``data`` (see :func:`decoding.decode_bytes`) into a :class:`StringBlob`."""
    return StringBlob(address, decode_bytes(data, encoding, ascii_only=ascii_only), encoding)


@dataclass(frozen=True)
class HarvestOptions:
    """What to extract and how to filter it."""

    types: frozenset[str] = frozenset(IOC_TYPES)
    min_confidence: float = 0.0
    public_only: bool = False
    dedupe: bool = True
    max_results: int = MAX_RESULTS

    def __post_init__(self) -> None:
        object.__setattr__(self, "types", normalize_types(self.types))
        object.__setattr__(self, "min_confidence", validate_confidence(self.min_confidence))
        if not isinstance(self.public_only, bool) or not isinstance(self.dedupe, bool):
            raise ParseError("public_only and dedupe must be bools")
        if (
            isinstance(self.max_results, bool)
            or not isinstance(self.max_results, int)
            or not 1 <= self.max_results <= MAX_RESULTS
        ):
            raise ParseError(f"max_results must be an int between 1 and {MAX_RESULTS}")


@dataclass
class HarvestResult:
    """IOCs sorted by address, plus how the run ended.

    ``oversize_skipped`` counts the candidates the extractors dropped whole
    because they exceeded a length cap (see :func:`extractors.extract_all`'s
    ``on_oversize``). ``blobs_cut`` is set by callers that cut or could only
    partly read their inputs before building the blobs (the Binary Ninja
    adapter counts strings over its size cap or read short); :func:`harvest`
    leaves it at 0.
    """

    iocs: list[IOC] = field(default_factory=list)
    blobs_scanned: int = 0
    truncated: bool = False
    cancelled: bool = False
    oversize_skipped: int = 0
    blobs_cut: int = 0


class _ByteOffsets:
    """:func:`char_to_byte_offset` for one text, linear in total for ascending indices.

    UTF-8 is variable-width, so mapping every index from the start of the text
    would cost O(len(text)) per IOC. Byte lengths add up character by
    character, so only the text since the previous index has to be measured.
    Fixed-width encodings and ASCII-only UTF-8 text (one byte per character;
    ``surrogateescape`` characters are not ASCII) map by multiplication.
    """

    def __init__(self, text: str, encoding: str) -> None:
        self._text = text
        self._encoding = encoding
        width = FIXED_WIDTH.get(encoding)
        self._width = width if width is not None else (1 if text.isascii() else None)
        self._index = 0
        self._offset = 0

    def __call__(self, index: int) -> int:
        if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index <= len(self._text):
            raise ParseError("index out of range")
        if self._width is not None:
            return index * self._width
        if index < self._index:
            self._index = self._offset = 0  # out of order: measure from the start again
        piece = self._text[self._index : index]
        self._offset += char_to_byte_offset(piece, len(piece), self._encoding)
        self._index = index
        return self._offset


def _first_sightings() -> Callable[[IOC], bool]:
    """Per-blob ``accept`` filter for deduplication.

    An IOC passes when its ``(type, value)`` is new or more confident than every
    earlier sighting, so repeats cannot use up the extraction limit and hide
    later, different IOCs. Dropped repeats sit at higher offsets with no higher
    confidence, so the merge in :func:`harvest` gives the same result without them.
    """
    best: dict[tuple[str, str], float] = {}

    def accept(ioc: IOC) -> bool:
        key = (ioc.type, ioc.value)
        previous = best.get(key)
        if previous is not None and ioc.confidence <= previous:
            return False
        best[key] = ioc.confidence
        return True

    return accept


def harvest(
    blobs: Iterable[StringBlob],
    options: HarvestOptions | None = None,
    *,
    should_cancel: Callable[[], bool] | None = None,
    progress: Callable[[int], None] | None = None,
    check_every: int = 64,
) -> HarvestResult:
    """Extract IOCs from every blob and convert offsets to absolute byte addresses.

    With ``options.dedupe`` one result is kept per ``(type, value)``: the
    lowest address (with its ``raw`` text) and the highest confidence seen.
    Without it, only exact ``(type, value, address)`` repeats are merged.
    ``truncated`` is set when ``options.max_results`` distinct IOCs were found
    and another one turned up, or when one blob alone reached the extractor
    cap (:data:`extractors.MAX_RESULTS`), so the list may be incomplete.
    ``oversize_skipped`` counts candidates dropped for exceeding a length cap.
    ``should_cancel`` and ``progress`` are polled every ``check_every`` blobs;
    ``should_cancel`` is also polled inside long blobs (about every 256 Ki
    characters), so one large blob can be cancelled too.
    """
    opts = HarvestOptions() if options is None else options
    if not isinstance(opts, HarvestOptions):
        raise ParseError("options must be HarvestOptions")
    if isinstance(check_every, bool) or not isinstance(check_every, int) or check_every < 1:
        raise ParseError("check_every must be a positive int")
    try:
        iterator = iter(blobs)
    except TypeError:
        raise ParseError("blobs must be an iterable of StringBlob") from None
    found: dict[tuple[object, ...], IOC] = {}
    result = HarvestResult()

    def count_oversize(_kind: str) -> None:
        result.oversize_skipped += 1
    for blob in iterator:
        if should_cancel is not None and result.blobs_scanned % check_every == 0 and should_cancel():
            result.cancelled = True
            break
        if not isinstance(blob, StringBlob):
            raise ParseError(f"expected StringBlob, got {type(blob).__name__}")
        # Always extract up to the hard cap: options.max_results limits *distinct*
        # results, which only the merge below can count.
        try:
            iocs = extract_all(
                blob.text,
                types=opts.types,
                public_only=opts.public_only,
                min_confidence=opts.min_confidence,
                limit=MAX_RESULTS,
                accept=_first_sightings() if opts.dedupe else None,
                should_cancel=should_cancel,
                on_oversize=count_oversize,
            )
        except HarvestCancelled:
            result.cancelled = True
            break
        result.blobs_scanned += 1
        if len(iocs) >= MAX_RESULTS:
            result.truncated = True  # the scan of this blob stopped at the cap
        to_bytes = _ByteOffsets(blob.text, blob.encoding)
        utf16 = blob.encoding.startswith("utf-16")
        full = False
        for ioc in iocs:
            value, raw = ioc.value, ioc.raw
            if utf16:
                value, raw = join_surrogates(value), join_surrogates(raw)
            address = blob.address + to_bytes(ioc.offset)
            key: tuple[object, ...] = (ioc.type, value) if opts.dedupe else (ioc.type, value, address)
            current = found.get(key)
            if current is not None:
                confidence = max(current.confidence, ioc.confidence)
                if address < current.offset:
                    found[key] = IOC(ioc.type, value, address, confidence, raw)
                elif confidence != current.confidence:
                    found[key] = IOC(current.type, current.value, current.offset, confidence, current.raw)
                continue
            if len(found) >= opts.max_results:
                full = True
                break
            found[key] = IOC(ioc.type, value, address, ioc.confidence, raw)
        if full:
            result.truncated = True
            break
        if progress is not None and result.blobs_scanned % check_every == 0:
            progress(result.blobs_scanned)
    if progress is not None:
        progress(result.blobs_scanned)
    result.iocs = sort_iocs(found.values())
    return result
