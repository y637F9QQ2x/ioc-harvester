"""Binary Ninja adapter: turns BinaryView data into core models and runs the core."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator

import binaryninja as bn

from .core import config
from .core.decoding import guess_utf16_encoding, guess_utf32_encoding
from .core.errors import ParseError
from .core.harvest import HarvestOptions, HarvestResult, StringBlob, blob_from_bytes, harvest
from .core.ip_render import describe_ipv4_bytes

__all__ = [
    "MAX_RANGE_BYTES",
    "MAX_STRING_BYTES",
    "blob_from_string_reference",
    "describe_address",
    "harvest_range",
    "harvest_view",
    "range_blobs",
    "read_settings",
    "string_blobs",
    "string_encoding",
    "view_name",
]

#: Longest single string read from the view (longer strings are cut).
MAX_STRING_BYTES = 1 << 20
#: Largest selection scanned by :func:`harvest_range`.
MAX_RANGE_BYTES = 16 << 20


def string_encoding(string_type: object, raw: bytes, *, big_endian: bool = False) -> str:
    """Map a Binary Ninja ``StringType`` (plus the raw bytes, for byte order) to a core encoding.

    The byte order of UTF-16 and UTF-32 strings is guessed from the bytes;
    when they do not decide it (for example no zero bytes at all), the view's
    byte order is used: ``big_endian=True`` for a big-endian view.
    """
    kinds = bn.StringType
    if string_type == kinds.Utf16String:
        return guess_utf16_encoding(raw, "utf-16-be" if big_endian else "utf-16-le")
    if string_type == kinds.Utf32String:
        return guess_utf32_encoding(raw, "utf-32-be" if big_endian else "utf-32-le")
    if string_type == kinds.Utf8String:
        return "utf-8"
    return "latin-1"


def _is_big_endian(bv: object) -> bool:
    """True when the view reports big-endian byte order; any failure means little-endian."""
    try:
        return bool(bv.endianness == bn.Endianness.BigEndian)  # type: ignore[attr-defined]
    except Exception:  # a view without endianness, or a host failure
        return False


def _read_string_reference(
    bv: object, ref: object, big_endian: bool | None = None
) -> tuple[StringBlob | None, bool]:
    """``(blob, cut)``: ``cut`` is True when fewer bytes than the string's length were scanned."""
    if big_endian is None:
        big_endian = _is_big_endian(bv)
    start = int(ref.start)  # type: ignore[attr-defined]
    length = int(ref.length)  # type: ignore[attr-defined]
    if start < 0 or length <= 0:
        return None, False
    wanted = min(length, MAX_STRING_BYTES)
    raw = bytes(bv.read(start, wanted))  # type: ignore[attr-defined]
    cut = length > MAX_STRING_BYTES or len(raw) < wanted
    if not raw:
        return None, cut
    encoding = string_encoding(ref.type, raw, big_endian=big_endian)  # type: ignore[attr-defined]
    return blob_from_bytes(start, raw, encoding), cut


def blob_from_string_reference(bv: object, ref: object) -> StringBlob | None:
    """Read the bytes behind a ``StringReference`` and decode them losslessly.

    At most :data:`MAX_STRING_BYTES` bytes are read; :func:`string_blobs`
    can report strings that were cut or read short.
    """
    return _read_string_reference(bv, ref)[0]


def string_blobs(
    bv: object, refs: Iterable[object] | None = None, *, on_cut: Callable[[], None] | None = None
) -> Iterator[StringBlob]:
    """Yield one :class:`StringBlob` per string Binary Ninja found in the view.

    ``on_cut`` is called once for every string that was not scanned in full:
    longer than :data:`MAX_STRING_BYTES`, or the view returned fewer bytes
    than the string's length (an empty read skips the string).
    """
    references = bv.get_strings() if refs is None else refs  # type: ignore[attr-defined]
    big_endian = _is_big_endian(bv)
    for ref in references:
        blob, cut = _read_string_reference(bv, ref, big_endian)
        if cut and on_cut is not None:
            on_cut()
        if blob is not None:
            yield blob


def range_blobs(bv: object, address: int, length: int) -> tuple[list[StringBlob], int]:
    """Raw scan of ``[address, address + length)``.

    The bytes are viewed as ASCII and as UTF-16LE at both alignments, with
    non-ASCII characters replaced by NUL. Returns ``(blobs, bytes_read)``:
    ``bytes_read`` is the number of bytes read and scanned from ``address``.
    It is less than ``length`` when the range exceeded :data:`MAX_RANGE_BYTES`
    or the view could not read all of it (for example past its end).
    """
    if length <= 0:
        return [], 0
    size = min(length, MAX_RANGE_BYTES)
    data = bytes(bv.read(address, size))  # type: ignore[attr-defined]
    blobs = [blob_from_bytes(address, data, "latin-1", ascii_only=True)]
    if len(data) >= 2:
        blobs.append(blob_from_bytes(address, data, "utf-16-le", ascii_only=True))
    if len(data) >= 3:
        blobs.append(blob_from_bytes(address + 1, data[1:], "utf-16-le", ascii_only=True))
    return blobs, len(data)


def harvest_view(
    bv: object,
    options: HarvestOptions | None = None,
    *,
    should_cancel: Callable[[], bool] | None = None,
    progress: Callable[[int, int], None] | None = None,
) -> HarvestResult:
    """Harvest IOCs from every string in the view; ``progress(done, total)``.

    The result's ``blobs_cut`` counts the strings read so far that were not
    scanned in full (see :func:`string_blobs`).
    """
    refs = list(bv.get_strings())  # type: ignore[attr-defined]
    total = len(refs)
    report = None if progress is None else (lambda done: progress(done, total))
    cut = [0]

    def count_cut() -> None:
        cut[0] += 1

    result = harvest(
        string_blobs(bv, refs, on_cut=count_cut), options, should_cancel=should_cancel, progress=report
    )
    result.blobs_cut = cut[0]
    return result


def harvest_range(
    bv: object,
    address: int,
    length: int,
    options: HarvestOptions | None = None,
    *,
    should_cancel: Callable[[], bool] | None = None,
    progress: Callable[[int, int], None] | None = None,
) -> HarvestResult:
    """Harvest IOCs from a raw byte range (see :func:`range_blobs`).

    Only the first :data:`MAX_RANGE_BYTES` bytes are scanned; the result's
    ``truncated`` flag refers to the result limit, not to the range.
    ``progress(done, total)`` counts the byte views scanned.
    """
    blobs, _bytes_read = range_blobs(bv, address, length)
    total = len(blobs)
    report = None if progress is None else (lambda done: progress(done, total))
    return harvest(blobs, options, should_cancel=should_cancel, progress=report, check_every=1)


def read_settings(
    view: object = None, settings: object = None
) -> tuple[HarvestOptions, bool, list[str]]:
    """Read the plugin settings for ``view``.

    Returns ``(options, defang_report, warnings)``. A setting that cannot be
    read falls back to its default and adds a warning.

    Binary Ninja maps the old keys (``iocHarvester.*``) to the new ones
    through each setting's ``aliases``. When only the old key is registered
    (an older copy of the plugin loaded in the same session claimed it), the
    value is read from the old key, so a saved value is never ignored.
    """
    store = bn.Settings() if settings is None else settings
    warnings: list[str] = []

    def registered(key: str, if_unknown: bool) -> bool:
        try:
            return bool(store.contains(key))  # type: ignore[attr-defined]
        except Exception:  # a store without contains(), or a host failure
            return if_unknown

    def get(getter: str, key: str, default: object) -> object:
        name = key
        if not registered(key, True) and registered(config.legacy_key(key), False):
            name = config.legacy_key(key)
        try:
            return getattr(store, getter)(name, view)
        except Exception as exc:  # any failure of the host API means "use the default"
            warnings.append(f"{key}: could not be read ({exc!r}); using the default")
            return default

    min_confidence = get("get_double", config.KEY_MIN_CONFIDENCE, config.DEFAULT_MIN_CONFIDENCE)
    types = get("get_string_list", config.KEY_TYPES, None)
    include_non_public = get("get_bool", config.KEY_INCLUDE_NON_PUBLIC, False)
    dedupe = get("get_bool", config.KEY_DEDUPE, True)
    defang_report = get("get_bool", config.KEY_DEFANG_REPORT, True)
    options, problems = config.options_from_values(
        min_confidence=min_confidence,
        types=types,
        include_non_public=include_non_public,
        dedupe=dedupe,
    )
    return options, bool(defang_report), warnings + problems


def describe_address(bv: object, address: int) -> list[str]:
    """Interpret the 4 bytes at ``address`` as an IPv4 address and port."""
    data = bytes(bv.read(address, 4))  # type: ignore[attr-defined]
    if len(data) < 4:
        raise ParseError(f"could not read 4 bytes at {address:#x}")
    return describe_ipv4_bytes(data, address)


def view_name(bv: object) -> str:
    """Base name of the file behind the view, or ``"binary"``.

    Both ``/`` and ``\\`` separate path components on every OS, so a Windows
    path in a database opened on Linux or macOS still yields its base name.
    """
    try:
        filename = bv.file.filename  # type: ignore[attr-defined]
    except AttributeError:
        filename = ""
    name = str(filename or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return name or "binary"
