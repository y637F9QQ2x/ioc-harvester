"""Serialize IOCs as CSV, JSON, a STIX 2.1 bundle or a plain-text report."""

from __future__ import annotations

import csv
import io
import json
import re
import uuid
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from types import MappingProxyType

from .defang import defang
from .errors import ParseError
from .models import IOC, IOC_TYPES, TYPE_LABELS

__all__ = [
    "CSV_FIELDS",
    "EXPORT_FORMATS",
    "STIX_HASH_NAMES",
    "render_export",
    "stix_pattern",
    "to_csv",
    "to_json",
    "to_stix21",
    "to_text_report",
]

CSV_FIELDS: tuple[str, ...] = ("type", "value", "offset", "confidence", "raw")

#: STIX 2.1 hashing-algorithm-ov names.
STIX_HASH_NAMES: Mapping[str, str] = MappingProxyType({"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"})

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SURROGATES_RE = re.compile("[\ud800-\udfff]")
_CONTROL_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DISPLAY_CONTROL_RE = re.compile("[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_DRIVE_ONLY_RE = re.compile(r"[A-Za-z]:\Z")


def _check_iocs(iocs: Iterable[IOC]) -> list[IOC]:
    if isinstance(iocs, (str, bytes, bytearray, memoryview)) or isinstance(iocs, IOC):
        raise ParseError("expected an iterable of IOC objects")
    try:
        items = list(iocs)
    except TypeError:
        raise ParseError("expected an iterable of IOC objects") from None
    for item in items:
        if not isinstance(item, IOC):
            raise ParseError(f"expected IOC objects, got {type(item).__name__}")
    return items


def _clean(ioc: IOC) -> IOC:
    """``ioc`` with lone surrogates in ``value`` and ``raw`` replaced by U+FFFD.

    Unpaired surrogates (undecodable UTF-8 bytes, broken UTF-16) would become
    ``\\udcXX`` escapes that strict JSON and STIX parsers reject. The lengths do
    not change, so the IOC stays valid.
    """
    return IOC(
        ioc.type,
        _SURROGATES_RE.sub("�", ioc.value),
        ioc.offset,
        ioc.confidence,
        _SURROGATES_RE.sub("�", ioc.raw),
    )


# --------------------------------------------------------------------------
# CSV / JSON
# --------------------------------------------------------------------------


def _csv_cell(text: str, excel_safe: bool) -> str:
    text = _SURROGATES_RE.sub("�", text)
    text = _CONTROL_RE.sub("�", text)
    if excel_safe and text.startswith(_FORMULA_PREFIXES):
        text = "'" + text  # neutralize spreadsheet formula injection
    return text


def to_csv(iocs: Iterable[IOC], *, excel_safe: bool = True) -> str:
    """RFC 4180 CSV (CRLF line ends) with columns type,value,offset,confidence,raw.

    ``offset`` is written as hex (``0x401000``) and ``confidence`` with two
    decimals. Lone surrogates and control characters other than TAB/CR/LF
    become U+FFFD. With ``excel_safe`` (default) a cell starting with
    ``= + - @`` or TAB/CR gets a leading ``'`` so spreadsheets do not run it.
    """
    items = _check_iocs(iocs)
    if not isinstance(excel_safe, bool):
        raise ParseError("excel_safe must be a bool")
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(CSV_FIELDS)
    for ioc in items:
        writer.writerow(
            [
                ioc.type,
                _csv_cell(ioc.value, excel_safe),
                f"{ioc.offset:#x}",
                f"{ioc.confidence:.2f}",
                _csv_cell(ioc.raw, excel_safe),
            ]
        )
    return buffer.getvalue()


def to_json(iocs: Iterable[IOC], *, indent: int | None = 2) -> str:
    """JSON array of ``{type, value, offset, confidence, raw}`` objects (ASCII-only output).

    Lone surrogates become U+FFFD, so strict JSON parsers accept the output.
    """
    items = [_clean(ioc) for ioc in _check_iocs(iocs)]
    if indent is not None and (isinstance(indent, bool) or not isinstance(indent, int) or not 0 <= indent <= 8):
        raise ParseError("indent must be None or an int between 0 and 8")
    return json.dumps([ioc.to_dict() for ioc in items], indent=indent, ensure_ascii=True)


# --------------------------------------------------------------------------
# STIX 2.1
# --------------------------------------------------------------------------


def _stix_string(value: str) -> str:
    """Escape a value for a single-quoted STIX pattern string literal."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _split_path(path: str) -> tuple[str, str]:
    cut = max(path.rfind("\\"), path.rfind("/"))
    if cut < 0:
        return "", path
    directory, name = path[:cut], path[cut + 1 :]
    if not directory:
        directory = path[:1]  # file directly below the root: "/name"
    elif _DRIVE_ONLY_RE.match(directory):
        directory += "\\"
    return directory, name


def stix_pattern(ioc: IOC) -> str:
    """STIX 2.1 pattern for one IOC, e.g. ``[ipv4-addr:value = '8.8.8.8']``.

    Bitcoin addresses use the non-core ``cryptocurrency-wallet`` object type.
    """
    if not isinstance(ioc, IOC):
        raise ParseError("expected an IOC")
    value = _stix_string(ioc.value)
    kind = ioc.type
    if kind == "ipv4":
        return f"[ipv4-addr:value = '{value}']"
    if kind == "ipv6":
        return f"[ipv6-addr:value = '{value}']"
    if kind == "domain":
        return f"[domain-name:value = '{value}']"
    if kind == "url":
        return f"[url:value = '{value}']"
    if kind == "email":
        return f"[email-addr:value = '{value}']"
    if kind in STIX_HASH_NAMES:
        return f"[file:hashes.'{STIX_HASH_NAMES[kind]}' = '{value}']"
    if kind == "registry_key":
        return f"[windows-registry-key:key = '{value}']"
    if kind == "file_path":
        directory, name = _split_path(ioc.value)
        if not name:
            return f"[directory:path = '{value}']"
        name_part = f"file:name = '{_stix_string(name)}'"
        if not directory:
            return f"[{name_part}]"
        return f"[{name_part} AND file:parent_directory_ref.path = '{_stix_string(directory)}']"
    return f"[cryptocurrency-wallet:value = '{value}']"  # btc_address


def _stix_timestamp(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def to_stix21(iocs: Iterable[IOC], *, now: datetime | None = None) -> dict[str, object]:
    """A STIX 2.1 bundle with one ``indicator`` per distinct ``(type, value)``.

    Indicators carry ``pattern_type: stix``, ``indicator_types: ["unknown"]``
    (extraction alone says nothing about intent), a 0-100 ``confidence`` and
    the first offset in ``description``. ``now`` (naive values are taken as
    UTC) fixes ``created``/``modified``/``valid_from``; it defaults to the
    current time. Identifiers are random UUIDv4 values. Lone surrogates in
    values become U+FFFD before indicators are deduplicated.
    """
    items = [_clean(ioc) for ioc in _check_iocs(iocs)]
    if now is None:
        now = datetime.now(timezone.utc)
    elif not isinstance(now, datetime):
        raise ParseError("now must be a datetime")
    timestamp = _stix_timestamp(now)
    first: dict[tuple[str, str], IOC] = {}
    counts: dict[tuple[str, str], int] = {}
    for ioc in items:
        key = (ioc.type, ioc.value)
        counts[key] = counts.get(key, 0) + 1
        if key not in first or ioc.offset < first[key].offset:
            first[key] = ioc
    objects: list[dict[str, object]] = []
    for key, ioc in first.items():
        occurrences = counts[key]
        description = f"Extracted by IOC Harvester; first offset {ioc.offset:#x}"
        if occurrences > 1:
            description += f" ({occurrences} occurrences)"
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid4()}",
                "created": timestamp,
                "modified": timestamp,
                "name": f"{TYPE_LABELS[ioc.type]}: {ioc.value}",
                "description": description,
                "indicator_types": ["unknown"],
                "pattern": stix_pattern(ioc),
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": timestamp,
                "confidence": int(round(ioc.confidence * 100)),
                "labels": [ioc.type],
            }
        )
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


# --------------------------------------------------------------------------
# Plain-text report
# --------------------------------------------------------------------------


def _display(text: str) -> str:
    return _DISPLAY_CONTROL_RE.sub("�", text)


def to_text_report(
    iocs: Iterable[IOC],
    *,
    title: str = "IOC Harvester report",
    defang_values: bool = True,
    notes: Sequence[str] = (),
) -> str:
    """Plain-text report grouped by IOC type (offset, confidence, value per line)."""
    items = _check_iocs(iocs)
    if not isinstance(title, str) or not isinstance(defang_values, bool):
        raise ParseError("title must be a str and defang_values a bool")
    if isinstance(notes, str) or any(not isinstance(note, str) for note in notes):
        raise ParseError("notes must be a sequence of str")
    lines = [_display(title), "=" * len(title)]
    lines.extend(_display(note) for note in notes)
    lines.append("")
    if not items:
        lines.append("No IOCs found.")
        return "\n".join(lines) + "\n"
    suffix = "; URLs, domains, IPs and e-mail addresses are defanged" if defang_values else ""
    lines.append(f"{len(items)} IOC(s){suffix}.")
    groups: dict[str, list[IOC]] = {}
    for ioc in items:
        groups.setdefault(ioc.type, []).append(ioc)
    for kind in IOC_TYPES:
        group = groups.get(kind)
        if not group:
            continue
        lines.append("")
        lines.append(f"{TYPE_LABELS[kind]} ({len(group)})")
        for ioc in sorted(group, key=lambda item: (item.offset, item.value)):
            shown = defang(ioc.value, ioc.type) if defang_values else ioc.value
            lines.append(f"  {ioc.offset:#010x}  {ioc.confidence:.2f}  {_display(shown)}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Dispatch
# --------------------------------------------------------------------------

#: Export format name -> (file extension, description).
EXPORT_FORMATS: Mapping[str, tuple[str, str]] = MappingProxyType(
    {
        "json": ("json", "JSON"),
        "csv": ("csv", "CSV"),
        "stix": ("json", "STIX 2.1 bundle"),
    }
)


def render_export(iocs: Iterable[IOC], fmt: str, *, now: datetime | None = None) -> str:
    """Render ``iocs`` in one of :data:`EXPORT_FORMATS` as text ready to write to a file."""
    if fmt == "json":
        return to_json(iocs) + "\n"
    if fmt == "csv":
        return to_csv(iocs)
    if fmt == "stix":
        return json.dumps(to_stix21(iocs, now=now), indent=2, ensure_ascii=True) + "\n"
    raise ParseError(f"unknown export format {fmt!r}")
