"""Binary Ninja integration: settings registration and plugin commands."""

from __future__ import annotations

import os
import traceback
from collections.abc import Callable

import binaryninja as bn
from binaryninja import interaction

from .bn_adapter import (
    MAX_RANGE_BYTES,
    MAX_STRING_BYTES,
    describe_address,
    harvest_view,
    range_blobs,
    read_settings,
    view_name,
)
from .core import config
from .core.errors import ParseError
from .core.exporters import EXPORT_FORMATS, render_export, to_text_report
from .core.extractors import MAX_PATH_LENGTH, MAX_REGISTRY_LENGTH, MAX_SEGMENTS, MAX_URL_BODY
from .core.harvest import HarvestOptions, HarvestResult, harvest
from .core.ip_render import describe_ipv4_value
from .core.models import IOC_TYPES

__all__ = [
    "CMD_DECODE_ADDRESS",
    "CMD_DECODE_INTEGER",
    "CMD_EXPORT_CSV",
    "CMD_EXPORT_JSON",
    "CMD_EXPORT_STIX",
    "CMD_HARVEST_SELECTION",
    "CMD_HARVEST_STRINGS",
    "COMMANDS",
    "HarvestTask",
    "register",
]

_REGISTERED = False

MENU = "IOC Harvester"
CMD_HARVEST_STRINGS = MENU + "\\Harvest IOCs from strings"
CMD_HARVEST_SELECTION = MENU + "\\Harvest IOCs from selection"
CMD_EXPORT_JSON = MENU + "\\Export IOCs\\JSON..."
CMD_EXPORT_CSV = MENU + "\\Export IOCs\\CSV..."
CMD_EXPORT_STIX = MENU + "\\Export IOCs\\STIX 2.1 bundle..."
CMD_DECODE_ADDRESS = MENU + "\\Decode IPv4 and port at address"
CMD_DECODE_INTEGER = MENU + "\\Decode integer as IPv4 and port..."


def _log(level: str, message: str) -> None:
    getattr(bn, "log_" + level)("[IOC Harvester] " + message)


class HarvestTask(bn.BackgroundTaskThread):
    """Cancellable background task that runs ``work(task)``.

    Binary Ninja's thread wrapper calls ``finish()`` after ``run()`` returns,
    so ``run`` only has to make sure no exception escapes unreported.
    """

    def __init__(self, title: str, work: Callable[[HarvestTask], None]) -> None:
        super().__init__("IOC Harvester: " + title, True)
        self.title = title
        self.result: HarvestResult | None = None
        self.error: Exception | None = None
        self._work = work

    def is_cancelled(self) -> bool:
        return bool(self.cancelled)

    def set_progress(self, text: str) -> None:
        self.progress = "IOC Harvester: " + text

    def run(self) -> None:
        try:
            self._work(self)
        except Exception as exc:  # report, never kill the worker thread silently
            self.error = exc
            _log("error", f"{self.title} failed: {exc}\n{traceback.format_exc()}")


def _option_notes(options: HarvestOptions) -> list[str]:
    notes = [f"Minimum confidence: {options.min_confidence:.2f}"]
    if options.types != frozenset(IOC_TYPES):
        notes.append("Types: " + ", ".join(t for t in IOC_TYPES if t in options.types))
    notes.append("Non-public IPs: " + ("excluded" if options.public_only else "included"))
    if not options.dedupe:
        notes.append("Deduplication: off")
    return notes


def _settings_for(bv: object) -> tuple[HarvestOptions, bool]:
    options, defang_report, warnings = read_settings(bv)
    for warning in warnings:
        _log("warn", warning)
    return options, defang_report


def _completeness_notes(result: HarvestResult) -> list[str]:
    """One note per way in which ``result`` may be missing IOCs (empty when it is complete)."""
    notes = []
    if result.truncated:
        notes.append(f"Result limit reached: at least {len(result.iocs)} IOC(s) exist; the list is incomplete.")
    if result.blobs_cut:
        notes.append(
            f"{result.blobs_cut} string(s) were not scanned in full (longer than "
            f"{MAX_STRING_BYTES} bytes, or not fully readable)."
        )
    if result.oversize_skipped:
        notes.append(
            f"{result.oversize_skipped} candidate(s) over the length limits were skipped (URL part after "
            f"'://' over {MAX_URL_BODY} characters, registry key over {MAX_REGISTRY_LENGTH} or path over "
            f"{MAX_PATH_LENGTH} characters, path segment over 255 characters or more than {MAX_SEGMENTS} segments)."
        )
    return notes


def _warn_all(notes: list[str]) -> None:
    for note in notes:
        _log("warn", note)


def _count(result: HarvestResult, incomplete: bool) -> str:
    return f"at least {len(result.iocs)}" if incomplete else str(len(result.iocs))


def _show_report(
    bv: object, result: HarvestResult, notes: list[str], defang_report: bool, incomplete: bool
) -> None:
    report = to_text_report(result.iocs, defang_values=defang_report, notes=notes, incomplete=incomplete)
    interaction.show_plain_text_report("IOC Harvester - " + view_name(bv), report)


# --------------------------------------------------------------------------
# Command actions
# --------------------------------------------------------------------------


def harvest_strings(bv: object) -> HarvestTask:
    """Command: scan every string Binary Ninja found and show a report."""

    def work(task: HarvestTask) -> None:
        options, defang_report = _settings_for(bv)
        result = harvest_view(
            bv,
            options,
            should_cancel=task.is_cancelled,
            progress=lambda done, total: task.set_progress(f"scanned {done}/{total} strings"),
        )
        task.result = result
        if result.cancelled:
            _log("warn", "string harvest cancelled")
            return
        notes = [f"Binary: {view_name(bv)}", f"Strings scanned: {result.blobs_scanned}"]
        missing = _completeness_notes(result)
        _warn_all(missing)
        _show_report(bv, result, notes + _option_notes(options) + missing, defang_report, bool(missing))
        _log("info", f"{_count(result, bool(missing))} IOC(s) from {result.blobs_scanned} strings")

    task = HarvestTask("harvest strings", work)
    task.start()
    return task


def _range_is_valid(bv: object, address: int, length: int) -> bool:
    return length > 0


def harvest_selection(bv: object, address: int, length: int) -> HarvestTask:
    """Command: raw scan of the selected bytes (ASCII and UTF-16LE)."""

    def work(task: HarvestTask) -> None:
        options, defang_report = _settings_for(bv)
        blobs, read = range_blobs(bv, address, length)
        total = len(blobs)
        result = harvest(
            blobs,
            options,
            should_cancel=task.is_cancelled,
            progress=lambda done: task.set_progress(f"scanned {done}/{total} byte views"),
            check_every=1,
        )
        task.result = result
        if result.cancelled:
            _log("warn", "selection harvest cancelled")
            return
        notes = [f"Binary: {view_name(bv)}", f"Range: {address:#x}-{address + length:#x}"]
        missing = []
        if length > MAX_RANGE_BYTES:
            missing.append(f"Only the first {MAX_RANGE_BYTES} bytes were scanned.")
        if read < min(length, MAX_RANGE_BYTES):
            missing.append(f"Only {read:#x} of {length:#x} bytes could be read and were scanned.")
        missing += _completeness_notes(result)
        _warn_all(missing)
        _show_report(bv, result, notes + missing + _option_notes(options), defang_report, bool(missing))
        _log("info", f"{_count(result, bool(missing))} IOC(s) in {address:#x}+{length:#x}")

    task = HarvestTask("harvest selection", work)
    task.start()
    return task


def _default_export_name(bv: object, fmt: str) -> str:
    extension = EXPORT_FORMATS[fmt][0]
    middle = ".iocs.stix." if fmt == "stix" else ".iocs."
    return view_name(bv) + middle + extension


def export_iocs(bv: object, fmt: str) -> HarvestTask | None:
    """Ask for a file name, then harvest all strings and write them as ``fmt``."""
    extension, label = EXPORT_FORMATS[fmt]
    chosen = interaction.get_save_filename_input("Save IOCs as " + label, extension, _default_export_name(bv, fmt))
    if not chosen:
        return None
    path = os.fspath(chosen)

    def work(task: HarvestTask) -> None:
        options, _defang_report = _settings_for(bv)
        result = harvest_view(
            bv,
            options,
            should_cancel=task.is_cancelled,
            progress=lambda done, total: task.set_progress(f"scanned {done}/{total} strings"),
        )
        task.result = result
        if result.cancelled:
            _log("warn", "export cancelled; nothing written")
            return
        missing = _completeness_notes(result)
        text = render_export(result.iocs, fmt, notes=missing)
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        _warn_all(missing)
        note = " (incomplete; the export says why)" if missing else ""
        _log("info", f"wrote {_count(result, bool(missing))} IOC(s) as {label} to {path}{note}")

    task = HarvestTask("export " + label, work)
    task.start()
    return task


def export_json(bv: object) -> HarvestTask | None:
    return export_iocs(bv, "json")


def export_csv(bv: object) -> HarvestTask | None:
    return export_iocs(bv, "csv")


def export_stix(bv: object) -> HarvestTask | None:
    return export_iocs(bv, "stix")


def decode_at_address(bv: object, address: int) -> list[str] | None:
    """Command: show the 4 bytes at ``address`` as an IPv4 address and port."""
    try:
        lines = describe_address(bv, address)
    except ParseError as exc:
        _log("warn", str(exc))
        interaction.show_message_box("IOC Harvester", str(exc))
        return None
    text = "\n".join(lines)
    _log("info", text)
    interaction.show_message_box("IOC Harvester", text)
    return lines


def decode_integer(bv: object) -> list[str] | None:
    """Command: prompt for an integer and show it as IPv4 (both byte orders) and port."""
    value = interaction.get_int_input("Integer (for example 0x0100007f)", "IOC Harvester: decode IPv4/port")
    if value is None:
        return None
    try:
        lines = describe_ipv4_value(value)
    except ParseError as exc:
        _log("warn", str(exc))
        interaction.show_message_box("IOC Harvester", str(exc))
        return None
    text = "\n".join(lines)
    _log("info", text)
    interaction.show_message_box("IOC Harvester", text)
    return lines


#: ``(kind, name, description, action)`` for every command, in menu order.
COMMANDS: tuple[tuple[str, str, str, Callable[..., object]], ...] = (
    ("view", CMD_HARVEST_STRINGS, "Extract and validate IOCs from all strings in the view", harvest_strings),
    ("range", CMD_HARVEST_SELECTION, "Extract and validate IOCs from the selected bytes", harvest_selection),
    ("view", CMD_EXPORT_JSON, "Export IOCs from all strings as JSON", export_json),
    ("view", CMD_EXPORT_CSV, "Export IOCs from all strings as CSV", export_csv),
    ("view", CMD_EXPORT_STIX, "Export IOCs from all strings as a STIX 2.1 bundle", export_stix),
    ("address", CMD_DECODE_ADDRESS, "Show the 4 bytes at this address as IPv4 address and port", decode_at_address),
    ("view", CMD_DECODE_INTEGER, "Show an integer as IPv4 address (both byte orders) and port", decode_integer),
)


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(config.SETTINGS_GROUP, config.SETTINGS_GROUP_TITLE)
    for key in config.SETTINGS_SCHEMA:
        # A copy of the plugin loaded under another folder name registered it already.
        if not settings.register_setting(key, config.setting_properties(key)) and not settings.contains(key):
            _log("warn", f"setting {key} was rejected by Binary Ninja; its default will be used")


def register() -> bool:
    """Register settings and commands once. Returns False when already registered."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    _register_settings()
    for kind, name, description, action in COMMANDS:
        if kind == "range":
            bn.PluginCommand.register_for_range(name, description, action, _range_is_valid)
        elif kind == "address":
            bn.PluginCommand.register_for_address(name, description, action)
        else:
            bn.PluginCommand.register(name, description, action)
    return True
