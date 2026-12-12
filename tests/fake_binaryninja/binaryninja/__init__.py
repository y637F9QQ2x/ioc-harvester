"""Minimal offline stand-in for the Binary Ninja Python API (tests only).

It mirrors the signatures the plugin uses: PluginCommand (records
registrations), Settings (JSON schema + dict storage), log_* functions,
enums, BackgroundTaskThread (runs synchronously), the interaction functions
(scripted answers, recorded calls) and a bytearray-backed FakeBinaryView.
"""

from __future__ import annotations

import enum
import json
import sys
import types
from typing import Any, Callable

IS_FAKE_BINARYNINJA = True

# --------------------------------------------------------------------------
# Enums
# --------------------------------------------------------------------------


class StringType(enum.IntEnum):
    AsciiString = 0
    Utf16String = 1
    Utf32String = 2
    Utf8String = 3


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SettingsScope(enum.IntEnum):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


enums = types.ModuleType("binaryninja.enums")
for _enum in (StringType, Endianness, MessageBoxButtonSet, MessageBoxIcon, MessageBoxButtonResult, SettingsScope):
    setattr(enums, _enum.__name__, _enum)
sys.modules["binaryninja.enums"] = enums

# --------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------

LOG: list[tuple[str, str]] = []


def _logger(level: str) -> Callable[..., None]:
    def log(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text)))

    log.__name__ = "log_" + level
    return log


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")
log_alert = _logger("alert")

# --------------------------------------------------------------------------
# PluginCommand
# --------------------------------------------------------------------------


class PluginCommand:
    """Records registrations instead of adding menu items."""

    registered: list[dict[str, Any]] = []

    @classmethod
    def _record(cls, kind: str, name: str, description: str, action: Callable[..., Any], is_valid: Any) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable)")
        cls.registered.append(
            {"kind": kind, "name": name, "description": description, "action": action, "is_valid": is_valid}
        )

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("default", name, description, action, is_valid)

    @classmethod
    def register_for_address(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("function", name, description, action, is_valid)


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------

# Mirrors the property schema embedded in binaryninjacore (6.0): "title", "type"
# and "description" are required and "default" must match "type" (or be null).
_SETTING_TYPES = {"boolean": bool, "number": (int, float), "string": str, "array": list, "object": dict}


class Settings:
    """Shared, dict-backed settings store with schema validation.

    ``values`` may hold entries for keys that are not registered (yet), like
    the values Binary Ninja loads from a user's settings file. A setting
    registered with ``"aliases"`` (deprecated keys) takes over a value saved
    under one of its aliases, and reads and writes through an alias reach it,
    as in Binary Ninja 6.0 (checked headless with a scratch user directory
    whose settings.json held a value under the old key).
    """

    groups: dict[str, str] = {}
    schema: dict[str, dict[str, Any]] = {}
    values: dict[str, Any] = {}
    aliases: dict[str, str] = {}

    def __init__(self, instance_id: str = "default") -> None:
        self.instance_id = instance_id

    def register_group(self, group: str, title: str) -> bool:
        if not isinstance(group, str) or not isinstance(title, str) or not group:
            raise TypeError("register_group needs (str, str)")
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        group, dot, name = key.partition(".")
        if not dot or not name or group not in Settings.groups:
            return False
        props = json.loads(properties)
        kind = props.get("type")
        if kind not in _SETTING_TYPES or not {"title", "type", "description"} <= set(props):
            return False
        default = props.get("default")
        if default is not None and (
            not isinstance(default, _SETTING_TYPES[kind]) or (kind == "number" and isinstance(default, bool))
        ):
            return False
        old_keys = props.get("aliases", [])
        if not isinstance(old_keys, list) or not all(isinstance(old, str) and old for old in old_keys):
            return False
        if key in Settings.schema:
            return False
        Settings.schema[key] = props
        for old in old_keys:
            if old in Settings.schema:
                continue  # registered in its own right (by an older copy of a plugin)
            Settings.aliases[old] = key
            if old in Settings.values:
                saved = Settings.values.pop(old)
                Settings.values.setdefault(key, saved)
        return True

    def contains(self, key: str) -> bool:
        # Binary Ninja 6.0 also answers True for an alias of a registered setting.
        return key in Settings.schema or key in Settings.aliases

    @staticmethod
    def _resolve(key: str) -> str:
        return key if key in Settings.schema else Settings.aliases.get(key, key)

    def _get(self, key: str, expected: Any) -> Any:
        key = self._resolve(key)
        if key not in Settings.schema:
            raise KeyError(key)
        value = Settings.values.get(key, Settings.schema[key]["default"])
        if not isinstance(value, expected):
            raise TypeError(f"setting {key} has type {type(value).__name__}")
        return value

    def get_bool(self, key: str, resource: Any = None, scope: Any = None) -> bool:
        return bool(self._get(key, bool))

    def get_double(self, key: str, resource: Any = None, scope: Any = None) -> float:
        return float(self._get(key, (int, float)))

    def get_integer(self, key: str, resource: Any = None, scope: Any = None) -> int:
        return int(self._get(key, (int, float)))

    def get_string(self, key: str, resource: Any = None, scope: Any = None) -> str:
        return str(self._get(key, str))

    def get_string_list(self, key: str, resource: Any = None, scope: Any = None) -> list[str]:
        return list(self._get(key, list))

    def _set(self, key: str, value: Any) -> bool:
        key = self._resolve(key)
        if key not in Settings.schema:
            return False
        Settings.values[key] = value
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, value)

    def set_double(self, key: str, value: float, resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, value)

    def set_integer(self, key: str, value: int, resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, value)

    def set_string(self, key: str, value: str, resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, value)

    def set_string_list(self, key: str, value: list[str], resource: Any = None, scope: Any = None) -> bool:
        return self._set(key, list(value))

    def reset(self, key: str, resource: Any = None, scope: Any = None) -> bool:
        Settings.values.pop(self._resolve(key), None)
        return True


# --------------------------------------------------------------------------
# Background tasks
# --------------------------------------------------------------------------


class BackgroundTaskThread:
    """Runs ``run()`` synchronously in ``start()`` so tests are deterministic.

    Like the real thread wrapper, ``finish()`` is called after ``run()``.
    """

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False
        self.progress_history: list[str] = []

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "progress" and "progress_history" in self.__dict__:
            self.__dict__["progress_history"].append(value)
        object.__setattr__(self, name, value)

    def run(self) -> None:
        pass

    def start(self) -> None:
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: float | None = None) -> None:
        pass

    def cancel(self) -> None:
        self.cancelled = True

    def finish(self) -> None:
        self.finished = True


# --------------------------------------------------------------------------
# Interaction (scripted answers, recorded calls)
# --------------------------------------------------------------------------

REPORTS: list[tuple[str, str]] = []
MESSAGES: list[tuple[str, str]] = []
PROMPTS: list[tuple[str, tuple[Any, ...]]] = []
ANSWERS: dict[str, list[Any]] = {"save_filename": [], "int": []}


def _answer(kind: str) -> Any:
    queue = ANSWERS[kind]
    return queue.pop(0) if queue else None


def show_plain_text_report(title: str, contents: str) -> None:
    REPORTS.append((title, contents))


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((title, contents))


def show_message_box(
    title: str,
    text: str,
    buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
    icon: MessageBoxIcon = MessageBoxIcon.InformationIcon,
) -> MessageBoxButtonResult:
    MESSAGES.append((title, text))
    return MessageBoxButtonResult.OKButton


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> str | None:
    PROMPTS.append(("save_filename", (prompt, ext, default_name)))
    return _answer("save_filename")


def get_int_input(prompt: str, title: str) -> int | None:
    PROMPTS.append(("int", (prompt, title)))
    return _answer("int")


interaction = types.ModuleType("binaryninja.interaction")
for _func in (show_plain_text_report, show_markdown_report, show_message_box, get_save_filename_input, get_int_input):
    setattr(interaction, _func.__name__, _func)
sys.modules["binaryninja.interaction"] = interaction

# --------------------------------------------------------------------------
# Binary views
# --------------------------------------------------------------------------

_STRING_CODECS = {
    StringType.AsciiString: "ascii",
    StringType.Utf8String: "utf-8",
    StringType.Utf16String: "utf-16",
    StringType.Utf32String: "utf-32",
}


class StringReference:
    def __init__(self, view: FakeBinaryView, string_type: StringType, start: int, length: int) -> None:
        self._view = view
        self._type = StringType(string_type)
        self._start = start
        self._length = length

    @property
    def view(self) -> FakeBinaryView:
        return self._view

    @property
    def type(self) -> StringType:
        return self._type

    @property
    def start(self) -> int:
        return self._start

    @property
    def length(self) -> int:
        return self._length

    @property
    def raw(self) -> bytes:
        return self._view.read(self._start, self._length)

    @property
    def value(self) -> str:
        # Same as the real API: lossy decoding, so character offsets can drift.
        return self.raw.decode(_STRING_CODECS[self._type], errors="replace")

    def __len__(self) -> int:
        return self._length

    def __repr__(self) -> str:
        return f"<{self._type.name}: {self._start:#x}, len {self._length:#x}>"


class FileMetadata:
    def __init__(self, filename: str) -> None:
        self.filename = filename


def _printable(byte: int) -> bool:
    return 0x20 <= byte < 0x7F or byte == 0x09


class FakeBinaryView:
    """A flat, bytearray-backed view starting at ``start``.

    ``strings`` may list ``(StringType, address, length)`` tuples; otherwise
    ASCII and UTF-16LE runs of at least ``min_string_length`` printable
    characters are detected automatically.
    """

    def __init__(
        self,
        data: bytes = b"",
        *,
        start: int = 0x400000,
        filename: str = "/samples/fake.bin",
        strings: list[tuple[StringType, int, int]] | None = None,
        min_string_length: int = 4,
        endianness: Endianness = Endianness.LittleEndian,
    ) -> None:
        self.data = bytearray(data)
        self.start = start
        self.file = FileMetadata(filename)
        self.endianness = endianness
        self.session_data: dict[str, Any] = {}
        self._strings = strings
        self._min = min_string_length
        self.read_calls: list[tuple[int, int]] = []

    @property
    def end(self) -> int:
        return self.start + len(self.data)

    @property
    def length(self) -> int:
        return len(self.data)

    def __len__(self) -> int:
        return len(self.data)

    def read(self, addr: int, length: int) -> bytes:
        self.read_calls.append((addr, length))
        if length <= 0 or addr < self.start or addr >= self.end:
            return b""
        offset = addr - self.start
        return bytes(self.data[offset : offset + length])

    def write(self, addr: int, data: bytes) -> int:
        offset = addr - self.start
        if offset < 0 or offset > len(self.data):
            return 0
        self.data[offset : offset + len(data)] = data
        return len(data)

    def _detect(self) -> list[tuple[StringType, int, int]]:
        found: list[tuple[StringType, int, int]] = []
        data = self.data
        index = 0
        while index < len(data):
            if _printable(data[index]):
                end = index
                while end < len(data) and _printable(data[end]):
                    end += 1
                if end - index >= self._min:
                    found.append((StringType.AsciiString, self.start + index, end - index))
                index = end
                continue
            index += 1
        index = 0
        while index + 1 < len(data):
            end = index
            while end + 1 < len(data) and _printable(data[end]) and data[end + 1] == 0:
                end += 2
            if (end - index) // 2 >= self._min:
                found.append((StringType.Utf16String, self.start + index, end - index))
                index = end
            else:
                index += 1
        found.sort(key=lambda item: item[1])
        return found

    def get_strings(self, start: int | None = None, length: int | None = None) -> list[StringReference]:
        entries = self._strings if self._strings is not None else self._detect()
        refs = [StringReference(self, kind, addr, size) for kind, addr, size in entries]
        if start is not None:
            stop = start + (length if length is not None else len(self.data))
            refs = [ref for ref in refs if start <= ref.start < stop]
        return refs

    @property
    def strings(self) -> list[StringReference]:
        return self.get_strings()


BinaryView = FakeBinaryView

# --------------------------------------------------------------------------
# Test helpers
# --------------------------------------------------------------------------


def reset_fake_state() -> None:
    """Forget registrations, settings, logs, reports and scripted answers."""
    PluginCommand.registered.clear()
    Settings.groups.clear()
    Settings.schema.clear()
    Settings.values.clear()
    Settings.aliases.clear()
    LOG.clear()
    REPORTS.clear()
    MESSAGES.clear()
    PROMPTS.clear()
    for queue in ANSWERS.values():
        queue.clear()
