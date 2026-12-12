"""Contract test: the fake API must match the real Binary Ninja Python bindings.

The real sources are parsed with ``ast`` (never imported, so no license is
needed). The test is skipped when no Binary Ninja installation is found; set
``BN_PYTHON_PATH`` to the ``python`` directory of an installation to force one.
"""

from __future__ import annotations

import ast
import inspect
import os
from pathlib import Path

import binaryninja as fake
import pytest


def _candidates() -> list[Path]:
    paths = []
    if os.environ.get("BN_PYTHON_PATH"):
        paths.append(Path(os.environ["BN_PYTHON_PATH"]))
    local = os.environ.get("LOCALAPPDATA")
    if local:
        paths.append(Path(local) / "Programs" / "Vector35" / "BinaryNinja" / "python")
    paths += [
        Path("C:/Program Files/Vector35/BinaryNinja/python"),
        Path("/Applications/Binary Ninja.app/Contents/Resources/python"),
        Path.home() / "binaryninja" / "python",
        Path("/opt/binaryninja/python"),
    ]
    return paths


def _find_bindings() -> Path | None:
    for path in _candidates():
        if (path / "binaryninja" / "plugin.py").is_file():
            return path / "binaryninja"
    return None


BINDINGS = _find_bindings()
pytestmark = pytest.mark.skipif(BINDINGS is None, reason="no Binary Ninja installation found")


def _tree(name: str) -> ast.Module:
    assert BINDINGS is not None
    return ast.parse((BINDINGS / name).read_text(encoding="utf-8"))


def _class(tree: ast.Module, name: str) -> ast.ClassDef:
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"class {name} not found")


def _function(body: list[ast.stmt], name: str) -> ast.FunctionDef:
    for node in body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"function {name} not found")


def _params(node: ast.FunctionDef) -> list[str]:
    names = [arg.arg for arg in node.args.posonlyargs + node.args.args]
    return [name for name in names if name not in ("self", "cls")]


def _fake_params(obj: object) -> list[str]:
    return [name for name in inspect.signature(obj).parameters if name not in ("self", "cls")]


def _assert_prefix(real: list[str], fake_obj: object) -> None:
    fake_names = _fake_params(fake_obj)
    assert fake_names[: len(real)] == real, (real, fake_names)


def test_string_type_values():
    members = {}
    for node in _class(_tree("enums.py"), "StringType").body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            members[node.targets[0].id] = node.value.value  # type: ignore[attr-defined]
    assert members == {member.name: member.value for member in fake.StringType}


def test_top_level_reexports():
    source = (BINDINGS / "__init__.py").read_text(encoding="utf-8")  # type: ignore[operator]
    for module in ("enums", "plugin", "settings", "interaction", "binaryview"):
        assert f"from .{module} import *" in source, module
    log_import = next(
        node for node in _tree("__init__.py").body if isinstance(node, ast.ImportFrom) and node.module == "log" and node.names[0].name != "log"
    )
    exported = {alias.name for alias in log_import.names}
    assert {"log_debug", "log_info", "log_warn", "log_error", "log_alert"} <= exported


@pytest.mark.parametrize("method", ["register", "register_for_address", "register_for_range"])
def test_plugin_command_signatures(method):
    real = _params(_function(_class(_tree("plugin.py"), "PluginCommand").body, method))
    assert real == ["name", "description", "action", "is_valid"]
    _assert_prefix(real, getattr(fake.PluginCommand, method))


def test_background_task_thread():
    tree = _tree("plugin.py")
    thread = _class(tree, "BackgroundTaskThread")
    assert _params(_function(thread.body, "__init__")) == ["initial_progress_text", "can_cancel"]
    _assert_prefix(["initial_progress_text", "can_cancel"], fake.BackgroundTaskThread.__init__)
    for name in ("run", "start", "join"):
        _function(thread.body, name)
        assert callable(getattr(fake.BackgroundTaskThread, name))
    task = _class(tree, "BackgroundTask")
    defined = {node.name for node in task.body if isinstance(node, ast.FunctionDef)}
    assert {"progress", "cancelled", "finish"} <= defined
    # The real thread wrapper calls finish() after run(); the fake must do the same.
    wrapper_source = ast.unparse(thread)
    assert "self.task.run()" in wrapper_source and "self.task.finish()" in wrapper_source
    task_obj = fake.BackgroundTaskThread()
    task_obj.start()
    assert task_obj.finished


@pytest.mark.parametrize(
    "method,expected",
    [
        ("register_group", ["group", "title"]),
        ("register_setting", ["key", "properties"]),
        ("contains", ["key"]),
        ("get_bool", ["key", "resource"]),
        ("get_double", ["key", "resource"]),
        ("get_string_list", ["key", "resource"]),
    ],
)
def test_settings_signatures(method, expected):
    real = _params(_function(_class(_tree("settings.py"), "Settings").body, method))
    assert real[: len(expected)] == expected
    _assert_prefix(expected, getattr(fake.Settings, method))


def test_settings_schema_documents_the_properties_the_plugin_uses():
    """The settings migration relies on "aliases"; "ignore" and "precision" shape the UI."""
    source = (BINDINGS / "settings.py").read_text(encoding="utf-8")  # type: ignore[operator]
    for name in ("aliases", "ignore", "precision", "minValue", "maxValue"):
        assert f'"{name}"' in source, name


@pytest.mark.parametrize(
    "function,expected",
    [
        ("show_plain_text_report", ["title", "contents"]),
        ("show_message_box", ["title", "text", "buttons", "icon"]),
        ("get_save_filename_input", ["prompt", "ext", "default_name"]),
        ("get_int_input", ["prompt", "title"]),
    ],
)
def test_interaction_signatures(function, expected):
    assert _params(_function(_tree("interaction.py").body, function)) == expected
    _assert_prefix(expected, getattr(fake.interaction, function))


@pytest.mark.parametrize("function", ["log_info", "log_warn", "log_error"])
def test_log_signatures(function):
    assert _params(_function(_tree("log.py").body, function)) == ["text", "logger"]
    _assert_prefix(["text", "logger"], getattr(fake, function))


def test_binary_view_and_string_reference():
    tree = _tree("binaryview.py")
    reference = _class(tree, "StringReference")
    properties = {node.name for node in reference.body if isinstance(node, ast.FunctionDef)}
    assert {"start", "length", "type", "raw", "value"} <= properties
    # length is a byte count: value is read(start, length).decode(...)
    value_source = ast.unparse(_function(reference.body, "value"))
    assert "read(self._start, self._length)" in value_source
    view = _class(tree, "BinaryView")
    assert _params(_function(view.body, "get_strings")) == ["start", "length"]
    assert _params(_function(view.body, "read")) == ["addr", "length"]
    _assert_prefix(["start", "length"], fake.FakeBinaryView.get_strings)
    _assert_prefix(["addr", "length"], fake.FakeBinaryView.read)
