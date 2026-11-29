"""Loading the plugin the way Binary Ninja does: the repository root as a package
whose name is not known in advance (and need not be a valid identifier)."""

from __future__ import annotations

import ast
import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

from ioc_harvester.core import config

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "ioc_harvester"
EXPECTED_COMMANDS = {
    "IOC Harvester\\Harvest IOCs from strings": "default",
    "IOC Harvester\\Harvest IOCs from selection": "range",
    "IOC Harvester\\Export IOCs\\JSON...": "default",
    "IOC Harvester\\Export IOCs\\CSV...": "default",
    "IOC Harvester\\Export IOCs\\STIX 2.1 bundle...": "default",
    "IOC Harvester\\Decode IPv4 and port at address": "address",
    "IOC Harvester\\Decode integer as IPv4 and port...": "default",
}


def load_root(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def unload(name: str) -> None:
    for key in [key for key in sys.modules if key == name or key.startswith(name + ".")]:
        del sys.modules[key]


@pytest.fixture
def random_name():
    names = []

    def make(prefix: str = "bnplugin_") -> str:
        name = prefix + uuid.uuid4().hex[:12]
        names.append(name)
        return name

    yield make
    for name in names:
        unload(name)


def test_import_registers_commands_and_settings(random_name):
    name = random_name()
    before = set(sys.modules)
    load_root(name)
    registered = {entry["name"]: entry["kind"] for entry in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert len(bn.PluginCommand.registered) == len(EXPECTED_COMMANDS)
    assert all(entry["description"] and callable(entry["action"]) for entry in bn.PluginCommand.registered)
    assert bn.Settings.groups == {config.SETTINGS_GROUP: config.SETTINGS_GROUP_TITLE}
    assert set(bn.Settings.schema) == set(config.SETTINGS_SCHEMA)
    plugin = sys.modules[f"{name}.ioc_harvester.plugin"]
    assert plugin._REGISTERED is True
    # Nothing was imported under the hard-coded package name.
    new_modules = set(sys.modules) - before
    assert not [m for m in new_modules if m == "ioc_harvester" or m.startswith("ioc_harvester.")]
    assert f"{name}.ioc_harvester.core.extractors" in sys.modules


def test_second_register_call_is_a_no_op(random_name):
    name = random_name()
    load_root(name)
    plugin = sys.modules[f"{name}.ioc_harvester.plugin"]
    commands = list(bn.PluginCommand.registered)
    schema = dict(bn.Settings.schema)
    assert plugin.register() is False
    assert plugin.register() is False
    assert bn.PluginCommand.registered == commands
    assert bn.Settings.schema == schema


def test_rejected_setting_is_logged(random_name, monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    load_root(random_name())
    warnings = [message for level, message in bn.LOG if level == "warn"]
    assert len(warnings) == len(config.SETTINGS_SCHEMA)
    assert len(bn.PluginCommand.registered) == len(EXPECTED_COMMANDS)  # commands still work


def test_hyphenated_package_name_works(random_name):
    name = random_name("ioc-harvester-")
    load_root(name)
    assert len(bn.PluginCommand.registered) == len(EXPECTED_COMMANDS)


def test_registered_actions_run(random_name, tmp_path):
    name = random_name()
    load_root(name)
    actions = {entry["name"]: entry for entry in bn.PluginCommand.registered}
    view = bn.FakeBinaryView(b"\x00see http://evil.com/x and 8.8.8.8\x00", start=0x1000, filename="/x/s.bin")
    actions["IOC Harvester\\Harvest IOCs from strings"]["action"](view)
    assert "hxxp://evil[.]com/x" in bn.REPORTS[-1][1]
    selection = actions["IOC Harvester\\Harvest IOCs from selection"]
    assert selection["is_valid"](view, 0x1000, 8) and not selection["is_valid"](view, 0x1000, 0)
    selection["action"](view, 0x1000, len(view))
    assert "8[.]8[.]8[.]8" in bn.REPORTS[-1][1]
    target = tmp_path / "x.json"
    bn.ANSWERS["save_filename"].append(str(target))
    actions["IOC Harvester\\Export IOCs\\JSON..."]["action"](view)
    assert target.exists()


def test_missing_binaryninja_is_tolerated(random_name, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # makes "import binaryninja" raise ImportError
    name = random_name()
    module = load_root(name)
    assert module is sys.modules[name]
    assert bn.PluginCommand.registered == []
    assert f"{name}.ioc_harvester.plugin" not in sys.modules


def test_core_loads_without_binaryninja(random_name, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)
    name = random_name()
    load_root(name)
    extractors = importlib.import_module(f"{name}.ioc_harvester.core.extractors")
    assert extractors.extract_ipv4("8.8.8.8")[0].value == "8.8.8.8"


# --------------------------------------------------------------------------
# Static source rules
# --------------------------------------------------------------------------

SOURCES = sorted(PACKAGE.rglob("*.py")) + [ROOT / "__init__.py"]
CORE_SOURCES = sorted((PACKAGE / "core").glob("*.py"))
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}
FORBIDDEN_MODULES = {"socket", "subprocess", "urllib", "http", "ftplib", "smtplib", "telnetlib", "requests", "ssl",
                     "asyncio", "multiprocessing", "ctypes", "pickle", "marshal", "tomllib"}


def parse(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 10))


def imported_modules(tree: ast.Module) -> list[tuple[int, str]]:
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend((0, alias.name) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.append((node.level, node.module or ""))
    return found


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(ROOT)))
def test_sources_parse_as_python_310(path):
    tree = parse(path)
    assert not [n for n in ast.walk(tree) if type(n).__name__ in {"TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple"}]
    text = path.read_text(encoding="utf-8")
    assert "typing.Self" not in text and "import Self" not in text


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(ROOT)))
def test_package_imports_are_relative(path):
    for level, module in imported_modules(parse(path)):
        if level == 0:
            assert module.split(".")[0] != "ioc_harvester", f"{path.name}: absolute self-import {module}"


@pytest.mark.parametrize("path", CORE_SOURCES, ids=lambda p: p.name)
def test_core_is_stdlib_only(path):
    for level, module in imported_modules(parse(path)):
        if level == 0:
            top = module.split(".")[0]
            assert top != "binaryninja", f"{path.name} imports binaryninja"
            assert top in sys.stdlib_module_names, f"{path.name} imports non-stdlib {module}"


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(ROOT)))
def test_no_dynamic_code_or_network(path):
    tree = parse(path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FORBIDDEN_CALLS, f"{path.name} calls {node.func.id}"
    for level, module in imported_modules(tree):
        if level == 0:
            assert module.split(".")[0] not in FORBIDDEN_MODULES, f"{path.name} imports {module}"


def test_only_adapter_and_plugin_import_binaryninja():
    importers = set()
    for path in SOURCES:
        if any(level == 0 and module.split(".")[0] == "binaryninja" for level, module in imported_modules(parse(path))):
            importers.add(path.relative_to(ROOT).as_posix())
    assert importers == {"ioc_harvester/bn_adapter.py", "ioc_harvester/plugin.py"}


def test_entry_point_matches_the_required_shape():
    tree = parse(ROOT / "__init__.py")
    assert len(tree.body) == 1 and isinstance(tree.body[0], ast.Try)
    handler = tree.body[0].handlers[0]
    assert isinstance(handler.type, ast.Name) and handler.type.id == "ImportError"
    first = tree.body[0].body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1 and first.module == "ioc_harvester.plugin"
