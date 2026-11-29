from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import ioc_harvester
from ioc_harvester import plugin

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
PLATFORMS = ["Darwin", "Linux", "Windows"]
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "vector35", "vector 35", "plugin")

MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


@pytest.fixture(scope="module")
def manifest() -> dict:
    with open(ROOT / "plugin.json", "r", encoding="utf-8") as handle:
        return json.load(handle)


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key


def test_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["name"] == "IOC Harvester"
    assert manifest["description"] == "Extract and validate IOCs from binary strings"
    assert manifest["longdescription"] == ""
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["api"] == ["python3"]
    assert manifest["platforms"] == PLATFORMS
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["type"] == ["helper"]
    assert set(manifest["type"]) <= ALLOWED_TYPES and manifest["type"]
    assert set(manifest["installinstructions"]) == set(PLATFORMS)
    assert all(isinstance(text, str) for text in manifest["installinstructions"].values())


def test_version(manifest):
    assert re.fullmatch(r"\d+\.\d+\.\d+", manifest["version"])
    assert manifest["version"] == "1.0.0" == ioc_harvester.__version__


def test_name_has_no_forbidden_words(manifest):
    lowered = manifest["name"].lower()
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in lowered]


def test_license(manifest):
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert license_text == MIT_TEXT
    assert manifest["license"]["name"] == "MIT"
    assert manifest["license"]["text"] == MIT_TEXT[len("MIT License\n\n") :].rstrip("\n")


def test_project_files():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '[tool.pytest.ini_options]\ntestpaths = ["tests"]\naddopts = "--import-mode=importlib -q"' in pyproject
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for entry in ("__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/"):
        assert entry in gitignore


def test_readme_documents_exactly_the_registered_commands():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for _kind, name, _description, _action in plugin.COMMANDS:
        assert name.replace("\\", " > ") in readme, name
    documented = re.findall(r"^\| `(IOC Harvester > [^`]+)`", readme, flags=re.MULTILINE)
    assert sorted(documented) == sorted(name.replace("\\", " > ") for _k, name, _d, _a in plugin.COMMANDS)
    for key in plugin.config.SETTINGS_SCHEMA:
        assert f"`{key}`" in readme, key
