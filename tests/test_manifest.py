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
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["api"] == ["python3"]
    assert manifest["platforms"] == PLATFORMS
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["type"] == ["helper"]
    assert set(manifest["type"]) <= ALLOWED_TYPES and manifest["type"]
    assert manifest["installinstructions"] == {
        platform: "Install via the Extension Manager (Plugins > Manage Extensions)." for platform in PLATFORMS
    }


def test_version(manifest):
    assert re.fullmatch(r"\d+\.\d+\.\d+", manifest["version"])
    assert manifest["version"] == "1.0.4" == ioc_harvester.__version__


def test_name_has_no_forbidden_words(manifest):
    lowered = manifest["name"].lower()
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in lowered]


def test_license(manifest):
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert license_text == MIT_TEXT
    assert manifest["license"]["name"] == "MIT"
    assert manifest["license"]["text"] == MIT_TEXT


def test_project_files():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert pyproject.startswith("# IOC Harvester is a Binary Ninja plugin, not an installable Python distribution.\n")
    assert '[tool.pytest.ini_options]\ntestpaths = ["tests"]\naddopts = "--import-mode=importlib -q"' in pyproject
    report = pyproject.split("[tool.coverage.report]", 1)[1]
    assert 'include = ["ioc_harvester/core/*"]' in report and "fail_under = 90" in report
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for entry in ("__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/"):
        assert entry in gitignore


def test_gitattributes_forces_lf():
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"


def test_ci_matrix_is_ubuntu_and_windows_on_python_310_to_313():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "macos" not in ci.lower()
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci
    assert "fail-fast: false" in ci
    assert "python -m coverage run -m pytest tests/ -v" in ci
    assert "python -m coverage report" in ci


def test_release_workflow_uses_vector35_plugin_actions():
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "uses: Vector35/plugin_actions@v1" in release


def test_readme_documents_exactly_the_registered_commands():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for _kind, name, _description, _action in plugin.COMMANDS:
        assert name.replace("\\", " > ") in readme, name
    documented = re.findall(r"^\| `Plugins > (IOC Harvester > [^`]+)`", readme, flags=re.MULTILINE)
    assert sorted(documented) == sorted(name.replace("\\", " > ") for _k, name, _d, _a in plugin.COMMANDS)
    for key, schema in plugin.config.SETTINGS_SCHEMA.items():
        assert f"`{key}`" in readme, key
        assert f"| `{key}` | {schema['title']} |" in readme, schema["title"]


SUPERLATIVES = ("first", "only", "best", "better", "faster", "superior")


def _section(readme: str, heading: str) -> str:
    return readme.split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]


def test_longdescription_is_markdown_for_the_extension_manager(manifest):
    """A non-empty longdescription replaces the README there, whose relative links would break."""
    long = manifest["longdescription"]
    assert 100 <= len(long) < 4000
    assert "\n## Features\n" in long and "\n## Usage\n" in long
    assert "Plugins > IOC Harvester" in long and "Settings > IOC Harvester" in long
    for _kind, name, _description, _action in plugin.COMMANDS:
        command = name.split("\\")[1].rstrip(".")
        assert command in long, command
    assert "](" not in long  # no links, so nothing can be relative
    lowered = long.lower()
    assert not [word for word in SUPERLATIVES if re.search(rf"\b{word}\b", lowered)]


def test_manifest_formatting(manifest):
    """UTF-8 without BOM, 2-space indent, non-ASCII kept, one trailing newline: exactly what the writer produces."""
    expected = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    assert (ROOT / "plugin.json").read_bytes() == expected


def test_no_third_party_data_is_bundled():
    assert not (ROOT / "ioc_harvester" / "core" / "tld_data.py").exists()
    assert not (ROOT / "tools" / "gen_tld_data.py").exists()
    provenance = (ROOT / "ioc_harvester" / "core" / "PROVENANCE.md").read_text(encoding="utf-8")
    assert "No third-party code or data is bundled" in provenance
    for name in ("NON_PUBLIC_TLDS", "SPECIAL_USE_TLDS", "COMMON_TLDS", "FILE_EXTENSIONS", "AMBIGUOUS_TLDS",
                 "CODE_PREFIXES"):
        assert name in provenance, name
    tests_provenance = (ROOT / "tests" / "PROVENANCE.md").read_text(encoding="utf-8")
    assert "No fixture files are bundled" in tests_provenance
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "No third-party code or data is bundled" in readme
    limitations = " ".join(_section(readme, "Limitations").split())
    assert "No list of delegated top-level domains is bundled" in limitations
    assert readme.endswith("\n## License\n\nMIT, see [LICENSE](LICENSE).\n")
    skipped = {".git", "__pycache__", ".pytest_cache", "htmlcov"}
    for path in ROOT.rglob("*"):
        if path.is_file() and not skipped & set(path.relative_to(ROOT).parts) and path.name != ".coverage":
            assert path.stat().st_size <= 64 * 1024, path


def test_readme_prior_art_credits_the_established_tools_humbly():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    flat = " ".join(_section(readme, "Prior art").split())
    credits = [
        ("https://github.com/InQuest/iocextract", "InQuest Labs", "GPL-2.0"),
        ("https://github.com/fhightower/ioc-finder", "Floyd Hightower", "LGPL-3.0"),
        ("https://github.com/microsoft/msticpy", "Microsoft", "MIT"),
        ("https://github.com/gchq/CyberChef", "GCHQ", "Apache-2.0"),
    ]
    for url, author, license_name in credits:
        assert f"]({url}) by {author} ({license_name})" in flat, url
    assert "No code from these projects is used; this implementation follows the public specifications" in flat
    assert "not affiliated with or endorsed by" in flat
    assert "BIP 173 (Pieter Wuille and Greg Maxwell)" in flat and "BIP 350 (Pieter Wuille)" in flat
    assert "thanks" in flat
    lowered = flat.lower()
    assert not [word for word in SUPERLATIVES if re.search(rf"\b{word}\b", lowered)]


def test_readme_documents_the_settings_migration():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    flat = " ".join(_section(readme, "Settings").split())
    assert "`iocHarvester`" in flat and "`aliases`" in flat
    assert "`iocHarvester.minConfidence`" in flat
