"""Static checks of the repository's engineering rules (no plugin code is executed)."""

from __future__ import annotations

import ast
import codecs
import io
import os
import re
import tokenize
import unicodedata

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "ioc_harvester")
SKIPPED_DIRECTORIES = ("__pycache__", ".pytest_cache", ".git", ".venv", "venv", "htmlcov", "build", "dist")


def _python_files(base: str) -> list:
    found = []
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = sorted(name for name in subdirectories if name not in SKIPPED_DIRECTORIES)
        found.extend(os.path.join(directory, name) for name in sorted(files) if name.endswith(".py"))
    return found


PACKAGE_FILES = [os.path.join(ROOT, "__init__.py")] + _python_files(PACKAGE)
CORE_FILES = _python_files(os.path.join(PACKAGE, "core"))
TEST_FILES = _python_files(os.path.join(ROOT, "tests"))
TOOLS_FILES = _python_files(os.path.join(ROOT, "tools"))
ALL_FILES = PACKAGE_FILES + TEST_FILES + TOOLS_FILES


def _rel(path: str) -> str:
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def _source(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _tree(path: str) -> ast.Module:
    return ast.parse(_source(path), filename=path)


def _imports(tree: ast.AST) -> list:
    result = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.extend((0, alias.name, []) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            result.append((node.level, node.module or "", [alias.name for alias in node.names]))
    return result


# --------------------------------------------------------------------------
# No dynamic code, processes, network or file deletion
# --------------------------------------------------------------------------

DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
DANGEROUS_MODULES = {"subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "xmlrpc",
                     "requests", "pickle", "marshal", "shelve", "ctypes", "multiprocessing", "webbrowser", "asyncio"}
DANGEROUS_OS = {"system", "popen", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp",
                "spawnvpe", "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
                "startfile", "fork", "forkpty", "remove", "unlink", "removedirs", "rmdir"}


@pytest.mark.parametrize("path", PACKAGE_FILES + TOOLS_FILES, ids=_rel)
def test_no_dynamic_code_processes_network_or_telemetry(path):
    tree = _tree(path)
    for level, module, _ in _imports(tree):
        assert level or module.split(".")[0] not in DANGEROUS_MODULES, f"{_rel(path)} imports {module}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in DANGEROUS_CALLS, f"{_rel(path)}:{node.lineno} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                if func.value.id == "os":
                    assert func.attr not in DANGEROUS_OS, f"{_rel(path)}:{node.lineno} calls os.{func.attr}"
                if func.value.id == "importlib":
                    assert func.attr != "import_module", f"{_rel(path)}:{node.lineno}"


# --------------------------------------------------------------------------
# Core purity
# --------------------------------------------------------------------------


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_does_no_file_io(path):
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "open", f"{_rel(path)}:{node.lineno} opens a file"
        if isinstance(node, ast.Attribute):
            assert node.attr not in ("write_text", "write_bytes", "read_text", "read_bytes", "mkdir"), _rel(path)


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_has_no_module_level_mutable_state(path):
    """Module-level names in the core are bound once to immutable values (or functions/classes)."""
    tree = _tree(path)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        if names == ["__all__"]:
            continue
        assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), (
            f"{_rel(path)}:{node.lineno} binds a mutable container at module level")
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            assert value.func.id not in {"list", "dict", "set", "bytearray", "defaultdict"}, f"{_rel(path)}:{node.lineno}"
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Global), f"{_rel(path)}:{node.lineno} uses global state"
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == "__all__":
            raise AssertionError(f"{_rel(path)} extends __all__ at run time")
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = node.id if isinstance(node, ast.Name) else node.attr
            assert name not in ("lru_cache", "cache"), f"{_rel(path)}:{node.lineno} keeps a process-wide cache"


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_raises_only_its_own_errors_or_argument_errors(path):
    allowed = {"ParseError", "HarvestCancelled", "TypeError", "ValueError"}
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Raise) and node.exc is not None:
            target = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            name = target.id if isinstance(target, ast.Name) else getattr(target, "attr", "")
            assert name in allowed, f"{_rel(path)}:{node.lineno} raises {name}"


# --------------------------------------------------------------------------
# Python 3.10 compatibility
# --------------------------------------------------------------------------


@pytest.mark.parametrize("path", ALL_FILES, ids=_rel)
def test_sources_parse_with_the_python_310_grammar(path):
    ast.parse(_source(path), filename=path, feature_version=(3, 10))


NEWER_NAMES = {
    ("typing", "Self"), ("typing", "override"), ("typing", "Never"), ("typing", "LiteralString"),
    ("typing", "assert_never"), ("typing", "reveal_type"), ("typing", "TypeVarTuple"), ("typing", "Unpack"),
    ("typing", "TypeAliasType"), ("datetime", "UTC"), ("itertools", "batched"), ("enum", "StrEnum"),
    ("contextlib", "chdir"), ("hashlib", "file_digest"), ("asyncio", "TaskGroup"),
}


@pytest.mark.parametrize("path", ALL_FILES, ids=_rel)
def test_no_apis_newer_than_python_310(path):
    tree = _tree(path)
    for _, module, names in _imports(tree):
        assert module.split(".")[0] != "tomllib", f"{_rel(path)} imports tomllib"
        for name in names:
            assert (module, name) not in NEWER_NAMES, f"{_rel(path)} imports {module}.{name}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in NEWER_NAMES, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assert not getattr(node, "type_params", None), f"{_rel(path)}:{node.lineno} uses PEP 695 generics"
        assert type(node).__name__ not in {"TypeAlias", "TryStar"}, f"{_rel(path)}:{node.lineno}"


def _quote(token_text: str) -> str:
    return token_text.lstrip("rRbBuUfF")[:1]


@pytest.mark.skipif(not hasattr(tokenize, "FSTRING_START"),
                    reason="Python < 3.12 already refuses to compile PEP 701 f-strings")
@pytest.mark.parametrize("path", ALL_FILES, ids=_rel)
def test_fstrings_are_python_310_compatible(path):
    """No PEP 701 f-strings: no reused quote character or backslash inside a replacement field."""
    problems = []
    quotes = []
    for token in tokenize.generate_tokens(io.StringIO(_source(path)).readline):
        if token.type == tokenize.FSTRING_START:
            if quotes and _quote(token.string) == quotes[-1]:
                problems.append((token.start, token.string))
            quotes.append(_quote(token.string))
        elif token.type == tokenize.FSTRING_END and quotes:
            quotes.pop()
        elif quotes and token.type == tokenize.STRING:
            if _quote(token.string) == quotes[-1] or "\\" in token.string:
                problems.append((token.start, token.string))
    assert not problems, problems


@pytest.mark.parametrize("path", ALL_FILES, ids=_rel)
def test_modules_with_code_postpone_annotations(path):
    tree = _tree(path)
    if not any(isinstance(node, (ast.FunctionDef, ast.ClassDef)) for node in tree.body):
        return
    assert any(isinstance(node, ast.ImportFrom) and node.module == "__future__" and
               any(a.name == "annotations" for a in node.names) for node in tree.body), _rel(path)


# --------------------------------------------------------------------------
# Text files, attribution and the entry point
# --------------------------------------------------------------------------


@pytest.mark.parametrize("path", ALL_FILES, ids=_rel)
def test_no_invisible_or_bidi_characters_in_sources(path):
    text = _source(path)
    assert not [(i, hex(ord(c))) for i, c in enumerate(text) if unicodedata.category(c) == "Cf"]


def test_text_files_are_utf8_lf_without_bom():
    checked = 0
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in SKIPPED_DIRECTORIES]
        for name in files:
            if name.endswith((".py", ".md", ".json", ".toml", ".yml")) or \
                    name in ("LICENSE", ".gitignore", ".gitattributes"):
                with open(os.path.join(directory, name), "rb") as handle:
                    raw = handle.read()
                assert not raw.startswith(b"\xef\xbb\xbf"), name
                assert b"\r" not in raw, f"{name} has CR line endings"
                raw.decode("utf-8")
                checked += 1
    assert checked > 20


ATTRIBUTION_PHRASES = tuple(codecs.decode(phrase, "rot13") for phrase in (
    "pb-nhguberq-ol", "trarengrq jvgu pynhqr", "naguebcvp", "pynhqr.nv"))
"""Stored in ROT13 so that this file does not contain the phrases itself."""


def test_no_ai_attribution_anywhere():
    paths = ALL_FILES + [os.path.join(ROOT, name) for name in ("README.md", "plugin.json", "pyproject.toml",
                                                              "LICENSE")]
    paths.append(os.path.join(PACKAGE, "core", "PROVENANCE.md"))
    paths.append(os.path.join(ROOT, "tests", "PROVENANCE.md"))
    for path in paths:
        lowered = _source(path).lower()
        for phrase in ATTRIBUTION_PHRASES:
            assert phrase not in lowered, f"{_rel(path)} mentions {phrase!r}"


PERSONAL_PATHS = (
    re.compile(r"(?i)\b[a-z]:(?:/|\\{1,2})(?:code|dev|git|projects?|repos?|source|src|tools|work)(?:/|\\)"),
    re.compile(r"(?i)\b[a-z]:(?:/|\\{1,2})users(?:/|\\{1,2})(?!public\b|default\b|\*|\\)"),
    re.compile(r"(?<![\w.])/(?:home|Users)/[A-Za-z]"),
)


def test_no_personal_or_machine_paths_in_shipped_files():
    """Test data may use generic paths (C:\\Users\\Public, C:\\Users\\*), never a real user's or machine's."""
    checked = 0
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in SKIPPED_DIRECTORIES]
        for name in files:
            if name.endswith((".py", ".md", ".json", ".toml", ".yml")) or name in ("LICENSE", ".gitignore"):
                path = os.path.join(directory, name)
                text = _source(path)
                for pattern in PERSONAL_PATHS:
                    assert not pattern.search(text), f"{_rel(path)}: {pattern.search(text).group()!r}"
                checked += 1
    assert checked > 20


def test_no_author_byline_in_the_readme():
    """The author's name belongs in LICENSE and the plugin.json author field only, never in README prose."""
    readme = _source(os.path.join(ROOT, "README.md"))
    assert "Kazuma Matsumoto" not in readme and "Matsumoto" not in readme
    license_section = readme.split("\n## License\n", 1)[1]
    assert license_section.lstrip().startswith("MIT, see [LICENSE](LICENSE).")


def test_entry_point_reraises_import_errors_other_than_a_missing_binaryninja():
    tree = _tree(os.path.join(ROOT, "__init__.py"))
    (block,) = [node for node in tree.body if isinstance(node, ast.Try)]
    first = block.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1 and first.module == "ioc_harvester.plugin"
    assert [(alias.name, alias.asname) for alias in first.names] == [("register", "_r")]
    call = block.body[1]
    assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call) and call.value.func.id == "_r"
    (handler,) = block.handlers
    assert isinstance(handler.type, ast.Name) and handler.type.id == "ImportError" and handler.name == "_exc"
    (guard,) = handler.body
    assert isinstance(guard, ast.If) and not guard.orelse
    assert ast.unparse(guard.test) == "__package__ and (_exc.name or '').partition('.')[0] != 'binaryninja'"
    assert len(guard.body) == 1 and isinstance(guard.body[0], ast.Raise) and guard.body[0].exc is None
