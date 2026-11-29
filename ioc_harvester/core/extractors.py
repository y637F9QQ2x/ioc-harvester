"""Regex-driven IOC extractors with validation.

Every extractor accepts ``str`` (``bytes``-like input is decoded as Latin-1 so
character offsets equal byte offsets) and returns :class:`IOC` objects whose
``offset`` is the character index of ``raw`` in the scanned text::

    text[ioc.offset : ioc.offset + len(ioc.raw)] == ioc.raw

All patterns are ASCII-only, linear-time (no nested ambiguous quantifiers) and
bounded by hard caps. Extractors never raise because of the *content* of the
text; they raise :class:`ParseError` only for invalid arguments.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable

from . import validators as _v
from .errors import ParseError
from .models import IOC, normalize_types, sort_iocs, validate_confidence

__all__ = [
    "MAX_RESULTS",
    "MAX_TEXT_LENGTH",
    "extract_all",
    "extract_btc_addresses",
    "extract_domains",
    "extract_emails",
    "extract_file_paths",
    "extract_hashes",
    "extract_ipv4",
    "extract_ipv6",
    "extract_registry_keys",
    "extract_urls",
]

#: Hard cap on the length of one text passed to an extractor.
MAX_TEXT_LENGTH = 32 * 1024 * 1024
#: Default (and maximum) number of results returned by one extractor call.
MAX_RESULTS = 100_000
#: Maximum length of the part of a URL after ``scheme://``.
MAX_URL_BODY = 2048
MAX_PATH_LENGTH = 1024
MAX_REGISTRY_LENGTH = 1024
MAX_SEGMENTS = 64

_WORD_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
_PATH_TRAILING_PUNCT = frozenset(".,;:!?")
_URL_TRAILING_PUNCT = frozenset(".,;:!?*")


# --------------------------------------------------------------------------
# argument handling
# --------------------------------------------------------------------------


def _coerce_text(text: object) -> str:
    if isinstance(text, str):
        value = text
    elif isinstance(text, (bytes, bytearray, memoryview)):
        raw = bytes(text)
        if len(raw) > MAX_TEXT_LENGTH:
            raise ParseError(f"text longer than {MAX_TEXT_LENGTH} characters")
        value = raw.decode("latin-1")
    else:
        raise ParseError(f"text must be str or bytes-like, not {type(text).__name__}")
    if len(value) > MAX_TEXT_LENGTH:
        raise ParseError(f"text longer than {MAX_TEXT_LENGTH} characters")
    return value


def _check_limit(limit: object) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 0 <= limit <= MAX_RESULTS:
        raise ParseError(f"limit must be an int between 0 and {MAX_RESULTS}")
    return limit


def _check_flag(name: str, value: object) -> bool:
    if not isinstance(value, bool):
        raise ParseError(f"{name} must be a bool")
    return value


#: Filter applied to each candidate before it counts toward an extractor's ``limit``.
_Accept = Callable[[IOC], bool]


def _keep_all(_ioc: IOC) -> bool:
    return True


# --------------------------------------------------------------------------
# IPv4
# --------------------------------------------------------------------------

_IPV4_RE = re.compile(r"(?<![0-9]\.)\b([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b(?!\.[0-9])", re.ASCII)


def _ipv4_impl(s: str, public_only: bool, limit: int, accept: _Accept = _keep_all) -> list[IOC]:
    out: list[IOC] = []
    if not limit or "." not in s:
        return out
    for match in _IPV4_RE.finditer(s):
        raw = match.group(1)
        try:
            value = _v.ipv4_to_int(raw)
        except ParseError:
            continue
        if value >> 24 == 0 or value == 0xFFFFFFFF:
            continue  # 0.0.0.0/8 and limited broadcast never identify a host
        public = _v.ipv4_category(value) is None
        if public_only and not public:
            continue
        if not public or value & 0xFF == 0:
            confidence = 0.5  # non-routable, or a network/version-like x.y.z.0
        else:
            confidence = 0.8
        ioc = IOC("ipv4", raw, match.start(1), confidence, raw)
        if accept(ioc):
            out.append(ioc)
            if len(out) >= limit:
                break
    return out


def extract_ipv4(text: str, *, public_only: bool = False, limit: int = MAX_RESULTS) -> list[IOC]:
    """Dotted-quad IPv4 addresses with every octet validated (0-255, no leading zeros).

    Addresses inside longer dotted-number runs (versions, OIDs), in ``0.0.0.0/8``
    and ``255.255.255.255`` are skipped. ``public_only=True`` also drops
    private, loopback, link-local, documentation, multicast and reserved ranges.
    """
    return _ipv4_impl(_coerce_text(text), _check_flag("public_only", public_only), _check_limit(limit))


# --------------------------------------------------------------------------
# IPv6
# --------------------------------------------------------------------------

_IPV6_RE = re.compile(r"(?<![0-9A-Za-z_:.])(?=[0-9A-Fa-f.]*:)[0-9A-Fa-f:.]+", re.ASCII)


def _ipv6_value(candidate: str) -> tuple[int, str] | None:
    try:
        return _v.ipv6_to_int(candidate), candidate
    except ParseError:
        pass
    if candidate.endswith(":") and not candidate.endswith("::"):
        trimmed = candidate[:-1]  # "fe80::1:" at the end of a sentence
        try:
            return _v.ipv6_to_int(trimmed), trimmed
        except ParseError:
            return None
    return None


def _ipv6_impl(s: str, public_only: bool, limit: int, accept: _Accept = _keep_all) -> list[IOC]:
    out: list[IOC] = []
    if not limit or s.count(":") < 2:
        return out
    length = len(s)
    for match in _IPV6_RE.finditer(s):
        start, end = match.span()
        if end < length and s[end] in _WORD_CHARS:
            continue  # glued to a word: "::1x", "fe80::zz"
        candidate = match.group()
        stripped = candidate.lstrip(".")
        start += len(candidate) - len(stripped)
        candidate = stripped.rstrip(".")
        if len(candidate) > 45 or candidate.count(":") < 2:
            continue
        if not any(char not in ":." for char in candidate):
            continue
        parsed = _ipv6_value(candidate)
        if parsed is None:
            continue
        value, raw = parsed
        if value == 0:
            continue  # the unspecified address "::"
        public = _v.is_public_ipv6_int(value)
        if public_only and not public:
            continue
        ioc = IOC("ipv6", _v.ipv6_compress(value), start, 0.7 if public else 0.5, raw)
        if accept(ioc):
            out.append(ioc)
            if len(out) >= limit:
                break
    return out


def extract_ipv6(text: str, *, public_only: bool = False, limit: int = MAX_RESULTS) -> list[IOC]:
    """Full and compressed IPv6 addresses (with optional dotted IPv4 tail).

    Values are normalized to RFC 5952 form. Candidates glued to letters or
    identifiers (``std::string``, ``Foo::Bar``) and ``::`` itself are skipped.
    ``public_only=True`` keeps only global unicast, non-documentation addresses.
    """
    return _ipv6_impl(_coerce_text(text), _check_flag("public_only", public_only), _check_limit(limit))


# --------------------------------------------------------------------------
# Domains
# --------------------------------------------------------------------------

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_TLD = r"(?:xn--[A-Za-z0-9-]{1,59}|[A-Za-z]{2,63})"
_HOST = r"(?:" + _LABEL + r"\.){1,126}" + _TLD
_HOST_END = r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9-])"
_DOMAIN_RE = re.compile(r"(?<![A-Za-z0-9_.-])(" + _HOST + r")" + _HOST_END, re.ASCII)

#: TLDs that are also common file extensions (README.md, libc.so, setup.py, ...).
AMBIGUOUS_TLDS: frozenset[str] = frozenset(
    {
        "cab", "car", "cat", "cc", "java", "md", "mm", "mo", "mov", "pid", "pl",
        "pm", "properties", "ps", "py", "rs", "run", "sh", "so", "zip",
    }
)  # fmt: skip

#: First labels that usually mean a code expression (``window.top``, ``this.data``).
CODE_PREFIXES: frozenset[str] = frozenset(
    {
        "android", "args", "array", "config", "console", "context", "ctx", "data",
        "document", "element", "err", "error", "event", "exports", "global", "item",
        "java", "javax", "json", "math", "microsoft", "module", "navigator", "node",
        "obj", "object", "options", "params", "process", "props", "req", "request",
        "res", "response", "result", "self", "settings", "state", "std", "string",
        "system", "this", "value", "window",
    }
)  # fmt: skip


def _preceded_by_path_separator(s: str, start: int) -> bool:
    if start == 0:
        return False
    previous = s[start - 1]
    if previous == "\\":
        return True
    if previous == "/":
        return not (start >= 2 and s[start - 2] == "/")
    return False


def _domain_confidence(raw: str, labels: list[str]) -> float:
    confidence = 0.6
    if raw != raw.lower():
        confidence = 0.35  # CamelCase is usually a namespace (System.Net)
    if labels[-1] in AMBIGUOUS_TLDS:
        confidence = min(confidence, 0.25)
    if len(labels) == 2 and labels[0] in CODE_PREFIXES:
        confidence = min(confidence, 0.25)
    return confidence


def _domains_impl(s: str, tld_set: frozenset[str], limit: int, accept: _Accept = _keep_all) -> list[IOC]:
    out: list[IOC] = []
    if not limit or "." not in s:
        return out
    for match in _DOMAIN_RE.finditer(s):
        raw = match.group(1)
        start = match.start(1)
        if len(raw) > 253 or _preceded_by_path_separator(s, start):
            continue
        value = raw.lower()
        labels = value.split(".")
        if labels[-1] not in tld_set:
            continue
        ioc = IOC("domain", value, start, _domain_confidence(raw, labels), raw)
        if accept(ioc):
            out.append(ioc)
            if len(out) >= limit:
                break
    return out


def extract_domains(
    text: str, tlds: Iterable[str] | None = None, *, limit: int = MAX_RESULTS
) -> list[IOC]:
    """Host names whose last label is in ``tlds`` (default: :data:`validators.TLD_SET`).

    Values are lowercased. Names that are path components (preceded by ``\\`` or
    a single ``/``) are skipped. Internationalized names are matched only in
    punycode (``xn--``) form.
    """
    return _domains_impl(_coerce_text(text), _v.normalize_tlds(tlds), _check_limit(limit))


# --------------------------------------------------------------------------
# URLs
# --------------------------------------------------------------------------

_URL_SCHEME_RE = re.compile(r"([Hh][Tt][Tt][Pp][Ss]?)://", re.ASCII)
_URL_BODY_RE = re.compile(
    r"[A-Za-z0-9\-._~:/?#\[\]@!$&()*+,;=%]{0," + str(MAX_URL_BODY + 1) + "}", re.ASCII
)
_AUTHORITY_END_RE = re.compile(r"[/?#]")
_DIGITS = frozenset("0123456789")


def _trim_url_tail(body: str) -> str:
    end = len(body)
    open_paren, close_paren = body.count("("), body.count(")")
    open_bracket, close_bracket = body.count("["), body.count("]")
    while end:
        char = body[end - 1]
        if char in _URL_TRAILING_PUNCT:
            end -= 1
        elif char == ")" and close_paren > open_paren:
            close_paren -= 1
            end -= 1
        elif char == "]" and close_bracket > open_bracket:
            close_bracket -= 1
            end -= 1
        else:
            break
    return body[:end]


def _valid_port(port: str) -> bool:
    if not port:
        return True  # RFC 3986 allows an empty port
    return len(port) <= 5 and _DIGITS.issuperset(port) and int(port) <= 65535


def _normalize_host(host: str, tld_set: frozenset[str]) -> str | None:
    lowered = host.lower()
    if _v.is_valid_ipv4(lowered):
        return lowered
    bare = lowered[:-1] if lowered.endswith(".") else lowered
    if _v.is_valid_hostname(bare) and "." in bare and bare.rsplit(".", 1)[1] in tld_set:
        return lowered
    return None


def _normalize_authority(authority: str, tld_set: frozenset[str]) -> str | None:
    userinfo = ""
    at = authority.rfind("@")
    if at != -1:
        userinfo, authority = authority[: at + 1], authority[at + 1 :]
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            return None
        try:
            host = "[" + _v.normalize_ipv6(authority[1:close]) + "]"
        except ParseError:
            return None
        port_part = authority[close + 1 :]
        if port_part and not (port_part[0] == ":" and _valid_port(port_part[1:])):
            return None
        return userinfo + host + port_part
    if authority.count(":") > 1:
        return None
    host, colon, port = authority.partition(":")
    if not host or not _valid_port(port):
        return None
    normalized = _normalize_host(host, tld_set)
    if normalized is None:
        return None
    return userinfo + normalized + colon + port


def _urls_impl(s: str, tld_set: frozenset[str], limit: int, accept: _Accept = _keep_all) -> list[IOC]:
    out: list[IOC] = []
    if not limit or "://" not in s:
        return out
    position = 0
    while len(out) < limit:
        match = _URL_SCHEME_RE.search(s, position)
        if match is None:
            break
        body_start = match.end()
        position = body_start  # keep scanning inside this URL for nested URLs
        body = _URL_BODY_RE.match(s, body_start).group()  # type: ignore[union-attr]
        if len(body) > MAX_URL_BODY:
            continue
        body = _trim_url_tail(body)
        cut = _AUTHORITY_END_RE.search(body)
        split = cut.start() if cut else len(body)
        authority = _normalize_authority(body[:split], tld_set) if split else None
        if authority is None:
            continue
        value = match.group(1).lower() + "://" + authority + body[split:]
        raw = s[match.start() : body_start + len(body)]
        ioc = IOC("url", value, match.start(), 0.9, raw)
        if accept(ioc):
            out.append(ioc)
    return out


def extract_urls(
    text: str, *, tlds: Iterable[str] | None = None, limit: int = MAX_RESULTS
) -> list[IOC]:
    """``http://`` and ``https://`` URLs whose host is a valid domain, IPv4 or [IPv6].

    Domain hosts must end in a known TLD (``tlds``, default
    :data:`validators.TLD_SET`). The scheme and host are lowercased; the path
    keeps its case. Trailing sentence punctuation and unbalanced closing
    brackets are trimmed. URLs nested in another URL are reported separately.
    """
    return _urls_impl(_coerce_text(text), _v.normalize_tlds(tlds), _check_limit(limit))


# --------------------------------------------------------------------------
# E-mail addresses
# --------------------------------------------------------------------------

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@(" + _HOST + r")" + _HOST_END, re.ASCII
)


def _emails_impl(s: str, tld_set: frozenset[str], limit: int, accept: _Accept = _keep_all) -> list[IOC]:
    out: list[IOC] = []
    if not limit or "@" not in s:
        return out
    for match in _EMAIL_RE.finditer(s):
        local, domain = match.group(1), match.group(2)
        if local[0] == "." or local[-1] == "." or ".." in local:
            continue
        if len(domain) > 253 or len(local) + 1 + len(domain) > 254:
            continue
        domain = domain.lower()
        if domain.rsplit(".", 1)[1] not in tld_set:
            continue
        ioc = IOC("email", local + "@" + domain, match.start(), 0.85, match.group(0))
        if accept(ioc):
            out.append(ioc)
            if len(out) >= limit:
                break
    return out


def extract_emails(
    text: str, tlds: Iterable[str] | None = None, *, limit: int = MAX_RESULTS
) -> list[IOC]:
    """``local@domain`` addresses; the domain must end in a known TLD.

    The domain part is lowercased; the local part keeps its case.
    """
    return _emails_impl(_coerce_text(text), _v.normalize_tlds(tlds), _check_limit(limit))


# --------------------------------------------------------------------------
# Hashes
# --------------------------------------------------------------------------

_HEX_RUN_RE = re.compile(r"(?<![A-Za-z0-9])[0-9A-Fa-f]{32,64}(?![A-Za-z0-9])", re.ASCII)
_HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
_HASH_CONFIDENCE = {"md5": 0.6, "sha1": 0.65, "sha256": 0.7}
_HEX_LETTERS = frozenset("abcdef")


def _looks_like_digest(value: str) -> bool:
    """Reject placeholder-like hex (no digits, no letters, or under 5 distinct symbols)."""
    symbols = set(value)
    return bool(symbols & _DIGITS) and bool(symbols & _HEX_LETTERS) and len(symbols) >= 5


def _hashes_impl(s: str, limit: int, accept: _Accept = _keep_all) -> list[IOC]:
    out: list[IOC] = []
    if not limit or len(s) < 32:
        return out
    for match in _HEX_RUN_RE.finditer(s):
        raw = match.group()
        kind = _HASH_TYPES.get(len(raw))
        if kind is None:
            continue
        value = raw.lower()
        if not _looks_like_digest(value):
            continue
        ioc = IOC(kind, value, match.start(), _HASH_CONFIDENCE[kind], raw)
        if accept(ioc):
            out.append(ioc)
            if len(out) >= limit:
                break
    return out


def extract_hashes(text: str, *, limit: int = MAX_RESULTS) -> list[IOC]:
    """Standalone hex strings of exactly 32 (MD5), 40 (SHA-1) or 64 (SHA-256) digits.

    Case-insensitive; values are lowercased. Runs of other lengths, runs glued
    to letters or digits, and placeholder-like strings are skipped.
    """
    return _hashes_impl(_coerce_text(text), _check_limit(limit))


# --------------------------------------------------------------------------
# Path-like scanning shared by registry keys and file paths
# --------------------------------------------------------------------------

Segment = tuple[int, int, str]


def _scan_segments(s: str, position: int, segment_re: re.Pattern[str]) -> list[Segment]:
    segments: list[Segment] = []
    while len(segments) < MAX_SEGMENTS:
        match = segment_re.match(s, position)
        if match is None:
            break
        segments.append((match.start(1), match.end(1), match.group(1)))
        position = match.end()
    return segments


def _first_space(text: str) -> int | None:
    for index, char in enumerate(text):
        if char.isspace():
            return index
    return None


def _strip_trailing_punct(text: str) -> str:
    end = len(text)
    open_paren, close_paren = text.count("("), text.count(")")
    open_bracket, close_bracket = text.count("["), text.count("]")
    while end:
        char = text[end - 1]
        if char in _PATH_TRAILING_PUNCT:
            end -= 1
        elif char == ")" and close_paren > open_paren:
            close_paren -= 1
            end -= 1
        elif char == "]" and close_bracket > open_bracket:
            close_bracket -= 1
            end -= 1
        else:
            break
    return text[:end]


_NEW_TOKEN = r"-[A-Za-z]|%[A-Za-z_]|(?i:HK(?:EY_|LM|CU|CR|CC|U))"
#: Whitespace followed by something that starts a new token -- a command-line
#: switch (``/v``, ``-Name``), a drive (``C:``), an environment variable
#: (``%APPDATA%``) or a registry hive -- means the path ended before it.
_REGISTRY_STOP_RE = re.compile(r"\s(?=/|[A-Za-z]:|" + _NEW_TOKEN + ")", re.ASCII)
_WIN_PATH_STOP_RE = re.compile(r"\s(?=" + _NEW_TOKEN + ")", re.ASCII)


def _finalize_segments(segments: list[Segment], stop_re: re.Pattern[str]) -> list[Segment]:
    """Apply the whitespace rules and trim trailing punctuation.

    Spaces are allowed inside a segment that is followed by another separator
    (``Program Files``, ``Windows NT``). The path ends at the first whitespace
    of the last segment, of a segment that ends in whitespace (``cmd.exe /c``)
    and of a segment in which ``stop_re`` finds a new token (``Run /v X``,
    ``a.exe and %TEMP%``). Unquoted command lines cannot contain spaced names,
    so cutting at the first whitespace is the safe choice there.
    """
    kept: list[Segment] = []
    for index, (start, end, text) in enumerate(segments):
        if index == len(segments) - 1 or text[-1].isspace() or stop_re.search(text):
            space = _first_space(text)
            if space is not None:
                if space:
                    kept.append((start, start + space, text[:space]))
                break
        kept.append((start, end, text))
    if kept:
        start, _end, text = kept[-1]
        stripped = _strip_trailing_punct(text)
        if stripped:
            kept[-1] = (start, start + len(stripped), stripped)
        else:
            kept.pop()
    return kept


# --------------------------------------------------------------------------
# Registry keys
# --------------------------------------------------------------------------

_REGISTRY_ROOTS = {
    "HKEY_LOCAL_MACHINE": "HKEY_LOCAL_MACHINE",
    "HKLM": "HKEY_LOCAL_MACHINE",
    "HKEY_CURRENT_USER": "HKEY_CURRENT_USER",
    "HKCU": "HKEY_CURRENT_USER",
    "HKEY_CLASSES_ROOT": "HKEY_CLASSES_ROOT",
    "HKCR": "HKEY_CLASSES_ROOT",
    "HKEY_USERS": "HKEY_USERS",
    "HKU": "HKEY_USERS",
    "HKEY_CURRENT_CONFIG": "HKEY_CURRENT_CONFIG",
    "HKCC": "HKEY_CURRENT_CONFIG",
    "HKEY_PERFORMANCE_DATA": "HKEY_PERFORMANCE_DATA",
}
_REGISTRY_ROOT_RE = re.compile(
    r"(?<![A-Za-z0-9_])(HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|"
    r"HKEY_CURRENT_CONFIG|HKEY_PERFORMANCE_DATA|HKEY_USERS|HKLM|HKCU|HKCR|HKCC|HKU)"
    r":?(?=\\)",
    re.ASCII | re.IGNORECASE,
)
_REGISTRY_SEGMENT_RE = re.compile(r"\\{1,2}([^\x00-\x1f\x7f\\\"'<>|`]{1,255})", re.ASCII)


def _registry_impl(s: str, limit: int, accept: _Accept = _keep_all) -> list[IOC]:
    out: list[IOC] = []
    if not limit or "\\" not in s:
        return out
    position = 0
    while len(out) < limit:
        match = _REGISTRY_ROOT_RE.search(s, position)
        if match is None:
            break
        position = match.end()
        segments = _finalize_segments(
            _scan_segments(s, match.end(), _REGISTRY_SEGMENT_RE), _REGISTRY_STOP_RE
        )
        if not segments:
            continue
        end = segments[-1][1]
        if end - match.start() > MAX_REGISTRY_LENGTH:
            continue
        root = _REGISTRY_ROOTS[match.group(1).upper()]
        value = root + "".join("\\" + text for _start, _end, text in segments)
        ioc = IOC("registry_key", value, match.start(), 0.85, s[match.start() : end])
        if accept(ioc):
            out.append(ioc)
        position = end
    return out


def extract_registry_keys(text: str, *, limit: int = MAX_RESULTS) -> list[IOC]:
    """Registry paths starting with a hive (``HKEY_*``, ``HKLM``, ``HKCU``, ``HKCR``, ``HKU``, ``HKCC``).

    At least one subkey is required. Hives are expanded to their full name in
    ``value`` (as STIX requires), doubled backslashes are collapsed, and the
    PowerShell drive form ``HKLM:\\`` is accepted.
    """
    return _registry_impl(_coerce_text(text), _check_limit(limit))


# --------------------------------------------------------------------------
# File paths
# --------------------------------------------------------------------------

_WIN_SEGMENT_CHARS = r"[^\x00-\x1f\x7f\\/:?\"<>|'`]"
_WIN_SEGMENT_RE = re.compile(r"(?:\\{1,2}|/)(" + _WIN_SEGMENT_CHARS + r"{1,255})", re.ASCII)
_UNC_SEGMENT_RE = re.compile(r"\\(" + _WIN_SEGMENT_CHARS + r"{1,255})", re.ASCII)
_DRIVE_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z]):(?=[\\/])", re.ASCII)
_UNC_RE = re.compile(r"(?<![\\A-Za-z0-9])\\\\([A-Za-z0-9._$-]{1,255})(?=\\)", re.ASCII)
_ENV_RE = re.compile(
    r"(?<![A-Za-z0-9%])%([A-Za-z_][A-Za-z0-9_]{0,63}(?:\(x86\))?)%(?=[\\/])", re.ASCII
)
_UNIX_SEGMENT_CLASS = r"[A-Za-z0-9._+~%@,=$-]"
_UNIX_SEGMENT_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+~%@,=$-"
)
_UNIX_LOOKBEHIND = r"(?<![A-Za-z0-9_.:/\\~%$@+-])"
_UNIX_RE = re.compile(
    _UNIX_LOOKBEHIND + r"((?:/" + _UNIX_SEGMENT_CLASS + r"{1,255}){2,64})", re.ASCII
)
_HOME_RE = re.compile(
    _UNIX_LOOKBEHIND + r"(~(?:/" + _UNIX_SEGMENT_CLASS + r"{1,255}){1,64})", re.ASCII
)


def _windows_paths(
    s: str,
    prefix_re: re.Pattern[str],
    segment_re: re.Pattern[str],
    kind: str,
    limit: int,
    accept: _Accept = _keep_all,
) -> list[IOC]:
    out: list[IOC] = []
    position = 0
    while len(out) < limit:
        match = prefix_re.search(s, position)
        if match is None:
            break
        position = match.end()
        segments = _finalize_segments(_scan_segments(s, match.end(), segment_re), _WIN_PATH_STOP_RE)
        if not segments:
            continue
        end = segments[-1][1]
        if end - match.start() > MAX_PATH_LENGTH:
            continue
        if kind == "drive":
            prefix = match.group(1) + ":"
        elif kind == "unc":
            prefix = "\\\\" + match.group(1)
        else:
            prefix = "%" + match.group(1) + "%"
        value = prefix + "".join("\\" + text for _start, _end, text in segments)
        ioc = IOC("file_path", value, match.start(), 0.75, s[match.start() : end])
        if accept(ioc):
            out.append(ioc)
        position = end
    return out


def _unix_paths(
    s: str, pattern: re.Pattern[str], min_slashes: int, limit: int, accept: _Accept = _keep_all
) -> list[IOC]:
    out: list[IOC] = []
    length = len(s)
    for match in pattern.finditer(s):
        start, end = match.span(1)
        if end < length:
            following = s[end]
            if following in _UNIX_SEGMENT_CHARS:
                continue  # segment longer than 255 characters
            if following == "/" and end + 1 < length and s[end + 1] in _UNIX_SEGMENT_CHARS:
                continue  # more than 64 segments
        while end > start and s[end - 1] in "./,":
            end -= 1
        raw = s[start:end]
        if raw.count("/") < min_slashes or "//" in raw or len(raw) > MAX_PATH_LENGTH:
            continue
        if not any(char.isalpha() for char in raw):
            continue  # "/2023/12/31" is a date, not a path
        ioc = IOC("file_path", raw, start, 0.6, raw)
        if accept(ioc):
            out.append(ioc)
            if len(out) >= limit:
                break
    return out


def _file_paths_impl(s: str, limit: int, accept: _Accept = _keep_all) -> list[IOC]:
    if not limit:
        return []
    found: list[IOC] = []
    if "\\" in s or "/" in s:
        if ":" in s:
            found += _windows_paths(s, _DRIVE_RE, _WIN_SEGMENT_RE, "drive", limit, accept)
        if "\\\\" in s:
            found += _windows_paths(s, _UNC_RE, _UNC_SEGMENT_RE, "unc", limit, accept)
        if "%" in s:
            found += _windows_paths(s, _ENV_RE, _WIN_SEGMENT_RE, "env", limit, accept)
    if "/" in s:
        found += _unix_paths(s, _UNIX_RE, 2, limit, accept)
        if "~/" in s:
            found += _unix_paths(s, _HOME_RE, 1, limit, accept)
    return sort_iocs(found)[:limit]


def extract_file_paths(text: str, *, limit: int = MAX_RESULTS) -> list[IOC]:
    """Windows and Unix style paths.

    Windows: drive paths (``C:\\...`` or ``C:/...``), UNC and device paths
    (``\\\\server\\share``, ``\\\\.\\pipe\\name``) and environment-variable paths
    (``%APPDATA%\\...``); separators are normalized to ``\\``. Unix: absolute paths
    with at least two segments (``/etc/passwd``) and home paths (``~/.ssh/id_rsa``).
    """
    return _file_paths_impl(_coerce_text(text), _check_limit(limit))


# --------------------------------------------------------------------------
# Bitcoin addresses
# --------------------------------------------------------------------------

_BASE58_ADDRESS_RE = re.compile(
    r"(?<![A-Za-z0-9])[13][1-9A-HJ-NP-Za-km-z]{25,33}(?![A-Za-z0-9])", re.ASCII
)
_BECH32_ADDRESS_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:bc1[02-9ac-hj-np-z]{8,87}|BC1[02-9AC-HJ-NP-Z]{8,87})(?![A-Za-z0-9])",
    re.ASCII,
)


def _btc_impl(s: str, limit: int, accept: _Accept = _keep_all) -> list[IOC]:
    out: list[IOC] = []
    if not limit or len(s) < 14:
        return out
    for match in _BASE58_ADDRESS_RE.finditer(s):
        raw = match.group()
        if _v.is_btc_address(raw):
            ioc = IOC("btc_address", raw, match.start(), 0.95, raw)
            if accept(ioc):
                out.append(ioc)
                if len(out) >= limit:
                    return out
    for match in _BECH32_ADDRESS_RE.finditer(s):
        raw = match.group()
        if _v.is_btc_address(raw):
            ioc = IOC("btc_address", raw.lower(), match.start(), 0.95, raw)
            if accept(ioc):
                out.append(ioc)
                if len(out) >= limit:
                    break
    return sort_iocs(out)


def extract_btc_addresses(text: str, *, limit: int = MAX_RESULTS) -> list[IOC]:
    """Mainnet Bitcoin addresses that pass checksum validation.

    Legacy ``1...``/``3...`` addresses are verified with Base58Check
    (SHA256(SHA256(payload))[:4]); ``bc1...`` SegWit addresses with the
    Bech32/Bech32m checksum.
    """
    return _btc_impl(_coerce_text(text), _check_limit(limit))


# --------------------------------------------------------------------------
# Everything at once
# --------------------------------------------------------------------------

_Family = Callable[[str, frozenset[str], bool, int, _Accept], list[IOC]]

_FAMILIES: tuple[tuple[frozenset[str], _Family], ...] = (
    (frozenset({"url"}), lambda s, t, p, n, a: _urls_impl(s, t, n, a)),
    (frozenset({"domain"}), lambda s, t, p, n, a: _domains_impl(s, t, n, a)),
    (frozenset({"ipv4"}), lambda s, t, p, n, a: _ipv4_impl(s, p, n, a)),
    (frozenset({"ipv6"}), lambda s, t, p, n, a: _ipv6_impl(s, p, n, a)),
    (frozenset({"email"}), lambda s, t, p, n, a: _emails_impl(s, t, n, a)),
    (frozenset({"btc_address"}), lambda s, t, p, n, a: _btc_impl(s, n, a)),
    (frozenset({"md5", "sha1", "sha256"}), lambda s, t, p, n, a: _hashes_impl(s, n, a)),
    (frozenset({"registry_key"}), lambda s, t, p, n, a: _registry_impl(s, n, a)),
    (frozenset({"file_path"}), lambda s, t, p, n, a: _file_paths_impl(s, n, a)),
)


def extract_all(
    text: str,
    *,
    types: Iterable[str] | None = None,
    tlds: Iterable[str] | None = None,
    public_only: bool = False,
    min_confidence: float = 0.0,
    limit: int = MAX_RESULTS,
    accept: Callable[[IOC], bool] | None = None,
) -> list[IOC]:
    """Run every selected extractor and return the results sorted by offset.

    ``types`` restricts the IOC types (names from :data:`models.IOC_TYPES`),
    ``tlds`` replaces the TLD set for domains, URLs and e-mail addresses, and
    ``min_confidence`` drops weaker results. ``accept``, when given, is called
    once for every candidate that passes those filters and drops it by
    returning False. ``limit`` caps the total count of results that pass
    every filter.
    """
    s = _coerce_text(text)
    wanted = normalize_types(types)
    tld_set = _v.normalize_tlds(tlds)
    public = _check_flag("public_only", public_only)
    threshold = validate_confidence(min_confidence)
    cap = _check_limit(limit)
    if accept is not None and not callable(accept):
        raise ParseError("accept must be callable or None")

    def keep(ioc: IOC) -> bool:
        # Filtering inside the extractors lets ``limit`` count only kept results.
        return ioc.type in wanted and ioc.confidence >= threshold and (accept is None or bool(accept(ioc)))

    results: list[IOC] = []
    for family_types, run in _FAMILIES:
        remaining = cap - len(results)
        if remaining <= 0:
            break
        if wanted & family_types:
            results.extend(run(s, tld_set, public, remaining, keep))
    return sort_iocs(results)
