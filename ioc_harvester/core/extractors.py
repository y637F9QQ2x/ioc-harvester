"""Regex-driven IOC extractors with validation.

Every extractor accepts ``str`` (``bytes``-like input is decoded as Latin-1 so
character offsets equal byte offsets) and returns :class:`IOC` objects whose
``offset`` is the character index of ``raw`` in the scanned text::

    text[ioc.offset : ioc.offset + len(ioc.raw)] == ioc.raw

All patterns are ASCII-only, linear-time (no nested ambiguous quantifiers) and
bounded by hard caps. Extractors never raise because of the *content* of the
text; they raise :class:`ParseError` only for invalid arguments.

Long texts are scanned in windows of :data:`SCAN_WINDOW` characters, so no
single regex call holds the GIL for long; the results are identical to one
scan over the whole text.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from types import MappingProxyType

from . import validators as _v
from .errors import HarvestCancelled, ParseError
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
# Windowed scanning and cancellation
# --------------------------------------------------------------------------

#: Start positions covered by one regex call over a long text. Each call holds
#: the GIL, so a whole 32 Mi-character text is never scanned in one call.
SCAN_WINDOW = 1 << 20
#: How far past its window one regex call may read. Every windowed pattern's
#: longest match plus its lookahead is shorter: IPv4 15+2, hash 64+1, Base58
#: 34+1, Bech32 90+1, domain 8127+2, e-mail 8192+2, Unix path 16384, home path
#: 16385, URL scheme 8, registry hive 22+1, drive 2+1, UNC 257+1, environment
#: variable 71+1 and IPv6 4096 (its lookahead stays inside those 4096).
_SCAN_REACH = 1 << 15
#: Characters scanned between two calls of ``should_cancel``.
_POLL_INTERVAL = 1 << 18

#: Receives the current scan position; raises :class:`HarvestCancelled` to stop.
_Tick = Callable[[int], None]
#: Receives ``(type, confidence)`` of a candidate dropped for exceeding a length cap.
_Oversize = Callable[[str, float], None]


class _Ticker:
    """Per-call cancellation check: polls ``should_cancel`` once per :data:`_POLL_INTERVAL` characters."""

    __slots__ = ("_mark", "_should_cancel")

    def __init__(self, should_cancel: Callable[[], bool]) -> None:
        self._should_cancel = should_cancel
        self._mark = 0

    def __call__(self, position: int) -> None:
        if position < self._mark:
            self._mark = position  # the next pattern starts again at the beginning
        elif position - self._mark >= _POLL_INTERVAL:
            self._mark = position
            if self._should_cancel():
                raise HarvestCancelled("extraction cancelled by the caller")


def _finditer(pattern: re.Pattern[str], s: str, tick: _Tick | None = None) -> Iterator[re.Match[str]]:
    """The matches of ``pattern.finditer(s)``, found one window at a time.

    ``re`` evaluates lookbehind and ``\\b`` against the characters before
    ``pos``, and every call may read :data:`_SCAN_REACH` characters past its
    window, more than any windowed pattern's longest match plus lookahead. The
    matches that start inside a window are therefore exactly those of one
    unbounded call, and the next window resumes where that call would.
    """
    size = len(s)
    position = 0
    while True:
        window = position + SCAN_WINDOW
        if window >= size:
            for match in pattern.finditer(s, position):
                if tick is not None:
                    tick(match.start())
                yield match
            return
        resume = window
        for match in pattern.finditer(s, position, window + _SCAN_REACH):
            if match.start() >= window:
                break
            if tick is not None:
                tick(match.start())
            yield match
            resume = max(window, match.end())
        position = resume
        if tick is not None:
            tick(position)


def _search(
    pattern: re.Pattern[str], s: str, position: int, tick: _Tick | None = None
) -> re.Match[str] | None:
    """``pattern.search(s, position)``, one window at a time (see :func:`_finditer`)."""
    size = len(s)
    while True:
        if tick is not None:
            tick(position)
        window = position + SCAN_WINDOW
        if window >= size:
            return pattern.search(s, position)
        match = pattern.search(s, position, window + _SCAN_REACH)
        if match is not None and match.start() < window:
            return match
        position = window


# --------------------------------------------------------------------------
# IPv4
# --------------------------------------------------------------------------

_IPV4_RE = re.compile(r"(?<![0-9]\.)\b([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b(?!\.[0-9])", re.ASCII)
#: A version key directly before a dotted quad: ``version="6.0.0.0"`` in an
#: assembly manifest, ``Version=4.0.0.0`` in a .NET assembly reference,
#: ``FileVersion: 1.2.3.4``, JSON ``"version": "1.2.3.4"``, XML
#: ``<version>1.2.3.4``, ``AssemblyVersion("1.2.3.4")``. Matched against the
#: few characters before the quad. The key must be a whole word (not the end
#: of ``conversion`` or ``subversion``); a bare ``version`` also needs one of
#: ``= : ( >`` after it (so ``ip version 8.8.8.8`` is not a key), while a
#: compound key such as ``ProductVersion`` may be followed by blanks only.
_IPV4_VERSION_KEY_RE = re.compile(
    r"(?<![A-Za-z/])(?:"
    r"(?:assembly(?:file)?|file|product|manifest)version[\"']?[ \t]*[=:(>]?"
    r"|version[\"']?[ \t]*[=:(>]"
    r")[ \t]*[\"']?[ \t]*\Z",
    re.ASCII | re.IGNORECASE,
)
#: How many characters before a dotted quad are checked for a version key
#: (``AssemblyFileVersion("`` plus some room for blanks).
_IPV4_VERSION_LOOKBACK = 32
#: Confidence of a dotted quad that directly follows a version key: below the
#: default minimum of 0.4, but still reported at a lower minimum.
_IPV4_VERSION_CONFIDENCE = 0.3


def _after_version_key(s: str, start: int) -> bool:
    """True when ``s[start:]`` directly follows a version key such as ``Version=``."""
    if not start:
        return False
    return _IPV4_VERSION_KEY_RE.search(s, max(0, start - _IPV4_VERSION_LOOKBACK), start) is not None


def _ipv4_impl(
    s: str, public_only: bool, limit: int, accept: _Accept = _keep_all, tick: _Tick | None = None
) -> list[IOC]:
    out: list[IOC] = []
    if not limit or "." not in s:
        return out
    for match in _finditer(_IPV4_RE, s, tick):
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
        if _after_version_key(s, match.start(1)):
            confidence = _IPV4_VERSION_CONFIDENCE  # a version number, not an address
        elif not public or value & 0xFF == 0:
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
    A quad directly after a version key (``version="6.0.0.0"``,
    ``Version=4.0.0.0``) is reported with confidence 0.3.
    """
    return _ipv4_impl(_coerce_text(text), _check_flag("public_only", public_only), _check_limit(limit))


# --------------------------------------------------------------------------
# IPv6
# --------------------------------------------------------------------------

#: A run of hex digits, dots and colons that contains a colon. Runs are capped
#: at 4096 characters so that a windowed scan can see a whole match; longer
#: candidates (over 45 characters without dots) are rejected anyway.
_IPV6_RE = re.compile(
    r"(?<![0-9A-Za-z_:.])(?=[0-9A-Fa-f.]{0,4095}:)[0-9A-Fa-f:.]{1,4096}", re.ASCII
)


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


def _ipv6_impl(
    s: str, public_only: bool, limit: int, accept: _Accept = _keep_all, tick: _Tick | None = None
) -> list[IOC]:
    out: list[IOC] = []
    if not limit or s.count(":") < 2:
        return out
    length = len(s)
    for match in _finditer(_IPV6_RE, s, tick):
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
#: Hand-written for this plugin.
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


def _tld_allowed(tld: str, tld_set: frozenset[str] | None) -> bool:
    """``tld`` (lowercase) passes the caller's set, or the default rules when there is none."""
    return _v.is_plausible_tld(tld) if tld_set is None else tld in tld_set


def _domain_confidence(raw: str, labels: list[str], tld_set: frozenset[str] | None) -> float:
    confidence = 0.6
    if tld_set is None and not _v.is_common_tld(labels[-1]):
        confidence = 0.35  # a valid but less common TLD: also matches code (runtime.mallocgc)
    if raw != raw.lower():
        confidence = 0.35  # CamelCase is usually a namespace (System.Net)
    if labels[-1] in AMBIGUOUS_TLDS:
        confidence = min(confidence, 0.25)
    if len(labels) == 2 and labels[0] in CODE_PREFIXES:
        confidence = min(confidence, 0.25)
    return confidence


def _domains_impl(
    s: str, tld_set: frozenset[str] | None, limit: int, accept: _Accept = _keep_all, tick: _Tick | None = None
) -> list[IOC]:
    out: list[IOC] = []
    if not limit or "." not in s:
        return out
    for match in _finditer(_DOMAIN_RE, s, tick):
        raw = match.group(1)
        start = match.start(1)
        if len(raw) > 253 or _preceded_by_path_separator(s, start):
            continue
        value = raw.lower()
        labels = value.split(".")
        if not _tld_allowed(labels[-1], tld_set):
            continue
        ioc = IOC("domain", value, start, _domain_confidence(raw, labels, tld_set), raw)
        if accept(ioc):
            out.append(ioc)
            if len(out) >= limit:
                break
    return out


def extract_domains(
    text: str, tlds: Iterable[str] | None = None, *, limit: int = MAX_RESULTS
) -> list[IOC]:
    """Host names whose last label can be a public TLD.

    Without ``tlds`` the last label must pass :func:`validators.is_plausible_tld`
    (alphabetic or ``xn--``; not a reserved name or a file extension), and names
    whose TLD is not two letters, ``xn--``, ``onion`` or in
    :data:`validators.COMMON_TLDS` get a lower confidence. With ``tlds`` the
    last label must be one of them. Values are lowercased. Names that are path
    components (preceded by ``\\`` or a single ``/``) are skipped.
    Internationalized names are matched only in punycode (``xn--``) form.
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


def _normalize_host(host: str, tld_set: frozenset[str] | None) -> str | None:
    lowered = host.lower()
    if _v.is_valid_ipv4(lowered):
        return lowered
    bare = lowered[:-1] if lowered.endswith(".") else lowered
    if _v.is_valid_hostname(bare) and "." in bare and _tld_allowed(bare.rsplit(".", 1)[1], tld_set):
        return lowered
    return None


def _normalize_authority(authority: str, tld_set: frozenset[str] | None) -> str | None:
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


def _urls_impl(
    s: str,
    tld_set: frozenset[str] | None,
    limit: int,
    accept: _Accept = _keep_all,
    tick: _Tick | None = None,
    oversize: _Oversize | None = None,
) -> list[IOC]:
    out: list[IOC] = []
    if not limit or "://" not in s:
        return out
    position = 0
    while len(out) < limit:
        match = _search(_URL_SCHEME_RE, s, position, tick)
        if match is None:
            break
        body_start = match.end()
        position = body_start  # keep scanning inside this URL for nested URLs
        body = _URL_BODY_RE.match(s, body_start).group()  # type: ignore[union-attr]
        if len(body) > MAX_URL_BODY:
            if oversize is not None:
                cut = _AUTHORITY_END_RE.search(body)
                if cut and _normalize_authority(body[: cut.start()], tld_set) is not None:
                    oversize("url", 0.9)  # a real URL, longer than the cap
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

    Domain hosts must end in a TLD that passes
    :func:`validators.is_plausible_tld`, or one of ``tlds`` when it is given.
    The scheme and host are lowercased; the path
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


def _emails_impl(
    s: str, tld_set: frozenset[str] | None, limit: int, accept: _Accept = _keep_all, tick: _Tick | None = None
) -> list[IOC]:
    out: list[IOC] = []
    if not limit or "@" not in s:
        return out
    for match in _finditer(_EMAIL_RE, s, tick):
        local, domain = match.group(1), match.group(2)
        if local[0] == "." or local[-1] == "." or ".." in local:
            continue
        if len(domain) > 253 or len(local) + 1 + len(domain) > 254:
            continue
        domain = domain.lower()
        if not _tld_allowed(domain.rsplit(".", 1)[1], tld_set):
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
    """``local@domain`` addresses.

    The domain must end in a TLD that passes :func:`validators.is_plausible_tld`,
    or one of ``tlds`` when it is given. The domain part is lowercased; the
    local part keeps its case.
    """
    return _emails_impl(_coerce_text(text), _v.normalize_tlds(tlds), _check_limit(limit))


# --------------------------------------------------------------------------
# Hashes
# --------------------------------------------------------------------------

_HEX_RUN_RE = re.compile(r"(?<![A-Za-z0-9])[0-9A-Fa-f]{32,64}(?![A-Za-z0-9])", re.ASCII)
_HASH_TYPES = MappingProxyType({32: "md5", 40: "sha1", 64: "sha256"})
_HASH_CONFIDENCE = MappingProxyType({"md5": 0.6, "sha1": 0.65, "sha256": 0.7})
_HEX_LETTERS = frozenset("abcdef")


def _looks_like_digest(value: str) -> bool:
    """Reject placeholder-like hex (no digits, no letters, or under 5 distinct symbols)."""
    symbols = set(value)
    return bool(symbols & _DIGITS) and bool(symbols & _HEX_LETTERS) and len(symbols) >= 5


def _hashes_impl(s: str, limit: int, accept: _Accept = _keep_all, tick: _Tick | None = None) -> list[IOC]:
    out: list[IOC] = []
    if not limit or len(s) < 32:
        return out
    for match in _finditer(_HEX_RUN_RE, s, tick):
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
#: Whitespace followed by the start of a new token (a command-line switch such
#: as ``/v`` or ``-Name``, a drive such as ``C:``, an environment variable such
#: as ``%APPDATA%``, or a registry hive) means the path ended before it.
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

_REGISTRY_ROOTS = MappingProxyType(
    {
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
)
_REGISTRY_ROOT_RE = re.compile(
    r"(?<![A-Za-z0-9_])(HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|"
    r"HKEY_CURRENT_CONFIG|HKEY_PERFORMANCE_DATA|HKEY_USERS|HKLM|HKCU|HKCR|HKCC|HKU)"
    r":?(?=\\)",
    re.ASCII | re.IGNORECASE,
)
_REGISTRY_SEGMENT_RE = re.compile(r"\\{1,2}([^\x00-\x1f\x7f\\\"'<>|`]{1,255})", re.ASCII)


def _registry_impl(
    s: str, limit: int, accept: _Accept = _keep_all, tick: _Tick | None = None, oversize: _Oversize | None = None
) -> list[IOC]:
    out: list[IOC] = []
    if not limit or "\\" not in s:
        return out
    position = 0
    while len(out) < limit:
        match = _search(_REGISTRY_ROOT_RE, s, position, tick)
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
            if oversize is not None:
                oversize("registry_key", 0.85)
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

_ENV_NAME = r"[A-Za-z_][A-Za-z0-9_]{0,63}(?:\(x86\))?"
#: A ``;`` or ``,`` that starts the next entry of a path list (``PATH`` values,
#: ``C:\a.dll;D:\b.dll``, ``%TEMP%\x;%APPDATA%\y``): a drive or an environment
#: variable follows it. A segment never takes it in, so the next path is found
#: on its own; a name such as ``a;b.txt`` keeps its separator.
_WIN_LIST_SEPARATOR = r"[;,](?:[A-Za-z]:|%" + _ENV_NAME + "%)"
_WIN_SEGMENT_CHARS = r"(?:(?!" + _WIN_LIST_SEPARATOR + r")[^\x00-\x1f\x7f\\/:?\"<>|'`])"
_WIN_SEGMENT_RE = re.compile(r"(?:\\{1,2}|/)(" + _WIN_SEGMENT_CHARS + r"{1,255})", re.ASCII)
_UNC_SEGMENT_RE = re.compile(r"\\(" + _WIN_SEGMENT_CHARS + r"{1,255})", re.ASCII)
_DRIVE_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z]):(?=[\\/])", re.ASCII)
_UNC_RE = re.compile(r"(?<![\\A-Za-z0-9])\\\\([A-Za-z0-9._$-]{1,255})(?=\\)", re.ASCII)
_ENV_RE = re.compile(r"(?<![A-Za-z0-9%])%(" + _ENV_NAME + r")%(?=[\\/])", re.ASCII)
_UNIX_SEGMENT_CLASS = r"[A-Za-z0-9._+~%@,=$-]"
_UNIX_SEGMENT_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+~%@,=$-"
)
#: ``:`` may precede a Unix path (``PATH=/a/b:/c/d``, ``$PATH:/tmp/x``); only
#: a drive colon (``C:/x``, reported by the drive extractor) is skipped, in
#: :func:`_unix_paths`. URL bodies stay excluded by ``/`` and ``//``.
_UNIX_LOOKBEHIND = r"(?<![A-Za-z0-9_./\\~%$@+-])"
_ASCII_LETTERS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_ASCII_ALNUM = _ASCII_LETTERS | frozenset("0123456789")


def _after_drive_colon(s: str, start: int) -> bool:
    """Whether ``s[start]`` follows a drive prefix such as ``C:`` (as :data:`_DRIVE_RE` matches it)."""
    return (
        start >= 2
        and s[start] == "/"
        and s[start - 1] == ":"
        and s[start - 2] in _ASCII_LETTERS
        and (start < 3 or s[start - 3] not in _ASCII_ALNUM)
    )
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
    tick: _Tick | None = None,
    oversize: _Oversize | None = None,
) -> list[IOC]:
    out: list[IOC] = []
    position = 0
    while len(out) < limit:
        match = _search(prefix_re, s, position, tick)
        if match is None:
            break
        position = match.end()
        segments = _finalize_segments(_scan_segments(s, match.end(), segment_re), _WIN_PATH_STOP_RE)
        if not segments:
            continue
        end = segments[-1][1]
        if end - match.start() > MAX_PATH_LENGTH:
            if oversize is not None:
                oversize("file_path", 0.75)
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
    s: str,
    pattern: re.Pattern[str],
    min_slashes: int,
    limit: int,
    accept: _Accept = _keep_all,
    tick: _Tick | None = None,
    oversize: _Oversize | None = None,
) -> list[IOC]:
    out: list[IOC] = []
    length = len(s)
    for match in _finditer(pattern, s, tick):
        start, end = match.span(1)
        if _after_drive_colon(s, start):
            continue  # "C:/x" is a drive path
        if end < length:
            following = s[end]
            if following in _UNIX_SEGMENT_CHARS or (
                following == "/" and end + 1 < length and s[end + 1] in _UNIX_SEGMENT_CHARS
            ):
                # A segment longer than 255 characters, or more than 64 segments.
                if oversize is not None:
                    oversize("file_path", 0.6)
                continue
        while end > start and s[end - 1] in "./,":
            end -= 1
        raw = s[start:end]
        if raw.count("/") < min_slashes or "//" in raw:
            continue
        if not any(char.isalpha() for char in raw):
            continue  # "/2023/12/31" is a date, not a path
        if len(raw) > MAX_PATH_LENGTH:
            if oversize is not None:
                oversize("file_path", 0.6)
            continue
        ioc = IOC("file_path", raw, start, 0.6, raw)
        if accept(ioc):
            out.append(ioc)
            if len(out) >= limit:
                break
    return out


def _file_paths_impl(
    s: str, limit: int, accept: _Accept = _keep_all, tick: _Tick | None = None, oversize: _Oversize | None = None
) -> list[IOC]:
    if not limit:
        return []
    found: list[IOC] = []
    if "\\" in s or "/" in s:
        if ":" in s:
            found += _windows_paths(s, _DRIVE_RE, _WIN_SEGMENT_RE, "drive", limit, accept, tick, oversize)
        if "\\\\" in s:
            found += _windows_paths(s, _UNC_RE, _UNC_SEGMENT_RE, "unc", limit, accept, tick, oversize)
        if "%" in s:
            found += _windows_paths(s, _ENV_RE, _WIN_SEGMENT_RE, "env", limit, accept, tick, oversize)
    if "/" in s:
        found += _unix_paths(s, _UNIX_RE, 2, limit, accept, tick, oversize)
        if "~/" in s:
            found += _unix_paths(s, _HOME_RE, 1, limit, accept, tick, oversize)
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


def _btc_impl(s: str, limit: int, accept: _Accept = _keep_all, tick: _Tick | None = None) -> list[IOC]:
    out: list[IOC] = []
    if not limit or len(s) < 14:
        return out
    for match in _finditer(_BASE58_ADDRESS_RE, s, tick):
        raw = match.group()
        if _v.is_btc_address(raw):
            ioc = IOC("btc_address", raw, match.start(), 0.95, raw)
            if accept(ioc):
                out.append(ioc)
                if len(out) >= limit:
                    return out
    for match in _finditer(_BECH32_ADDRESS_RE, s, tick):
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

#: ``(text, tlds, public_only, limit, accept, tick=None, oversize=None) -> results`` for one family of types.
_Family = Callable[..., list[IOC]]

_FAMILIES: tuple[tuple[frozenset[str], _Family], ...] = (
    (frozenset({"url"}), lambda s, t, p, n, a, k=None, o=None: _urls_impl(s, t, n, a, k, o)),
    (frozenset({"domain"}), lambda s, t, p, n, a, k=None, o=None: _domains_impl(s, t, n, a, k)),
    (frozenset({"ipv4"}), lambda s, t, p, n, a, k=None, o=None: _ipv4_impl(s, p, n, a, k)),
    (frozenset({"ipv6"}), lambda s, t, p, n, a, k=None, o=None: _ipv6_impl(s, p, n, a, k)),
    (frozenset({"email"}), lambda s, t, p, n, a, k=None, o=None: _emails_impl(s, t, n, a, k)),
    (frozenset({"btc_address"}), lambda s, t, p, n, a, k=None, o=None: _btc_impl(s, n, a, k)),
    (frozenset({"md5", "sha1", "sha256"}), lambda s, t, p, n, a, k=None, o=None: _hashes_impl(s, n, a, k)),
    (frozenset({"registry_key"}), lambda s, t, p, n, a, k=None, o=None: _registry_impl(s, n, a, k, o)),
    (frozenset({"file_path"}), lambda s, t, p, n, a, k=None, o=None: _file_paths_impl(s, n, a, k, o)),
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
    should_cancel: Callable[[], bool] | None = None,
    on_oversize: Callable[[str], None] | None = None,
) -> list[IOC]:
    """Run every selected extractor and return the results sorted by offset.

    ``types`` restricts the IOC types (names from :data:`models.IOC_TYPES`),
    ``tlds`` replaces the default TLD rules for domains, URLs and e-mail
    addresses with a fixed set, and
    ``min_confidence`` drops weaker results. ``accept``, when given, is called
    once for every candidate that passes those filters and drops it by
    returning False. ``limit`` caps the total count of results that pass
    every filter.

    ``should_cancel``, when given, is called about once per 256 Ki characters
    scanned (never for shorter texts); when it returns True the call raises
    :class:`HarvestCancelled`.

    ``on_oversize``, when given, is called with the IOC type of every candidate
    that is dropped whole because it exceeds a length cap (a URL body over
    :data:`MAX_URL_BODY` characters, a registry key or Windows path over
    :data:`MAX_REGISTRY_LENGTH` / :data:`MAX_PATH_LENGTH`, a Unix path over
    :data:`MAX_PATH_LENGTH` characters, with a segment over 255 characters or
    with more than :data:`MAX_SEGMENTS` segments), when that candidate's type
    is selected and its confidence reaches ``min_confidence``. It lets a
    caller report how many candidates the caps skipped.
    """
    s = _coerce_text(text)
    wanted = normalize_types(types)
    tld_set = _v.normalize_tlds(tlds)
    public = _check_flag("public_only", public_only)
    threshold = validate_confidence(min_confidence)
    cap = _check_limit(limit)
    if accept is not None and not callable(accept):
        raise ParseError("accept must be callable or None")
    if should_cancel is not None and not callable(should_cancel):
        raise ParseError("should_cancel must be callable or None")
    if on_oversize is not None and not callable(on_oversize):
        raise ParseError("on_oversize must be callable or None")
    tick = None if should_cancel is None else _Ticker(should_cancel)

    def oversize(kind: str, confidence: float) -> None:
        if on_oversize is not None and kind in wanted and confidence >= threshold:
            on_oversize(kind)

    def keep(ioc: IOC) -> bool:
        # Filtering inside the extractors lets ``limit`` count only kept results.
        return ioc.type in wanted and ioc.confidence >= threshold and (accept is None or bool(accept(ioc)))

    results: list[IOC] = []
    for family_types, run in _FAMILIES:
        remaining = cap - len(results)
        if remaining <= 0:
            break
        if wanted & family_types:
            results.extend(run(s, tld_set, public, remaining, keep, tick, oversize))
    return sort_iocs(results)
