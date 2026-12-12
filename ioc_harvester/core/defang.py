"""Defang IOCs for safe sharing, and refang defanged text.

``refang(defang_url(s)) == s`` holds for every string ``s`` that contains no
defanging tokens of its own (that is, whenever ``refang(s) == s``).
"""

from __future__ import annotations

import re
from types import MappingProxyType

from .errors import ParseError

__all__ = [
    "MAX_DEFANG_LENGTH",
    "defang",
    "defang_domain",
    "defang_email",
    "defang_ip",
    "defang_url",
    "refang",
    "refang_url",
]

MAX_DEFANG_LENGTH = 1024 * 1024

_SCHEME_RE = re.compile(r"(?<![A-Za-z0-9])([Hh])([Tt])([Tt])([Pp](?:[Ss])?)(?=://)")
_DEFANGED_SCHEME_RE = re.compile(r"(?<![A-Za-z0-9])([Hh])([Xx])([Xx])([Pp](?:[Ss])?)(?=://)")
_REFANG_TOKENS = MappingProxyType(
    {
        "[.]": ".",
        "(.)": ".",
        "{.}": ".",
        "[\\.]": ".",
        "[dot]": ".",
        "(dot)": ".",
        "{dot}": ".",
        "[:]": ":",
        "[://]": "://",
        "[@]": "@",
        "[at]": "@",
        "(at)": "@",
        "{at}": "@",
    }
)
_REFANG_TOKEN_RE = re.compile(
    "|".join(re.escape(token) for token in sorted(_REFANG_TOKENS, key=len, reverse=True)),
    re.IGNORECASE,
)


def _require_text(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise ParseError(f"{name} must be a str")
    if len(value) > MAX_DEFANG_LENGTH:
        raise ParseError(f"{name} longer than {MAX_DEFANG_LENGTH} characters")
    return value


def _defang_scheme(match: re.Match[str]) -> str:
    h, t1, t2, rest = match.groups()
    return h + ("X" if t1 == "T" else "x") + ("X" if t2 == "T" else "x") + rest


def _refang_scheme(match: re.Match[str]) -> str:
    h, x1, x2, rest = match.groups()
    return h + ("T" if x1 == "X" else "t") + ("T" if x2 == "X" else "t") + rest


def defang_url(url: str) -> str:
    """``https://evil.com/a.php`` -> ``hxxps://evil[.]com/a[.]php`` (case of the scheme kept)."""
    text = _require_text(url, "url")
    return _SCHEME_RE.sub(_defang_scheme, text).replace(".", "[.]")


def defang_ip(ip: str) -> str:
    """``1.2.3.4`` -> ``1[.]2[.]3[.]4``; IPv6 colons become ``[:]``."""
    text = _require_text(ip, "ip")
    return text.replace(".", "[.]").replace(":", "[:]")


def defang_domain(domain: str) -> str:
    """``evil.com`` -> ``evil[.]com``."""
    return _require_text(domain, "domain").replace(".", "[.]")


def defang_email(email: str) -> str:
    """``a@evil.com`` -> ``a[@]evil[.]com``."""
    return _require_text(email, "email").replace(".", "[.]").replace("@", "[@]")


def defang(value: str, ioc_type: str | None = None) -> str:
    """Defang according to the IOC type.

    URLs, domains, IP addresses and e-mail addresses are defanged; hashes,
    paths, registry keys and Bitcoin addresses are returned unchanged.
    Without a type the URL rules (scheme and dots) are applied.
    """
    text = _require_text(value, "value")
    if ioc_type is None or ioc_type == "url":
        return defang_url(text)
    if ioc_type in ("ipv4", "ipv6"):
        return defang_ip(text)
    if ioc_type == "domain":
        return defang_domain(text)
    if ioc_type == "email":
        return defang_email(text)
    if not isinstance(ioc_type, str):
        raise ParseError("ioc_type must be a str or None")
    return text


def refang(text: str) -> str:
    """Undo common defanging: ``hxxp``/``hxxps`` schemes and the bracket tokens
    ``[.] (.) {.} [\\.] [dot] (dot) {dot} [:] [://] [@] [at] (at) {at}`` (any case).
    """
    value = _require_text(text, "text")
    value = _REFANG_TOKEN_RE.sub(lambda m: _REFANG_TOKENS[m.group(0).lower()], value)
    return _DEFANGED_SCHEME_RE.sub(_refang_scheme, value)


def refang_url(text: str) -> str:
    """Alias of :func:`refang`."""
    return refang(text)
