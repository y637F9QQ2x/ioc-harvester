from __future__ import annotations

import random

import pytest

from ioc_harvester.core import ParseError
from ioc_harvester.core import defang as d


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://evil.com/a.php", "hxxps://evil[.]com/a[.]php"),
        ("http://1.2.3.4:8080/x", "hxxp://1[.]2[.]3[.]4:8080/x"),
        ("HTTP://EVIL.COM", "HXXP://EVIL[.]COM"),
        ("HtTpS://a.b", "HxXpS://a[.]b"),
        ("http://a.com/?u=http://b.com", "hxxp://a[.]com/?u=hxxp://b[.]com"),
        ("xhttp://a.com", "xhttp://a[.]com"),
        ("no scheme.here", "no scheme[.]here"),
    ],
)
def test_defang_url(url, expected):
    assert d.defang_url(url) == expected
    assert d.refang(expected) == url


def test_defang_other_types():
    assert d.defang_ip("8.8.8.8") == "8[.]8[.]8[.]8"
    assert d.defang_ip("2001:db8::1") == "2001[:]db8[:][:]1"
    assert d.defang_ip("::ffff:1.2.3.4") == "[:][:]ffff[:]1[.]2[.]3[.]4"
    assert d.defang_domain("evil.example.com") == "evil[.]example[.]com"
    assert d.defang_email("bob@evil.com") == "bob[@]evil[.]com"


@pytest.mark.parametrize(
    "ioc_type,value,expected",
    [
        ("url", "http://a.com", "hxxp://a[.]com"),
        (None, "http://a.com", "hxxp://a[.]com"),
        ("ipv4", "1.2.3.4", "1[.]2[.]3[.]4"),
        ("ipv6", "fe80::1", "fe80[:][:]1"),
        ("domain", "a.com", "a[.]com"),
        ("email", "a@b.com", "a[@]b[.]com"),
        ("md5", "d41d8cd98f00b204e9800998ecf8427e", "d41d8cd98f00b204e9800998ecf8427e"),
        ("file_path", r"C:\x.exe", r"C:\x.exe"),
        ("registry_key", r"HKEY_CURRENT_USER\x.y", r"HKEY_CURRENT_USER\x.y"),
        ("btc_address", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
    ],
)
def test_defang_dispatch(ioc_type, value, expected):
    assert d.defang(value, ioc_type) == expected


@pytest.mark.parametrize(
    "defanged,expected",
    [
        ("evil[.]com", "evil.com"),
        ("evil(.)com", "evil.com"),
        ("evil{.}com", "evil.com"),
        ("evil[\\.]com", "evil.com"),
        ("evil[dot]com", "evil.com"),
        ("evil[DOT]com", "evil.com"),
        ("evil(dot)com", "evil.com"),
        ("evil{dot}com", "evil.com"),
        ("hxxp[://]evil[.]com", "http://evil.com"),
        ("hxxps[:]//evil[.]com", "https://evil.com"),
        ("HXXPS://EVIL[.]COM", "HTTPS://EVIL.COM"),
        ("bob[@]evil[.]com", "bob@evil.com"),
        ("bob[at]evil[.]com", "bob@evil.com"),
        ("bob(at)evil(dot)com", "bob@evil.com"),
        ("bob{at}evil.com", "bob@evil.com"),
        ("2001[:]db8[:][:]1", "2001:db8::1"),
        ("hxxp is not a scheme here", "hxxp is not a scheme here"),
        ("ahxxp://x[.]y", "ahxxp://x.y"),
    ],
)
def test_refang_variants(defanged, expected):
    assert d.refang(defanged) == expected
    assert d.refang_url(defanged) == expected


def test_refang_is_single_pass():
    # "[[.]]" refangs to "[.]" and must not collapse further.
    assert d.refang("a[[.]]b") == "a[.]b"


def _random_fanged(rng: random.Random) -> str:
    alphabet = "abcXYZ019.:/@-_?=&%[](){}hHtTpPsSxX"
    parts = []
    if rng.random() < 0.6:
        parts.append(rng.choice(["http://", "https://", "HTTP://", "hTtPs://"]))
    parts.append("".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40))))
    if rng.random() < 0.3:
        parts.append(rng.choice(["http://", " https://"]) + "x.y")
    return "".join(parts)


def test_round_trip_property():
    rng = random.Random(0xDEFA)
    checked = 0
    for _ in range(3000):
        original = _random_fanged(rng)
        if d.refang(original) != original:
            continue  # already contains defanging tokens
        checked += 1
        assert d.refang(d.defang_url(original)) == original
        assert d.refang(d.defang_ip(original)) == original
        assert d.refang(d.defang_email(original)) == original
        assert d.refang(d.defang_domain(original)) == original
    assert checked > 2000


def test_round_trip_on_real_iocs():
    for value in ["http://evil.com/gate.php?id=1", "https://[2001:db8::1]:443/", "8.8.8.8", "bob@evil.co.uk"]:
        assert d.refang(d.defang_url(value)) == value
        assert d.refang(d.defang(value, "email")) == value


@pytest.mark.parametrize("func", [d.defang_url, d.defang_ip, d.defang_domain, d.defang_email, d.defang, d.refang, d.refang_url])
def test_type_and_size_checks(func):
    for bad in (None, 5, b"http://a.b", ["x"]):
        with pytest.raises(ParseError):
            func(bad)
    with pytest.raises(ParseError):
        func("a" * (d.MAX_DEFANG_LENGTH + 1))


def test_defang_rejects_non_string_type():
    with pytest.raises(ParseError):
        d.defang("a.b", 5)  # type: ignore[arg-type]
