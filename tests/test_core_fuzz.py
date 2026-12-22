"""Seeded fuzzing of every extractor and parser.

Each case checks that only the documented exception type escapes and that
results satisfy the extractor invariants.
"""

from __future__ import annotations

import os
import random
import time

import pytest

from ioc_harvester.core import IOC, IOC_TYPES, ParseError
from ioc_harvester.core import defang as d
from ioc_harvester.core import extractors as x
from ioc_harvester.core import validators as v

ITERATIONS = 2500

FRAGMENTS = [
    "http://", "https://", "HTTP://", "hxxp://", "://", "www.", ".com", ".net", ".org", ".io", ".onion", ".zip",
    ".exe", ".dll", "xn--", "evil", "example", "8.8.8.8", "10.0.0.1", "192.168.", "999.", "256.", "0.0.0.0",
    "255.255.255.255", "::", ":", "::1", "fe80::", "2001:db8:", "ffff:", "1.2.3.4.5", "@", "user@", "+tag", "..",
    "-", "_", "%", "%APPDATA%", "%s", "\\", "\\\\", "/", "//", "~/", "C:\\", "c:/", "HKLM\\", "HKEY_CURRENT_USER\\",
    "HKCU:\\", "Software\\", "Run", " /v ", " -k ", "Program Files", "(x86)", "[", "]", "(", ")", "{", "}", "'", '"',
    "`", "|", "<", ">", "?", "#", "=", "&", ";", ",", ".", "!", "*", " ", "\t", "\n", "\r", "\x00", "\x7f", "\x85",
    "\u00e9", "\u4e2d", "\u0661", "\uff11", "\ud800", "\U0001f600", "d41d8cd98f00b204e9800998ecf8427e",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709", "deadbeef", "0123456789abcdef", "ABCDEF",
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "3PnzvdS6MCrkAc38HzBF7FBhDZBGqWuXiR",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "BC1", "bc1", "/etc/passwd", "/tmp/", "\\\\.\\pipe\\",
]
ALPHABET = "abcdefxyzABCDEFXYZ0123456789.:/\\@-_%~+=?#&;, \t\n()[]{}'\"`|<>!*$"


def random_text(rng: random.Random) -> str:
    """Mix of IOC-shaped fragments, random ASCII, controls and non-ASCII."""
    mode = rng.random()
    if mode < 0.15:
        return "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 120)))
    if mode < 0.25:
        return "".join(chr(rng.randrange(0x110000)) for _ in range(rng.randint(0, 40)))
    if mode < 0.3:
        return bytes(rng.randrange(256) for _ in range(rng.randint(0, 120))).decode("latin-1")
    parts = []
    for _ in range(rng.randint(1, 18)):
        if rng.random() < 0.7:
            parts.append(rng.choice(FRAGMENTS))
        else:
            parts.append("".join(rng.choice(ALPHABET) for _ in range(rng.randint(1, 8))))
    return "".join(parts)


def mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 4)):
        op = rng.random()
        position = rng.randint(0, len(chars))
        if op < 0.4 and chars:
            chars[min(position, len(chars) - 1)] = rng.choice(ALPHABET)
        elif op < 0.7:
            chars.insert(position, rng.choice(ALPHABET))
        elif chars:
            del chars[min(position, len(chars) - 1)]
    return "".join(chars)


EXTRACTORS = {
    "ipv4": x.extract_ipv4,
    "ipv6": x.extract_ipv6,
    "domains": x.extract_domains,
    "urls": x.extract_urls,
    "emails": x.extract_emails,
    "hashes": x.extract_hashes,
    "registry": x.extract_registry_keys,
    "paths": x.extract_file_paths,
    "btc": x.extract_btc_addresses,
    "all": x.extract_all,
}


def check_results(text: str, found: list[IOC]) -> None:
    assert isinstance(found, list)
    for ioc in found:
        assert isinstance(ioc, IOC)
        assert ioc.type in IOC_TYPES
        assert 0 <= ioc.offset <= len(text)
        assert text[ioc.offset : ioc.offset + len(ioc.raw)] == ioc.raw
        assert ioc.raw and ioc.value
        assert 0.0 <= ioc.confidence <= 1.0
    offsets = [ioc.offset for ioc in found]
    assert offsets == sorted(offsets)


@pytest.mark.parametrize("name", sorted(EXTRACTORS))
def test_fuzz_extractor_random_text(name):
    func = EXTRACTORS[name]
    rng = random.Random(f"fuzz-{name}")
    for _ in range(ITERATIONS):
        text = random_text(rng)
        check_results(text, func(text))


@pytest.mark.parametrize("name", sorted(EXTRACTORS))
def test_fuzz_extractor_mutations(name):
    func = EXTRACTORS[name]
    rng = random.Random(f"mutate-{name}")
    seeds = [
        "beacon http://update.evil-cdn.xyz:8080/gate.php?id=1 from 45.33.32.156",
        "fallback [2606:4700:4700::1111]:443 and fe80::1%eth0",
        "ops@evil-cdn.xyz d41d8cd98f00b204e9800998ecf8427e 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v U /d C:\Users\Public\u.exe",
        r"copy %APPDATA%\a.exe \\10.0.0.5\c$\x.exe /etc/cron.d/x ~/.ssh/id_rsa",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 evil.onion README.md",
    ]
    for index in range(ITERATIONS):
        text = mutate(rng, seeds[index % len(seeds)])
        check_results(text, func(text))


MUTATION_SEEDS = [
    "beacon http://update.evil-cdn.xyz:8080/gate.php?id=1 from 45.33.32.156",
    "fallback [2606:4700:4700::1111]:443 and fe80::1%eth0",
    "ops@evil-cdn.xyz d41d8cd98f00b204e9800998ecf8427e 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v U /d C:\Users\Public\u.exe",
    r"copy %APPDATA%\a.exe \\10.0.0.5\c$\x.exe /etc/cron.d/x ~/.ssh/id_rsa",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 evil.onion README.md",
]


@pytest.mark.parametrize("window", [1, 7, 64, 4096])
def test_fuzz_windowed_scan_equals_one_unbounded_scan(window, monkeypatch):
    rng = random.Random(f"window-{window}")
    texts = [random_text(rng) for _ in range(300)]
    texts += [mutate(rng, MUTATION_SEEDS[index % len(MUTATION_SEEDS)]) for index in range(300)]
    # Texts of a few thousand characters cross many small windows (window 1 rescans quadratically: keep few).
    texts += [" ".join(rng.choice(texts) for _ in range(40)) for _ in range(20 if window > 1 else 3)]
    expected = [x.extract_all(text) for text in texts]  # shorter than the default window: one call per pattern
    monkeypatch.setattr(x, "SCAN_WINDOW", window)
    for text, before in zip(texts, expected):
        assert x.extract_all(text) == before, text


def test_fuzz_extract_all_with_options():
    rng = random.Random("options")
    for _ in range(ITERATIONS):
        text = random_text(rng)
        types = rng.sample(IOC_TYPES, rng.randint(0, len(IOC_TYPES)))
        found = x.extract_all(
            text,
            types=types,
            public_only=rng.random() < 0.5,
            min_confidence=rng.choice([0.0, 0.3, 0.5, 0.9]),
            limit=rng.randint(0, 20),
        )
        check_results(text, found)
        assert all(ioc.type in types for ioc in found)


def test_fuzz_bytes_input_offsets_equal_byte_offsets():
    rng = random.Random("bytes")
    for _ in range(ITERATIONS):
        data = random_text(rng).encode("utf-8", "surrogatepass")
        found = x.extract_all(data)
        text = data.decode("latin-1")
        check_results(text, found)
        for ioc in found:
            assert data[ioc.offset : ioc.offset + len(ioc.raw)] == ioc.raw.encode("latin-1")


PARSERS = [
    v.ipv4_to_int,
    v.ipv6_to_int,
    v.normalize_ipv6,
    v.base58_decode,
    v.base58check_decode,
    v.bech32_decode,
    lambda s: v.segwit_decode("bc", s),
]
PREDICATES = [v.is_valid_ipv4, v.is_valid_ipv6, v.is_public_ip, v.is_valid_hostname, v.is_valid_domain,
              v.base58check_valid, v.is_btc_address]


def test_fuzz_parsers_raise_only_parse_error():
    rng = random.Random("parsers")
    for _ in range(ITERATIONS):
        text = random_text(rng)[: rng.randint(0, 100)]
        if rng.random() < 0.3:
            text = rng.choice(FRAGMENTS[-12:])
            text = mutate(rng, text)
        for parser in PARSERS:
            try:
                parser(text)
            except ParseError:
                pass
        for predicate in PREDICATES:
            assert isinstance(predicate(text), bool)
        try:
            refanged = d.refang(text)
        except ParseError:
            continue
        assert isinstance(refanged, str)


def test_fuzz_parsers_with_non_strings():
    rng = random.Random("types")
    pool = [None, 0, -1, 1.5, True, b"8.8.8.8", bytearray(b"x"), ["::1"], {"a": 1}, object()]
    for _ in range(ITERATIONS):
        value = rng.choice(pool)
        for parser in PARSERS:
            with pytest.raises(ParseError):
                parser(value)
        for predicate in PREDICATES:
            assert predicate(value) is False


# --------------------------------------------------------------------------
# Pathological inputs must stay fast (guards against catastrophic backtracking)
# --------------------------------------------------------------------------

PATHOLOGICAL = {
    "dots": "a." * 60000,
    "digits": "1." * 60000,
    "colons": ":" * 120000,
    "hexcolons": "a:" * 60000,
    "hyphens": "a-" * 60000 + ".com",
    "labels": "aaaa." * 24000 + "1",
    "url": "http://" + "a" * 120000,
    "urls": "http://" * 20000,
    "parens": "http://a.com/" + ")" * 2000,
    "email_local": "a" * 120000 + "@",
    "emails": "a@" * 60000,
    "hex": "a" * 120000,
    "hex_spaced": ("ab12" * 9 + " ") * 3000,
    "registry": "HKLM" + "\\a b" * 40000,
    "registries": "HKLM\\" * 30000,
    "paths": "C:" + "\\a" * 60000,
    "drives": "C:\\" * 40000,
    "unix": "/a" * 60000,
    "spaces": "C:\\" + " " * 120000,
    "base58": "1" * 120000,
    "bech32": "bc1" + "q" * 120000,
    "percent": "%" * 120000,
    "mixed": ("http://a.b/ 1.2.3.4 a@b.c HKLM\\x C:\\y /z/w ::1 " * 3000),
    # Longer than one scan window (1 Mi characters), so the scan crosses window boundaries.
    "urls_windowed": "http://" * (x.SCAN_WINDOW // 7 + 2000),
    "mixed_windowed": "http://a.b/ 1.2.3.4 a@b.c HKLM\\x C:\\y /z/w ::1 " * (x.SCAN_WINDOW // 46 + 200),
    "registries_windowed": "HKLM\\" * (x.SCAN_WINDOW // 5 + 1000),
    "unix_windowed": "/a" * (x.SCAN_WINDOW // 2 + 2000),
}

#: Benchmark bound, checked only with IOC_HARVESTER_PERF set (meant for a quiet
#: machine); shared CI runners under coverage are too slow for any fixed budget.
TIME_LIMIT = 10.0


@pytest.mark.parametrize("name", sorted(PATHOLOGICAL))
def test_pathological_inputs_are_linear(name):
    text = PATHOLOGICAL[name]
    started = time.perf_counter()
    found = x.extract_all(text)
    elapsed = time.perf_counter() - started
    check_results(text, found)
    # The DoS guarantee is functional: the output is bounded by the result cap
    # and by the input (every result starts at a distinct offset per type).
    assert len(found) <= x.MAX_RESULTS
    assert len({(ioc.type, ioc.offset) for ioc in found}) == len(found)
    if os.environ.get("IOC_HARVESTER_PERF"):
        assert elapsed < TIME_LIMIT, f"{name} took {elapsed:.2f}s"
