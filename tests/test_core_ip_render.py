from __future__ import annotations

import ipaddress
import random

import pytest

from ioc_harvester.core import ParseError
from ioc_harvester.core import ip_render as r


@pytest.mark.parametrize(
    "value,expected",
    [
        (0x7F000001, "127.0.0.1"),
        (0xC0A80001, "192.168.0.1"),
        (0x08080808, "8.8.8.8"),
        (0, "0.0.0.0"),
        (0xFFFFFFFF, "255.255.255.255"),
        (0x01020304, "1.2.3.4"),
    ],
)
def test_int_to_ipv4_known_answers(value, expected):
    assert r.int_to_ipv4(value) == expected


def test_int_to_ipv4_matches_ipaddress():
    rng = random.Random(4)
    for _ in range(2000):
        value = rng.randrange(1 << 32)
        assert r.int_to_ipv4(value) == str(ipaddress.IPv4Address(value))


def test_int_to_ipv4_little_endian():
    assert r.int_to_ipv4(0x0100007F, little_endian=True) == "127.0.0.1"
    assert r.int_to_ipv4(0x0100A8C0, little_endian=True) == "192.168.0.1"


@pytest.mark.parametrize("bad", [-1, 1 << 32, 2**64, True, False, 1.0, "127.0.0.1", None])
def test_int_to_ipv4_rejects_out_of_range_and_non_int(bad):
    with pytest.raises(ParseError):
        r.int_to_ipv4(bad)


@pytest.mark.parametrize("value", [0x08080808, 0x7F000001, 0x01000000, 0xDFFFFFFF, 0xC0A80001])
def test_plausible(value):
    assert r.is_plausible_ip(value)


@pytest.mark.parametrize(
    "value", [0, 0xFFFFFFFF, 0x00FFFFFF, 0xE0000001, 0xF0000000, -1, 1 << 32, True, "8.8.8.8", None, 8.0]
)
def test_implausible(value):
    assert not r.is_plausible_ip(value)


def test_htons_known_answers():
    assert r.htons(0x5000) == 80
    assert r.htons(0x0050) == 0x5000
    assert r.htons(0x1F90) == 0x901F
    assert r.htons(0x901F) == 8080
    assert r.htons(0) == 0
    assert r.htons(0xFFFF) == 0xFFFF
    assert r.ntohs(0xBB01) == 443


def test_htons_is_an_involution():
    rng = random.Random(16)
    for _ in range(2000):
        value = rng.randrange(1 << 16)
        assert r.htons(r.htons(value)) == value
        assert r.htons(value) == int.from_bytes(value.to_bytes(2, "little"), "big")


@pytest.mark.parametrize("bad", [-1, 0x10000, 0x12345, True, 80.0, "80"])
def test_htons_bounds(bad):
    with pytest.raises(ParseError):
        r.htons(bad)


def test_32_bit_swaps():
    assert r.bswap32(0x0100007F) == 0x7F000001
    assert r.htonl(0x12345678) == 0x78563412
    assert r.ntohl(r.htonl(0xCAFEBABE)) == 0xCAFEBABE
    with pytest.raises(ParseError):
        r.bswap32(1 << 32)


def test_describe_value():
    lines = r.describe_ipv4_value(0x0100007F)
    text = "\n".join(lines)
    assert "0x0100007f" in text
    assert "1.0.0.127" in text
    assert "127.0.0.1" in text
    assert not any("port" in line for line in lines)
    port_lines = "\n".join(r.describe_ipv4_value(0x5000))
    assert "after htons: 80" in port_lines
    assert "implausible" in port_lines  # 0.0.80.0 has first octet 0
    with pytest.raises(ParseError):
        r.describe_ipv4_value(-5)


def test_describe_bytes():
    lines = r.describe_ipv4_bytes(bytes([127, 0, 0, 1, 0xFF]), 0x401000)
    text = "\n".join(lines)
    assert "0x401000" in text
    assert "7f 00 00 01" in text
    assert "network byte order: 127.0.0.1" in text
    assert "1.0.0.127" in text
    assert "port: 32512" in text  # 0x7f00
    assert "Bytes: 00 50 00 00" in "\n".join(r.describe_ipv4_bytes(b"\x00\x50\x00\x00"))
    assert "port: 80" in "\n".join(r.describe_ipv4_bytes(b"\x00\x50\x00\x00"))
    with pytest.raises(ParseError):
        r.describe_ipv4_bytes(b"\x01\x02\x03")
    with pytest.raises(ParseError):
        r.describe_ipv4_bytes("abcd")  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        r.describe_ipv4_bytes(b"abcd", -1)


def test_fuzz_ip_render_raises_only_parse_error():
    rng = random.Random(0x1F)
    pool = [None, True, 1.5, "1", b"\x01", [], -(1 << 40), (1 << 70)]
    for _ in range(2500):
        candidate = rng.choice(pool) if rng.random() < 0.2 else rng.randint(-(1 << 33), 1 << 33)
        for func in (r.int_to_ipv4, r.htons, r.bswap32, r.describe_ipv4_value):
            try:
                result = func(candidate)
            except ParseError:
                continue
            assert isinstance(result, (str, int, list))
        assert isinstance(r.is_plausible_ip(candidate), bool)
