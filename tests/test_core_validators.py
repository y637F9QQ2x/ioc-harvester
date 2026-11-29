from __future__ import annotations

import hashlib
import ipaddress
import random
import re

import pytest

from ioc_harvester.core import ParseError
from ioc_harvester.core import validators as v

GENESIS = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
P2SH_EXAMPLE = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
P2PKH_EXAMPLE = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"
P2WPKH = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"  # BIP 173
P2WSH = "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3"  # BIP 173
P2TR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"  # BIP 350
SECP256K1_GX = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"


# --------------------------------------------------------------------------
# IPv4
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,value",
    [("0.0.0.0", 0), ("127.0.0.1", 0x7F000001), ("192.168.0.1", 0xC0A80001), ("255.255.255.255", 0xFFFFFFFF), ("8.8.4.4", 0x08080404)],
)
def test_ipv4_to_int_known_answers(text, value):
    assert v.ipv4_to_int(text) == value
    assert v.is_valid_ipv4(text)


@pytest.mark.parametrize(
    "text",
    [
        "999.1.1.1", "256.0.0.1", "1.2.3.256", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.2.3.04", "1.2.3.-4",
        " 1.2.3.4", "1.2.3.4 ", "1..2.3", "1.2.3.", "a.b.c.d", "1.2.3.4/24", "", "1234.1.1.1",
        "１.２.３.４", "١.2.3.4", "1.2.3.²",
    ],
)
def test_invalid_ipv4(text):
    assert not v.is_valid_ipv4(text)
    with pytest.raises(ParseError):
        v.ipv4_to_int(text)


@pytest.mark.parametrize("value", [None, 1234, b"1.2.3.4", ["1.2.3.4"]])
def test_ipv4_non_string(value):
    assert not v.is_valid_ipv4(value)
    with pytest.raises(ParseError):
        v.ipv4_to_int(value)


@pytest.mark.parametrize(
    "ip",
    ["8.8.8.8", "1.1.1.1", "9.9.9.9", "172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.1",
     "100.63.255.255", "100.128.0.0", "126.255.255.255", "128.0.0.1", "223.255.255.254",
     "2001:4860:4860::8888", "2606:4700:4700::1111"],
)
def test_public_ips(ip):
    assert v.is_public_ip(ip)


@pytest.mark.parametrize(
    "ip",
    ["10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.1.1", "127.0.0.1", "127.255.0.9",
     "0.0.0.0", "0.1.2.3", "255.255.255.255", "255.1.2.3", "169.254.10.10", "100.64.0.1", "100.127.255.255",
     "224.0.0.251", "239.255.255.250", "240.0.0.1", "192.0.2.1", "198.51.100.7", "203.0.113.9", "198.18.0.1",
     "198.19.255.255", "192.0.0.8", "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "2001:db8::1",
     "3fff::1", "::ffff:8.8.8.8", "999.1.1.1", "garbage", "", None, 0x08080808],
)
def test_non_public_ips(ip):
    assert not v.is_public_ip(ip)


def test_rfc1918_classification_matches_ipaddress():
    rng = random.Random(1918)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
        net = ipaddress.ip_network(network)
        for _ in range(200):
            addr = str(net[rng.randrange(net.num_addresses)])
            assert ipaddress.ip_address(addr).is_private
            assert v.ipv4_category(v.ipv4_to_int(addr)) == "private-use"
            assert not v.is_public_ip(addr)


def test_ipv4_category_labels_and_bounds():
    assert v.ipv4_category(v.ipv4_to_int("8.8.8.8")) is None
    assert v.ipv4_category(v.ipv4_to_int("127.0.0.1")) == "loopback"
    assert v.ipv4_category(v.ipv4_to_int("255.255.255.255")) == "reserved / limited broadcast"
    for bad in (-1, 2**32, True, "1"):
        with pytest.raises(ParseError):
            v.ipv4_category(bad)  # type: ignore[arg-type]


# --------------------------------------------------------------------------
# IPv6
# --------------------------------------------------------------------------

VALID_IPV6 = [
    "::", "::1", "1::", "2001:db8::1", "2001:0db8:0000:0000:0000:ff00:0042:8329", "2001:DB8::FF00:42:8329",
    "fe80::", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "1::8", "::ffff:1.2.3.4",
    "1:2:3:4:5:6:1.2.3.4", "::1.2.3.4", "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",
]
INVALID_IPV6 = [
    "", ":", ":::", "1:::2", "1::2::3", "12345::", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "g::1", ":1::2", "1::2:",
    "::1.2.3", "::256.1.1.1", "::01.2.3.4", "1.2.3.4", "1:2:3:4:5:6:7:8::", "::1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:1.2.3.4",
    "fe80::1%eth0", "2001:db8::/32", " ::1", "1:2", "::-1", "0000:0000:0000:0000:0000:0000:0000:0000:0",
]


@pytest.mark.parametrize("text", VALID_IPV6)
def test_valid_ipv6_matches_ipaddress(text):
    assert v.is_valid_ipv6(text)
    assert v.ipv6_to_int(text) == int(ipaddress.IPv6Address(text))


@pytest.mark.parametrize("text", INVALID_IPV6)
def test_invalid_ipv6(text):
    assert not v.is_valid_ipv6(text)
    with pytest.raises(ParseError):
        v.ipv6_to_int(text)


def _random_ipv6_candidate(rng: random.Random) -> str:
    groups = ["".join(rng.choice("0123456789abcdefABCDEF") for _ in range(rng.choice([0, 1, 1, 2, 3, 4, 4, 5])))
              for _ in range(rng.randint(1, 9))]
    if rng.random() < 0.15:
        groups[-1] = ".".join(str(rng.choice([0, 1, 9, 10, 99, 255, 256, 300])) for _ in range(rng.choice([3, 4, 4, 5])))
    text = ":".join(groups)
    if rng.random() < 0.5:
        cut = rng.randint(0, len(text))
        text = text[:cut] + "::" + text[cut:]
    if rng.random() < 0.1:
        text = rng.choice([":", "."]) + text
    return text


def test_ipv6_parser_agrees_with_ipaddress_on_random_candidates():
    rng = random.Random(0x6)
    valid = 0
    for _ in range(4000):
        text = _random_ipv6_candidate(rng)
        try:
            expected = int(ipaddress.IPv6Address(text))
        except ValueError:
            expected = None
        try:
            got = v.ipv6_to_int(text)
        except ParseError:
            got = None
        assert got == expected, text
        if got is not None:
            valid += 1
            if got >> 32 != 0xFFFF:  # IPv4-mapped text differs across Python versions
                assert v.ipv6_compress(got) == ipaddress.IPv6Address(text).compressed
    assert valid > 200


@pytest.mark.parametrize(
    "text,compressed",
    [
        ("0:0:0:0:0:0:0:0", "::"),
        ("0:0:0:0:0:0:0:1", "::1"),
        ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("1:0:2:3:4:5:6:7", "1:0:2:3:4:5:6:7"),
        ("1:0:0:2:0:0:0:3", "1:0:0:2::3"),
        ("1:0:0:2:3:0:0:4", "1::2:3:0:0:4"),
        ("fe80:0:0:0:0:0:0:0", "fe80::"),
        ("::ffff:192.0.2.128", "::ffff:192.0.2.128"),
        ("::ffff:c000:280", "::ffff:192.0.2.128"),
    ],
)
def test_ipv6_rfc5952_form(text, compressed):
    assert v.normalize_ipv6(text) == compressed


def test_ipv6_value_bounds():
    for bad in (-1, 1 << 128, True, "::1"):
        with pytest.raises(ParseError):
            v.ipv6_compress(bad)  # type: ignore[arg-type]
        with pytest.raises(ParseError):
            v.is_public_ipv6_int(bad)  # type: ignore[arg-type]
    assert not v.is_valid_ipv6(None)


# --------------------------------------------------------------------------
# Host names and TLDs
# --------------------------------------------------------------------------


def test_tld_set_contents():
    assert isinstance(v.TLD_SET, frozenset)
    assert 1400 <= len(v.TLD_SET) <= 1700
    for tld in ("com", "net", "org", "io", "ru", "cn", "de", "uk", "xyz", "top", "zip", "xn--p1ai", "onion"):
        assert tld in v.TLD_SET
    for not_tld in ("exe", "dll", "sys", "json", "txt", "local", "localhost", "bin", "lan"):
        assert not_tld not in v.TLD_SET
    pattern = re.compile(r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})")
    assert all(pattern.fullmatch(tld) for tld in v.TLD_SET)
    assert re.fullmatch(r"\d{10}", v.IANA_TLD_LIST_VERSION)


@pytest.mark.parametrize(
    "name",
    ["example.com", "sub.example.co.uk", "EXAMPLE.COM", "a-b.io", "xn--80ak6aa92e.com", "1.example.net",
     "example.com.", "a" * 63 + ".com", "evil.onion"],
)
def test_valid_domains(name):
    assert v.is_valid_hostname(name)
    assert v.is_valid_domain(name)


@pytest.mark.parametrize(
    "name",
    ["localhost", "example.invalidtld", "-a.com", "a-.com", "a..com", ".a.com", "a" * 64 + ".com",
     ("a" * 60 + ".") * 5 + "com", "1.2.3.4", "", "exa mple.com", "ex_ample.com", "example.com..", None, 42,
     "bücher.de"],
)
def test_invalid_domains(name):
    assert not v.is_valid_domain(name)


def test_hostname_length_limits():
    labels = ["a" * 63] * 3 + ["b" * 61]
    name = ".".join(labels)
    assert len(name) == 253 and v.is_valid_hostname(name)
    assert not v.is_valid_hostname(name + "c")
    assert v.is_valid_hostname(name + ".")
    assert not v.is_valid_hostname(".")


def test_custom_tlds_are_normalized():
    assert v.normalize_tlds(None) is v.TLD_SET
    assert v.normalize_tlds(v.TLD_SET) is v.TLD_SET
    assert v.normalize_tlds([".LOCAL", " Corp ", ""]) == frozenset({"local", "corp"})
    assert v.normalize_tlds(frozenset({".Lan"})) == frozenset({"lan"})
    assert v.is_valid_domain("printer.lan", tlds={"lan"})
    assert not v.is_valid_domain("example.com", tlds={"lan"})


@pytest.mark.parametrize("bad", ["com", b"com", 7, ["com", 3], frozenset({"com", 3})])
def test_custom_tlds_reject_bad_input(bad):
    with pytest.raises(ParseError):
        v.normalize_tlds(bad)


def test_custom_tlds_hard_cap():
    with pytest.raises(ParseError):
        v.normalize_tlds(str(i) for i in range(v.MAX_TLD_ENTRIES + 5))


# --------------------------------------------------------------------------
# Base58 / Base58Check
# --------------------------------------------------------------------------

BASE58_VECTORS = [  # Bitcoin Core src/test/data/base58_encode_decode.json
    ("", ""),
    ("61", "2g"),
    ("626262", "a3gV"),
    ("636363", "aPEr"),
    ("73696d706c792061206c6f6e6720737472696e67", "2cFupjhnEsSn59qHXstmK2ffpLv2"),
    ("00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"),
    ("516b6fcd0f", "ABnLTmg"),
    ("bf4f89001e670274dd", "3SEo3LWLoPntC"),
    ("572e4794", "3EFU7m"),
    ("ecac89cad93923c02321", "EJDM8drfXA6uyA"),
    ("10c8511e", "Rt5zm"),
    ("00000000000000000000", "1111111111"),
]


@pytest.mark.parametrize("hex_data,encoded", BASE58_VECTORS)
def test_base58_known_answers(hex_data, encoded):
    assert v.base58_encode(bytes.fromhex(hex_data)) == encoded
    assert v.base58_decode(encoded) == bytes.fromhex(hex_data)


@pytest.mark.parametrize("text", ["0", "O", "I", "l", "1 2", "abc+", "abé", "\x00"])
def test_base58_rejects_invalid_characters(text):
    with pytest.raises(ParseError):
        v.base58_decode(text)


def test_base58_hard_caps_and_types():
    with pytest.raises(ParseError):
        v.base58_decode("2" * (v.MAX_BASE58_LENGTH + 1))
    with pytest.raises(ParseError):
        v.base58_encode(b"\x01" * (v.MAX_BASE58_BYTES + 1))
    for bad in (None, 5, b"abc"):
        with pytest.raises(ParseError):
            v.base58_decode(bad)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        v.base58_encode("abc")  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        v.base58check_encode("abc")  # type: ignore[arg-type]


def test_base58_round_trip_random():
    rng = random.Random(58)
    for _ in range(500):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 40)))
        if rng.random() < 0.3:
            data = b"\x00" * rng.randint(1, 4) + data
        assert v.base58_decode(v.base58_encode(data)) == data
        if data:
            assert v.base58check_decode(v.base58check_encode(data)) == data


def test_base58check_needs_a_payload():
    with pytest.raises(ParseError):
        v.base58check_encode(b"")
    with pytest.raises(ParseError):
        v.base58check_decode(v.base58_encode(v.sha256d(b"")[:4]))


def test_genesis_address_checksum_passes():
    raw = v.base58_decode(GENESIS)
    assert len(raw) == 25
    assert raw[0] == 0x00
    assert raw[1:21].hex() == "62e907b15cbf27d5425399ebf6f0fb50ebb88f18"
    assert hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]
    assert v.base58check_valid(GENESIS)
    assert v.is_btc_address(GENESIS)


@pytest.mark.parametrize("address,version", [(P2SH_EXAMPLE, 0x05), (P2PKH_EXAMPLE, 0x00)])
def test_more_mainnet_addresses(address, version):
    assert v.base58check_valid(address)
    assert v.base58check_decode(address)[0] == version
    assert v.is_btc_address(address)


@pytest.mark.parametrize(
    "address",
    [
        GENESIS[:-1] + "b",  # one character changed
        GENESIS[:10] + GENESIS[11] + GENESIS[10] + GENESIS[12:],  # two characters swapped
        GENESIS[:-1],  # truncated
        "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L",  # valid Base58 but not a valid checksum
        "1",
        "",
        "0A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    ],
)
def test_invalid_checksums_fail(address):
    assert not v.base58check_valid(address)
    assert not v.is_btc_address(address)


def test_non_mainnet_versions_are_not_btc_addresses():
    testnet = v.base58check_encode(b"\x6f" + bytes(20))
    assert v.base58check_valid(testnet)
    assert not v.is_btc_address(testnet)
    wrong_version = v.base58check_encode(b"\x00" + bytes(19))  # 20-byte payload
    assert not v.is_btc_address(wrong_version)
    for bad in (None, 5, b"1A1z"):
        assert not v.base58check_valid(bad)
        assert not v.is_btc_address(bad)


def test_sha256d():
    assert v.sha256d(b"") == hashlib.sha256(hashlib.sha256(b"").digest()).digest()


# --------------------------------------------------------------------------
# Bech32 / Bech32m
# --------------------------------------------------------------------------


def test_bip173_p2wpkh():
    version, program = v.segwit_decode("bc", P2WPKH)
    assert (version, program.hex()) == (0, "751e76e8199196d454941c45d1b3a323f1433bd6")
    assert v.segwit_decode("bc", P2WPKH.upper()) == (version, program)
    assert v.is_btc_address(P2WPKH) and v.is_btc_address(P2WPKH.upper())


def test_bip173_p2wsh_program_is_sha256_of_p2pk_script():
    version, program = v.segwit_decode("bc", P2WSH)
    p2pk_script = bytes.fromhex("21" + "02" + SECP256K1_GX + "ac")
    assert version == 0
    assert program == hashlib.sha256(p2pk_script).digest()


def test_bip350_taproot_program_is_generator_x():
    version, program = v.segwit_decode("bc", P2TR)
    assert (version, program.hex()) == (1, SECP256K1_GX)
    assert v.bech32_decode(P2TR)[2] == "bech32m"


@pytest.mark.parametrize(
    "address",
    [
        P2WPKH[:-1] + ("q" if P2WPKH[-1] != "q" else "p"),  # bad checksum
        P2WPKH[:5] + P2WPKH[5:].upper(),  # mixed case
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",  # testnet HRP
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t",  # truncated
        "bc1" + "q" * 100,  # too long
        "bc1q",  # too short
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3tb",  # 'b' is not in the charset
    ],
)
def test_invalid_segwit_addresses(address):
    with pytest.raises(ParseError):
        v.segwit_decode("bc", address)
    assert not v.is_btc_address(address)


def test_wrong_checksum_variant_is_rejected():
    program = bytes.fromhex(SECP256K1_GX)
    data = [1] + v._convert_bits(program, 8, 5, True)
    bech32_v1 = v.bech32_encode("bc", data, "bech32")  # v1 must use bech32m
    with pytest.raises(ParseError):
        v.segwit_decode("bc", bech32_v1)
    data0 = [0] + v._convert_bits(bytes(20), 8, 5, True)
    bech32m_v0 = v.bech32_encode("bc", data0, "bech32m")  # v0 must use bech32
    with pytest.raises(ParseError):
        v.segwit_decode("bc", bech32m_v0)


def test_segwit_round_trip_random():
    rng = random.Random(173)
    for _ in range(300):
        version = rng.randint(0, 16)
        size = rng.choice([20, 32]) if version == 0 else rng.randint(2, 40)
        program = bytes(rng.randrange(256) for _ in range(size))
        address = v.segwit_encode("bc", version, program)
        assert v.segwit_decode("bc", address) == (version, program)
        assert v.is_btc_address(address)


def test_segwit_rule_violations():
    with pytest.raises(ParseError):
        v.segwit_encode("bc", 0, bytes(25))  # v0 programs are 20 or 32 bytes
    with pytest.raises(ParseError):
        v.segwit_encode("bc", 17, bytes(20))
    with pytest.raises(ParseError):
        v.segwit_encode("bc", 1, bytes(41))
    with pytest.raises(ParseError):
        v.segwit_encode("bc", 1, "nope")  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        v.bech32_encode("", [0])
    with pytest.raises(ParseError):
        v.bech32_encode("bc", [32])
    with pytest.raises(ParseError):
        v.bech32_encode("bc", [0], "bech33")
    with pytest.raises(ParseError):
        v.bech32_encode("bc", [0] * 90)
    with pytest.raises(ParseError):
        v.segwit_decode(None, P2WPKH)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        v.bech32_decode(None)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        v.bech32_decode("bc1 qw508d")
    with pytest.raises(ParseError):
        v._convert_bits([1, 2, 300], 5, 8, False)
    # A data part with only the checksum carries no witness version.
    empty = v.bech32_encode("bc", [], "bech32")
    with pytest.raises(ParseError):
        v.segwit_decode("bc", empty)


def test_segwit_padding_and_version_limits():
    groups = v._convert_bits(bytes(20), 8, 5, True)
    bad_padding = v.bech32_encode("bc", [0] + groups + [1], "bech32")  # 5 extra non-zero bits
    with pytest.raises(ParseError, match="padding"):
        v.segwit_decode("bc", bad_padding)
    version_17 = v.bech32_encode("bc", [17] + groups, "bech32m")
    with pytest.raises(ParseError, match="above 16"):
        v.segwit_decode("bc", version_17)
    assert not v.is_btc_address(version_17)
