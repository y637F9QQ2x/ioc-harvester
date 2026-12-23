from __future__ import annotations

import pytest

from ioc_harvester.core import IOC_TYPES, ParseError
from ioc_harvester.core import extractors as x

GENESIS = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
P2WPKH = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
MD5_EMPTY = "d41d8cd98f00b204e9800998ecf8427e"
SHA1_EMPTY = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def run(func, text, **kwargs):
    """Call an extractor and assert the offset/raw invariant for every result."""
    found = func(text, **kwargs)
    for ioc in found:
        assert text[ioc.offset : ioc.offset + len(ioc.raw)] == ioc.raw, ioc
    return found


def values(func, text, **kwargs):
    return [ioc.value for ioc in run(func, text, **kwargs)]


# --------------------------------------------------------------------------
# IPv4
# --------------------------------------------------------------------------


def test_ipv4_basic_with_offsets():
    text = "C2 at 8.8.8.8, backup 1.1.1.1:443"
    found = run(x.extract_ipv4, text)
    assert [(i.value, i.offset) for i in found] == [("8.8.8.8", 6), ("1.1.1.1", 22)]
    assert all(i.type == "ipv4" and i.confidence == 0.8 for i in found)


@pytest.mark.parametrize(
    "text",
    ["999.1.1.1", "256.0.0.1", "1.2.3.256", "0.0.0.0", "0.1.2.3", "255.255.255.255", "01.2.3.4", "1.2.3.04",
     "1.2.3.4.5", "1.3.6.1.4.1.311.60.2.1.3", "v.1.2.3.4.5", "a1.2.3.4", "1.2.3.4x", "1.2.3", "1234.5.6.7",
     "\uff11.\uff12.\uff13.\uff14"],
)
def test_ipv4_rejects_invalid_and_non_hosts(text):
    assert run(x.extract_ipv4, text) == []


def test_ipv4_sentence_end_and_brackets():
    assert values(x.extract_ipv4, "Connect to 93.184.216.34.") == ["93.184.216.34"]
    assert values(x.extract_ipv4, "(203.0.114.5)") == ["203.0.114.5"]
    assert values(x.extract_ipv4, "ip=45.33.32.156;port=80") == ["45.33.32.156"]


def test_ipv4_private_filtering_and_confidence():
    text = "10.0.0.5 172.16.1.1 192.168.1.10 127.0.0.1 169.254.1.1 224.0.0.251 8.8.8.8 4.0.0.0"
    every = {i.value: i.confidence for i in run(x.extract_ipv4, text)}
    assert every == {
        "10.0.0.5": 0.5, "172.16.1.1": 0.5, "192.168.1.10": 0.5, "127.0.0.1": 0.5,
        "169.254.1.1": 0.5, "224.0.0.251": 0.5, "8.8.8.8": 0.8, "4.0.0.0": 0.5,
    }
    assert values(x.extract_ipv4, text, public_only=True) == ["8.8.8.8", "4.0.0.0"]


@pytest.mark.parametrize(
    "text",
    [
        '<assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" />',
        "System, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089",
        "manifestVersion='1.0.0.0'",
        "FileVersion: 1.2.3.4",
        "ProductVersion 8.8.8.8",
        "VERSION = \"45.33.32.156\"",
        "version\t=\t' 1.1.1.1",
    ],
)
def test_ipv4_after_version_key_is_low_confidence(text):
    found = run(x.extract_ipv4, text)
    assert len(found) == 1
    assert found[0].type == "ipv4" and found[0].confidence == 0.3


def test_ipv4_version_key_must_directly_precede_the_quad():
    # Text between the key and the quad, or a key after it, keeps the address score.
    text = "version 2 at 8.8.8.8; 45.33.32.156 version=; Version=x 1.1.1.1"
    assert {i.value: i.confidence for i in run(x.extract_ipv4, text)} == {
        "8.8.8.8": 0.8, "45.33.32.156": 0.8, "1.1.1.1": 0.8,
    }
    # A quad at the very start, and a key farther back than the lookback, are unaffected.
    assert run(x.extract_ipv4, "8.8.8.8")[0].confidence == 0.8
    assert run(x.extract_ipv4, "version" + " " * 20 + "8.8.8.8")[0].confidence == 0.8
    # public_only still decides first; a public version quad stays visible at 0.3.
    assert run(x.extract_ipv4, 'version="10.0.0.1"', public_only=True) == []
    assert [i.confidence for i in run(x.extract_ipv4, 'version="6.0.0.0"', public_only=True)] == [0.3]


@pytest.mark.parametrize(
    "text",
    [
        "conversion 8.8.8.8",
        "diversion: 8.8.8.8",
        "subversion=8.8.8.8",
        "inversion = '8.8.8.8",
        "ip version 8.8.8.8",
        "Version 8.8.8.8",
        "</version>8.8.8.8",
        "reconfileversion: 8.8.8.8",
    ],
)
def test_ipv4_after_a_word_ending_in_version_keeps_the_address_score(text):
    found = run(x.extract_ipv4, text)
    assert [(i.value, i.confidence) for i in found] == [("8.8.8.8", 0.8)]


@pytest.mark.parametrize(
    "text",
    [
        '{"version": "1.2.3.4"}',
        "{'Version':'1.2.3.4'}",
        "<version>1.2.3.4</version>",
        '[assembly: AssemblyVersion("1.2.3.4")]',
        '[assembly: AssemblyFileVersion("1.2.3.4")]',
        "version(1.2.3.4)",
        "AssemblyFileVersion   1.2.3.4",
    ],
)
def test_ipv4_after_json_xml_and_attribute_version_keys_is_low_confidence(text):
    found = run(x.extract_ipv4, text)
    assert [(i.value, i.confidence) for i in found] == [("1.2.3.4", 0.3)]


def test_ipv4_version_key_beyond_the_lookback_is_ignored():
    assert run(x.extract_ipv4, "version=" + " " * 40 + "8.8.8.8")[0].confidence == 0.8
    assert run(x.extract_ipv4, "version=" + " " * 4 + "8.8.8.8")[0].confidence == 0.3


def test_ipv4_version_quad_hidden_at_setting_default_but_kept_below_it():
    from ioc_harvester.core.harvest import HarvestOptions, StringBlob, harvest

    blob = StringBlob(0, 'version="6.0.0.0" and 6.0.0.1')
    shown = {(i.value, i.confidence) for i in harvest([blob], HarvestOptions(min_confidence=0.4)).iocs if i.type == "ipv4"}
    assert shown == {("6.0.0.1", 0.8)}
    low = harvest([blob], HarvestOptions(min_confidence=0.2)).iocs
    assert ("6.0.0.0", 0.3) in {(i.value, i.confidence) for i in low if i.type == "ipv4"}


def test_ipv4_bytes_input_uses_byte_offsets():
    data = b"\x00\xff\xfe8.8.4.4\x00"
    found = run(x.extract_ipv4, data.decode("latin-1"))
    assert [(i.value, i.offset) for i in x.extract_ipv4(data)] == [("8.8.4.4", 3)] == [(i.value, i.offset) for i in found]
    assert x.extract_ipv4(bytearray(data))[0].offset == 3
    assert x.extract_ipv4(memoryview(data))[0].offset == 3


# --------------------------------------------------------------------------
# IPv6
# --------------------------------------------------------------------------


def test_ipv6_full_and_compressed_are_normalized():
    text = "a 2001:0DB8:0000:0000:0000:FF00:0042:8329 b 2606:4700:4700::1111 c FE80::1"
    found = run(x.extract_ipv6, text)
    assert [i.value for i in found] == ["2001:db8::ff00:42:8329", "2606:4700:4700::1111", "fe80::1"]
    assert [i.raw for i in found] == ["2001:0DB8:0000:0000:0000:FF00:0042:8329", "2606:4700:4700::1111", "FE80::1"]
    assert [i.confidence for i in found] == [0.5, 0.7, 0.5]
    assert values(x.extract_ipv6, text, public_only=True) == ["2606:4700:4700::1111"]


def test_ipv6_in_urls_and_with_zone_or_punctuation():
    assert values(x.extract_ipv6, "http://[2001:4860:4860::8888]:53/") == ["2001:4860:4860::8888"]
    assert values(x.extract_ipv6, "fe80::1%eth0") == ["fe80::1"]
    assert values(x.extract_ipv6, "Server 2001:4860::1: refused.") == ["2001:4860::1"]
    assert values(x.extract_ipv6, "end 2001:4860::2.") == ["2001:4860::2"]
    assert values(x.extract_ipv6, "mapped ::ffff:1.2.3.4") == ["::ffff:1.2.3.4"]
    assert values(x.extract_ipv6, "loopback ::1") == ["::1"]


@pytest.mark.parametrize(
    "text",
    ["std::string", "Foo::Bar", "a :: b", "::", "0::0", "12:34:56", "00:1A:2B:3C:4D:5E", "x::1", "::1x",
     "1::2::3", "12345::1", ":::", "fe80::zz", "1:2:3:4:5:6:7:8:9"],
)
def test_ipv6_rejects_identifiers_and_invalid(text):
    assert run(x.extract_ipv6, text) == []


# --------------------------------------------------------------------------
# Domains
# --------------------------------------------------------------------------


def test_domains_valid_tlds():
    text = "beacon evil-c2.xyz and cdn.example.co.uk, also update.microsoft-cdn.net."
    assert values(x.extract_domains, text) == ["evil-c2.xyz", "cdn.example.co.uk", "update.microsoft-cdn.net"]


@pytest.mark.parametrize(
    "text",
    ["kernel32.dll", "malware.exe", "config.json", "driver.sys", "app.js", "localhost", "foo.local",
     "example.invalid", "host.test", "printer.lan", "dc01.corp", "box.internal", "name.alt", "x.y2k", "a.b",
     "C:\\temp\\x.zip", "/var/www/x.zip", "a..com", "-bad.com", "under_score.com", "1.2.3.4"],
)
def test_domains_rejected(text):
    assert run(x.extract_domains, text) == []


def test_hand_written_word_lists_do_not_overlap():
    from ioc_harvester.core import validators as v

    assert not (x.AMBIGUOUS_TLDS & v.FILE_EXTENSIONS) and not (x.AMBIGUOUS_TLDS & v.NON_PUBLIC_TLDS)
    assert all(v.is_plausible_tld(tld) for tld in x.AMBIGUOUS_TLDS)
    assert run(x.extract_domains, "foo.xn--abc- bar.xn--") == []


def test_domains_with_uncommon_tlds_get_a_lower_confidence():
    # No list of delegated TLDs is bundled: any alphabetic TLD can be real, but
    # code such as Go's runtime.mallocgc looks the same, so it stays below the default 0.4.
    found = {i.value: i.confidence for i in run(x.extract_domains, "c2.example.newgtld runtime.mallocgc evil.ru")}
    assert found == {"c2.example.newgtld": 0.35, "runtime.mallocgc": 0.35, "evil.ru": 0.6}
    assert values(x.extract_domains, "runtime.mallocgc", tlds={"mallocgc"}) == ["runtime.mallocgc"]
    assert run(x.extract_domains, "runtime.mallocgc", tlds={"mallocgc"})[0].confidence == 0.6
    assert run(x.extract_all, "runtime.mallocgc", min_confidence=0.4) == []


def test_domains_custom_tlds():
    assert values(x.extract_domains, "printer.lan web.corp a.com", tlds={"lan", "CORP"}) == ["printer.lan", "web.corp"]
    assert values(x.extract_domains, "a.com", tlds=frozenset({"com"})) == ["a.com"]
    with pytest.raises(ParseError):
        x.extract_domains("a.com", tlds="com")


def test_domain_normalization_and_confidence():
    found = {i.raw: (i.value, i.confidence) for i in run(x.extract_domains, "Evil.COM evil.com README.md libc.so window.top this.data evil.onion")}
    assert found == {
        "Evil.COM": ("evil.com", 0.35),
        "evil.com": ("evil.com", 0.6),
        "README.md": ("readme.md", 0.25),
        "libc.so": ("libc.so", 0.25),
        "window.top": ("window.top", 0.25),
        "this.data": ("this.data", 0.25),
        "evil.onion": ("evil.onion", 0.6),
    }


def test_domains_in_urls_and_emails_are_reported():
    assert values(x.extract_domains, "http://evil.com/a.zip and //cdn.evil.net/x and bob@mail.example.org") == [
        "evil.com", "cdn.evil.net", "mail.example.org",
    ]


def test_domains_boundaries():
    assert values(x.extract_domains, "example.com.") == ["example.com"]
    assert values(x.extract_domains, "punycode xn--80ak6aa92e.xn--p1ai") == ["xn--80ak6aa92e.xn--p1ai"]
    assert run(x.extract_domains, "example.com.1") == []
    assert run(x.extract_domains, "example.comx1") == []
    assert run(x.extract_domains, "example.com-x") == []
    long_label = "a" * 64 + ".com"
    assert values(x.extract_domains, long_label) == []
    long_name = ".".join(["a" * 63] * 4) + ".com"  # 259 characters
    assert run(x.extract_domains, long_name) == []


# --------------------------------------------------------------------------
# URLs
# --------------------------------------------------------------------------


def test_urls_basic():
    text = "GET http://evil.com/gate.php?id=1&x=2#frag then https://cdn.example.net:8443/a/B.js"
    found = run(x.extract_urls, text)
    assert [i.value for i in found] == ["http://evil.com/gate.php?id=1&x=2#frag", "https://cdn.example.net:8443/a/B.js"]
    assert all(i.type == "url" and i.confidence == 0.9 for i in found)


def test_url_normalization_keeps_path_case():
    found = run(x.extract_urls, "HTTPS://User:Pw@EVIL.Example.COM/Path/File.EXE")
    assert [(i.value, i.raw) for i in found] == [
        ("https://User:Pw@evil.example.com/Path/File.EXE", "HTTPS://User:Pw@EVIL.Example.COM/Path/File.EXE"),
    ]


def test_url_hosts():
    assert values(x.extract_urls, "http://45.33.32.156/x") == ["http://45.33.32.156/x"]
    assert values(x.extract_urls, "http://[2001:DB8::1]:8080/x") == ["http://[2001:db8::1]:8080/x"]
    assert values(x.extract_urls, "http://evil.com:/x") == ["http://evil.com:/x"]
    assert values(x.extract_urls, "http://evil.com./x") == ["http://evil.com./x"]
    assert values(x.extract_urls, "http://abc.onion/x") == ["http://abc.onion/x"]
    assert values(x.extract_urls, "http://printer.lan/", tlds={"lan"}) == ["http://printer.lan/"]
    # Any alphabetic TLD is accepted after an explicit scheme; no TLD list is bundled.
    assert values(x.extract_urls, "http://c2.example.newgtld/x") == ["http://c2.example.newgtld/x"]
    assert run(x.extract_urls, "http://c2.example.newgtld/x", tlds={"com"}) == []


@pytest.mark.parametrize(
    "text",
    ["http://localhost/x", "http://%s/gate.php", "http://999.1.1.1/", "http://evil.invalid/", "http://box.local/",
     "http://update.exe/", "http://evil.c0m/", "http:///x",
     "http://evil.com:99999/", "http://evil.com:8a/", "http://[2001:db8::zz]/", "http://[::1/", "http://a:b:c/",
     "http://@/", "ftp://evil.com/", "http://", "http://[2001:db8::1]:99999/", "http://[2001:db8::1]x/"],
)
def test_url_rejects_bad_hosts(text):
    assert run(x.extract_urls, text) == []


def test_url_trailing_punctuation_and_brackets():
    assert values(x.extract_urls, "see http://evil.com/a.") == ["http://evil.com/a"]
    assert values(x.extract_urls, "(see http://evil.com/a)") == ["http://evil.com/a"]
    assert values(x.extract_urls, "http://en.wikipedia.org/wiki/Foo_(bar)") == ["http://en.wikipedia.org/wiki/Foo_(bar)"]
    assert values(x.extract_urls, "[http://evil.com/x]") == ["http://evil.com/x"]
    assert values(x.extract_urls, "'http://evil.com/q'") == ["http://evil.com/q"]
    assert values(x.extract_urls, '"http://evil.com/q"') == ["http://evil.com/q"]
    assert values(x.extract_urls, "http://evil.com/a!?,;:*") == ["http://evil.com/a"]


def test_url_nested_and_glued():
    found = values(x.extract_urls, "http://redir.com/?u=http://evil.com/x")
    assert found == ["http://redir.com/?u=http://evil.com/x", "http://evil.com/x"]
    assert values(x.extract_urls, "\x07Zhttp://evil.com/p") == ["http://evil.com/p"]


def test_url_length_cap():
    ok = "http://evil.com/" + "a" * (x.MAX_URL_BODY - len("evil.com/"))
    assert values(x.extract_urls, ok) == [ok]
    too_long = ok + "b"
    assert run(x.extract_urls, too_long) == []


# --------------------------------------------------------------------------
# E-mail addresses
# --------------------------------------------------------------------------


def test_emails():
    text = "mailto:Bob.Smith+tag@Mail.Example.ORG, admin@evil.ru"
    found = run(x.extract_emails, text)
    assert [(i.value, i.offset, i.confidence) for i in found] == [
        ("Bob.Smith+tag@mail.example.org", 7, 0.85),
        ("admin@evil.ru", 39, 0.85),
    ]


@pytest.mark.parametrize(
    "text",
    ["_CreateFileW@28", "?Foo@@YAXXZ", "user@localhost", "user@host.invalid", "user@host.local", "user@x.dll",
     ".bob@evil.com", "bob.@evil.com",
     "bo..b@evil.com", "a" * 65 + "@evil.com", "@evil.com", "bob@", "bob@evil", "bob@-evil.com"],
)
def test_emails_rejected(text):
    assert run(x.extract_emails, text) == []


def test_email_total_length_cap():
    domain = ".".join(["d" * 62] * 3) + ".com"
    assert len(domain) == 192
    assert values(x.extract_emails, "a" * 64 + "@" + domain) == []  # 257 > 254 characters
    assert values(x.extract_emails, "a" * 61 + "@" + domain) == ["a" * 61 + "@" + domain]  # exactly 254


def test_emails_custom_tlds():
    assert values(x.extract_emails, "ops@printer.lan", tlds={"lan"}) == ["ops@printer.lan"]
    assert values(x.extract_emails, "ops@printer.lan") == []
    assert values(x.extract_emails, "ops@c2.example.newgtld") == ["ops@c2.example.newgtld"]
    assert values(x.extract_emails, "ops@c2.example.newgtld", tlds={"com"}) == []


# --------------------------------------------------------------------------
# Hashes
# --------------------------------------------------------------------------


def test_hashes_exact_lengths():
    text = f"md5={MD5_EMPTY} sha1:{SHA1_EMPTY} sha256 {SHA256_EMPTY}"
    found = run(x.extract_hashes, text)
    assert [(i.type, i.value, i.confidence) for i in found] == [
        ("md5", MD5_EMPTY, 0.6), ("sha1", SHA1_EMPTY, 0.65), ("sha256", SHA256_EMPTY, 0.7),
    ]


def test_hashes_mixed_case_is_normalized():
    mixed = "D41d8CD98f00B204e9800998ECF8427e"
    found = run(x.extract_hashes, f"hash {mixed}!")
    assert [(i.value, i.raw) for i in found] == [(MD5_EMPTY, mixed)]


@pytest.mark.parametrize("length", [31, 33, 39, 41, 63, 65, 128])
def test_hashes_wrong_lengths_rejected(length):
    token = (SHA256_EMPTY * 3)[:length]
    assert run(x.extract_hashes, f" {token} ") == []


@pytest.mark.parametrize(
    "text",
    ["0" * 32, "f" * 40, "1234567890" * 3 + "12", "deadbeef" * 4, "abcdef" * 5 + "ab", "x" + MD5_EMPTY,
     MD5_EMPTY + "g", "0x" + MD5_EMPTY[2:] + "zz", MD5_EMPTY[:16] + "-" + MD5_EMPTY[16:]],
)
def test_hashes_rejected(text):
    assert run(x.extract_hashes, text) == []


def test_hashes_with_underscore_and_path_boundaries():
    assert values(x.extract_hashes, f"file_{MD5_EMPTY}.bin") == [MD5_EMPTY]
    assert values(x.extract_hashes, f"/files/{SHA1_EMPTY}/") == [SHA1_EMPTY]


# --------------------------------------------------------------------------
# Registry keys
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,expected",
    [
        (r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft", r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft"),
        (r"HKLM\Software\Classes", r"HKEY_LOCAL_MACHINE\Software\Classes"),
        (r"HKCU\Software\Run", r"HKEY_CURRENT_USER\Software\Run"),
        (r"HKCR\.exe\shell", r"HKEY_CLASSES_ROOT\.exe\shell"),
        (r"HKU\S-1-5-18\Software", r"HKEY_USERS\S-1-5-18\Software"),
        (r"HKCC\System\CurrentControlSet", r"HKEY_CURRENT_CONFIG\System\CurrentControlSet"),
        (r"HKEY_PERFORMANCE_DATA\Counters", r"HKEY_PERFORMANCE_DATA\Counters"),
        (r"hklm\software\x", r"HKEY_LOCAL_MACHINE\software\x"),
        (r"HKLM:\Software\X", r"HKEY_LOCAL_MACHINE\Software\X"),
        ("HKLM\\\\Software\\\\X", r"HKEY_LOCAL_MACHINE\Software\X"),
        (r"HKCR\MIME\Database\Content Type\text/html", r"HKEY_CLASSES_ROOT\MIME\Database\Content Type\text/html"),
    ],
)
def test_registry_roots_are_canonicalized(text, expected):
    found = run(x.extract_registry_keys, text)
    assert [i.value for i in found] == [expected]
    assert found[0].type == "registry_key" and found[0].confidence == 0.85


def test_registry_spaces_and_command_lines():
    run_key = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run"
    cases = {
        r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Updater /d C:\x.exe /f": run_key,
        r"-Path HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name U -Value C:\x.exe": run_key,
        r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon /v Shell": r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        r"Failed to open HKLM\Software\X: error %d": r"HKEY_LOCAL_MACHINE\Software\X",
        r'"HKLM\Software\Quoted Key\Sub" next': r"HKEY_LOCAL_MACHINE\Software\Quoted Key\Sub",
        r"HKLM\Software\Vendor (x64)\Run": r"HKEY_LOCAL_MACHINE\Software\Vendor (x64)\Run",
        r"open HKLM\Software\X.": r"HKEY_LOCAL_MACHINE\Software\X",
        r"open HKLM\Software\X\.": r"HKEY_LOCAL_MACHINE\Software\X",
        r"HKLM\Software\Run\upd -> %APPDATA%\upd.exe": r"HKEY_LOCAL_MACHINE\Software\Run\upd",
        # Documented limitation: the last component ends at its first whitespace.
        r"HKLM\Software\Vendor (x64)": r"HKEY_LOCAL_MACHINE\Software\Vendor",
    }
    for text, expected in cases.items():
        assert values(x.extract_registry_keys, text) == [expected], text


@pytest.mark.parametrize("text", ["HKEY_LOCAL_MACHINE", "HKLM\\", "XHKLM\\Software", "HKLMX\\Software", "HKLM/Software", "HKLM\\ x"])
def test_registry_rejected(text):
    assert run(x.extract_registry_keys, text) == []


def test_registry_multiple_and_length_cap():
    text = r"HKLM\A\B and HKCU\C"
    assert values(x.extract_registry_keys, text) == [r"HKEY_LOCAL_MACHINE\A\B", r"HKEY_CURRENT_USER\C"]
    long_key = "HKLM" + ("\\" + "k" * 200) * 6
    assert run(x.extract_registry_keys, long_key) == []


# --------------------------------------------------------------------------
# File paths
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,expected",
    [
        (r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\cmd.exe"),
        ("c:/users/public/a.dll", r"c:\users\public\a.dll"),
        ("C:\\\\Windows\\\\System32\\\\drivers\\\\etc\\\\hosts", r"C:\Windows\System32\drivers\etc\hosts"),
        (r'"C:\Program Files (x86)\App\app.exe" -k netsvcs', r"C:\Program Files (x86)\App\app.exe"),
        (r"C:\Windows\System32\cmd.exe /c del x", r"C:\Windows\System32\cmd.exe"),
        (r"C:\Program Files\My App - Copy\run.exe -silent", r"C:\Program Files\My App - Copy\run.exe"),
        (r"C:\Program Files\App\svc.exe -k netsvcs", r"C:\Program Files\App\svc.exe"),
        (r"C:\Users\*\AppData\*.dat", r"C:\Users\*\AppData\*.dat"),
        (r"\\10.0.0.5\c$\Windows\Temp\s.exe", r"\\10.0.0.5\c$\Windows\Temp\s.exe"),
        (r"\\.\pipe\msagent_12", r"\\.\pipe\msagent_12"),
        (r"%APPDATA%\Microsoft\svchost.exe", r"%APPDATA%\Microsoft\svchost.exe"),
        (r"%ProgramFiles(x86)%\Vendor\x.exe", r"%ProgramFiles(x86)%\Vendor\x.exe"),
        ("/etc/passwd", "/etc/passwd"),
        ("run /tmp/.x/payload.sh now", "/tmp/.x/payload.sh"),
        ("/proc/%d/maps", "/proc/%d/maps"),
        ("cat ~/.ssh/id_rsa", "~/.ssh/id_rsa"),
        ("see /usr/lib/.", "/usr/lib"),
        ("path=/var/log/syslog,", "/var/log/syslog"),
    ],
)
def test_file_paths(text, expected):
    found = run(x.extract_file_paths, text)
    assert [i.value for i in found] == [expected], found
    assert found[0].type == "file_path"


def test_file_path_confidence():
    found = {i.value: i.confidence for i in run(x.extract_file_paths, r"C:\a\b /etc/x ~/y \\srv\share %TEMP%\z")}
    assert found == {r"C:\a\b": 0.75, "/etc/x": 0.6, "~/y": 0.6, r"\\srv\share": 0.75, r"%TEMP%\z": 0.75}


@pytest.mark.parametrize(
    "text",
    ["http://evil.com/a/b/c", "/tmp", "/2023/12/31", "a/b/c", "C:\\", "C: drive", "%s\\%s.exe", "\\\\server",
     "\\\\\\\\server\\share", "./configure/x", "AppleWebKit/537.36 (KHTML)", "C:\\ x", "~/", "//x/y",
     "/" + "a" * 256 + "/b", "/a/" + "b" * 300, "/a" * 65],
)
def test_file_paths_rejected(text):
    assert run(x.extract_file_paths, text) == []


def test_two_paths_on_one_line():
    found = values(x.extract_file_paths, r"copy %TEMP%\a.exe C:\Windows\b.exe")
    assert found == [r"%TEMP%\a.exe", r"C:\Windows\b.exe"]
    found = values(x.extract_file_paths, r"move %TEMP%\a.exe and then %APPDATA%\b.exe")
    assert found == [r"%TEMP%\a.exe", r"%APPDATA%\b.exe"]
    found = values(x.extract_file_paths, r"C:\x.exe HKLM\Software")
    assert found == [r"C:\x.exe"]


@pytest.mark.parametrize(
    "text,expected",
    [
        (r"C:\a.dll;C:\b.dll", [r"C:\a.dll", r"C:\b.dll"]),
        (r"C:\a.dll,D:\b.dll", [r"C:\a.dll", r"D:\b.dll"]),
        (
            r"C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem",
            [r"C:\Windows\System32", r"C:\Windows", r"C:\Windows\System32\Wbem"],
        ),
        (r"PATH=C:\Python\;C:\Python\Scripts\;", [r"C:\Python", r"C:\Python\Scripts"]),
        (r"C:\a\b;D:", [r"C:\a\b"]),
        (r"%TEMP%\x.exe;%APPDATA%\y.dll", [r"%TEMP%\x.exe", r"%APPDATA%\y.dll"]),
        (
            r"%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem",
            [r"%SystemRoot%\system32", r"%SystemRoot%\System32\Wbem"],
        ),
        (r"\\srv\share\a;C:\b\c", [r"\\srv\share\a", r"C:\b\c"]),
        # A separator that starts no new path stays part of the name.
        (r"C:\dir\a;b.txt", [r"C:\dir\a;b.txt"]),
        (r"C:\dir\a,b;c.txt", [r"C:\dir\a,b;c.txt"]),
    ],
)
def test_windows_path_lists(text, expected):
    assert values(x.extract_file_paths, text) == expected


@pytest.mark.parametrize(
    "text,expected",
    [
        ("export PATH=$PATH:/tmp/.x/bin", ["/tmp/.x/bin"]),
        (
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"],
        ),
        ("LD_LIBRARY_PATH=/opt/evil/lib:/usr/lib/x", ["/opt/evil/lib", "/usr/lib/x"]),
        ("/tmp/a.sh:/tmp/b.sh", ["/tmp/a.sh", "/tmp/b.sh"]),
        ("PATH=$PATH:~/bin/x", ["~/bin/x"]),
        # A drive colon still belongs to the drive extractor, URL bodies stay out.
        ("c:/users/public/a.dll", [r"c:\users\public\a.dll"]),
        ("see C:/a/b", [r"C:\a\b"]),
        ("file:///etc/passwd", []),
        ("http://x.com/a/b", []),
    ],
)
def test_unix_path_lists(text, expected):
    assert values(x.extract_file_paths, text) == expected


def test_windows_path_length_cap():
    path = "C:" + ("\\" + "d" * 200) * 6
    assert run(x.extract_file_paths, path) == []


# --------------------------------------------------------------------------
# Bitcoin addresses
# --------------------------------------------------------------------------


def test_btc_addresses_in_text():
    text = f"Send 0.5 BTC to {GENESIS} or bitcoin:3PnzvdS6MCrkAc38HzBF7FBhDZBGqWuXiR?amount=1 or {P2WPKH.upper()}."
    found = run(x.extract_btc_addresses, text)
    assert [i.value for i in found] == [GENESIS, "3PnzvdS6MCrkAc38HzBF7FBhDZBGqWuXiR", P2WPKH]
    assert all(i.type == "btc_address" and i.confidence == 0.95 for i in found)


@pytest.mark.parametrize(
    "text",
    [GENESIS[:-1] + "b", "x" + GENESIS, GENESIS + "0", P2WPKH[:-1] + "q", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
     "Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"],
)
def test_btc_rejected(text):
    assert run(x.extract_btc_addresses, text) == []


# --------------------------------------------------------------------------
# extract_all and argument validation
# --------------------------------------------------------------------------

MIXED = (
    "Beacon http://update.evil-cdn.xyz/gate.php from 45.33.32.156 (fallback 2606:4700:4700::1111); "
    f"mail ops@evil-cdn.xyz; md5 {MD5_EMPTY}; wallet {GENESIS}; "
    r"persist HKCU\Software\Microsoft\Windows\CurrentVersion\Run\upd -> %APPDATA%\upd\upd.exe; /etc/cron.d/upd"
)


def test_extract_all_covers_every_type_family():
    found = run(x.extract_all, MIXED)
    kinds = {i.type for i in found}
    assert kinds == {"url", "domain", "ipv4", "ipv6", "email", "md5", "btc_address", "registry_key", "file_path"}
    assert found == sorted(found, key=lambda i: i.offset)


def test_extract_all_filters():
    only = run(x.extract_all, MIXED, types=["ipv4", "md5"])
    assert {i.type for i in only} == {"ipv4", "md5"}
    strong = run(x.extract_all, MIXED, min_confidence=0.9)
    assert {i.type for i in strong} == {"url", "btc_address"}
    assert run(x.extract_all, MIXED, types=[]) == []
    assert len(run(x.extract_all, MIXED, limit=3)) == 3
    assert run(x.extract_all, "8.8.8.8 10.0.0.1", public_only=True)[0].value == "8.8.8.8"
    assert run(x.extract_all, "ops@printer.lan", tlds={"lan"}, types=["email"])[0].value == "ops@printer.lan"


def test_extract_all_rejects_bad_arguments():
    with pytest.raises(ParseError):
        x.extract_all(MIXED, types=["nope"])
    with pytest.raises(ParseError):
        x.extract_all(MIXED, min_confidence=2)
    with pytest.raises(ParseError):
        x.extract_all(MIXED, public_only="yes")  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        x.extract_all(MIXED, accept=5)  # type: ignore[arg-type]


def test_extract_all_limit_counts_only_kept_results():
    # Results dropped by min_confidence or by the type filter must not use up the limit.
    private_then_public = "10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4 10.0.0.5 8.8.8.8"
    assert values(x.extract_all, private_then_public, types=["ipv4"], min_confidence=0.6, limit=5) == ["8.8.8.8"]
    sha1s_then_md5 = " ".join([SHA1_EMPTY] * 3 + [MD5_EMPTY])
    assert values(x.extract_all, sha1s_then_md5, types=["md5"], limit=3) == [MD5_EMPTY]


def test_extract_all_accept_filter():
    text = "8.8.8.8 1.1.1.1 9.9.9.9 4.4.4.4 http://evil.com/x"
    seen = []

    def skip_ones(ioc):
        seen.append(ioc.value)
        return not ioc.value.startswith("1.")

    # Rejected candidates do not count toward the limit; accept only sees filtered candidates.
    assert values(x.extract_all, text, types=["ipv4"], accept=skip_ones, limit=2) == ["8.8.8.8", "9.9.9.9"]
    assert seen == ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
    assert run(x.extract_all, text, accept=lambda ioc: False) == []
    assert values(x.extract_all, text, accept=lambda ioc: ioc.type == "url") == ["http://evil.com/x"]


EXTRACTORS = [
    x.extract_ipv4, x.extract_ipv6, x.extract_domains, x.extract_urls, x.extract_emails, x.extract_hashes,
    x.extract_registry_keys, x.extract_file_paths, x.extract_btc_addresses, x.extract_all,
]


@pytest.mark.parametrize("func", EXTRACTORS)
def test_argument_validation(func, monkeypatch):
    for bad in (None, 5, 1.5, ["text"], object()):
        with pytest.raises(ParseError):
            func(bad)
    for limit in (-1, True, 1.0, x.MAX_RESULTS + 1):
        with pytest.raises(ParseError):
            func("text", limit=limit)
    assert func("8.8.8.8 http://evil.com/ " + GENESIS, limit=0) == []
    assert func("") == []
    monkeypatch.setattr(x, "MAX_TEXT_LENGTH", 10)
    with pytest.raises(ParseError):
        func("a" * 11)
    with pytest.raises(ParseError):
        func(b"a" * 11)
    assert func("a" * 10) == []


@pytest.mark.parametrize(
    "func,text",
    [
        (x.extract_ipv4, "1.1.1.1 " * 5),
        (x.extract_ipv6, "2001:4860::1 " * 5),
        (x.extract_domains, "a.com " * 5),
        (x.extract_urls, "http://a.com/ " * 5),
        (x.extract_emails, "a@b.com " * 5),
        (x.extract_hashes, (MD5_EMPTY + " ") * 5),
        (x.extract_registry_keys, "HKLM\\a " * 5),
        (x.extract_file_paths, "/a/b " * 5),
        (x.extract_btc_addresses, (GENESIS + " ") * 5),
    ],
)
def test_limit_is_respected(func, text):
    assert len(func(text)) == 5
    assert len(func(text, limit=2)) == 2


def test_every_type_is_reachable():
    produced = {i.type for i in x.extract_all(MIXED + f" {SHA1_EMPTY} {SHA256_EMPTY}")}
    assert produced == set(IOC_TYPES)


# --------------------------------------------------------------------------
# Windowed scanning (no regex call runs over a whole large text)
# --------------------------------------------------------------------------

URL_BODY_FILL = x.MAX_URL_BODY - len("evil.com/")
LONG_DOMAIN = ".".join(["a" * 63] * 3 + ["b" * 57, "com"])
LONG_DRIVE_PATH = "C:" + ("\\" + "p" * 63) * 15 + "\\" + "q" * 61
LONG_UNIX_PATH = ("/" + "u" * 63) * 15 + "/" + "v" * 63
DEEP_REGISTRY_KEY = "HKLM" + "\\k" * 64
WINDOW_TEXTS = {
    "url_2048": "get http://evil.com/" + "a" * URL_BODY_FILL + " done",
    "url_2049": "get http://evil.com/" + "a" * (URL_BODY_FILL + 1) + " done",
    "drive_path_1024": "run " + LONG_DRIVE_PATH + " now",
    "unix_path_1024": "cat " + LONG_UNIX_PATH + " now",
    "domain_253": "see " + LONG_DOMAIN + " and mail ops@" + LONG_DOMAIN + ".",
    "registry_64": "key " + DEEP_REGISTRY_KEY + " set",
    "mixed": MIXED + " " + SHA1_EMPTY + " " + SHA256_EMPTY + " " + P2WPKH,
}


def test_crafted_texts_reach_their_limits():
    assert values(x.extract_urls, WINDOW_TEXTS["url_2048"]) == ["http://evil.com/" + "a" * URL_BODY_FILL]
    assert values(x.extract_urls, WINDOW_TEXTS["url_2049"]) == []
    assert len(LONG_DRIVE_PATH) == len(LONG_UNIX_PATH) == x.MAX_PATH_LENGTH
    assert values(x.extract_file_paths, WINDOW_TEXTS["drive_path_1024"]) == [LONG_DRIVE_PATH]
    assert values(x.extract_file_paths, WINDOW_TEXTS["unix_path_1024"]) == [LONG_UNIX_PATH]
    assert len(LONG_DOMAIN) == 253 and LONG_DOMAIN in values(x.extract_domains, WINDOW_TEXTS["domain_253"])
    assert values(x.extract_registry_keys, WINDOW_TEXTS["registry_64"]) == [
        "HKEY_LOCAL_MACHINE" + "\\k" * x.MAX_SEGMENTS
    ]


@pytest.mark.parametrize("window", [1, 7, 64, 4096])
def test_windowed_scan_equals_one_unbounded_scan(window, monkeypatch):
    # Every text is shorter than the default window, so the default is one unbounded call per pattern.
    texts = list(WINDOW_TEXTS.values())
    if window > 1:
        # Long enough to cross several windows, with matches straddling the boundaries.
        texts.append(" | ".join(WINDOW_TEXTS.values()) + " " + " ".join(f"{n % 256}.8.{n % 7}.9" for n in range(300)))
    expected = [x.extract_all(text) for text in texts]
    monkeypatch.setattr(x, "SCAN_WINDOW", window)
    for text, before in zip(texts, expected):
        assert run(x.extract_all, text) == before


class _RecordingPattern:
    """Stands in for a compiled pattern and records the span of every scanning call."""

    def __init__(self, pattern, calls):
        self._pattern = pattern
        self._calls = calls

    def _span(self, string, pos, endpos):
        end = len(string) if endpos is None else min(endpos, len(string))
        self._calls.append(end - pos)

    def finditer(self, string, pos=0, endpos=None):
        self._span(string, pos, endpos)
        return self._pattern.finditer(string, pos, len(string) if endpos is None else endpos)

    def search(self, string, pos=0, endpos=None):
        self._span(string, pos, endpos)
        return self._pattern.search(string, pos, len(string) if endpos is None else endpos)

    def match(self, string, pos=0, endpos=None):
        # Anchored at pos: the pattern's own length bounds the work, not endpos.
        return self._pattern.match(string, pos, len(string) if endpos is None else endpos)


def test_no_regex_call_spans_more_than_one_window(monkeypatch):
    chunk = (MIXED + " ") * 3 + "x" * 99_000
    # Enough chunks for more than three full windows, so the scan crosses several window boundaries.
    text = chunk * (3 * x.SCAN_WINDOW // len(chunk) + 2)
    assert len(text) > 3 * x.SCAN_WINDOW
    expected = x.extract_all(text)
    calls: list[int] = []
    patterns = [name for name, value in vars(x).items() if isinstance(value, type(x._IPV4_RE))]
    assert len(patterns) >= 15
    for name in patterns:
        monkeypatch.setattr(x, name, _RecordingPattern(getattr(x, name), calls))
    assert x.extract_all(text) == expected
    assert calls and max(calls) <= x.SCAN_WINDOW + x._SCAN_REACH
    # The text really was split: some calls scanned a full window plus its reach.
    assert x.SCAN_WINDOW + x._SCAN_REACH in calls


def test_ipv6_runs_are_bounded():
    assert run(x.extract_ipv6, "a:" * 2500) == []
    assert run(x.extract_ipv6, "1:" * 2500 + "1") == []
    found = run(x.extract_ipv6, "." * 10 + "::1")
    assert [(i.value, i.offset) for i in found] == [("::1", 10)]
    assert values(x.extract_ipv6, "." * 4000 + "::1") == ["::1"]
    # Documented change: a match is capped at 4096 characters so that a windowed scan
    # sees all of it. An address preceded by about 4,050 or more dots in the same run
    # of hex digits, dots and colons is therefore no longer reported.
    assert run(x.extract_ipv6, "." * 5000 + "::1") == []


# --------------------------------------------------------------------------
# Candidates dropped by the length caps are reported, never lost silently
# --------------------------------------------------------------------------


def _oversize(text: str, **kwargs) -> tuple[list, list[str]]:
    seen: list[str] = []
    found = x.extract_all(text, on_oversize=seen.append, **kwargs)
    return found, seen


def test_on_oversize_reports_a_url_over_the_body_cap():
    long_url = "http://evil.evilcdn.com/" + "A" * 2100
    found, seen = _oversize("beacon " + long_url + " end")
    assert [ioc for ioc in found if ioc.type == "url"] == []
    assert seen.count("url") == 1
    # A URL exactly at the cap is still reported and not counted.
    at_cap = "http://" + "evil.com/" + "a" * (x.MAX_URL_BODY - len("evil.com/"))
    found, seen = _oversize(at_cap)
    assert [ioc.type for ioc in found].count("url") == 1 and "url" not in seen


def test_on_oversize_ignores_runs_that_are_not_urls():
    _found, seen = _oversize("http://" * 400)  # no valid authority: not a URL candidate
    assert "url" not in seen


def test_on_oversize_reports_registry_keys_and_windows_paths():
    key = "HKLM\\Software\\" + "\\".join(["k" * 200] * 6)
    _found, seen = _oversize(key)
    assert seen.count("registry_key") == 1
    path = "C:\\" + "\\".join(["d" * 200] * 6) + "\\a.exe"
    found, seen = _oversize(path)
    assert not [ioc for ioc in found if ioc.type == "file_path"] and seen.count("file_path") == 1


@pytest.mark.parametrize(
    "text",
    [
        "/usr/" + "s" * 300,  # a segment over 255 characters
        "/a" * (x.MAX_SEGMENTS + 5),  # more than 64 segments
        "/" + "/".join(["p" * 200] * 6),  # longer than MAX_PATH_LENGTH
    ],
)
def test_on_oversize_reports_unix_paths(text):
    found, seen = _oversize(text)
    assert not [ioc for ioc in found if ioc.type == "file_path"]
    assert seen.count("file_path") == 1


def test_on_oversize_respects_types_and_min_confidence():
    long_url = "http://evil.evilcdn.com/" + "A" * 2100
    assert _oversize(long_url, types=["ipv4"])[1] == []
    assert _oversize(long_url, min_confidence=0.95)[1] == []
    assert _oversize(long_url, min_confidence=0.9)[1] == ["url"]


def test_on_oversize_is_not_called_for_normal_iocs():
    _found, seen = _oversize("http://evil.com/x HKLM\\Software\\Run C:\\a\\b.exe /etc/passwd")
    assert seen == []


def test_on_oversize_must_be_callable():
    with pytest.raises(ParseError):
        x.extract_all("a", on_oversize=1)
