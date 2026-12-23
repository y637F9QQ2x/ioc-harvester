from __future__ import annotations

import binaryninja as bn
import pytest

from ioc_harvester import bn_adapter as ad
from ioc_harvester.core import IOC_TYPES, ParseError
from ioc_harvester.core import config
from ioc_harvester.core.harvest import HarvestOptions, StringBlob

BASE = 0x400000
ST = bn.StringType


def layout(*pieces: tuple[int, bytes]) -> bytes:
    data = bytearray(0x400)
    for offset, blob in pieces:
        data[offset : offset + len(blob)] = blob
    return bytes(data)


ASCII_TEXT = b"connect http://evil.com/gate.php now"
UTF16_TEXT = "C:\\Users\\Public\\run.exe".encode("utf-16-le")
UTF8_TEXT = "\u00e9t\u00e9 8.8.8.8".encode("utf-8")
UTF32_TEXT = "ops@evil.ru".encode("utf-32-le")
UTF16_BE_TEXT = "HKLM\\Software\\Evil".encode("utf-16-be")

DATA = layout(
    (0x10, ASCII_TEXT),
    (0x80, UTF16_TEXT),
    (0x100, UTF8_TEXT),
    (0x180, UTF32_TEXT),
    (0x200, UTF16_BE_TEXT),
)
STRINGS = [
    (ST.AsciiString, BASE + 0x10, len(ASCII_TEXT)),
    (ST.Utf16String, BASE + 0x80, len(UTF16_TEXT)),
    (ST.Utf8String, BASE + 0x100, len(UTF8_TEXT)),
    (ST.Utf32String, BASE + 0x180, len(UTF32_TEXT)),
    (ST.Utf16String, BASE + 0x200, len(UTF16_BE_TEXT)),
]


@pytest.fixture
def view():
    return bn.FakeBinaryView(DATA, start=BASE, strings=STRINGS)


def test_string_encoding_mapping():
    assert ad.string_encoding(ST.AsciiString, b"abc") == "latin-1"
    assert ad.string_encoding(ST.Utf8String, b"abc") == "utf-8"
    assert ad.string_encoding(ST.Utf16String, "ab".encode("utf-16-le")) == "utf-16-le"
    assert ad.string_encoding(ST.Utf16String, "ab".encode("utf-16-be")) == "utf-16-be"
    assert ad.string_encoding(ST.Utf32String, "ab".encode("utf-32-le")) == "utf-32-le"
    assert ad.string_encoding(ST.Utf32String, "ab".encode("utf-32-be")) == "utf-32-be"
    assert ad.string_encoding(99, b"abc") == "latin-1"


CJK = "\u4e2d\u6587\u5b57"  # UTF-16 units without any zero byte: the bytes do not decide the order
EMOJI = "\U0001f600"  # one UTF-32 unit with a zero byte at both ends


def test_string_encoding_tie_uses_the_view_byte_order():
    tie16 = CJK.encode("utf-16-be")
    tie32 = EMOJI.encode("utf-32-be")
    assert ad.string_encoding(ST.Utf16String, tie16) == "utf-16-le"
    assert ad.string_encoding(ST.Utf16String, tie16, big_endian=True) == "utf-16-be"
    assert ad.string_encoding(ST.Utf32String, tie32) == "utf-32-le"
    assert ad.string_encoding(ST.Utf32String, tie32, big_endian=True) == "utf-32-be"
    # Bytes that decide the order still win over the view's byte order.
    assert ad.string_encoding(ST.Utf16String, "ab".encode("utf-16-le"), big_endian=True) == "utf-16-le"
    assert ad.string_encoding(ST.Utf32String, "ab".encode("utf-32-le"), big_endian=True) == "utf-32-le"
    assert ad.string_encoding(ST.Utf8String, b"abc", big_endian=True) == "utf-8"
    assert ad.string_encoding(ST.AsciiString, b"abc", big_endian=True) == "latin-1"


@pytest.mark.parametrize(
    ("endianness", "encoding16", "encoding32"),
    [(bn.Endianness.BigEndian, "utf-16-be", "utf-32-be"), (bn.Endianness.LittleEndian, "utf-16-le", "utf-32-le")],
)
def test_string_blobs_follow_the_view_byte_order_on_a_tie(endianness, encoding16, encoding32):
    text16 = CJK.encode(encoding16)
    text32 = EMOJI.encode(encoding32)
    data = layout((0x10, text16), (0x40, text32))
    strings = [(ST.Utf16String, BASE + 0x10, len(text16)), (ST.Utf32String, BASE + 0x40, len(text32))]
    view = bn.FakeBinaryView(data, start=BASE, strings=strings, endianness=endianness)
    blobs = list(ad.string_blobs(view))
    assert [(b.encoding, b.text) for b in blobs] == [(encoding16, CJK), (encoding32, EMOJI)]
    single = ad.blob_from_string_reference(view, view.get_strings()[0])
    assert single is not None and (single.encoding, single.text) == (encoding16, CJK)


@pytest.mark.parametrize(
    ("endianness", "encoding16"),
    [(bn.Endianness.BigEndian, "utf-16-be"), (bn.Endianness.LittleEndian, "utf-16-le")],
)
def test_string_blobs_cjk_unit_with_a_zero_byte_follows_the_view_byte_order(endianness, encoding16):
    text = "\u4e00\u4e8c\u4e09\u56db"  # U+4E00 has a zero byte, but it is not ASCII evidence
    text16 = text.encode(encoding16)
    data = layout((0x10, text16))
    view = bn.FakeBinaryView(data, start=BASE, strings=[(ST.Utf16String, BASE + 0x10, len(text16))], endianness=endianness)
    assert [(b.encoding, b.text) for b in ad.string_blobs(view)] == [(encoding16, text)]
    single = ad.blob_from_string_reference(view, view.get_strings()[0])
    assert single is not None and (single.encoding, single.text) == (encoding16, text)


def test_view_byte_order_failure_means_little_endian():
    class BrokenView(bn.FakeBinaryView):
        @property
        def endianness(self):
            raise RuntimeError("host failure")

        @endianness.setter
        def endianness(self, _value):
            pass

    text16 = CJK.encode("utf-16-le")
    view = BrokenView(layout((0x10, text16)), start=BASE, strings=[(ST.Utf16String, BASE + 0x10, len(text16))])
    assert [(b.encoding, b.text) for b in ad.string_blobs(view)] == [("utf-16-le", CJK)]
    # A view object without the attribute at all.
    assert ad._is_big_endian(object()) is False


def test_non_public_filter_does_not_filter_url_hosts():
    # Documented in README Limitations: includeNonPublicIPs filters ipv4/ipv6 IOCs only.
    view = bn.FakeBinaryView(b"\x00GET http://127.0.0.1:8080/x\x00", start=0x1000)
    found = {(i.type, i.value) for i in ad.harvest_view(view, HarvestOptions(public_only=True)).iocs}
    assert ("url", "http://127.0.0.1:8080/x") in found
    assert not any(kind in ("ipv4", "ipv6") for kind, _value in found)


def test_string_blobs_convert_every_reference(view):
    blobs = list(ad.string_blobs(view))
    assert [(b.address, b.encoding) for b in blobs] == [
        (BASE + 0x10, "latin-1"),
        (BASE + 0x80, "utf-16-le"),
        (BASE + 0x100, "utf-8"),
        (BASE + 0x180, "utf-32-le"),
        (BASE + 0x200, "utf-16-be"),
    ]
    assert blobs[0].text == ASCII_TEXT.decode()
    assert blobs[1].text == "C:\\Users\\Public\\run.exe"
    assert blobs[2].text == "\u00e9t\u00e9 8.8.8.8"
    assert blobs[3].text == "ops@evil.ru"
    assert blobs[4].text == "HKLM\\Software\\Evil"
    assert all(isinstance(b, StringBlob) for b in blobs)


def test_harvest_view_reports_exact_addresses(view):
    result = ad.harvest_view(view, HarvestOptions())
    found = {(i.type, i.value): i.offset for i in result.iocs}
    assert found == {
        ("url", "http://evil.com/gate.php"): BASE + 0x10 + 8,
        ("domain", "evil.com"): BASE + 0x10 + 15,
        ("file_path", "C:\\Users\\Public\\run.exe"): BASE + 0x80,
        ("ipv4", "8.8.8.8"): BASE + 0x100 + 6,
        ("email", "ops@evil.ru"): BASE + 0x180,
        ("domain", "evil.ru"): BASE + 0x180 + 4 * 4,
        ("registry_key", "HKEY_LOCAL_MACHINE\\Software\\Evil"): BASE + 0x200,
    }
    assert result.blobs_scanned == 5
    assert result.iocs == sorted(result.iocs, key=lambda i: i.offset)


def test_harvest_view_progress_and_cancel(view):
    calls = []
    ad.harvest_view(view, progress=lambda done, total: calls.append((done, total)))
    assert calls[-1] == (5, 5)
    cancelled = ad.harvest_view(view, should_cancel=lambda: True)
    assert cancelled.cancelled and cancelled.iocs == []


def test_auto_detected_strings():
    data = b"\x00\x01junk\x00GET http://45.33.32.156/a HTTP/1.1\x00\x00" + "evil.xyz".encode("utf-16-le") + b"\x00\x00"
    view = bn.FakeBinaryView(data, start=0x1000)
    found = {(i.type, i.value): i.offset for i in ad.harvest_view(view).iocs}
    assert found[("url", "http://45.33.32.156/a")] == 0x1000 + data.index(b"http")
    assert found[("ipv4", "45.33.32.156")] == 0x1000 + data.index(b"45.33")
    assert found[("domain", "evil.xyz")] == 0x1000 + data.index("evil".encode("utf-16-le"))


def test_offsets_stay_exact_where_lossy_decoding_would_drift():
    # A truncated UTF-8 sequence: the host's StringReference.value decodes with
    # errors="replace", turning two bytes into one U+FFFD and shifting offsets.
    raw = b"\xe4\xb8 http://evil.com/x"
    view = bn.FakeBinaryView(raw, start=0x2000, strings=[(ST.Utf8String, 0x2000, len(raw))])
    assert view.get_strings()[0].value.index("http") == 2
    found = ad.harvest_view(view, HarvestOptions(types=["url"])).iocs
    assert [(i.value, i.offset) for i in found] == [("http://evil.com/x", 0x2003)]


def test_utf16_with_lone_surrogate_is_scanned():
    raw = "http://evil.com/".encode("utf-16-le") + b"\x00\xd8"  # trailing lone high surrogate
    view = bn.FakeBinaryView(raw, start=0x2000, strings=[(ST.Utf16String, 0x2000, len(raw))])
    found = ad.harvest_view(view, HarvestOptions(types=["url"])).iocs
    assert [(i.value, i.offset) for i in found] == [("http://evil.com/", 0x2000)]


def test_bad_references_are_skipped(view):
    strings = [(ST.AsciiString, BASE + 0x10, 0), (ST.AsciiString, BASE + 0x9000, 16), (ST.AsciiString, BASE + 0x10, 7)]
    sparse = bn.FakeBinaryView(DATA, start=BASE, strings=strings)
    blobs = list(ad.string_blobs(sparse))
    assert [(b.address, b.text) for b in blobs] == [(BASE + 0x10, "connect")]

    class NegativeRef:
        start, length, type = -5, 4, ST.AsciiString

    assert ad.blob_from_string_reference(view, NegativeRef()) is None


def test_long_strings_are_capped(view, monkeypatch):
    monkeypatch.setattr(ad, "MAX_STRING_BYTES", 8)
    blobs = list(ad.string_blobs(view))
    assert all(length <= 8 for _addr, length in view.read_calls)
    assert blobs[0].text == "connect "


def test_harvest_range_finds_ascii_and_both_utf16_alignments():
    data = bytearray(b"\x90" * 0x100)
    data[0x05:0x05 + 18] = b"see http://a.com/x"
    even = "8.8.4.4".encode("utf-16-le")
    data[0x40:0x40 + len(even)] = even
    odd = "evil.xyz".encode("utf-16-le")
    data[0x81:0x81 + len(odd)] = odd
    data[0xC0:0xC4] = b"\xe9\xe9\xe9\xe9"  # non-ASCII noise is not part of any IOC
    view = bn.FakeBinaryView(bytes(data), start=0x10000)
    result = ad.harvest_range(view, 0x10000, len(data))
    found = {(i.type, i.value): i.offset for i in result.iocs}
    assert found == {
        ("url", "http://a.com/x"): 0x10009,
        ("domain", "a.com"): 0x10010,
        ("ipv4", "8.8.4.4"): 0x10040,
        ("domain", "evil.xyz"): 0x10081,
    }
    assert not result.truncated


def test_range_blobs_edge_cases(monkeypatch):
    view = bn.FakeBinaryView(b"abcdef", start=0x10)
    assert ad.range_blobs(view, 0x10, 0) == ([], 0)
    blobs, read = ad.range_blobs(view, 0x10, 1)
    assert len(blobs) == 1 and read == 1
    blobs, read = ad.range_blobs(view, 0x10, 2)
    assert len(blobs) == 2 and read == 2
    blobs, read = ad.range_blobs(view, 0x12, 100)  # runs past the end of the view: a short read
    assert read == 4 and blobs[0].text == "cdef" and len(blobs) == 3
    monkeypatch.setattr(ad, "MAX_RANGE_BYTES", 4)
    blobs, read = ad.range_blobs(view, 0x10, 6)
    assert read == 4 and blobs[0].text == "abcd"
    assert view.read_calls[-1] == (0x10, 4)
    assert not ad.harvest_range(view, 0x10, 6).truncated  # refers to the result limit only


def test_harvest_range_reports_progress_per_byte_view():
    view = bn.FakeBinaryView(b"see 8.8.8.8 now", start=0x10)
    calls = []
    result = ad.harvest_range(view, 0x10, 15, progress=lambda done, total: calls.append((done, total)))
    assert [i.value for i in result.iocs] == ["8.8.8.8"]
    assert calls[-1] == (3, 3) and (1, 3) in calls


def test_harvest_range_cancels_inside_a_view(monkeypatch):
    from ioc_harvester.core import extractors

    # Small windows and poll intervals stand in for a selection of several MiB.
    monkeypatch.setattr(extractors, "SCAN_WINDOW", 64)
    monkeypatch.setattr(extractors, "_POLL_INTERVAL", 64)
    data = b"a.com 8.8.8.8 " * 300
    view = bn.FakeBinaryView(data, start=0x10)
    calls = []

    def cancel_after_first_poll():
        calls.append(1)
        return len(calls) > 1

    result = ad.harvest_range(view, 0x10, len(data), should_cancel=cancel_after_first_poll)
    assert result.cancelled and result.blobs_scanned == 0 and len(calls) == 2


def _register_schema():
    settings = bn.Settings()
    settings.register_group(config.SETTINGS_GROUP, config.SETTINGS_GROUP_TITLE)
    for key in config.SETTINGS_SCHEMA:
        assert settings.register_setting(key, config.setting_properties(key))
    return settings


def test_read_settings_defaults(view):
    _register_schema()
    options, defang_report, warnings = ad.read_settings(view)
    assert warnings == []
    assert defang_report is True
    assert options == HarvestOptions(min_confidence=0.4, public_only=True, dedupe=True)


def test_read_settings_values(view):
    settings = _register_schema()
    settings.set_double(config.KEY_MIN_CONFIDENCE, 0.7)
    settings.set_string_list(config.KEY_TYPES, ["url", "ipv4", "nonsense"])
    settings.set_bool(config.KEY_INCLUDE_NON_PUBLIC, True)
    settings.set_bool(config.KEY_DEDUPE, False)
    settings.set_bool(config.KEY_DEFANG_REPORT, False)
    options, defang_report, warnings = ad.read_settings(view)
    assert options.min_confidence == 0.7
    assert options.types == frozenset({"url", "ipv4"})
    assert options.public_only is False and options.dedupe is False
    assert defang_report is False
    assert len(warnings) == 1 and "nonsense" in warnings[0]


def test_read_settings_falls_back_when_unregistered(view):
    options, defang_report, warnings = ad.read_settings(view)
    assert options.min_confidence == config.DEFAULT_MIN_CONFIDENCE
    assert options.types == frozenset(IOC_TYPES)
    assert defang_report is True
    assert len(warnings) == len(config.SETTINGS_SCHEMA)


def test_read_settings_with_explicit_store():
    class Store:
        def get_double(self, key, view):
            return 0.9

        def get_string_list(self, key, view):
            return ["md5"]

        def get_bool(self, key, view):
            raise RuntimeError("host failure")

    options, defang_report, warnings = ad.read_settings(None, Store())
    assert options.min_confidence == 0.9 and options.types == frozenset({"md5"})
    assert options.public_only is True and options.dedupe is True and defang_report is True
    assert len(warnings) == 3 and all("RuntimeError" in w for w in warnings)


def test_describe_address(view):
    view.write(BASE + 0x300, bytes([127, 0, 0, 1]))
    text = "\n".join(ad.describe_address(view, BASE + 0x300))
    assert "network byte order: 127.0.0.1" in text
    assert f"{BASE + 0x300:#x}" in text
    with pytest.raises(ParseError):
        ad.describe_address(view, BASE + 0x3FE)  # only 2 bytes left
    with pytest.raises(ParseError):
        ad.describe_address(view, 0)


def test_view_name():
    assert ad.view_name(bn.FakeBinaryView(b"", filename="/samples/x/mal.exe")) == "mal.exe"
    assert ad.view_name(bn.FakeBinaryView(b"", filename="")) == "binary"
    # Backslash paths split on every OS (os.path.basename splits them only on Windows).
    assert ad.view_name(bn.FakeBinaryView(b"", filename="C:\\samples\\mal.exe")) == "mal.exe"
    assert ad.view_name(bn.FakeBinaryView(b"", filename="C:\\samples\\")) == "samples"

    class NoFile:
        pass

    assert ad.view_name(NoFile()) == "binary"


def test_string_blobs_report_cut_and_short_strings(monkeypatch):
    monkeypatch.setattr(ad, "MAX_STRING_BYTES", 8)
    data = b"0123456789abcdef" + b"8.8.8.8\x00"
    refs = [
        (ST.AsciiString, 0x1000, 16),  # longer than the cap: cut
        (ST.AsciiString, 0x1010, 7),  # fits: not cut
        (ST.AsciiString, 0x1014, 20),  # runs past the end of the view: short read
        (ST.AsciiString, 0x2000, 4),  # unreadable: skipped, but counted
    ]
    view = bn.FakeBinaryView(data, start=0x1000, strings=refs)
    cuts: list[int] = []
    blobs = list(ad.string_blobs(view, on_cut=lambda: cuts.append(1)))
    assert [b.text for b in blobs] == ["01234567", "8.8.8.8", "8.8\x00"]
    assert len(cuts) == 3
    assert ad.blob_from_string_reference(view, view.get_strings()[0]).text == "01234567"


def test_harvest_view_counts_cut_strings(monkeypatch):
    monkeypatch.setattr(ad, "MAX_STRING_BYTES", 8)
    data = b"8.8.8.8 1.1.1.1\x00"
    view = bn.FakeBinaryView(data, start=0x1000, strings=[(ST.AsciiString, 0x1000, 15)])
    result = ad.harvest_view(view)
    assert result.blobs_cut == 1
    assert [i.value for i in result.iocs] == ["8.8.8.8"]  # 1.1.1.1 lies past the cut
    whole = bn.FakeBinaryView(data, start=0x1000, strings=[(ST.AsciiString, 0x1000, 7)])
    assert ad.harvest_view(whole).blobs_cut == 0
