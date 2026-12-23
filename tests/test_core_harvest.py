from __future__ import annotations

import random

import pytest

from ioc_harvester.core import IOC_TYPES, ParseError
from ioc_harvester.core import decoding as dec
from ioc_harvester.core.errors import HarvestCancelled
from ioc_harvester.core.extractors import extract_all
from ioc_harvester.core.harvest import HarvestOptions, HarvestResult, StringBlob, blob_from_bytes, harvest

URL = "http://evil.com/gate.php"


# --------------------------------------------------------------------------
# decoding
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "encoding,data,text",
    [
        ("latin-1", b"ab\xe9", "ab\u00e9"),
        ("utf-8", "a\u00e9\u4e2d".encode(), "a\u00e9\u4e2d"),
        ("utf-8", b"a\xffb", "a\udcffb"),
        ("utf-16-le", "hi\u00e9".encode("utf-16-le"), "hi\u00e9"),
        ("utf-16-be", "hi".encode("utf-16-be"), "hi"),
        ("utf-16-le", "\U0001f600".encode("utf-16-le"), "\ud83d\ude00"),
        ("utf-16-le", b"h\x00i\x00!", "hi"),
        ("utf-32-le", "ok".encode("utf-32-le"), "ok"),
        ("utf-32-be", "ok".encode("utf-32-be"), "ok"),
        ("utf-32-le", b"\xff\xff\xff\xffa\x00\x00\x00", "\ufffda"),
    ],
)
def test_decode_bytes(encoding, data, text):
    assert dec.decode_bytes(data, encoding) == text


def test_ascii_projection():
    assert dec.decode_bytes(b"a\xe9b\x80", "latin-1", ascii_only=True) == "a\x00b\x00"
    utf16 = "a\u00e9b".encode("utf-16-le") + b"\x00\x7f"
    assert dec.decode_bytes(utf16, "utf-16-le", ascii_only=True) == "a\x00b\x00"
    assert dec.decode_bytes("a\u00e9".encode("utf-16-be"), "utf-16-be", ascii_only=True) == "a\x00"
    assert dec.decode_bytes(b"", "utf-16-le", ascii_only=True) == ""
    assert dec.decode_bytes("x\u00e9".encode("utf-32-le"), "utf-32-le", ascii_only=True) == "x\x00"
    with pytest.raises(ParseError):
        dec.decode_bytes(b"abc", "utf-8", ascii_only=True)


def test_decode_argument_checks(monkeypatch):
    for bad in ("abc", None, 5):
        with pytest.raises(ParseError):
            dec.decode_bytes(bad, "latin-1")  # type: ignore[arg-type]
    for bad in ("ascii", "utf-16", None, "UTF-8"):
        with pytest.raises(ParseError):
            dec.decode_bytes(b"abc", bad)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        dec.decode_bytes(b"abc", "latin-1", ascii_only=1)  # type: ignore[arg-type]
    monkeypatch.setattr(dec, "MAX_DECODE_BYTES", 4)
    with pytest.raises(ParseError):
        dec.decode_bytes(b"abcde", "latin-1")
    assert dec.decode_bytes(bytearray(b"abcd"), "latin-1") == "abcd"
    assert dec.decode_bytes(memoryview(b"abcd"), "latin-1") == "abcd"


def test_char_to_byte_offset_is_exact_for_random_data():
    rng = random.Random(0xB17E)
    for _ in range(600):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 64)))
        for encoding in dec.SUPPORTED_ENCODINGS:
            text = dec.decode_bytes(data, encoding)
            width = dec.FIXED_WIDTH.get(encoding)
            if width is not None:
                assert len(text) == len(data) // width
            for index in range(len(text) + 1):
                offset = dec.char_to_byte_offset(text, index, encoding)
                if encoding == "utf-8":
                    assert offset == len(text[:index].encode("utf-8", "surrogateescape"))
                    assert data[:offset].decode("utf-8", "surrogateescape") == text[:index]
                else:
                    assert offset == index * width


def test_char_to_byte_offset_utf8_fallback_for_foreign_surrogates():
    text = "a\ud800b\udc85\U0001f600c"
    # 'a'=1, lone D800=3 (surrogatepass form), 'b'=1, escaped byte=1, emoji=4, 'c'=1
    assert dec.char_to_byte_offset(text, 5, "utf-8") == 10
    assert dec.char_to_byte_offset(text, 6, "utf-8") == 11
    assert dec.char_to_byte_offset("\ud800é中x", 4, "utf-8") == 3 + 2 + 3 + 1
    assert dec.char_to_byte_offset("\u00e9\u4e2d", 2, "utf-8") == 5


def test_char_to_byte_offset_argument_checks():
    for index in (-1, 4, True, 1.0):
        with pytest.raises(ParseError):
            dec.char_to_byte_offset("abc", index, "latin-1")  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        dec.char_to_byte_offset(b"abc", 1, "latin-1")  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        dec.char_to_byte_offset("abc", 1, "cp1252")


def test_byte_order_guessing():
    assert dec.guess_utf16_encoding("hello".encode("utf-16-le")) == "utf-16-le"
    assert dec.guess_utf16_encoding("hello".encode("utf-16-be")) == "utf-16-be"
    assert dec.guess_utf16_encoding(b"") == "utf-16-le"
    assert dec.guess_utf16_encoding(b"", default="utf-16-be") == "utf-16-be"
    assert dec.guess_utf32_encoding("hello".encode("utf-32-le")) == "utf-32-le"
    assert dec.guess_utf32_encoding("hello".encode("utf-32-be")) == "utf-32-be"
    assert dec.guess_utf32_encoding(b"\x01\x01\x01\x01", default="utf-32-be") == "utf-32-be"
    with pytest.raises(ParseError):
        dec.guess_utf16_encoding(b"", default="utf-8")
    with pytest.raises(ParseError):
        dec.guess_utf32_encoding(b"", default="utf-16-le")


CJK_WITH_XX00 = "\u4e00\u4e8c\u4e09\u56db"  # U+4E00 has a zero low byte


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_utf16_zero_byte_of_a_cjk_unit_does_not_override_the_default(encoding):
    raw = CJK_WITH_XX00.encode(encoding)
    assert dec.guess_utf16_encoding(raw, default=encoding) == encoding
    assert dec.decode_bytes(raw, dec.guess_utf16_encoding(raw, default=encoding)) == CJK_WITH_XX00


def test_utf16_ascii_evidence_needs_a_clear_margin():
    # Mostly ASCII text decides the order whatever the default.
    mixed = "\u4e00 8.8.8.8"
    for encoding, other in (("utf-16-le", "utf-16-be"), ("utf-16-be", "utf-16-le")):
        assert dec.guess_utf16_encoding(mixed.encode(encoding), default=other) == encoding
    # Zero units are not counted; a trailing odd byte is ignored.
    assert dec.guess_utf16_encoding("ab".encode("utf-16-be") + b"\x00\x00\x00", default="utf-16-le") == "utf-16-be"
    # Non-printable bytes next to a zero are not ASCII evidence.
    assert dec.guess_utf16_encoding(b"\x01\x00\x02\x00", default="utf-16-be") == "utf-16-be"
    # One ASCII-looking unit among several non-ASCII units is not enough.
    assert dec.guess_utf16_encoding(b"A\x00\x11\x22\x33\x44\x55\x66", default="utf-16-be") == "utf-16-be"
    assert dec.guess_utf16_encoding(b"A\x00B\x00\x33\x44", default="utf-16-be") == "utf-16-le"


def test_join_surrogates():
    assert dec.join_surrogates("a\ud83d\ude00b") == "a\U0001f600b"
    assert dec.join_surrogates("lone\ud800") == "lone\ud800"
    assert dec.join_surrogates("plain") == "plain"
    with pytest.raises(ParseError):
        dec.join_surrogates(b"x")  # type: ignore[arg-type]


def test_decoding_fuzz_never_raises_unexpected():
    rng = random.Random(0xF22)
    for _ in range(2000):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 80)))
        for encoding in dec.SUPPORTED_ENCODINGS:
            for ascii_only in (False, True):
                try:
                    text = dec.decode_bytes(data, encoding, ascii_only=ascii_only)
                except ParseError:
                    assert ascii_only and encoding == "utf-8"
                    continue
                assert isinstance(text, str)
                if ascii_only:
                    assert text.isascii()


# --------------------------------------------------------------------------
# StringBlob / HarvestOptions
# --------------------------------------------------------------------------


def test_string_blob_validation():
    assert StringBlob(0x1000, "x").encoding == "latin-1"
    for kwargs in (
        {"address": -1, "text": "x"},
        {"address": True, "text": "x"},
        {"address": 1 << 64, "text": "x"},
        {"address": 0, "text": b"x"},
        {"address": 0, "text": "x", "encoding": "ascii"},
    ):
        with pytest.raises(ParseError):
            StringBlob(**kwargs)  # type: ignore[arg-type]


def test_blob_from_bytes():
    blob = blob_from_bytes(0x10, URL.encode("utf-16-le"), "utf-16-le")
    assert blob == StringBlob(0x10, URL, "utf-16-le")


def test_harvest_options_validation():
    options = HarvestOptions(types=["url", "md5"], min_confidence=1)
    assert options.types == frozenset({"url", "md5"}) and options.min_confidence == 1.0
    for kwargs in (
        {"types": ["bogus"]},
        {"min_confidence": 1.5},
        {"public_only": "no"},
        {"dedupe": 1},
        {"max_results": 0},
        {"max_results": True},
        {"max_results": 10**9},
    ):
        with pytest.raises(ParseError):
            HarvestOptions(**kwargs)  # type: ignore[arg-type]


# --------------------------------------------------------------------------
# harvest()
# --------------------------------------------------------------------------


def test_harvest_maps_offsets_to_addresses_for_every_encoding():
    prefix = "\u00e9t\u00e9 "  # 4 characters, 6 bytes in UTF-8
    blobs = [
        blob_from_bytes(0x1000, (" " + URL).encode("latin-1"), "latin-1"),
        blob_from_bytes(0x2000, (prefix + "http://a.com/x").encode("utf-8"), "utf-8"),
        blob_from_bytes(0x3000, ("ab" + "http://b.com/x").encode("utf-16-le"), "utf-16-le"),
        blob_from_bytes(0x4000, ("ab" + "http://c.com/x").encode("utf-16-be"), "utf-16-be"),
        blob_from_bytes(0x5000, ("abc" + "http://d.com/x").encode("utf-32-le"), "utf-32-le"),
    ]
    result = harvest(blobs, HarvestOptions(types=["url"]))
    assert [(i.value, i.offset) for i in result.iocs] == [
        (URL, 0x1001),
        ("http://a.com/x", 0x2000 + len(prefix.encode("utf-8"))),
        ("http://b.com/x", 0x3004),
        ("http://c.com/x", 0x4004),
        ("http://d.com/x", 0x500C),
    ]
    assert result.blobs_scanned == 5 and not result.truncated and not result.cancelled


def test_harvest_joins_surrogate_pairs_from_utf16():
    path = "C:\\Users\\\U0001f600\\x.exe"
    blob = blob_from_bytes(0x100, path.encode("utf-16-le"), "utf-16-le")
    found = harvest([blob], HarvestOptions(types=["file_path"])).iocs
    assert [(i.value, i.offset) for i in found] == [(path, 0x100)]


def test_harvest_dedupe_upgrades_confidence_without_moving():
    blobs = [StringBlob(0x100, "Evil.com"), StringBlob(0x900, "evil.com")]
    found = harvest(blobs, HarvestOptions(types=["domain"])).iocs
    assert [(i.offset, i.raw, i.confidence) for i in found] == [(0x100, "Evil.com", 0.6)]


def test_string_blob_text_cap(monkeypatch):
    import ioc_harvester.core.harvest as harvest_module

    monkeypatch.setattr(harvest_module, "MAX_TEXT_LENGTH", 3)
    with pytest.raises(ParseError):
        StringBlob(0, "abcd")
    assert StringBlob(0, "abc").text == "abc"


def test_harvest_dedupe_keeps_lowest_address_and_highest_confidence():
    blobs = [
        StringBlob(0x900, "evil.com"),
        StringBlob(0x100, "Evil.com"),
        StringBlob(0x500, "evil.com"),
    ]
    found = harvest(blobs, HarvestOptions(types=["domain"])).iocs
    assert len(found) == 1
    assert (found[0].offset, found[0].raw, found[0].confidence) == (0x100, "Evil.com", 0.6)
    undeduped = harvest(blobs, HarvestOptions(types=["domain"], dedupe=False)).iocs
    assert [i.offset for i in undeduped] == [0x100, 0x500, 0x900]
    repeated = harvest([StringBlob(0x10, "a.com"), StringBlob(0x10, "a.com")], HarvestOptions(dedupe=False)).iocs
    assert len(repeated) == 1


def test_harvest_filters():
    blob = StringBlob(0, "8.8.8.8 10.0.0.1 evil.com README.md")
    assert {i.value for i in harvest([blob]).iocs} == {"8.8.8.8", "10.0.0.1", "evil.com", "readme.md"}
    assert {i.value for i in harvest([blob], HarvestOptions(public_only=True)).iocs} == {"8.8.8.8", "evil.com", "readme.md"}
    assert {i.value for i in harvest([blob], HarvestOptions(min_confidence=0.4)).iocs} == {"8.8.8.8", "10.0.0.1", "evil.com"}
    assert {i.type for i in harvest([blob], HarvestOptions(types=["ipv4"])).iocs} == {"ipv4"}


def test_harvest_truncation():
    blobs = [StringBlob(i * 0x100, f"host{i}.com") for i in range(10)]
    result = harvest(blobs, HarvestOptions(max_results=3))
    assert result.truncated and len(result.iocs) == 3
    exact = harvest(blobs[:3], HarvestOptions(max_results=3))
    assert not exact.truncated and len(exact.iocs) == 3


def test_harvest_repeats_do_not_hide_later_iocs():
    # Repeats of one IOC used to fill the per-blob extraction limit and silently drop the rest.
    small = harvest([StringBlob(0, "8.8.8.8 " * 5 + "1.1.1.1")], HarvestOptions(max_results=3))
    assert [i.value for i in small.iocs] == ["8.8.8.8", "1.1.1.1"] and not small.truncated
    padded = blob_from_bytes(0x1000, b"8.8.8.8 " * 100_001 + b"1.1.1.1", "latin-1")
    result = harvest([padded])
    assert [(i.value, i.offset) for i in result.iocs] == [("8.8.8.8", 0x1000), ("1.1.1.1", 0x1000 + 8 * 100_001)]
    assert not result.truncated


def test_harvest_reports_truncation_inside_one_blob():
    blob = StringBlob(0, "http://a.com/x http://b.com/y http://c.com/z 8.8.8.8")
    result = harvest([blob], HarvestOptions(types=["url", "ipv4"], max_results=3))
    assert [i.type for i in result.iocs] == ["url"] * 3 and result.truncated


def test_harvest_reports_a_blob_cut_by_the_extractor_cap(monkeypatch):
    import ioc_harvester.core.harvest as harvest_module

    monkeypatch.setattr(harvest_module, "MAX_RESULTS", 3)
    result = harvest([StringBlob(0, "1.1.1.1 2.2.2.2 3.3.3.3 4.4.4.4")], HarvestOptions(max_results=3))
    assert len(result.iocs) == 3 and result.truncated


def test_harvest_utf8_offsets_are_mapped_in_linear_time(monkeypatch):
    import ioc_harvester.core.harvest as harvest_module

    measured = []
    original = harvest_module.char_to_byte_offset

    def counting(text, index, encoding):
        measured.append(index)
        return original(text, index, encoding)

    monkeypatch.setattr(harvest_module, "char_to_byte_offset", counting)
    text = "é" + " 8.8.4.4" * 2000  # one 2-byte character, then ASCII
    result = harvest([blob_from_bytes(0x1000, text.encode("utf-8"), "utf-8")], HarvestOptions(dedupe=False))
    assert [i.offset for i in result.iocs] == [0x1000 + 3 + 8 * n for n in range(2000)]
    assert sum(measured) <= len(text)  # every character is measured once, not once per IOC


def test_harvest_ascii_utf8_offsets_are_mapped_in_linear_time(monkeypatch):
    import ioc_harvester.core.harvest as harvest_module

    measured = []
    original = harvest_module.char_to_byte_offset

    def counting(text, index, encoding):
        measured.append(index)
        return original(text, index, encoding)

    monkeypatch.setattr(harvest_module, "char_to_byte_offset", counting)
    text = " 8.8.4.4" * 2000  # ASCII only: no prefix has to be measured at all
    result = harvest([blob_from_bytes(0x1000, text.encode("utf-8"), "utf-8")], HarvestOptions(dedupe=False))
    assert [i.offset for i in result.iocs] == [0x1000 + 1 + 8 * n for n in range(2000)]
    assert sum(measured) <= len(text)


def test_byte_offset_mapper_matches_char_to_byte_offset_in_any_order():
    from ioc_harvester.core.harvest import _ByteOffsets

    rng = random.Random(0x0FF5)
    for _ in range(300):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 48)))
        for encoding in dec.SUPPORTED_ENCODINGS:
            text = dec.decode_bytes(data, encoding)
            mapper = _ByteOffsets(text, encoding)
            for index in rng.choices(range(len(text) + 1), k=12):
                assert mapper(index) == dec.char_to_byte_offset(text, index, encoding)
    for bad in (-1, 3, True):
        with pytest.raises(ParseError):
            _ByteOffsets("éx", "utf-8")(bad)


def test_harvest_cancellation_and_progress():
    blobs = [StringBlob(i, "a.com") for i in range(10)]
    calls = []

    def cancel_after_four():
        calls.append(1)
        return len(calls) > 4

    result = harvest(blobs, should_cancel=cancel_after_four, check_every=1)
    assert result.cancelled and result.blobs_scanned == 4
    seen = []
    done = harvest(blobs, progress=seen.append, check_every=3)
    assert not done.cancelled and seen == [3, 6, 9, 10]
    assert harvest([], progress=seen.append).blobs_scanned == 0


def test_harvest_cancels_inside_one_large_blob():
    big = StringBlob(0, "a.com " * 200_000)  # more than 1 Mi characters
    calls = []

    def cancel_on_third_call():
        calls.append(1)
        return len(calls) >= 3

    result = harvest([big], should_cancel=cancel_on_third_call)
    assert result.cancelled and len(calls) == 3 and result.blobs_scanned == 0 and result.iocs == []


def test_extract_all_polls_should_cancel_only_for_long_texts():
    big = "a.com " * 200_000
    with pytest.raises(HarvestCancelled):
        extract_all(big, should_cancel=lambda: True)
    calls = []

    def never():
        calls.append(1)
        return False

    short = "a.com " * 40_000  # 240,000 characters: less than one poll interval
    assert extract_all(short, should_cancel=never) == extract_all(short)
    assert calls == []
    found = extract_all(big, types=["domain"], should_cancel=never)
    assert found == extract_all(big, types=["domain"])
    assert 2 <= len(calls) <= len(big) // (1 << 18) + 2
    with pytest.raises(ParseError):
        extract_all("a.com", should_cancel=5)  # type: ignore[arg-type]


def test_harvest_argument_checks():
    with pytest.raises(ParseError):
        harvest(5)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        harvest(["not a blob"])  # type: ignore[list-item]
    with pytest.raises(ParseError):
        harvest([], options={"types": ["url"]})  # type: ignore[arg-type]
    for bad in (0, -1, True, 1.5):
        with pytest.raises(ParseError):
            harvest([], check_every=bad)  # type: ignore[arg-type]


def test_harvest_result_defaults():
    result = HarvestResult()
    assert result.iocs == [] and result.blobs_scanned == 0 and not result.truncated and not result.cancelled
    assert set(HarvestOptions().types) == set(IOC_TYPES)


def test_harvest_counts_candidates_skipped_by_length_caps():
    long_url = "http://evil.evilcdn.com/" + "A" * 2100
    blobs = [StringBlob(0, long_url), StringBlob(0x10000, "8.8.8.8 " + long_url)]
    result = harvest(blobs)
    assert result.oversize_skipped == 2
    assert "url" not in {i.type for i in result.iocs}
    assert result.blobs_cut == 0  # only callers that cut their inputs set it
    assert harvest([StringBlob(0, "http://evil.com/x")]).oversize_skipped == 0
    assert harvest(blobs, HarvestOptions(types=["ipv4"])).oversize_skipped == 0


def test_harvest_result_new_fields_default_to_zero():
    result = HarvestResult()
    assert result.oversize_skipped == 0 and result.blobs_cut == 0
