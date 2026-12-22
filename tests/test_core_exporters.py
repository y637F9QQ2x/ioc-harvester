from __future__ import annotations

import csv
import io
import json
import random
import re
from datetime import datetime, timedelta, timezone

import pytest

from ioc_harvester.core import IOC, IOC_TYPES, ParseError
from ioc_harvester.core import exporters as e

UUID4 = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
STIX_TS = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z"
FIXED_NOW = datetime(2026, 11, 29, 12, 30, 45, 123456, tzinfo=timezone.utc)

SAMPLES = [
    IOC("url", "http://evil.com/a.php", 0x401000, 0.9, "http://EVIL.com/a.php"),
    IOC("domain", "evil.com", 0x401007, 0.6, "EVIL.com"),
    IOC("ipv4", "8.8.8.8", 0x402000, 0.8, "8.8.8.8"),
    IOC("ipv6", "2606:4700:4700::1111", 0x402100, 0.7, "2606:4700:4700::1111"),
    IOC("email", "bob@evil.com", 0x402200, 0.85, "bob@evil.com"),
    IOC("btc_address", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 0x402300, 0.95, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
    IOC("md5", "d41d8cd98f00b204e9800998ecf8427e", 0x402400, 0.6, "D41D8CD98F00B204E9800998ECF8427E"),
    IOC("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709", 0x402500, 0.65, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
    IOC("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 0x402600, 0.7, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    IOC("registry_key", "HKEY_CURRENT_USER\\Software\\O'Brien", 0x402700, 0.85, "HKCU\\Software\\O'Brien"),
    IOC("file_path", "C:\\Users\\Public\\evil.exe", 0x402800, 0.75, "C:\\Users\\Public\\evil.exe"),
]


# --------------------------------------------------------------------------
# CSV
# --------------------------------------------------------------------------


def test_csv_structure_and_round_trip():
    text = e.to_csv(SAMPLES)
    assert text.startswith("type,value,offset,confidence,raw\r\n")
    assert text.endswith("\r\n")
    rows = list(csv.reader(io.StringIO(text, newline="")))
    assert rows[0] == list(e.CSV_FIELDS)
    assert len(rows) == len(SAMPLES) + 1
    for row, ioc in zip(rows[1:], SAMPLES):
        assert row[0] == ioc.type
        assert row[1] == ioc.value
        assert int(row[2], 16) == ioc.offset and row[2].startswith("0x")
        assert float(row[3]) == pytest.approx(ioc.confidence) and re.fullmatch(r"\d\.\d\d", row[3])
        assert row[4] == ioc.raw


def test_csv_quotes_special_characters():
    ioc = IOC("file_path", 'C:\\a,b\\"q"', 0, 0.75, "x\ny")
    rows = list(csv.reader(io.StringIO(e.to_csv([ioc]), newline="")))
    assert rows[1][1] == 'C:\\a,b\\"q"'
    assert rows[1][4] == "x\ny"


def test_csv_formula_injection_is_neutralized():
    risky = [IOC("email", value, 0, 0.85, value) for value in ("=cmd@evil.com", "+x@evil.com", "-x@evil.com", "@x.com")]
    risky.append(IOC("email", "\tx@evil.com", 0, 0.85, "\rx@evil.com"))
    rows = list(csv.reader(io.StringIO(e.to_csv(risky), newline="")))[1:]
    assert all(row[1].startswith("'") and row[4].startswith("'") for row in rows)
    raw_rows = list(csv.reader(io.StringIO(e.to_csv(risky, excel_safe=False), newline="")))[1:]
    assert [row[1] for row in raw_rows] == ["=cmd@evil.com", "+x@evil.com", "-x@evil.com", "@x.com", "\tx@evil.com"]
    with pytest.raises(ParseError):
        e.to_csv(risky, excel_safe="yes")  # type: ignore[arg-type]


def test_csv_replaces_surrogates_and_controls():
    ioc = IOC("file_path", "C:\\a\ud800b\x00c\x1bd", 0, 0.75, "r\udfffaw")
    text = e.to_csv([ioc])
    text.encode("utf-8")  # must be encodable
    row = list(csv.reader(io.StringIO(text, newline="")))[1]
    assert row[1] == "C:\\a\ufffdb\ufffdc\ufffdd"
    assert row[4] == "r\ufffdaw"


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------


def test_json_round_trip():
    text = e.to_json(SAMPLES)
    assert text.isascii()
    data = json.loads(text)
    assert data == [ioc.to_dict() for ioc in SAMPLES]
    assert [IOC.from_dict(item) for item in data] == SAMPLES


def test_json_options_and_unicode():
    ioc = IOC("file_path", "C:\\Users\\\u0410\u0434\u043c\u0438\u043d\\\U0001f600", 1, 0.75, "x\udc80")
    text = e.to_json([ioc], indent=None)
    assert "\n" not in text and text.isascii()
    loaded = json.loads(text)[0]
    assert loaded["value"] == ioc.value
    assert loaded["raw"] == "x�"  # a lone surrogate becomes U+FFFD, not a \udcXX escape
    assert e.to_json([]) == "[]"
    for bad in (-1, 9, True, "2"):
        with pytest.raises(ParseError):
            e.to_json(SAMPLES, indent=bad)  # type: ignore[arg-type]


def test_json_and_stix_replace_lone_surrogates():
    # Strict JSON/STIX parsers reject unpaired surrogate escapes (RFC 8259 section 8.2).
    ioc = IOC("file_path", "C:\\a\udcff.exe", 0, 0.75, "C:\\a\udcff.exe")
    lone = re.compile("[\ud800-\udfff]")
    for text in (e.to_json([ioc]), e.render_export([ioc], "json"), e.render_export([ioc], "stix", now=FIXED_NOW)):
        assert "\\ufffd" in text and "\\udc" not in text and "\\ud8" not in text
        assert not lone.search(json.dumps(json.loads(text), ensure_ascii=False))
    assert json.loads(e.to_json([ioc]))[0]["value"] == "C:\\a\ufffd.exe"
    pattern = e.to_stix21([ioc], now=FIXED_NOW)["objects"][0]["pattern"]
    assert pattern == "[file:name = 'a\ufffd.exe' AND file:parent_directory_ref.path = 'C:\\\\']"
    # Values that differ only in the replaced characters become one indicator.
    twin = IOC("file_path", "C:\\a\ud800.exe", 0x10, 0.75, "C:\\a\ud800.exe")
    assert len(e.to_stix21([ioc, twin], now=FIXED_NOW)["objects"]) == 1


@pytest.mark.parametrize("func", [e.to_csv, e.to_json, e.to_stix21, e.to_text_report])
def test_exporters_reject_non_iocs(func):
    for bad in (None, 5, "iocs", b"x", [1], [SAMPLES[0], {"type": "url"}], SAMPLES[0]):
        with pytest.raises(ParseError):
            func(bad)


# --------------------------------------------------------------------------
# STIX 2.1
# --------------------------------------------------------------------------

EXPECTED_PATTERNS = {
    "url": "[url:value = 'http://evil.com/a.php']",
    "domain": "[domain-name:value = 'evil.com']",
    "ipv4": "[ipv4-addr:value = '8.8.8.8']",
    "ipv6": "[ipv6-addr:value = '2606:4700:4700::1111']",
    "email": "[email-addr:value = 'bob@evil.com']",
    "btc_address": "[cryptocurrency-wallet:value = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa']",
    "md5": "[file:hashes.'MD5' = 'd41d8cd98f00b204e9800998ecf8427e']",
    "sha1": "[file:hashes.'SHA-1' = 'da39a3ee5e6b4b0d3255bfef95601890afd80709']",
    "sha256": "[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']",
    "registry_key": "[windows-registry-key:key = 'HKEY_CURRENT_USER\\\\Software\\\\O\\'Brien']",
    "file_path": "[file:name = 'evil.exe' AND file:parent_directory_ref.path = 'C:\\\\Users\\\\Public']",
}


def test_stix_bundle_structure():
    bundle = e.to_stix21(SAMPLES, now=FIXED_NOW)
    assert set(bundle) == {"type", "id", "objects"}
    assert bundle["type"] == "bundle"
    assert re.fullmatch("bundle--" + UUID4, bundle["id"])
    objects = bundle["objects"]
    assert len(objects) == len(SAMPLES)
    ids = set()
    for obj, ioc in zip(objects, SAMPLES):
        for field in ("type", "spec_version", "id", "created", "modified", "pattern", "pattern_type", "valid_from"):
            assert field in obj, field
        assert obj["type"] == "indicator"
        assert obj["spec_version"] == "2.1"
        assert re.fullmatch("indicator--" + UUID4, obj["id"])
        ids.add(obj["id"])
        assert obj["created"] == obj["modified"] == obj["valid_from"] == "2026-11-29T12:30:45.123Z"
        assert re.fullmatch(STIX_TS, obj["created"])
        assert obj["pattern_type"] == "stix" and obj["pattern_version"] == "2.1"
        assert obj["pattern"] == EXPECTED_PATTERNS[ioc.type]
        assert obj["indicator_types"] == ["unknown"]
        assert obj["confidence"] == round(ioc.confidence * 100)
        assert isinstance(obj["confidence"], int) and 0 <= obj["confidence"] <= 100
        assert obj["labels"] == [ioc.type]
        assert f"{ioc.offset:#x}" in obj["description"]
        assert ioc.value in obj["name"]
    assert len(ids) == len(objects)
    json.dumps(bundle)


def test_stix_patterns_cover_every_type():
    assert set(EXPECTED_PATTERNS) == set(IOC_TYPES)
    for ioc in SAMPLES:
        assert e.stix_pattern(ioc) == EXPECTED_PATTERNS[ioc.type]
    with pytest.raises(ParseError):
        e.stix_pattern("8.8.8.8")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "path,pattern",
    [
        ("/etc/passwd", "[file:name = 'passwd' AND file:parent_directory_ref.path = '/etc']"),
        ("C:\\x.exe", "[file:name = 'x.exe' AND file:parent_directory_ref.path = 'C:\\\\']"),
        ("\\\\srv\\share", "[file:name = 'share' AND file:parent_directory_ref.path = '\\\\\\\\srv']"),
        ("~/.ssh/id_rsa", "[file:name = 'id_rsa' AND file:parent_directory_ref.path = '~/.ssh']"),
        ("/x", "[file:name = 'x' AND file:parent_directory_ref.path = '/']"),
        ("plain.exe", "[file:name = 'plain.exe']"),
        ("C:\\dir\\", "[directory:path = 'C:\\\\dir\\\\']"),
    ],
)
def test_stix_file_path_patterns(path, pattern):
    assert e.stix_pattern(IOC("file_path", path, 0, 0.6, path)) == pattern


def test_stix_dedupes_and_counts():
    first = IOC("ipv4", "8.8.8.8", 0x20, 0.8, "8.8.8.8")
    later = IOC("ipv4", "8.8.8.8", 0x90, 0.8, "8.8.8.8")
    earlier = IOC("ipv4", "8.8.8.8", 0x10, 0.8, "8.8.8.8")
    objects = e.to_stix21([first, later, earlier], now=FIXED_NOW)["objects"]
    assert len(objects) == 1
    assert "0x10" in objects[0]["description"] and "3 occurrences" in objects[0]["description"]


def test_stix_timestamps():
    naive = datetime(2026, 1, 2, 3, 4, 5, 999999)
    assert e.to_stix21([SAMPLES[0]], now=naive)["objects"][0]["created"] == "2026-01-02T03:04:05.999Z"
    tokyo = timezone(timedelta(hours=9))
    local = datetime(2026, 1, 2, 9, 0, 0, tzinfo=tokyo)
    assert e.to_stix21([SAMPLES[0]], now=local)["objects"][0]["created"] == "2026-01-02T00:00:00.000Z"
    current = e.to_stix21([SAMPLES[0]])["objects"][0]["created"]
    assert re.fullmatch(STIX_TS, current)
    with pytest.raises(ParseError):
        e.to_stix21(SAMPLES, now="2026-01-01")  # type: ignore[arg-type]
    assert e.to_stix21([], now=FIXED_NOW)["objects"] == []


# --------------------------------------------------------------------------
# Text report and dispatch
# --------------------------------------------------------------------------


def test_text_report_groups_and_defangs():
    report = e.to_text_report(SAMPLES, notes=["Binary: sample.exe"])
    lines = report.splitlines()
    assert lines[0] == "IOC Harvester report" and set(lines[1]) == {"="}
    assert "Binary: sample.exe" in lines
    assert "11 IOC(s); URLs, domains, IPs and e-mail addresses are defanged." in lines
    assert "URL (1)" in lines and "File path (1)" in lines
    assert "  0x00401000  0.90  hxxp://evil[.]com/a[.]php" in lines
    assert "  0x00402000  0.80  8[.]8[.]8[.]8" in lines
    assert "  0x00402200  0.85  bob[@]evil[.]com" in lines
    assert "  0x00402800  0.75  C:\\Users\\Public\\evil.exe" in lines
    order = [line for line in lines if line and not line.startswith(" ") and "(" in line and ")" in line[-4:]]
    assert order[0] == "URL (1)" and order[-1] == "File path (1)"


def test_text_report_plain_and_empty():
    plain = e.to_text_report(SAMPLES[:1], defang_values=False, title="T")
    assert "http://evil.com/a.php" in plain and "defanged" not in plain
    empty = e.to_text_report([])
    assert "No IOCs found." in empty
    weird = e.to_text_report([IOC("file_path", "C:\\a\x1b[31m\x85b", 0, 0.75, "z")])
    assert "\x1b" not in weird and "\x85" not in weird
    for kwargs in ({"title": 5}, {"defang_values": "no"}, {"notes": "abc"}, {"notes": [1]}):
        with pytest.raises(ParseError):
            e.to_text_report(SAMPLES, **kwargs)


def test_render_export_dispatch():
    assert json.loads(e.render_export(SAMPLES, "json")) == [ioc.to_dict() for ioc in SAMPLES]
    assert e.render_export(SAMPLES, "csv") == e.to_csv(SAMPLES)
    stix = json.loads(e.render_export(SAMPLES, "stix", now=FIXED_NOW))
    assert stix["type"] == "bundle" and len(stix["objects"]) == len(SAMPLES)
    assert set(e.EXPORT_FORMATS) == {"json", "csv", "stix"}
    with pytest.raises(ParseError):
        e.render_export(SAMPLES, "xml")


def test_exporters_fuzz():
    rng = random.Random(0xE7)
    alphabet = "aZ09.,;:/\\'\"=+-@\t\r\n\x00\u00e9\u4e2d\ud800\U0001f600 "
    for _ in range(2000):
        iocs = []
        for _ in range(rng.randint(0, 4)):
            value = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 20)))
            raw = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 20)))
            iocs.append(IOC(rng.choice(IOC_TYPES), value, rng.randrange(1 << 48), rng.random(), raw))
        csv_text = e.to_csv(iocs)
        csv_text.encode("utf-8")
        assert len(list(csv.reader(io.StringIO(csv_text, newline="")))) == len(iocs) + 1
        assert len(json.loads(e.to_json(iocs))) == len(iocs)
        bundle = e.to_stix21(iocs, now=FIXED_NOW)
        assert len(bundle["objects"]) == len({(i.type, i.value) for i in iocs})
        json.dumps(bundle)
        e.to_text_report(iocs).encode("utf-8")


# --------------------------------------------------------------------------
# Incomplete exports carry their notes
# --------------------------------------------------------------------------

NOTES = ["Result limit reached: at least 3 IOC(s) exist; the list is incomplete."]


def test_json_with_notes_is_marked_incomplete():
    data = json.loads(e.to_json(SAMPLES, notes=NOTES))
    assert data == {"incomplete": True, "notes": NOTES, "iocs": [ioc.to_dict() for ioc in SAMPLES]}
    assert json.loads(e.render_export(SAMPLES, "json", notes=NOTES)) == data
    assert isinstance(json.loads(e.to_json(SAMPLES, notes=[])), list)  # complete: plain array


def test_csv_with_notes_ends_with_note_rows():
    text = e.to_csv(SAMPLES, notes=NOTES + ["=cmd"])
    rows = list(csv.reader(io.StringIO(text, newline="")))
    assert rows[0] == list(e.CSV_FIELDS)
    assert rows[-2] == ["# " + NOTES[0], "", "", "", ""]
    assert rows[-1] == ["# =cmd", "", "", "", ""]
    assert len(rows) == 1 + len(SAMPLES) + 2
    assert e.render_export(SAMPLES, "csv", notes=NOTES) == e.to_csv(SAMPLES, notes=NOTES)


def test_stix_with_notes_carries_a_note_object():
    bundle = e.to_stix21(SAMPLES, now=FIXED_NOW, notes=NOTES)
    notes = [obj for obj in bundle["objects"] if obj["type"] == "note"]
    indicators = [obj for obj in bundle["objects"] if obj["type"] == "indicator"]
    assert len(notes) == 1 and notes[0]["content"] == NOTES[0]
    assert notes[0]["object_refs"] == [obj["id"] for obj in indicators]
    assert notes[0]["spec_version"] == "2.1" and notes[0]["id"].startswith("note--")
    plain = e.to_stix21(SAMPLES, now=FIXED_NOW)
    assert not [obj for obj in plain["objects"] if obj["type"] != "indicator"]
    rendered = json.loads(e.render_export(SAMPLES, "stix", now=FIXED_NOW, notes=NOTES))
    assert [obj["type"] for obj in rendered["objects"]].count("note") == 1


def test_stix_note_without_indicators_refers_to_an_identity():
    bundle = e.to_stix21([], now=FIXED_NOW, notes=["1 string(s) were not scanned in full."])
    kinds = [obj["type"] for obj in bundle["objects"]]
    assert kinds == ["identity", "note"]
    identity, note = bundle["objects"]
    assert note["object_refs"] == [identity["id"]]


@pytest.mark.parametrize("bad", ["one note", [1], 5, b"x"])
def test_export_notes_are_validated(bad):
    for func in (e.to_json, e.to_csv, e.to_stix21):
        with pytest.raises(ParseError):
            func(SAMPLES, notes=bad)


def test_export_notes_surrogates_are_replaced():
    data = json.loads(e.to_json([], notes=["bad \udcff"]))
    assert data["notes"] == ["bad \ufffd"]


def test_text_report_incomplete_says_at_least():
    report = e.to_text_report(SAMPLES, incomplete=True)
    assert f"At least {len(SAMPLES)} IOC(s)" in report
    assert "At least" not in e.to_text_report(SAMPLES)
    assert "the scan was incomplete" in e.to_text_report([], incomplete=True)
    assert e.to_text_report([]).endswith("No IOCs found.\n")
    with pytest.raises(ParseError):
        e.to_text_report(SAMPLES, incomplete=1)
