"""Command actions run end to end against the fake API (tasks run synchronously)."""

from __future__ import annotations

import csv
import io
import json

import binaryninja as bn
import pytest

from ioc_harvester import bn_adapter, plugin
from ioc_harvester.core import config

BASE = 0x400000
TEXT = (
    b"\x00beacon http://update.evil-cdn.xyz/gate.php from 45.33.32.156\x00"
    b"backup 10.0.0.7\x00wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\x00"
    b"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\upd\x00README.md\x00"
)


@pytest.fixture
def view():
    return bn.FakeBinaryView(TEXT, start=BASE, filename="/samples/dropper.exe")


@pytest.fixture
def settings():
    plugin._register_settings()
    return bn.Settings()


def report_text() -> str:
    assert len(bn.REPORTS) == 1
    title, text = bn.REPORTS[0]
    assert title == "IOC Harvester - dropper.exe"
    return text


def test_harvest_strings_shows_defanged_report(view, settings):
    task = plugin.harvest_strings(view)
    assert task.finished and task.error is None
    text = report_text()
    assert "Binary: dropper.exe" in text
    assert "Strings scanned: 5" in text
    assert "Minimum confidence: 0.40" in text
    assert "Non-public IPs: excluded" in text
    assert "hxxp://update[.]evil-cdn[.]xyz/gate[.]php" in text
    assert "45[.]33[.]32[.]156" in text
    assert "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" in text
    assert "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\upd" in text
    assert "10[.]0[.]0[.]7" not in text  # non-public IPs are excluded by default
    assert "readme" not in text.lower()  # below the default minimum confidence
    assert any(level == "info" and "IOC(s) from 5 strings" in message for level, message in bn.LOG)
    assert any("scanned 5/5 strings" in progress for progress in task.progress_history)
    assert {i.value for i in task.result.iocs} >= {"45.33.32.156", "update.evil-cdn.xyz"}


def test_harvest_strings_respects_settings(view, settings):
    settings.set_bool(config.KEY_DEFANG_REPORT, False)
    settings.set_bool(config.KEY_INCLUDE_NON_PUBLIC, True)
    settings.set_double(config.KEY_MIN_CONFIDENCE, 0.0)
    settings.set_string_list(config.KEY_TYPES, ["ipv4", "domain"])
    settings.set_bool(config.KEY_DEDUPE, False)
    plugin.harvest_strings(view)
    text = report_text()
    assert "45.33.32.156" in text and "10.0.0.7" in text and "readme.md" in text
    assert "http://" not in text
    assert "Types: domain, ipv4" in text and "Non-public IPs: included" in text and "Deduplication: off" in text


def test_harvest_strings_without_registered_settings_warns(view):
    plugin.harvest_strings(view)
    assert report_text()
    warnings = [message for level, message in bn.LOG if level == "warn"]
    assert len(warnings) == len(config.SETTINGS_SCHEMA)


def test_cancelled_harvest_shows_nothing(view, settings, monkeypatch):
    monkeypatch.setattr(plugin.HarvestTask, "is_cancelled", lambda self: True)
    task = plugin.harvest_strings(view)
    assert task.result.cancelled and bn.REPORTS == []
    assert any(level == "warn" and "cancelled" in message for level, message in bn.LOG)
    plugin.harvest_selection(view, BASE, len(TEXT))
    assert bn.REPORTS == []


def test_task_errors_are_logged_and_task_finishes(view, settings, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("analysis exploded")

    monkeypatch.setattr(plugin, "harvest_view", boom)
    task = plugin.harvest_strings(view)
    assert task.finished and isinstance(task.error, RuntimeError)
    errors = [message for level, message in bn.LOG if level == "error"]
    assert len(errors) == 1 and "analysis exploded" in errors[0] and "Traceback" in errors[0]


def test_harvest_selection(view, settings):
    start = BASE + TEXT.index(b"backup")
    task = plugin.harvest_selection(view, start, 64)
    assert task.finished
    text = report_text()
    assert f"Range: {start:#x}-{start + 64:#x}" in text
    assert "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" in text
    assert "45[.]33" not in text
    assert "could be read" not in text
    assert any("scanned 3/3 byte views" in progress for progress in task.progress_history)


def test_harvest_selection_notes_a_short_read(view, settings):
    plugin.harvest_selection(view, BASE, len(TEXT) + 0x100)  # runs past the end of the view
    text = report_text()
    assert f"Only {len(TEXT):#x} of {len(TEXT) + 0x100:#x} bytes could be read and were scanned." in text
    assert "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" in text


def test_harvest_selection_notes_truncation(view, settings, monkeypatch):
    monkeypatch.setattr(plugin, "MAX_RANGE_BYTES", 16)
    monkeypatch.setattr(bn_adapter, "MAX_RANGE_BYTES", 16)
    plugin.harvest_selection(view, BASE, len(TEXT))
    assert view.read_calls[-1] == (BASE, 16)
    text = report_text()
    assert "Only the first 16 bytes were scanned." in text
    assert "could be read" not in text  # the cap is not a short read
    assert "Result limit reached" not in text


def test_range_validity():
    assert plugin._range_is_valid(None, 0, 1)
    assert not plugin._range_is_valid(None, 0, 0)


@pytest.mark.parametrize(
    "fmt,action,default_name",
    [
        ("json", plugin.export_json, "dropper.exe.iocs.json"),
        ("csv", plugin.export_csv, "dropper.exe.iocs.csv"),
        ("stix", plugin.export_stix, "dropper.exe.iocs.stix.json"),
    ],
)
def test_exports_write_files(view, settings, tmp_path, fmt, action, default_name):
    target = tmp_path / ("out." + fmt)
    bn.ANSWERS["save_filename"].append(str(target))
    task = action(view)
    assert task is not None and task.finished and task.error is None
    assert any("scanned 5/5 strings" in progress for progress in task.progress_history)
    kind, (prompt, ext, name) = bn.PROMPTS[0]
    assert kind == "save_filename" and name == default_name and ext in ("json", "csv")
    content = target.read_bytes().decode("utf-8")
    if fmt == "json":
        values = {item["value"] for item in json.loads(content)}
        assert "http://update.evil-cdn.xyz/gate.php" in values  # exports are never defanged
    elif fmt == "csv":
        assert content.startswith("type,value,offset,confidence,raw\r\n")
        rows = list(csv.reader(io.StringIO(content, newline="")))
        assert any(row[1] == "45.33.32.156" for row in rows[1:])
    else:
        bundle = json.loads(content)
        assert bundle["type"] == "bundle"
        assert any(obj["pattern"] == "[ipv4-addr:value = '45.33.32.156']" for obj in bundle["objects"])
    assert any(level == "info" and str(target) in message for level, message in bn.LOG)


def test_export_aborted_when_no_file_chosen(view, settings, tmp_path):
    assert plugin.export_json(view) is None
    assert list(tmp_path.iterdir()) == []


def test_export_not_written_when_cancelled(view, settings, tmp_path, monkeypatch):
    monkeypatch.setattr(plugin.HarvestTask, "is_cancelled", lambda self: True)
    target = tmp_path / "out.json"
    bn.ANSWERS["save_filename"].append(str(target))
    plugin.export_json(view)
    assert not target.exists()


def test_decode_at_address(view):
    lines = plugin.decode_at_address(view, BASE + TEXT.index(b"45.33"))
    assert lines and bn.MESSAGES[-1][0] == "IOC Harvester"
    assert "34 35 2e 33" in bn.MESSAGES[-1][1]
    assert plugin.decode_at_address(view, BASE + len(TEXT) - 1) is None
    assert "could not read 4 bytes" in bn.MESSAGES[-1][1]


def test_decode_integer(view):
    bn.ANSWERS["int"].extend([0x0100007F, None, 1 << 40])
    lines = plugin.decode_integer(view)
    assert lines and "127.0.0.1" in bn.MESSAGES[-1][1]
    assert plugin.decode_integer(view) is None
    assert plugin.decode_integer(view) is None
    assert "does not fit" in bn.MESSAGES[-1][1]
