from __future__ import annotations

import dataclasses
import math
import random

import pytest

from ioc_harvester.core import IOC, IOC_TYPES, ParseError
from ioc_harvester.core.models import (
    MAX_FIELD_LENGTH,
    TYPE_LABELS,
    TYPE_ORDER,
    dedupe_iocs,
    normalize_types,
    sort_iocs,
    validate_confidence,
)


def make(**overrides):
    fields = {"type": "ipv4", "value": "8.8.8.8", "offset": 16, "confidence": 0.8, "raw": "8.8.8.8"}
    fields.update(overrides)
    return IOC(**fields)


def test_fields_and_defaults():
    ioc = make()
    assert (ioc.type, ioc.value, ioc.offset, ioc.confidence, ioc.raw) == ("ipv4", "8.8.8.8", 16, 0.8, "8.8.8.8")
    assert [f.name for f in dataclasses.fields(IOC)] == ["type", "value", "offset", "confidence", "raw"]


def test_ioc_is_frozen_and_hashable():
    ioc = make()
    with pytest.raises(dataclasses.FrozenInstanceError):
        ioc.offset = 3  # type: ignore[misc]
    assert len({ioc, make()}) == 1
    assert dataclasses.replace(ioc, offset=99).offset == 99


def test_integer_confidence_becomes_float():
    assert make(confidence=1).confidence == 1.0
    assert isinstance(make(confidence=0).confidence, float)


@pytest.mark.parametrize(
    "overrides",
    [
        {"type": "ipv5"},
        {"type": 3},
        {"value": ""},
        {"value": None},
        {"value": "x" * (MAX_FIELD_LENGTH + 1)},
        {"raw": 5},
        {"raw": "y" * (MAX_FIELD_LENGTH + 1)},
        {"offset": -1},
        {"offset": 1.5},
        {"offset": True},
        {"offset": "16"},
        {"confidence": 1.01},
        {"confidence": -0.1},
        {"confidence": math.nan},
        {"confidence": math.inf},
        {"confidence": True},
        {"confidence": "0.5"},
        {"confidence": 10**400},
        {"confidence": -(10**400)},
    ],
)
def test_invalid_fields_raise_parse_error(overrides):
    with pytest.raises(ParseError):
        make(**overrides)


def test_parse_error_is_a_value_error():
    assert issubclass(ParseError, ValueError)


def test_empty_raw_is_allowed():
    assert make(raw="").raw == ""


def test_dict_round_trip():
    ioc = make(type="url", value="http://evil.com/", raw="HTTP://EVIL.COM/", offset=0, confidence=0.9)
    data = ioc.to_dict()
    assert data == {"type": "url", "value": "http://evil.com/", "offset": 0, "confidence": 0.9, "raw": "HTTP://EVIL.COM/"}
    assert IOC.from_dict(data) == ioc


@pytest.mark.parametrize("data", [None, [], "type", {"type": "ipv4"}, {"type": "ipv4", "value": "1.2.3.4"}])
def test_from_dict_rejects_incomplete_input(data):
    with pytest.raises(ParseError):
        IOC.from_dict(data)  # type: ignore[arg-type]


def test_from_dict_fuzz_raises_only_parse_error():
    rng = random.Random(20261129)
    pool = [None, True, 0, -5, 7, 1.5, math.nan, "", "x", "ipv4", "md5", [], {}, "8.8.8.8", 0.5, 2**70]
    accepted = 0
    for _ in range(2500):
        data = {name: rng.choice(pool) for name in ("type", "value", "offset", "confidence", "raw") if rng.random() < 0.95}
        if rng.random() < 0.3:
            data["type"] = rng.choice(IOC_TYPES)
        try:
            ioc = IOC.from_dict(data)
        except ParseError:
            continue
        accepted += 1
        assert ioc.type in IOC_TYPES and ioc.offset >= 0 and 0.0 <= ioc.confidence <= 1.0
    assert accepted > 0


def test_type_tables_are_consistent():
    assert len(IOC_TYPES) == len(set(IOC_TYPES)) == 11
    assert set(TYPE_ORDER) == set(IOC_TYPES) == set(TYPE_LABELS)
    assert [TYPE_ORDER[t] for t in IOC_TYPES] == list(range(len(IOC_TYPES)))


def test_sort_by_offset_then_type_order_then_value():
    a = make(type="domain", value="b.com", raw="b.com", offset=5)
    b = make(type="url", value="http://b.com", raw="http://b.com", offset=5)
    c = make(offset=1)
    d = make(type="domain", value="a.com", raw="a.com", offset=5)
    assert sort_iocs([a, b, c, d]) == [c, b, d, a]


def test_dedupe_keeps_first_occurrence_per_type_and_value():
    first = make(offset=1)
    second = make(offset=2)
    other_type = make(type="domain", value="8.8.8.8", raw="8.8.8.8", offset=3)
    assert dedupe_iocs([first, second, other_type]) == [first, other_type]


def test_validate_confidence():
    assert validate_confidence(0) == 0.0
    assert validate_confidence(1) == 1.0
    assert validate_confidence(0.25) == 0.25
    for bad in (None, "1", True, -1, 2, math.nan):
        with pytest.raises(ParseError):
            validate_confidence(bad)


@pytest.mark.parametrize("huge", [10**400, -(10**400)], ids=["positive", "negative"])
def test_ints_beyond_the_float_range_raise_parse_error(huge):
    from ioc_harvester.core.extractors import extract_all
    from ioc_harvester.core.harvest import HarvestOptions

    with pytest.raises(ParseError):
        validate_confidence(huge)
    with pytest.raises(ParseError):
        make(confidence=huge)
    with pytest.raises(ParseError):
        IOC.from_dict({"type": "ipv4", "value": "8.8.8.8", "offset": 0, "confidence": huge, "raw": "8.8.8.8"})
    with pytest.raises(ParseError):
        HarvestOptions(min_confidence=huge)
    with pytest.raises(ParseError):
        extract_all("x", min_confidence=huge)


def test_normalize_types():
    assert normalize_types(None) == frozenset(IOC_TYPES)
    assert normalize_types(["md5", "url", "md5"]) == frozenset({"md5", "url"})
    assert normalize_types(()) == frozenset()
    for bad in ("url", b"url", 5, ["url", "nope"], [None], ["url"] * 100):
        with pytest.raises(ParseError):
            normalize_types(bad)  # type: ignore[arg-type]
