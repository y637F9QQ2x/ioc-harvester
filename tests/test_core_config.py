from __future__ import annotations

import json
import math

import pytest

from ioc_harvester.core import IOC_TYPES
from ioc_harvester.core import config as c


def test_schema_keys_and_json():
    assert set(c.SETTINGS_SCHEMA) == {
        c.KEY_MIN_CONFIDENCE, c.KEY_TYPES, c.KEY_INCLUDE_NON_PUBLIC, c.KEY_DEDUPE, c.KEY_DEFANG_REPORT,
    }
    # Property names accepted by the settings schema embedded in Binary Ninja 6.0.
    known = {"title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue",
             "precision", "default", "aliases", "description", "ignore", "message", "readOnly", "optional",
             "hidden", "requiresRestart", "uiSelectionAction"}
    python_types = {"boolean": bool, "number": (int, float), "array": list}
    for key, schema in c.SETTINGS_SCHEMA.items():
        assert key.startswith(c.SETTINGS_GROUP + ".")
        assert {"title", "type", "default", "description"} <= set(schema) <= known
        assert schema["type"] in python_types
        # The schema is read-only (tuples for arrays); Binary Ninja receives JSON arrays.
        properties = json.loads(c.setting_properties(key))
        assert isinstance(properties["default"], python_types[schema["type"]])
        assert properties == {name: list(v) if isinstance(v, tuple) else v for name, v in schema.items()}
    assert list(c.SETTINGS_SCHEMA[c.KEY_TYPES]["default"]) == list(IOC_TYPES)
    assert json.loads(c.setting_properties(c.KEY_TYPES))["default"] == list(IOC_TYPES)
    assert c.SETTINGS_SCHEMA[c.KEY_MIN_CONFIDENCE]["default"] == c.DEFAULT_MIN_CONFIDENCE == 0.4


def test_group_and_keys_follow_the_package_name_and_alias_the_old_ones():
    assert c.SETTINGS_GROUP == "ioc_harvester" and c.LEGACY_SETTINGS_GROUP == "iocHarvester"
    names = {"minConfidence", "types", "includeNonPublicIPs", "dedupe", "defangReport"}
    assert {key.split(".", 1)[1] for key in c.SETTINGS_SCHEMA} == names
    for key in c.SETTINGS_SCHEMA:
        assert key.startswith("ioc_harvester.")
        old = c.legacy_key(key)
        assert old == "iocHarvester." + key.split(".", 1)[1]
        assert json.loads(c.setting_properties(key))["aliases"] == [old]
    for bad in ("iocHarvester.minConfidence", "ioc_harvester", "ioc_harvester.", "other.x", None):
        with pytest.raises(ValueError):
            c.legacy_key(bad)  # type: ignore[arg-type]


def test_schema_is_read_only():
    with pytest.raises(TypeError):
        c.SETTINGS_SCHEMA[c.KEY_DEDUPE] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        c.SETTINGS_SCHEMA[c.KEY_DEDUPE]["default"] = False  # type: ignore[index]
    assert isinstance(c.SETTINGS_SCHEMA[c.KEY_TYPES]["default"], tuple)


def test_min_confidence_is_a_fractional_spin_box():
    # Binary Ninja 6.0 shows an integer spin box for a number setting without "precision".
    assert c.SETTINGS_SCHEMA[c.KEY_MIN_CONFIDENCE]["precision"] == 2
    assert json.loads(c.setting_properties(c.KEY_MIN_CONFIDENCE))["precision"] == 2
    for key, schema in c.SETTINGS_SCHEMA.items():
        if schema["type"] != "number":
            continue
        bounds = [schema[name] for name in ("default", "minValue", "maxValue") if name in schema]
        if any(isinstance(value, float) for value in bounds):  # a fractional setting
            assert isinstance(schema.get("precision"), int) and not isinstance(schema["precision"], bool), key


def test_settings_stay_out_of_project_and_resource_scopes():
    for key in c.SETTINGS_SCHEMA:
        assert json.loads(c.setting_properties(key))["ignore"] == ["SettingsProjectScope", "SettingsResourceScope"]


def test_defaults_produce_expected_options():
    options, warnings = c.options_from_values()
    assert warnings == []
    assert options.min_confidence == 0.4
    assert options.types == frozenset(IOC_TYPES)
    assert options.public_only is True
    assert options.dedupe is True


def test_valid_values():
    options, warnings = c.options_from_values(
        min_confidence=0.75, types=[" URL ", "md5", "md5"], include_non_public=True, dedupe=False
    )
    assert warnings == []
    assert options.min_confidence == 0.75
    assert options.types == frozenset({"url", "md5"})
    assert options.public_only is False and options.dedupe is False


@pytest.mark.parametrize(
    "kwargs,expected_conf,expected_types,warning_fragment",
    [
        ({"min_confidence": "high"}, 0.4, set(IOC_TYPES), "not a number"),
        ({"min_confidence": True}, 0.4, set(IOC_TYPES), "not a number"),
        ({"min_confidence": math.nan}, 0.4, set(IOC_TYPES), "not finite"),
        ({"min_confidence": 7}, 1.0, set(IOC_TYPES), "clamped"),
        ({"min_confidence": -2.5}, 0.0, set(IOC_TYPES), "clamped"),
        ({"min_confidence": math.inf}, 0.4, set(IOC_TYPES), "not finite"),
        # Ints beyond the float range must be clamped, not raise OverflowError.
        ({"min_confidence": 10**400}, 1.0, set(IOC_TYPES), "clamped"),
        ({"min_confidence": -(10**400)}, 0.0, set(IOC_TYPES), "clamped"),
        ({"types": ["url", "bogus", 3]}, 0.4, {"url"}, "unknown type"),
        ({"types": []}, 0.4, set(IOC_TYPES), "no valid types"),
        ({"types": "url"}, 0.4, set(IOC_TYPES), "not a list"),
        ({"types": 5}, 0.4, set(IOC_TYPES), "not a list"),
    ],
)
def test_bad_values_fall_back_with_warnings(kwargs, expected_conf, expected_types, warning_fragment):
    options, warnings = c.options_from_values(**kwargs)
    assert options.min_confidence == expected_conf
    assert options.types == frozenset(expected_types)
    assert any(warning_fragment in warning for warning in warnings), warnings
