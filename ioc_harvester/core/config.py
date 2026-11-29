"""Plugin settings schema (plain data) and conversion to :class:`HarvestOptions`."""

from __future__ import annotations

import json
import math
from collections.abc import Iterable

from .harvest import HarvestOptions
from .models import IOC_TYPES

__all__ = [
    "DEFAULT_MIN_CONFIDENCE",
    "KEY_DEDUPE",
    "KEY_DEFANG_REPORT",
    "KEY_INCLUDE_NON_PUBLIC",
    "KEY_MIN_CONFIDENCE",
    "KEY_TYPES",
    "SETTINGS_GROUP",
    "SETTINGS_GROUP_TITLE",
    "SETTINGS_SCHEMA",
    "options_from_values",
    "setting_properties",
]

SETTINGS_GROUP = "iocHarvester"
SETTINGS_GROUP_TITLE = "IOC Harvester"

KEY_MIN_CONFIDENCE = SETTINGS_GROUP + ".minConfidence"
KEY_TYPES = SETTINGS_GROUP + ".types"
KEY_INCLUDE_NON_PUBLIC = SETTINGS_GROUP + ".includeNonPublicIPs"
KEY_DEDUPE = SETTINGS_GROUP + ".dedupe"
KEY_DEFANG_REPORT = SETTINGS_GROUP + ".defangReport"

DEFAULT_MIN_CONFIDENCE = 0.4

SETTINGS_SCHEMA: dict[str, dict[str, object]] = {
    KEY_MIN_CONFIDENCE: {
        "title": "Minimum confidence",
        "type": "number",
        "default": DEFAULT_MIN_CONFIDENCE,
        "minValue": 0.0,
        "maxValue": 1.0,
        "description": "IOCs whose heuristic confidence (0.0-1.0) is below this value are not reported.",
    },
    KEY_TYPES: {
        "title": "IOC types",
        "type": "array",
        "default": list(IOC_TYPES),
        "description": "IOC types to extract. Valid entries: " + ", ".join(IOC_TYPES) + ".",
    },
    KEY_INCLUDE_NON_PUBLIC: {
        "title": "Include non-public IP addresses",
        "type": "boolean",
        "default": False,
        "description": "Also report private, loopback, link-local, documentation, multicast and reserved addresses.",
    },
    KEY_DEDUPE: {
        "title": "Deduplicate",
        "type": "boolean",
        "default": True,
        "description": "Report each (type, value) once, at its lowest address.",
    },
    KEY_DEFANG_REPORT: {
        "title": "Defang values in the report",
        "type": "boolean",
        "default": True,
        "description": "Show URLs, domains, IPs and e-mail addresses defanged (hxxp, [.]) in the on-screen report. Exports are never defanged.",
    },
}


def setting_properties(key: str) -> str:
    """JSON properties string for ``Settings.register_setting``."""
    return json.dumps(SETTINGS_SCHEMA[key], sort_keys=True)


def options_from_values(
    *,
    min_confidence: object = DEFAULT_MIN_CONFIDENCE,
    types: object = None,
    include_non_public: object = False,
    dedupe: object = True,
) -> tuple[HarvestOptions, list[str]]:
    """Build :class:`HarvestOptions` from raw setting values.

    Bad values never raise: they fall back to defaults and are described in
    the returned warning list.
    """
    warnings: list[str] = []
    confidence = DEFAULT_MIN_CONFIDENCE
    if isinstance(min_confidence, bool) or not isinstance(min_confidence, (int, float)):
        warnings.append(f"{KEY_MIN_CONFIDENCE}: not a number; using {DEFAULT_MIN_CONFIDENCE}")
    elif isinstance(min_confidence, float) and not math.isfinite(min_confidence):
        warnings.append(f"{KEY_MIN_CONFIDENCE}: not finite; using {DEFAULT_MIN_CONFIDENCE}")
    else:
        # Clamp before converting: float() of an int beyond the float range raises OverflowError.
        confidence = 0.0 if min_confidence < 0 else 1.0 if min_confidence > 1 else float(min_confidence)
        if confidence != min_confidence:
            warnings.append(f"{KEY_MIN_CONFIDENCE}: clamped to {confidence}")
    selected: list[str] = []
    if types is None:
        selected = list(IOC_TYPES)
    elif isinstance(types, Iterable) and not isinstance(types, (str, bytes)):
        for entry in types:
            name = entry.strip().lower() if isinstance(entry, str) else entry
            if name in IOC_TYPES:
                if name not in selected:
                    selected.append(name)  # type: ignore[arg-type]
            else:
                warnings.append(f"{KEY_TYPES}: ignoring unknown type {entry!r}")
        if not selected:
            warnings.append(f"{KEY_TYPES}: no valid types; using all types")
            selected = list(IOC_TYPES)
    else:
        warnings.append(f"{KEY_TYPES}: not a list; using all types")
        selected = list(IOC_TYPES)
    options = HarvestOptions(
        types=frozenset(selected),
        min_confidence=confidence,
        public_only=not bool(include_non_public),
        dedupe=bool(dedupe),
    )
    return options, warnings
