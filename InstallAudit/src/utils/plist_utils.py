# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Property list reading that reports a problem instead of raising it, for files from the software under test.

plistlib raises ValueError for some bad input but xml.parsers.expat.ExpatError (not a ValueError) for malformed
XML, so every reader has to catch both; these helpers do it once.

Apps also ship Info.plists with values of the wrong type (LucidLink's CFBundleURLTypes array holds a string
instead of a dictionary). Unlike the readers, which return a reason, dict_value, str_value and url_schemes quietly
return an empty result for such a value instead of raising, and log it at debug level.
"""

import logging
import os
import plistlib
from typing import Any
from xml.parsers.expat import ExpatError

logger = logging.getLogger(__name__)

PLIST_ERRORS = (OSError, ValueError, ExpatError)


def parse_plist(data: bytes, name: str = "plist") -> tuple[dict[str, Any], str]:
    """Parse plist bytes; return (contents, '') or ({}, why it couldn't be read). Empty data is an empty plist."""
    try:
        parsed = plistlib.loads(data) if data.strip() else {}
    except PLIST_ERRORS as e:
        return {}, f"{name} unreadable ({e})"
    return (parsed, "") if isinstance(parsed, dict) else ({}, f"{name} is not a dictionary")


def _malformed(key: str, value: object) -> None:
    """Log (debug) that an Info.plist value had the wrong type and was ignored."""
    logger.debug("Ignoring malformed Info.plist value for %s: %.100r", key, value)


def dict_value(info: dict[str, Any], key: str) -> dict[str, Any]:
    """info[key] if it is a dictionary, else {} (so .get() / .items() on it can't raise)."""
    value = info.get(key)
    if isinstance(value, dict):
        return value
    if value is not None:
        _malformed(key, value)
    return {}


def str_value(info: dict[str, Any], key: str) -> str:
    """info[key] if it is a string, else '' (so .lower() and comparisons on it can't raise)."""
    value = info.get(key)
    if isinstance(value, str):
        return value
    if value is not None:
        _malformed(key, value)
    return ""


def _entry_schemes(url_type: object) -> list[str]:
    """The schemes of one CFBundleURLTypes entry; malformed values are skipped and logged (debug)."""
    values = url_type.get("CFBundleURLSchemes") if isinstance(url_type, dict) else None
    # a dictionary without the key is legal: it just declares no scheme
    declares_none = isinstance(url_type, dict) and values is None
    if not declares_none and not isinstance(values, list):
        _malformed("CFBundleURLTypes entry", url_type)
        return []
    schemes: list[str] = []
    for value in values or []:
        if isinstance(value, str):
            schemes.append(value)
        else:
            _malformed("CFBundleURLSchemes item", value)
    return schemes


def url_schemes(info: dict[str, Any]) -> list[str]:
    """The URL schemes in an Info.plist's CFBundleURLTypes; anything malformed is skipped and logged (debug)."""
    types = info.get("CFBundleURLTypes")
    if types is not None and not isinstance(types, list):
        _malformed("CFBundleURLTypes", types)
        return []
    return [scheme for url_type in types or [] for scheme in _entry_schemes(url_type)]


def read_plist(path: str) -> tuple[dict[str, Any], str]:
    """Read a plist file; return (contents, '') or ({}, why it couldn't be read)."""
    name = os.path.basename(path)
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        return {}, f"{name} unreadable ({e})"
    return parse_plist(data, name)
