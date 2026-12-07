# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Configuration Profile Validator.

Checks generated profile dicts against Apple's MDM spec before they are written to disk.
All findings are logged as warnings — validation never raises an exception or prevents saving.
"""

import re
import logging
from typing import Any, Callable

logger = logging.getLogger(__name__)

# Keys that must not appear in any payload
_BANNED_PAYLOAD_KEYS = frozenset({
    'StaticCode',
    'Allowed',
    'PayloadEnabled',
    'ShowInCarPlay',
    # lowercase duplicate introduced by plistlib round-trips
    'payloadScope',
})

_UUID_RE = re.compile(
    r'^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'
)

# Reverse-DNS identifiers contain at least one dot and no spaces
_REVERSE_DNS_RE = re.compile(r'^[A-Za-z0-9][\w\-]*(\.[A-Za-z0-9][\w\-]*)+$')

_Warn = Callable[[str], None]


def _check_banned_keys(d: dict[str, Any], label: str, warn: _Warn) -> None:
    """Warn for each banned key found in a dict."""
    for banned in _BANNED_PAYLOAD_KEYS:
        if banned in d:
            warn("%s contains banned key %r" % (label, banned))


def _validate_top_level_keys(profile: dict[str, Any], warn: _Warn) -> None:
    """Check the outer profile envelope keys."""
    if profile.get('PayloadType') != 'Configuration':
        warn("Top-level PayloadType is %r — must be 'Configuration'" % profile.get('PayloadType'))

    if profile.get('PayloadVersion') != 1:
        warn("Top-level PayloadVersion is %r — must be integer 1" % profile.get('PayloadVersion'))

    if profile.get('PayloadScope') != 'System':
        warn("PayloadScope is %r — MDM silent install requires 'System'" % profile.get('PayloadScope'))

    uuid = profile.get('PayloadUUID', '')
    if not _UUID_RE.match(str(uuid)):
        warn("Top-level PayloadUUID %r is not a valid UUID" % uuid)

    identifier = profile.get('PayloadIdentifier', '')
    if not _REVERSE_DNS_RE.match(str(identifier)):
        warn("Top-level PayloadIdentifier %r does not look like a reverse-DNS string" % identifier)


def _validate_service_entries(services: dict[str, Any], label: str, warn: _Warn) -> None:
    """Check entries inside a PPPC Services dict for banned keys."""
    for svc_name, entries in services.items():
        if not isinstance(entries, list):
            warn("%s Services.%s is not a list — unexpected structure" % (label, svc_name))
            continue
        for j, entry in enumerate(entries):
            if not isinstance(entry, dict):
                warn("%s Services.%s[%d] is not a dict — unexpected structure" % (label, svc_name, j))
                continue
            _check_banned_keys(entry, "%s Services.%s[%d]" % (label, svc_name, j), warn)


def _validate_payload_common_keys(
    payload: dict[str, Any],
    label: str,
    seen_identifiers: set[str],
    seen_uuids: set[str],
    warn: _Warn,
) -> None:
    """Validate CommonPayloadKeys required on every payload dict."""
    for key in ('PayloadType', 'PayloadVersion', 'PayloadIdentifier', 'PayloadUUID'):
        if key not in payload:
            warn("%s missing required key %r" % (label, key))

    if payload.get('PayloadVersion') != 1:
        warn("%s PayloadVersion is %r — must be integer 1" % (label, payload.get('PayloadVersion')))

    p_identifier = payload.get('PayloadIdentifier', '')
    if not _REVERSE_DNS_RE.match(str(p_identifier)):
        warn("%s PayloadIdentifier %r does not look like a reverse-DNS string (bare UUID?)" % (label, p_identifier))
    if p_identifier in seen_identifiers:
        warn("%s PayloadIdentifier %r is duplicated within this profile" % (label, p_identifier))
    seen_identifiers.add(p_identifier)

    p_uuid = payload.get('PayloadUUID', '')
    if not _UUID_RE.match(str(p_uuid)):
        warn("%s PayloadUUID %r is not a valid UUID" % (label, p_uuid))
    if p_uuid in seen_uuids:
        warn("%s PayloadUUID %r is duplicated within this profile" % (label, p_uuid))
    seen_uuids.add(p_uuid)


def _validate_payload_entry(
    payload: dict[str, Any],
    index: int,
    seen_identifiers: set[str],
    seen_uuids: set[str],
    warn: _Warn,
) -> None:
    """Validate a single payload dict from PayloadContent."""
    label = "PayloadContent[%d]" % index

    _validate_payload_common_keys(payload, label, seen_identifiers, seen_uuids, warn)
    _check_banned_keys(payload, label, warn)

    services = payload.get('Services', {})
    if isinstance(services, dict):
        _validate_service_entries(services, label, warn)


def validate_profile(profile: dict[str, Any], filename: str = '') -> list[str]:
    """
    Validate a profile dict against Apple's config profile spec.

    Returns a (possibly empty) list of warning strings.
    Warnings are also emitted via the module logger.
    """
    tag = filename or 'unknown'
    warnings: list[str] = []

    def warn(msg: str) -> None:
        """Append a warning message to the list and emit it via logger."""
        warnings.append(msg)
        logger.warning("[%s] %s", tag, msg)

    _validate_top_level_keys(profile, warn)

    payload_content = profile.get('PayloadContent', [])
    if not isinstance(payload_content, list) or not payload_content:
        warn("PayloadContent is missing or empty")
        return list(warnings)

    seen_identifiers: set[str] = set()
    seen_uuids: set[str] = set()

    for i, payload in enumerate(payload_content):
        _validate_payload_entry(payload, i, seen_identifiers, seen_uuids, warn)

    return list(warnings)


def validate_profiles(profiles: list[dict[str, Any]]) -> int:
    """
    Validate a list of profile info dicts (as returned by ProfileGenerator).

    Each dict is expected to have a 'profile' key containing the profile data
    and an optional 'filename' key used in log messages.

    Returns the total number of warnings emitted across all profiles.
    """
    total = 0
    for profile_info in profiles:
        profile_data = profile_info.get('profile', {})
        filename = profile_info.get('filename', '')
        total += len(validate_profile(profile_data, filename))
    return total
