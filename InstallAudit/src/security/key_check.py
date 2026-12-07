# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Shared helpers for validating VirusTotal and ThreatLabs API keys.

Both scanners' test_connection() methods return a KeyCheckResult, so the result
contract, the HTTP status mapping and the key-safety rules live in one place.
"""

import json
import logging
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, NamedTuple, Optional, cast
from urllib.parse import quote

logger = logging.getLogger(__name__)

REDACTED = "<redacted>"
_NO_KEY_MESSAGE = "No API key configured"

# Upper bound on the response body read by a key probe
PROBE_MAX_BYTES = 1 << 20


class KeyCheckResult(NamedTuple):
    """Outcome of an API key check.

    valid:
        True  — the service accepted the key
        False — the key is definitively unusable: rejected with HTTP 401, missing, or malformed
        None  — indeterminate: network error, rate limit, HTTP 403 (which can be a WAF or IP
                block rather than a bad key), a redirect, any other status, or a success
                response whose body isn't the expected JSON
    message:
        "" for plain success; otherwise a short reason shown to the user. Never contains the key.
    rejected_by_service:
        True only when the service itself rejected the key (HTTP 401). False for every other
        result, including a missing or malformed key, which is never sent.
    """
    valid: Optional[bool]
    message: str
    rejected_by_service: bool = False


KEY_VALID = KeyCheckResult(True, "")
UNEXPECTED_BODY = KeyCheckResult(None, "Unexpected response — could not verify key")

# Every message carries the HTTP status so a user or log reader can tell the cases apart.
# 403 is indeterminate: it is also what a WAF or IP block returns, and treating it as a
# bad key would push the user to replace a key that may be fine.
_HTTP_STATUS_RESULTS: Mapping[int, KeyCheckResult] = MappingProxyType({
    401: KeyCheckResult(False, "API key is invalid, expired or revoked (HTTP 401)", rejected_by_service=True),
    403: KeyCheckResult(None, "Access denied (HTTP 403) — the key or network access may be blocked"),
    429: KeyCheckResult(None, "Rate-limited (HTTP 429) — could not verify key"),
})


def status_result(status_code: int) -> KeyCheckResult:
    """Map an HTTP status that the calling probe didn't accept as success to a KeyCheckResult.

    ThreatLabs passes error statuses and unfollowed redirects; VirusTotal passes any status other than 200.
    """
    return _HTTP_STATUS_RESULTS.get(status_code) or KeyCheckResult(None, f"Service returned HTTP {status_code}")


def parse_json_object(body: bytes) -> Optional[dict[str, Any]]:
    """Return body parsed as a JSON object, or None if it isn't one (HTML, list, invalid bytes)."""
    try:
        parsed = json.loads(body)
    except ValueError:
        # Covers json.JSONDecodeError and UnicodeDecodeError
        return None
    return parsed if isinstance(parsed, dict) else None


class KeyFormatError(ValueError):
    """Raised instead of building a request with a missing or malformed key.

    The message is an api_key_format_problem() reason and never contains the key.
    """


def api_key_format_problem(key: object) -> Optional[str]:
    """Return why key can't be sent to a service, or None if it is a usable str.

    The key goes into HTTP headers (both services) and the VirusTotal probe URL path.
    Allowing only printable, non-space ASCII stops http.client raising an
    "Invalid header value" error whose message would contain the key itself.
    """
    if key is None or key == '':
        problem: Optional[str] = _NO_KEY_MESSAGE
    elif not isinstance(key, str):
        problem = "API key is not a string"
    elif not all(33 <= ord(ch) <= 126 for ch in key):
        problem = "API key contains spaces, control or non-ASCII characters"
    else:
        problem = None
    return problem


def require_usable_key(key: Optional[str]) -> str:
    """Return key if its format is usable, else raise KeyFormatError."""
    problem = api_key_format_problem(key)
    if problem:
        raise KeyFormatError(problem)
    # No format problem means key is a non-empty str
    return cast(str, key)


def redact_key(text: str, key: Optional[str]) -> str:
    """Replace key in text so it is safe to show or log.

    Covers the raw key, its URL-quoted form (the VirusTotal probe URL) and its
    repr()-escaped form (exception messages that quote a header or URL).
    """
    if not key:
        return text
    for form in (key, quote(key, safe=''), repr(key)[1:-1]):
        text = text.replace(form, REDACTED)
    return text


def describe_error(error: Exception, key: Optional[str]) -> str:
    """Return 'ExceptionType: message' with the key redacted."""
    return f"{type(error).__name__}: {redact_key(str(error), key)}"


def unexpected_error_result(error: Exception, key: Optional[str], service_name: str) -> KeyCheckResult:
    """Log an unexpected key-check exception and return it as an indeterminate result.

    Logged at INFO because the caller prints the returned message. No traceback is
    logged, because traceback text can't be redacted.
    """
    detail = describe_error(error, key)
    logger.info("Unexpected error checking the %s API key: %s", service_name, detail)
    return KeyCheckResult(None, f"Unexpected error: {detail}")


def probe_error_result(error: Exception, key: Optional[str], service_name: str) -> KeyCheckResult:
    """Map an exception raised by a key probe to a KeyCheckResult (shared by both scanners)."""
    if isinstance(error, KeyFormatError):
        # Missing or malformed key — definitively unusable
        return KeyCheckResult(False, str(error))
    if isinstance(error, OSError):
        # URLError is a subclass of OSError; report its .reason (e.g. the DNS or SSL error) when
        # that is an exception. The type name tells a TLS or CA-bundle failure from a network one.
        reason = getattr(error, 'reason', None)
        cause = reason if isinstance(reason, Exception) else error
        return KeyCheckResult(None, f"Request failed: {describe_error(cause, key)}")
    return unexpected_error_result(error, key, service_name)
