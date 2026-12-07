#!/usr/bin/env python3
"""
ThreatLabs Scanner

Submits Mach-O binaries to ThreatLabs for security analysis.
Copyright (c) 2026 Paul Cossey. All rights reserved.
SPDX-License-Identifier: BSD-3-Clause
"""

import hashlib
import json
import logging
import os
import stat
import time
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from http.client import HTTPException, HTTPMessage
from typing import IO, Any, Optional
from urllib.error import URLError, HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import key_check
from ..core.config_manager import get_config
from ..core.exceptions import SecurityScanError

logger = logging.getLogger(__name__)


class _NoRedirectHandler(HTTPRedirectHandler):
    """Refuse every redirect so a 3xx surfaces as HTTPError instead of being followed."""
    def redirect_request(self, req: Request, fp: IO[bytes], code: int, msg: str,
                         headers: HTTPMessage, newurl: str) -> Optional[Request]:
        return None


class _SameOriginRedirectHandler(HTTPRedirectHandler):
    """Follow redirects only to the same scheme and netloc, so the bearer token never leaves the host.

    A cross-origin redirect is refused and surfaces as HTTPError.
    """
    def redirect_request(self, req: Request, fp: IO[bytes], code: int, msg: str,
                         headers: HTTPMessage, newurl: str) -> Optional[Request]:
        old, new = urlsplit(req.full_url), urlsplit(newurl)
        if (old.scheme, old.netloc) != (new.scheme, new.netloc):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# Key probe: no redirects at all, so a redirect-then-401 can't make a good key look expired
_NO_REDIRECT_OPENER = build_opener(_NoRedirectHandler())
# Scan requests: follow only same-origin redirects (same scheme and netloc) so the token never leaves the host
_API_OPENER = build_opener(_SameOriginRedirectHandler())


class ThreatLabsScanner:
    """
    ThreatLabs binary scanning integration.

    Features:
    - Submit Mach-O binaries for analysis
    - Poll for analysis results
    - Comprehensive threat reporting
    - API key management
    """

    # API endpoints
    BASE_URL = "https://api.scry.threatlabs.protect.jamfcloud.com"
    UPLOAD_ENDPOINT = "/api/v1/submissions/upload"
    STATUS_ENDPOINT = "/api/v1/submissions/{submission_id}/status"
    RESULTS_ENDPOINT = "/api/v1/submissions/{submission_id}/results"
    HASH_EXISTS_ENDPOINT = "/api/v1/hashes/{hash_type}/{hash_value}/exists"
    USER_ME_ENDPOINT = "/api/v1/users/me"

    # File size limit from API
    MAX_FILE_SIZE_MB = 50

    # HTTP statuses that can succeed on retry, used by polling and hash lookup (which treats 404 as
    # "hash unknown" instead): a status not ready yet (404), timeouts (408), too early (425) and
    # rate limiting (429). 5xx is also retried; anything else is terminal.
    RETRYABLE_HTTP_STATUSES = frozenset({404, 408, 425, 429})

    # Statuses the status endpoint reports: still running, finished, or failed
    IN_PROGRESS_STATUSES = frozenset({'queued', 'processing'})
    COMPLETED_STATUS = 'completed'
    FAILED_STATUSES = frozenset({'failed', 'error'})
    KNOWN_STATUSES = IN_PROGRESS_STATUSES | FAILED_STATUSES | {COMPLETED_STATUS}

    # Hash lookups make this many attempts in total, waiting this many seconds between them
    HASH_LOOKUP_ATTEMPTS = 3
    HASH_LOOKUP_RETRY_DELAY = 5

    # Debug log file path
    DEBUG_LOG_PATH = '/tmp/threatlabs_debug.log'

    def __init__(self, api_key: Optional[str] = None) -> None:
        """
        Initialize ThreatLabs scanner.

        Args:
            api_key: ThreatLabs API key (falls back to $THREATLABS_API_KEY, then the config file)
        """
        config = get_config()
        self.api_key = api_key or config.get_threatlabs_key()
        self.submission_results = {}

        if not self.api_key:
            logger.warning("No ThreatLabs API key provided - scanning will be skipped")

    def _log_redacted_error(self, message: str, error: Exception) -> None:
        """Log message and the error at ERROR, with the API key redacted.

        Used by except blocks instead of logger.exception(), because a traceback can't be redacted.
        """
        logger.error("%s: %s", message, key_check.describe_error(error, self.api_key))

    def unavailable_reason(self) -> Optional[str]:
        """Return why ThreatLabs scanning can't run (missing or malformed key), or None if it can."""
        return key_check.api_key_format_problem(self.api_key)

    def _authorized_request(self, url: str, data: Optional[bytes] = None,
                            method: Optional[str] = None) -> Request:
        """Build a request carrying the bearer token.

        This is the one place the key format is enforced for ThreatLabs requests: a missing
        or malformed key raises key_check.KeyFormatError, so http.client never gets a
        header value it would echo back in an error.
        """
        request = Request(url, data=data, method=method)
        request.add_header('Authorization', f'Bearer {key_check.require_usable_key(self.api_key)}')
        return request

    def _run_check(self) -> key_check.KeyCheckResult:
        """Request the current user's details from /users/me.

        Only a 2xx JSON object counts as valid, so a captive portal or proxy page is
        indeterminate. Redirects are not followed, so a 3xx is indeterminate too.
        """
        request = self._authorized_request(f"{self.BASE_URL}{self.USER_ME_ENDPOINT}")
        try:
            with _NO_REDIRECT_OPENER.open(request, timeout=15) as response:
                body = response.read(key_check.PROBE_MAX_BYTES)
        except HTTPError as e:
            e.close()
            return key_check.status_result(e.code)
        return key_check.KEY_VALID if key_check.parse_json_object(body) is not None else key_check.UNEXPECTED_BODY

    def test_connection(self) -> key_check.KeyCheckResult:
        """Test whether the configured API key is valid (see key_check.KeyCheckResult)."""
        try:
            return self._run_check()
        except Exception as e:
            return key_check.probe_error_result(e, self.api_key, "ThreatLabs")

    @staticmethod
    def _json_object(body: bytes, what: str) -> dict[str, Any]:
        """
        Parse a response body that must be a JSON object.

        Args:
            body: Raw response body
            what: Name of the request, used in the error message

        Returns:
            The parsed object

        Raises:
            ValueError: If the body is not UTF-8 JSON, or is JSON but not an object
        """
        parsed = json.loads(body.decode('utf-8'))
        if not isinstance(parsed, dict):
            raise ValueError(f"{what} response is not a JSON object ({type(parsed).__name__})")
        return parsed

    @classmethod
    def _is_retryable_status(cls, code: int) -> bool:
        """Return True if an HTTP status can succeed on retry (RETRYABLE_HTTP_STATUSES or 5xx)."""
        return code in cls.RETRYABLE_HTTP_STATUSES or code >= 500

    @staticmethod
    def _is_private_log_file(info: os.stat_result) -> bool:
        """Return True if info is a regular file owned by this process's user with no other hard links."""
        return stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1

    def _write_debug_log(self, text: str, mode: str = 'a') -> None:
        """
        Write text to DEBUG_LOG_PATH as UTF-8, logging a warning instead of raising if the file can't be written.

        The path is in world-writable /tmp, so it is opened without following symlinks and without
        blocking (a FIFO with no reader fails instead of hanging). A new file is created with mode 0600.
        Nothing is written, and a warning is logged, unless the opened file is a regular file owned by
        this process's user with no other hard links. After that check the file's mode is set to 0600
        (so a log left by an older version stops being world-readable) and, with mode 'w', it is
        truncated. Characters that can't be encoded are replaced, so writing never raises
        UnicodeEncodeError.

        Args:
            text: Text to write
            mode: 'a' to append or 'w' to start a new log
        """
        flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        if mode == 'a':
            flags |= os.O_APPEND
        try:
            fd = os.open(self.DEBUG_LOG_PATH, flags, 0o600)
            try:
                if self._is_private_log_file(os.fstat(fd)):
                    os.fchmod(fd, 0o600)
                    if mode == 'w':
                        os.ftruncate(fd, 0)
                    data = memoryview(text.encode('utf-8', errors='replace'))
                    while data:
                        data = data[os.write(fd, data):]
                else:
                    logger.warning("Not writing ThreatLabs debug log %s: not a private regular file",
                                   self.DEBUG_LOG_PATH)
            finally:
                os.close(fd)
        except OSError as e:
            logger.warning("Could not write ThreatLabs debug log %s: %s", self.DEBUG_LOG_PATH, e)

    def scan_binaries(self, binaries: list[dict[str, Any]], max_submissions: int = 100) -> dict[str, Any]:
        """
        Scan multiple binaries with ThreatLabs.

        When ThreatLabs is available, an empty list returns zeroed results without creating
        the debug log. A failure to create the debug log is logged as a warning and scanning continues.

        Args:
            binaries: List of binary info dicts from BinaryExtractor
            max_submissions: Maximum number of binaries to submit per batch (to avoid rate limits)

        Returns:
            Dict containing scan results
        """
        reason = self.unavailable_reason()
        if reason:
            logger.warning("ThreatLabs scanning skipped: %s", reason)
            return {
                'total_binaries': len(binaries),
                'submitted': 0,
                'skipped': 0,
                'results': [],
                'errors': [f'ThreatLabs scanning skipped: {reason}']
            }

        results = {
            'total_binaries': len(binaries),
            'submitted': 0,
            'skipped': 0,
            'results': [],
            'errors': []
        }

        if not binaries:
            return results

        # Initialize debug log file
        header = (
            "=== ThreatLabs Scan Debug Log ===\n"
            f"Scanning {len(binaries)} binaries in batches of {max_submissions}\n\n"
        )
        self._write_debug_log(header, mode='w')

        # Process all binaries in batches
        total_binaries = len(binaries)
        for batch_start in range(0, total_binaries, max_submissions):
            batch_end = min(batch_start + max_submissions, total_binaries)
            batch = binaries[batch_start:batch_end]
            batch_num = (batch_start // max_submissions) + 1
            total_batches = (total_binaries + max_submissions - 1) // max_submissions

            logger.info(f"Processing batch {batch_num}/{total_batches}: {len(batch)} binaries")
            self._scan_batch(batch, results)

        return results

    def _scan_batch(self, batch: list[dict[str, Any]], results: dict[str, Any]) -> None:
        """Scan one batch of binaries in parallel and record each outcome in results.

        Args:
            batch: Binary info dicts to scan
            results: The scan_binaries results dict to update
        """
        # Submit binaries in parallel using ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=5) as executor:
            # Submit all tasks for this batch
            future_to_binary = {executor.submit(self._scan_binary, binary): binary for binary in batch}

            # Process completed tasks as they finish
            for future in as_completed(future_to_binary):
                self._record_scan_outcome(future, future_to_binary[future], results)

    @staticmethod
    def _record_scan_outcome(
        future: Future[Optional[dict[str, Any]]], binary: dict[str, Any], results: dict[str, Any]
    ) -> None:
        """Add a finished scan's result, or its failure, to results.

        Args:
            future: Completed scan future
            binary: Binary info dict the future was scanning
            results: The scan_binaries results dict to update
        """
        try:
            result = future.result()
        except Exception as e:
            error_msg = f"Error scanning {binary['name']}: {e}"
            logger.error(error_msg)
            results['errors'].append(error_msg)
            return

        if result:
            results['results'].append(result)
            results['submitted'] += 1
        else:
            results['errors'].append(f"Failed to scan {binary['name']}")

    def _scan_binary(self, binary: dict[str, Any]) -> Optional[dict[str, Any]]:
        """
        Scan a single binary with ThreatLabs.

        Args:
            binary: Binary info dict

        Returns:
            Dict with scan result or None on failure
        """
        binary_path = binary['path']
        binary_name = binary['name']

        if not os.path.exists(binary_path):
            logger.error(f"Binary not found: {binary_path}")
            return None

        try:
            # Check file size (max 50MB)
            file_size_bytes = os.path.getsize(binary_path)
            file_size_mb = file_size_bytes / (1024 * 1024)

            if file_size_mb > self.MAX_FILE_SIZE_MB:
                logger.warning(f"Binary too large: {binary_name} ({file_size_mb:.2f} MB)")
                return {
                    'name': binary_name,
                    'path': binary['relative_path'],
                    'source_app': binary.get('source_app', 'Unknown'),
                    'app_bundle': binary.get('app_bundle'),
                    'status': 'too_large',
                    'threat_level': 'unknown',
                    'file_size_mb': f"{file_size_mb:.2f}",
                    'message': f'File exceeds {self.MAX_FILE_SIZE_MB}MB limit'
                }

            # Calculate SHA-256
            sha256 = self._get_sha256(binary_path)
            print(f"\n🔍 Checking binary: {binary_name}")
            print(f"   SHA-256: {sha256}")
            logger.info(f"Checking {binary_name} (SHA-256: {sha256})")

            # Check if hash already exists in ThreatLabs
            print("   Checking if hash exists in ThreatLabs...")
            existing_result = self._check_hash_exists(sha256)
            if existing_result:
                print("   ✅ Hash found in ThreatLabs - using cached analysis")
                logger.info(f"Hash found in ThreatLabs - using existing analysis for {binary_name}")
                # Extract submission_id from cached result
                # Hash lookup returns submission_ids as an array - use the first one if available
                cached_submission_id = None
                if existing_result.get('submission_ids') and len(existing_result['submission_ids']) > 0:
                    cached_submission_id = existing_result['submission_ids'][0]
                    print(f"   📝 Using submission_id: {cached_submission_id}")
                else:
                    print("   No submission_ids in response")
                    # Write response to debug for investigation
                    self._write_debug_log(
                        "\n=== Hash lookup with no submission_ids ===\n"
                        f"Binary: {binary_name}\n"
                        f"SHA-256: {sha256}\n"
                        f"{json.dumps(existing_result, indent=2)}"
                        "\n=== End ===\n\n"
                    )
                return self._parse_analysis_result(
                    existing_result, binary, sha256, cached_submission_id, is_hash_lookup=True
                )

            # Hash not found, submit binary
            print("   ℹ️  Hash not found - submitting binary for analysis...")
            logger.info(f"Hash not found - submitting {binary_name}")
            submission_id = self._submit_binary(binary_path, binary_name)

            if submission_id == "UNSUPPORTED_FORMAT":
                # ThreatLabs doesn't support this file type (usually frameworks/shared libraries)
                logger.info(f"File type not supported by ThreatLabs API: {binary_name}")
                return {
                    'name': binary_name,
                    'path': binary['relative_path'],
                    'source_app': binary.get('source_app', 'Unknown'),
                    'app_bundle': binary.get('app_bundle'),
                    'sha256': sha256,
                    'status': 'unsupported_format',
                    'threat_level': 'unsupported',
                    'file_type': binary.get('type', 'Unknown'),
                    'message': 'File type not supported by ThreatLabs API (likely a framework or shared library)'
                }

            if not submission_id:
                logger.error(f"Failed to submit {binary_name}")
                return {
                    'name': binary_name,
                    'path': binary['relative_path'],
                    'source_app': binary.get('source_app', 'Unknown'),
                    'app_bundle': binary.get('app_bundle'),
                    'sha256': sha256,
                    'status': 'submission_failed',
                    'threat_level': 'unknown',
                    'message': 'Failed to upload to ThreatLabs'
                }

            logger.info(f"Submitted {binary_name} - ID: {submission_id}")

            # Poll for results (with timeout)
            analysis_result = self._get_analysis_result(submission_id, max_wait=120)

            if not analysis_result:
                logger.warning(f"Analysis timed out for {binary_name}")
                return {
                    'name': binary_name,
                    'path': binary['relative_path'],
                    'source_app': binary.get('source_app', 'Unknown'),
                    'app_bundle': binary.get('app_bundle'),
                    'sha256': sha256,
                    'submission_id': submission_id,
                    'status': 'pending',
                    'threat_level': 'unknown',
                    'detections': []
                }

            # Parse analysis result
            return self._parse_analysis_result(analysis_result, binary, sha256, submission_id)

        except Exception as e:
            self._log_redacted_error(f"Error scanning {binary_name}", e)
            return None

    def _check_hash_exists(self, sha256: str) -> Optional[dict[str, Any]]:
        """
        Check if a hash already exists in ThreatLabs and retrieve results.

        Network errors, timeouts, truncated responses and retryable HTTP statuses (the set polling
        retries, except 404, which means the hash is unknown) are attempted up to HASH_LOOKUP_ATTEMPTS
        times in total, HASH_LOOKUP_RETRY_DELAY seconds apart. A failure that persists, or any other
        HTTP status, propagates, so the caller records the binary as failed rather than uploading it
        without a lookup.

        Args:
            sha256: SHA-256 hash of the file

        Returns:
            Analysis result dict if hash exists, None if ThreatLabs doesn't know the hash

        Raises:
            OSError: On a network, timeout or HTTP error other than 404, after printing a warning
            http.client.HTTPException: If the HTTP response is malformed or truncated, after printing a warning
            ValueError: If the response body is not a UTF-8 JSON object
            key_check.KeyFormatError: If the API key is missing or malformed
        """
        # Check if hash exists
        check_url = f"{self.BASE_URL}{self.HASH_EXISTS_ENDPOINT.format(hash_type='sha256', hash_value=sha256)}"
        try:
            result = self._lookup_hash_with_retries(check_url)
        except (OSError, HTTPException) as e:
            print(f"   ⚠️  Error checking hash: {e}")
            raise

        if result is None:
            # None means HTTP 404: ThreatLabs doesn't know this hash
            print("   ℹ️  Hash not in database (404)")
            logger.debug(f"Hash not found in ThreatLabs: {sha256[:16]}...")
            return None

        # Write to debug file
        self._write_debug_log(
            f"\n=== Hash lookup response for {sha256[:16]}... ===\n"
            f"{json.dumps(result, indent=2)}"
            "\n=== End hash lookup response ===\n\n"
        )

        # Check if hash exists - API returns "exists": true/false
        if result.get('exists') is True:
            logger.debug(f"Hash exists in ThreatLabs: {sha256[:16]}...")
            return result

        # Hash not found
        return None

    def _lookup_hash_with_retries(self, check_url: str) -> Optional[dict[str, Any]]:
        """
        Request a hash lookup, retrying transient failures (see _check_hash_exists).

        Args:
            check_url: Hash lookup URL

        Returns:
            Parsed lookup response, or None for HTTP 404 (hash unknown)
        """
        for _ in range(self.HASH_LOOKUP_ATTEMPTS - 1):
            try:
                return self._lookup_hash_once(check_url)
            except HTTPError as e:
                if not self._is_retryable_status(e.code):
                    raise
                logger.warning(f"HTTP {e.code} checking hash, retrying: {e}")
            except (OSError, HTTPException) as e:
                logger.warning(f"Error checking hash, retrying: {e}")
            time.sleep(self.HASH_LOOKUP_RETRY_DELAY)
        # Final attempt: any failure propagates
        return self._lookup_hash_once(check_url)

    def _lookup_hash_once(self, check_url: str) -> Optional[dict[str, Any]]:
        """
        Make one hash lookup request.

        Args:
            check_url: Hash lookup URL

        Returns:
            Parsed lookup response, or None for HTTP 404 (hash unknown)

        Raises:
            OSError: On a network, timeout or HTTP error other than 404 (an HTTPError is closed first)
            http.client.HTTPException: If the HTTP response is malformed or truncated
            ValueError: If the response body is not a UTF-8 JSON object
            key_check.KeyFormatError: If the API key is missing or malformed
        """
        check_request = self._authorized_request(check_url)
        try:
            with _API_OPENER.open(check_request, timeout=60) as response:
                return self._json_object(response.read(), "Hash lookup")
        except HTTPError as e:
            e.close()
            if e.code != 404:
                raise
            # 404 means the hash is unknown; _json_object never returns None, so None only ever means this
            return None

    def _submit_binary(self, binary_path: str, binary_name: str) -> Optional[str]:
        """
        Submit a binary to ThreatLabs.

        Args:
            binary_path: Path to binary file
            binary_name: Name of binary

        Returns:
            Submission ID string, or special codes:
            - None: Network/other errors
            - "UNSUPPORTED_FORMAT": HTTP 415 - ThreatLabs doesn't accept this file type
        """
        try:
            # Read binary file
            with open(binary_path, 'rb') as f:
                file_data = f.read()

            # Prepare multipart form data
            boundary = '----ThreatLabsBoundary' + str(int(time.time()))

            # Build multipart body
            body_parts = []

            # Add file field
            body_parts.append(f'--{boundary}'.encode())
            body_parts.append(f'Content-Disposition: form-data; name="file"; filename="{binary_name}"'.encode())
            body_parts.append(b'Content-Type: application/octet-stream')
            body_parts.append(b'')
            body_parts.append(file_data)

            # End boundary
            body_parts.append(f'--{boundary}--'.encode())
            body_parts.append(b'')

            body = b'\r\n'.join(body_parts)

            # Create request
            url = f"{self.BASE_URL}{self.UPLOAD_ENDPOINT}"
            request = self._authorized_request(url, data=body, method='POST')
            request.add_header('Content-Type', f'multipart/form-data; boundary={boundary}')
            request.add_header('Content-Length', str(len(body)))

            # Submit request (5 minute timeout for large files)
            with _API_OPENER.open(request, timeout=300) as response:
                response_data = self._json_object(response.read(), "Submission upload")

                # Extract submission ID from response
                submission_id = response_data.get('submission_id')
                if not isinstance(submission_id, str) or not submission_id:
                    logger.error(f"Submission upload returned no usable submission_id: {submission_id!r}")
                    submission_id = None
                return submission_id

        except HTTPError as e:
            if e.code == 415:
                # HTTP 415: Unsupported Media Type
                # ThreatLabs only accepts certain file types (executables, not shared libraries)
                logger.info(f"ThreatLabs doesn't support this file type: {binary_name} (HTTP 415)")
                return "UNSUPPORTED_FORMAT"
            else:
                self._log_redacted_error(f"HTTP error {e.code} submitting binary", e)
                return None
        except URLError as e:
            self._log_redacted_error("Network error submitting binary", e)
            return None
        except Exception as e:
            self._log_redacted_error("Error submitting binary", e)
            return None

    def _fetch_analysis_results(self, submission_id: str) -> dict[str, Any]:
        """
        Fetch full results for a completed submission and append them to the debug log.

        A failure to write the debug log is logged as a warning and the results are still returned.

        Args:
            submission_id: Submission ID from upload

        Returns:
            Analysis result dict

        Raises:
            OSError: On a network, timeout or HTTP error (URLError and HTTPError are subclasses)
            http.client.HTTPException: If the HTTP response is malformed or truncated
            ValueError: If the response body is not a UTF-8 JSON object
            key_check.KeyFormatError: If the API key is missing or malformed
        """
        results_url = f"{self.BASE_URL}{self.RESULTS_ENDPOINT.format(submission_id=submission_id)}"
        results_request = self._authorized_request(results_url)

        with _API_OPENER.open(results_request, timeout=60) as results_response:
            results_data = self._json_object(results_response.read(), "Submission results")

        # Write to debug file
        self._write_debug_log(
            f"\n=== Submission results for {submission_id} ===\n"
            f"{json.dumps(results_data, indent=2)}"
            "\n=== End submission results ===\n\n"
        )
        return results_data

    def _submission_status(self, status_result: dict[str, Any], submission_id: str) -> str:
        """
        Return the lower-cased status from a status response.

        Response format: {"submission_id": "...", "status": "queued|processing|completed", "updated_at": "..."}
        A status outside KNOWN_STATUSES is logged as a warning; polling carries on, so it ends in a
        timeout if the status never changes.

        Args:
            status_result: Parsed status response
            submission_id: Submission ID, used in messages

        Returns:
            The status, lower-cased

        Raises:
            SecurityScanError: If the status is missing or not a string
        """
        status = status_result.get('status')
        if not isinstance(status, str):
            raise SecurityScanError(f"Unexpected status {status!r} for ThreatLabs submission {submission_id}")
        status = status.lower()
        if status not in self.KNOWN_STATUSES:
            logger.warning(f"Unrecognised status {status!r} for submission {submission_id}, still polling")
        return status

    def _get_analysis_result(self, submission_id: str, max_wait: int = 120) -> Optional[dict[str, Any]]:
        """
        Poll for analysis results.

        Network errors, timeouts, truncated responses, RETRYABLE_HTTP_STATUSES and 5xx responses are
        logged and retried until max_wait elapses. Any other HTTP status, including a refused redirect,
        ends polling with SecurityScanError. A response body that is not a JSON object is not retried:
        it raises ValueError.

        Args:
            submission_id: Submission ID from upload
            max_wait: Maximum time to wait in seconds, checked before each attempt, so a request
                in progress or the poll wait after it can run past it

        Returns:
            Analysis result dict, or None if max_wait elapses first (the caller records it as pending)

        Raises:
            SecurityScanError: If the analysis failed, the status is missing or not a string, or a request
                returned a non-retryable HTTP status
            ValueError: If a response body is not a UTF-8 JSON object
            key_check.KeyFormatError: If the API key is missing or malformed
        """
        start_time = time.time()
        # Poll every 5 seconds
        poll_interval = 5

        while time.time() - start_time < max_wait:
            try:
                # First check status (lightweight endpoint)
                status_url = f"{self.BASE_URL}{self.STATUS_ENDPOINT.format(submission_id=submission_id)}"
                status_request = self._authorized_request(status_url)

                with _API_OPENER.open(status_request, timeout=60) as response:
                    status_result = self._json_object(response.read(), "Submission status")

                status = self._submission_status(status_result, submission_id)

                if status == self.COMPLETED_STATUS:
                    # Get full results
                    return self._fetch_analysis_results(submission_id)

                if status in self.FAILED_STATUSES:
                    raise SecurityScanError(f"ThreatLabs analysis failed for submission {submission_id}")

            except HTTPError as e:
                e.close()
                # Anything else, such as 401, 403 or a 3xx from a refused redirect, won't succeed on retry
                if not self._is_retryable_status(e.code):
                    raise SecurityScanError(f"HTTP {e.code} polling ThreatLabs submission {submission_id}") from e
                logger.warning(f"HTTP {e.code} polling results, retrying: {e}")
            except (OSError, HTTPException) as e:
                logger.warning(f"Network error polling results: {e}")

            # Still in progress, an unrecognised status, or a retryable error: wait and retry
            time.sleep(poll_interval)

        logger.warning(f"Analysis timeout for submission {submission_id}")
        return None

    @staticmethod
    def _parse_analysis_result(result: dict[str, Any], binary: dict[str, Any],
                               sha256: str, submission_id: str, is_hash_lookup: bool = False) -> dict[str, Any]:
        """
        Parse ThreatLabs analysis result into standardized format.

        Args:
            result: Raw API response from /results or /hashes endpoint
            binary: Original binary info dict
            sha256: File SHA-256 hash
            submission_id: Submission ID (if available)
            is_hash_lookup: True if result is from hash lookup, False if from submission

        Returns:
            Standardized result dict
        """
        threat_detected, threat_level, detection_method = ThreatLabsScanner._classify_result(result, is_hash_lookup)

        parsed = {
            'name': binary['name'],
            'path': binary['relative_path'],
            'source_app': binary.get('source_app', 'Unknown'),
            'app_bundle': binary.get('app_bundle'),
            'sha256': sha256,
            'submission_id': submission_id if submission_id else None,
            'status': 'completed',
            'threat_level': ThreatLabsScanner._status_level(threat_level, threat_detected),
            'threat_detected': threat_detected,
            'detection_method': detection_method,
            'detections': ThreatLabsScanner._collect_detections(result, threat_level, is_hash_lookup),
            'analysis_duration': result.get('analysis_duration'),
            'protect_version': result.get('protect_version'),
        }

        ThreatLabsScanner._add_result_details(parsed, result)

        # Add LLM analysis if available
        if result.get('llm_analysis'):
            parsed['llm_analysis'] = result['llm_analysis']

        return parsed

    @staticmethod
    def _classify_result(result: dict[str, Any], is_hash_lookup: bool) -> tuple[bool, str, str]:
        """Read the threat verdict from a hash lookup or submission result.

        Args:
            result: Raw API response
            is_hash_lookup: True if result is from hash lookup, False if from submission

        Returns:
            tuple: (threat_detected, raw threat_level, detection_method)
        """
        # Handle both hash lookup and submission result formats
        if is_hash_lookup:
            # Hash lookup response format
            threat_detected = result.get('blocked', False) or bool(result.get('threat_name'))
            # Determine threat level
            if result.get('blocked'):
                threat_level = 'malicious'
            elif result.get('yara_matches'):
                threat_level = 'suspicious'
            else:
                threat_level = 'clean'
            return threat_detected, threat_level, 'hash_lookup'

        # Submission result format
        return (
            result.get('threat_detected', False),
            result.get('threat_level', 'unknown'),
            result.get('detection_method', '')
        )

    @staticmethod
    def _status_level(threat_level: str, threat_detected: bool) -> str:
        """Map a raw threat_level to our clean/suspicious/malicious/unknown categories."""
        if threat_level == 'no_detections' or not threat_detected:
            return 'clean'
        if threat_level in ['low', 'medium']:
            return 'suspicious'
        if threat_level in ['high', 'critical']:
            return 'malicious'
        return 'unknown'

    @staticmethod
    def _add_result_details(parsed: dict[str, Any], result: dict[str, Any]) -> None:
        """Copy developer and threat info from the API result into parsed, echoing each one found."""
        # Add developer info if available (from hash lookup or submission)
        if result.get('developer_name'):
            parsed['developer_name'] = result['developer_name']
            print(f"   Found developer_name: {result['developer_name']}")
        if result.get('signing_id'):
            parsed['signing_id'] = result['signing_id']
            print(f"   Found signing_id: {result['signing_id']}")

        # Add threat info if available (from hash lookup)
        if result.get('threat_name'):
            parsed['threat_name'] = result['threat_name']
            print(f"   Found threat_name: {result['threat_name']}")
        if result.get('blocked') is not None:
            parsed['blocked'] = result['blocked']
            print(f"   Found blocked: {result['blocked']}")
        if result.get('blocking_reason'):
            parsed['blocking_reason'] = result['blocking_reason']
            print(f"   Found blocking_reason: {result['blocking_reason']}")

    @staticmethod
    def _collect_detections(result: dict[str, Any], threat_level: str, is_hash_lookup: bool) -> list[dict[str, Any]]:
        """Build the detections list from YARA matches (hash lookup) and analysis_results (submission).

        Args:
            result: Raw API response
            threat_level: Raw threat level, used as each detection's severity
            is_hash_lookup: True if result is from hash lookup, False if from submission

        Returns:
            list: Detection dicts, YARA matches first
        """
        detections = []

        # Parse yara_matches from hash lookup
        if is_hash_lookup and result.get('yara_matches'):
            for match in result['yara_matches']:
                detections.append({
                    'type': 'yara',
                    'severity': threat_level,
                    'description': f"YARA rule: {match.get('rule', 'unknown')}",
                    'indicator': match.get('rule', ''),
                    'metadata': match.get('metadata', {})
                })

        # Parse analysis_results for detections (from submission)
        analysis_results = result.get('analysis_results', {})
        if analysis_results and isinstance(analysis_results, dict):
            # Extract any detection details from analysis_results
            for key, value in analysis_results.items():
                if isinstance(value, list):
                    detections.extend(
                        {
                            'type': key,
                            'severity': threat_level,
                            'description': item.get('description', ''),
                            'indicator': item.get('indicator', '')
                        }
                        for item in value if isinstance(item, dict)
                    )

        return detections

    @staticmethod
    def _get_sha256(file_path: str) -> str:
        """
        Calculate SHA-256 hash of a file.

        Args:
            file_path: Path to file

        Returns:
            SHA-256 hash as hex string
        """
        sha256_hash = hashlib.sha256()

        with open(file_path, 'rb') as f:
            for byte_block in iter(lambda: f.read(4096), b''):
                sha256_hash.update(byte_block)

        return sha256_hash.hexdigest()

    @staticmethod
    def get_summary(scan_results: dict[str, Any]) -> dict[str, Any]:
        """
        Generate summary statistics from scan results.

        Args:
            scan_results: Results from scan_binaries()

        Returns:
            Summary dict with statistics
        """
        summary = {
            'total_binaries': scan_results.get('total_binaries', 0),
            'submitted': scan_results.get('submitted', 0),
            'skipped': scan_results.get('skipped', 0),
            'clean': 0,
            'suspicious': 0,
            'malicious': 0,
            'unknown': 0,
            'pending': 0,
            'too_large': 0,
            'unsupported': 0
        }

        for result in scan_results.get('results', []):
            status = result.get('status', '')
            threat_level = result.get('threat_level', 'unknown').lower()

            # Check for special statuses first
            if status == 'too_large':
                summary['too_large'] += 1
            elif status == 'unsupported_format' or threat_level == 'unsupported':
                summary['unsupported'] += 1
            elif threat_level in ['clean', 'safe', 'benign']:
                summary['clean'] += 1
            elif threat_level in ['suspicious', 'warning']:
                summary['suspicious'] += 1
            elif threat_level in ['malicious', 'danger', 'threat']:
                summary['malicious'] += 1
            elif threat_level == 'pending' or status == 'pending':
                # status 'pending' is a poll that timed out before a verdict
                summary['pending'] += 1
            else:
                summary['unknown'] += 1

        return summary
