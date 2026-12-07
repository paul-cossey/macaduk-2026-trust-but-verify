#!/usr/bin/env python3
# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
#
# Based on VirusTotalReporter by Nathaniel Strauss (MIT License)
# https://github.com/autopkg/nstrauss-recipes/tree/master/VirusTotalReporter
# See THIRD_PARTY_LICENSES for details.

"""
VirusTotal Integration for InstallAudit

Based on the VirusTotalReporter AutoPkg processor by Nathaniel Strauss.
Adapted for integration with the InstallAudit testing workflow.
"""

import hashlib
import json
import logging
import os
import ssl
import subprocess
import time
from http.client import HTTPResponse
from typing import Any, Optional
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPErrorProcessor, HTTPSHandler, Request, build_opener

from . import key_check
from ..core.config_manager import get_config

try:
    import certifi
except ImportError:
    certifi = None

logger = logging.getLogger(__name__)

_HTTPS = 'https'


def _curl_config_quote(value: str) -> str:
    """Quote value for one line of a curl --config file (backslash, quote and line breaks escaped)."""
    escaped = value.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n').replace('\r', '\\r')
    return f'"{escaped}"'


class NoExceptionHTTPErrorProcessor(HTTPErrorProcessor):
    """Custom HTTP error processor that doesn't raise exceptions for HTTP errors."""
    def http_response(self, request: Request, response: HTTPResponse) -> HTTPResponse:
        return response

    https_response = http_response


class VirusTotalAnalyzer:
    """
    VirusTotal integration for analyzing downloaded files for malware.

    Features:
    - Analyzes files by SHA-256 hash lookup
    - Submits new files for analysis (up to 650MB)
    - Files over 650MB require manual VirusTotal verification
    - Provides detailed reporting for integration into test reports
    """

    def __init__(self, api_key: Optional[str] = None, submit_new: bool = True,
                 timeout: int = 300) -> None:
        """
        Initialize VirusTotal analyzer.

        Args:
            api_key: VirusTotal API key (falls back to $VIRUSTOTAL_API_KEY, then the config file)
            submit_new: Whether to submit new files for analysis
            timeout: Timeout in seconds for new submissions
        """
        config = get_config()
        self.api_key = api_key or config.get_virustotal_key()
        self.submit_new = submit_new
        self.timeout = timeout
        self._curl_path: Optional[str] = None
        if self.submit_new:
            # Fail fast at construction if curl is missing; skipped for key-only checks
            # (submit_new=False), which never shell out
            self._find_curl()

    def _find_curl(self) -> str:
        """Find curl binary path."""
        if self._curl_path is not None:
            return self._curl_path
        for path in ['/usr/bin/curl', '/opt/homebrew/bin/curl', '/usr/local/bin/curl']:
            if os.path.exists(path) and os.access(path, os.X_OK):
                self._curl_path = path
                return path
        try:
            result = subprocess.run(['which', 'curl'], capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                path = result.stdout.strip()
                # which can succeed with empty output; don't cache that
                if path:
                    self._curl_path = path
                    return path
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError, FileNotFoundError):
            pass

        raise RuntimeError("Unable to locate curl binary")

    @staticmethod
    def _default_ssl_context() -> ssl.SSLContext:
        """Create SSL context with certifi if available."""
        if certifi:
            context = ssl.create_default_context(cafile=certifi.where())
        else:
            context = ssl.create_default_context()

        # Enforce TLS 1.2 or higher for security
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context

    def _virustotal_api_v3(self, endpoint: str, form_data: Optional[dict[str, str]] = None,
                           api_timeout: int = 30) -> tuple[dict[str, Any], int]:
        """Make API request to VirusTotal v3 API."""
        body, status = self._virustotal_api_v3_raw(endpoint, form_data, api_timeout)
        return self._load_api_json(body), status

    def _virustotal_api_v3_raw(self, endpoint: str, form_data: Optional[dict[str, str]] = None,
                               api_timeout: int = 30, *, max_bytes: Optional[int] = None,
                               log_errors: bool = True) -> tuple[bytes, int]:
        """Make API request to VirusTotal v3 API and return the unparsed body and status.

        Redirects are not followed: NoExceptionHTTPErrorProcessor returns 3xx responses
        as-is, so the x-apikey header never reaches another host.

        Args:
            endpoint: Path under /api/v3
            form_data: Optional form fields to POST
            api_timeout: Request timeout in seconds
            max_bytes: Maximum body bytes to read (None reads everything)
            log_errors: Set False when the caller handles failures itself (the key probe),
                so an expected, non-fatal failure doesn't produce an ERROR log line

        Raises:
            key_check.KeyFormatError: the API key is missing or malformed. This is the one
                place the key format is enforced for VirusTotal API requests, so http.client
                never gets a header value it would echo back in an error.
            Exception: any other request failure (e.g. URLError, timeouts) propagates,
                logged first with the key redacted when log_errors is set.
        """
        api_key = key_check.require_usable_key(self.api_key)
        url = f"https://www.virustotal.com/api/v3{endpoint}"
        data = urlencode(form_data).encode("utf-8") if form_data else None

        https_handler = HTTPSHandler(context=self._default_ssl_context())
        opener = build_opener(https_handler, NoExceptionHTTPErrorProcessor())
        request = Request(url, headers={"x-apikey": api_key}, data=data)

        try:
            with opener.open(request, timeout=api_timeout) as response:
                return response.read(max_bytes), response.status
        except Exception as err:
            if log_errors:
                self._log_redacted_error("VirusTotal API request failed", key_check.describe_error(err, self.api_key))
            raise

    def _log_redacted_error(self, message: str, detail: str) -> None:
        """Log message and detail at ERROR, with the API key redacted from detail.

        Used by except blocks instead of logger.exception(), because a traceback can't be redacted.
        detail is normally key_check.describe_error(err, self.api_key); the helper redacts it again
        so any other text passed in is covered too.
        """
        logger.error("%s: %s", message, key_check.redact_key(detail, self.api_key))

    @staticmethod
    def _load_api_json(data: bytes) -> dict[str, Any]:
        """Parse VirusTotal API JSON response."""
        valid_keys = ["data", "error"]
        try:
            json_data = json.loads(data)
            # Ensure we always return a dict
            if isinstance(json_data, dict):
                key = next((k for k in valid_keys if k in json_data), None)
                if key:
                    result = json_data[key]
                    # If the result is a string (error message), wrap it in a dict
                    if isinstance(result, str):
                        return {"message": result}
                    return result if isinstance(result, dict) else json_data
                else:
                    return json_data
            else:
                # If json_data is not a dict, wrap it
                return {"message": str(json_data)}
        except (KeyError, ValueError) as err:
            # ValueError covers json.JSONDecodeError and UnicodeDecodeError from non-UTF-8 bodies.
            # A traceback is safe here: this method only sees the response body, never the request
            # or URL that carry the API key.
            logger.exception("Couldn't parse VirusTotal API data")
            # Return error in dict format
            return {"message": f"JSON parse error: {err}", "data": data.decode('utf-8', errors='replace')}

    @staticmethod
    def _get_sha256(file_path: str) -> str:
        """Calculate SHA-256 hash of file."""
        # Defensive type checking
        if not isinstance(file_path, (str, bytes, os.PathLike)):
            raise TypeError(f"file_path must be str, bytes, or PathLike, not {type(file_path)}: {file_path}")

        hash_sha256 = hashlib.sha256()
        with open(file_path, "rb") as file:
            for chunk in iter(lambda: file.read(4096), b""):
                hash_sha256.update(chunk)
        return hash_sha256.hexdigest()

    @staticmethod
    def _safe_basename(file_path: object) -> str:
        """Safely extract basename from file_path, handling unexpected types."""
        try:
            if isinstance(file_path, (str, bytes, os.PathLike)):
                return os.path.basename(file_path)
            else:
                return str(file_path)
        except Exception:
            return "unknown_file"

    def _curl_new_file(self, input_path: str) -> dict[str, Any]:
        """Submit new file using curl with multipart form data."""
        logger.info("Getting upload URL from VirusTotal")

        # Get upload URL
        upload_url_data, _ = self._virustotal_api_v3("/files/upload_url")

        # Extract the actual URL from the response
        if isinstance(upload_url_data, dict):
            if "data" in upload_url_data:
                upload_url = upload_url_data["data"]
            elif "message" in upload_url_data:
                upload_url = upload_url_data["message"]
            else:
                upload_url = upload_url_data
        else:
            upload_url = upload_url_data

        # The upload request carries the API key, so it may only go to VirusTotal
        if not self._is_virustotal_url(upload_url):
            raise ValueError("Unexpected upload URL from VirusTotal API")

        # The key header and the file path go to curl on stdin as a --config file, not in
        # argv: the key stays out of the process list and the path can't add curl options.
        # The path is also double-quoted for --form, so ; and , in a filename aren't read
        # as --form metadata (;type=, ;filename=).
        form_path = str(input_path).replace('\\', '\\\\').replace('"', '\\"')
        key_header = f"x-apikey: {key_check.require_usable_key(self.api_key)}"
        form_field = f'file=@"{form_path}"'
        curl_config = f"header = {_curl_config_quote(key_header)}\nform = {_curl_config_quote(form_field)}\n"
        cmd = [
            self._find_curl(),
            "--fail",
            "--request", "POST",
            "--url", upload_url,
            "--header", "accept: application/json",
            "--header", "content-type: multipart/form-data",
            "--config", "-",
        ]

        logger.info("Uploading file to VirusTotal (this may take several minutes for large files)")
        try:
            result = subprocess.run(cmd, input=curl_config, capture_output=True, check=True, text=True, timeout=300)
            return self._load_api_json(result.stdout.encode())
        except subprocess.CalledProcessError as err:
            self._log_redacted_error("File upload failed", err.stderr)
            raise
        except subprocess.TimeoutExpired:
            logger.error("File upload timed out")
            raise

    def _submit_new(self, resource: str, identifier: str, analysis_type: str) -> dict[str, Any]:
        """Submit new file or URL for analysis and wait for completion."""
        logger.info(f"Submitting new {analysis_type} for analysis: {identifier}")

        try:
            if analysis_type == "file":
                submission = self._curl_new_file(resource)
            elif analysis_type == "url":
                submission, _ = self._virustotal_api_v3("/urls", {"url": resource})
            else:
                raise ValueError(f"Unknown analysis type: {analysis_type}")
        except Exception as err:
            self._log_redacted_error(f"Failed to submit {analysis_type}", key_check.describe_error(err, self.api_key))
            raise

        # Get analysis URL
        analysis_url = submission["links"]["self"]

        # Wait for analysis to complete
        timer = 0
        while timer < self.timeout:
            time.sleep(30)
            timer += 30
            logger.info(f"Waiting for {analysis_type} analysis to complete: {timer} seconds")

            try:
                analysis_status, status_code = self._virustotal_api_v3(
                    analysis_url.split("v3")[1]
                )

                if (status_code == 200
                        and analysis_status.get("attributes", {}).get("status") == "completed"):
                    logger.info("Analysis complete")
                    break
            except Exception as err:
                logger.warning(f"Error checking analysis status: {err}")
                continue
        else:
            raise TimeoutError(f"Analysis timed out after {self.timeout} seconds")

        # Get final report
        endpoint = f"/{analysis_type}s/{identifier}"
        report, _ = self._virustotal_api_v3(endpoint)
        return report

    @staticmethod
    def _probe_result(body: bytes, status_code: int) -> key_check.KeyCheckResult:
        """Map a /users/{api_key} response to a KeyCheckResult.

        A 200 only counts as valid when the body is a JSON object with a "data" object,
        so a captive portal or proxy page answering 200 is not mistaken for success.
        NoExceptionHTTPErrorProcessor means HTTP errors arrive here as status codes.
        """
        if status_code != 200:
            return key_check.status_result(status_code)
        parsed = key_check.parse_json_object(body)
        has_data = parsed is not None and isinstance(parsed.get("data"), dict)
        return key_check.KEY_VALID if has_data else key_check.UNEXPECTED_BODY

    def test_connection(self) -> key_check.KeyCheckResult:
        """Test whether the configured API key is valid (see key_check.KeyCheckResult)."""
        # VT documents GET /users/{id} with "User ID or API key" as the id, and we use that documented
        # form. The key is therefore in the URL path as well as the header; error text is redacted.
        try:
            endpoint = f"/users/{quote(key_check.require_usable_key(self.api_key), safe='')}"
            body, status_code = self._virustotal_api_v3_raw(
                endpoint, api_timeout=15, max_bytes=key_check.PROBE_MAX_BYTES, log_errors=False
            )
        except Exception as e:
            return key_check.probe_error_result(e, self.api_key, "VirusTotal")
        return self._probe_result(body, status_code)

    def analyze_file(self, file_path: str) -> dict[str, Any]:
        """
        Analyze a file for malware using VirusTotal.

        Args:
            file_path: Path to the file to analyze

        Returns:
            Dict containing analysis results and metadata
        """
        # Basic validation
        logger.info(f"analyze_file called with file_path: {file_path} (type: {type(file_path)})")

        invalid_path = self._invalid_file_path_result(file_path)
        if invalid_path:
            return invalid_path

        # Get file information
        try:
            file_size_mb = round(os.path.getsize(file_path) / (1024 * 1024.0), 2)
            file_sha256 = self._get_sha256(file_path)
            logger.info(f"File size: {file_size_mb} MB, SHA-256: {file_sha256}")
        except Exception as e:
            self._log_redacted_error("Error getting file information", key_check.describe_error(e, self.api_key))
            return {
                "error": f"Error getting file information: {key_check.redact_key(str(e), self.api_key)}",
                "status": "error"
            }

        logger.info(f"Analyzing file: {self._safe_basename(file_path)} ({file_size_mb} MB)")
        logger.info(f"SHA-256: {file_sha256}")

        try:
            return self._lookup_or_submit_file(file_path, file_size_mb, file_sha256)
        except Exception as err:
            self._log_redacted_error("VirusTotal analysis failed", key_check.describe_error(err, self.api_key))
            return self._analysis_failure_result(err, file_path, file_size_mb, file_sha256)

    @staticmethod
    def _invalid_file_path_result(file_path: object) -> Optional[dict[str, Any]]:
        """Return an error result if file_path is not an existing path, else None."""
        # Check if file_path is actually a string
        if not isinstance(file_path, (str, bytes, os.PathLike)):
            logger.error(f"file_path is not a valid path type: {type(file_path)} - {file_path}")
            return {
                "error": f"Invalid file_path type: {type(file_path)} - expected str, bytes, or PathLike",
                "status": "error"
            }

        if not os.path.exists(file_path):
            return {
                "error": f"File not found: {file_path}",
                "status": "error"
            }

        return None

    def _lookup_or_submit_file(self, file_path: str, file_size_mb: float, file_sha256: str) -> dict[str, Any]:
        """Look the file up in VirusTotal by hash and submit it for analysis if it is unknown.

        Args:
            file_path: Path to the file
            file_size_mb: File size in MB
            file_sha256: File SHA-256 hash

        Returns:
            Dict containing analysis results and metadata
        """
        # Try to get existing report
        logger.info("Checking VirusTotal database for existing analysis")
        report, status_code = self._virustotal_api_v3(f"/files/{file_sha256}")

        if status_code == 200:
            logger.info("Found existing analysis in VirusTotal database")
            return self._process_report(report, file_path, file_size_mb)
        if status_code == 404:
            return self._submit_unknown_file(file_path, file_size_mb, file_sha256)

        # Other error
        return {
            "status": "api_error",
            "message": f"VirusTotal API error: {status_code}",
            "file_name": self._safe_basename(file_path),
            "file_size_mb": file_size_mb,
            "sha256": file_sha256
        }

    def _submit_unknown_file(self, file_path: str, file_size_mb: float, file_sha256: str) -> dict[str, Any]:
        """Submit a file VirusTotal has not seen, unless submission is disabled or the file is too large.

        Args:
            file_path: Path to the file
            file_size_mb: File size in MB
            file_sha256: File SHA-256 hash

        Returns:
            Dict containing analysis results and metadata
        """
        if not self.submit_new:
            return {
                "status": "not_found",
                "message": "File not found in VirusTotal database and submission disabled",
                "file_name": self._safe_basename(file_path),
                "file_size_mb": file_size_mb,
                "sha256": file_sha256,
                "requires_manual_check": True
            }

        # Check file size limit for direct submission
        if file_size_mb > 650:
            logger.warning(f"File size ({file_size_mb} MB) exceeds 650 MB limit")

            return {
                "status": "too_large",
                "message": f"File too large ({file_size_mb} MB) for VirusTotal submission (max 650 MB)",
                "file_name": self._safe_basename(file_path),
                "file_size_mb": file_size_mb,
                "sha256": file_sha256,
                "requires_manual_check": True
            }

        # Submit new file
        logger.info("Submitting new file for analysis (this may take several minutes)")
        report = self._submit_new(file_path, file_sha256, "file")
        return self._process_report(report, file_path, file_size_mb)

    def _analysis_failure_result(self, err: Exception, file_path: str, file_size_mb: float,
                                 file_sha256: str) -> dict[str, Any]:
        """Build the error result for an exception raised while looking up or submitting a file."""
        return {
            "status": "error",
            "message": key_check.redact_key(str(err), self.api_key),
            "file_name": self._safe_basename(file_path),
            "file_size_mb": file_size_mb,
            "sha256": file_sha256
        }

    @staticmethod
    def _is_virustotal_url(url: object) -> bool:
        """Return True if url is an https URL on virustotal.com or one of its subdomains."""
        if not isinstance(url, str):
            return False
        parts = urlsplit(url)
        host = parts.hostname or ''
        return parts.scheme == _HTTPS and (host == 'virustotal.com' or host.endswith('.virustotal.com'))

    @staticmethod
    def _ensure_url_scheme(url: str) -> str:
        """Return url unchanged if its scheme is http or https, otherwise with a scheme prepended.

        A bare host:port (one colon, as LuLu reports connections) gets http, anything else https.
        The scheme only forms the URL looked up on VirusTotal; nothing is fetched from url.
        """
        if urlsplit(url).scheme in ('http', _HTTPS):
            return url
        scheme = 'http' if url.count(':') == 1 else _HTTPS
        return f"{scheme}://{url}"

    def analyze_url(self, url: str) -> dict[str, Any]:
        """
        Analyze a URL for malware using VirusTotal.

        Args:
            url: URL to analyze

        Returns:
            Dict containing analysis results and metadata
        """
        logger.info(f"Analyzing URL: {url}")

        if not url or not isinstance(url, str):
            return {
                "error": "Invalid URL provided",
                "status": "error"
            }

        try:
            import base64

            url = self._ensure_url_scheme(url)

            # Create URL identifier for VirusTotal (base64 encoded URL without padding)
            url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip('=')

            logger.info(f"Checking existing analysis for URL: {url}")

            # First, check if URL already exists in VirusTotal database
            try:
                report, status_code = self._virustotal_api_v3(f"/urls/{url_id}")
            except key_check.KeyFormatError:
                # A missing/malformed key isn't "URL not found" — let the outer handler report it
                raise
            except Exception as e:
                logger.debug(f"Error checking existing URL analysis: {e}")
                status_code = 404

            # If URL found, process existing report
            if status_code == 200:
                logger.info("Found existing URL analysis in VirusTotal database")
                return self._process_url_report(report, url)

            # URL not found in database
            if status_code == 404:
                if not self.submit_new:
                    return {
                        "status": "not_found",
                        "message": "URL not found in VirusTotal database and submission disabled",
                        "url": url,
                        "requires_manual_check": True
                    }

                logger.info(f"URL not found in database, submitting for analysis: {url}")
                try:
                    report = self._submit_new(url, url_id, "url")
                    return self._process_url_report(report, url)
                except Exception as e:
                    self._log_redacted_error(
                        "Failed to submit URL for analysis", key_check.describe_error(e, self.api_key))
                    return {
                        "status": "submission_failed",
                        "message": f"Failed to submit URL for analysis: {key_check.redact_key(str(e), self.api_key)}",
                        "url": url,
                        "requires_manual_check": True
                    }

            # Other status code
            return {
                "status": "api_error",
                "message": f"VirusTotal API returned status code: {status_code}",
                "url": url,
                "requires_manual_check": True
            }

        except Exception as err:
            self._log_redacted_error(f"Error analyzing URL {url}", key_check.describe_error(err, self.api_key))
            return {
                "status": "error",
                "message": key_check.redact_key(str(err), self.api_key),
                "url": url
            }

    @staticmethod
    def _process_url_report(report: dict[str, Any], url: str) -> dict[str, Any]:
        """Process VirusTotal URL report into standardized format."""
        attributes = report.get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        harmless = stats.get("harmless", 0)
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)

        total_detected = malicious + suspicious
        total_scanned = harmless + malicious + suspicious + undetected

        # Determine status
        if malicious > 0:
            status = "malicious"
        elif suspicious > 0:
            status = "suspicious"
        elif total_detected == 0:
            status = "clean"
        else:
            status = "unknown"

        return {
            "status": status,
            "url": url,
            "analysis_type": "url",
            "scan_results": {
                "harmless": harmless,
                "malicious": malicious,
                "suspicious": suspicious,
                "undetected": undetected,
                "total_detected": total_detected,
                "total_scanned": total_scanned,
                "detection_ratio": f"{total_detected}/{total_scanned}"
            },
            "permalink": f"https://www.virustotal.com/gui/url/{report.get('id')}",
            "scan_date": attributes.get("last_analysis_date"),
            "first_submission_date": attributes.get("first_submission_date"),
            # VirusTotal may follow redirects
            "final_url": attributes.get("url", url),
            "title": attributes.get("title", ""),
            "categories": attributes.get("categories", {})
        }

    def _process_report(self, report: dict[str, Any], file_path: str, file_size_mb: float,
                        analysis_type: str = "file") -> dict[str, Any]:
        """Process VirusTotal report into standardized format."""
        attributes = report.get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        harmless = stats.get("harmless", 0)
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)

        total_detected = malicious + suspicious
        total_scanned = harmless + malicious + suspicious + undetected

        # Determine status
        if malicious > 0:
            status = "malicious"
        elif suspicious > 0:
            status = "suspicious"
        elif total_detected == 0:
            status = "clean"
        else:
            status = "unknown"

        return {
            "status": status,
            "file_name": self._safe_basename(file_path),
            "file_size_mb": file_size_mb,
            "analysis_type": analysis_type,
            "scan_results": {
                "harmless": harmless,
                "malicious": malicious,
                "suspicious": suspicious,
                "undetected": undetected,
                "total_detected": total_detected,
                "total_scanned": total_scanned,
                "detection_ratio": f"{total_detected}/{total_scanned}"
            },
            "permalink": f"https://www.virustotal.com/gui/{analysis_type}/{report.get('id')}",
            "sha256": report.get("id") if analysis_type == "file" else None,
            "scan_date": attributes.get("last_analysis_date"),
            "first_submission_date": attributes.get("first_submission_date"),
        }
