# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Munki installer module for managing software installation and uninstallation.
"""

import subprocess
from subprocess import STDOUT
import sys
import select
import time
import os
from datetime import datetime
import logging
from typing import TYPE_CHECKING, Any, NoReturn, Optional
from ..core.config_manager import get_config
from ..core.exceptions import (
    CatalogError,
    InstallationError,
    UninstallationError,
    ManifestError,
    SystemCheckError
)
from ..security.install_media_analyzer import InstallMediaAnalyzer
from ..security.taskexplorer_scanner import TaskExplorerScanner
from ..system.uninstall_verifier import UninstallVerifier, review_with_ai
from .installation_validator import InstallationValidator, NO_PROFILES_SUMMARY

if TYPE_CHECKING:
    from ..security.virustotal_analyzer import VirusTotalAnalyzer
    from ..security.threatlabs_scanner import ThreatLabsScanner
    from ..utils.binary_extractor import BinaryExtractor

# Set up logging
logger = logging.getLogger(__name__)

# Constants
MUNKI_MSU_PATH = "/usr/local/munki/managedsoftwareupdate"
MANAGED_INSTALLS_DIR = "/Library/Managed Installs"
MUNKI_CACHE_DIR = os.path.join(MANAGED_INSTALLS_DIR, "Cache")
ALREADY_INSTALLED_MSG = "is already installed"
DOWNLOAD_FAILED_MSG = "download failed"
CONNECTION_ERROR_MSG = "connection error"
DOWNLOAD_ERROR_MSG = "download error"
WILL_BE_INSTALLED_MSG = "will be installed"
WILL_BE_UPGRADED_MSG = "will be upgraded"
PREFLIGHT_ABORT_MSG = "aborted by preflight script"
PREFLIGHT_FAILED_MSG = "preflight failed"


class MunkiInstaller:
    """Handles software installation and uninstallation via Munki."""

    def __init__(self) -> None:
        """Initialize MunkiInstaller."""
        # Store current item for EA generation
        self.current_catalog_item = None
        # set up before install (see install_and_test), used again when uninstalling
        self.uninstall_verifier: Optional[UninstallVerifier] = None

        # Initialize report_data if not already present (for standalone usage)
        # In CompositeTester, AutoUpdateTester.__init__() will have already set this
        if not hasattr(self, 'report_data') or self.report_data is None:
            self.report_data = {
                "test_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "system_info": {},
                "test_results": [],
                "security_events": [],
                "install_details": [],
                "uninstall_results": [],
                "loop_install_test": {},
                "loop_uninstall_test": {}
            }

    @staticmethod
    def _is_preflight_abort(output_lines: list[str]) -> bool:
        """Check if managedsoftwareupdate was aborted by a preflight script.

        Args:
            output_lines: List of output lines from the process

        Returns:
            bool: True if the output indicates a preflight abort
        """
        preflight_patterns = [PREFLIGHT_ABORT_MSG, PREFLIGHT_FAILED_MSG]
        return any(
            any(pattern in str(line).lower() for pattern in preflight_patterns)
            for line in output_lines
        )

    @staticmethod
    def _log_preflight_abort(context: str) -> None:
        """Log a preflight abort warning for the given context.

        Args:
            context: Description of what was being attempted (e.g., 'catalog update')
        """
        print("   Munki preflight abort detected, continuing...")
        logger.info(f"Preflight abort detected during {context}, continuing")

    def _run_managedsoftwareupdate(
        self, args: Optional[list[str]] = None, action_type: str = ""
    ) -> tuple["subprocess.Popen[str]", list[str]]:
        """Run managedsoftwareupdate and capture output.

        Args:
            args: Additional arguments for managedsoftwareupdate (e.g., ["--installonly"])
            action_type: Type of action for output handling

        Returns:
            tuple: (process, output_lines) - the completed process and captured output
        """
        cmd = [MUNKI_MSU_PATH] + (args or [])

        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=STDOUT,
            text=True,
            bufsize=1,
            universal_newlines=True
        )
        output_lines = self._handle_process_output(process, action_type)

        return process, output_lines

    def _update_catalog(self) -> bool:
        """Run managedsoftwareupdate to update the catalog"""
        try:
            print("\nUpdating Munki catalog...")

            # managedsoftwareupdate exits early when managed_installs is empty,
            # which prevents the catalog from being pulled. Add a placeholder
            # item so the run proceeds, then remove it immediately after.
            fake_title = "_InstallAuditCatalogPull"
            self._update_manifest(fake_title, "install")

            try:
                update_process, output_lines = self._run_managedsoftwareupdate(
                    action_type="update"
                )
            finally:
                self._cleanup_manifest_item(fake_title)

            if update_process.returncode != 0:
                if self._is_preflight_abort(output_lines):
                    self._log_preflight_abort("catalog update")
                    return True
                error_msg = "\n".join(
                    line for line in output_lines if "error" in str(line).lower()
                )
                raise CatalogError(f"Catalog update failed: {error_msg}")

            print("✅ Catalog update completed successfully")
            return True

        except Exception as e:
            logger.exception("Error updating catalog")
            print(f"❌ Error updating catalog: {e}")
            return False

    @staticmethod
    def _get_recent_munki_log_lines(max_lines: int = 50) -> list[str]:
        """
        Read the most recent lines from ManagedInstalls.log.

        Args:
            max_lines: Maximum number of lines to read from end of log

        Returns:
            list: Recent log lines
        """
        log_path = "/Library/Managed Installs/Logs/ManagedInstalls.log"
        try:
            if os.path.exists(log_path):
                result = subprocess.run(
                    ["tail", f"-n{max_lines}", log_path],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                if result.returncode == 0:
                    return result.stdout.strip().split('\n')
        except Exception as e:
            logger.debug(f"Could not read Munki log: {e}")
        return []

    @staticmethod
    def _extract_installed_item_name(line: str) -> str:
        """Extract the item name from an "already installed" line, or "" if none."""
        # Parse lines like "GoogleChrome version 145.0.7632.46 (or newer) is already installed."
        # Try to extract item name before "version"
        item_name = line.split("version")[0].strip()
        # Remove date/time prefix if present (e.g., "Feb 16 2026 14:23:56 +0000")
        return ' '.join([
            word for word in item_name.split()
            if not any(c.isdigit() for c in word) or len(word) > 10
        ])

    @staticmethod
    def _raise_already_installed(already_installed: list[str]) -> NoReturn:
        """Raise InstallationError describing the already installed items."""
        installed_items = []
        for line in already_installed:
            if ALREADY_INSTALLED_MSG in line.lower():
                item_name = MunkiInstaller._extract_installed_item_name(line)
                if item_name:
                    installed_items.append(item_name)

        if installed_items:
            # Remove duplicates
            items_str = ", ".join(set(installed_items))
            raise InstallationError(f"Software already installed: {items_str}")
        raise InstallationError("Software is already installed - no updates available")

    @staticmethod
    def _has_download_errors(check_output: list[str]) -> bool:
        """Check whether the output contains download or network error messages."""
        return any(
            any(error in str(line).lower() for error in [
                DOWNLOAD_ERROR_MSG, DOWNLOAD_FAILED_MSG, "network connection",
                CONNECTION_ERROR_MSG, "timeout", "interrupted"
            ]) for line in check_output
        )

    @staticmethod
    def _has_no_match_errors(lines: list[str]) -> bool:
        """Check whether the lines report no matching items in the catalog."""
        return any(
            any(msg in line.lower() for msg in [
                "no items in managed_installs",
                "nothing to install",
                "no matching items"
            ])
            for line in lines
        )

    def _raise_download_failure(self, check_output: list[str]) -> NoReturn:
        """Raise InstallationError with the most specific reason installation isn't proceeding."""
        # First, check the Munki log for more details
        log_lines = self._get_recent_munki_log_lines()

        # Check if already installed (check both stdout and log)
        already_installed = [
            line for line in check_output
            if ALREADY_INSTALLED_MSG in str(line).lower()
        ]

        if not already_installed and log_lines:
            already_installed = [
                line for line in log_lines
                if ALREADY_INSTALLED_MSG in line.lower()
            ]

        if already_installed:
            self._raise_already_installed(already_installed)

        if self._has_download_errors(check_output):
            raise InstallationError("Download failed - check network connection and try again")

        if self._has_no_match_errors(check_output + log_lines):
            raise InstallationError(
                "No matching items found in catalog - check item name and catalog configuration"
            )

        # Generic error with suggestion to check logs
        raise InstallationError(
            "No items available for installation - "
            "check /Library/Managed Installs/Logs/ManagedInstalls.log for details"
        )

    def _download_packages(self) -> list[str]:
        """
        Download packages using managedsoftwareupdate.

        Returns:
            list: Combined output from the download process

        Raises:
            InstallationError: If download fails
        """
        print("\n\nChecking for pending installs and downloading")
        print("=" * 60)

        check_process, check_output = self._run_managedsoftwareupdate(
            action_type="check"
        )

        if check_process.returncode != 0:
            if self._is_preflight_abort(check_output):
                self._log_preflight_abort("download check")
                return check_output
            error_msg = "\n".join(
                line for line in check_output if "error" in str(line).lower()
            )
            logger.warning(f"managedsoftwareupdate check returned non-zero exit code: {check_process.returncode}")
            logger.warning(f"Error output: {error_msg}")

        # Check if download was successful and items are ready for installation
        download_successful = any(
            WILL_BE_INSTALLED_MSG in str(line).lower()
            or "run managedsoftwareupdate --installonly" in str(line).lower()
            for line in check_output
        )

        if not download_successful:
            self._raise_download_failure(check_output)

        print("   ✅ Download completed successfully")

        # Add a small delay to ensure download processes are complete
        import time
        time.sleep(2)

        return check_output

    def _analyze_package_dependencies(self) -> None:
        """Analyze packages for deprecated dependencies."""
        print("\nAnalyzing packages for deprecated dependencies...")
        try:
            from ..utils.package_analyzer import PackageAnalyzer
            package_analyzer = PackageAnalyzer()
            analysis_results = package_analyzer.analyze_packages_in_cache()

            if analysis_results and "error" not in analysis_results:
                self.report_data["package_analysis"] = analysis_results

                # Display summary
                packages_found = analysis_results.get("packages_found", 0)
                total_issues = analysis_results.get("total_issues", 0)
                critical_issues = analysis_results.get("critical_issues", 0)

                if total_issues > 0:
                    print(f"   ⚠️  Found {total_issues} deprecated dependency issue(s) in {packages_found} package(s)")
                    if critical_issues > 0:
                        print(f"   🚨 Found {critical_issues} critical issue(s) (Python 2 usage)")
                else:
                    print(f"   ✅ No deprecated dependencies found in {packages_found} package(s)")
            else:
                print("   ℹ️  Package analysis skipped or failed")
                if analysis_results and "error" in analysis_results:
                    print(f"   Error: {analysis_results['error']}")

        except Exception as e:
            print(f"   ⚠️  Package analysis failed: {e}")
            logger.warning(f"Package analysis failed: {e}")

    @staticmethod
    def _display_vt_result(result: dict[str, Any], item: str) -> None:
        """Display VirusTotal analysis result for a single file.

        Args:
            result: Analysis result dictionary
            item: Filename being analyzed
        """
        status = result.get("status", "unknown")

        if status == "clean":
            print(f"   ✅ {item}: Clean (0 detections)")
        elif status == "malicious":
            detections = result.get("scan_results", {}).get("detection_ratio", "unknown")
            print(f"   🚨 {item}: MALICIOUS ({detections} detections)")
        elif status == "suspicious":
            detections = result.get("scan_results", {}).get("detection_ratio", "unknown")
            print(f"   ⚠️  {item}: Suspicious ({detections} detections)")
        elif status == "too_large":
            size_mb = result.get("file_size_mb", "unknown")
            print(f"   📏 {item}: Too large for analysis ({size_mb} MB) - manual check required")
        elif status == "not_found":
            print(f"   ❓ {item}: Not found in VirusTotal database")
        elif status == "error":
            print(f"   ❌ {item}: Analysis failed - {result.get('message', 'unknown error')}")

    @staticmethod
    def _analyze_single_file_vt(
        vt_analyzer: "VirusTotalAnalyzer", item_path: str, item: str
    ) -> tuple[Optional[dict[str, Any]], bool]:
        """Analyze a single file with VirusTotal.

        Args:
            vt_analyzer: VirusTotalAnalyzer instance
            item_path: Full path to file
            item: Filename

        Returns:
            tuple: (result dict, should_continue bool)
        """
        print(f"   🔍 Analyzing {item} for malware...")
        try:
            result = vt_analyzer.analyze_file(item_path)
            return result, True
        except Exception as e:
            error_str = str(e)
            logger.exception(f"VirusTotal analysis error for {item}")

            # Check if it's a network connectivity issue
            if any(err in error_str for err in [
                "nodename nor servname provided",
                "Name or service not known",
                "[Errno 8]"
            ]):
                print("   ⚠️  Cannot reach VirusTotal API - network or DNS issue")
                print("   💡 Skipping VirusTotal analysis (continue without malware scan)")
                # Signal to stop processing
                return None, False

            return {
                "status": "error",
                "error": str(e),
                "file_name": item
            }, True

    @staticmethod
    def _calculate_vt_summary(vt_results: list[dict[str, Any]]) -> dict[str, Any]:
        """Calculate VirusTotal analysis summary statistics.

        Args:
            vt_results: List of analysis results

        Returns:
            dict: Summary statistics
        """
        return {
            "total_files": len(vt_results),
            "results": vt_results,
            "clean_files": len([r for r in vt_results if r.get("status") == "clean"]),
            "malicious_files": len([r for r in vt_results if r.get("status") == "malicious"]),
            "suspicious_files": len([r for r in vt_results if r.get("status") == "suspicious"]),
            "error_files": len([r for r in vt_results if r.get("status") == "error"]),
            "manual_check_required": len([r for r in vt_results if r.get("requires_manual_check")])
        }

    @staticmethod
    def _print_vt_summary(vt_results: list[dict[str, Any]]) -> None:
        """Print VirusTotal analysis summary.

        Args:
            vt_results: List of analysis results
        """
        total_files = len(vt_results)
        malicious_count = len([r for r in vt_results if r.get("status") == "malicious"])
        suspicious_count = len([r for r in vt_results if r.get("status") == "suspicious"])

        if malicious_count > 0:
            print(f"   🚨 MALWARE DETECTED: {malicious_count} malicious file(s) found!")
        elif suspicious_count > 0:
            print(f"   ⚠️  Suspicious content detected: {suspicious_count} file(s)")
        else:
            print(f"   ✅ All {total_files} file(s) passed malware analysis")

    @staticmethod
    def _is_scannable_cache_file(item_path: str, item: str) -> bool:
        """Check whether a cache entry is a PKG or DMG file."""
        return os.path.isfile(item_path) and item.lower().endswith(('.pkg', '.dmg'))

    def _scan_cache_with_virustotal(self, vt_analyzer: "VirusTotalAnalyzer") -> list[dict[str, Any]]:
        """Analyze PKG and DMG files in the Munki cache, stopping on a network error."""
        cache_dir = MUNKI_CACHE_DIR
        vt_results: list[dict[str, Any]] = []

        if not os.path.exists(cache_dir):
            return vt_results

        for item in os.listdir(cache_dir):
            item_path = os.path.join(cache_dir, item)
            if not self._is_scannable_cache_file(item_path, item):
                continue

            result, should_continue = self._analyze_single_file_vt(vt_analyzer, item_path, item)

            if result is None:
                # Network error, stop processing
                break

            vt_results.append(result)
            self._display_vt_result(result, item)

            if not should_continue:
                break

        return vt_results

    def _analyze_virustotal(self) -> None:
        """Analyze packages for malware with VirusTotal."""
        print("\nAnalyzing packages for malware with VirusTotal...")
        try:
            from ..security.virustotal_analyzer import VirusTotalAnalyzer

            vt_analyzer = VirusTotalAnalyzer(
                submit_new=True,
                # 5 minutes
                timeout=300
            )

            # Find PKG files in the Munki cache
            vt_results = self._scan_cache_with_virustotal(vt_analyzer)

            # Store results for reporting
            if vt_results:
                self.report_data["virustotal_analysis"] = self._calculate_vt_summary(vt_results)
                self._print_vt_summary(vt_results)

        except Exception as e:
            print(f"   ⚠️  VirusTotal analysis failed: {e}")
            logger.warning(f"VirusTotal analysis failed: {e}")

    @staticmethod
    def _extract_cached_binaries(extractor: "BinaryExtractor") -> list[dict[str, Any]]:
        """Extract Mach-O binaries from every .pkg and .dmg in the Munki cache.

        Prints a progress line and binary count for each package.

        Args:
            extractor: BinaryExtractor used to unpack each package

        Returns:
            list: Binary info dicts from all cached packages
        """
        all_binaries: list[dict[str, Any]] = []
        cache_dir = MUNKI_CACHE_DIR
        if not os.path.exists(cache_dir):
            return all_binaries

        for item in os.listdir(cache_dir):
            item_path = os.path.join(cache_dir, item)
            if not (os.path.isfile(item_path) and item.lower().endswith(('.pkg', '.dmg'))):
                continue
            print(f"   📦 Extracting binaries from {item}...")
            binaries = extractor.extract_binaries(item_path)
            all_binaries.extend(binaries)
            print(f"      Found {len(binaries)} Mach-O binary(ies)")
            # Log detail about what was found
            if binaries and logger.isEnabledFor(logging.DEBUG):
                for b in binaries:
                    logger.debug(
                        f"      - {b['name']} ({b.get('type', 'unknown type')}) "
                        f"in {b.get('relative_path', 'unknown path')}"
                    )
        return all_binaries

    @staticmethod
    def _select_scannable_binaries(all_binaries: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
        """Keep only Mach-O binaries whose otool filetype is EXECUTE.

        DYLIB, BUNDLE and other non-executable filetypes are excluded because ThreatLabs
        can't analyze them (it returns HTTP 415). Logs each binary it keeps or excludes.

        Args:
            all_binaries: Binary info dicts from the extractor

        Returns:
            tuple: (binaries to submit, count of Mach-O binaries excluded as non-executable)
        """
        scannable_binaries = []
        excluded_count = 0

        for b in all_binaries:
            binary_type = b.get('type', '').lower()
            name = b['name']
            filetype = b.get('filetype')

            # Verify it's actually a Mach-O binary
            if 'mach-o' not in binary_type:
                logger.warning(f"Non-Mach-O file found in extraction: {name} ({binary_type})")
                continue

            # Only submit EXECUTE filetype - excludes DYLIB, BUNDLE, and other non-executable types
            # Use otool filetype determination (more reliable than file command or extension checking)
            if filetype != 'EXECUTE':
                logger.debug(f"Excluding non-executable (filetype: {filetype}): {name}")
                excluded_count += 1
                continue

            scannable_binaries.append(b)
            logger.debug(f"Including executable: {name} (filetype: {filetype})")

        return scannable_binaries, excluded_count

    @staticmethod
    def _print_threatlabs_summary(summary: dict[str, Any]) -> None:
        """Print the ThreatLabs scan summary.

        Args:
            summary: Summary dict from ThreatLabsScanner.get_summary
        """
        if summary['malicious'] > 0:
            print(f"   🚨 THREATS DETECTED: {summary['malicious']} malicious binary(ies)!")
            return
        if summary['suspicious'] > 0:
            print(f"   ⚠️  {summary['suspicious']} suspicious binary(ies) detected")
            return
        if summary['too_large'] > 0 and summary['clean'] == 0 and summary['unsupported'] == 0:
            print(f"   ⚠️  {summary['too_large']} binary(ies) too large for analysis - could not scan")
            return

        # Show comprehensive summary
        if summary['clean'] > 0:
            print(f"   ✅ {summary['clean']} binary(ies) analyzed clean")
        if summary['too_large'] > 0:
            print(f"   ⚠️  {summary['too_large']} binary(ies) skipped (too large for analysis)")
        if summary['unsupported'] > 0:
            print(f"   ℹ️  {summary['unsupported']} binary(ies) skipped (file type not supported by ThreatLabs API)")
        if summary['clean'] == 0 and summary['too_large'] == 0 and summary['unsupported'] == 0:
            print("   ℹ️  No binaries successfully analyzed")

    def _scan_threatlabs_binaries(self, threatlabs: "ThreatLabsScanner", all_binaries: list[dict[str, Any]]) -> None:
        """Report the selection, submit the executable binaries to ThreatLabs, store the results and print a summary.

        The summary ends with a warning counting binaries without a verdict, if any.

        Args:
            threatlabs: Configured ThreatLabsScanner
            all_binaries: Binary info dicts from the extractor
        """
        scannable_binaries, excluded_count = self._select_scannable_binaries(all_binaries)

        if not scannable_binaries:
            print("   ℹ️  No executable binaries found (libraries/bundles/plugins excluded)")
        else:
            print(f"   🔍 Submitting {len(scannable_binaries)} binary(ies) to ThreatLabs...")
            if excluded_count > 0:
                logger.info(
                    f"Note: {excluded_count} non-executable(s) excluded "
                    "(libraries/bundles/plugins not supported by ThreatLabs)"
                )
            non_macho_count = len(all_binaries) - len(scannable_binaries) - excluded_count
            if non_macho_count:
                logger.info(f"Note: {non_macho_count} non-Mach-O files excluded")

        # When ThreatLabs is available, an empty list returns zeroed results without API calls or debug-log writes
        scan_results = threatlabs.scan_binaries(scannable_binaries, max_submissions=10)
        summary = threatlabs.get_summary(scan_results)

        # Store results for reporting
        self.report_data["threatlabs_analysis"] = {
            "summary": summary,
            "results": scan_results
        }

        self._print_threatlabs_summary(summary)

        # Binaries with no result entry (scan errors), plus results without a verdict:
        # unknown (failed uploads, unrecognised verdicts) and pending (timeouts)
        missing = scan_results.get('total_binaries', 0) - len(scan_results.get('results', []))
        no_verdict = missing + summary['unknown'] + summary['pending']
        if no_verdict:
            print(f"   ⚠️  {no_verdict} binary(ies) without a ThreatLabs verdict "
                  "(scan error, failed upload, timeout or unrecognised verdict)")

    def _analyze_threatlabs(self) -> None:
        """Analyze binaries with ThreatLabs."""
        print("\nAnalyzing binaries with ThreatLabs...")
        try:
            config = get_config()
            if not config.is_threatlabs_enabled():
                print("   ℹ️  ThreatLabs scanning disabled in config - skipping binary analysis")
                logger.info("ThreatLabs scanning skipped - disabled in config")
                return

            from ..security.threatlabs_scanner import ThreatLabsScanner
            from ..utils.binary_extractor import BinaryExtractor

            threatlabs = ThreatLabsScanner()

            reason = threatlabs.unavailable_reason()
            if reason:
                print(f"   ℹ️  ThreatLabs binary analysis skipped: {reason}")
                logger.info("ThreatLabs scanning skipped: %s", reason)
                return

            # Extract binaries from packages
            extractor = BinaryExtractor()
            try:
                all_binaries = self._extract_cached_binaries(extractor)

                if all_binaries:
                    self._scan_threatlabs_binaries(threatlabs, all_binaries)
                else:
                    print("   ℹ️  No binaries extracted for analysis")
            finally:
                # Cleanup temporary files, even if extraction or scanning failed
                extractor.cleanup()

        except Exception as e:
            print(f"   ⚠️  ThreatLabs analysis failed: {e}")
            logger.warning(f"ThreatLabs analysis failed: {e}")

    @staticmethod
    def _check_installation_success(combined_output: list[str], item_name: str) -> bool:
        """Check if installation indicators suggest success.

        Args:
            combined_output: Combined output from check and install phases
            item_name: Name of the item being installed

        Returns:
            bool: True if success indicators found
        """
        return any(
            any(success_indicator in line.lower() for success_indicator in [
                "successfully installed",
                "the software was successfully installed",
                "installation successful",
                "installed successfully"
            ])
            or ("copying" in line.lower() and item_name.lower() in line.lower())
            or ("installing" in line.lower() and item_name.lower() in line.lower())
            for line in combined_output
        )

    def _extract_package_info(self, combined_output: list[str]) -> None:
        """Extract package info from installation output.

        Args:
            combined_output: Combined output from check and install phases
        """
        for line in combined_output:
            if "will be installed or upgraded" in line.lower():
                pkg_line = next(
                    (line_item for line_item in combined_output if line_item.strip().startswith("+")),
                    ""
                )
                if pkg_line:
                    pkg_name = pkg_line.strip("+ ").strip()
                    self.report_data['install_details'].append(f"Package to be installed: {pkg_name}")
                break

    @staticmethod
    def _check_installation_failure(combined_output: list[str]) -> tuple[bool, list[str]]:
        """Check if installation failed and collect failure details.

        Args:
            combined_output: Combined output from check and install phases

        Returns:
            tuple: (installation_failed bool, failure_details list)
        """
        installation_failed = any(
            any(failure_indicator in line.lower() for failure_indicator in [
                "install of",
                "failed with return code",
                "installation failed",
                "install failed",
                "error occurred during installation",
                "installation was not successful"
            ]) and any(fail_keyword in line.lower() for fail_keyword in ["failed", "error"])
            for line in combined_output
        )

        failure_details = []
        for line in combined_output:
            line_str = str(line).lower()
            if ("failed with return code" in line_str
                    or ("install of" in line_str and "failed" in line_str)):
                failure_details.append(str(line))
                print(f"   ❌ {line}")

        return installation_failed, failure_details

    def _handle_installation_failure(
        self, item_name: str, start_time: datetime, failure_details: list[str]
    ) -> None:
        """Handle installation failure by logging and raising error.

        Args:
            item_name: Name of the item being installed
            start_time: Installation start time
            failure_details: List of failure messages

        Raises:
            InstallationError: Always raised after logging
        """
        end_time = datetime.now()
        duration = InstallationValidator.format_installation_duration(start_time, end_time)

        error_message = f"Installation failed for {item_name}"
        if failure_details:
            error_message += f". Details: {'; '.join(failure_details)}"

        # Log the failure
        self.report_data['install_details'].append(f"Installation failed: {end_time.strftime('%Y-%m-%d %H:%M:%S')}")
        self.report_data['install_details'].append(f"Installation duration: {duration}")
        for detail in failure_details:
            self.report_data['install_details'].append(f"Failure: {detail}")

        print("\n❌ Installation failed!")
        print(f"Duration: {duration}")
        if failure_details:
            print("Failure details:")
            for detail in failure_details:
                print(f"   {detail}")

        raise InstallationError(error_message)

    def _log_installation_success(self, combined_output: list[str], installation_occurred: bool) -> None:
        """Log installation success messages.

        Args:
            combined_output: Combined output from check and install phases
            installation_occurred: Whether installation indicators were found
        """
        success_found = False
        for line in combined_output:
            if line and (
                "successfully installed" in str(line).lower()
                or "The software was successfully installed" in str(line)
            ):
                self.report_data['install_details'].append(str(line))
                print(f"   ✅ {line}")
                success_found = True

        if not success_found and not installation_occurred:
            print("   ⚠️  No clear success indicators found, but no explicit failures detected")

        print("   ✅ Installation process completed")

    def _execute_installation(self, item_name: str, check_output: list[str], start_time: datetime) -> None:
        """
        Execute the actual installation using managedsoftwareupdate --installonly.

        Args:
            item_name: Name of the item being installed
            check_output: Output from the download/check phase
            start_time: Installation start time

        Raises:
            InstallationError: If installation fails
        """
        print("\n\nInstalling software")
        print("=" * 60)
        install_process, install_output = self._run_managedsoftwareupdate(
            args=["--installonly"], action_type="install"
        )

        # Combine outputs from both check and install phases
        combined_output = [str(line) for line in (check_output + install_output) if line is not None]

        # Check for success and extract info
        installation_occurred = self._check_installation_success(combined_output, item_name)
        self._extract_package_info(combined_output)

        # Handle non-zero return code
        if install_process.returncode != 0:
            if self._is_preflight_abort(install_output):
                self._log_preflight_abort("installation")
            else:
                error_msg = "\n".join(
                    str(line) for line in combined_output
                    if line and "error" in str(line).lower()
                )
                logger.warning(f"managedsoftwareupdate returned non-zero exit code: {install_process.returncode}")
                logger.warning(f"Error output: {error_msg}")

        # Check for installation failure
        installation_failed, failure_details = self._check_installation_failure(combined_output)

        # Handle failure case
        if installation_failed or failure_details:
            self._handle_installation_failure(item_name, start_time, failure_details)

        # Log success
        self._log_installation_success(combined_output, installation_occurred)

    def _wait_for_user_testing(self) -> None:
        """Wait for user to test the application and press Enter."""
        print("\n✅ Installation process completed successfully")

        # Continue monitoring until user explicitly stops it
        print(
            "\n❗❗RUN THE APPLICATION and accept any configuration notifications..."
            " Monitoring for security and system events."
            " Press Enter when ready to proceed with additional security scans..."
        )
        try:
            # Keep checking for events until user presses Enter
            import time
            event_check_counter = 0
            while True:
                if sys.stdin in select.select([sys.stdin], [], [], 0)[0]:
                    # Wait for Enter key
                    input()
                    break

                # Check for new security events every 5 seconds
                event_check_counter += 1
                # 50 * 0.1 = 5 seconds
                if event_check_counter >= 50:
                    self.check_monitoring_events()
                    event_check_counter = 0

                time.sleep(0.1)
        except KeyboardInterrupt:
            print("\nMonitoring interrupted by user")
        except Exception:
            logger.exception("Error during monitoring")

    def _run_post_install_knockknock(self) -> None:
        """Run post-installation KnockKnock scan and comparison."""
        if self.report_data.get('knockknock_available') and hasattr(self, 'knockknock_scanner'):
            print("\nRunning KnockKnock Post-Installation Analysis")
            print("=" * 60)
            if self.knockknock_scanner.run_post_install_scan():
                # Compare scans to find new/modified items
                comparison = self.knockknock_scanner.compare_scans()

                # Add results to report data
                self.report_data['knockknock_results'] = {
                    'summary': self.knockknock_scanner.get_scan_summary(),
                    'comparison': comparison
                }

                # Print summary
                print("\n📊 KnockKnock Analysis Results:")
                print(f"   • New persistence items: {comparison['new_count']}")
                print(f"   • Modified items: {comparison['modified_count']}")
                print(f"   • Removed items: {comparison['removed_count']}")

                if comparison['new_count'] > 0:
                    print(f"\n   ⚠️  {comparison['new_count']} new persistence item(s) detected!")
                    print("   See report for detailed VirusTotal analysis")
            else:
                logger.warning("Post-installation KnockKnock scan failed")
                self.report_data['knockknock_results'] = {
                    'error': 'Post-installation scan failed'
                }

    def _analyze_install_media(self, item_name: str) -> bool:
        """
        Review the installers in Munki's cache (the title's, and any required items') and the install scripts
        before installing (Munki clears its cache afterwards).

        If the user stops the install, the item is taken back out of the manifest's managed_installs, so a
        background Munki run can't install it.

        Returns:
            True to continue with the install, False if the user stopped it after the review
        """
        analyzer = InstallMediaAnalyzer(console_user=self._get_console_user(), cache_dir=MUNKI_CACHE_DIR)
        own = analyzer.find_media(self.current_catalog_item)
        # the title's own installer first, then the others in the cache (e.g. of required items)
        media = own + [path for path in analyzer.find_cached_media() if path not in own]
        if not own and (self.current_catalog_item or {}).get("installer_type") != "nopkg":
            print("\n   ℹ️  No cached installer found for this item")
        if not media:
            print("   ℹ️  Reviewing the catalog item's scripts only")
        proceed = InstallationValidator.review_install_media(
            analyzer, self.report_data, item_name, media, self.current_catalog_item, title_media=own
        )
        if not proceed:
            self._cleanup_manifest_item(item_name)
        return proceed

    def _run_taskexplorer_scan(self, item_name: str) -> None:
        """Snapshot the title's running processes with TaskExplorer and summarise them."""
        print("\nTaskExplorer Process Activity Analysis")
        print("=" * 60)
        scanner = TaskExplorerScanner(console_user=self._get_console_user())
        reason = scanner.unavailable_reason()
        if reason:
            print(f"\n⚠️  {reason} - skipping process activity analysis")
            logger.info("TaskExplorer unavailable: %s", reason)
            self.report_data['taskexplorer_available'] = False
            self.report_data['taskexplorer_unavailable_reason'] = reason
            return

        self.report_data['taskexplorer_available'] = True
        error = ''
        try:
            results = scanner.run(item_name, self.current_catalog_item)
        except Exception as e:
            error = str(e) or type(e).__name__
            results = {'error': error}
        if error:
            logger.error("TaskExplorer analysis failed: %s", error)
        self.report_data['taskexplorer_results'] = results

    def _verify_uninstall(self, item_name: str) -> None:
        """Compare the system before install and after uninstall; record leftovers, scripts and the AI review."""
        print("\nUninstall Verification")
        print("=" * 60)
        error = ''
        try:
            verifier = self.uninstall_verifier or UninstallVerifier()
            analysis = verifier.verify(
                item_name, self.current_catalog_item, self.report_data.get('install_media_analysis')
            )
        except Exception as e:
            error = str(e) or type(e).__name__
            analysis = {'error': error}
        if error:
            logger.error("Uninstall verification failed: %s", error)
        else:
            # advisory: a failing AI review must not lose the verified leftovers
            analysis['ai_review'] = self._uninstall_ai_review(item_name, analysis)
        self.report_data['uninstall_analysis'] = analysis

    def _uninstall_ai_review(self, item_name: str, analysis: dict[str, Any]) -> dict[str, str]:
        """Run the AI uninstall review, print it (or why there isn't one), and never raise."""
        try:
            review = review_with_ai(item_name, analysis, self.current_catalog_item, self._get_console_user())
        except Exception as e:
            review = {'status': 'error', 'reason': str(e) or type(e).__name__}
        if review.get('status') == 'ok':
            print("\n" + review.get('text', ''))
        else:
            print(f"   ℹ️  No AI uninstall review: {review.get('reason', review.get('status'))}")
        return review

    def _run_code_signing_check(self, item_name: str) -> None:
        """Run code signing check and generate configuration profiles."""
        print("\nReady to check application code signing and generate configuration profiles.")
        try:
            # Initialize empty report data if needed
            if not hasattr(self, 'report_data') or self.report_data is None:
                self.report_data = {}

            # Call the code signing check which includes drag-and-drop profile generation
            output_dir = getattr(self, 'output_directory', None)
            self._check_code_signing(munki_item_name=item_name, output_directory=output_dir)

            # Configuration profile data is already in self.report_data
            if 'configuration_profiles' in self.report_data:
                print("\n✅ Configuration profile generation completed")
            else:
                # No profiles were generated
                self.report_data['configuration_profiles'] = {
                    'generated_profiles': [],
                    'profile_summary': NO_PROFILES_SUMMARY,
                    'profile_statistics': {'total_profiles': 0, 'total_applications': 0},
                    'saved_files': []
                }

        except Exception as e:
            import traceback
            logger.exception("Error in code signing verification")
            print(f"❌ Error in code signing verification: {e}")
            print("\n🔍 Detailed traceback:")
            traceback.print_exc()
            # Don't fail the entire installation if code signing check fails
            self.report_data['configuration_profiles'] = {
                'error': str(e),
                'generated_profiles': [],
                'profile_summary': f"## Configuration Profiles\n\nProfile generation failed: {e}\n",
                'profile_statistics': {'total_profiles': 0, 'total_applications': 0},
                'saved_files': []
            }

    def install_and_test(self, item_name: str) -> bool:
        """Install and test application using Munki manifest"""
        try:
            print(f"\n\nStarting installation process for {item_name}\n")
            start_time = datetime.now()

            # Save security tool states before starting
            print("\nSaving security tool states...")
            self._manage_security_tool_states(action="save")

            # Get catalog item and validate
            catalog_items = self._get_catalog_items(item_name)
            if not catalog_items:
                raise CatalogError(f"No catalog items found for {item_name}")

            # Store the catalog item for later use (EA generation)
            self.current_catalog_item = catalog_items[0]

            # Validate the first matching catalog item
            validation_results = self._validate_catalog_item(catalog_items[0])
            self.report_data['catalog_validation'] = validation_results

            # Print validation results
            print("\nCatalog Item Validation:")
            for result in validation_results:
                print(f"  {result}")
            print()
            self.report_data['install_details'].append(
                f"Installation started: {start_time.strftime('%Y-%m-%d %H:%M:%S')}"
            )

            # Run initial system checks
            if not self._run_system_checks():
                raise SystemCheckError("Failed to complete initial system checks")

            # Record system locations, so the uninstall can be checked for leftovers
            self.uninstall_verifier = UninstallVerifier()
            self.uninstall_verifier.capture_baseline()

            # Run KnockKnock baseline scan before installation
            self.knockknock_scanner = InstallationValidator.setup_knockknock_scanner(
                self.report_data
            )

            # Start security monitoring before installation
            self.start_security_monitoring()

            # Update manifest for installation
            print("\nUpdating manifest for installation")
            print("=" * 60)

            if not self._update_manifest(item_name, "install"):
                raise ManifestError("Failed to update manifest for installation")
            print("   ✅ Manifest updated successfully")

            # Download packages
            check_output = self._download_packages()

            # Analyze packages for deprecated dependencies
            self._analyze_package_dependencies()

            # VirusTotal malware analysis
            self._analyze_virustotal()

            # ThreatLabs binary analysis
            self._analyze_threatlabs()

            # Review the installer and its scripts while the media is still in the Munki cache
            if not self._analyze_install_media(item_name):
                raise InstallationError("Installation cancelled after the install media review")

            # Execute installation
            self._execute_installation(item_name, check_output, start_time)

            end_time = datetime.now()
            self.report_data['install_details'].append(
                f"Installation completed: {end_time.strftime('%Y-%m-%d %H:%M:%S')}"
            )
            self.report_data['install_details'].append(
                f"Installation duration: {InstallationValidator.format_installation_duration(start_time, end_time)}"
            )

            # Add loop install check here
            if not self._check_for_loop_installs(item_name):
                raise InstallationError("Installation completed but loop install check failed")

            # Wait for user testing
            self._wait_for_user_testing()

            # Snapshot the title's processes while they are still running
            self._run_taskexplorer_scan(item_name)

            # Permissions vs app type, and AI agents (uses the TaskExplorer runtime evidence)
            InstallationValidator.run_capability_analysis(self.report_data, self.current_catalog_item)

            # Stop monitoring and collect events
            self.stop_security_monitoring()

            # Run post-installation KnockKnock scan
            self._run_post_install_knockknock()

            # Run security scans
            self.run_security_scans()

            # Run code signing check and generate configuration profiles
            self._run_code_signing_check(item_name)

            return True

        except Exception as e:
            logger.exception("Error during installation/testing")
            print(f"\n❌ Installation process failed: {e}")
            self.report_data['install_details'].append(f"Installation failed: {str(e)}")

            # Make sure to stop monitoring on error
            try:
                self.stop_security_monitoring()
            except Exception:
                logger.exception("Error during cleanup")
            return False

        finally:
            # Ensure security monitoring is stopped
            try:
                if hasattr(self, 'monitoring_processes'):
                    self.stop_security_monitoring()
            except Exception:
                logger.exception("Error during final cleanup")

    def _capture_pre_uninstall_state(self) -> None:
        """Snapshot what the title has put on the Mac by now (compared with the state after uninstalling)."""
        self.uninstall_verifier = self.uninstall_verifier or UninstallVerifier()
        self.uninstall_verifier.capture_installed()

    def _run_uninstall_check(self) -> None:
        """Run managedsoftwareupdate's check before uninstalling; raise UninstallationError if it fails."""
        print("\nChecking for software updates")
        print("=" * 60)

        check_process, check_output = self._run_managedsoftwareupdate(
            action_type="check"
        )

        if check_process.returncode == 0:
            print("   ✅ Software update check completed")
        elif self._is_preflight_abort(check_output):
            self._log_preflight_abort("uninstall check")
        else:
            error_msg = "\n".join(
                line for line in check_output if "error" in str(line).lower()
            )
            raise UninstallationError(f"Update check failed: {error_msg}")

    def _run_uninstall_installonly(self, item_name: str) -> None:
        """Run the uninstall (--installonly) and check its output; raise UninstallationError if it failed."""
        print("\n\nRunning uninstallation")
        print("=" * 60)

        uninstall_process, uninstall_output = self._run_managedsoftwareupdate(
            args=["--installonly"], action_type="uninstall"
        )

        # Check for various conditions in the output
        nothing_to_remove = any(
            "Nothing to install or remove" in line
            for line in uninstall_output
        )
        uninstall_failed = any("failed" in line.lower() for line in uninstall_output)

        # Collect successful removal messages
        self.report_data["uninstall_results"].extend(
            line for line in uninstall_output if "successfully removed" in line.lower()
        )

        # Check for uninstallation success
        if uninstall_process.returncode != 0 or uninstall_failed:
            if self._is_preflight_abort(uninstall_output):
                self._log_preflight_abort("uninstallation")
            else:
                error_msg = "\n".join(uninstall_output)
                raise UninstallationError(f"Uninstallation failed: {error_msg}")
        elif nothing_to_remove:
            raise UninstallationError(
                f"Nothing to remove - {item_name} may not be installed or "
                "not removable via Munki"
            )

    @staticmethod
    def _wait_for_enter_after_uninstall() -> None:
        """Keep monitoring for uninstall security events until the user presses Enter (or Ctrl+C)."""
        print(
            "\nMonitoring for uninstall security events. "
            "Press Enter when ready to proceed..."
        )
        try:
            while sys.stdin not in select.select([sys.stdin], [], [], 0)[0]:
                time.sleep(0.1)
            input()
        except KeyboardInterrupt:
            print("\nMonitoring interrupted by user")

    def uninstall_app(self, item_name: str) -> bool:
        """Uninstall application using Munki manifest"""
        try:
            print(f"\n\nStarting uninstallation process for {item_name}\n")
            start_time = datetime.now()

            # What the title has put on the Mac by now (compared with the state after uninstalling)
            self._capture_pre_uninstall_state()

            # Start security monitoring before uninstallation
            self.start_security_monitoring()

            # Update manifest for uninstallation
            print("\nUpdating manifest for uninstallation")
            print("=" * 60)

            if not self._update_manifest(item_name, "uninstall"):
                raise ManifestError("Failed to update manifest for uninstallation")
            print("   ✅ Manifest updated successfully")

            # Run managedsoftwareupdate to check for changes, then to apply them
            self._run_uninstall_check()
            self._run_uninstall_installonly(item_name)

            end_time = datetime.now()
            self.report_data["uninstall_results"].append(
                f"Successfully uninstalled {item_name} at {end_time.strftime('%H:%M:%S')}"
            )
            self.report_data["uninstall_results"].append(
                f"Uninstallation duration: {InstallationValidator.format_installation_duration(start_time, end_time)}"
            )

            self._wait_for_enter_after_uninstall()

            self.stop_security_monitoring()

            # Add loop uninstall check here
            if not self._check_for_loop_uninstalls(item_name):
                raise UninstallationError("Uninstallation completed but loop uninstall check failed")

            # Did the uninstall_method actually remove everything outside users' home folders?
            self._verify_uninstall(item_name)

            print("\n✅ Uninstallation process completed successfully")
            return True

        except Exception as e:
            logger.exception("Error during uninstallation")
            print(f"\n❌ Uninstallation process failed: {e}")
            self.report_data["uninstall_results"].append(
                f"Failed to uninstall {item_name}: {str(e)}"
            )

            # Make sure to stop monitoring on error
            self.stop_security_monitoring()
            return False

    _DOWNLOAD_ERROR_PHRASES = [
        DOWNLOAD_ERROR_MSG, DOWNLOAD_FAILED_MSG,
        "network connection was lost", CONNECTION_ERROR_MSG, "timeout",
    ]

    @staticmethod
    def _is_download_error(line_str: str) -> bool:
        """Return True if *line_str* contains a download-error indicator."""
        line_lower = line_str.lower()
        return any(phrase in line_lower
                   for phrase in MunkiInstaller._DOWNLOAD_ERROR_PHRASES)

    @staticmethod
    def _strip_arrow_prefix(text: str) -> str:
        """Strip a leading ``→`` or ``->`` arrow from *text*."""
        for arrow in ("→ ", "-> "):
            if text.startswith(arrow):
                return text[len(arrow):]
        return text

    @staticmethod
    def _is_section_header(line_lower: str, section_headers: list[str], item_prefix: str) -> bool:
        """Return True if *line_lower* marks a pending-items section."""
        if any(phrase in line_lower for phrase in section_headers):
            return True
        # For installs, "--installonly" also confirms queued items
        return (item_prefix == "+"
                and "--installonly" in line_lower
                and "install the downloaded" in line_lower)

    @staticmethod
    def _detect_pending_item(
        check_output: list[str],
        item_name: str,
        section_headers: list[str],
        item_prefix: str,
        action_keywords: dict[str, Any],
    ) -> dict[str, Any]:
        """Parse Munki output to detect whether *item_name* is still pending.

        Args:
            check_output: Lines of ``managedsoftwareupdate`` output.
            item_name: The Munki item to look for.
            section_headers: Lowercase phrases that mark the start of the
                pending-items section (e.g. ``["will be removed"]``).
            item_prefix: Single character (``"+"`` or ``"-"``) used by Munki
                to prefix pending items.
            action_keywords: Dict with ``"primary"`` (exact-case keyword like
                ``"Need to install"``) and ``"secondary"`` (lowercase phrases
                for an ``any()`` check).

        Returns:
            dict with keys ``found_item``, ``needs_action``,
            ``action_message``, ``has_download_errors``, ``details``.
        """
        result = {
            "found_item": False,
            "needs_action": False,
            "action_message": None,
            "has_download_errors": False,
            "details": [],
        }

        pending_section = False

        for line in check_output:
            line_str = str(line)
            line_lower = line_str.lower()

            if MunkiInstaller._is_download_error(line_str):
                result["has_download_errors"] = True
                result["details"].append(
                    f"Download error detected: {line_str.strip()}"
                )

            if MunkiInstaller._is_section_header(
                    line_lower, section_headers, item_prefix):
                pending_section = True

            if item_name not in line_str:
                continue

            result["found_item"] = True
            result["details"].append(f"Found reference: {line_str.strip()}")

            # Explicit keyword match on the same line
            if (action_keywords["primary"] in line_str
                    or any(kw in line_lower
                           for kw in action_keywords["secondary"])):
                result["needs_action"] = True
                result["action_message"] = line_str.strip()
                break

            # Munki lists pending items with a prefix character after the
            # section header (e.g. "→ + OmniFocus-4.8.8").
            stripped = MunkiInstaller._strip_arrow_prefix(line_str.strip())
            if stripped.startswith(item_prefix) and pending_section:
                result["needs_action"] = True
                result["action_message"] = line_str.strip()
                break

        return result

    # ------------------------------------------------------------------
    # Loop-check helpers
    # ------------------------------------------------------------------

    def _check_for_loop_uninstalls(self, item_name: str) -> bool:
        """Check if the item needs to be uninstalled again after uninstallation"""
        return self._run_loop_check(
            item_name,
            action="uninstall",
            label="uninstall",
            report_key="loop_uninstall_test",
            section_headers=["will be removed", "will be uninstalled"],
            item_prefix="-",
            action_keywords={
                "primary": "Need to remove",
                "secondary": [
                    "will be removed", "will be uninstalled",
                    "pending removal", "pending uninstall",
                ],
            },
            error_class=UninstallationError,
            check_detail="✅ Performed post-uninstall looping uninstallation check",
            no_loop_detail="✅ No re-uninstallation required",
        )

    def _check_for_loop_installs(self, item_name: str) -> bool:
        """Check if the item needs to be reinstalled after installation"""
        return self._run_loop_check(
            item_name,
            action="install",
            label="install",
            report_key="loop_install_test",
            section_headers=["will be installed or upgraded"],
            item_prefix="+",
            action_keywords={
                "primary": "Need to install",
                "secondary": [
                    "will be installed", "will be upgraded",
                    "pending install", "pending upgrade",
                ],
            },
            error_class=InstallationError,
            check_detail="✅ Performed post-install looping installation check",
            no_loop_detail="✅ No reinstallation required",
        )

    def _run_loop_check(
        self,
        item_name: str,
        *,
        action: str,
        label: str,
        report_key: str,
        section_headers: list[str],
        item_prefix: str,
        action_keywords: dict[str, Any],
        error_class: type[Exception],
        check_detail: str,
        no_loop_detail: str,
    ) -> bool:
        """Shared implementation for install/uninstall loop checks."""
        try:
            print(f"\nChecking for {label} loops")
            print("=" * 60)

            loop_test_results = {
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "status": "passed",
                "details": [],
            }

            # Update manifest for the check
            if not self._update_manifest(item_name, action):
                error_msg = "Failed to update manifest for loop check"
                loop_test_results["status"] = "error"
                loop_test_results["details"].append(error_msg)
                raise ManifestError(error_msg)

            # Run managedsoftwareupdate to check status
            check_process = subprocess.Popen(
                [MUNKI_MSU_PATH],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                universal_newlines=True,
            )

            check_output = self._handle_process_output(check_process, "check")
            loop_test_results["details"].append(check_detail)

            # Parse output for pending items
            parsed = self._detect_pending_item(
                check_output, item_name, section_headers,
                item_prefix, action_keywords,
            )
            loop_test_results["details"].extend(parsed["details"])

            if parsed["needs_action"]:
                if parsed["has_download_errors"]:
                    loop_test_results["details"].append(
                        f"✅ Needs {label} due to download errors - not a loop"
                    )
                    loop_test_results["details"].append(no_loop_detail)
                    self.report_data[report_key] = loop_test_results
                    print(f"✅ {label.capitalize()} needed due to download errors - not a loop")
                else:
                    loop_test_results["status"] = "failed"
                    error_msg = f"{label.capitalize()} loop detected: {parsed['action_message']}"
                    loop_test_results["details"].append(f"⚠️ {error_msg}")
                    self.report_data[report_key] = loop_test_results

                    print(f"\n{label.capitalize()} Loop Details:")
                    for detail in loop_test_results["details"]:
                        print(f"   {detail}")
                    print()

                    raise error_class(error_msg)

            # No loop detected
            loop_test_results["details"].append(no_loop_detail)
            self.report_data[report_key] = loop_test_results
            print(f"✅ No {label} loops detected")

            # Clean up manifest — remove item so it returns to default state
            self._cleanup_manifest_item(item_name)

            print("\nLoop Check Details:")
            for detail in loop_test_results["details"]:
                print(f"   {detail}")
            print()

            return True

        except Exception as e:
            logger.exception(f"{label.capitalize()} loop check failed")
            print(f"❌ {label.capitalize()} loop check failed: {e}")
            if "loop_test_results" not in locals():
                self.report_data[report_key] = {
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "status": "error",
                    "details": [str(e)],
                }
            return False
