# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Shared validation logic for both Munki and manual installations.

This module provides common validation functions to eliminate code
duplication between installer.py and manual_installer.py.
"""

import logging
from datetime import datetime
from typing import TYPE_CHECKING, Any, Optional

from ..security.capability_analyzer import CapabilityAnalyzer
from ..utils.vendor_docs import fetch_vendor_docs
from ..utils.severity import CONFIRM_RISK_LEVELS, RISK_INCOMPLETE, SERIOUS_RISK_LEVELS

if TYPE_CHECKING:
    from ..security.knockknock_scanner import KnockKnockScanner
    from ..security.install_media_analyzer import InstallMediaAnalyzer

logger = logging.getLogger(__name__)

NO_PROFILES_SUMMARY = "## Configuration Profiles\n\nNo applications were analyzed for configuration profiles.\n"


class InstallationValidator:
    """Shared validation methods for installation workflows."""

    @staticmethod
    def setup_knockknock_scanner(report_data: dict[str, Any]) -> Optional["KnockKnockScanner"]:
        """
        Initialize and run KnockKnock baseline scan.

        KnockKnock v4.0.0+ includes Shell Configuration Files plugin,
        VirusTotal v3 API, and improved Full Disk Access detection.

        KnockKnock v4.0.3+ provides enhanced BTM enumeration for better
        persistence mechanism detection.

        Args:
            report_data: Dictionary to store report information

        Returns:
            Instance of KnockKnockScanner or None
        """
        print("\nKnockKnock Security Scanning (Baseline)")
        print("=" * 60)

        from ..security.knockknock_scanner import KnockKnockScanner
        knockknock_scanner = KnockKnockScanner()

        if knockknock_scanner.is_available():
            knockknock_scanner.run_baseline_scan()
            report_data['knockknock_available'] = True
            return knockknock_scanner
        else:
            print("\n⚠️  KnockKnock not installed - skipping persistence analysis")
            logger.info("KnockKnock not available, skipping persistence scanning")
            report_data['knockknock_available'] = False
            return None

    @staticmethod
    def run_knockknock_comparison(knockknock_scanner: Optional["KnockKnockScanner"],
                                  report_data: dict[str, Any]) -> Optional[dict[str, Any]]:
        """
        Run post-installation KnockKnock scan and comparison.

        KnockKnock v4.0.2+ uses refactored comparison logic (#45) for
        improved detection of persistence changes.

        Args:
            knockknock_scanner: Instance of KnockKnockScanner
            report_data: Dictionary to store report information

        Returns:
            Comparison results or None
        """
        if not report_data.get('knockknock_available') or not knockknock_scanner:
            return None

        print("\nKnockKnock Post-Installation Scan")
        print("=" * 60)
        comparison = knockknock_scanner.run_comparison_scan()

        if comparison and comparison.get('new_count', 0) > 0:
            report_data['knockknock_results'] = {
                'summary': knockknock_scanner.get_scan_summary(),
                'comparison': comparison
            }
            print(f"\n   ⚠️  {comparison['new_count']} new persistence item(s) detected!")
            print("   See report for detailed VirusTotal analysis")
            return comparison
        else:
            logger.warning("Post-installation KnockKnock scan failed")
            report_data['knockknock_results'] = {
                'error': 'Post-installation scan failed'
            }
            return None

    @staticmethod
    def review_install_media(analyzer: "InstallMediaAnalyzer", report_data: dict[str, Any], title: str,
                             media_paths: list[str], catalog_item: Optional[dict[str, Any]] = None,
                             title_media: Optional[list[str]] = None) -> bool:
        """
        Analyse installer media and scripts before installation, asking before a high-risk install.

        The user is asked whether to continue when the automated checks rate the media High or Critical, or
        when the review is incomplete - the analysis failed, media couldn't be expanded or mounted, its type
        isn't supported, no installer was found for an item that needs one, or the Munki cache couldn't be
        listed - so an unreviewed install never goes ahead unseen.

        Args:
            analyzer: InstallMediaAnalyzer instance
            report_data: Dictionary to store report information
            title: Title name
            media_paths: Installer files to inspect
            catalog_item: Munki catalog item (for its embedded scripts), if any
            title_media: The title's own installer(s) within media_paths. [] means the title has no installer, a gap
                even when media_paths has others (e.g. of required items); None (the default) means media_paths.

        Returns:
            True to continue with the install, False if the user stopped it
        """
        print("\nInstall Media Analysis (before installation)")
        print("=" * 60)
        analysis = InstallationValidator._run_media_analysis(analyzer, title, media_paths, catalog_item)
        report_data['install_media_analysis'] = analysis
        if 'error' in analysis:
            logger.error("Install media analysis failed: %s", analysis['error'])
            print(f"\n🚨 The install media could not be reviewed ({analysis['error']}) - "
                  "it has not been checked for risky install steps.")
        else:
            required = media_paths if title_media is None else title_media
            gaps = InstallationValidator._review_gaps(analysis, required, catalog_item)
            InstallationValidator._print_media_review(analysis)
            if gaps:
                print("\n🚨 The install media could not be fully reviewed:")
                for gap in gaps:
                    print(f"   • {gap}")
            elif analysis.get('risk_level') not in CONFIRM_RISK_LEVELS:
                return True
        return InstallationValidator._confirm_install(analysis)

    @staticmethod
    def _review_gaps(analysis: dict[str, Any], title_media: list[str],
                     catalog_item: Optional[dict[str, Any]]) -> list[str]:
        """
        Why the review is incomplete ([] if it isn't): media errors, or no installer for an item that needs one.

        A missing installer is also added to analysis['errors'] (and the risk level becomes Incomplete unless
        already High or Critical), so the report shows it.
        """
        if not title_media and (catalog_item or {}).get('installer_type') != 'nopkg':
            analysis.setdefault('errors', []).append("No installer media was found to inspect")
            if analysis.get('risk_level') not in SERIOUS_RISK_LEVELS:
                analysis['risk_level'] = RISK_INCOMPLETE
        return list(analysis.get('errors', []))

    @staticmethod
    def _run_media_analysis(analyzer: "InstallMediaAnalyzer", title: str, media_paths: list[str],
                            catalog_item: Optional[dict[str, Any]]) -> dict[str, Any]:
        """Run the analysis; on any failure return {'error': message} instead of raising."""
        try:
            return analyzer.analyze(title, media_paths, catalog_item)
        except Exception as e:
            return {'error': str(e) or type(e).__name__}

    @staticmethod
    def _print_media_review(analysis: dict[str, Any]) -> None:
        """Print the AI assessment and, for a high-risk result, the high and critical findings."""
        ai = analysis.get('ai_assessment', {})
        if ai.get('status') == 'ok':
            print("\n" + ai.get('text', ''))
        else:
            print(f"   ℹ️  No AI assessment: {ai.get('reason', ai.get('status'))}")
        if analysis.get('risk_level') in CONFIRM_RISK_LEVELS:
            print(f"\n🚨 Automated checks rated the install media {analysis['risk_level']} risk:")
            for finding in analysis.get('findings', []):
                if finding.get('severity') in ('high', 'critical'):
                    where = finding.get('script') or 'payload'
                    print(f"   • [{finding['severity'].upper()}] {where}: {finding['message']}")

    @staticmethod
    def _confirm_install(analysis: dict[str, Any]) -> bool:
        """Ask whether to continue (default no); record the answer in analysis['install_confirmed']."""
        try:
            answer = input("\nContinue with the installation? [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            # Ctrl+C here means "no" - the caller then takes the item back out of the manifest
            print()
            answer = ''
        analysis['install_confirmed'] = answer in ('y', 'yes')
        return analysis['install_confirmed']

    @staticmethod
    def collect_vendor_docs(report_data: dict[str, Any], title: str) -> None:
        """
        Optionally fetch a vendor documentation page for the AI assessment (report_data['vendor_docs']).

        The page is the vendor's own unverified claim: it informs the AI narrative, and its title and description
        can set the app type (reported as unconfirmed) when nothing in the app identifies it.
        """
        try:
            url = input(f"Vendor documentation URL for {title} (optional, Enter to skip): ").strip()
        # no terminal to ask on, or Ctrl+C: either way the optional docs are skipped
        except (EOFError, KeyboardInterrupt, OSError):
            logger.debug("No vendor documentation URL given (no terminal, or interrupted) - skipped")
            return
        if not url:
            return
        docs = fetch_vendor_docs(url)
        report_data['vendor_docs'] = docs
        if docs['status'] == 'ok':
            print(f"   ✅ Read {len(docs['text'])} characters of vendor documentation "
                  "(for the AI assessment and the app type)")
        else:
            print(f"   ⚠️  Could not use that page: {docs['reason']}")

    @staticmethod
    def run_capability_analysis(report_data: dict[str, Any], catalog_item: Optional[dict[str, Any]] = None,
                                title: Optional[str] = None) -> None:
        """
        Compare the access the installed title asks for with what kind of app it is, and look for AI agents.

        App bundles come from the catalog item's installs array and the install media analysis; TaskExplorer
        results, when present, add what the title did at runtime. Results go in report_data['capability_analysis'].
        """
        print("\nPermissions & AI Capability Analysis")
        print("=" * 60)
        InstallationValidator.collect_vendor_docs(report_data, title or (catalog_item or {}).get('name', 'the title'))
        analyzer = CapabilityAnalyzer()
        apps = analyzer.title_apps(catalog_item, report_data.get('install_media_analysis'))
        error = ''
        if not apps:
            print("   ℹ️  No installed app bundle found for the title - skipping")
            analysis: dict[str, Any] = {'error': 'No installed app bundle found for the title'}
        else:
            try:
                analysis = analyzer.analyze(apps, catalog_item, report_data.get('taskexplorer_results'),
                                            report_data.get('vendor_docs'))
            except Exception as e:
                error = str(e) or type(e).__name__
                analysis = {'error': error}
        if error:
            logger.error("Capability analysis failed: %s", error)
        report_data['capability_analysis'] = analysis

    @staticmethod
    def validate_installer_file(installer_path: str) -> tuple[bool, str]:
        """
        Validate that installer file exists and has appropriate permissions.

        Args:
            installer_path: Path to installer file

        Returns:
            Tuple of (is_valid: bool, error_message: str)
        """
        import os

        if not os.path.exists(installer_path):
            return False, f"Installer file not found: {installer_path}"

        if not os.access(installer_path, os.R_OK):
            return False, f"Installer file is not readable: {installer_path}"

        # Check file size (warn if too large)
        file_size = os.path.getsize(installer_path)
        file_size_mb = file_size / (1024 * 1024)

        # > 1GB
        if file_size_mb > 1000:
            logger.warning(f"Large installer file detected: {file_size_mb:.1f} MB")

        return True, ""

    @staticmethod
    def get_installer_type(installer_path: str) -> tuple[str, bool]:
        """
        Determine the type of installer based on file extension.

        Args:
            installer_path: Path to installer file

        Returns:
            Tuple of (file_type: str, is_pkg: bool)
        """
        import os

        # Common archive extensions that need special handling
        ARCHIVE_EXTENSIONS = [
            '.tar.gz', '.tar.bz2', '.tar.xz',
            '.tgz', '.tbz2', '.txz'
        ]

        full_name = os.path.basename(installer_path).lower()
        file_ext = os.path.splitext(installer_path)[1].lower()

        # Check for multi-extension archives
        for archive_ext in ARCHIVE_EXTENSIONS:
            if full_name.endswith(archive_ext):
                return archive_ext, False

        is_pkg = file_ext == '.pkg'
        return file_ext or 'no extension', is_pkg

    @staticmethod
    def format_installation_duration(start_time: datetime, end_time: datetime) -> str:
        """
        Format installation duration in a human-readable format.

        Args:
            start_time: datetime object for start
            end_time: datetime object for end

        Returns:
            Formatted duration string
        """
        duration = end_time - start_time
        total_seconds = int(duration.total_seconds())

        hours = total_seconds // 3600
        minutes = (total_seconds % 3600) // 60
        seconds = total_seconds % 60

        if hours > 0:
            return f"{hours}h {minutes}m {seconds}s"
        elif minutes > 0:
            return f"{minutes}m {seconds}s"
        else:
            return f"{seconds}s"
