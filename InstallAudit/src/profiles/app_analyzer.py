# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Application Analyzer for Configuration Profile Generation.

This module analyzes macOS applications to detect requirements for various
configuration profile types including PPPC, System Extensions, Notifications, etc.
"""

from __future__ import annotations

import os
import subprocess
import plistlib
import logging
from typing import Any
from ..utils.plist_utils import dict_value, str_value, url_schemes
from .profile_templates import ProfileTemplates

logger = logging.getLogger(__name__)


class AppAnalyzer:
    """Analyzes macOS applications to determine configuration profile requirements."""

    # Common string constants (defined first to be used in dictionaries and sets below)
    ENTITLEMENT_SYSTEM_EXT_INSTALL = 'com.apple.developer.system-extension.install'
    ENTITLEMENT_NETWORK_EXTENSION = 'com.apple.developer.networking.networkextension'
    ENTITLEMENT_APPLE_EVENTS = 'com.apple.security.automation.apple-events'
    CODESIGN_PATH = '/usr/bin/codesign'
    TEAM_IDENTIFIER_PREFIX = 'TeamIdentifier='
    SYSTEM_EXTENSION_SUFFIX = '.systemextension'
    PLIST_SUFFIX = '.plist'
    INFO_PLIST = 'Info.plist'
    APP_EXTENSION_SUFFIX = '.appex'

    # Entitlement indicating an app uses File Provider sync (requires fileproviderd auto-enablement profile).
    FILE_PROVIDER_ENTITLEMENT = 'com.apple.developer.fileprovider.domain-name'

    # NSExtension point identifiers that identify File Provider extension bundles inside .appex plugins.
    FILE_PROVIDER_EXTENSION_POINT_IDS = frozenset({
        'com.apple.fileprovider-nonui',
        'com.apple.fileprovider-ui',
        'com.apple.fileprovider-actionsui',
    })

    # PPPC entitlements that MDM can only Deny, not Allow (user must grant these themselves).
    DENY_ONLY_PPPC_ENTITLEMENTS = {
        'com.apple.security.device.camera': 'Camera',
        'com.apple.security.device.audio-input': 'Microphone',
        'com.apple.security.device.microphone': 'Microphone',
    }

    # PPPC entitlements that can be set to "Allow" (not deny-only)
    ALLOWABLE_PPPC_ENTITLEMENTS = {
        # Personal Information
        'com.apple.security.personal-information.addressbook': 'AddressBook',
        'com.apple.security.personal-information.calendars': 'Calendar',
        'com.apple.security.personal-information.photos-library': 'Photos',
        'com.apple.security.personal-information.reminders': 'Reminders',
        'com.apple.security.personal-information.location': 'Location',
        'com.apple.developer.contacts.notes': 'AddressBook',

        # Device Access (Camera and Microphone excluded - PPPC can only deny these, not allow)
        'com.apple.security.device.bluetooth': 'BluetoothAlways',

        # File System Access
        'com.apple.security.files.all': 'SystemPolicyAllFiles',
        'com.apple.security.files.downloads.read-only': 'SystemPolicyDownloadsFolder',
        'com.apple.security.files.downloads.read-write': 'SystemPolicyDownloadsFolder',
        'com.apple.security.files.desktop.read-only': 'SystemPolicyDesktopFolder',
        'com.apple.security.files.desktop.read-write': 'SystemPolicyDesktopFolder',
        'com.apple.security.files.documents.read-only': 'SystemPolicyDocumentsFolder',
        'com.apple.security.files.documents.read-write': 'SystemPolicyDocumentsFolder',
        'com.apple.security.root': 'SystemPolicySysAdminFiles',

        # System Policy Access
        'com.apple.security.files.app-bundles': 'SystemPolicyAppBundles',
        'com.apple.security.files.app-data': 'SystemPolicyAppData',
        'com.apple.security.files.network-volumes': 'SystemPolicyNetworkVolumes',
        'com.apple.security.files.removable-volumes': 'SystemPolicyRemovableVolumes',

        # Media Assets
        'com.apple.security.assets.music.read-only': 'MediaLibrary',
        'com.apple.security.assets.music.read-write': 'MediaLibrary',
        'com.apple.security.assets.movies.read-only': 'MediaLibrary',
        'com.apple.security.assets.movies.read-write': 'MediaLibrary',
        'com.apple.security.assets.pictures.read-only': 'SystemPolicyDesktopFolder',
        'com.apple.security.assets.pictures.read-write': 'SystemPolicyDesktopFolder',

        # Automation and Events
        ENTITLEMENT_APPLE_EVENTS: 'AppleEvents',
        'com.apple.security.automation.application-scripting': 'AppleEvents',
        'com.apple.security.automation.post-events': 'PostEvent',
        'com.apple.security.automation.listen-events': 'ListenEvent',

        # Accessibility and Recognition
        'com.apple.security.accessibility': 'Accessibility',
        'com.apple.security.speech-recognition': 'SpeechRecognition'
    }

    # System extension entitlements
    SYSTEM_EXTENSION_ENTITLEMENTS = {
        ENTITLEMENT_SYSTEM_EXT_INSTALL,
        'com.apple.developer.driverkit',
        'com.apple.developer.driverkit.usb',
        'com.apple.developer.driverkit.serial',
        'com.apple.developer.driverkit.audio',
        'com.apple.developer.driverkit.family.networking',
        ENTITLEMENT_NETWORK_EXTENSION,
        'com.apple.developer.endpoint-security.client'
    }

    # Kernel extension related identifiers
    KERNEL_EXTENSION_IDENTIFIERS = {
        'com.apple.developer.kernel-extension',
        'com.apple.kext.explicit-consent',
        'com.apple.kext.allow-user-load'
    }

    # Content filter entitlements
    CONTENT_FILTER_ENTITLEMENTS = {
        ENTITLEMENT_NETWORK_EXTENSION,
        'com.apple.developer.web-content-filter',
        'com.apple.developer.networking.custom-protocol'
    }

    # Screen recording entitlements
    SCREEN_RECORDING_ENTITLEMENTS = {
        'com.apple.security.device.screen-capture',
        'com.apple.developer.avfoundation.multitasking-camera-access'
    }

    # Login items entitlements
    LOGIN_ITEMS_ENTITLEMENTS = {
        'com.apple.developer.login-items',
        ENTITLEMENT_APPLE_EVENTS,
        'com.apple.servicemanagement'
    }

    def __init__(self) -> None:
        """Initialize the AppAnalyzer."""
        self.analysis_results = {}

    def analyze_application(self, app_path: str) -> dict[str, Any]:
        """
        Analyze an application to determine configuration profile requirements.

        Args:
            app_path: Path to the .app bundle

        Returns:
            Dictionary containing analysis results and detected requirements
        """
        logger.info(f"Starting analysis of {app_path}")

        if not os.path.exists(app_path):
            logger.error(f"Application not found at {app_path}")
            return {}

        if not app_path.endswith('.app'):
            logger.error(f"Path does not appear to be an application bundle: {app_path}")
            return {}

        results = {
            'app_path': app_path,
            'app_name': os.path.basename(app_path),
            'bundle_info': {},
            'entitlements': {},
            'code_signing': {},
            'embedded_profile': {},
            'required_profiles': {},
            'frameworks': [],
            'analysis_errors': [],
            'manual_review_warnings': []
        }

        try:
            # Extract bundle information
            results['bundle_info'] = self._extract_bundle_info(app_path)

            # Extract entitlements
            results['entitlements'] = self._extract_entitlements(app_path)

            # Get code signing information
            results['code_signing'] = self._extract_code_signing_info(app_path)

            # Check Rosetta requirements (after we have bundle ID from code signing)
            results['rosetta_info'] = self._check_rosetta_requirements(results['code_signing'])

            # Check for embedded provisioning profile
            results['embedded_profile'] = self._extract_embedded_profile(app_path)

            # Analyze linked frameworks
            results['frameworks'] = self._analyze_frameworks(app_path)

            # Determine required configuration profiles
            results['required_profiles'] = self._determine_required_profiles(results)

            # Log Rosetta information if available
            AppAnalyzer._log_rosetta_analysis_result(results.get('rosetta_info', {}))

        except Exception as e:
            logger.exception(f"Error analyzing application {app_path}")
            results['analysis_errors'].append(str(e))

        return results

    def _extract_bundle_info(self, app_path: str) -> dict[str, Any]:
        """Extract information from the app's Info.plist."""
        info_plist_path = os.path.join(app_path, 'Contents', self.INFO_PLIST)

        if not os.path.exists(info_plist_path):
            logger.warning(f"Info.plist not found at {info_plist_path}")
            return {}

        try:
            with open(info_plist_path, 'rb') as f:
                return plistlib.load(f)
        except Exception:
            logger.exception("Error reading Info.plist")
            return {}

    @staticmethod
    def _parse_entitlements_xml(stdout: str) -> dict[str, Any]:
        """Parse entitlements XML string; return empty dict on failure."""
        lines = stdout.strip().split('\n')
        xml_content = stdout.strip()
        if lines and lines[0].startswith('Executable='):
            xml_content = '\n'.join(lines[1:])
        xml_start = xml_content.find('<?xml')
        if xml_start != -1:
            xml_content = xml_content[xml_start:]
        elif xml_content.find('<plist') != -1:
            xml_start = xml_content.find('<plist')
            xml_header = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            )
            xml_content = xml_header + xml_content[xml_start:]
        if xml_content.strip():
            return plistlib.loads(xml_content.encode())
        return {}

    def _extract_entitlements(self, app_path: str) -> dict[str, Any]:
        """Extract entitlements from the application's code signature."""
        entitlements: dict[str, Any] = {}
        try:
            result = subprocess.run(
                [self.CODESIGN_PATH, '-d', '--entitlements', '-', '--xml', app_path],
                capture_output=True, text=True, check=False
            )
            if result.returncode != 0:
                err_msg = result.stderr.strip() if result.stderr else 'No error message'
                logger.debug(f"No entitlements found or failed to extract: {err_msg}")
            elif result.stdout.strip():
                try:
                    entitlements = self._parse_entitlements_xml(result.stdout)
                except Exception as e:
                    logger.warning(f"Could not parse the entitlements of {app_path}: {e}")
        except Exception as e:
            logger.debug(f"Error extracting entitlements: {e}")
        return entitlements

    def _extract_code_signing_info(self, app_path: str) -> dict[str, Any]:
        """Extract detailed code signing information."""
        try:
            # Get basic signing info
            result = subprocess.run(
                [self.CODESIGN_PATH, '-dv', app_path],
                capture_output=True,
                text=True,
                check=False
            )

            code_info = {
                'signed': result.returncode == 0,
                'details': result.stderr if result.stderr else '',
                'bundle_id': '',
                'team_id': '',
                'format': '',
                'architectures': [],
                'designated_requirement': ''
            }

            # Extract Bundle ID, Team ID, and Format from stderr output
            for line in result.stderr.splitlines():
                if line.startswith('Identifier='):
                    code_info['bundle_id'] = line.replace('Identifier=', '')
                elif self.TEAM_IDENTIFIER_PREFIX in line:
                    code_info['team_id'] = line.split(self.TEAM_IDENTIFIER_PREFIX)[1].strip()
                elif line.startswith('Format='):
                    code_info['format'] = line.replace('Format=', '')
                    # Extract architectures from Format line
                    code_info['architectures'] = self._parse_architectures_from_format(code_info['format'])

            # Capture the designated requirement verbatim from the binary's code signature
            req_result = subprocess.run(
                [self.CODESIGN_PATH, '-d', '--requirements', '-', app_path],
                capture_output=True,
                text=True,
                check=False
            )
            if req_result.returncode != 0:
                logger.debug(
                    "codesign --requirements failed for %s (exit %d): %s",
                    app_path, req_result.returncode, req_result.stderr.strip()
                )
            for line in req_result.stdout.splitlines():
                if line.startswith('designated =>'):
                    code_info['designated_requirement'] = line.split('=>', 1)[1].strip()
                    break

            return code_info

        except Exception:
            logger.exception("Error extracting code signing info")
            return {}

    @staticmethod
    def _parse_architectures_from_format(format_string: str) -> list[str]:
        """
        Parse architecture information from the Format field.

        Examples:
            'app bundle with Mach-O thin (x86_64)' -> ['x86_64']
            'app bundle with Mach-O universal (x86_64 arm64)' -> ['x86_64', 'arm64']
            'app bundle with Mach-O universal (x86_64 arm64e)' -> ['x86_64', 'arm64e']
            'app bundle with Mach-O thin (arm64)' -> ['arm64']

        Args:
            format_string: The Format string from codesign output

        Returns:
            list of architectures found in the format string
        """
        architectures = []

        if not format_string:
            return architectures

        # Look for architecture information in parentheses
        import re
        match = re.search(r'\(([^)]+)\)', format_string)
        if match:
            arch_string = match.group(1)
            # Split by whitespace to get individual architectures
            architectures = arch_string.split()
            logger.debug(f"Extracted architectures from format '{format_string}': {architectures}")

        return architectures

    @staticmethod
    def _check_rosetta_required_from_architecture(architectures: list[str]) -> dict[str, Any]:
        """
        Determine if Rosetta 2 is required based on architectures.

        Rosetta 2 is required on Apple Silicon (arm64) Macs if:
        - The app only has x86_64 or i386 architectures
        - The app does NOT include arm64 or arm64e architectures

        Args:
            architectures: list of architectures from codesign Format field

        Returns:
            Dictionary with Rosetta requirement information
        """
        rosetta_info = {
            'requires_rosetta': False,
            'detection_method': 'architecture',
            'detection_supported': True,
            'architectures': architectures,
            'rosetta_reason': None
        }

        if not architectures:
            rosetta_info['detection_supported'] = False
            rosetta_info['rosetta_reason'] = 'No architecture information available'
            return rosetta_info

        # Check if any ARM architectures are present
        has_arm = any(arch in ['arm64', 'arm64e', 'arm64_32'] for arch in architectures)
        has_intel = any(arch in ['x86_64', 'i386'] for arch in architectures)

        if has_arm:
            # Has ARM support - runs natively on Apple Silicon
            rosetta_info['requires_rosetta'] = False
            if has_intel:
                rosetta_info['rosetta_reason'] = (
                    f'Universal binary with native Apple Silicon support ({" ".join(architectures)})'
                )
            else:
                rosetta_info['rosetta_reason'] = f'Native Apple Silicon binary ({" ".join(architectures)})'
        elif has_intel:
            # Only Intel architectures - requires Rosetta 2 on Apple Silicon
            rosetta_info['requires_rosetta'] = True
            rosetta_info['rosetta_reason'] = (
                f'Intel-only binary ({" ".join(architectures)}) - requires Rosetta 2 on Apple Silicon'
            )
        else:
            # Unknown architecture
            rosetta_info['detection_supported'] = False
            rosetta_info['rosetta_reason'] = f'Unknown architectures: {" ".join(architectures)}'

        return rosetta_info

    @staticmethod
    def _extract_embedded_profile(app_path: str) -> dict[str, Any]:
        """Extract and analyze embedded provisioning profile if present."""
        profile_path = os.path.join(app_path, 'Contents', 'embedded.mobileprovision')

        if not os.path.exists(profile_path):
            return {}

        profile_info: dict[str, Any] = {}
        try:
            cmd_result = subprocess.run(
                ['/usr/bin/security', 'cms', '-D', '-i', profile_path],
                capture_output=True,
                text=True,
                check=False
            )

            if cmd_result.returncode != 0:
                logger.warning(f"Failed to extract embedded profile: {cmd_result.stderr}")
            else:
                profile_data = plistlib.loads(cmd_result.stdout.encode())
                entitlements = profile_data.get('Entitlements', {})
                provisioned_devices = profile_data.get('ProvisionedDevices', [])
                team_id = profile_data.get('TeamIdentifier', [''])[0]
                profile_info = {
                    'has_embedded_profile': True,
                    'entitlements': entitlements,
                    'provisioned_devices': provisioned_devices,
                    'team_id': team_id,
                    'creation_date': profile_data.get('CreationDate'),
                    'expiration_date': profile_data.get('ExpirationDate')
                }
        except Exception:
            logger.exception("Error extracting embedded profile")
        return profile_info

    @staticmethod
    def _log_rosetta_when_supported(rosetta_info: dict[str, Any]) -> None:
        """Log Rosetta status when detection was supported (Apple Silicon runtime path)."""
        if rosetta_info.get('requires_rosetta'):
            logger.info(f"🔄 Rosetta required: {rosetta_info.get('rosetta_reason', 'Unknown reason')}")
            if rosetta_info.get('rosetta_override'):
                logger.info(f"   Override type: {rosetta_info.get('rosetta_override')}")
            if not rosetta_info.get('has_native_version', True):
                logger.warning("⚠️  No native Apple Silicon version available")
        else:
            logger.info(f"✅ Runs natively on Apple Silicon: {rosetta_info.get('rosetta_reason', '')}")

    @staticmethod
    def _log_rosetta_analysis_result(rosetta_info: dict[str, Any]) -> None:
        """Log the result of Rosetta compatibility analysis."""
        detection_method = rosetta_info.get('detection_method')
        intel_methods = ('intel_system_skipped', 'intel_system_no_arch_info')
        if detection_method in intel_methods:
            if rosetta_info.get('detection_supported'):
                reason = rosetta_info.get('rosetta_reason', '')
                if '⚠️' in reason:
                    logger.warning(reason)
                else:
                    logger.info(f"ℹ️  {reason}")
            else:
                logger.debug("Intel system - no architecture information available")
        elif rosetta_info.get('detection_supported'):
            AppAnalyzer._log_rosetta_when_supported(rosetta_info)
        elif detection_method == 'system_profiler_unavailable':
            logger.debug("Rosetta detection not supported on this macOS version")
        elif detection_method in ('no_bundle_id', 'no_bundle_id_or_architecture'):
            logger.debug("Rosetta detection skipped - insufficient information available")

    def _check_rosetta_requirements(self, code_signing_info: dict[str, Any]) -> dict[str, Any]:
        """
        Check if an application requires Rosetta to run on Apple Silicon.

        Also checks architecture compatibility on Intel systems and warns if
        an ARM-only app is detected (which won't run on Intel).

        Uses architecture information from codesign Format field as the primary
        detection method, with system_profiler as a fallback for runtime detection.

        Args:
            code_signing_info: Code signing information containing bundle_id and architectures

        Returns:
            Dictionary containing Rosetta usage information
        """
        rosetta_info = {
            'requires_rosetta': False,
            'has_native_version': True,
            'rosetta_override': None,
            'rosetta_reason': None,
            'detection_method': None,
            'detection_supported': False
        }

        # Check system architecture
        import platform
        system_arch = platform.machine()
        is_apple_silicon = system_arch == 'arm64'

        # Always check architecture from codesign Format field
        architectures = code_signing_info.get('architectures', [])
        if architectures:
            has_arm = any(arch in ['arm64', 'arm64e', 'arm64_32'] for arch in architectures)
            has_intel = any(arch in ['x86_64', 'i386'] for arch in architectures)
            if is_apple_silicon:
                arch_info = self._check_rosetta_required_from_architecture(architectures)
                rosetta_info.update(arch_info)
                logger.debug(f"Architecture-based Rosetta detection: {arch_info['rosetta_reason']}")
            else:
                self._populate_intel_arch_info(rosetta_info, architectures, has_arm, has_intel)
        elif not is_apple_silicon:
            logger.debug(f"Intel system detected ({system_arch}) - no architecture information available")
            rosetta_info['detection_method'] = 'intel_system_no_arch_info'
        else:
            bundle_id = code_signing_info.get('bundle_id', '')
            if bundle_id:
                self._check_rosetta_via_system_profiler(rosetta_info, bundle_id)
            else:
                logger.debug("No bundle ID or architecture information available for Rosetta detection")
                rosetta_info['detection_method'] = 'no_bundle_id_or_architecture'
        return rosetta_info

    def _check_rosetta_via_system_profiler(self, rosetta_info: dict[str, Any], bundle_id: str) -> None:
        """Try system_profiler fallback for Rosetta detection; modifies rosetta_info in-place."""
        try:
            result = subprocess.run(
                ['system_profiler', 'SPRosettaDataType', '-xml'],
                capture_output=True, text=True, check=False
            )
            if result.returncode != 0:
                logger.debug("SPRosettaDataType not supported on this macOS version")
                rosetta_info['detection_method'] = 'system_profiler_unavailable'
                return
            rosetta_info['detection_supported'] = True
            rosetta_info['detection_method'] = 'system_profiler'
            rosetta_data = plistlib.loads(result.stdout.encode())
            app_entry = self._find_bundle_in_rosetta_data(rosetta_data, bundle_id)
            if app_entry:
                rosetta_info['requires_rosetta'] = True
                rosetta_info['has_native_version'] = app_entry.get('has_native_version', True)
                rosetta_info['rosetta_reason'] = app_entry.get('rosetta_fallback_reason', '')
                rosetta_info['rosetta_override'] = app_entry.get('rosetta_override_type', '')
                logger.info(f"🔍 Rosetta info for {bundle_id}:")
                logger.info(f"  - Requires Rosetta: {rosetta_info['requires_rosetta']}")
                logger.info(f"  - Has Native Version: {rosetta_info['has_native_version']}")
                if rosetta_info['rosetta_reason']:
                    logger.info(f"  - Reason: {rosetta_info['rosetta_reason']}")
                if rosetta_info['rosetta_override']:
                    logger.info(f"  - Override Type: {rosetta_info['rosetta_override']}")
            else:
                logger.debug(f"Bundle ID {bundle_id} not found in Rosetta data - likely native")
                rosetta_info['requires_rosetta'] = False
        except Exception:
            logger.exception("Error checking Rosetta requirements")
            rosetta_info['detection_method'] = 'error'

    @staticmethod
    def _populate_intel_arch_info(
        rosetta_info: dict[str, Any], architectures: list[str], has_arm: bool, has_intel: bool
    ) -> None:
        """Fill rosetta_info with Intel-system architecture analysis (modifies dict in-place)."""
        rosetta_info['detection_method'] = 'architecture'
        rosetta_info['detection_supported'] = True
        rosetta_info['architectures'] = architectures
        arch_str = " ".join(architectures)
        if has_arm and not has_intel:
            rosetta_info['requires_rosetta'] = False
            rosetta_info['rosetta_reason'] = f'⚠️  ARM-only binary ({arch_str}) - will NOT run on Intel systems'
            logger.warning(f"ARM-only app detected on Intel system: {arch_str}")
        elif has_intel:
            if has_arm:
                rosetta_info['rosetta_reason'] = f'Universal binary ({arch_str}) - runs on both Intel and Apple Silicon'
            else:
                rosetta_info['rosetta_reason'] = (
                    f'Intel binary ({arch_str}) - runs natively on Intel,'
                    ' requires Rosetta 2 on Apple Silicon'
                )
        else:
            rosetta_info['rosetta_reason'] = f'Unknown architectures: {arch_str}'
        logger.debug(f"Architecture check on Intel system: {rosetta_info['rosetta_reason']}")

    @staticmethod
    def _find_bundle_in_rosetta_data(rosetta_data: list[dict[str, Any]], bundle_id: str) -> dict[str, Any] | None:
        """Search the 4-level nested Rosetta data tree for an entry matching bundle_id."""
        for item in rosetta_data:
            for rosetta_item in item.get('_items', []):
                for developer in rosetta_item.get('_items', []):
                    entry = next(
                        (e for e in developer.get('_items', [])
                         if bundle_id in (e.get('primary_process_bundle_id', ''), e.get('responsible_bundle_id', ''))),
                        None
                    )
                    if entry:
                        return entry
        return None

    def _analyze_frameworks(self, app_path: str) -> list[str]:
        """Analyze linked frameworks to detect usage patterns."""
        executable_path = self._find_main_executable(app_path)
        if not executable_path:
            return []
        frameworks: list[str] = []
        try:
            result = subprocess.run(
                ['/usr/bin/otool', '-L', executable_path],
                capture_output=True,
                text=True,
                check=False
            )
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    line = line.strip()
                    if '.framework' in line:
                        framework_name = os.path.basename(line.split('(')[0].strip())
                        frameworks.append(framework_name)
            else:
                logger.warning(f"Failed to analyze frameworks: {result.stderr}")
        except Exception:
            logger.exception("Error analyzing frameworks")
        return frameworks

    def _find_main_executable(self, app_path: str) -> str | None:
        """Find the main executable of the application."""
        info_plist_path = os.path.join(app_path, 'Contents', self.INFO_PLIST)

        if not os.path.exists(info_plist_path):
            return None

        try:
            with open(info_plist_path, 'rb') as f:
                info = plistlib.load(f)

            executable_name = str_value(info, 'CFBundleExecutable')
            if executable_name:
                executable_path = os.path.join(app_path, 'Contents', 'MacOS', executable_name)
                if os.path.exists(executable_path):
                    return executable_path

        except Exception:
            logger.exception("Error finding main executable")

        return None

    def _detect_pppc_requirements(
        self, analysis_results: dict[str, Any], all_entitlements: dict[str, Any],
        *, uses_file_provider: bool
    ) -> list[dict[str, Any]]:
        """Detect PPPC (Privacy Preferences Policy Control) requirements.

        Args:
            analysis_results: Complete analysis results dictionary
            all_entitlements: Combined entitlements from code signature and embedded profile
            uses_file_provider: True if the app is a File Provider (needs FileProviderPresence)

        Returns:
            list of PPPC requirement dictionaries
        """
        pppc: list[dict[str, Any]] = []
        bundle_id = analysis_results.get('code_signing', {}).get('bundle_id', '')
        team_id = analysis_results.get('code_signing', {}).get('team_id', '')

        # Check for PPPC requirements (only allowable permissions)
        pppc_found = []
        for entitlement, service in self.ALLOWABLE_PPPC_ENTITLEMENTS.items():
            if entitlement in all_entitlements:
                pppc_found.append(entitlement)
                pppc.append({
                    'service': service,
                    'entitlement': entitlement,
                    'bundle_id': bundle_id,
                    'team_id': team_id
                })
        if pppc_found:
            logger.info(f"  ✅ PPPC entitlements found: {pppc_found}")
        else:
            logger.debug("  - No PPPC entitlements found")

        # Check for deny-only PPPC entitlements (Camera, Microphone — MDM can only Deny these)
        pppc.extend(self._collect_deny_only_pppc(all_entitlements, bundle_id, team_id))

        # FileProviderPresence lets a File Provider app see when the user is using its files
        # (apps reading other File Providers' files are caught via NSFileProviderDomainUsageDescription)
        if uses_file_provider:
            pppc.append({
                'service': 'FileProviderPresence',
                'entitlement': 'file-provider',
                'bundle_id': bundle_id,
                'team_id': team_id,
                'detection_reason': 'App has a File Provider entitlement or extension'
            })
            logger.info("  ✅ FileProviderPresence needed (app has a File Provider entitlement or extension)")

        # Enhanced detection based on frameworks and patterns (not hardcoded apps)
        bundle_info = analysis_results.get('bundle_info', {})
        frameworks = analysis_results.get('frameworks', [])

        # Check Info.plist for additional PPPC indicators
        info_plist_pppc = self._check_info_plist_for_pppc(bundle_info, bundle_id, team_id)
        if info_plist_pppc:
            pppc.extend(info_plist_pppc)
            logger.info(f"  ✅ Info.plist PPPC indicators found: {[req['service'] for req in info_plist_pppc]}")

        # Detect requirements based on linked frameworks and patterns
        framework_based_pppc = self._get_framework_based_pppc_requirements(analysis_results, frameworks)
        if framework_based_pppc:
            pppc.extend(framework_based_pppc)
            logger.info(
                f"  ✅ Framework-based PPPC requirements added:"
                f" {[req['service'] for req in framework_based_pppc]}"
            )

        # Heuristic detection: Apps with AppleEvents often need Accessibility to control UI elements
        has_apple_events = (
            'NSAppleEventsUsageDescription' in bundle_info
            or self.ENTITLEMENT_APPLE_EVENTS in all_entitlements
        )
        if has_apple_events and not any(req['service'] == 'Accessibility' for req in pppc):
            pppc.append({
                'service': 'Accessibility',
                'entitlement': 'heuristic-apple-events-accessibility',
                'bundle_id': bundle_id,
                'team_id': team_id,
                'detection_reason': 'Apps with AppleEvents typically need Accessibility to control UI elements'
            })
            logger.info("  ✅ Accessibility likely needed (heuristic: AppleEvents permission detected)")

        # Deduplicate PPPC requirements within this single app
        if pppc:
            pppc = AppAnalyzer._deduplicate_pppc_requirements(pppc)
            logger.info(f"  ✅ PPPC requirements after deduplication: {[req['service'] for req in pppc]}")

        # Warn if no PPPC requirements detected but Info.plist or frameworks suggest the app might need some
        if not pppc and (frameworks or bundle_info):
            app_name = os.path.basename(analysis_results.get('app_path', ''))
            warning_msg = (
                f"No PPPC requirements detected - consider manual review of {app_name}"
                " for potential privacy permissions"
            )
            logger.warning(f"  ⚠️  {warning_msg}")
            analysis_results['manual_review_warnings'].append({
                'type': 'pppc',
                'message': warning_msg,
                'app_name': app_name
            })

        return pppc

    def _collect_deny_only_pppc(
        self, all_entitlements: dict[str, Any], bundle_id: str, team_id: str
    ) -> list[dict[str, Any]]:
        """Collect deny-only PPPC entries (Camera, Microphone)."""
        deny_pppc: list[dict[str, Any]] = []
        deny_found: list[str] = []
        for entitlement, service in self.DENY_ONLY_PPPC_ENTITLEMENTS.items():
            if service not in ProfileTemplates.PPPC_SERVICE_MAP:
                logger.error(
                    f"DENY_ONLY_PPPC_ENTITLEMENTS service '{service}' has no entry in "
                    f"ProfileTemplates.PPPC_SERVICE_MAP — deny profile cannot be generated"
                )
                continue
            if entitlement in all_entitlements:
                deny_found.append(entitlement)
                deny_pppc.append({
                    'service': service,
                    'entitlement': entitlement,
                    'allowed': False,
                    'bundle_id': bundle_id,
                    'team_id': team_id,
                })
        if deny_found:
            logger.info(f"  ✅ Deny-only PPPC entitlements found: {deny_found}")
        return deny_pppc

    @staticmethod
    def _deduplicate_pppc_requirements(pppc: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Remove duplicate PPPC requirements by (service, bundle_id, team_id) key."""
        seen_services: set[tuple[str, str, str]] = set()
        deduplicated: list[dict[str, Any]] = []
        for req in pppc:
            service_key = (req['service'], req['bundle_id'], req['team_id'])
            if service_key not in seen_services:
                seen_services.add(service_key)
                deduplicated.append(req)
            else:
                logger.debug(
                    f"  🔄 Deduplicating {req['service']} service for {req['bundle_id']}"
                    " (same app detected via multiple methods)"
                )
        return deduplicated

    def _detect_notification_requirements(
        self, analysis_results: dict[str, Any], all_entitlements: dict[str, Any], frameworks: list[str]
    ) -> bool:
        """Detect notification requirements.

        Args:
            analysis_results: Complete analysis results dictionary
            all_entitlements: Combined entitlements from code signature and embedded profile
            frameworks: list of linked frameworks

        Returns:
            True if notification requirements detected, False otherwise
        """
        bundle_info = analysis_results.get('bundle_info', {})

        # Check for notifications (UserNotifications framework, notification entitlements, or Info.plist keys)
        notification_indicators = [
            'UserNotifications.framework' in frameworks,
            'com.apple.developer.usernotifications.communication' in all_entitlements,
            'com.apple.developer.usernotifications.time-sensitive' in all_entitlements
        ]

        # Check Info.plist for notification-related keys
        info_plist_notification_indicators = self._check_info_plist_for_notifications(bundle_info)
        if info_plist_notification_indicators:
            notification_indicators.extend(info_plist_notification_indicators)
            logger.info(f"  ✅ Info.plist notification indicators found: {info_plist_notification_indicators}")

        # Heuristic detection: Apps with media permissions or automation often send notifications
        # Check for usage description keys that suggest interactive apps that likely send notifications
        if not any(notification_indicators):
            notification_usage_keys = [
                'NSCameraUsageDescription',
                'NSMicrophoneUsageDescription',
                'NSAppleEventsUsageDescription',
                'NSLocationWhenInUseUsageDescription',
                'NSLocationAlwaysUsageDescription',
                'NSCalendarsUsageDescription',
                'NSRemindersUsageDescription'
            ]

            for key in notification_usage_keys:
                if key in bundle_info:
                    notification_indicators.append(True)
                    logger.info(f"  ✅ Notification likely needed (heuristic: {key} suggests interactive app)")
                    break

        if any(notification_indicators):
            logger.info("  ✅ Notification requirements detected")
            return True
        else:
            logger.debug("  - No notification requirements found")
            return False

    def _check_network_extension_entitlements(
        self, all_entitlements: dict[str, Any], analysis_results: dict[str, Any]
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Check for network extension entitlements that can be system extensions."""
        system_extensions = []
        system_ext_found = []

        network_ext_entitlement = all_entitlements.get(self.ENTITLEMENT_NETWORK_EXTENSION)
        if not network_ext_entitlement:
            return system_extensions, system_ext_found

        code_signing = analysis_results.get('code_signing', {})

        if isinstance(network_ext_entitlement, list):
            system_ext_types = [
                'packet-tunnel-provider-systemextension',
                'app-proxy-provider-systemextension',
                'dns-proxy-systemextension'
            ]
            found_system_types = [t for t in system_ext_types if t in network_ext_entitlement]
            if found_system_types:
                system_ext_found.append(f'{self.ENTITLEMENT_NETWORK_EXTENSION}: {found_system_types}')
                system_extensions.append({
                    'entitlement': self.ENTITLEMENT_NETWORK_EXTENSION,
                    'capabilities': found_system_types,
                    'team_id': code_signing.get('team_id', ''),
                    'bundle_id': code_signing.get('bundle_id', '')
                })
        else:
            system_ext_found.append(self.ENTITLEMENT_NETWORK_EXTENSION)
            system_extensions.append({
                'entitlement': self.ENTITLEMENT_NETWORK_EXTENSION,
                'team_id': code_signing.get('team_id', ''),
                'bundle_id': code_signing.get('bundle_id', '')
            })

        return system_extensions, system_ext_found

    def _apply_framework_fallback(
        self, system_extensions: list[dict[str, Any]], frameworks: list[str], analysis_results: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Apply framework-based fallback detection for system extensions."""
        if system_extensions:
            return system_extensions

        system_ext_detected = self._detect_system_extension_capability(frameworks)
        if system_ext_detected:
            logger.info(f"  ✅ System extension capability detected via frameworks: {system_ext_detected}")
            code_signing = analysis_results.get('code_signing', {})
            return [{
                'entitlement': 'framework-detected',
                'detection_method': system_ext_detected,
                'team_id': code_signing.get('team_id', ''),
                'bundle_id': code_signing.get('bundle_id', '')
            }]
        return []

    def _apply_systemctl_fallback(
        self, system_extensions: list[dict[str, Any]], analysis_results: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Apply systemextensionsctl fallback detection."""
        if system_extensions:
            return system_extensions

        code_signing = analysis_results.get('code_signing', {})
        system_ext_found_via_ctl = self._detect_system_extensions_via_systemctl(
            code_signing.get('team_id', ''),
            code_signing.get('bundle_id', '')
        )

        if system_ext_found_via_ctl:
            logger.info(
                f"  ✅ System extensions detected via systemextensionsctl: {len(system_ext_found_via_ctl)} found"
            )
            result = []
            for ext_info in system_ext_found_via_ctl:
                result.append({
                    'entitlement': 'systemctl-detected',
                    'detection_method': ext_info['detection_method'],
                    'extension_bundle_id': ext_info['bundle_id'],
                    'extension_type': ext_info['extension_type'],
                    'team_id': ext_info['team_id'],
                    'bundle_id': code_signing.get('bundle_id', '')
                })
            return result
        return []

    def _detect_system_extension_requirements(
        self, analysis_results: dict[str, Any], all_entitlements: dict[str, Any], frameworks: list[str]
    ) -> list[dict[str, Any]]:
        """Detect system extension requirements.

        Args:
            analysis_results: Complete analysis results dictionary
            all_entitlements: Combined entitlements from code signature and embedded profile
            frameworks: list of linked frameworks

        Returns:
            list of system extension requirement dictionaries
        """
        system_extensions = []
        system_ext_found = []
        app_path = analysis_results.get('app_path', '')
        code_signing = analysis_results.get('code_signing', {})

        logger.info("🔍 DEBUG: Checking for system extensions in entitlements")
        logger.info(f"🔍 DEBUG: Looking for '{self.ENTITLEMENT_SYSTEM_EXT_INSTALL}'")
        logger.info(f"🔍 DEBUG: Looking for '{self.ENTITLEMENT_NETWORK_EXTENSION}'")

        # Check for system extension install entitlement
        if self.ENTITLEMENT_SYSTEM_EXT_INSTALL in all_entitlements:
            system_ext_found.append(self.ENTITLEMENT_SYSTEM_EXT_INSTALL)
            system_extensions.append({
                'entitlement': self.ENTITLEMENT_SYSTEM_EXT_INSTALL,
                'team_id': code_signing.get('team_id', ''),
                'bundle_id': code_signing.get('bundle_id', '')
            })

        # Check for networking extensions
        net_exts, net_found = self._check_network_extension_entitlements(all_entitlements, analysis_results)
        system_extensions.extend(net_exts)
        system_ext_found.extend(net_found)

        # Check for other system extension entitlements
        for entitlement in self.SYSTEM_EXTENSION_ENTITLEMENTS:
            if entitlement in all_entitlements and entitlement != self.ENTITLEMENT_NETWORK_EXTENSION:
                system_ext_found.append(entitlement)
                system_extensions.append({
                    'entitlement': entitlement,
                    'team_id': code_signing.get('team_id', ''),
                    'bundle_id': code_signing.get('bundle_id', '')
                })

        if system_ext_found:
            logger.info(f"  ✅ System extension entitlements found: {system_ext_found}")
        else:
            logger.debug("  - No system extension entitlements found")

        # Apply fallback detection methods
        system_extensions = (
            self._apply_framework_fallback(system_extensions, frameworks, analysis_results)
            or system_extensions
        )
        system_extensions = self._apply_systemctl_fallback(system_extensions, analysis_results) or system_extensions

        # Look for system extensions within the app bundle
        if system_extensions:
            extension_data = self._find_system_extensions(app_path)
            if extension_data:
                analysis_results['system_extension_bundles'] = extension_data
                logger.info(f"  ✅ Found {len(extension_data)} system extension(s)")

        # Warn if no system extensions detected but frameworks suggest they might be needed
        if not system_extensions and frameworks:
            app_name = os.path.basename(app_path)
            warning_msg = (
                f"No system extension requirements detected - consider manual review of {app_name}"
                " for potential system-level capabilities"
            )
            logger.debug(f"  ⚠️  {warning_msg}")
            analysis_results['manual_review_warnings'].append({
                'type': 'system_extensions',
                'message': warning_msg,
                'app_name': app_name
            })

        return system_extensions

    def _detect_kernel_extension_requirements(
        self, analysis_results: dict[str, Any], all_entitlements: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Detect kernel extension requirements.

        Args:
            analysis_results: Complete analysis results dictionary
            all_entitlements: Combined entitlements from code signature and embedded profile

        Returns:
            list of kernel extension requirement dictionaries
        """
        kernel_extensions = []
        kernel_ext_found = []
        frameworks = analysis_results.get('frameworks', [])
        app_path = analysis_results.get('app_path', '')

        for entitlement in self.KERNEL_EXTENSION_IDENTIFIERS:
            if entitlement in all_entitlements:
                kernel_ext_found.append(entitlement)
                kernel_extensions.append({
                    'entitlement': entitlement,
                    'team_id': analysis_results.get('code_signing', {}).get('team_id', ''),
                    'bundle_id': analysis_results.get('code_signing', {}).get('bundle_id', '')
                })

        if kernel_ext_found:
            logger.info(f"  ✅ Kernel extension entitlements found: {kernel_ext_found}")
        else:
            logger.debug("  - No kernel extension entitlements found")

        # Warn if no kernel extensions detected but frameworks suggest they might be needed
        if not kernel_extensions and frameworks:
            app_name = os.path.basename(app_path)
            warning_msg = (
                f"No kernel extension requirements detected - consider manual review of {app_name}"
                " for potential hardware/driver needs"
            )
            logger.debug(f"  ⚠️  {warning_msg}")
            analysis_results['manual_review_warnings'].append({
                'type': 'kernel_extensions',
                'message': warning_msg,
                'app_name': app_name
            })

        return kernel_extensions

    def _detect_cf_from_entitlements(self, all_entitlements: dict[str, Any]) -> tuple[bool, list[str]]:
        """Check all_entitlements for content filter indicators; return (is_required, found_list)."""
        is_required = False
        content_filter_found: list[str] = []
        network_ext_entitlement = all_entitlements.get(self.ENTITLEMENT_NETWORK_EXTENSION)
        if network_ext_entitlement:
            if isinstance(network_ext_entitlement, list):
                cf_types = ['content-filter-provider-systemextension', 'content-filter-provider']
                found_filter_types = [t for t in cf_types if t in network_ext_entitlement]
                if found_filter_types:
                    content_filter_found.append(f'{self.ENTITLEMENT_NETWORK_EXTENSION}: {found_filter_types}')
                    is_required = True
            else:
                content_filter_found.append(self.ENTITLEMENT_NETWORK_EXTENSION)
                is_required = True
        for entitlement in self.CONTENT_FILTER_ENTITLEMENTS:
            if entitlement in all_entitlements and entitlement != self.ENTITLEMENT_NETWORK_EXTENSION:
                content_filter_found.append(entitlement)
                is_required = True
        return is_required, content_filter_found

    def _detect_content_filter_requirements(
        self, analysis_results: dict[str, Any], all_entitlements: dict[str, Any], frameworks: list[str]
    ) -> tuple[bool, list[dict[str, Any]]]:
        """Detect content filter requirements."""
        extension_data: list[dict[str, Any]] = []
        app_path = analysis_results.get('app_path', '')

        is_required, content_filter_found = self._detect_cf_from_entitlements(all_entitlements)

        if content_filter_found:
            logger.info(f"  ✅ Content filter entitlements found: {content_filter_found}")
        else:
            logger.debug("  - No content filter entitlements found")

        # Enhanced content filter detection based on frameworks and patterns
        if not is_required:
            logger.debug("  - No content filter entitlements found, checking framework-based detection")
            content_filter_detected = self._detect_content_filter_capability(frameworks)
            if content_filter_detected:
                is_required = True
                logger.info(f"  ✅ Content filter capability detected via frameworks: {content_filter_detected}")

        # Content filter detection using systemextensionsctl as final fallback
        if not is_required:
            content_filter_found_via_ctl = self._detect_content_filter_via_systemctl(
                analysis_results.get('code_signing', {}).get('team_id', ''),
                analysis_results.get('code_signing', {}).get('bundle_id', '')
            )
            if content_filter_found_via_ctl:
                is_required = True
                logger.info(
                    f"  ✅ Content filter capability detected via systemextensionsctl:"
                    f" {content_filter_found_via_ctl}"
                )

        # Look for content filter extensions within the app bundle
        if is_required:
            extension_data = self._find_content_filter_extensions(app_path)
            if extension_data:
                logger.info(f"  ✅ Found {len(extension_data)} content filter extension(s)")

        # Warn if no content filter detected but frameworks suggest it might be needed
        if not is_required and frameworks:
            app_name = os.path.basename(app_path)
            warning_msg = (
                f"No content filter requirements detected - consider manual review of {app_name}"
                " for potential network filtering capabilities"
            )
            logger.debug(f"  ⚠️  {warning_msg}")
            analysis_results['manual_review_warnings'].append({
                'type': 'content_filter',
                'message': warning_msg,
                'app_name': app_name
            })

        return (is_required, extension_data)

    def _detect_screen_recording_requirements(
        self, analysis_results: dict[str, Any], all_entitlements: dict[str, Any], frameworks: list[str]
    ) -> bool:
        """Detect screen recording requirements.

        Args:
            analysis_results: Complete analysis results dictionary
            all_entitlements: Combined entitlements from code signature and embedded profile
            frameworks: list of linked frameworks

        Returns:
            True if screen recording requirements detected, False otherwise
        """
        is_required = False
        screen_rec_found = []
        bundle_info = analysis_results.get('bundle_info', {})

        for entitlement in self.SCREEN_RECORDING_ENTITLEMENTS:
            if entitlement in all_entitlements:
                screen_rec_found.append(entitlement)
                is_required = True
                break

        # Check Info.plist for screen recording indicators
        if not is_required:
            info_plist_screen_rec = self._check_info_plist_for_screen_recording(bundle_info)
            if info_plist_screen_rec:
                is_required = True
                logger.info(f"  ✅ Info.plist screen recording indicators found: {info_plist_screen_rec}")

        if not is_required:
            is_required = AppAnalyzer._check_frameworks_for_screen_recording(frameworks)

        if screen_rec_found:
            logger.info(f"  ✅ Screen recording entitlements found: {screen_rec_found}")
        elif is_required:
            logger.info("  ✅ Screen recording requirements detected from framework/heuristic analysis")
        else:
            logger.debug("  - No screen recording entitlements found")

        return is_required

    def _detect_login_item_requirements(
        self, analysis_results: dict[str, Any], all_entitlements: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Detect login item requirements.

        Args:
            analysis_results: Complete analysis results dictionary
            all_entitlements: Combined entitlements from code signature and embedded profile

        Returns:
            list of login item requirement dictionaries
        """
        login_items = []
        login_items_found = []
        bundle_id = analysis_results.get('code_signing', {}).get('bundle_id', '')
        team_id = analysis_results.get('code_signing', {}).get('team_id', '')
        bundle_info = analysis_results.get('bundle_info', {})

        for entitlement in self.LOGIN_ITEMS_ENTITLEMENTS:
            if entitlement in all_entitlements:
                login_items_found.append(entitlement)
                login_items.append({
                    'entitlement': entitlement,
                    'bundle_id': bundle_id,
                    'team_id': team_id
                })

        # Check Info.plist for login item indicators
        info_plist_login_items = self._check_info_plist_for_login_items(bundle_info, bundle_id, team_id)
        if info_plist_login_items:
            login_items.extend(info_plist_login_items)
            logger.info("  ✅ Info.plist login item indicators found")

        if login_items_found:
            logger.info(f"  ✅ Login item entitlements found: {login_items_found}")
        elif info_plist_login_items:
            logger.info("  ✅ Login item requirements detected from Info.plist")
        else:
            logger.debug("  - No login item entitlements found")

        return login_items

    @staticmethod
    def _check_frameworks_for_screen_recording(frameworks: list[str]) -> bool:
        """Return True if any linked framework indicates screen recording capability."""
        screen_rec_frameworks = {
            'ScreenCaptureKit.framework',
            'ReplayKit.framework',
            'CoreGraphics.framework',
        }
        for framework in frameworks:
            if framework in screen_rec_frameworks:
                logger.info(f"  ✅ Screen recording framework detected: {framework}")
                return True
        return False

    def _detect_file_provider_requirements(
        self, analysis_results: dict[str, Any], all_entitlements: dict[str, Any]
    ) -> bool:
        """Detect whether the app uses File Provider sync, requiring a fileproviderd profile.

        Checks for the file provider domain-name entitlement and for File Provider
        extension bundles (.appex with a fileprovider extension point ID).

        Args:
            analysis_results: Complete analysis results dictionary
            all_entitlements: Combined entitlements from code signature and embedded profile

        Returns:
            True if File Provider auto-enablement profile is needed
        """
        if self.FILE_PROVIDER_ENTITLEMENT in all_entitlements:
            logger.info(f"  ✅ File Provider entitlement found: {self.FILE_PROVIDER_ENTITLEMENT}")
            return True

        app_path = analysis_results.get('app_path', '')
        return bool(app_path) and self._has_file_provider_extension(app_path)

    def _has_file_provider_extension(self, app_path: str) -> bool:
        """Check whether the app bundle contains a File Provider extension (.appex)."""
        extension_dirs = [
            os.path.join(app_path, 'Contents', 'PlugIns'),
            os.path.join(app_path, 'Contents', 'Extensions'),
        ]
        for ext_dir in extension_dirs:
            if self._ext_dir_has_file_provider(ext_dir):
                return True
        return False

    def _ext_dir_has_file_provider(self, ext_dir: str) -> bool:
        """Return True if any .appex in ext_dir has a File Provider extension point ID."""
        if not os.path.exists(ext_dir):
            return False
        try:
            for item in os.listdir(ext_dir):
                if not item.endswith(self.APP_EXTENSION_SUFFIX):
                    continue
                info_plist_path = os.path.join(ext_dir, item, 'Contents', self.INFO_PLIST)
                if not os.path.exists(info_plist_path):
                    continue
                try:
                    with open(info_plist_path, 'rb') as f:
                        ext_info = plistlib.load(f)
                    ext_point_id = str_value(dict_value(ext_info, 'NSExtension'), 'NSExtensionPointIdentifier')
                    if ext_point_id in self.FILE_PROVIDER_EXTENSION_POINT_IDS:
                        logger.info(f"  ✅ File Provider extension found: {item} ({ext_point_id})")
                        return True
                except Exception as e:
                    logger.debug(f"    Error reading extension Info.plist at {info_plist_path}: {e}")
        except Exception as e:
            logger.debug(f"  Error scanning extensions directory at {ext_dir}: {e}")
        return False

    def _determine_required_profiles(self, analysis_results: dict[str, Any]) -> dict[str, Any]:
        """Determine which configuration profiles are required based on analysis."""
        required = {
            'pppc': [],
            'notifications': False,
            'system_extensions': [],
            'kernel_extensions': [],
            'content_filter': False,
            'screen_recording': False,
            'managed_login_items': [],
            'file_provider_auto_enablement': False,
        }

        # Extract analysis components
        entitlements = analysis_results.get('entitlements', {})
        embedded_entitlements = analysis_results.get('embedded_profile', {}).get('entitlements', {})
        frameworks = analysis_results.get('frameworks', [])
        app_path = analysis_results.get('app_path', '')
        app_name = analysis_results.get('app_name', 'Unknown')

        # Initial logging
        logger.debug(f"Analyzing requirements for {os.path.basename(app_path)}")
        logger.debug(f"Found {len(entitlements)} entitlements")
        logger.debug(f"Found {len(embedded_entitlements)} embedded entitlements")
        logger.debug(f"Found {len(frameworks)} frameworks")

        # Debug log entitlement keys for troubleshooting
        if embedded_entitlements:
            logger.info(f"🔍 Embedded entitlements keys: {list(embedded_entitlements.keys())}")
        if entitlements:
            logger.info(f"🔍 Code signature entitlements keys: {list(entitlements.keys())}")

        # Log what we're analyzing for debugging
        logger.debug(f"Analyzing {app_name} for configuration profile requirements:")
        logger.debug(f"  - Code signature entitlements: {len(entitlements)} found")
        logger.debug(f"  - Embedded profile entitlements: {len(embedded_entitlements)} found")
        logger.debug(f"  - Linked frameworks: {len(frameworks)} found")

        # Combine entitlements from code signature and embedded profile
        all_entitlements = {**entitlements, **embedded_entitlements}

        # Log all entitlements for debugging
        if all_entitlements:
            logger.debug(f"  - All entitlements found: {list(all_entitlements.keys())}")
            # Log specific entitlements we're looking for
            network_ext = all_entitlements.get(self.ENTITLEMENT_NETWORK_EXTENSION)
            if network_ext:
                logger.info(f"  🔍 Found networking entitlement: {network_ext}")

            sys_ext_install = all_entitlements.get(self.ENTITLEMENT_SYSTEM_EXT_INSTALL)
            if sys_ext_install:
                logger.info(f"  🔍 Found system extension install entitlement: {sys_ext_install}")
        else:
            logger.debug("  - No entitlements found")

        # Call helper methods to detect each profile type
        # Must run before the PPPC detection: a File Provider app also needs FileProviderPresence
        uses_file_provider = self._detect_file_provider_requirements(analysis_results, all_entitlements)
        required['file_provider_auto_enablement'] = uses_file_provider
        required['pppc'] = self._detect_pppc_requirements(
            analysis_results, all_entitlements, uses_file_provider=uses_file_provider
        )
        required['notifications'] = self._detect_notification_requirements(
            analysis_results, all_entitlements, frameworks
        )
        required['system_extensions'] = self._detect_system_extension_requirements(
            analysis_results, all_entitlements, frameworks
        )
        # _detect_system_extension_requirements writes extension bundles onto analysis_results
        # as a side effect; propagate them so profile_generator can build NonRemovableFromUISystemExtensions.
        required['system_extension_bundles'] = analysis_results.get('system_extension_bundles', [])
        required['kernel_extensions'] = self._detect_kernel_extension_requirements(analysis_results, all_entitlements)

        content_filter_result = self._detect_content_filter_requirements(analysis_results, all_entitlements, frameworks)
        required['content_filter'] = content_filter_result[0]
        if content_filter_result[1]:  # extension_data
            required['content_filter_extensions'] = content_filter_result[1]

        required['screen_recording'] = self._detect_screen_recording_requirements(
            analysis_results, all_entitlements, frameworks
        )
        required['managed_login_items'] = self._detect_login_item_requirements(analysis_results, all_entitlements)

        # Summary logging
        total_profiles_needed = (
            len(required['pppc'])
            + (1 if required['notifications'] else 0)
            + len(required['system_extensions'])
            + len(required['kernel_extensions'])
            + (1 if required['content_filter'] else 0)
            + (1 if required['screen_recording'] else 0)
            + len(required['managed_login_items'])
            + (1 if required['file_provider_auto_enablement'] else 0)
        )

        if total_profiles_needed > 0:
            logger.info(f"  📋 Total configuration profiles needed: {total_profiles_needed}")
        else:
            logger.debug(f"  ℹ️  No configuration profiles needed for {app_name}")

        return required

    @staticmethod
    def _get_dragged_app_path() -> str | None:
        """Get and validate dragged application path from user input."""
        print("\nDrag and drop an application here (or press Enter to finish):")
        app_path = input().strip()

        if not app_path:
            return None

        import re
        app_path = app_path.strip('"').strip("'")
        app_path = re.sub(r'\\(.)', r'\1', app_path)

        if not os.path.exists(app_path):
            print(f"❌ Error: Application not found at {app_path}")
        elif not app_path.endswith('.app'):
            print(f"❌ Error: Not an application bundle: {app_path}")
        else:
            return app_path
        # Not found or not an .app: return "" so the caller prompts again
        return ""

    @staticmethod
    def _display_profile_requirements(required: dict[str, Any]) -> bool:
        """Display detected profile requirements."""
        detected_any = False

        if required.get('pppc'):
            print(f"📋 PPPC Requirements: {len(required['pppc'])} detected")
            detected_any = True

        if required.get('notifications'):
            print("🔔 Notifications: Required")
            detected_any = True

        if required.get('system_extensions'):
            detected_any = True

        if required.get('kernel_extensions'):
            print(f"⚙️  Kernel Extensions: {len(required['kernel_extensions'])} detected")
            detected_any = True

        if required.get('content_filter'):
            print("🌐 Content Filter: Required")
            detected_any = True

        if required.get('screen_recording'):
            print("📺 Screen Recording: Required")
            detected_any = True

        if required.get('managed_login_items'):
            print(f"🚀 Managed Login Items: {len(required['managed_login_items'])} detected")
            detected_any = True

        if not detected_any:
            print("ℹ️  No configuration profile requirements detected")

        return detected_any

    def analyze_dragged_applications(self) -> list[dict[str, Any]]:
        """
        Interactive method to allow user to drag and drop applications for analysis.

        Returns:
            list of analysis results for all dragged applications
        """
        print("\nConfiguration Profile Generation")
        print("================================")
        print("Drag and drop applications to analyze for configuration profile requirements.")
        print("This will detect PPPC, System Extensions, Notifications, and other requirements.")

        results = []

        while True:
            try:
                app_path = self._get_dragged_app_path()

                # None means user pressed Enter to finish
                if app_path is None:
                    break

                # Empty string means validation failed, retry
                if app_path == "":
                    continue

                print(f"\n🔍 Analyzing: {os.path.basename(app_path)}")
                print("-" * 50)

                analysis = self.analyze_application(app_path)

                if analysis.get('analysis_errors'):
                    print("⚠️  Analysis completed with errors:")
                    for error in analysis['analysis_errors']:
                        print(f"   - {error}")
                else:
                    print("✅ Analysis completed successfully")

                # Display detected requirements
                required = analysis.get('required_profiles', {})
                self._display_profile_requirements(required)

                results.append(analysis)

            except KeyboardInterrupt:
                print("\n\nAnalysis cancelled by user")
                break
            except Exception as e:
                print(f"❌ Error during analysis: {e}")
                logger.exception("Error in analyze_dragged_applications")

        print(f"\n✅ Analysis complete. Processed {len(results)} applications.")
        return results

    def _get_framework_based_pppc_requirements(
        self, analysis_results: dict[str, Any], frameworks: list[str]
    ) -> list[dict[str, Any]]:
        """Detect PPPC requirements based on linked frameworks and capabilities."""
        requirements = []
        bundle_id = analysis_results.get('code_signing', {}).get('bundle_id', '')
        team_id = analysis_results.get('code_signing', {}).get('team_id', '')
        app_name = analysis_results.get('app_name', '')

        # Framework-based detection patterns
        framework_mappings = {
            # Media and Photos frameworks (Camera/Microphone excluded - PPPC can only deny these)
            # Removed Camera, Microphone - use PPPC deny instead
            'AVFoundation.framework': [],
            'Photos.framework': ['Photos'],
            'PhotosUI.framework': ['Photos'],
            # Removed Camera, Microphone - use PPPC deny instead
            'CoreMedia.framework': [],
            # Removed Camera - use PPPC deny instead
            'VideoToolbox.framework': [],
            # Removed Microphone - use PPPC deny instead
            'CoreAudio.framework': [],
            # Removed Microphone - use PPPC deny instead
            'AudioToolbox.framework': [],

            # Communication frameworks (Camera/Microphone excluded - PPPC can only deny these)
            # Removed Microphone, Camera - use PPPC deny instead
            'CallKit.framework': [],
            # Removed Microphone, Camera - use PPPC deny instead
            'WebRTC.framework': [],
            # Removed Camera, Microphone - use PPPC deny instead
            'Network.framework': [],

            # Location frameworks
            'CoreLocation.framework': ['Location'],
            'MapKit.framework': ['Location'],

            # Contacts and Calendar frameworks
            'Contacts.framework': ['AddressBook'],
            'ContactsUI.framework': ['AddressBook'],
            'EventKit.framework': ['Calendar'],
            'EventKitUI.framework': ['Calendar'],

            # Bluetooth frameworks
            'CoreBluetooth.framework': ['BluetoothAlways'],
            'IOBluetooth.framework': ['BluetoothAlways'],

            # File system frameworks (may need file access)
            'FileProvider.framework': ['SystemPolicyDocumentsFolder', 'SystemPolicyDesktopFolder'],
            'UniformTypeIdentifiers.framework': ['SystemPolicyDocumentsFolder'],

            # Screen capture frameworks - these should trigger Screen Recording profiles, not PPPC
            # 'ScreenCaptureKit.framework': ['ScreenCapture'],  # Removed - triggers Screen Recording profile
            # 'ReplayKit.framework': ['ScreenCapture'],          # Removed - triggers Screen Recording profile

            # Accessibility and Recognition frameworks
            'ApplicationServices.framework': ['Accessibility', 'PostEvent'],
            'CoreGraphics.framework': ['Accessibility', 'PostEvent'],
            'Speech.framework': ['SpeechRecognition'],
            'SpeechRecognition.framework': ['SpeechRecognition'],

            # System frameworks that may require various permissions
            'AppKit.framework': ['Accessibility', 'PostEvent', 'ListenEvent'],
            'Carbon.framework': ['PostEvent', 'ListenEvent'],
            'Cocoa.framework': ['Accessibility', 'PostEvent'],

            # Network and storage frameworks
            'NetFS.framework': ['SystemPolicyNetworkVolumes'],
            'DiskArbitration.framework': ['SystemPolicyRemovableVolumes'],
        }

        # Check each framework for potential PPPC requirements
        detected_services = set()
        for framework in frameworks:
            for service in framework_mappings.get(framework, []):
                if service in detected_services:
                    continue
                detected_services.add(service)
                # Add AppleEvents receiver detection for automation frameworks
                ae_receiver_data = self._detect_apple_events_receiver(bundle_id, app_name, service)

                req_data = {
                    'service': service,
                    'entitlement': f'framework-detected-{framework}',
                    'bundle_id': bundle_id,
                    'team_id': team_id,
                    'detection_reason': f'Linked to {framework} which typically requires {service} access'
                }

                # Add receiver data if AppleEvents service
                if ae_receiver_data:
                    req_data.update({
                        'ae_receiver_bundle_id': ae_receiver_data.get('bundle_id'),
                        'ae_receiver_team_id': ae_receiver_data.get('team_id'),
                        'ae_detection_reason': ae_receiver_data.get('detection_reason')
                    })

                requirements.append(req_data)

        return requirements

    @staticmethod
    def _detect_content_filter_capability(frameworks: list[str]) -> str | None:
        """Detect content filtering capability based on frameworks only."""
        # Framework-based detection (handle both .framework and bare framework names)
        content_filter_frameworks = [
            'NetworkExtension.framework', 'NetworkExtension',
            'Network.framework', 'Network',
            'SystemConfiguration.framework', 'SystemConfiguration'
        ]

        for framework in frameworks:
            if framework in content_filter_frameworks:
                return f"Framework-based ({framework})"

        return None

    @staticmethod
    def _detect_system_extension_capability(frameworks: list[str]) -> str | None:
        """Detect system extension capability based on frameworks only."""
        # Framework-based detection (handle both .framework and bare framework names)
        system_ext_frameworks = [
            'NetworkExtension.framework', 'NetworkExtension',
            'EndpointSecurity.framework', 'EndpointSecurity',
            'SystemExtensions.framework', 'SystemExtensions',
            'DriverKit.framework', 'DriverKit'
        ]

        for framework in frameworks:
            if framework in system_ext_frameworks:
                return f"Framework-based ({framework})"

        return None

    @staticmethod
    def _detect_kernel_extension_capability(frameworks: list[str]) -> str | None:
        """Detect kernel extension capability based on frameworks only."""
        # Framework-based detection
        kernel_ext_frameworks = [
            'IOKit.framework',
            'System.framework',
            'Kernel.framework'
        ]

        for framework in frameworks:
            if framework in kernel_ext_frameworks:
                return f"Framework-based ({framework})"

        return None

    def _find_content_filter_extensions(self, app_path: str) -> list[dict[str, Any]]:
        """
        Find content filter extensions within an app bundle.

        Args:
            app_path: Path to the .app bundle

        Returns:
            list of extension information dictionaries
        """
        extensions = []

        # Look for extensions in Contents/Extensions and Contents/PlugIns
        extension_paths = [
            os.path.join(app_path, "Contents", "Extensions"),
            os.path.join(app_path, "Contents", "PlugIns")
        ]

        for ext_dir in extension_paths:
            if not os.path.exists(ext_dir):
                continue
            try:
                for item in os.listdir(ext_dir):
                    if item.endswith(self.APP_EXTENSION_SUFFIX) or item.endswith(self.SYSTEM_EXTENSION_SUFFIX):
                        self._try_add_content_filter_ext(ext_dir, item, extensions)
            except Exception as e:
                logger.debug(f"  Error scanning extension directory {ext_dir}: {e}")

        return extensions

    def _try_add_content_filter_ext(self, ext_dir: str, item: str, extensions: list[dict[str, Any]]) -> None:
        """Load one extension bundle and append to extensions if it looks like a content filter."""
        ext_path = os.path.join(ext_dir, item)
        ext_info_path = os.path.join(ext_path, "Contents", self.INFO_PLIST)
        if not os.path.exists(ext_info_path):
            return
        try:
            with open(ext_info_path, 'rb') as f:
                ext_info = plistlib.load(f)
            ext_bundle_id = str_value(ext_info, 'CFBundleIdentifier')
            if not ext_bundle_id:
                logger.warning(f"    Skipping extension {item}: no usable CFBundleIdentifier")
                return
            ext_name = str_value(ext_info, 'CFBundleDisplayName') or str_value(ext_info, 'CFBundleName')
            ext_point_id = str_value(dict_value(ext_info, 'NSExtension'), 'NSExtensionPointIdentifier')
            if ('content-filter' in ext_point_id.lower()
                    or 'network-extension' in ext_point_id.lower()
                    or 'web-content-filter' in ext_point_id.lower()
                    or 'filter' in ext_name.lower()
                    or 'filter' in ext_bundle_id.lower()):
                extensions.append({
                    'bundle_id': ext_bundle_id,
                    'name': ext_name,
                    'extension_point': ext_point_id,
                    'path': ext_path,
                    'type': 'content_filter'
                })
                logger.info(f"    Found content filter extension: {ext_bundle_id} ({ext_name})")
        except Exception as e:
            logger.debug(f"    Error reading extension Info.plist at {ext_info_path}: {e}")

    def _find_system_extensions(self, app_path: str) -> list[dict[str, Any]]:
        """
        Find system extensions within an app bundle.

        Args:
            app_path: Path to the .app bundle

        Returns:
            list of system extension information dictionaries
        """
        extensions = []

        # Look for system extensions in Contents/Library/SystemExtensions and other common paths
        extension_paths = [
            os.path.join(app_path, "Contents", "Library", "SystemExtensions"),
            os.path.join(app_path, "Contents", "Extensions"),
            os.path.join(app_path, "Contents", "PlugIns")
        ]

        for ext_dir in extension_paths:
            if not os.path.exists(ext_dir):
                continue
            try:
                for item in os.listdir(ext_dir):
                    if item.endswith(self.SYSTEM_EXTENSION_SUFFIX) or item.endswith(self.APP_EXTENSION_SUFFIX):
                        self._try_add_system_ext(ext_dir, item, extensions)
            except Exception as e:
                logger.debug(f"  Error scanning extension directory {ext_dir}: {e}")

        return extensions

    def _try_add_system_ext(self, ext_dir: str, item: str, extensions: list[dict[str, Any]]) -> None:
        """Load one extension bundle and append to extensions if it looks like a system extension."""
        ext_path = os.path.join(ext_dir, item)
        ext_info_path = os.path.join(ext_path, "Contents", self.INFO_PLIST)
        if not os.path.exists(ext_info_path):
            return
        try:
            with open(ext_info_path, 'rb') as f:
                ext_info = plistlib.load(f)
            ext_bundle_id = str_value(ext_info, 'CFBundleIdentifier')
            if not ext_bundle_id:
                logger.warning(f"    Skipping extension {item}: no usable CFBundleIdentifier")
                return
            ext_name = str_value(ext_info, 'CFBundleDisplayName') or str_value(ext_info, 'CFBundleName')
            ext_point_id = str_value(dict_value(ext_info, 'NSExtension'), 'NSExtensionPointIdentifier')
            if (item.endswith('.systemextension')
                    or 'system-extension' in ext_point_id.lower()
                    or 'endpoint-security' in ext_point_id.lower()
                    or 'network-extension' in ext_point_id.lower()
                    or 'driver' in ext_name.lower()
                    or ext_point_id == 'com.apple.system-extension'):
                extensions.append({
                    'bundle_id': ext_bundle_id,
                    'name': ext_name,
                    'extension_point': ext_point_id,
                    'path': ext_path,
                    'type': 'system_extension'
                })
                logger.info(f"    Found system extension: {ext_bundle_id} ({ext_name})")
        except Exception as e:
            logger.debug(f"    Error reading system extension Info.plist at {ext_info_path}: {e}")

    @staticmethod
    def _check_info_plist_for_notifications(bundle_info: dict[str, Any]) -> list[str]:
        """
        Check Info.plist for notification-related keys that indicate notification requirements.

        Args:
            bundle_info: Dictionary containing Info.plist data

        Returns:
            list of notification indicators found
        """
        indicators = []

        # Notification-related Info.plist keys
        notification_keys = [
            # NSUserNotificationAlertStyle is used by Chrome and others
            'NSUserNotificationAlertStyle',
            'NSUserNotificationDefaultSoundName',
            'NSUserNotificationsBadgeAppIconFlag',
            'NSUserNotificationsEnable',
            # Often paired with notifications
            'NSSupportsAutomaticTermination',
            # Background apps that might show notifications
            'LSUIElement',
        ]

        for key in notification_keys:
            if key in bundle_info:
                indicators.append(f"Info.plist key: {key}")
                logger.debug(f"Found notification indicator in Info.plist: {key} = {bundle_info[key]}")

        # Check for notification-related URL schemes
        for scheme in url_schemes(bundle_info):
            if any(term in scheme.lower() for term in ['notification', 'alert', 'badge']):
                indicators.append(f"Notification URL scheme: {scheme}")

        return indicators

    def _check_info_plist_for_pppc(
        self, bundle_info: dict[str, Any], bundle_id: str, team_id: str
    ) -> list[dict[str, Any]]:
        """
        Check Info.plist for keys that indicate PPPC requirements.

        Args:
            bundle_info: Dictionary containing Info.plist data
            bundle_id: Application bundle identifier
            team_id: Application team identifier

        Returns:
            list of PPPC requirement dictionaries
        """
        requirements = []

        # Info.plist keys that indicate specific PPPC needs
        pppc_indicators = {
            # Camera/Microphone indicators removed - PPPC can only deny these, not allow
            # 'NSCameraUsageDescription': 'Camera',  # Use PPPC deny instead
            # 'NSMicrophoneUsageDescription': 'Microphone',  # Use PPPC deny instead

            # Location indicators
            'NSLocationUsageDescription': 'Location',
            'NSLocationWhenInUseUsageDescription': 'Location',
            'NSLocationAlwaysUsageDescription': 'Location',
            'NSLocationAlwaysAndWhenInUseUsageDescription': 'Location',

            # Contacts/Calendar indicators
            'NSContactsUsageDescription': 'AddressBook',
            'NSCalendarsUsageDescription': 'Calendar',
            'NSRemindersUsageDescription': 'Reminders',

            # Photos indicators
            'NSPhotoLibraryUsageDescription': 'Photos',
            'NSPhotoLibraryAddUsageDescription': 'Photos',

            # Bluetooth indicators
            'NSBluetoothUsageDescription': 'BluetoothAlways',
            'NSBluetoothAlwaysUsageDescription': 'BluetoothAlways',
            'NSBluetoothPeripheralUsageDescription': 'BluetoothAlways',

            # File access indicators
            'NSDesktopFolderUsageDescription': 'SystemPolicyDesktopFolder',
            'NSDocumentsFolderUsageDescription': 'SystemPolicyDocumentsFolder',
            'NSDownloadsFolderUsageDescription': 'SystemPolicyDownloadsFolder',
            'NSRemovableVolumesUsageDescription': 'SystemPolicyRemovableVolumes',
            'NSNetworkVolumesUsageDescription': 'SystemPolicyNetworkVolumes',
            # Purpose string for the FileProviderDomain TCC service, which has no PPPC key;
            # FileProviderPresence is the manageable equivalent
            'NSFileProviderDomainUsageDescription': 'FileProviderPresence',

            # Apple Events/Automation indicators
            'NSAppleEventsUsageDescription': 'AppleEvents',
            'NSAppleScriptEnabled': 'AppleEvents',

            # Recognition indicators
            'NSSpeechRecognitionUsageDescription': 'SpeechRecognition',

            # System policy indicators
            'NSSystemAdministrationUsageDescription': 'SystemPolicySysAdminFiles',
        }

        for plist_key, service in pppc_indicators.items():
            if plist_key in bundle_info:
                logger.debug(f"Found PPPC indicator in Info.plist: {plist_key} = {bundle_info[plist_key]}")

                req_data = {
                    'service': service,
                    'entitlement': f'info-plist-{plist_key}',
                    'bundle_id': bundle_id,
                    'team_id': team_id,
                    'detection_reason': f'Info.plist contains {plist_key} indicating {service} access'
                }

                # Add AppleEvents receiver detection if this is an AppleEvents service
                if service == 'AppleEvents':
                    ae_receiver_data = self._detect_apple_events_receiver(
                        bundle_id, os.path.basename(bundle_id), service
                    )
                    if ae_receiver_data:
                        req_data.update({
                            'ae_receiver_bundle_id': ae_receiver_data.get('bundle_id'),
                            'ae_receiver_team_id': ae_receiver_data.get('team_id'),
                            'ae_detection_reason': ae_receiver_data.get('detection_reason')
                        })

                requirements.append(req_data)

        return requirements

    @staticmethod
    def _check_info_plist_for_screen_recording(bundle_info: dict[str, Any]) -> list[str]:
        """
        Check Info.plist for screen recording indicators.

        Args:
            bundle_info: Dictionary containing Info.plist data

        Returns:
            list of screen recording indicators found
        """
        indicators = []

        # Screen recording related Info.plist keys
        screen_recording_keys = [
            'NSScreenCaptureDescription',
            'NSScreenRecordingUsageDescription',
            'CGWindowListOption',
            # Sometimes used for screen access
            'NSSystemAdministrationUsageDescription'
        ]

        for key in screen_recording_keys:
            if key in bundle_info:
                indicators.append(f"Info.plist key: {key}")
                logger.debug(f"Found screen recording indicator in Info.plist: {key} = {bundle_info[key]}")

        return indicators

    def _check_info_plist_for_login_items(
        self, bundle_info: dict[str, Any], bundle_id: str, team_id: str
    ) -> list[dict[str, Any]]:
        """
        Check Info.plist for login item/background app indicators.

        Args:
            bundle_info: Dictionary containing Info.plist data
            bundle_id: Application bundle identifier
            team_id: Application team identifier

        Returns:
            list of login item requirement dictionaries
        """
        requirements = []

        # Login item indicators
        login_item_indicators = {
            'LSUIElement': 'Background app (no dock icon)',
            'LSBackgroundOnly': 'Background only app',
            'NSSupportsAutomaticTermination': 'Supports automatic termination'
        }

        for key, description in login_item_indicators.items():
            if key in bundle_info and bundle_info[key]:
                requirements.append({
                    'entitlement': f'info-plist-{key}',
                    'bundle_id': bundle_id,
                    'team_id': team_id,
                    'detection_reason': f'Info.plist contains {key}: {description}'
                })
                logger.debug(f"Found login item indicator in Info.plist: {key} = {bundle_info[key]}")

        # Check for SMPrivilegedExecutables (privileged helper tools)
        sm_privileged_executables = dict_value(bundle_info, 'SMPrivilegedExecutables')
        if sm_privileged_executables:
            logger.debug(f"Found SMPrivilegedExecutables in Info.plist: {list(sm_privileged_executables.keys())}")
            for helper_bundle_id, code_requirement in sm_privileged_executables.items():
                # Extract team ID from code requirement if possible
                helper_team_id = self._extract_team_id_from_code_requirement(code_requirement)

                requirements.append({
                    'entitlement': f'sm-privileged-executable-{helper_bundle_id}',
                    'bundle_id': helper_bundle_id,
                    # Use extracted team ID or fall back to main app's team ID
                    'team_id': helper_team_id or team_id,
                    'detection_reason': f'SMPrivilegedExecutables contains privileged helper: {helper_bundle_id}',
                    'code_requirement': code_requirement,
                    'is_privileged_helper': True
                })
                logger.info(f"Found privileged helper in SMPrivilegedExecutables: {helper_bundle_id}")

        return requirements

    @staticmethod
    def _extract_team_id_from_code_requirement(code_requirement: str) -> str:
        """
        Extract team ID from a code requirement string.

        Args:
            code_requirement: Code requirement string from SMPrivilegedExecutables

        Returns:
            Team ID if found, empty string otherwise
        """
        try:
            import re
            # Look for patterns like: certificate leaf[subject.OU] = "TEAMID123"
            team_id_pattern = r'certificate leaf\[subject\.OU\]\s*=\s*["\']([^"\']+)["\']'
            match = re.search(team_id_pattern, code_requirement)
            if match:
                return match.group(1)

            # Alternative pattern: subject.OU] = TEAMID123 (without quotes)
            team_id_pattern_alt = r'subject\.OU\]\s*=\s*([A-Z0-9]+)'
            match = re.search(team_id_pattern_alt, code_requirement)
            if match:
                return match.group(1)

        except Exception as e:
            logger.debug(f"Error extracting team ID from code requirement: {e}")

        return ''

    @staticmethod
    def _parse_btm_identifier(btm_identifier: str) -> str:
        """
        Parse BTM identifier to extract actual bundle identifier.

        BTM identifiers can be in formats like:
        - "2.com.splice.Splice" -> "com.splice.Splice"
        - "com.splice.Splice" -> "com.splice.Splice"
        - "1.com.example.app" -> "com.example.app"

        Args:
            btm_identifier: The identifier from BTM output

        Returns:
            The actual bundle identifier without BTM prefixes
        """
        if not btm_identifier:
            return ''

        # Check if it starts with a number followed by a dot
        # This is BTM's internal tracking format
        if '.' in btm_identifier:
            parts = btm_identifier.split('.', 1)
            if len(parts) == 2 and parts[0].isdigit():
                # Remove the numeric prefix (e.g., "2.com.splice.Splice" -> "com.splice.Splice")
                return parts[1]

        # If no numeric prefix found, return as-is
        return btm_identifier

    @staticmethod
    def _parse_btm_line(line: str, current_item_data: dict[str, Any]) -> None:
        """Parse a BTM data line and update current_item_data."""
        if ':' not in line:
            return

        key, value = line.split(':', 1)
        key = key.strip().lower().replace(' ', '_')
        value = value.strip()

        simple_fields = {
            'identifier', 'bundle_identifier', 'name', 'type',
            'disposition', 'executable_path', 'parent_identifier'
        }
        if key in simple_fields:
            current_item_data[key] = value
        elif key == 'is_managed':
            current_item_data['is_managed'] = 'Yes' in value
        elif key == 'team_identifier':
            current_item_data['team_id'] = value
        elif key == 'developer_name' and '(' in value and ')' in value:
            team_match = value.split('(')[-1].replace(')', '').strip()
            if len(team_match) == 10 and team_match.isupper():
                current_item_data['team_id'] = team_match

    def _create_login_item_dict(self, item_data: dict[str, Any]) -> dict[str, Any]:
        """Create a login item dictionary from BTM item data."""
        btm_identifier = item_data.get('identifier', '')
        parsed_bundle_id = self._parse_btm_identifier(btm_identifier)
        bundle_id_value = item_data.get('bundle_identifier', parsed_bundle_id)

        return {
            'bundle_id': bundle_id_value,
            'btm_identifier': btm_identifier,
            'identifier': btm_identifier,
            'name': item_data.get('name', ''),
            'type': item_data.get('type', 'Login Item'),
            'enabled': item_data.get('disposition', '') != 'Disabled',
            'source': 'system_btm_data',
            'is_managed': item_data.get('is_managed', False),
            'executable_path': item_data.get('executable_path', ''),
            'team_id': item_data.get('team_id', '')
        }

    def _save_login_item_if_relevant(self, item_data: dict[str, Any], bundle_id: str, login_items: list[dict[str, Any]],
                                       team_id: str = None, app_name: str = None) -> None:
        """Save login item if it's relevant and has an identifier."""
        if not item_data.get('identifier'):
            return

        if self._is_relevant_login_item(item_data, bundle_id, team_id=team_id, app_name=app_name):
            login_items.append(self._create_login_item_dict(item_data))

    def get_login_items_from_system_data(self, btm_data: str, bundle_id: str = None,
                                          team_id: str = None, app_name: str = None) -> list[dict[str, Any]]:
        """
        Extract Login Items from existing BTM system data (already captured by system checks).
        This leverages the data already captured by the main testing workflow.

        Args:
            btm_data: BTM output data already captured by system checks
            bundle_id: Optional bundle ID to filter results
            team_id: Optional team identifier to match
            app_name: Optional application name for matching

        Returns:
            list of Login Item dictionaries
        """
        logger.info(f"Extracting Login Items from existing system data "
                    f"(bundle_id={bundle_id}, team_id={team_id}, app_name={app_name})")

        login_items = []

        if not btm_data:
            logger.debug("No BTM data provided")
            return login_items

        try:
            # Parse the existing BTM data
            current_item = None
            current_item_data = {}

            for line in btm_data.split('\n'):
                line = line.strip()

                # Look for item numbers like "#1:", "#2:", etc.
                if line.startswith('#') and line.endswith(':') and len(line) < 10:
                    # Save previous item if it exists and matches our criteria
                    if current_item:
                        self._save_login_item_if_relevant(
                            current_item_data, bundle_id, login_items,
                            team_id=team_id, app_name=app_name
                        )

                    # Start new item
                    current_item = line
                    current_item_data = {'item_number': line}

                elif current_item:
                    # Parse key-value pairs
                    self._parse_btm_line(line, current_item_data)

            # Don't forget the last item
            if current_item:
                self._save_login_item_if_relevant(
                    current_item_data, bundle_id, login_items,
                    team_id=team_id, app_name=app_name
                )

            logger.info(f"Extracted {len(login_items)} relevant Login Items from system data")
            for idx, item in enumerate(login_items, 1):
                print(
                    f"  {idx}. bundle_id={item.get('bundle_id')},"
                    f" team_id={item.get('team_id')}, type={item.get('type')}"
                )

        except Exception:
            logger.exception("Error parsing BTM system data")

        return login_items

    @staticmethod
    def _is_relevant_login_item(item_data: dict[str, Any], bundle_id: str = None,
                                team_id: str = None, app_name: str = None) -> bool:
        """Check if a Login Item is relevant to the application via bundle_id, team_id, or app_name."""
        if not any([bundle_id, team_id, app_name]):
            return True
        identifier = item_data.get('identifier', '').lower()
        name = item_data.get('name', '').lower()
        path = item_data.get('executable_path', '').lower()
        parent_id = item_data.get('parent_identifier', '').lower()
        item_team_id = item_data.get('team_id', '').lower()
        b = bundle_id.lower() if bundle_id else ''
        t = team_id.lower() if team_id else ''
        a = app_name.lower().replace('.app', '') if app_name else ''
        text_fields = (identifier, name, path)
        bundle_match = b and any(b in f for f in text_fields)
        team_match = t and item_team_id and (t == item_team_id or t in parent_id)
        name_match = a and any(a in f for f in text_fields)
        return bool(bundle_match or team_match or name_match)

    @staticmethod
    def _item_matches_filter(item: str, bundle_id: str | None, team_id: str | None, app_name: str | None) -> bool:
        """Return True if launch item string matches any of the provided filters (or no filter given)."""
        if not (bundle_id or team_id or app_name):
            return True
        item_lower = item.lower()
        # team_id never appears in a plist filename; defer filtering to _build_launch_item_dict
        return (
            bool(bundle_id and bundle_id.lower() in item_lower)
            or bool(app_name and app_name.lower().replace('.app', '') in item_lower)
            or bool(team_id)
        )

    def _build_launch_item_dict(
        self, item: str, team_id: str | None, matched_by_filename: bool
    ) -> dict[str, Any] | None:
        """Parse a launch item string and return its info dict, or None if malformed or team_id mismatch."""
        if ':' not in item:
            return None
        item_type, filename = item.split(':', 1)
        item_type = item_type.strip()
        filename = filename.strip()
        item_bundle_id = filename.replace(self.PLIST_SUFFIX, '')
        exact_label = self._extract_label_from_launch_item(item_type, filename)
        item_team_id = self._extract_team_id_from_launch_item(item_type, filename)
        # Items matched only by team_id pass _item_matches_filter unconditionally (team_id is a
        # string that never appears in the plist filename). This is the authoritative team_id check.
        if team_id and not matched_by_filename and item_team_id and item_team_id.lower() != team_id.lower():
            return None
        if item_type in ['LaunchDaemon', 'LaunchAgent']:
            item_path = f"/Library/{item_type}s/{filename}"
        elif item_type == 'UserLaunchAgent':
            item_path = f"~/Library/LaunchAgents/{filename}"
        else:
            item_path = ''
        return {
            'bundle_id': item_bundle_id,
            'exact_label': exact_label,
            'label_prefix': exact_label.split('.')[0] if exact_label else '',
            'filename': filename,
            'type': item_type,
            'source': 'system_comparison_data',
            'path': item_path,
            'team_id': item_team_id,
        }

    def get_launch_items_from_system_data(
        self, initial_items: set[str], current_items: set[str],
        bundle_id: str = None, team_id: str = None, app_name: str = None
    ) -> list[dict[str, Any]]:
        """Extract Launch Agents/Daemons from existing system comparison data."""
        logger.info("Extracting Launch items from existing system comparison data")
        launch_items = []
        new_items = current_items - initial_items
        for item in new_items:
            matched_by_filename = bool(
                (bundle_id and bundle_id.lower() in item.lower())
                or (app_name and app_name.lower().replace('.app', '') in item.lower())
            )
            if not self._item_matches_filter(item, bundle_id, team_id, app_name):
                continue
            entry = self._build_launch_item_dict(item, team_id, matched_by_filename)
            if entry:
                launch_items.append(entry)
        return launch_items

    def _extract_team_id_from_launch_item(self, item_type: str, filename: str) -> str:
        """
        Extract team ID from a launch daemon/agent plist file.

        Args:
            item_type: Type of launch item (LaunchDaemon, LaunchAgent, UserLaunchAgent)
            filename: Filename of the plist

        Returns:
            Team ID if found, empty string otherwise
        """
        try:
            plist_path = self._launch_item_plist_path(item_type, filename)
            if plist_path is None:
                return ''

            # Try to read the plist file
            if os.path.exists(plist_path):
                import plistlib
                with open(plist_path, 'rb') as f:
                    plist_data = plistlib.load(f)

                return self._team_id_from_launch_plist(plist_data)

        except Exception as e:
            logger.debug(f"Could not extract team ID from {filename}: {e}")

        return ''

    @staticmethod
    def _launch_item_plist_path(item_type: str, filename: str) -> str | None:
        """Return the path of a launch daemon/agent plist, or None for an unknown item type."""
        if item_type == 'LaunchDaemon':
            return f"/Library/LaunchDaemons/{filename}"
        if item_type == 'LaunchAgent':
            return f"/Library/LaunchAgents/{filename}"
        if item_type == 'UserLaunchAgent':
            return os.path.expanduser(f"~/Library/LaunchAgents/{filename}")
        return None

    def _team_id_from_launch_plist(self, plist_data: dict[str, Any]) -> str:
        """Return the team ID of the first app bundle the launch plist's program points to, else ''."""
        # Look for team ID in common locations
        program_arguments = plist_data.get('ProgramArguments', [])
        program = plist_data.get('Program', '')

        # Check if the program points to an app bundle
        for arg in program_arguments + [program]:
            if isinstance(arg, str) and arg.endswith('.app/Contents/MacOS/'):
                # Extract team ID from the app bundle
                app_path = arg.replace('/Contents/MacOS/', '').rstrip('/')
                if app_path.endswith('.app'):
                    return self._get_team_id_from_app(app_path)

        return ''

    def _extract_label_from_launch_item(self, item_type: str, filename: str) -> str:
        """
        Extract the exact Label from a launch daemon/agent plist file.

        Args:
            item_type: Type of launch item (LaunchDaemon, LaunchAgent, UserLaunchAgent)
            filename: Filename of the plist

        Returns:
            Exact label if found, empty string otherwise
        """
        try:
            plist_path = self._launch_item_plist_path(item_type, filename)
            if plist_path is None:
                return ''

            # Try to read the plist file
            if os.path.exists(plist_path):
                import plistlib
                with open(plist_path, 'rb') as f:
                    plist_data = plistlib.load(f)

                # Extract the exact Label from the plist
                label = plist_data.get('Label', '')
                if label:
                    logger.info(f"Extracted exact label '{label}' from {item_type} {filename}")
                    return label
                else:
                    # Fallback: use filename without .plist extension as label
                    fallback_label = filename.replace(self.PLIST_SUFFIX, '')
                    logger.info(f"No Label key found in {filename}, using filename as label: {fallback_label}")
                    return fallback_label

        except Exception:
            logger.exception(f"Error extracting label from {item_type} {filename}")
            # Fallback: use filename without .plist extension
            return filename.replace(self.PLIST_SUFFIX, '')

        return ''

    def _get_team_id_from_app(self, app_path: str) -> str:
        """
        Extract team ID from an application bundle.

        Args:
            app_path: Path to the .app bundle

        Returns:
            Team ID if found, empty string otherwise
        """
        try:
            import subprocess
            result = subprocess.run(
                [self.CODESIGN_PATH, '-dv', app_path],
                capture_output=True,
                text=True,
                check=False
            )

            # Extract Team ID from stderr output
            for line in result.stderr.splitlines():
                if line.startswith(self.TEAM_IDENTIFIER_PREFIX):
                    return line.split('=', 1)[1].strip()

        except Exception as e:
            logger.debug(f"Could not extract team ID from {app_path}: {e}")

        return ''

    def _detect_apple_events_receiver(self, bundle_id: str, app_name: str, service: str) -> dict[str, str]:
        """
        Dynamically detect AppleEvents receiver applications based on app patterns and capabilities.

        Args:
            bundle_id: Bundle ID of the app requesting AppleEvents access
            app_name: Name of the app requesting AppleEvents access
            service: The PPPC service being requested

        Returns:
            Dictionary with receiver bundle_id and team_id if detected
        """
        if service != 'AppleEvents':
            return {}

        # Dynamic detection based on app categories and patterns
        receivers = self._get_dynamic_apple_events_receivers(bundle_id, app_name)

        return receivers

    @staticmethod
    def _get_dynamic_apple_events_receivers(bundle_id: str, app_name: str) -> dict[str, str]:
        """
        Dynamically determine likely AppleEvents receiver apps based on the requesting app's category.

        Args:
            bundle_id: Bundle ID of the app requesting AppleEvents access
            app_name: Name of the app requesting AppleEvents access

        Returns:
            Dictionary with receiver bundle_id and team_id if detected
        """
        bundle_id_lower = bundle_id.lower()
        app_name_lower = app_name.lower()

        _category_map: list[tuple[list[str], str, str]] = [
            (
                ['code', 'xcode', 'git', 'terminal', 'editor', 'ide',
                 'developer', 'script', 'vim', 'emacs', 'bbedit', 'text'],
                'com.apple.terminal',
                'Development/Text editor - commonly controls Terminal for tools and scripts'
            ),
            (
                ['chrome', 'firefox', 'safari', 'edge', 'browser', 'webkit'],
                'com.apple.finder',
                'Web browser - commonly controls Finder for file operations'
            ),
            (
                ['adobe', 'photo', 'video', 'audio', 'creative',
                 'editor', 'media', 'music', 'spotify', 'itunes'],
                'com.apple.music',
                'Media/Creative app - commonly controls Music or media applications'
            ),
            (
                ['teams', 'zoom', 'meet', 'skype', 'discord', 'slack',
                 'webex', 'call', 'conference', 'mail', 'calendar'],
                'com.apple.calendar',
                'Communication app - commonly controls Calendar for scheduling'
            ),
            (
                ['automation', 'workflow', 'macro', 'script', 'productivity', 'utility', 'launcher'],
                'com.apple.systempreferences',
                'Automation/Productivity tool - commonly controls System Preferences'
            ),
            (
                ['security', 'antivirus', 'firewall', 'cleaner', 'monitor', 'system', 'admin'],
                'com.apple.systempreferences',
                'Security/System tool - commonly controls System Preferences'
            ),
            (
                ['backup', 'sync', 'cloud', 'drive', 'dropbox', 'onedrive', 'icloud'],
                'com.apple.finder',
                'Backup/Sync tool - commonly controls Finder for file operations'
            ),
        ]
        for patterns, target_bid, reason in _category_map:
            if any(p in bundle_id_lower or p in app_name_lower for p in patterns):
                return {'bundle_id': target_bid, 'team_id': '', 'detection_reason': reason}
        return {
            'bundle_id': '',
            'team_id': '',
            'detection_reason': 'AppleEvents receiver cannot be determined automatically - manual review recommended'
        }

    @staticmethod
    def _detect_system_extensions_via_systemctl(team_id: str, bundle_id: str) -> list[dict[str, Any]]:
        """
        Detect system extensions using systemextensionsctl list command.

        Args:
            team_id: The team ID of the application being analyzed
            bundle_id: The bundle ID of the application being analyzed

        Returns:
            list of detected system extension information
        """
        try:
            import subprocess
            result = subprocess.run(
                ['/usr/bin/systemextensionsctl', 'list'],
                capture_output=True,
                text=True,
                check=False
            )

            if result.returncode != 0:
                logger.debug(f"systemextensionsctl failed: {result.stderr}")
                return []

            extensions_found = []
            current_category = None
            for line in result.stdout.split('\n'):
                line = line.strip()
                if line.startswith('--- com.apple.system_extension.'):
                    current_category = line.split('---')[1].strip().split()[0]
                    continue
                if not line or line.startswith('enabled'):
                    continue
                ext = AppAnalyzer._parse_systemctl_ext_line(line, team_id, bundle_id, current_category)
                if ext:
                    extensions_found.append(ext)
                    logger.debug(f"Found system extension: {ext['bundle_id']} ({ext['extension_type']})")
            return extensions_found

        except Exception as e:
            logger.debug(f"Error running systemextensionsctl: {e}")
            return []

    @staticmethod
    def _parse_systemctl_ext_line(
        line: str, team_id: str, bundle_id: str, current_category: str | None
    ) -> dict[str, Any] | None:
        """Parse one systemextensionsctl output line; return an extension dict or None."""
        if not (line.startswith('*') and '\t' in line):
            return None
        parts = line.split('\t')
        if len(parts) < 4:
            return None
        result: dict[str, Any] | None = None
        try:
            ext_team_id = parts[2].strip()
            ext_bundle_info = parts[3].strip()
            ext_bundle_id = ext_bundle_info.split()[0] if ext_bundle_info else ''
            ext_type = current_category or 'unknown'
            if team_id and ext_team_id == team_id:
                result = {'team_id': ext_team_id, 'bundle_id': ext_bundle_id, 'extension_type': ext_type,
                          'detection_method': f"systemextensionsctl (team ID match: {ext_team_id})"}
            elif bundle_id and ext_bundle_id.startswith(bundle_id.replace('.app', '')):
                result = {'team_id': ext_team_id, 'bundle_id': ext_bundle_id, 'extension_type': ext_type,
                          'detection_method': f"systemextensionsctl (bundle ID match: {ext_bundle_id})"}
        except (IndexError, ValueError) as e:
            logger.debug(f"Error parsing systemextensionsctl line: {line} - {e}")
        return result

    def _detect_content_filter_via_systemctl(self, team_id: str, bundle_id: str) -> str | None:
        """
        Detect content filter capability using systemextensionsctl list command.

        Args:
            team_id: The team ID of the application being analyzed
            bundle_id: The bundle ID of the application being analyzed

        Returns:
            Detection method string if content filter found, None otherwise
        """
        extensions = self._detect_system_extensions_via_systemctl(team_id, bundle_id)

        # Check if any found extensions are network extensions (which can provide content filtering)
        for ext in extensions:
            if ext['extension_type'] == 'com.apple.system_extension.network_extension':
                return f"systemextensionsctl (network extension: {ext['bundle_id']})"

        return None
