# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Profile Templates for Configuration Profile Generation.

This module contains templates for generating various types of configuration profiles
based on the example profiles provided.
"""

from __future__ import annotations

import uuid
import logging
from typing import Any

logger = logging.getLogger(__name__)


class ProfileTemplates:
    """Contains templates and utilities for generating configuration profiles."""

    # Constants for payload display names and types
    PPPC_DISPLAY_NAME = 'Privacy Preferences Policy Control'
    PPPC_PAYLOAD_TYPE = 'com.apple.TCC.configuration-profile-policy'
    SERVICE_MGMT_DISPLAY_NAME = 'Service Management - Managed Login Items'
    SERVICE_MGMT_PAYLOAD_TYPE = 'com.apple.servicemanagement'
    FILE_PROVIDER_PAYLOAD_DISPLAY_NAME = 'File Provider'

    # Valid TCC service keys that can be managed via PPPC configuration profiles.
    # Location is NOT a valid PPPC service and cannot be managed via MDM.
    VALID_TCC_SERVICES = frozenset({
        'Accessibility', 'AddressBook', 'AppleEvents', 'BluetoothAlways',
        'Calendar', 'Camera', 'FileProviderPresence', 'ListenEvent',
        'MediaLibrary', 'Microphone', 'Photos', 'PostEvent', 'Reminders',
        'ScreenCapture', 'SpeechRecognition', 'SystemPolicyAllFiles',
        'SystemPolicyAppBundles', 'SystemPolicyAppData',
        'SystemPolicyDesktopFolder', 'SystemPolicyDocumentsFolder',
        'SystemPolicyDownloadsFolder', 'SystemPolicyNetworkVolumes',
        'SystemPolicyRemovableVolumes', 'SystemPolicySysAdminFiles',
    })

    # Maps TCC service key → profile display-name prefix.
    # Location is intentionally absent — it cannot be managed via MDM PPPC profiles.
    PPPC_SERVICE_MAP = {
        'Accessibility': 'Accessibility',
        'AddressBook': 'Address Book',
        'AppleEvents': 'Apple Events',
        'BluetoothAlways': 'Bluetooth Always',
        'Calendar': 'Calendar',
        'Camera': 'Camera',
        'FileProviderPresence': 'File Provider Presence',
        'ListenEvent': 'Listen Event',
        'MediaLibrary': 'Media Library',
        'Microphone': 'Microphone',
        'Photos': 'Photos',
        'PostEvent': 'Post Event',
        'Reminders': 'Reminders',
        'ScreenCapture': 'Screen Recording',
        'SpeechRecognition': 'Speech Recognition',
        'SystemPolicyAllFiles': 'System Policy All Files',
        'SystemPolicyAppBundles': 'System Policy App Bundles',
        'SystemPolicyAppData': 'System Policy App Data',
        'SystemPolicyDesktopFolder': 'System Policy Desktop Folder',
        'SystemPolicyDocumentsFolder': 'System Policy Documents Folder',
        'SystemPolicyDownloadsFolder': 'System Policy Downloads Folder',
        'SystemPolicyNetworkVolumes': 'System Policy Network Volumes',
        'SystemPolicyRemovableVolumes': 'System Policy Removable Volumes',
        'SystemPolicySysAdminFiles': 'System Policy Sys Admin Files',
    }

    @staticmethod
    def _get_organization() -> str:
        """Get organization name from config."""
        from ..core.config_manager import get_config
        config = get_config()
        return config.get_profile_organization()

    @staticmethod
    def _get_identifier_prefix() -> str:
        """Get reverse domain identifier prefix from config."""
        from ..core.config_manager import get_config
        config = get_config()
        return config.get_profile_identifier_prefix()

    @staticmethod
    def generate_uuid() -> str:
        """Generate a UUID for profile identifiers."""
        return str(uuid.uuid4()).upper()

    @staticmethod
    def get_base_profile_structure(display_name: str, profile_uuid: str = None) -> dict[str, Any]:
        """
        Get the base structure for all configuration profiles.

        Args:
            display_name: The display name for the profile
            profile_uuid: Optional UUID, will generate if not provided

        Returns:
            Base profile dictionary structure
        """
        if not profile_uuid:
            profile_uuid = ProfileTemplates.generate_uuid()

        identifier_prefix = ProfileTemplates._get_identifier_prefix()
        organization = ProfileTemplates._get_organization()

        return {
            'PayloadContent': [],
            'PayloadDisplayName': display_name,
            'PayloadIdentifier': f"{identifier_prefix}.{profile_uuid}" if identifier_prefix else profile_uuid,
            'PayloadOrganization': organization,
            'PayloadScope': 'System',
            'PayloadType': 'Configuration',
            'PayloadUUID': profile_uuid,
            'PayloadVersion': 1,
            'TargetDeviceType': 5
        }

    @staticmethod
    def _build_code_requirement(bundle_id: str, team_id: str, designated_requirement: str) -> str:
        """Return a code requirement string, preferring the verbatim DR over a constructed fallback."""
        if designated_requirement:
            return designated_requirement
        if team_id:
            return (
                f'identifier "{bundle_id}" and anchor apple generic and '
                f'certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and '
                f'certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and '
                f'certificate leaf[subject.OU] = {team_id}'
            )
        return f'identifier "{bundle_id}" and anchor apple'

    @staticmethod
    def _build_pppc_service_entry(req: dict[str, Any], bundle_id: str, team_id: str) -> dict[str, Any]:
        """Build a single PPPC service entry dict from a requirement, including AEReceiver fields."""
        designated_requirement = req.get('designated_requirement', '')
        code_requirement = ProfileTemplates._build_code_requirement(bundle_id, team_id, designated_requirement)
        allowed = req.get('allowed', True)
        entry = {
            'Authorization': 'Allow' if allowed else 'Deny',
            'CodeRequirement': code_requirement,
            'Identifier': bundle_id,
            'IdentifierType': 'bundleID',
        }
        ae_receiver_bundle_id = req.get('ae_receiver_bundle_id')
        if ae_receiver_bundle_id:
            ae_receiver_team_id = req.get('ae_receiver_team_id')
            ae_code_req = ProfileTemplates._build_code_requirement(
                ae_receiver_bundle_id, ae_receiver_team_id or '', ''
            )
            entry.update({
                'AEReceiverCodeRequirement': ae_code_req,
                'AEReceiverIdentifier': ae_receiver_bundle_id,
                'AEReceiverIdentifierType': 'bundleID',
            })
        return entry

    @staticmethod
    def create_pppc_profile(app_name: str, pppc_requirements: list[dict[str, Any]]) -> dict[str, Any]:
        """
        Create a PPPC configuration profile.

        Args:
            app_name: Name of the application
            pppc_requirements: List of PPPC requirements with service, bundle_id, team_id

        Returns:
            Complete PPPC configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        profile = ProfileTemplates.get_base_profile_structure(
            f"PPPC - Allow {app_name}",
            profile_uuid
        )

        # Group requirements by service type
        services = {}
        for req in pppc_requirements:
            service = req['service']
            if service not in ProfileTemplates.VALID_TCC_SERVICES:
                logger.warning(f"Skipping invalid TCC service: {service}")
                continue
            if service == 'AppleEvents' and not req.get('ae_receiver_bundle_id'):
                # Skip AppleEvents without receiver - these should be handled as warnings
                continue

            services.setdefault(service, [])
            services[service].append(
                ProfileTemplates._build_pppc_service_entry(req, req['bundle_id'], req.get('team_id', ''))
            )

        # Create the PPPC payload
        pppc_payload = {
            'PayloadDisplayName': ProfileTemplates.PPPC_DISPLAY_NAME,
            'PayloadIdentifier': f'{ProfileTemplates.PPPC_PAYLOAD_TYPE}.{payload_uuid}',
            'PayloadType': ProfileTemplates.PPPC_PAYLOAD_TYPE,
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1,
            'Services': services
        }

        profile['PayloadContent'] = [pppc_payload]
        return profile

    @staticmethod
    def create_notifications_profile(app_name: str, bundle_ids: list[str]) -> dict[str, Any]:
        """
        Create a Notifications configuration profile.

        Args:
            app_name: Name of the application
            bundle_ids: Bundle identifier(s) of the application(s) - can be string or list

        Returns:
            Complete Notifications configuration profile
        """
        # Ensure bundle_ids is a list
        if isinstance(bundle_ids, str):
            bundle_ids = [bundle_ids]
        elif not isinstance(bundle_ids, list):
            bundle_ids = [str(bundle_ids)]

        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        profile = ProfileTemplates.get_base_profile_structure(
            f"Notifications - Allow {app_name}",
            profile_uuid
        )

        # Create notification settings for each bundle ID
        notification_settings = []
        for bundle_id in bundle_ids:
            notification_settings.append({
                'AlertType': 1,
                'BadgesEnabled': True,
                'BundleIdentifier': bundle_id,
                'CriticalAlertEnabled': True,
                'GroupingType': 0,
                'NotificationsEnabled': True,
                'PreviewType': 1,
                'ShowInLockScreen': True,
                'ShowInNotificationCenter': True,
                'SoundsEnabled': True
            })

        # Create the notifications payload
        notifications_payload = {
            'NotificationSettings': notification_settings,
            'PayloadDisplayName': 'Notifications',
            'PayloadIdentifier': f'com.apple.notificationsettings.{payload_uuid}',
            'PayloadType': 'com.apple.notificationsettings',
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1
        }

        profile['PayloadContent'] = [notifications_payload]
        return profile

    @staticmethod
    def create_system_extension_profile(
        app_name: str, team_ids: list[str],
        non_removable_extensions: dict[str, list[str]] | None = None
    ) -> dict[str, Any]:
        """
        Create a System Extension configuration profile.

        Args:
            app_name: Name of the application
            team_ids: List of Team IDs to allow
            non_removable_extensions: Optional dict mapping team_id to list of extension bundle IDs
                that cannot be removed from UI (macOS 15+). e.g. {'TEAMID': ['com.app.ext1']}

        Returns:
            Complete System Extension configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        profile = ProfileTemplates.get_base_profile_structure(
            f"System Extension - Allow {app_name}",
            profile_uuid
        )

        # Create the system extension payload
        sysext_payload = {
            'AllowUserOverrides': True,
            'AllowedTeamIdentifiers': team_ids,
            'PayloadDisplayName': 'System Extension Policy',
            'PayloadIdentifier': f'com.apple.system-extension-policy.{payload_uuid}',
            'PayloadType': 'com.apple.system-extension-policy',
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1
        }

        if non_removable_extensions:
            sysext_payload['NonRemovableFromUISystemExtensions'] = non_removable_extensions

        profile['PayloadContent'] = [sysext_payload]
        return profile

    @staticmethod
    def create_kernel_extension_profile(
        app_name: str, team_ids: list[str], bundle_ids: list[str] | None = None
    ) -> dict[str, Any]:
        """
        Create a Kernel Extension configuration profile.

        Args:
            app_name: Name of the application
            team_ids: List of Team IDs to allow
            bundle_ids: Optional list of specific bundle IDs to allow

        Returns:
            Complete Kernel Extension configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        profile = ProfileTemplates.get_base_profile_structure(
            f"Kernel Extension - {app_name}",
            profile_uuid
        )

        # Create the kernel extension payload
        kext_payload = {
            'AllowedTeamIdentifiers': team_ids,
            'PayloadDisplayName': 'Kernel Extension Policy',
            'PayloadIdentifier': f'com.apple.syspolicy.kernel-extension-policy.{payload_uuid}',
            'PayloadType': 'com.apple.syspolicy.kernel-extension-policy',
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1
        }

        # Add specific bundle IDs if provided
        if bundle_ids:
            kext_payload['AllowedKernelExtensions'] = {}
            for team_id in team_ids:
                kext_payload['AllowedKernelExtensions'][team_id] = bundle_ids

        profile['PayloadContent'] = [kext_payload]
        return profile

    @staticmethod
    def create_screen_recording_profile(app_name: str, bundle_id: str, team_id: str = None) -> dict[str, Any]:
        """
        Create a Screen Recording configuration profile.

        Args:
            app_name: Name of the application
            bundle_id: Bundle identifier of the application
            team_id: Team identifier for code signing (optional)

        Returns:
            Complete Screen Recording configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        profile = ProfileTemplates.get_base_profile_structure(
            f"Screen Recording - Allow {app_name}",
            profile_uuid
        )

        # Generate code requirement string (same format as PPPC profiles)
        if team_id:
            code_requirement = (
                f'identifier "{bundle_id}" and anchor apple generic and '
                f'certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and '
                f'certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and '
                f'certificate leaf[subject.OU] = {team_id}'
            )
        else:
            code_requirement = f'identifier "{bundle_id}" and anchor apple generic'

        # Create the screen recording PPPC payload
        pppc_payload = {
            'PayloadDisplayName': ProfileTemplates.PPPC_DISPLAY_NAME,
            'PayloadIdentifier': f'{ProfileTemplates.PPPC_PAYLOAD_TYPE}.{payload_uuid}',
            'PayloadType': ProfileTemplates.PPPC_PAYLOAD_TYPE,
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1,
            'Services': {
                'ScreenCapture': [
                    {
                        'Authorization': 'AllowStandardUserToSetSystemService',
                        'CodeRequirement': code_requirement,
                        'Identifier': bundle_id,
                        'IdentifierType': 'bundleID',
                    }
                ]
            }
        }

        profile['PayloadContent'] = [pppc_payload]
        return profile

    @staticmethod
    def create_content_filter_profile(app_name: str, bundle_id: str, team_id: str) -> dict[str, Any]:
        """
        Create a Content Filter configuration profile.

        Args:
            app_name: Name of the application
            bundle_id: Bundle identifier of the application
            team_id: Team identifier of the application

        Returns:
            Complete Content Filter configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        profile = ProfileTemplates.get_base_profile_structure(
            f"Content Filter - {app_name}",
            profile_uuid
        )

        # Create the web content filter payload
        filter_payload = {
            'FilterBrowsers': True,
            'FilterSockets': True,
            'FilterType': 'Plugin',
            'Organization': ProfileTemplates._get_organization(),
            'PayloadDisplayName': 'Web Content Filter',
            'PayloadIdentifier': f'com.apple.webcontent-filter.{payload_uuid}',
            'PayloadType': 'com.apple.webcontent-filter',
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1,
            'PluginBundleID': bundle_id,
            'UserDefinedName': f'{app_name} Content Filter'
        }

        profile['PayloadContent'] = [filter_payload]
        return profile

    @staticmethod
    def create_managed_login_items_profile(app_name: str, login_items: list[dict[str, Any]]) -> dict[str, Any]:
        """
        Create a Service Management - Managed Login Items configuration profile.

        Args:
            app_name: Name of the application
            login_items: List of login items with bundle_id and team_id

        Returns:
            Complete Service Management configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        profile = ProfileTemplates.get_base_profile_structure(
            f"Managed Login Items - Allow {app_name}",
            profile_uuid
        )

        # Create rules using the appropriate RuleType (Label for LaunchAgents/Daemons, BundleIdentifier for apps)
        rules = []
        # Track (rule_type, bundle_id) tuples to allow same bundle_id with different rule types
        added_rule_keys = set()

        # Create one rule per identifier
        for item in login_items:
            bundle_id = item.get('bundle_id', '')
            team_id = item.get('team_id', '')
            # Default to BundleIdentifier for backward compatibility
            rule_type = item.get('rule_type', 'BundleIdentifier')

            logger.info(f"DEBUG: Processing item - bundle_id={bundle_id}, team_id={team_id}, rule_type={rule_type}")

            # Create unique key combining rule type and bundle ID
            rule_key = (rule_type, bundle_id)

            # Add rule if we have both identifier and team_id, and this specific rule combination hasn't been added
            if bundle_id and team_id and rule_key not in added_rule_keys:
                rules.append({
                    'RuleType': rule_type,
                    'RuleValue': bundle_id,
                    'TeamIdentifier': team_id
                })
                added_rule_keys.add(rule_key)
                logger.info(f"Added {rule_type} rule: {bundle_id} (team: {team_id})")

        # Create the service management payload (com.apple.servicemanagement)
        service_payload = {
            'PayloadDisplayName': ProfileTemplates.SERVICE_MGMT_DISPLAY_NAME,
            'PayloadIdentifier': f'{ProfileTemplates.SERVICE_MGMT_PAYLOAD_TYPE}.{payload_uuid}',
            'PayloadType': ProfileTemplates.SERVICE_MGMT_PAYLOAD_TYPE,
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1,
            'Rules': rules
        }

        profile['PayloadContent'] = [service_payload]
        return profile

    @staticmethod
    def _get_bundle_prefix(bundle_ids: list[str]) -> str:
        """
        Extract the common prefix from bundle identifiers.

        Args:
            bundle_ids: List of bundle identifiers

        Returns:
            Common prefix suitable for prefix rules
        """
        if not bundle_ids:
            return ''

        if len(bundle_ids) == 1:
            # For single bundle ID, use the company prefix (e.g., com.autodesk)
            parts = bundle_ids[0].split('.')
            return '.'.join(parts[:2]) if len(parts) >= 2 else bundle_ids[0]

        # For multiple bundle IDs, find common prefix
        prefix = bundle_ids[0]
        for bundle_id in bundle_ids[1:]:
            while not bundle_id.startswith(prefix) and prefix:
                prefix = prefix[:-1]

        # Ensure we end at a logical boundary (dot)
        if '.' in prefix:
            prefix = prefix.rsplit('.', 1)[0]

        return prefix if prefix else bundle_ids[0].split('.')[0]

    @staticmethod
    def create_enhanced_managed_login_items_profile(
        app_name: str, login_items: list[dict[str, Any]], system_detected_items: list[dict[str, Any]] | None = None
    ) -> dict[str, Any]:
        """
        Create an enhanced Service Management - Managed Login Items configuration profile
        that uses exact identifiers when available from system monitoring.

        Args:
            app_name: Name of the application
            login_items: List of login items from static analysis
            system_detected_items: List of login items detected from BTM/BlockBlock monitoring

        Returns:
            Complete Service Management configuration profile with exact rules when possible
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        profile = ProfileTemplates.get_base_profile_structure(
            f"Managed Login Items - Allow {app_name}",
            profile_uuid
        )

        rules = []
        # Track (rule_type, bundle_id) tuples to allow same bundle_id with different rule types
        added_rule_keys = set()

        # Combine all login items data
        all_items = login_items.copy()
        if system_detected_items:
            all_items.extend(system_detected_items)

        # Strategy: Use exact rules based on detected type (BundleIdentifier for apps, Label for LaunchAgents/Daemons)
        # Extract all unique rules from all sources
        for item in all_items:
            bundle_id = item.get('bundle_id', '')
            team_id = item.get('team_id', '')
            # Default to BundleIdentifier if not specified
            rule_type = item.get('rule_type', 'BundleIdentifier')

            # Create unique key combining rule type and bundle ID
            rule_key = (rule_type, bundle_id)

            # Add rule if we have both bundle_id and team_id, and this specific rule combination hasn't been added
            if bundle_id and team_id and rule_key not in added_rule_keys:
                rules.append({
                    'RuleType': rule_type,
                    'RuleValue': bundle_id,
                    'TeamIdentifier': team_id
                })
                added_rule_keys.add(rule_key)
                logger.info(f"Added {rule_type} rule: {bundle_id} (team: {team_id})")

        # Create the service management payload
        service_payload = {
            'PayloadDisplayName': ProfileTemplates.SERVICE_MGMT_DISPLAY_NAME,
            'PayloadIdentifier': f'{ProfileTemplates.SERVICE_MGMT_PAYLOAD_TYPE}.{payload_uuid}',
            'PayloadType': ProfileTemplates.SERVICE_MGMT_PAYLOAD_TYPE,
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1,
            'Rules': rules
        }

        profile['PayloadContent'] = [service_payload]
        return profile

    @staticmethod
    def create_consolidated_pppc_profile(
        pppc_requirements: list[dict[str, Any]], display_name: str = None
    ) -> dict[str, Any]:
        """
        Create a consolidated PPPC configuration profile for multiple applications.

        Args:
            pppc_requirements: List of PPPC requirements from multiple apps
            display_name: Optional custom display name for the profile

        Returns:
            Complete consolidated PPPC configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        # Use provided display name or generate one based on app names
        if display_name:
            profile_display_name = display_name
        else:
            app_names = list({req['app_name'] for req in pppc_requirements})
            if len(app_names) == 1:
                profile_display_name = f"PPPC - Allow {app_names[0]}"
            else:
                profile_display_name = f"PPPC - Allow {len(app_names)} Applications"

        profile = ProfileTemplates.get_base_profile_structure(profile_display_name, profile_uuid)

        # Group requirements by service type and deduplicate by bundle_id.
        # Multiple apps may share the same service, but the same app must not
        # appear twice in the same service.
        services = {}
        for req in pppc_requirements:
            service = req['service']
            if service not in ProfileTemplates.VALID_TCC_SERVICES:
                logger.warning(f"Skipping invalid TCC service: {service}")
                continue
            if service == 'AppleEvents' and not req.get('ae_receiver_bundle_id'):
                # Skip AppleEvents without receiver - these should be handled as warnings
                continue

            bundle_id = req['bundle_id']
            services.setdefault(service, [])

            # Deduplicate: skip if this bundle_id is already present for this service
            if any(entry.get('Identifier') == bundle_id for entry in services[service]):
                continue

            services[service].append(
                ProfileTemplates._build_pppc_service_entry(req, bundle_id, req.get('team_id', ''))
            )

        # Create the PPPC payload
        pppc_payload = {
            'PayloadDisplayName': ProfileTemplates.PPPC_DISPLAY_NAME,
            'PayloadIdentifier': f'{ProfileTemplates.PPPC_PAYLOAD_TYPE}.{payload_uuid}',
            'PayloadType': ProfileTemplates.PPPC_PAYLOAD_TYPE,
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1,
            'Services': services
        }

        profile['PayloadContent'] = [pppc_payload]
        return profile

    @staticmethod
    def create_per_service_pppc_profile(
        service_key: str, pppc_requirements: list[dict[str, Any]], display_name: str
    ) -> dict[str, Any]:
        """
        Create a single-service PPPC profile for one TCC service.

        Args:
            service_key: TCC service key (e.g. 'Accessibility', 'ScreenCapture')
            pppc_requirements: List of PPPC requirements for this service
            display_name: Profile display name

        Returns:
            Complete PPPC configuration profile containing only this service
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        if service_key not in ProfileTemplates.VALID_TCC_SERVICES:
            logger.warning(
                f"create_per_service_pppc_profile: '{service_key}' is not a valid TCC service key"
                " — profile may be ignored by MDM"
            )

        profile = ProfileTemplates.get_base_profile_structure(display_name, profile_uuid)

        entries = []
        seen_keys: set[str] = set()
        for req in pppc_requirements:
            bundle_id = req['bundle_id']
            if service_key == 'AppleEvents' and not req.get('ae_receiver_bundle_id'):
                logger.warning(f"Skipping AppleEvents entry for '{bundle_id}' — missing ae_receiver_bundle_id")
                continue
            key = (bundle_id, req.get('team_id', ''), req.get('ae_receiver_bundle_id', ''))
            if key in seen_keys:
                continue
            seen_keys.add(key)
            entry = ProfileTemplates._build_pppc_service_entry(req, bundle_id, req.get('team_id', ''))
            # Screen capture uses AllowStandardUserToSetSystemService when allowing (not when denying)
            if service_key == 'ScreenCapture' and entry['Authorization'] == 'Allow':
                entry['Authorization'] = 'AllowStandardUserToSetSystemService'
            entries.append(entry)

        if not entries:
            raise ValueError(
                f"create_per_service_pppc_profile: all entries were filtered for service"
                f" '{service_key}' — no profile generated"
            )

        pppc_payload = {
            'PayloadDisplayName': ProfileTemplates.PPPC_DISPLAY_NAME,
            'PayloadIdentifier': f'{ProfileTemplates.PPPC_PAYLOAD_TYPE}.{payload_uuid}',
            'PayloadType': ProfileTemplates.PPPC_PAYLOAD_TYPE,
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1,
            'Services': {service_key: entries},
        }

        profile['PayloadContent'] = [pppc_payload]
        return profile

    @staticmethod
    def create_file_provider_auto_enablement_profile(app_name: str, bundle_id: str, team_id: str) -> dict[str, Any]:
        """
        Create a File Provider Auto-Enablement configuration profile (com.apple.fileproviderd).

        Requires macOS 26.4+. Adds the app's domain to ManagementDomainAutoEnablementList,
        suppressing the "Enable [App]" sync popup for users.

        Args:
            app_name: Name of the application
            bundle_id: Bundle identifier of the application
            team_id: Team identifier of the application

        Returns:
            Complete File Provider Auto-Enablement configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        profile = ProfileTemplates.get_base_profile_structure(
            f"File Provider Auto-Enablement - Allow {app_name}",
            profile_uuid
        )

        fp_payload = {
            'ManagementDomainAutoEnablementList': [f"{bundle_id} ({team_id})"],
            'PayloadDisplayName': ProfileTemplates.FILE_PROVIDER_PAYLOAD_DISPLAY_NAME,
            'PayloadIdentifier': f'com.apple.fileproviderd.{payload_uuid}',
            'PayloadType': 'com.apple.fileproviderd',
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1,
        }

        profile['PayloadContent'] = [fp_payload]
        return profile

    @staticmethod
    def create_consolidated_file_provider_auto_enablement_profile(
        app_names: list[str], domain_entries: list[str]
    ) -> dict[str, Any]:
        """
        Create a File Provider Auto-Enablement profile covering multiple apps.

        Args:
            app_names: List of application names (for display)
            domain_entries: List of "bundle_id (team_id)" strings for ManagementDomainAutoEnablementList

        Returns:
            Complete File Provider Auto-Enablement configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        display_name = (
            f"File Provider Auto-Enablement - Allow {app_names[0]}"
            if len(app_names) == 1
            else f"File Provider Auto-Enablement - Allow {len(app_names)} Applications"
        )

        profile = ProfileTemplates.get_base_profile_structure(display_name, profile_uuid)

        fp_payload = {
            'ManagementDomainAutoEnablementList': domain_entries,
            'PayloadDisplayName': ProfileTemplates.FILE_PROVIDER_PAYLOAD_DISPLAY_NAME,
            'PayloadIdentifier': f'com.apple.fileproviderd.{payload_uuid}',
            'PayloadType': 'com.apple.fileproviderd',
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1,
        }

        profile['PayloadContent'] = [fp_payload]
        return profile

    @staticmethod
    def create_consolidated_screen_recording_profile(
        screen_recording_requirements: list[dict[str, Any]], display_name: str | None = None
    ) -> dict[str, Any]:
        """
        Create a consolidated Screen Recording configuration profile for multiple applications.

        Args:
            screen_recording_requirements: List of screen recording requirements from multiple apps
            display_name: Optional custom display name for the profile

        Returns:
            Complete consolidated Screen Recording configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        # Use provided display name or generate one based on app names
        if display_name:
            profile_display_name = display_name
        else:
            app_names = list({req['app_name'] for req in screen_recording_requirements})
            if len(app_names) == 1:
                profile_display_name = f"Screen Recording - Allow {app_names[0]}"
            else:
                profile_display_name = f"Screen Recording - Allow {len(app_names)} Applications"

        profile = ProfileTemplates.get_base_profile_structure(profile_display_name, profile_uuid)

        # Build screen capture entries for all apps
        screen_capture_entries = []
        for req in screen_recording_requirements:
            bundle_id = req['bundle_id']
            team_id = req['team_id']

            # Use the designated requirement from the binary's code signature verbatim when
            # available; only construct a fallback string if none was captured.
            designated_requirement = req.get('designated_requirement', '')
            if designated_requirement:
                code_requirement = designated_requirement
            elif team_id:
                code_requirement = (
                    f'identifier "{bundle_id}" and anchor apple generic and '
                    f'certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and '
                    f'certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and '
                    f'certificate leaf[subject.OU] = {team_id}'
                )
            else:
                code_requirement = f'identifier "{bundle_id}" and anchor apple generic'

            screen_capture_entries.append({
                'Authorization': 'AllowStandardUserToSetSystemService',
                'CodeRequirement': code_requirement,
                'Identifier': bundle_id,
                'IdentifierType': 'bundleID',
            })

        # Create the screen recording PPPC payload
        pppc_payload = {
            'PayloadDisplayName': ProfileTemplates.PPPC_DISPLAY_NAME,
            'PayloadIdentifier': f'{ProfileTemplates.PPPC_PAYLOAD_TYPE}.{payload_uuid}',
            'PayloadType': ProfileTemplates.PPPC_PAYLOAD_TYPE,
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1,
            'Services': {
                'ScreenCapture': screen_capture_entries
            }
        }

        profile['PayloadContent'] = [pppc_payload]
        return profile

    @staticmethod
    def create_consolidated_notifications_profile(
        notifications_requirements: list[dict[str, Any]], display_name: str | None = None
    ) -> dict[str, Any]:
        """
        Create a consolidated Notifications configuration profile for multiple applications.

        Args:
            notifications_requirements: List of notifications requirements from multiple apps
            display_name: Optional custom display name for the profile

        Returns:
            Complete consolidated Notifications configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        # Use provided display name or generate one based on app names
        if display_name:
            profile_display_name = display_name
        else:
            app_names = list({req['app_name'] for req in notifications_requirements})
            if len(app_names) == 1:
                profile_display_name = f"Notifications - Allow {app_names[0]}"
            else:
                profile_display_name = f"Notifications - Allow {len(app_names)} Applications"

        profile = ProfileTemplates.get_base_profile_structure(profile_display_name, profile_uuid)

        # Collect notification settings for all applications
        notification_settings = []
        for req in notifications_requirements:
            bundle_id = req['bundle_id']
            # Only add if bundle ID exists
            if bundle_id:
                notification_settings.append({
                    'AlertType': 1,
                    'BadgesEnabled': True,
                    'BundleIdentifier': bundle_id,
                    'CriticalAlertEnabled': True,
                    'GroupingType': 0,
                    'NotificationsEnabled': True,
                    'PreviewType': 1,
                    'ShowInLockScreen': True,
                    'ShowInNotificationCenter': True,
                    'SoundsEnabled': True
                })

        # Create the notifications payload
        notifications_payload = {
            'NotificationSettings': notification_settings,
            'PayloadDisplayName': 'Notifications',
            'PayloadIdentifier': f'com.apple.notificationsettings.{payload_uuid}',
            'PayloadType': 'com.apple.notificationsettings',
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1
        }

        profile['PayloadContent'] = [notifications_payload]
        return profile

    @staticmethod
    def create_consolidated_managed_login_items_profile(
        login_items_requirements: list[dict[str, Any]], display_name: str | None = None
    ) -> dict[str, Any]:
        """
        Create a consolidated Managed Login Items configuration profile for multiple applications.

        Args:
            login_items_requirements: List of login items requirements from multiple apps
            display_name: Optional custom display name for the profile

        Returns:
            Complete consolidated Managed Login Items configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        # Use provided display name or generate one based on app names
        if display_name:
            profile_display_name = display_name
        else:
            app_names = list({req['app_name'] for req in login_items_requirements})
            if len(app_names) == 1:
                profile_display_name = f"Managed Login Items - Allow {app_names[0]}"
            else:
                profile_display_name = f"Managed Login Items - Allow {len(app_names)} Applications"

        profile = ProfileTemplates.get_base_profile_structure(profile_display_name, profile_uuid)

        # Create rules using BundleIdentifier with exact bundle IDs
        rules = []
        added_bundle_ids = set()

        # Create one rule per bundle ID
        for req in login_items_requirements:
            team_id = req.get('team_id', '')
            bundle_id = req.get('bundle_id', '')

            # Add bundle ID rule if we have both bundle_id and team_id
            if bundle_id and team_id and bundle_id not in added_bundle_ids:
                rules.append({
                    'RuleType': 'BundleIdentifier',
                    'RuleValue': bundle_id,
                    'TeamIdentifier': team_id
                })
                added_bundle_ids.add(bundle_id)
                logger.info(f"Added BundleIdentifier rule: {bundle_id} (team: {team_id})")

        # Create the service management payload
        service_payload = {
            'PayloadDisplayName': ProfileTemplates.SERVICE_MGMT_DISPLAY_NAME,
            'PayloadIdentifier': f'{ProfileTemplates.SERVICE_MGMT_PAYLOAD_TYPE}.{payload_uuid}',
            'PayloadType': ProfileTemplates.SERVICE_MGMT_PAYLOAD_TYPE,
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1,
            'Rules': rules
        }

        profile['PayloadContent'] = [service_payload]
        return profile

    @staticmethod
    def _build_non_removable_extensions(requirements: list[dict[str, Any]]) -> dict[str, list[str]]:
        """Build NonRemovableFromUISystemExtensions dict (macOS 15+): team_id → [bundle_ids]."""
        non_removable: dict[str, list[str]] = {}
        for req in requirements:
            req_team_id = req.get('team_id')
            if not req_team_id:
                continue
            for ext in req.get('extension_bundles', []):
                bundle_id = ext.get('bundle_id') if isinstance(ext, dict) else ext
                if bundle_id and bundle_id not in non_removable.setdefault(req_team_id, []):
                    non_removable[req_team_id].append(bundle_id)
        return non_removable

    @staticmethod
    def create_consolidated_system_extension_profile(
        system_extension_requirements: list[dict[str, Any]], display_name: str | None = None
    ) -> dict[str, Any]:
        """
        Create a consolidated System Extension configuration profile for multiple applications.

        Args:
            system_extension_requirements: List of system extension requirements from multiple apps
            display_name: Optional custom display name for the profile

        Returns:
            Complete consolidated System Extension configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        # Use provided display name or generate one based on app names
        if display_name:
            profile_display_name = display_name
        else:
            app_names = list({req['app_name'] for req in system_extension_requirements})
            if len(app_names) == 1:
                profile_display_name = f"System Extension - Allow {app_names[0]}"
            else:
                profile_display_name = f"System Extension - Allow {len(app_names)} Applications"

        profile = ProfileTemplates.get_base_profile_structure(profile_display_name, profile_uuid)

        # Collect all unique team IDs
        team_ids = list({req['team_id'] for req in system_extension_requirements if req.get('team_id')})

        # Build NonRemovableFromUISystemExtensions (macOS 15+): team_id → [extension bundle IDs]
        non_removable = ProfileTemplates._build_non_removable_extensions(system_extension_requirements)

        # Create the system extension payload
        organization = ProfileTemplates._get_organization()
        sysext_payload = {
            'AllowUserOverrides': True,
            'AllowedTeamIdentifiers': team_ids,
            'PayloadDisplayName': 'System Extensions',
            'PayloadIdentifier': f'com.apple.system-extension-policy.{payload_uuid}',
            'PayloadOrganization': organization,
            'PayloadType': 'com.apple.system-extension-policy',
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1
        }

        if non_removable:
            sysext_payload['NonRemovableFromUISystemExtensions'] = non_removable

        profile['PayloadContent'] = [sysext_payload]
        return profile

    @staticmethod
    def create_consolidated_kernel_extension_profile(
        kernel_extension_requirements: list[dict[str, Any]], display_name: str | None = None
    ) -> dict[str, Any]:
        """
        Create a consolidated Kernel Extension configuration profile for multiple applications.

        Args:
            kernel_extension_requirements: List of kernel extension requirements from multiple apps
            display_name: Optional custom display name for the profile

        Returns:
            Complete consolidated Kernel Extension configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        # Use provided display name or generate one based on app names
        if display_name:
            profile_display_name = display_name
        else:
            app_names = list({req['app_name'] for req in kernel_extension_requirements})
            if len(app_names) == 1:
                profile_display_name = f"Kernel Extension - {app_names[0]}"
            else:
                profile_display_name = f"Kernel Extension - {len(app_names)} Applications"

        profile = ProfileTemplates.get_base_profile_structure(profile_display_name, profile_uuid)

        # Collect all unique team IDs
        team_ids = list({req['team_id'] for req in kernel_extension_requirements if req.get('team_id')})

        # Create the kernel extension payload
        kext_payload = {
            'AllowedTeamIdentifiers': team_ids,
            'PayloadDisplayName': 'Kernel Extension Policy',
            'PayloadIdentifier': f'com.apple.syspolicy.kernel-extension-policy.{payload_uuid}',
            'PayloadType': 'com.apple.syspolicy.kernel-extension-policy',
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1
        }

        # Collect bundle IDs if available in extension_data
        bundle_ids_by_team: dict[str, list[str]] = {}
        for req in kernel_extension_requirements:
            team_id = req.get('team_id')
            bundle_id = req.get('extension_data', {}).get('bundle_id')
            if team_id and bundle_id:
                team_list = bundle_ids_by_team.setdefault(team_id, [])
                if bundle_id not in team_list:
                    team_list.append(bundle_id)

        # Add specific bundle IDs if available
        if bundle_ids_by_team:
            kext_payload['AllowedKernelExtensions'] = bundle_ids_by_team

        profile['PayloadContent'] = [kext_payload]
        return profile

    @staticmethod
    def create_consolidated_content_filter_profile(
        content_filter_requirements: list[dict[str, Any]], display_name: str | None = None
    ) -> dict[str, Any]:
        """
        Create a consolidated Content Filter configuration profile for multiple applications.

        Args:
            content_filter_requirements: List of content filter requirements from multiple apps
            display_name: Optional custom display name for the profile

        Returns:
            Complete consolidated Content Filter configuration profile
        """
        profile_uuid = ProfileTemplates.generate_uuid()
        payload_uuid = ProfileTemplates.generate_uuid()

        # Use provided display name or generate one based on app names
        if display_name:
            profile_display_name = display_name
        else:
            app_names = list({req['app_name'] for req in content_filter_requirements})
            if len(app_names) == 1:
                profile_display_name = f"Content Filter - {app_names[0]}"
            else:
                profile_display_name = f"Content Filter - {len(app_names)} Applications"

        profile = ProfileTemplates.get_base_profile_structure(profile_display_name, profile_uuid)

        # For content filter profiles, we need to determine the extension bundle ID
        # Use the first application's extension data if available
        first_req = content_filter_requirements[0]
        extensions = first_req.get('extensions', [])

        if extensions:
            # Use the first content filter extension found
            extension = extensions[0]
            filter_provider_bundle_id = extension['bundle_id']
            # Main app bundle ID
            plugin_bundle_id = first_req['bundle_id']
        else:
            # Fallback to main app bundle ID if no extensions found
            filter_provider_bundle_id = first_req['bundle_id']
            plugin_bundle_id = first_req['bundle_id']

        # Use the designated requirement from the binary's code signature verbatim when
        # available; only construct a fallback string if none was captured.
        designated_requirement = first_req.get('designated_requirement', '')
        if designated_requirement:
            filter_designated_requirement = designated_requirement
        else:
            team_id = first_req.get('team_id', '')
            filter_designated_requirement = (
                f'anchor apple generic and identifier "{filter_provider_bundle_id}" and '
                f'(certificate leaf[field.1.2.840.113635.100.6.1.9] /* exists */ or '
                f'certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and '
                f'certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and '
                f'certificate leaf[subject.OU] = {team_id})'
            )

        # Create the web content filter payload matching the LuLu example structure
        organization = ProfileTemplates._get_organization()
        filter_payload = {
            'FilterDataProviderBundleIdentifier': filter_provider_bundle_id,
            'FilterDataProviderDesignatedRequirement': filter_designated_requirement,
            'FilterPackets': False,
            'FilterSockets': True,
            'FilterType': 'Plugin',
            'PayloadDisplayName': 'Web Content Filter Payload',
            'PayloadIdentifier': f'com.apple.webcontent-filter.{payload_uuid}',
            'PayloadOrganization': organization,
            'PayloadType': 'com.apple.webcontent-filter',
            'PayloadUUID': payload_uuid,
            'PayloadVersion': 1,
            'PluginBundleID': plugin_bundle_id,
            'UserDefinedName': first_req['app_name'],
            'VendorConfig': {}
        }

        profile['PayloadContent'] = [filter_payload]
        return profile
