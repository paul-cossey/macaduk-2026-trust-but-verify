# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
System comparison methods for InstallAudit.
"""

import subprocess
import logging
from datetime import datetime
from typing import Any, Optional

logger = logging.getLogger(__name__)


class SystemComparator:
    """Handles system state comparisons and change detection."""

    # Constants for duplicated string literals
    FIELD_NAME = 'Name:'
    FIELD_DEVELOPER_NAME = 'Developer Name:'
    FIELD_TYPE = 'Type:'
    FIELD_IDENTIFIER = 'Identifier:'
    FIELD_TEAM_IDENTIFIER = 'Team Identifier:'
    FIELD_EXECUTABLE_PATH = 'Executable Path:'
    NULL_VALUE = '(null)'
    UNKNOWN_DEVELOPER = 'Unknown Developer'
    PLIST_EXTENSION = '.plist'
    APPLE_IDENTIFIER_PREFIXES = ('com.apple.', '16.com.apple.', '8.com.apple.', '2.com.apple.')

    # BTM item key and the label of its line in the BTM output, checked in this order
    BTM_FIELDS = (
        ('uuid', 'UUID:'),
        ('name', FIELD_NAME),
        ('developer_name', FIELD_DEVELOPER_NAME),
        ('team_identifier', FIELD_TEAM_IDENTIFIER),
        ('type', FIELD_TYPE),
        ('flags', 'Flags:'),
        ('disposition', 'Disposition:'),
        ('identifier', FIELD_IDENTIFIER),
        ('url', 'URL:'),
        ('executable_path', FIELD_EXECUTABLE_PATH),
        ('generation', 'Generation:'),
        ('parent_identifier', 'Parent Identifier:'),
    )

    # BTM item key, label in the change details, and whether a "(null)" value is left out
    BTM_DETAIL_FIELDS = (
        ('identifier', 'Identifier', False),
        ('name', 'Name', True),
        ('type', 'Type', False),
        ('team_identifier', 'Team Identifier', False),
        ('url', 'URL', True),
        ('executable_path', 'Executable Path', True),
        ('developer_name', 'Developer', True),
        ('flags', 'Flags', False),
    )

    def __init__(
        self,
        initial_sysext: Optional[str] = None,
        initial_btm: Optional[str] = None,
        initial_notifications: Optional[list[dict[str, Any]]] = None,
        report_data: Optional[dict[str, Any]] = None
    ) -> None:
        """Initialize SystemComparator with initial state data."""
        self.initial_sysext = initial_sysext
        self.initial_btm = initial_btm
        self.initial_notifications = initial_notifications
        self.report_data = report_data or {}

    def _compare_system_checks(self) -> Optional[dict[str, Any]]:
        """Compare current system state with initial state"""
        try:
            print("\n\nComparing system states")
            print("=" * 60)

            changes = {
                "system_extensions": [],
                "login_items": [],
                "notifications": []
            }

            # Check system extensions
            new_extensions = self._compare_system_extensions()
            if new_extensions:
                changes["system_extensions"] = new_extensions

            # Check managed login items
            print("Checking managed login items changes...")
            btm_changes = self._compare_btm_database()
            file_changes = self._compare_launch_items()

            # Combine all login item changes
            all_changes = []
            all_changes.extend(btm_changes)
            all_changes.extend(file_changes)

            if all_changes:
                changes["login_items"] = all_changes
                print(f"   Found {len(all_changes)} login item changes")
            else:
                print("   No login items changes detected")

            # Check notifications database changes
            notification_changes, stats = self._compare_notifications_database()
            if notification_changes:
                changes["notifications"] = notification_changes
                print("\nNotification Changes Summary:")
                print(f"  New permissions: {stats['new_permissions']}")
                print(f"  Status changes: {stats['status_changes']}")
                print(f"  Apps with new notifications: {stats['new_activity']}")
            else:
                print("No Notification changes found")

            # Always save system changes to report data
            self.report_data["system_changes"] = changes

            return changes

        except Exception as e:
            logger.exception("Error comparing system states")
            print(f"❌ Error comparing system states: {e}")
            return None

    def _compare_system_extensions(self) -> list[str]:
        """Check system extensions and return list of new extensions"""
        print("Checking system extensions changes...")
        current_sysext = subprocess.run(
            ["systemextensionsctl", "list"],
            capture_output=True,
            text=True
        ).stdout.strip()

        initial_sysext = getattr(self, 'initial_sysext', '')
        if current_sysext != initial_sysext:
            initial_lines = set(initial_sysext.splitlines()) if initial_sysext else set()
            current_lines = set(current_sysext.splitlines())
            new_extensions = current_lines - initial_lines
            if new_extensions:
                return list(new_extensions)
        return []

    def _parse_btm_items(self, btm_output: Optional[str]) -> dict[str, dict[str, Any]]:
        """Parse BTM output into structured items with full details using correct BTM format"""
        items = {}
        if not btm_output:
            return items

        lines = btm_output.split('\n')
        current_item = None
        current_item_data = {}

        for line in lines:
            line_stripped = line.strip()

            # Look for item numbers like "#1:", "#2:", etc.
            if line_stripped.startswith('#') and line_stripped.endswith(':') and len(line_stripped) < 10:
                # Save previous item if it exists
                if current_item is not None and current_item_data:
                    items[current_item] = current_item_data.copy()

                # Start new item
                current_item = line_stripped
                current_item_data = self._new_btm_item(line_stripped, line)

            elif current_item is not None and line_stripped:
                current_item_data['raw_lines'].append(line)
                self._apply_btm_line(current_item_data, line)

        # Don't forget the last item
        if current_item is not None and current_item_data:
            items[current_item] = current_item_data

        return items

    @staticmethod
    def _new_btm_item(item_number: str, header_line: str) -> dict[str, Any]:
        """Return an empty BTM item for the "#n:" header line."""
        return {
            'item_number': item_number,
            'uuid': '',
            'name': '',
            'developer_name': '',
            'team_identifier': '',
            'type': '',
            'flags': '',
            'disposition': '',
            'identifier': '',
            'url': '',
            'executable_path': '',
            'generation': '',
            'parent_identifier': '',
            'is_managed': False,
            'is_legacy': False,
            'raw_lines': [header_line],
            'details': []
        }

    def _apply_btm_line(self, item: dict[str, Any], line: str) -> None:
        """Record the field on a BTM item line, and keep interesting lines as details.

        Args:
            item: The BTM item being built
            line: A line from the item's section of the BTM output
        """
        # Parse specific fields based on actual BTM format
        for key, label in self.BTM_FIELDS:
            if self._line_has_btm_label(label, line):
                item[key] = line.split(label)[1].strip()
                if label == 'Flags:':
                    # Check if managed and legacy flags are present
                    if 'managed' in line.lower():
                        item['is_managed'] = True
                    if 'legacy' in line.lower():
                        item['is_legacy'] = True
                break

        # Collect interesting details for reporting
        detail_keywords = [
            self.FIELD_NAME, self.FIELD_TYPE, self.FIELD_IDENTIFIER, 'URL:',
            self.FIELD_EXECUTABLE_PATH, self.FIELD_DEVELOPER_NAME, self.FIELD_TEAM_IDENTIFIER
        ]
        if any(keyword in line for keyword in detail_keywords):
            item['details'].append(line.strip())

    @classmethod
    def _line_has_btm_label(cls, label: str, line: str) -> bool:
        """Check whether the line carries the BTM field label."""
        if label == cls.FIELD_NAME:
            return label in line and cls.FIELD_DEVELOPER_NAME not in line
        if label == cls.FIELD_IDENTIFIER:
            # Use strip() to handle leading spaces
            return line.strip().startswith(label)
        return label in line

    def _compare_btm_database(self) -> list[dict[str, Any]]:
        """Check BTM database and return list of BTM changes"""
        current_btm = subprocess.run(
            ["sfltool", "dumpbtm"],
            capture_output=True,
            text=True
        ).stdout.strip()

        # Store current BTM for profile generation
        self.current_btm = current_btm

        initial_btm = getattr(self, 'initial_btm', '')
        initial_btm_items = self._parse_btm_items(initial_btm)
        current_btm_items = self._parse_btm_items(current_btm)

        # Find new items by comparing identifiers for ALL BTM items (managed and non-managed)
        initial_all_identifiers = self._btm_identifiers(initial_btm_items)
        current_all_identifiers = self._btm_identifiers(current_btm_items)
        new_identifiers = current_all_identifiers - initial_all_identifiers

        # Create detailed reports for ALL new BTM items (managed and non-managed)
        return [
            self._btm_change(item_data)
            for item_data in current_btm_items.values()
            if self._is_reportable_btm_item(item_data, new_identifiers)
        ]

    def _btm_identifiers(self, btm_items: dict[str, dict[str, Any]]) -> set[str]:
        """Return the identifiers of the BTM items, leaving out empty and placeholder ones."""
        return {
            data['identifier'] for data in btm_items.values()
            if data.get('identifier') and data['identifier'] not in [self.NULL_VALUE, self.UNKNOWN_DEVELOPER]
        }

    def _is_reportable_btm_item(self, item_data: dict[str, Any], new_identifiers: set[str]) -> bool:
        """A BTM item is reportable if it is new and is neither a placeholder nor an Apple item."""
        identifier = item_data.get('identifier')
        # new_identifiers never holds empty, "(null)" or "Unknown Developer" identifiers
        return identifier in new_identifiers and not identifier.startswith(self.APPLE_IDENTIFIER_PREFIXES)

    def _btm_change(self, item_data: dict[str, Any]) -> dict[str, Any]:
        """Describe a new BTM item as a login item change."""
        # Create a detailed description
        details = []
        for key, label, skip_null in self.BTM_DETAIL_FIELDS:
            value = item_data.get(key)
            if value and not (skip_null and value == self.NULL_VALUE):
                details.append(f"{label}: {value}")

        # Determine the type based on managed status
        is_managed = item_data.get('is_managed', False)
        item_type = 'managed_login_item' if is_managed else 'login_item'
        summary_prefix = 'New Managed Login Item' if is_managed else 'New Login Item'

        return {
            'type': item_type,
            'identifier': item_data['identifier'],
            'name': item_data.get('name', ''),
            'team_identifier': item_data.get('team_identifier', ''),
            'executable_path': item_data.get('executable_path', ''),
            'url': item_data.get('url', ''),
            'summary': f"{summary_prefix}: {item_data['identifier']}",
            'details': details,
            'raw_btm_section': '\n'.join(item_data['raw_lines']),
            'is_managed': is_managed
        }

    def _get_launch_items(self) -> set[str]:
        """Get current launch daemon and agent files"""
        items = set()
        try:
            # Check LaunchDaemons
            daemon_result = subprocess.run(["ls", "/Library/LaunchDaemons/"],
                                           capture_output=True, text=True)
            if daemon_result.returncode == 0:
                for item in daemon_result.stdout.strip().split('\n'):
                    if item.endswith(self.PLIST_EXTENSION):
                        items.add(f"LaunchDaemon: {item}")

            # Check LaunchAgents (system-wide)
            agent_result = subprocess.run(["ls", "/Library/LaunchAgents/"],
                                          capture_output=True, text=True)
            if agent_result.returncode == 0:
                for item in agent_result.stdout.strip().split('\n'):
                    if item.endswith(self.PLIST_EXTENSION):
                        items.add(f"LaunchAgent: {item}")

        except Exception:
            pass
        return items

    def _compare_launch_items(self) -> list[str]:
        """Check actual LaunchDaemons and LaunchAgents files and return file changes"""
        initial_launch_items = getattr(self, 'initial_launch_items', set())
        current_launch_items = self._get_launch_items()

        # Store current launch items for profile generation
        self.current_launch_items = current_launch_items

        new_launch_items = current_launch_items - initial_launch_items

        if new_launch_items:
            return [f"New file: {item}" for item in sorted(new_launch_items)]
        return []

    def _compare_notifications_database(self) -> tuple[list[dict[str, Any]], dict[str, int]]:
        """Check notifications database changes and return changes and stats"""
        print("Checking notifications database changes...")
        current_notifications = self._check_notifications_db()

        # Create dictionaries for easier comparison
        initial_notifications = getattr(self, 'initial_notifications', [])
        initial_notifs = {n['bundle_id']: n for n in initial_notifications} if initial_notifications else {}
        current_notifs = {n['bundle_id']: n for n in current_notifications}

        # Compare notifications
        notification_changes = []

        # Track statistics for summary
        stats = {
            "new_permissions": 0,
            "status_changes": 0,
            "new_activity": 0
        }

        # Get all bundle IDs from both initial and current states
        all_bundle_ids = set(initial_notifs.keys()) | set(current_notifs.keys())

        # Process each bundle ID
        for bundle_id in all_bundle_ids:
            current_notif = current_notifs.get(bundle_id)
            initial_notif = initial_notifs.get(bundle_id)

            if current_notif and not initial_notif:
                # New notification entry
                notification_changes.append({
                    "type": "new",
                    "bundle_id": bundle_id,
                    "name": current_notif.get('name', ''),
                    "status": current_notif['status'],
                    "details": (
                        f"New notification permission for {bundle_id}: "
                        f"{current_notif['status']}"
                    ),
                    "is_helper": current_notif.get('is_helper', False),
                    "path": current_notif.get('path', ''),
                    "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                })
                stats["new_permissions"] += 1
            elif current_notif and initial_notif:
                # Check for status changes
                if current_notif['status'] != initial_notif['status']:
                    notification_changes.append({
                        "type": "modified",
                        "bundle_id": bundle_id,
                        "name": current_notif.get('name', ''),
                        "old_status": initial_notif['status'],
                        "new_status": current_notif['status'],
                        "details": (
                            f"Permission changed for {bundle_id}: "
                            f"{initial_notif['status']} → {current_notif['status']}"
                        ),
                        "is_helper": current_notif.get('is_helper', False),
                        "path": current_notif.get('path', ''),
                        "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                    })
                    stats["status_changes"] += 1

                # Check for notification count changes
                current_count = current_notif.get('notification_count', 0) or 0
                initial_count = initial_notif.get('notification_count', 0) or 0

                if current_count > initial_count:
                    new_notifications = current_count - initial_count
                    notification_changes.append({
                        "type": "activity",
                        "bundle_id": bundle_id,
                        "name": current_notif.get('name', ''),
                        "old_count": initial_count,
                        "new_count": current_count,
                        "new_notifications": new_notifications,
                        "last_notification": current_notif['last_notification'],
                        "details": f"New notifications for {bundle_id}: {new_notifications} new notifications",
                        "is_helper": current_notif.get('is_helper', False),
                        "path": current_notif.get('path', ''),
                        "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                    })
                    stats["new_activity"] += 1

        return notification_changes, stats

    @staticmethod
    def _compare_versions(version1: str, version2: str) -> int:
        """Compare two version strings"""
        def normalize(v: str) -> list[int]:
            """Split a dotted version string into integer parts."""
            return [int(x) for x in v.split(".")]

        v1 = normalize(version1)
        v2 = normalize(version2)

        for i in range(max(len(v1), len(v2))):
            n1 = v1[i] if i < len(v1) else 0
            n2 = v2[i] if i < len(v2) else 0
            if n1 < n2:
                return -1
            elif n1 > n2:
                return 1
        return 0
