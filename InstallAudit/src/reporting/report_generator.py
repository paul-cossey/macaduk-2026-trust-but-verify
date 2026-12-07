# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Report generator module for creating markdown reports.
"""

from __future__ import annotations

import os
import re
import logging
from typing import Any, Optional

from ..utils.local_model import LocalModel
from .output_parser import OutputParser
from .formatting import CODE_ONLY_NOTE, GAP_MARKER, ai_block, text_block, wrap_text

# Set up logging
logger = logging.getLogger(__name__)


class ReportGenerator:
    """Handles generation of markdown reports for testing results."""

    # Constants for duplicated string literals
    UNKNOWN_APPLICATION = "Unknown application"
    NO_SYSTEM_EXTENSIONS = "No System Extensions found"
    NO_LOGIN_ITEMS_CHANGES = "No login items changes detected"
    INDENTED_CODE_BLOCK = "    ```"
    # DHS VirusTotal status -> (label, detection ratio shown when the scan has none)
    DHS_VT_FLAGGED = {
        "clean": ("✅ CLEAN", "0/0"),
        "malicious": ("⚠️ MALICIOUS", "unknown"),
        "suspicious": ("⚠️ SUSPICIOUS", "unknown"),
    }
    # BlockBlock process fields reported as "key: label" lines, in report order
    BB_PROCESS_FIELDS = (
        ('name', 'Name'), ('pid', 'PID'), ('path', 'Path'), ('architecture', 'Architecture'), ('uid', 'UID'),
    )

    def __init__(self) -> None:
        """Initialize the ReportGenerator."""
        # These attributes will be available through multiple inheritance
        # in the CompositeTester class from AutoUpdateTester
        pass

    @staticmethod
    def _format_vt_file_status(result: dict[str, Any]) -> list[str]:
        """Format status section for a VirusTotal file result.

        Args:
            result: Dictionary containing file scan results

        Returns:
            list: Formatted status lines
        """
        lines = []
        status = result.get("status", "unknown")

        if status == "clean":
            scan_results = result.get("scan_results", {})
            ratio = scan_results.get("detection_ratio", "0/0")
            lines.append(f"  Status: ✅ CLEAN ({ratio} detections)")
        elif status == "malicious":
            scan_results = result.get("scan_results", {})
            ratio = scan_results.get("detection_ratio", "unknown")
            lines.append(f"  Status: 🚨 MALICIOUS ({ratio} detections)")
        elif status == "suspicious":
            scan_results = result.get("scan_results", {})
            ratio = scan_results.get("detection_ratio", "unknown")
            lines.append(f"  Status: ⚠️ SUSPICIOUS ({ratio} detections)")
        elif status == "too_large":
            lines.append("  Status: 📦 TOO LARGE FOR ANALYSIS")
            lines.append("  Action required: Manual VirusTotal verification needed")
        elif status == "not_found":
            lines.append("  Status: ❓ NOT FOUND IN DATABASE")
            lines.append("  Action required: Manual verification recommended")
        elif status == "error":
            error_msg = result.get("message", "Unknown error")
            lines.append("  Status: ❌ ANALYSIS FAILED")
            lines.append(f"  Error: {error_msg}")

        return lines

    @staticmethod
    def _add_vt_file_metadata(result: dict[str, Any]) -> list[str]:
        """Add metadata fields for a VirusTotal file result.

        Args:
            result: Dictionary containing file scan results

        Returns:
            list: Formatted metadata lines
        """
        lines = []

        if result.get("permalink"):
            lines.append(f"  Report URL: {result['permalink']}")

        if result.get("analysis_type"):
            lines.append(f"  Analysis type: {result['analysis_type']}")

        if result.get("download_url"):
            lines.append(f"  Analyzed URL: {result['download_url']}")

        if result.get("sha256"):
            lines.append(f"  SHA-256: {result['sha256']}")

        return lines

    @staticmethod
    def _add_vt_summary_recommendation(
        malicious_files: int, suspicious_files: int, error_files: int, manual_check: int
    ) -> list[str]:
        """Add summary and recommendation for VirusTotal analysis.

        Args:
            malicious_files: Count of malicious files
            suspicious_files: Count of suspicious files
            error_files: Count of files with errors
            manual_check: Count of files requiring manual check

        Returns:
            list: Formatted recommendation lines
        """
        if malicious_files > 0:
            lines = [
                "🚨 SECURITY ALERT: Malicious files detected!",
                "Action required: Do not deploy this software until malware is resolved.",
                ""
            ]
        elif suspicious_files > 0:
            lines = [
                "⚠️ WARNING: Suspicious files detected.",
                "Action required: Review VirusTotal reports before deployment.",
                ""
            ]
        elif error_files > 0:
            lines = [
                "❌ ANALYSIS ERRORS: Some files could not be analyzed.",
                "Action required: Manual VirusTotal verification required for failed analyses.",
                ""
            ]
        elif manual_check > 0:
            lines = [
                "📋 Manual verification required for some files.",
                "Action required: Upload large files manually to VirusTotal.",
                ""
            ]
        else:
            lines = [
                "✅ All analyzed files passed malware screening.",
                ""
            ]
        return lines

    def _format_virustotal_section(self) -> list[str]:
        """Format VirusTotal malware analysis section.

        Returns:
            list: Lines to add to the report sections
        """
        sections = [
            "",
            "### VirusTotal Malware Analysis",
            ""
        ]

        if "virustotal_analysis" not in self.report_data:
            sections.extend([
                "```",
                "VirusTotal analysis was not performed.",
                "```"
            ])
            return sections

        vt_data = self.report_data["virustotal_analysis"]

        if "error" in vt_data:
            sections.extend([
                "```",
                f"VirusTotal analysis failed: {vt_data['error']}",
                "Manual malware verification recommended.",
                "```"
            ])
            return sections

        # Extract summary stats
        total_files = vt_data.get("total_files", 0)
        clean_files = vt_data.get("clean_files", 0)
        malicious_files = vt_data.get("malicious_files", 0)
        suspicious_files = vt_data.get("suspicious_files", 0)
        manual_check = vt_data.get("manual_check_required", 0)

        # Count files with analysis errors
        error_files = 0
        if vt_data.get("results"):
            error_files = len([r for r in vt_data["results"] if r.get("status") == "error"])

        sections.extend([
            "```",
            f"Files analyzed: {total_files}",
            f"Clean files: {clean_files}",
            f"Malicious files: {malicious_files}",
            f"Suspicious files: {suspicious_files}",
            f"Manual check required: {manual_check}",
            f"Analysis errors: {error_files}",
            ""
        ])

        # Format detailed results
        if vt_data.get("results"):
            sections.append("Detailed analysis results:")
            sections.append("")

            for result in vt_data["results"]:
                file_name = result.get("file_name", "Unknown")
                file_size = result.get("file_size_mb", "unknown")

                sections.append(f"File: {file_name} ({file_size} MB)")
                sections.extend(self._format_vt_file_status(result))
                sections.extend(self._add_vt_file_metadata(result))
                sections.append("")

        # Add summary and recommendations
        sections.extend(self._add_vt_summary_recommendation(
            malicious_files, suspicious_files, error_files, manual_check
        ))

        sections.append("```")
        return sections

    @staticmethod
    def _format_tl_binary_basic_info(result: dict[str, Any]) -> list[str]:
        """Format basic information for a ThreatLabs binary result.

        Args:
            result: Dictionary containing binary analysis results

        Returns:
            list: Formatted basic info lines
        """
        lines = []
        lines.append(f"Binary: {result.get('name', 'Unknown')}")
        lines.append(f"  Source: {result.get('source_app', 'Unknown')}")

        # Add app bundle if it's different from source and not None
        app_bundle = result.get('app_bundle')
        source_app = result.get('source_app', 'Unknown')
        logger.debug(f"Binary {result.get('name')}: app_bundle={app_bundle}, source_app={source_app}")
        if app_bundle and app_bundle != source_app:
            lines.append(f"  App Bundle: {app_bundle}")

        lines.append(f"  Path: {result.get('path', 'Unknown')}")
        lines.append(f"  SHA-256: {result.get('sha256', 'Unknown')}")

        # Add developer/signing info if available
        if result.get('developer_name'):
            lines.append(f"  Developer: {result['developer_name']}")
        if result.get('signing_id'):
            lines.append(f"  Signing ID: {result['signing_id']}")

        # Add submission ID if available
        if result.get('submission_id'):
            lines.append(f"  Submission ID: {result['submission_id']}")

        return lines

    @staticmethod
    def _format_tl_threat_level(result: dict[str, Any]) -> list[str]:
        """Format threat level section for a ThreatLabs binary result.

        Args:
            result: Dictionary containing binary analysis results

        Returns:
            list: Formatted threat level lines
        """
        lines = []
        threat_level = result.get('threat_level', 'unknown').upper()
        status = result.get('status', 'unknown')

        # Special handling for blocked/threat name
        if result.get('blocked'):
            lines.append(f"  🚫 BLOCKED: {result.get('threat_name', 'Unknown threat')}")
            if result.get('blocking_reason'):
                lines.append(f"  Blocking Reason: {result['blocking_reason']}")
        elif result.get('threat_name'):
            lines.append(f"  ⚠️  Threat: {result['threat_name']}")

        # Special handling for too_large files
        if status == 'too_large':
            file_size = result.get('file_size_mb', 'Unknown')
            message = result.get('message', 'File too large')
            lines.append(f"  Status: 📦 TOO LARGE ({file_size} MB)")
            lines.append(f"  Message: {message}")
        elif status == 'unsupported_format' or threat_level == 'UNSUPPORTED':
            file_type = result.get('file_type', 'Unknown')
            message = result.get('message', 'File type not supported by ThreatLabs API')
            lines.append("  Status: 🔧 UNSUPPORTED FORMAT")
            lines.append(f"  File Type: {file_type}")
            lines.append(f"  Message: {message}")
        elif threat_level in ['CLEAN', 'SAFE', 'BENIGN']:
            lines.append(f"  Threat Level: ✅ {threat_level}")
        elif threat_level in ['SUSPICIOUS', 'WARNING']:
            lines.append(f"  Threat Level: ⚠️  {threat_level}")
        elif threat_level in ['MALICIOUS', 'DANGER', 'THREAT']:
            lines.append(f"  Threat Level: 🚨 {threat_level}")
        elif threat_level == 'PENDING':
            lines.append("  Status: ⏳ Analysis Pending")
        else:
            lines.append(f"  Threat Level: ❓ {threat_level}")

        return lines

    @staticmethod
    def _format_tl_detections(result: dict[str, Any]) -> list[str]:
        """Format detections section for a ThreatLabs binary result.

        Args:
            result: Dictionary containing binary analysis results

        Returns:
            list: Formatted detection lines
        """
        lines = []

        if result.get('detections'):
            lines.append(f"  Detections: {len(result['detections'])}")
            # Show first 3
            for detection in result['detections'][:3]:
                det_type = detection.get('type', 'unknown')
                severity = detection.get('severity', 'unknown')
                desc = detection.get('description', 'No description')
                lines.append(f"    - [{severity.upper()}] {det_type}: {desc}")

            if len(result['detections']) > 3:
                lines.append(f"    ... and {len(result['detections']) - 3} more")

        return lines

    @staticmethod
    def _add_tl_summary_recommendation(summary: dict[str, Any], results: dict[str, Any]) -> list[str]:
        """Add summary and recommendation for ThreatLabs analysis.

        Args:
            summary: Summary statistics dictionary
            results: Full results dictionary

        Returns:
            list: Formatted recommendation lines
        """
        lines = []

        if summary.get('malicious', 0) > 0:
            lines.extend([
                "🚨 SECURITY ALERT: Malicious binaries detected!",
                "Action required: Do not deploy this software until threats are resolved.",
                ""
            ])
        elif summary.get('suspicious', 0) > 0:
            lines.extend([
                "⚠️  WARNING: Suspicious binaries detected.",
                "Action required: Review ThreatLabs reports before deployment.",
                ""
            ])
        elif summary.get('pending', 0) > 0:
            lines.extend([
                "⏳ Some analyses are still pending.",
                "Action required: Check ThreatLabs portal for complete results.",
                ""
            ])
        elif summary.get('clean', 0) > 0:
            lines.extend([
                "✅ All analyzed binaries passed security screening.",
                ""
            ])

        # Add errors if any
        if results.get('errors'):
            lines.append("Errors encountered:")
            # Show first 5 errors
            for error in results['errors'][:5]:
                lines.append(f"  - {error}")
            if len(results['errors']) > 5:
                lines.append(f"  ... and {len(results['errors']) - 5} more errors")
            lines.append("")

        return lines

    def _format_threatlabs_section(self) -> list[str]:
        """Format ThreatLabs binary analysis section.

        Returns:
            list: Lines to add to the report sections
        """
        if "threatlabs_analysis" not in self.report_data:
            return []

        sections = [
            "",
            "### ThreatLabs Binary Analysis",
            ""
        ]

        tl_data = self.report_data["threatlabs_analysis"]
        summary = tl_data.get("summary", {})
        results = tl_data.get("results", {})

        sections.extend([
            "```",
            f"Total binaries extracted: {summary.get('total_binaries', 0)}",
            f"Binaries submitted: {summary.get('submitted', 0)}",
            f"Binaries skipped: {summary.get('skipped', 0)}",
            "",
            "Analysis Results:",
            f"  Clean: {summary.get('clean', 0)}",
            f"  Suspicious: {summary.get('suspicious', 0)}",
            f"  Malicious: {summary.get('malicious', 0)}",
            f"  Pending: {summary.get('pending', 0)}",
            f"  Unknown: {summary.get('unknown', 0)}",
            f"  Too Large: {summary.get('too_large', 0)}",
            f"  Unsupported Format: {summary.get('unsupported', 0)}",
            ""
        ])

        # Display detailed results (excluding unsupported binaries)
        if results.get('results'):
            # Filter out unsupported binaries for detailed display
            displayable_results = [r for r in results['results'] if r.get('status') != 'unsupported_format']

            if displayable_results:
                sections.append("Detailed Binary Analysis:")
                sections.append("")

                for result in displayable_results:
                    sections.extend(self._format_tl_binary_basic_info(result))
                    sections.extend(self._format_tl_threat_level(result))
                    sections.extend(self._format_tl_detections(result))
                    sections.append("")

        # Summary and recommendations
        sections.extend(self._add_tl_summary_recommendation(summary, results))

        sections.append("```")
        return sections

    def _format_security_tool_sections(self, tool_events: dict[str, list[dict[str, Any]]]) -> list[str]:
        """Format all security monitoring tool sections.

        Args:
            tool_events: Dictionary of security events by tool name

        Returns:
            list: Lines to add to the report sections
        """
        sections = []

        # BlockBlock
        sections.extend(self._format_blockblock_section(tool_events))

        # DHS
        sections.extend(self._format_dhs_section(tool_events))

        # LuLu
        sections.extend(self._format_lulu_section(tool_events))

        # XProtect
        sections.extend(self._format_xprotect_section(tool_events))

        # RansomWhere
        sections.extend(self._format_ransomwhere_section(tool_events))

        # OverSight
        sections.extend(self._format_oversight_section(tool_events))

        # ReiKey
        sections.extend(self._format_reikey_section(tool_events))

        return sections

    @staticmethod
    def _format_bb_binary_info(binary_name: str, binary_path: str) -> list[str]:
        """Format binary information for BlockBlock event.

        Args:
            binary_name: Name of the binary
            binary_path: Path to the binary

        Returns:
            list: Formatted binary info lines
        """
        lines = []
        if binary_name:
            lines.append("  - Binary Information:")
            lines.append(f"    • Name: {binary_name}")
            if binary_path:
                lines.append(f"    • Path: {binary_path}")
        return lines

    @staticmethod
    def _format_bb_launch_service(path: str) -> list[str]:
        """Format launch service details for BlockBlock event.

        Args:
            path: Path to the launch service

        Returns:
            list: Formatted launch service lines
        """
        lines = []
        if "LaunchDaemons" in path:
            lines.append("  - Launch Service Details:")
            lines.append("    • Type: Daemon")
        elif "LaunchAgents" in path:
            lines.append("  - Launch Service Details:")
            lines.append("    • Type: Agent")
        return lines

    @staticmethod
    def _format_bb_signing_info(signing: dict[str, Any]) -> list[str]:
        """Format the reported signing information of a BlockBlock process.

        Args:
            signing: Dictionary containing the reported signing info

        Returns:
            list: Formatted signing info lines
        """
        lines = [
            "    • Signing Information:",
            f"      - Signing ID: {signing.get('signingID', '')}",
            f"      - Team ID: {signing.get('teamID', '')}",
            f"      - Platform Binary: {signing.get('platformBinary', '')}",
            f"      - CS Flags: {signing.get('csFlags', '')}",
        ]
        if signing.get('cdHash'):
            lines.append(f"      - CD Hash: {signing.get('cdHash')}")
        return lines

    @staticmethod
    def _format_bb_process_info(process_info: dict[str, Any]) -> list[str]:
        """Format process information for BlockBlock event.

        Args:
            process_info: Dictionary containing process information

        Returns:
            list: Formatted process info lines
        """
        if not (process_info and any(process_info.values())):
            return []
        lines = ["  - Process Information:"]
        for key, label in ReportGenerator.BB_PROCESS_FIELDS:
            if process_info.get(key):
                lines.append(f"    • {label}: {process_info.get(key)}")

        signing = process_info.get('signing info (reported)', {})
        if signing:
            lines.extend(ReportGenerator._format_bb_signing_info(signing))
        return lines

    @classmethod
    def _format_bb_persistence_event(
        cls, event: dict[str, Any], seen_events: set[tuple[str, ...]]
    ) -> Optional[list[str]]:
        """Format a regular BlockBlock persistence event.

        Args:
            event: BlockBlock event dict
            seen_events: (path, binary name) keys already reported; updated in place

        Returns:
            Formatted lines, or None if an identical event was already reported
        """
        details = event['event'].get('details', {})
        timestamp = event.get('timestamp', 'Unknown')
        path = details.get('path', '')
        binary_name = details.get('binary_name', '')
        binary_path = details.get('binary_path', '')
        action = details.get('action', '')
        event_time = details.get('timestamp', '')
        process_info = details.get('process', {})

        if not path or path == "Unknown":
            path = cls.UNKNOWN_APPLICATION

        key = (path, binary_name)
        if key in seen_events:
            return None
        seen_events.add(key)

        event_entry = [f"- [{timestamp}] BlockBlock allowed: {os.path.basename(path)}"]
        event_entry.append(f"  - Path: {path}")
        event_entry.extend(cls._format_bb_binary_info(binary_name, binary_path))
        event_entry.extend(cls._format_bb_launch_service(path))
        event_entry.extend(cls._format_bb_process_info(process_info))

        if action:
            event_entry.append(f"  - Action: {action}")
        if event_time and event_time != timestamp:
            event_entry.append(f"  - Event Time: {event_time}")
        return event_entry

    @classmethod
    def _format_bb_events(cls, events: list[dict[str, Any]]) -> list[str]:
        """Format the BlockBlock persistence events followed by any paste protection events."""
        seen_events: set[tuple[str, ...]] = set()
        persistence_events: list[str] = []
        paste_protection_events: list[str] = []

        for event in events:
            if not isinstance(event.get('event'), dict):
                continue

            # Handle paste protection events (v2.3.0+)
            if event['event'].get('type', 'user_action') == 'paste_protection':
                paste_event_entry = cls._format_paste_protection_event(event)
                if paste_event_entry:
                    paste_protection_events.extend(paste_event_entry)
                    paste_protection_events.append("")
                continue

            # Handle regular persistence events
            event_entry = cls._format_bb_persistence_event(event, seen_events)
            if event_entry is not None:
                persistence_events.extend(event_entry)
                persistence_events.append("")

        lines = persistence_events or ["No persistence events detected"]

        # Add paste protection events if any
        if paste_protection_events:
            lines.extend(["", "#### Paste Protection Events (v2.3.0+):", *paste_protection_events])
        return lines

    def _format_blockblock_section(self, tool_events: dict[str, list[dict[str, Any]]]) -> list[str]:
        """Format BlockBlock events section."""
        sections = [
            "",
            "### BLOCKBLOCK",
            "#### Installation Phase Events:",
            "```"
        ]

        if "BLOCKBLOCK" in tool_events:
            sections.extend(self._format_bb_events(tool_events["BLOCKBLOCK"]))
        else:
            sections.append("No BlockBlock events detected")

        sections.append("```")
        return sections

    @staticmethod
    def _format_paste_protection_event(event: dict[str, Any]) -> list[str]:
        """Format a BlockBlock paste protection event.

        Args:
            event: Paste protection event dict

        Returns:
            List of formatted strings
        """
        details = event['event'].get('details', {})
        timestamp = event.get('timestamp', 'Unknown')
        target_app = details.get('target_app', 'Unknown')
        action = details.get('action', 'alerted')
        paste_preview = details.get('paste_preview', '')
        process = details.get('process', {})

        event_entry = [f"- [{timestamp}] Paste Protection Alert: {target_app}"]
        event_entry.append(f"  - Action: {action}")
        event_entry.append(f"  - Target Application: {target_app}")

        if paste_preview:
            # Sanitize and truncate preview
            safe_preview = paste_preview.replace('\n', ' ').replace('\r', ' ')[:100]
            event_entry.append(f"  - Paste Content Preview: {safe_preview}...")

        if process and process.get('name'):
            event_entry.append(f"  - Source Process: {process['name']}")

        event_entry.append("  - ⚠️  Potential ClickFix attack attempt detected")

        return event_entry

    @staticmethod
    def _format_dhs_vt_event(details: dict[str, Any]) -> list[str]:
        """Format one VirusTotal result for a file flagged by DHS."""
        file_path = details.get("file_path", "unknown")
        filename = os.path.basename(file_path) if file_path != "unknown" else "unknown"
        status = details.get("status", "unknown")

        lines = [f"File: {filename}"]
        if status in ReportGenerator.DHS_VT_FLAGGED:
            label, default_ratio = ReportGenerator.DHS_VT_FLAGGED[status]
            detections = details.get("scan_results", {}).get("detection_ratio", default_ratio)
            lines.append(f"  Status: {label} ({detections} detections)")
            if details.get("permalink"):
                lines.append(f"  Report URL: {details['permalink']}")
        else:
            lines.append(f"  Status: {status}")
            if details.get("error"):
                lines.append(f"  Error: {details['error']}")
        lines.append("")
        return lines

    def _format_dhs_section(self, tool_events: dict[str, list[dict[str, Any]]]) -> list[str]:
        """Format DHS events section."""
        sections = [
            "",
            "### DHS",
            "```"
        ]

        if "DHS" in tool_events:
            processed = (self._process_dhs_data(event) for event in tool_events["DHS"])
            no_findings = ("No DHS findings detected", OutputParser.NO_DHS_ISSUES)
            dhs_findings = [finding for finding in processed if finding and finding not in no_findings]
            sections.extend(dhs_findings or [OutputParser.NO_DHS_ISSUES])
        else:
            sections.append("No DHS scan results available")
        sections.append("```")

        # DHS VirusTotal Analysis
        dhs_vt_events = [event for event in self.report_data.get("security_events", [])
                         if event.get("tool") == "VirusTotal-DHS"]

        if dhs_vt_events:
            sections.extend([
                "",
                "### DHS VirusTotal Analysis",
                "```"
            ])
            for event in dhs_vt_events:
                sections.extend(self._format_dhs_vt_event(event.get("details", {})))
            sections.append("```")

        return sections

    @classmethod
    def _format_lulu_dict_event(
        cls, timestamp: str, details: dict[str, Any], seen_events: set[tuple[str, ...]]
    ) -> list[str]:
        """Format a structured LuLu event, or nothing if the same app/connection was already reported."""
        app_path = details.get('app_path', '')
        action = details.get('action', 'unknown')
        connection = details.get('connection', '')

        key = (app_path, connection)
        if key in seen_events:
            return []
        seen_events.add(key)

        app_name = os.path.basename(app_path) if app_path else cls.UNKNOWN_APPLICATION
        event_entry = [f"- [{timestamp}] LuLu {action}: {app_name}"]
        if app_path:
            event_entry.append(f"  - Application Path: {app_path}")
        if connection:
            event_entry.append(f"  - Network Connection: {connection}")
        event_entry.append("")
        return event_entry

    @staticmethod
    def _format_lulu_text_event(timestamp: str, raw_event: str, seen_events: set[tuple[str, ...]]) -> list[str]:
        """Format a raw-text LuLu event, or nothing if the same timestamp/app was already reported."""
        app_match = re.search(r'for ([^,]+)', raw_event)
        app_path = app_match.group(1).strip() if app_match else ''

        key = (timestamp, app_path)
        if key in seen_events:
            return []
        seen_events.add(key)
        return [f"- [{timestamp}] {raw_event}", ""]

    @classmethod
    def _format_lulu_events(cls, events: list[dict[str, Any]]) -> list[str]:
        """Format the LuLu events, skipping duplicates."""
        lulu_events: list[str] = []
        seen_events: set[tuple[str, ...]] = set()

        for event in events:
            raw_event = event.get('event')
            timestamp = event.get('timestamp', 'Unknown')
            if raw_event and isinstance(raw_event, dict):
                lulu_events.extend(cls._format_lulu_dict_event(timestamp, raw_event['details'], seen_events))
            elif raw_event and isinstance(raw_event, str):
                lulu_events.extend(cls._format_lulu_text_event(timestamp, raw_event, seen_events))
        return lulu_events

    def _format_lulu_section(self, tool_events: dict[str, list[dict[str, Any]]]) -> list[str]:
        """Format LuLu network events section.

        LuLu v4.2.1+ Features:
        - Relative rule durations instead of fixed end times (#811, #813)
        - User-created rules can be exported/imported (#814)
        - Flows for exited processes now denied (security improvement)
        - UI improvements for better user experience (#812)

        Report format remains compatible across all LuLu versions.
        """
        sections = [
            "",
            "### LULU",
            "```"
        ]

        events = tool_events.get("LULU")
        lulu_events = self._format_lulu_events(events) if events else []
        sections.extend(lulu_events or ["No network connection events detected"])
        sections.append("```")
        return sections

    @staticmethod
    def _format_xprotect_malware(event: dict[str, Any], timestamp: str) -> list[str]:
        """Format an XProtect malware detection event."""
        threat_name = event.get('threat_name', 'Unknown')
        file_path = event.get('file_path', 'Unknown')
        event_entry = [f"- [{timestamp}] 🚨 XProtect MALWARE DETECTED: {threat_name}"]
        if file_path != 'Unknown':
            event_entry.append(f"  - File: {file_path}")
        return event_entry

    @staticmethod
    def _format_xprotect_quarantine(event: dict[str, Any], timestamp: str) -> list[str]:
        """Format an XProtect quarantine action event."""
        file_path = event.get('file_path', 'Unknown')
        action = event.get('action', 'quarantined')
        event_entry = [f"- [{timestamp}] 🔒 XProtect {action}: {os.path.basename(file_path)}"]
        if file_path != 'Unknown':
            event_entry.append(f"  - File: {file_path}")
        return event_entry

    @staticmethod
    def _format_xprotect_update(event: dict[str, Any], timestamp: str) -> list[str]:
        """Format an XProtect update event."""
        event_entry = [f"- [{timestamp}] ⬇️ XProtect update detected"]
        update_info = event.get('update_info', '')
        if update_info:
            event_entry.append(f"  - Update: {update_info}")
        return event_entry

    @staticmethod
    def _format_xprotect_scan(event: dict[str, Any], timestamp: str) -> list[str]:
        """Format an XProtect scan event."""
        scan_type = event.get('scan_type', 'scan')
        event_entry = [f"- [{timestamp}] 🔍 XProtect {scan_type} performed"]
        scan_target = event.get('scan_target', '')
        if scan_target:
            event_entry.append(f"  - Target: {scan_target}")
        return event_entry

    @staticmethod
    def _format_xprotect_activity(event: dict[str, Any], timestamp: str) -> list[str]:
        """Format any other XProtect event."""
        activity = event.get('activity', 'activity detected')
        return [f"- [{timestamp}] XProtect {activity}"]

    @classmethod
    def _format_xprotect_events(cls, events: list[dict[str, Any]]) -> list[str]:
        """Format the XProtect events, skipping duplicates and events that can't be processed."""
        handlers = {
            'malware_detection': cls._format_xprotect_malware,
            'quarantine_action': cls._format_xprotect_quarantine,
            'update': cls._format_xprotect_update,
            'scan': cls._format_xprotect_scan,
        }
        xprotect_events: list[str] = []
        seen_events: set[tuple[str, ...]] = set()

        for event in events:
            try:
                timestamp = event.get('timestamp', 'Unknown')
                event_type = event.get('event_type', 'Unknown')

                key = (timestamp, event_type, event.get('file_path', ''), event.get('threat_name', ''))
                if key in seen_events:
                    continue
                seen_events.add(key)

                handler = handlers.get(event_type, cls._format_xprotect_activity)
                xprotect_events.extend(handler(event, timestamp))
                xprotect_events.append("")

            except Exception:
                logger.exception("Error processing XProtect event")

        return xprotect_events

    @classmethod
    def _format_xprotect_section(cls, tool_events: dict[str, list[dict[str, Any]]]) -> list[str]:
        """Format XProtect events section."""
        sections = [
            "",
            "### XPROTECT",
            "```"
        ]

        events = tool_events.get("XPROTECT")
        xprotect_events = cls._format_xprotect_events(events) if events else []
        sections.extend(xprotect_events or ["No XProtect events detected"])
        sections.append("```")
        return sections

    @staticmethod
    def _unique_ransomwhere_alerts(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Alert response events, de-duplicated (same path, action, args, encrypted files)."""
        seen_keys = set()
        unique_alerts = []
        for event in events:
            if not (isinstance(event.get('event'), dict) and event['event'].get('type') == 'alert_response'):
                continue
            details = event['event'].get('details', {})
            key = (
                details.get('path', ''),
                details.get('user_action', ''),
                tuple(details.get('args', [])),
                tuple(sorted(details.get('encryptedFiles', [])))
            )
            if key not in seen_keys:
                seen_keys.add(key)
                unique_alerts.append(event)
        return unique_alerts

    @staticmethod
    def _format_ransomwhere_files(encrypted_files: list[str], encrypted_count: int) -> list[str]:
        """Format the (capped) list of encrypted files of a RansomWhere alert."""
        if encrypted_count <= 0:
            return []
        lines = [f"  Encrypted Files ({encrypted_count}):"]
        lines.extend(f"    • {file_path}" for file_path in encrypted_files[:20])
        if len(encrypted_files) > 20:
            lines.append(f"    ... and {len(encrypted_files) - 20} more")
        return lines

    @staticmethod
    def _format_ransomwhere_ancestors(ancestors: list[dict[str, Any]]) -> list[str]:
        """Format the process ancestors of a RansomWhere alert."""
        if not ancestors:
            return []
        lines = ["  Process Ancestors:"]
        for anc in ancestors:
            name = anc.get('name', 'Unknown')
            anc_pid = anc.get('pid', '?')
            index = anc.get('index', '?')
            lines.append(f"    [{index}] {name} (PID: {anc_pid})")
        return lines

    @classmethod
    def _format_ransomwhere_alert(cls, idx: int, event: dict[str, Any]) -> list[str]:
        """Format one RansomWhere alert response event."""
        details = event['event'].get('details', {})
        user_action = details.get('user_action', 'unknown')
        message = details.get('message', '')
        pid = details.get('pid')
        pid_version = details.get('pidVersion')
        args = details.get('args', [])

        if user_action == "allow":
            action_emoji = "✅"
        elif user_action in ("block", "terminate"):
            action_emoji = "🚫"
        else:
            action_emoji = "⚠️"

        lines = [
            f"\nRansomWhere Alert #{idx}",
            f"  Timestamp: {event.get('timestamp', 'Unknown')}",
            f"  {action_emoji} User {user_action}ed application",
            f"  Severity: {details.get('severity', 'medium')}",
        ]
        if message:
            lines.append(f"  Message: {message}")
        lines.append(f"  Path: {details.get('path', 'Unknown')}")
        if pid is not None:
            lines.append(f"  PID: {pid}")
        if pid_version is not None:
            lines.append(f"  PID Version: {pid_version}")
        if args:
            lines.append("  Arguments:")
            lines.extend(f"    • {arg}" for arg in args)

        lines.extend(cls._format_ransomwhere_files(
            details.get('encryptedFiles', []), details.get('encrypted_file_count', 0)))
        lines.extend(cls._format_ransomwhere_ancestors(details.get('processAncestors', [])))
        return lines

    @classmethod
    def _format_ransomwhere_section(cls, tool_events: dict[str, list[dict[str, Any]]]) -> list[str]:
        """Format RansomWhere events section with each event listed separately.

        Supports v1.9.0+ streaming events and v2.0+ Endpoint Security framework events.
        """
        sections = [
            "",
            "### RANSOMWHERE",
            "```"
        ]

        alert_events = cls._unique_ransomwhere_alerts(tool_events.get("RANSOMWHERE") or [])
        if alert_events:
            for idx, event in enumerate(alert_events, 1):
                sections.extend(cls._format_ransomwhere_alert(idx, event))
        else:
            sections.append("No ransomware detection events detected")

        sections.append("```")
        return sections

    @staticmethod
    def _format_oversight_section(tool_events: dict[str, list[dict[str, Any]]]) -> list[str]:
        """Format OverSight events section."""
        sections = [
            "",
            "### OVERSIGHT",
            "```"
        ]

        if "OVERSIGHT" in tool_events and tool_events["OVERSIGHT"]:
            for event in tool_events["OVERSIGHT"]:
                if event.get('event'):
                    sections.append(event['event'])
        else:
            sections.append("No camera/microphone access events detected")
        sections.append("```")
        return sections

    @staticmethod
    def _format_reikey_section(tool_events: dict[str, list[dict[str, Any]]]) -> list[str]:
        """Format ReiKey events section."""
        sections = [
            "",
            "### REIKEY",
            "```"
        ]

        if "REIKEY" in tool_events and any(event.get('event') for event in tool_events["REIKEY"]):
            for event in tool_events["REIKEY"]:
                if event.get('event'):
                    sections.append(event['event'].strip())
        else:
            sections.append("No keyboard monitoring events detected")
        sections.append("```")
        return sections

    def _format_login_item_details(self, item: dict[str, Any]) -> list[str]:
        """Format details for a single login item.

        Args:
            item: Dictionary containing login item information

        Returns:
            list: Formatted item lines
        """
        lines = []
        lines.append(f"- {item['summary']}")
        lines.append("  Details:")
        for detail in item['details']:
            lines.append(f"    • {detail}")
        lines.append("")
        lines.append("  Full BTM Section:")
        lines.append("")
        lines.append(self.INDENTED_CODE_BLOCK)
        for line in item['raw_btm_section'].split('\n'):
            lines.append(f"    {line}")
        lines.append(self.INDENTED_CODE_BLOCK)
        lines.append("")
        return lines

    @staticmethod
    def _categorize_login_items(login_items: list[Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[Any]]:
        """Categorize login items into managed, non-managed, and file changes.

        Args:
            login_items: List of login items

        Returns:
            tuple: (managed_items, non_managed_items, file_changes)
        """
        managed_items = []
        non_managed_items = []
        file_changes = []

        for item in login_items:
            if isinstance(item, dict):
                if item.get('is_managed', False):
                    managed_items.append(item)
                else:
                    non_managed_items.append(item)
            else:
                file_changes.append(item)

        return managed_items, non_managed_items, file_changes

    def _format_login_item_groups(self, login_items: list[Any]) -> list[str]:
        """Format login items grouped as managed, non-managed and file system changes."""
        managed_items, non_managed_items, file_changes = self._categorize_login_items(login_items)
        lines: list[str] = []

        # Display managed items first
        for item in managed_items:
            lines.extend(self._format_login_item_details(item))

        # Display non-managed BTM items
        if non_managed_items:
            lines.append("")
            lines.append("Non-Managed Login Items:")
            for item in non_managed_items:
                lines.extend(self._format_login_item_details(item))

        # Display file system changes
        if file_changes:
            lines.append("")
            lines.append("File System Changes:")
            lines.extend(f"- {item}" for item in file_changes)
        return lines

    def _format_login_items_section(self) -> list[str]:
        """Format Managed Login Items section."""
        sections = [
            "",
            "### Managed Login Items",
            "```"
        ]

        login_items = []
        if "system_changes" in self.report_data:
            login_items = self.report_data["system_changes"].get("login_items", [])
        if isinstance(login_items, list) and login_items:
            sections.extend(self._format_login_item_groups(login_items))
        else:
            sections.append(self.NO_LOGIN_ITEMS_CHANGES)
        sections.append("```")
        return sections

    @staticmethod
    def _format_notification_group(base_id: str, app_changes: list[dict[str, Any]]) -> list[str]:
        """Format the notification changes of one application."""
        lines = [f"\nApplication: {base_id}"]
        for change in app_changes:
            lines.append(f"  - {change['details']}")
            if change.get('path'):
                lines.append(f"    Path: {change['path']}")
            if change.get('type') == 'activity':
                lines.append(f"    Last notification: {change['last_notification']}")
        return lines

    def _format_notification_changes_section(self) -> list[str]:
        """Format Notification Changes section."""
        sections = [
            "",
            "### Notification Changes",
            "```"
        ]

        notifications = []
        if "system_changes" in self.report_data:
            notifications = self.report_data["system_changes"].get("notifications", [])
        if isinstance(notifications, list) and notifications:
            # Group changes by bundle ID base
            grouped_changes: dict[str, list[dict[str, Any]]] = {}
            for change in notifications:
                base_id = '.'.join(change['bundle_id'].split('.')[:3])
                grouped_changes.setdefault(base_id, []).append(change)

            # Output changes grouped by application
            for base_id, app_changes in grouped_changes.items():
                sections.extend(self._format_notification_group(base_id, app_changes))
        else:
            sections.append("No notification changes detected")
        sections.append("```")
        return sections

    def _format_uninstall_results_section(self) -> list[str]:
        """Format Uninstall Results section."""
        sections = [
            "",
            "## Uninstall Results",
            "```"
        ]

        if self.report_data.get("uninstall_results"):
            for result in self.report_data["uninstall_results"]:
                sections.append(f"- {result}")
        else:
            sections.append("No uninstallation results available")
        sections.append("```")
        return sections

    @staticmethod
    def _format_uninstall_leftovers(analysis: dict[str, Any]) -> list[str]:
        """Format the uninstall method, verdict, leftovers and other changes."""
        icons = {"high": "🔴", "medium": "🟠"}
        lines = ["```", f"uninstall_method: {analysis.get('uninstall_method')}",
                 *wrap_text(str(analysis.get('method_description', '')), indent="  "), ""]
        leftovers = analysis.get("leftovers", [])
        if leftovers:
            lines.append(f"Result: INCOMPLETE - {len(leftovers)} leftover item(s):")
        elif analysis.get("fully_uninstalled") is None:
            lines.append("Result: COULD NOT VERIFY - a snapshot was incomplete, so a clean uninstall "
                         "can't be confirmed")
        else:
            lines.append("Result: complete - nothing the title added remains outside users' home folders")
        lines.extend(f"{GAP_MARKER}{gap}" for gap in analysis.get("verification_gaps", []))
        for item in leftovers:
            severity = item.get("severity", "medium")
            lines.append(f"{icons.get(severity, '🟠')} [{severity.upper()}] leftover {item.get('kind')}: "
                         f"{item.get('path')} ({item.get('source')})")
        if analysis.get("other_changes_total"):
            lines.extend(["", f"Other changes during the test not attributed to the title "
                              f"({analysis['other_changes_total']}, review manually):"])
            lines.extend(f"  - {i.get('kind')}: {i.get('path')}" for i in analysis.get("other_changes", [])[:15])
        lines.append("```")
        return lines

    @staticmethod
    def _format_uninstall_scripts(suggested: dict[str, Any]) -> list[str]:
        """Format the suggested pre/post-uninstall scripts and anything needing manual removal."""
        notes = ["Generated from the leftovers above - review before use.",
                 "Add to the pkginfo as preuninstall_script / postuninstall_script."]
        if suggested.get("saved"):
            notes += ["", "Saved to:", *[f"  {path}" for path in suggested["saved"]]]
        if suggested.get("manual"):
            notes += ["", "Needs manual removal (not safe to script):", *[f"  - {i}" for i in suggested["manual"]]]
        lines = ["", "### Suggested Uninstall Scripts", *text_block(*notes)]
        for key in ("preuninstall_script", "postuninstall_script"):
            if suggested.get(key):
                lines.extend(["", f"#### {key}", "```zsh", suggested[key].rstrip(), "```"])
        return lines

    def _format_uninstall_verification_section(self) -> list[str]:
        """Format Uninstall Verification section: does the uninstall_method really remove the title?"""
        analysis = self.report_data.get("uninstall_analysis")
        if not analysis:
            return []
        sections = ["", "## Uninstall Verification"]
        if "error" in analysis:
            sections.extend(text_block(f"❌ Uninstall verification failed: {analysis['error']}"))
            return sections
        sections.extend(self._format_uninstall_leftovers(analysis))
        ai = analysis.get("ai_review", {})
        sections.extend(["", "### AI Uninstall Review (on-device)"])
        if ai.get("status") == "ok":
            sections.extend(ai_block("AI-generated - advisory only; the leftovers above come from the snapshots.",
                                     ai.get("text", "")))
        else:
            sections.extend(text_block(f"Not available: {ai.get('reason', ai.get('status', 'unknown'))}"))
        if analysis.get("suggested"):
            sections.extend(self._format_uninstall_scripts(analysis["suggested"]))
        return sections

    def _format_code_signing_section(self) -> list[str]:
        """Format Code Signing Results section."""
        sections = [
            "",
            "## Code Signing Results",
            "```"
        ]

        if "code_signing_results" in self.report_data and self.report_data["code_signing_results"]:
            for result in self.report_data["code_signing_results"]:
                sections.append(f"\nApplication: {result['path']}")
                sections.append("\nFull Signing Information:")
                sections.append(result["full_info"])
                if result.get("identifiers"):
                    sections.append("\nIdentifiers:")
                    for identifier in result["identifiers"]:
                        sections.append(identifier)
                sections.append("\n" + "-" * 64)
        else:
            sections.append("No code signing results available")

        sections.append("```")
        return sections

    @staticmethod
    def _format_profile_app_name(profile: dict[str, Any]) -> str:
        """Format application name for a configuration profile.

        Args:
            profile: Dictionary containing profile information

        Returns:
            str: Formatted application line
        """
        if 'app_name' in profile:
            return f"Application: {profile['app_name']}"
        elif 'apps' in profile and profile['apps']:
            return f"Applications: {', '.join(profile['apps'])}"
        else:
            return "Application: Unknown"

    def _format_profile_details(self, profile: dict[str, Any], payload: dict[str, Any]) -> list[str]:
        """Format profile-specific details based on type."""
        profile_type = profile['type']
        # Screen Recording shares PayloadType with PPPC — check profile_type first
        dispatch: dict[str, Any] = {
            'Screen Recording': self._fmt_screen_recording,
            'System Extensions': self._fmt_extensions,
            'Kernel Extensions': self._fmt_extensions,
            'Notifications': self._fmt_notifications,
            'Managed Login Items': self._fmt_login_items,
            'File Provider Auto-Enablement': self._fmt_file_provider,
        }
        handler = dispatch.get(profile_type)
        if handler:
            return handler(payload)
        if payload.get('PayloadType') == 'com.apple.TCC.configuration-profile-policy':
            return self._fmt_pppc(payload)
        return []

    @staticmethod
    def _fmt_screen_recording(payload: dict[str, Any]) -> list[str]:
        services = payload.get('Services', {})
        items = services.get('ScreenCapture', [])
        return [f"Bundle ID: {items[0].get('Identifier', '')}"] if items else []

    @staticmethod
    def _fmt_pppc(payload: dict[str, Any]) -> list[str]:
        services = payload.get('Services', {})
        if not services:
            return []
        lines = ["PPPC Services:"]
        for service, items in services.items():
            lines.append(f"  - {service}: {len(items)} item(s)")
        return lines

    @staticmethod
    def _fmt_extensions(payload: dict[str, Any]) -> list[str]:
        team_ids = payload.get('AllowedTeamIdentifiers', [])
        return [f"Allowed Team IDs: {', '.join(team_ids)}"] if team_ids else []

    @staticmethod
    def _fmt_notifications(payload: dict[str, Any]) -> list[str]:
        notification_settings = payload.get('NotificationSettings', [])
        if not notification_settings:
            return []
        bundle_id = notification_settings[0].get('BundleIdentifier', '')
        return [f"Bundle ID: {bundle_id}"]

    @staticmethod
    def _fmt_login_items(payload: dict[str, Any]) -> list[str]:
        managed_items = payload.get('ManagedLoginItems', [])
        lines = [f"Login Items: {len(managed_items)} item(s)"]
        for item in managed_items:
            lines.append(f"  - {item.get('BundleIdentifier', '')}")
        return lines

    @staticmethod
    def _fmt_file_provider(payload: dict[str, Any]) -> list[str]:
        domains = payload.get('ManagementDomainAutoEnablementList', [])
        if not domains:
            return []
        lines = [f"Auto-Enabled Domains: {len(domains)} item(s)"]
        for domain in domains:
            lines.append(f"  - {domain}")
        return lines

    def _format_configuration_profiles_section(self) -> list[str]:
        """Format Configuration Profiles section."""
        sections = [
            "",
            "## Configuration Profiles Generated",
            ""
        ]

        if "configuration_profiles" in self.report_data and self.report_data["configuration_profiles"]:
            profile_data = self.report_data["configuration_profiles"]

            # Add detailed information about generated profiles
            if profile_data.get("generated_profiles"):
                sections.extend([
                    "### Generated Profile Details",
                    "```"
                ])

                for profile in profile_data["generated_profiles"]:
                    sections.append(f"\nProfile Type: {profile['type']}")
                    sections.append(f"Filename: {profile['filename']}")
                    sections.append(self._format_profile_app_name(profile))

                    # Add profile-specific details based on type
                    profile_content = profile.get('profile', {})
                    payload_content = profile_content.get('PayloadContent', [])

                    if payload_content:
                        payload = payload_content[0]
                        sections.extend(self._format_profile_details(profile, payload))

                    sections.append("")

                sections.append("```")
        else:
            sections.append("No configuration profiles were generated during this test.")
            sections.append("")
            sections.append("ℹ️  **Note**: Even when no profiles are auto-generated, consider manual review")
            sections.append("   for application-specific configuration requirements that may not be detected.")
            sections.append("")

        return sections

    @staticmethod
    def _format_pkg_basic_info(pkg_name: str, pkg_info: dict[str, Any], dmg_info: dict[str, Any]) -> list[str]:
        """Format basic package information.

        Args:
            pkg_name: Package name
            pkg_info: Dictionary with package info
            dmg_info: Dictionary with DMG info

        Returns:
            list: Formatted basic info lines
        """
        lines = [f"Package: {pkg_name}"]
        if pkg_info.get("identifier"):
            lines.append(f"  Identifier: {pkg_info['identifier']}")
        if pkg_info.get("version"):
            lines.append(f"  Version: {pkg_info['version']}")
        if pkg_info.get("type"):
            lines.append(f"  Type: {pkg_info['type']}")
        if dmg_info:
            lines.append(f"  DMG Source: {dmg_info.get('name', 'unknown')}")
        return lines

    @staticmethod
    def _format_pkg_components(
        components: list[dict[str, Any]],
        deprecated_deps: list[dict[str, Any]],
        critical_issues: list[dict[str, Any]],
    ) -> list[str]:
        """Format component information for distribution packages.

        Args:
            components: List of components
            deprecated_deps: List of deprecated dependencies
            critical_issues: List of critical issues

        Returns:
            list: Formatted component lines
        """
        lines = []
        if components:
            enabled_count = sum(1 for comp in components if comp.get("status") == "enabled")
            disabled_count = len(components) - enabled_count
            lines.append(f"  Components: {len(components)} total ({enabled_count} enabled, {disabled_count} disabled)")

            # Show components with issues
            components_with_issues = []
            for dep in deprecated_deps:
                if dep.get("component"):
                    components_with_issues.append(dep["component"])
            for crit in critical_issues:
                if crit.get("component"):
                    components_with_issues.append(crit["component"])

            if components_with_issues:
                unique_components = list(set(components_with_issues))
                lines.append(f"  Components with issues: {', '.join(unique_components)}")

        return lines

    @staticmethod
    def _format_pkg_deprecated_deps(deprecated_deps: list[dict[str, Any]]) -> list[str]:
        """Format deprecated dependencies.

        Args:
            deprecated_deps: List of deprecated dependencies

        Returns:
            list: Formatted deprecated dependency lines
        """
        lines = []
        if deprecated_deps:
            lines.append("  Deprecated dependencies:")
            for dep in deprecated_deps:
                script = dep.get("script", "unknown")
                shebang = dep.get("shebang", "unknown")
                component = dep.get("component")
                if component:
                    lines.append(f"    - {script}: {shebang} (in {component})")
                else:
                    lines.append(f"    - {script}: {shebang}")
        return lines

    @staticmethod
    def _format_pkg_critical_issues(critical_issues: list[dict[str, Any]]) -> list[str]:
        """Format critical issues.

        Args:
            critical_issues: List of critical issues

        Returns:
            list: Formatted critical issue lines
        """
        lines = []
        if critical_issues:
            lines.append("  Critical issues:")
            for issue in critical_issues:
                script = issue.get("script", "unknown")
                description = issue.get("description", "unknown issue")
                component = issue.get("component")
                component_info = f" (in {component})" if component else ""
                if issue.get("shebang"):
                    lines.append(f"    - {script}: {issue['shebang']} ({description}){component_info}")
                else:
                    lines.append(f"    - {script}: {description}{component_info}")
        return lines

    @staticmethod
    def _format_pkg_python_usage(python_usage: list[dict[str, Any]]) -> list[str]:
        """Format Python usage information.

        Args:
            python_usage: List of Python usage items

        Returns:
            list: Formatted Python usage lines
        """
        lines = []
        if python_usage:
            lines.append("  Python references found:")
            for usage in python_usage:
                script = usage.get("script", "unknown")
                component = usage.get("component")
                component_info = f" (in {component})" if component else ""
                lines.append(f"    - {script}{component_info}")
        return lines

    def _format_package_analysis_section(self) -> list[str]:
        """Format Package Analysis section."""
        sections = []

        if "package_analysis" in self.report_data:
            package_data = self.report_data["package_analysis"]

            # Display summary
            packages_found = package_data.get("packages_found", 0)
            total_issues = package_data.get("total_issues", 0)
            critical_issues = package_data.get("critical_issues", 0)

            sections.extend([
                f"Packages analyzed: {packages_found}",
                f"Total deprecated dependency issues: {total_issues}",
                f"Critical issues (Python 2 usage): {critical_issues}",
                ""
            ])

            if package_data.get("analysis_results"):
                # Display detailed results for packages with issues
                packages_with_issues = [
                    result for result in package_data["analysis_results"]
                    if result.get("deprecated_dependencies") or result.get("critical_issues")
                ]

                if packages_with_issues:
                    sections.append("Packages with deprecated dependencies:")
                    sections.append("")

                    for result in packages_with_issues:
                        pkg_name = result.get("package_name", "Unknown")
                        pkg_info = result.get("package_info", {})
                        components = result.get("components", [])
                        dmg_info = result.get("dmg_info", {})
                        deprecated = result.get("deprecated_dependencies", [])
                        critical = result.get("critical_issues", [])
                        python_usage = result.get("python_usage", [])

                        sections.extend(self._format_pkg_basic_info(pkg_name, pkg_info, dmg_info))
                        sections.extend(self._format_pkg_components(components, deprecated, critical))
                        sections.extend(self._format_pkg_deprecated_deps(deprecated))
                        sections.extend(self._format_pkg_critical_issues(critical))
                        sections.extend(self._format_pkg_python_usage(python_usage))
                        sections.append("")
                else:
                    sections.append("No deprecated dependencies found.")
            else:
                sections.append("No packages were analyzed.")
        else:
            sections.append("Package analysis was not performed during this test.")

        return sections

    @staticmethod
    def _vt_network_action_line(status: str, scan_results: dict[str, Any]) -> Optional[str]:
        """The action line for a network scan result, or None if the status needs none."""
        malicious = scan_results.get('malicious', 0)
        suspicious = scan_results.get('suspicious', 0)
        line = None
        if status == 'malicious' and malicious > 0:
            line = f"  - ⚠️  Action required: Investigate connection flagged by {malicious} vendor(s)"
        elif status == 'suspicious' and suspicious > 0:
            line = f"  - ⚠️  Action required: Review connection flagged by {suspicious} vendor(s)"
        elif status == 'clean':
            line = "  - ✅ Connection appears clean (not flagged by any vendors)"
        return line

    @classmethod
    def _format_vt_network_event(cls, event: dict[str, Any], details: dict[str, Any]) -> list[str]:
        """Format one VirusTotal network scan event."""
        lines = [f"- [{event.get('timestamp', 'Unknown')}] {event.get('event', '')}"]

        # Add additional details if available
        if details:
            action_line = cls._vt_network_action_line(details.get('status', 'unknown'), details.get('scan_results', {}))
            if action_line:
                lines.append(action_line)

            # Add permalink if available
            permalink = details.get('permalink')
            if permalink:
                lines.append(f"  - Report: {permalink}")

        lines.append("")
        return lines

    @classmethod
    def _format_vt_network_events(cls, events: list[dict[str, Any]]) -> list[str]:
        """Format the network scan events, skipping duplicates of the same URL and status."""
        vt_network_events: list[str] = []
        seen_events: set[tuple[str, ...]] = set()

        for event in events:
            details = event.get('details', {})

            # Skip duplicates based on URL and status
            key = (details.get('scanned_url', ''), details.get('status', 'unknown'))
            if key in seen_events:
                continue
            seen_events.add(key)

            # Format the network analysis result
            if 'Network scan:' in event.get('event', ''):
                vt_network_events.extend(cls._format_vt_network_event(event, details))
        return vt_network_events

    @classmethod
    def _format_virustotal_network_section(cls, tool_events: dict[str, list[dict[str, Any]]]) -> list[str]:
        """Format VirusTotal Network Analysis section."""
        sections = [
            "",
            "### VirusTotal Network Analysis",
            "```"
        ]

        vt_events = tool_events.get("VIRUSTOTAL")
        vt_network_events = cls._format_vt_network_events(vt_events) if vt_events else []
        sections.extend(vt_network_events or ["No network connections scanned"])

        sections.extend([
            "```",
            ""
        ])

        return sections

    @staticmethod
    def _format_knockknock_item(item: dict[str, Any]) -> list[str]:
        """Format all available details of a new persistence item."""
        lines = []
        for key, value in item.items():
            # Skip VirusTotal and signing info
            if key in ['virusTotal', 'signing info']:
                continue
            if isinstance(value, (str, int, float, bool)):
                # Display simple key-value pairs
                lines.append(f"  {key}: {value}")
            elif isinstance(value, list):
                # Display list items
                lines.append(f"  {key}: {', '.join(str(v) for v in value)}")
        return lines

    @classmethod
    def _format_knockknock_changes(cls, kk_results: dict[str, Any]) -> list[str]:
        """Format the scan summary and the changes detected by KnockKnock."""
        summary = kk_results.get("summary", {})
        comparison = kk_results.get("comparison", {})
        new_count = comparison.get('new_count', 0)

        lines = [
            "Scan Summary:",
            f"  Baseline items: {summary.get('baseline_total', 0)}",
            f"  Post-install items: {summary.get('post_install_total', 0)}",
            "",
            "Changes Detected:",
            f"  • New persistence items: {new_count}",
            f"  • Modified items: {comparison.get('modified_count', 0)}",
            f"  • Removed items: {comparison.get('removed_count', 0)}",
            "",
        ]

        # Display new items
        if new_count > 0:
            lines.append("New Persistence Items:")
            lines.append("-" * 60)

            for new_item in comparison.get('new_items', []):
                lines.append(f"\n• Category: {new_item.get('category', 'Unknown')}")
                lines.extend(cls._format_knockknock_item(new_item.get('item', {})))
        return lines

    def _format_knockknock_section(self) -> list[str]:
        """Format KnockKnock Persistence Analysis section.

        KnockKnock v4.0.0+ Features:
        - Shell Configuration Files detection (persistence in ~/.zshrc, etc.)
        - VirusTotal v3 API integration with user keys
        - Improved JSON export format (#42)

        KnockKnock v4.0.2+:
        - Enhanced comparison logic (#45) for more accurate change detection

        KnockKnock v4.0.3+:
        - Improved BTM enumeration (#23)
        - Better UI for persistence item display
        """
        sections = []

        if "knockknock_results" in self.report_data and self.report_data.get('knockknock_available'):
            sections.extend([
                "### KnockKnock Persistence Analysis",
                "```"
            ])

            kk_results = self.report_data["knockknock_results"]

            # Check for error
            if "error" in kk_results:
                sections.append(f"❌ KnockKnock analysis failed: {kk_results['error']}")
            else:
                sections.extend(self._format_knockknock_changes(kk_results))
            sections.extend(["```", ""])
        elif self.report_data.get('knockknock_available') is False:
            sections.extend([
                "### KnockKnock Persistence Analysis",
                "```",
                "KnockKnock not installed - persistence analysis skipped.",
                "Install KnockKnock for automated persistence mechanism detection.",
                "```",
                ""
            ])

        return sections

    @staticmethod
    def _format_taskexplorer_launch_note(app_launch: Optional[dict[str, Any]]) -> str:
        """Describe whether the title's app had to be launched for the TaskExplorer snapshot.

        Args:
            app_launch: TaskExplorerScanner.ensure_title_running() result, or None for older results

        Returns:
            str: A note for the report, or '' when the app was already running
        """
        if not app_launch:
            return ""
        app_name = os.path.basename(app_launch.get('app') or '')
        notes = {
            'launched': f"{app_name} wasn't running, so it was launched for the snapshot.",
            'launch_failed': f"⚠️ {app_name} wasn't running and could not be started, so its processes may be missing.",
            'no_app': "The title has no app bundle to launch, so only processes already running were captured.",
        }
        return notes.get(app_launch.get('status'), "")

    @staticmethod
    def _format_media_finding(finding: dict[str, Any], default_where: str = "payload") -> list[str]:
        """Format one automated finding as report lines (default_where labels findings without a script)."""
        icon = {"critical": "🚨", "high": "🔴", "medium": "🟠", "low": "🟡"}.get(finding.get("severity"), "ℹ️")
        where = finding.get("script") or default_where
        lines = [f"{icon} [{finding.get('severity', '?').upper()}] {where}: {finding.get('message')}"]
        for hit in finding.get("lines", []):
            lines.append(f"     line {hit.get('line')}: {hit.get('text')}")
        if finding.get("count"):
            lines.append(f"     {finding['count']} item(s), e.g.:")
            lines.extend(f"       {path}" for path in finding.get("examples", []))
        return lines

    @staticmethod
    def _format_media_installer_lines(media: dict[str, Any]) -> list[str]:
        """Format one installer's signature, components and app bundles."""
        lines = [f"Installer: {media.get('name')} ({media.get('type')})"]
        if media.get("signature"):
            lines.append(f"  Signature: {media['signature']}")
        for component in media.get("components", []):
            action = component.get("postinstall_action")
            action_text = f", post-install action: {action}" if action and action != "none" else ""
            lines.append(f"  Component: {component.get('name')} -> {component.get('install_location')}{action_text}")
        for app in media.get("apps", []):
            embedded = ", ".join(app.get("embedded_components", [])) or "no embedded launchd/extension items"
            lines.append(f"  App bundle: {app.get('name')} ({embedded})")
        return lines

    @staticmethod
    def _format_install_confirmed(analysis: dict[str, Any]) -> list[str]:
        """The 'continued after review prompt' line, when the user was asked."""
        if analysis.get("install_confirmed") is None:
            return []
        return [f"Install continued after review prompt: {'yes' if analysis['install_confirmed'] else 'no'}"]

    @classmethod
    def _format_media_overview(cls, analysis: dict[str, Any]) -> list[str]:
        """Format the installer, payload and risk level summary of the install media analysis."""
        lines = ["```"]
        for media in analysis.get("media", []):
            lines.extend(cls._format_media_installer_lines(media))
        if analysis.get("payload_overview"):
            lines.append(f"Payload: {analysis.get('payload_total', 0)} item(s)")
            top_locations = list(analysis["payload_overview"].items())[:10]
            lines.extend(f"  {location}: {count}" for location, count in top_locations)
        lines.extend(f"{GAP_MARKER}{error}" for error in analysis.get("errors", []))
        lines.append("")
        lines.append(f"Automated checks risk level: {analysis.get('risk_level', 'Unknown')} "
                     f"({len(analysis.get('findings', []))} finding(s))")
        lines.extend(cls._format_install_confirmed(analysis))
        lines.append("```")
        return lines

    @staticmethod
    def _format_media_scripts(scripts: list[dict[str, Any]]) -> list[str]:
        """Format the per-script list (with AI summaries) of the install media analysis."""
        lines = ["", f"### Install Scripts ({len(scripts)})", "```"]
        if not scripts:
            lines.append("No install scripts found.")
        if any(s.get("ai_summary", {}).get("status") == "ok" for s in scripts):
            lines.extend(["⚠️  Script summaries are AI-generated (on-device) - advisory only.", ""])
        for script in scripts:
            kind = "script" if script.get("is_script") else "data file"
            if script.get("is_binary"):
                kind = "binary"
            lines.append(f"• {script.get('source')}: {script.get('name')} ({kind}, {script.get('size', 0)} bytes)")
            summary = script.get("ai_summary", {})
            if summary.get("status") == "ok":
                lines.extend(wrap_text(summary.get("text", ""), indent="    "))
            elif summary:
                lines.append(f"    AI summary not available: {summary.get('reason', summary.get('status'))}")
            lines.append("")
        lines.append("```")
        return lines

    def _format_install_media_section(self) -> list[str]:
        """Format Install Media Analysis section (pre-install script and payload review, plus AI notes)."""
        analysis = self.report_data.get("install_media_analysis")
        if not analysis:
            return []

        sections = ["", "## Install Media Analysis"]
        if "error" in analysis:
            sections.extend(text_block(f"❌ Install media analysis failed: {analysis['error']}",
                                       *self._format_install_confirmed(analysis)))
            return sections

        sections.extend(self._format_media_overview(analysis))

        ai = analysis.get("ai_assessment", {})
        sections.extend(["", "### AI Assessment (on-device)"])
        if ai.get("status") == "ok":
            sections.extend(ai_block("AI-generated - advisory only; the automated findings below are the basis "
                                     "for the risk level.", ai.get("text", "")))
        else:
            sections.extend(text_block(f"Not available: {ai.get('reason', ai.get('status', 'unknown'))}"))

        findings = analysis.get("findings", [])
        sections.extend(["", "### Automated Findings", "```"])
        if findings:
            for finding in findings:
                sections.extend(self._format_media_finding(finding))
        else:
            sections.append("No issues found by the automated checks.")
        sections.append("```")

        sections.extend(self._format_media_scripts(analysis.get("scripts", [])))
        return sections

    @staticmethod
    def _format_capability_access(access: dict[str, Any]) -> list[str]:
        """Format the requested access list: each item marked expected or unexpected, with its evidence."""
        lines = ["Requested access (✅ expected for this kind of app, ⚠️  unexpected, ℹ️  unexpected but low "
                 "sensitivity - not a finding):"]
        if not access:
            lines.append("  none found")
        for item in access.values():
            if item.get("expected"):
                mark = "✅"
            else:
                mark = "⚠️ " if item.get("sensitivity") in ("high", "medium") else "ℹ️ "
            code_only = f" - {CODE_ONLY_NOTE}" if item.get("code_only") else ""
            lines.append(f"  {mark} {item.get('label')} [{item.get('sensitivity')}]{code_only}")
            lines.extend(f"       - {why}" for why in item.get("evidence", [])[:3])
        return lines

    @staticmethod
    def _format_capability_ai(app: dict[str, Any]) -> list[str]:
        """Format the AI components and local control channels found in an app."""
        lines = ["AI components:"]
        if not app.get("ai_indicators"):
            lines.append("  none found")
        for item in app.get("ai_indicators", []):
            examples = ", ".join(item.get("examples", []))
            lines.append(f"  - [{item.get('severity')}] {item.get('what')} - found in {item.get('count')} "
                         f"file(s), e.g. {examples}")
        return lines

    @classmethod
    def _format_capability_app(cls, app: dict[str, Any]) -> list[str]:
        """Format one app's permissions-vs-purpose and AI analysis as one block."""
        lines = ["", f"### {app.get('app')}", "```",
                 f"App type: {app.get('app_type_label')} ({app.get('app_type_reason')})", "", "Findings:"]
        if not app.get("findings"):
            lines.append("  none")
        for finding in app.get("findings", []):
            lines.extend(cls._format_media_finding(finding, default_where=str(app.get("app"))))
            # unexpected-permission evidence is listed once, under Requested access
            if not str(finding.get("rule", "")).startswith("unexpected-"):
                lines.extend(f"       - {why}" for why in finding.get("evidence", [])[:5])
        lines.append("")
        lines.extend(cls._format_capability_ai(app))
        if app.get("scan_truncated"):
            lines.append(f"{GAP_MARKER}large app - only part of its contents was scanned")
        lines.extend(f"{GAP_MARKER}{error}" for error in app.get("scan_errors", []))
        lines.append("")
        lines.extend(cls._format_capability_access(app.get("access", {})))
        if app.get("control_channels"):
            # ordinary for most apps; only an AI agent's channels are a finding (ai-control-channel)
            lines.extend(["", "Ways other local apps can talk to it (URL schemes, listening ports - not AI-related "
                          "unless AI components are listed above): " + "; ".join(app["control_channels"][:5])])
        lines.append("```")
        return lines

    @staticmethod
    def _format_vendor_docs(vendor_docs: Optional[dict[str, Any]]) -> list[str]:
        """The vendor documentation line (if a URL was given): shown so the reader knows what the AI relied on."""
        if not vendor_docs:
            return []
        if vendor_docs.get("status") == "ok":
            return [f"Vendor documentation: {vendor_docs.get('url')} - unverified vendor claims, used by the AI "
                    "assessment, and for the app type only when nothing in the app identifies it (shown as "
                    "unconfirmed)"]
        return [f"Vendor documentation: {vendor_docs.get('url')} could not be used ({vendor_docs.get('reason')})"]

    def _format_capability_section(self) -> list[str]:
        """Format Permissions & AI Capabilities section (requested access vs app type, AI agents)."""
        analysis = self.report_data.get("capability_analysis")
        if not analysis:
            return []
        sections = ["", "## Permissions & AI Capabilities"]
        # shown whatever the analysis result: the AI assessment reads the page either way
        docs_lines = self._format_vendor_docs(self.report_data.get("vendor_docs"))
        if docs_lines:
            sections.extend(text_block(*docs_lines))
        if "error" in analysis:
            sections.extend(text_block(f"Not analysed: {analysis['error']}"))
        else:
            sections.extend(text_block(f"Risk level from these checks: {analysis.get('risk_level', 'Unknown')}",
                                       f"Apps inspected: {len(analysis.get('apps', []))}",
                                       f"Access marked '{CODE_ONLY_NOTE}' was found by scanning the app's code, "
                                       "not declared by the app: a bundled library may only use it for some "
                                       "features, or never. Configuration profiles are only generated for "
                                       "declared access."))
            for app in analysis.get("apps", []):
                sections.extend(self._format_capability_app(app))
        return sections

    @staticmethod
    def _format_taskexplorer_ai(ai_summary: dict[str, Any]) -> list[str]:
        """Format the on-device AI activity summary (or why there isn't one), for inside the section's block."""
        if ai_summary.get('status') == 'ok' and ai_summary.get('summary'):
            return ["Activity summary (⚠️  AI-generated on-device from the processes below - verify before acting "
                    "on it):", *wrap_text(ai_summary['summary'], indent="  "), ""]
        return [f"Activity summary: not available ({ai_summary.get('reason', ai_summary.get('status', 'unknown'))})",
                ""]

    @staticmethod
    def _format_taskexplorer_task(task: dict[str, Any]) -> list[str]:
        """Format one of the title's processes."""
        matched = " - matched by Team ID" if task.get('matched_by') == 'team_id' else ""
        lines = [
            f"• {task.get('name')} (pid {task.get('pid')}){matched}",
            f"  Path: {task.get('path')}",
            f"  Signing: {task.get('signing')}",
        ]
        if task.get('flags'):
            lines.append(f"  Flags: {', '.join(task['flags'])}")
        lines.append(f"  Dylibs: {task.get('dylib_count', 0)} outside the shared cache"
                     f" ({len(task.get('external_dylibs', []))} not from the bundle or OS)")
        lines.extend(f"    - {path}" for path in task.get('external_dylibs', []))
        lines.append(f"  Open files: {len(task.get('files', []))}")
        if task.get('listening'):
            lines.append(f"  Listening: {', '.join(task['listening'])}")
        if task.get('connections'):
            lines.append("  Connections:")
            lines.extend(f"    - {conn}" for conn in task['connections'])
        lines.append("")
        return lines

    @classmethod
    def _format_taskexplorer_results(cls, te_results: dict[str, Any]) -> list[str]:
        """Format a successful TaskExplorer snapshot as one block: summary line, AI summary and processes."""
        tasks = te_results.get('tasks', [])
        team_ids = ", ".join(te_results.get('team_ids', [])) or "none"
        lines = ["```",
                 f"Snapshot taken {te_results.get('timestamp', 'unknown')}: {len(tasks)} of "
                 f"{te_results.get('total_tasks', 0)} third-party tasks belong to the title (Team ID(s): {team_ids})"]
        launch_note = cls._format_taskexplorer_launch_note(te_results.get('app_launch'))
        if launch_note:
            lines.append(launch_note)
        lines.append("")
        lines.extend(cls._format_taskexplorer_ai(te_results.get('ai_summary', {})))
        if tasks:
            lines.append("Processes:")
            for task in tasks:
                lines.extend(cls._format_taskexplorer_task(task))
        else:
            lines.append("No processes from the title were running when the snapshot was taken.")
        lines.extend(["```", ""])
        return lines

    def _format_taskexplorer_section(self) -> list[str]:
        """Format TaskExplorer Process Activity section (per-title tasks plus the on-device AI summary)."""
        te_results = self.report_data.get('taskexplorer_results')
        version = (te_results or {}).get('version')
        heading = f"### TaskExplorer Process Activity{f' (v{version})' if version else ''}"
        if self.report_data.get('taskexplorer_available') is False:
            reason = self.report_data.get('taskexplorer_unavailable_reason', 'TaskExplorer not installed')
            sections = ["### TaskExplorer Process Activity",
                        *text_block(f"{reason} - process activity analysis skipped."), ""]
        elif not te_results:
            sections = []
        elif "error" in te_results:
            sections = [heading, *text_block(f"❌ TaskExplorer analysis failed: {te_results['error']}"), ""]
        else:
            sections = [heading] + self._format_taskexplorer_results(te_results)
        return sections

    def _format_system_info_header(self) -> list[str]:
        """Format system information header section.

        Returns:
            list: Formatted system info lines
        """
        system_info = self.report_data['system_info']
        os_version = system_info.get('os_version_full', system_info.get('os_version', 'Unknown'))

        return [
            "## System Information",
            "```",
            f"- Detected macOS version: {os_version}",
            f"- Detected architecture: {system_info.get('architecture', 'Unknown')}",
            f"- Detected Munki version: {system_info.get('munki_version', 'Unknown')}",
            f"- Console user: {system_info.get('console_user', 'Unknown')}",
            f"- User admin status: {system_info.get('user_admin_status', 'Unknown')}",
            f"- Model Identifier: {system_info.get('model_identifier', 'Unknown')}",
            f"- System type: {system_info.get('system_type', 'Unknown')}",
            f"- Serial number: {system_info.get('serial_number', 'Unknown')}",
            f"- AI model: {LocalModel.format_model_info(system_info.get('ai_model'))}",
            ""
        ]

    def _format_security_tools_info(self) -> list[str]:
        """Format security tools and XProtect information.

        Returns:
            list: Formatted security tools lines
        """
        lines = []
        security_tools = self.report_data['system_info'].get('security_tool_versions', {})

        if security_tools:
            lines.append(f"- Security tools detected: {len(security_tools)} tools")
            for tool_name, version in security_tools.items():
                lines.append(f"  - {tool_name}: {version}")
        else:
            lines.append("- Security tools detected: 0 tools")

        # Add XProtect status information
        xprotect_status = self.report_data['system_info'].get('xprotect_status', {})
        if xprotect_status and "error" not in xprotect_status:
            lines.append("")
            lines.append("XProtect Configuration:")
            lines.append(f"  - Launch scans: {xprotect_status.get('launch_scans', 'unknown')}")
            lines.append(f"  - Background scans: {xprotect_status.get('background_scans', 'unknown')}")

        return lines

    def _format_vm_warning(self) -> list[str]:
        """Format virtual machine warning if applicable.

        Returns:
            list: VM warning lines (empty if not a VM)
        """
        system_type = self.report_data['system_info'].get('system_type', '')
        if system_type and 'Virtual Machine' in system_type:
            return [
                "",
                "⚠️  WARNING: Virtual Machine Detected",
                "   Some software may not install or work correctly on virtual machines.",
                "   Malware often detects VMs and may remain dormant during testing.",
                "   Consider testing on a dedicated physical test computer for more",
                "   accurate results, especially when testing security software."
            ]
        return []

    @staticmethod
    def _format_rosetta_required(info: dict[str, Any]) -> list[str]:
        """Format an app that needs Rosetta on Apple Silicon."""
        lines = [f"    - Requires Rosetta: {info.get('rosetta_reason', 'Unknown reason')}"]
        if info.get('rosetta_override'):
            lines.append(f"    - Override type: {info.get('rosetta_override')}")
        if not info.get('has_native_version', True):
            lines.append("    - No native Apple Silicon version available")
        return lines

    @staticmethod
    def _format_rosetta_native(info: dict[str, Any]) -> list[str]:
        """Format an app that runs natively on Apple Silicon."""
        lines = ["    - Runs natively on Apple Silicon"]
        reason = info.get('rosetta_reason')
        if reason:
            lines.append(f"      {reason}")
        return lines

    @classmethod
    def _format_rosetta_app(cls, info: dict[str, Any]) -> list[str]:
        """Format the Rosetta compatibility of one app."""
        if info.get('detection_method') in ['intel_system_skipped', 'intel_system_no_arch_info']:
            # Intel system - show architecture information if available
            if info.get('detection_supported'):
                lines = [f"    - {info.get('rosetta_reason', '')}"]
            else:
                lines = ["    - Intel system - no architecture information available"]
        elif not info.get('detection_supported'):
            lines = ["    - Rosetta detection not supported on this macOS version"]
        elif info.get('requires_rosetta'):
            lines = cls._format_rosetta_required(info)
        else:
            lines = cls._format_rosetta_native(info)
        return lines

    def _format_rosetta_section(self) -> list[str]:
        """Format Rosetta compatibility information.

        Returns:
            list: Rosetta info lines (empty if not available)
        """
        if 'rosetta_info' not in self.report_data:
            return []

        lines = ["", "Rosetta Compatibility:"]
        for app_path, info in self.report_data['rosetta_info'].items():
            lines.append(f"  {app_path.split('/')[-1]}:")
            lines.extend(self._format_rosetta_app(info))

        return lines

    def _format_test_results_details(self) -> list[str]:
        """Format test results section including loop tests.

        Returns:
            list: Formatted test results lines
        """
        lines = []

        # Add main test results first
        for result in self.report_data.get("test_results", []):
            lines.append(f"- {result}")

        # Add Loop Install Test Results with better formatting
        if "loop_install_test" in self.report_data:
            test_data = self.report_data["loop_install_test"]
            lines.extend([
                "",
                "Loop Install Test Results:",
                f"Status: {test_data.get('status', 'unknown').upper()}",
                f"Time: {test_data.get('timestamp', '')}",
                "",
                "Details:"
            ])
            for detail in test_data.get("details", []):
                lines.append(f"  • {detail}")

        # Add Loop Uninstall Test Results with better formatting
        if "loop_uninstall_test" in self.report_data:
            test_data = self.report_data["loop_uninstall_test"]
            lines.extend([
                "",
                "Loop Uninstall Test Results:",
                f"Status: {test_data.get('status', 'unknown').upper()}",
                f"Time: {test_data.get('timestamp', '')}",
                "",
                "Details:"
            ])
            for detail in test_data.get("details", []):
                lines.append(f"  • {detail}")

        return lines

    def _group_security_events(self) -> dict[str, list[dict[str, Any]]]:
        """Group security events by tool name.

        Returns:
            dict: Security events grouped by tool
        """
        tool_events = {}
        for event in self.report_data.get("security_events", []):
            tool = event.get('tool', '').upper()
            if tool not in tool_events:
                tool_events[tool] = []
            tool_events[tool].append(event)
        return tool_events

    def _format_system_extensions_section(self) -> list[str]:
        """Format the System Extensions list of the System Changes section."""
        system_changes = self.report_data.get("system_changes")
        sysext = system_changes.get("system_extensions") if isinstance(system_changes, dict) else None
        sections = ["### System Extensions", "```"]
        if isinstance(sysext, list) and sysext:
            sections.extend(sysext)
        else:
            sections.append(self.NO_SYSTEM_EXTENSIONS)
        sections.append("```")
        return sections

    def _format_rosetta_report_section(self) -> list[str]:
        """Format Rosetta Compatibility as a separate report section (empty if not available)."""
        rosetta_lines = self._format_rosetta_section()
        if not rosetta_lines:
            return []
        return [
            "## Rosetta Compatibility",
            "```",
            # Skip the empty line and "Rosetta Compatibility:" line
            *rosetta_lines[2:],
            "```",
            ""
        ]

    def generate_report(self, app_name: str) -> str:
        """Generate markdown report with enhanced formatting and data processing"""
        sections = []

        # Import config manager for report title
        from ..core.config_manager import get_config
        config = get_config()
        report_title = config.get_report_title()

        # Header Section
        sections.extend([
            f"# {report_title}",
            f"Generated: {self.report_data['test_date']}",
            f"Application: {app_name}",
            ""
        ])

        # System Information
        sections.extend(self._format_system_info_header())
        sections.extend(self._format_security_tools_info())
        sections.extend(self._format_vm_warning())

        sections.extend([
            "```",
            ""
        ])

        # Rosetta Compatibility (as separate section)
        sections.extend(self._format_rosetta_report_section())

        sections.extend([
            "## Catalog Validation",
            "```"
        ])

        # Add catalog validation results
        if 'catalog_validation' in self.report_data:
            for result in self.report_data['catalog_validation']:
                sections.append(f"- {result}")
        else:
            sections.append("No catalog validation results available")

        sections.extend([
            "```",
            "",
            "## Installation Details",
            "```"
        ])

        # Installation Details
        for detail in self.report_data.get('install_details', []):
            sections.append(f"- {detail}")
        sections.append("```")

        # Test Results
        sections.extend([
            "",
            "## Test Results",
            "```"
        ])

        sections.extend(self._format_test_results_details())
        sections.append("```")

        # Package Analysis (as separate section)
        package_lines = self._format_package_analysis_section()
        if package_lines:
            sections.append("")
            sections.append("## Package Analysis")
            sections.append("```")
            sections.extend(package_lines)
            sections.append("```")

        # Install Media Analysis (scripts and payload, inspected before install)
        sections.extend(self._format_install_media_section())

        # Permissions vs app type, and AI agents
        sections.extend(self._format_capability_section())

        # Security Events Section
        sections.extend(["", "## Security Events"])
        sections.extend(self._format_virustotal_section())
        sections.extend(self._format_threatlabs_section())

        # Group events by tool for network and other tools
        tool_events = self._group_security_events()
        sections.extend(self._format_virustotal_network_section(tool_events))
        sections.extend(self._format_knockknock_section())
        sections.extend(self._format_taskexplorer_section())
        sections.extend(self._format_security_tool_sections(tool_events))

        # System Changes
        sections.extend([
            "",
            "## System Changes",
            ""
        ])
        sections.extend(self._format_system_extensions_section())

        # Add Managed Login Items section
        sections.extend(self._format_login_items_section())

        # Add Notification Changes section
        sections.extend(self._format_notification_changes_section())

        # Add Uninstall Results section
        sections.extend(self._format_uninstall_results_section())
        sections.extend(self._format_uninstall_verification_section())

        # Add Code Signing Results section
        sections.extend(self._format_code_signing_section())

        # Add Configuration Profiles section
        sections.extend(self._format_configuration_profiles_section())

        return "\n".join(sections)
