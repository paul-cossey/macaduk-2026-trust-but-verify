# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Output parser module for handling process output and data formatting.
"""

import json
import re
import logging
import subprocess
from typing import Any, Optional

# Set up logging
logger = logging.getLogger(__name__)


class OutputParser:
    """Handles parsing and formatting of process output and data."""

    PROGRESS_PATTERN = re.compile(r'^[\s→]*([0-9.]+)(?:\s*percent complete)?$')
    NO_DHS_ISSUES = "No security issues detected by DHS"
    DHS_FINDING_INDICATORS = ('suspicious', 'malware', 'threat', 'warning', 'alert')

    def __init__(self) -> None:
        """Initialize the OutputParser."""
        pass

    @staticmethod
    def _progress_line(line: str, last_percentage: float) -> Optional[tuple[Optional[str], float]]:
        """Handle a progress indicator line.

        Returns None if the line is not a progress indicator, otherwise the line to show (or None)
        and the updated last percentage.
        """
        progress_match = OutputParser.PROGRESS_PATTERN.match(line)
        if not progress_match:
            return None
        try:
            current = float(progress_match.group(1).rstrip('.'))
        except ValueError:
            return None, last_percentage
        # Only show 0, 25, 50, 75, and 100 percent
        shown = None
        if current in [0, 25, 50, 75, 100] and current > last_percentage:
            shown, last_percentage = f"   → {int(current)}% complete", current
        return shown, last_percentage

    @staticmethod
    def _is_noise_line(line: str) -> bool:
        """Return True for lines that are just numbers, dots, and arrows"""
        return not line.strip('→ .0123456789')

    @staticmethod
    def _filter_output_line(
        line: str, last_percentage: float, last_significant_line: Optional[str]
    ) -> tuple[Optional[str], float, Optional[str]]:
        """Decide how to show one non-empty output line.

        Returns the line to show (None to skip it), the updated last percentage and the updated
        last significant line.
        """
        progress = OutputParser._progress_line(line, last_percentage)
        if progress is not None:
            # Progress indicator line
            shown, last_percentage = progress
        elif any(x in line for x in ['Downloading', 'Copying', 'Installing']):
            # Skip redundant progress lines
            shown = None if line == last_significant_line else f"   → {line}"
            last_significant_line = line
        elif OutputParser._is_noise_line(line):
            # Skip lines that are just numbers, dots, and arrows
            shown = None
        else:
            # Include all other lines
            shown = f"   → {line}"
        return shown, last_percentage, last_significant_line

    @staticmethod
    def _handle_process_output(process: "subprocess.Popen[str]", _action_type: str = "") -> list[str]:
        """Handle process output with reduced noise"""
        output_lines = []
        last_significant_line = None
        last_percentage = -1

        while True:
            output = process.stdout.readline()
            if output == '' and process.poll() is not None:
                break
            line = output.strip() if output else ''
            # Skip empty lines
            if not line:
                continue

            shown, last_percentage, last_significant_line = OutputParser._filter_output_line(
                line, last_percentage, last_significant_line)
            if shown:
                print(shown)
                output_lines.append(shown)

        return output_lines

    def _store_dhs_vulnerable_files(self, apps: list[dict[str, Any]]) -> None:
        """Store vulnerable file paths for potential VirusTotal analysis"""
        vulnerable_files = [app[self.BINARY_PATH_KEY] for app in apps if self.BINARY_PATH_KEY in app]
        if hasattr(self, 'dhs_vulnerable_files'):
            self.dhs_vulnerable_files.extend(vulnerable_files)
        else:
            self.dhs_vulnerable_files = vulnerable_files

    def _format_dhs_apps(self, heading: str, apps: list[dict[str, Any]]) -> list[str]:
        """Format one list of DHS applications for display"""
        if not apps:
            return []
        findings = [heading]
        for app in apps:
            findings.append(f"- Binary: {app.get(self.BINARY_PATH_KEY, 'Unknown')}")
            if 'issue' in app:
                findings.append(f"  Issue: {app['issue']}")
            if 'dylib path' in app:
                findings.append(f"  Dylib: {app['dylib path']}")
            findings.append("")
        return findings

    def _format_dhs_json(self, dhs_data: dict[str, Any]) -> str:
        """Format parsed DHS JSON findings (new DHS format)"""
        hijacked_apps = dhs_data.get("hijacked applications", [])
        vulnerable_apps = dhs_data.get("vulnerable applications", [])

        self._store_dhs_vulnerable_files(hijacked_apps + vulnerable_apps)

        findings = self._format_dhs_apps("**Hijacked Applications:**", hijacked_apps)
        findings += self._format_dhs_apps("**Vulnerable Applications:**", vulnerable_apps)
        return "\n".join(findings) if findings else self.NO_DHS_ISSUES

    @staticmethod
    def _format_dhs_text(dhs_output: str) -> str:
        """Format plain-text DHS output (fallback for older DHS format)"""
        findings = []
        current_finding = None

        for line in dhs_output.splitlines():
            line = line.strip()
            if not line:
                continue

            # Check for finding headers (typically start with indicators)
            if any(indicator in line.lower() for indicator in OutputParser.DHS_FINDING_INDICATORS):
                if current_finding:
                    findings.append(current_finding)
                current_finding = [line]
            elif current_finding:
                current_finding.append(f"  {line}")

        # Add the last finding
        if current_finding:
            findings.append(current_finding)

        if not findings:
            return OutputParser.NO_DHS_ISSUES
        result = []
        for finding in findings:
            result.extend(finding)
            # Add spacing between findings
            result.append("")
        return "\n".join(result)

    def _process_dhs_data(self, event: dict[str, Any]) -> str:
        """Process DHS scan data and return formatted findings"""
        try:
            dhs_output = event.get('event', '')
            if not dhs_output:
                return "No DHS findings detected"

            # Try to parse as JSON first (new DHS format)
            try:
                result = self._format_dhs_json(json.loads(dhs_output))
            except json.JSONDecodeError:
                # Fall back to text processing for older DHS format
                result = self._format_dhs_text(dhs_output)
            return result

        except Exception as e:
            logger.exception("Error processing DHS data")
            return f"Error processing DHS data: {str(e)}"
