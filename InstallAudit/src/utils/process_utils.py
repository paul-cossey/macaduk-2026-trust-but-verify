# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Process handling utilities for InstallAudit.
"""

import subprocess
import re
import logging
from typing import Any, Optional

logger = logging.getLogger(__name__)


class ProcessUtils:
    """Handles process execution and output management."""

    def __init__(self) -> None:
        """Initialize ProcessUtils."""
        pass

    @staticmethod
    def _handle_process_output(process: subprocess.Popen, _action_type: str = "") -> list[str]:
        """Handle process output with reduced noise - wait for process to complete"""
        output_lines: list[str] = []

        # Read all output until process completes
        try:
            ProcessUtils._read_process_lines(process, output_lines)

            # Wait for process to complete
            process.wait()

        except Exception:
            logger.exception("Error handling process output")
            # Make sure we still wait for the process
            try:
                process.wait()
            except (OSError, ValueError) as wait_error:
                logger.debug(f"Error waiting for process: {wait_error}")

        return output_lines

    @staticmethod
    def _read_process_lines(process: subprocess.Popen, output_lines: list[str]) -> None:
        """Read stdout until the process finishes, collecting lines and printing a reduced view"""
        last_significant_line = None
        progress_pattern = re.compile(r'^[\s→]*([0-9.]+)(?:\s*percent complete)?$')
        last_percentage: float = -1

        while True:
            output = process.stdout.readline()
            if output == '' and process.poll() is not None:
                break
            line = output.strip() if output else ''

            # Skip empty lines
            if not line:
                continue

            # Always collect the line for return value
            output_lines.append(line)

            # Check if this is a progress indicator line
            progress_match = progress_pattern.match(line)
            if progress_match:
                last_percentage = ProcessUtils._print_progress(progress_match.group(1), last_percentage)
                continue

            last_significant_line = ProcessUtils._print_output_line(line, last_significant_line)

    @staticmethod
    def _print_progress(raw_value: str, last_percentage: float) -> float:
        """Print milestone percentages (0, 25, 50, 75, 100) once; return the last printed percentage"""
        try:
            # Try to extract percentage
            current = float(raw_value.rstrip('.'))
        except ValueError:
            return last_percentage
        # Only show 0, 25, 50, 75, and 100 percent
        if current in [0, 25, 50, 75, 100] and current > last_percentage:
            print(f"   → {int(current)}% complete")
            return current
        return last_percentage

    @staticmethod
    def _print_output_line(line: str, last_significant_line: Optional[str]) -> Optional[str]:
        """Print a non-progress line unless it is noise; return the last significant line shown"""
        # Collapse consecutive identical Downloading/Copying/Installing lines
        if any(x in line for x in ['Downloading', 'Copying', 'Installing']):
            if line != last_significant_line:
                print(f"   → {line}")
                return line
            return last_significant_line

        # Print the line unless it is only numbers, dots and arrows
        if line.strip('→ .0123456789'):
            print(f"   → {line}")
        return last_significant_line

    @staticmethod
    def _parse_process_ancestors(ancestors_str: Optional[str]) -> list[dict[str, Any]]:
        """Parse process ancestry information from es_process_t data"""
        ancestors: list[dict[str, Any]] = []
        if not ancestors_str:
            return ancestors

        # Split by lines and parse each ancestor
        for line in ancestors_str.strip().split('\n'):
            if 'executable=' not in line or 'pid=' not in line:
                continue
            try:
                ancestor = ProcessUtils._parse_ancestor_line(line)
            except Exception as e:
                logger.warning(f"Failed to parse ancestor line: {line}, error: {e}")
                continue
            if ancestor:
                ancestors.append(ancestor)

        return ancestors

    @staticmethod
    def _parse_ancestor_line(line: str) -> Optional[dict[str, Any]]:
        """Extract executable path and PID from a single ancestor line, or None if absent"""
        exec_match = re.search(r'executable=([^,]+)', line)
        pid_match = re.search(r'pid=(\d+)', line)
        if not (exec_match and pid_match):
            return None

        executable = exec_match.group(1).strip('"')
        return {
            'executable': executable,
            'pid': int(pid_match.group(1)),
            'name': executable.split('/')[-1] if '/' in executable else executable
        }

    @staticmethod
    def _get_console_user() -> Optional[str]:
        """Get the current console user"""
        try:
            result = subprocess.run(
                ["/usr/bin/stat", "-f", "%Su", "/dev/console"],
                capture_output=True,
                text=True,
                check=True
            )
            return result.stdout.strip()
        except subprocess.CalledProcessError:
            return None

    @staticmethod
    def _run_command(
        command: list[str], timeout: Optional[float] = None
    ) -> Optional[subprocess.CompletedProcess]:
        """Run a command and return the result"""
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False
            )
            return result
        except subprocess.TimeoutExpired:
            logger.exception(f"Command timed out: {' '.join(command)}")
            return None
        except Exception:
            logger.exception(f"Error running command {' '.join(command)}")
            return None
