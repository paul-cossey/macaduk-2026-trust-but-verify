# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Security tool manager module for managing security tool states and verification.
"""

import subprocess
import os
import logging
from typing import Any, Optional, Union

# Set up logging
logger = logging.getLogger(__name__)

# How to detect each known tool: install paths, plus the process, launchd daemon and system extension to look for
TOOL_DETECTION_RULES: dict[str, dict[str, Any]] = {
    "lulu": {
        "paths": [
            "/Applications/LuLu.app",
            "/Applications/LuLu.app/Contents/MacOS/LuLu"
        ],
        "daemon": "com.objective-see.lulu",
        "process": ["com.objective-see.lulu.extension", "LuLu"],
        "extension": "com.objective-see.lulu.extension"
    },
    "blockblock": {
        "paths": [
            "/Library/Objective-See/BlockBlock/BlockBlock.app/Contents/MacOS/BlockBlock",
            "/Applications/BlockBlock Helper.app/Contents/MacOS/BlockBlock Helper"
        ],
        "daemon": "com.objective-see.blockblock",
        "process": ["BlockBlock", "BlockBlock Helper"],
        "helper": "com.objective-see.blockblock.helper"
    },
    "ransomwhere": {
        "paths": [
            "/Library/Objective-See/RansomWhere/RansomWhere",
            "/Applications/RansomWhere Helper.app",
            "/Applications/RansomWhere Helper.app/Contents/MacOS/RansomWhere Helper",
            "/Library/Objective-See/RansomWhere/RansomWhere.app"
        ],
        "daemon": "com.objective-see.ransomwhere",
        "process": "RansomWhere"
    },
    "oversight": {
        "paths": [
            "/Applications/OverSight.app",
            "/Applications/OverSight.app/Contents/MacOS/OverSight"
        ],
        "daemon": "com.objective-see.oversight",
        "process": ["OverSight", "com.objective-see.oversight"]
    },
    "reikey": {
        "paths": ["/Applications/ReiKey.app/Contents/MacOS/ReiKey"],
        "process": "ReiKey"
    },
    "dhs": {
        "paths": ["/Applications/DHS.app/Contents/MacOS/DHS"],
        "process": "DHS"
    },
    "xprotect": {
        "paths": [
            "/System/Library/CoreServices/XProtect.bundle",
            "/Library/Apple/System/Library/CoreServices/XProtect.bundle",
            "/usr/libexec/XProtect"
        ],
        "daemon": "com.apple.xprotect.XProtectService",
        "process": ["XProtect", "xprotectd"]
    }
}


class SecurityToolManager:
    """Handles security tool state management and verification."""

    # Status constants
    STATUS_NOT_FOUND = "Not found"

    def _verify_security_tools(self) -> dict[str, str]:
        """Verify all security tools are available and responding"""
        tool_status = {}

        for tool_name, _config in self.security_tools.items():
            status = self._verify_tool_status(tool_name)
            tool_status[tool_name] = status

            # Only log warnings for unavailable tools, with special handling for DHS
            if tool_name == "dhs":
                # For DHS, only warn if it's not installed
                if status == "Not installed" or status == self.STATUS_NOT_FOUND:
                    logger.warning(f"⚠️ Security tool {tool_name} is not available: {status}")
            else:
                # For other tools, warn if they're not running or available
                if status not in ["Running", "Active", "Available"]:
                    logger.warning(f"⚠️ Security tool {tool_name} is not available: {status}")

        return tool_status

    def _verify_tool_status(self, tool_name: str) -> str:
        """Verify the status of a security tool with enhanced detection"""
        try:
            if tool_name not in self.security_tools:
                return "Not configured"

            tool_config = self.security_tools[tool_name]

            # Check if tool is actively monitoring
            if tool_name in self.monitoring_processes:
                process_info = self.monitoring_processes[tool_name]
                if process_info.get("active") and process_info.get("process"):
                    return "Active"

            # Tool-specific verification
            if tool_name in TOOL_DETECTION_RULES:
                return self._detect_installed_tool_status(TOOL_DETECTION_RULES[tool_name])

            # For scan-type tools
            if tool_config["type"] == "scan" and os.path.exists(tool_config["command"][0]):
                return "Available"

            return self.STATUS_NOT_FOUND

        except Exception as e:
            logger.exception(f"Error verifying {tool_name} status")
            return f"Error: {str(e)}"

    @classmethod
    def _detect_installed_tool_status(cls, tool_info: dict[str, Any]) -> str:
        """Detect whether a known tool is installed and running.

        Args:
            tool_info: The tool's entry from TOOL_DETECTION_RULES

        Returns:
            str: "Not installed", "Running" or "Available"
        """
        # Check if binary exists
        if not any(os.path.exists(path) for path in tool_info["paths"]):
            return "Not installed"

        if (cls._is_process_running(tool_info.get("process"))
                or cls._is_daemon_loaded(tool_info.get("daemon"))
                or cls._is_extension_loaded(tool_info.get("extension"))):
            return "Running"

        return "Available"

    @staticmethod
    def _is_process_running(process: Union[str, list[str], None]) -> bool:
        """Check if any of the process names is running (pgrep -f matches the full process name)."""
        if not process:
            return False
        for proc in process if isinstance(process, list) else [process]:
            try:
                if subprocess.run(["pgrep", "-f", proc], capture_output=True, text=True).returncode == 0:
                    return True
            except subprocess.SubprocessError:
                pass
        return False

    @staticmethod
    def _is_daemon_loaded(daemon: Optional[str]) -> bool:
        """Check if the launchd daemon is loaded."""
        if not daemon:
            return False
        try:
            result = subprocess.run(["launchctl", "list", daemon], capture_output=True, text=True)
            return result.returncode == 0
        except subprocess.SubprocessError:
            return False

    @staticmethod
    def _is_extension_loaded(extension: Optional[str]) -> bool:
        """Check if the system extension (LuLu) is listed."""
        if not extension:
            return False
        try:
            result = subprocess.run(["systemextensionsctl", "list"], capture_output=True, text=True)
            return extension in result.stdout
        except subprocess.SubprocessError:
            return False

    @staticmethod
    def _manage_security_tool_states(action: str = "save") -> None:
        """Manage security tool states - save or restore.

        Args:
            action (str): Either 'save' to backup current state or
                'restore' to restore previous state
        """
        # Reset RansomWhere only (this is safer and more reliable)
        if action == "restore":
            try:
                ransomwhere_path = "/Library/Objective-See/RansomWhere/RansomWhere"
                if os.path.exists(ransomwhere_path):
                    subprocess.run([ransomwhere_path, "-reset"], check=True)
                    print("✅ Reset RansomWhere successfully")
            except Exception as e:
                logger.exception("Error resetting RansomWhere")
                print(f"❌ Error resetting RansomWhere: {e}")

        # For save action, we don't need to do anything since we're not backing up states anymore
        if action == "save":
            print("✅ Security tool state management simplified - no backup needed")
