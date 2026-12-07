# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
TaskExplorer Scanner Module

Snapshots the title's running processes with Objective-See's TaskExplorer CLI after installation
(dylibs, open files and network connections per task), and, where the test Mac supports it,
summarises that activity with the on-device Apple Intelligence model - the same model TaskExplorer's
built-in assistant uses.

TaskExplorer's assistant is not reachable from outside the app (its MCP server is debug-build only),
so the summary uses the same model directly via src/utils/local_model.py.
"""

import json
import logging
import os
import platform
import re
import subprocess
import time
from datetime import datetime
from typing import Any, Optional, Union

from ..utils.catalog_utils import installs_paths
from ..utils.local_model import LocalModel, get_local_model, normalise_console_user, user_command, version_tuple
from ..utils.plist_utils import read_plist

logger = logging.getLogger(__name__)

# TaskExplorer signatureSigner values (Shared/Consts.h: enum Signer{None, Apple, AppStore, DevID, AdHoc})
SIGNER_LABELS = {0: "unsigned", 1: "Apple", 2: "App Store", 3: "Developer ID", 4: "ad-hoc"}

# Connection states that carry no endpoint information worth summarising
IGNORED_CONNECTION_STATES = {"n/a"}

# OS libraries outside the dyld shared cache (e.g. /usr/lib/libobjc-trampolines.dylib) are not the title's
SYSTEM_DYLIB_PREFIXES = ("/usr/lib/", "/System/")


def _endpoint(address: Optional[Union[str, int]], port: Optional[Union[str, int]]) -> str:
    """Format an address and port, bracketing IPv6 addresses (e.g. [fd53::1]:443)."""
    address = str(address if address is not None else "?")
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


# Marks a path inside an app bundle
APP_BUNDLE_MARKER = ".app/"

# Where the JSON starts in TaskExplorer's output: the first line opening an object or array
JSON_START = re.compile(r"(?m)^[ \t]*[\[{]")


def _tasks_from_json(data: object) -> tuple[Optional[list[dict[str, Any]]], str]:
    """Return (task list, '') from parsed TaskExplorer JSON ({"tasks": [...]} or a bare list), or (None, error)."""
    if isinstance(data, dict) and "ERROR" in data:
        return None, f"TaskExplorer reported an error: {data['ERROR']}"
    tasks = data.get("tasks") if isinstance(data, dict) else data
    return (tasks, "") if isinstance(tasks, list) else (None, "Unexpected TaskExplorer JSON structure (no task list)")


def parse_tasks(stdout: str) -> tuple[Optional[list[dict[str, Any]]], str]:
    """
    Parse TaskExplorer -explore output into its task list.

    Any text before the first line that opens a JSON object or array, and any text after the JSON, is ignored.

    Returns:
        (task list, '') on success, or (None, error message)
    """
    match = JSON_START.search(stdout)
    if not match:
        return None, f"No JSON in TaskExplorer output: {stdout[:300]}"
    try:
        data, _end = json.JSONDecoder().raw_decode(stdout, match.end() - 1)
    except json.JSONDecodeError as e:
        return None, f"Failed to parse TaskExplorer JSON output: {e}"
    return _tasks_from_json(data)


class TaskExplorerScanner:
    """
    TaskExplorer integration for per-title process, file and network activity.

    Requirements (from the TaskExplorer ReadMe):
    - TaskExplorer 3.x: macOS 14+, with its system extension installed and approved (run the app once)
    - TaskExplorer 2.1.0: macOS 11-13
    - AI summary: macOS 26+ on Apple silicon with Apple Intelligence enabled, plus swiftc (Xcode CLT)
    """

    TASKEXPLORER_APP = "/Applications/TaskExplorer.app"
    TASKEXPLORER_PATH = f"{TASKEXPLORER_APP}/Contents/MacOS/TaskExplorer"
    MIN_MACOS_V3 = (14, 0)

    SUMMARY_INSTRUCTIONS = (
        "You are a macOS security analyst reviewing a third-party application that has just been installed "
        "and launched on a test Mac. You are given a digest of its running processes as captured by TaskExplorer: "
        "executable paths, code signing, command lines, loaded non-system libraries, open files and network "
        "connections. Write a concise plain-text summary for a software packaging engineer, covering: what "
        "processes the title runs and whether any run as background helpers; how they are signed; notable "
        "libraries, files or locations touched; and network activity (remote hosts, listening ports). Finish with "
        "any behaviour that looks unusual or risky for a managed deployment, or state that nothing stood out. "
        "Only report items that appear in the digest, quoting paths, hosts and ports exactly as given. Never "
        "invent libraries, files, hosts or processes: if the digest has none of something, say \"none observed\". "
        "Use short bullet points, no headings, and no more than 250 words."
    )

    # A title app that isn't running is launched before the snapshot: wait this long for it to start,
    # then this long for it to spawn its helpers and open its connections
    LAUNCH_TIMEOUT_SECONDS = 30
    LAUNCH_SETTLE_SECONDS = 10

    # Per-task caps when building the digest
    MAX_DYLIBS = 10
    MAX_FILES = 10
    MAX_CONNECTIONS = 10
    MAX_COMMAND_LINE = 200

    def __init__(self, console_user: Optional[str] = None) -> None:
        """
        Initialize TaskExplorer scanner.

        Args:
            console_user: User to run TaskExplorer and the summariser as when running as root
                          (TaskExplorer's CLI needs no root, and Apple Intelligence is per-user)
        """
        self.console_user = normalise_console_user(console_user)

    # ------------------------------------------------------------------
    # Availability
    # ------------------------------------------------------------------

    def is_available(self) -> bool:
        """Check if TaskExplorer is installed and accessible."""
        return os.path.exists(self.TASKEXPLORER_PATH) and os.access(self.TASKEXPLORER_PATH, os.X_OK)

    def read_version(self) -> tuple[Optional[str], str]:
        """Return (TaskExplorer's CFBundleShortVersionString, '') or (None, why it couldn't be read)."""
        info, error = read_plist(f"{self.TASKEXPLORER_APP}/Contents/Info.plist")
        version = info.get("CFBundleShortVersionString")
        if isinstance(version, str) and version_tuple(version):
            return version, ""
        return None, error or f"no usable version in Info.plist ({version!r})"

    def get_version(self) -> Optional[str]:
        """Return TaskExplorer's CFBundleShortVersionString, or None if unreadable."""
        return self.read_version()[0]

    def unavailable_reason(self) -> Optional[str]:
        """Return why TaskExplorer can't be used on this Mac, or None if it can."""
        reason = None
        if not self.is_available():
            reason = "TaskExplorer not installed"
        else:
            installed_version, error = self.read_version()
            if not installed_version:
                # without a usable version the macOS requirement can't be checked, so don't assume it's usable
                reason = f"TaskExplorer's version could not be read ({error}) - not used"
            elif version_tuple(installed_version)[0] >= 3 and LocalModel.get_macos_version() < self.MIN_MACOS_V3:
                reason = (f"TaskExplorer {installed_version} needs macOS 14 or later "
                          f"(this Mac runs {platform.mac_ver()[0]}); use TaskExplorer 2.1.0 on macOS 11-13")
        return reason

    # ------------------------------------------------------------------
    # Capture
    # ------------------------------------------------------------------

    def capture_snapshot(self) -> Optional[list[dict[str, Any]]]:
        """
        Enumerate third-party tasks with their dylibs, files and connections.

        Returns:
            List of TaskExplorer task dicts, or None if the scan failed (the reason is logged)
        """
        cmd = user_command([self.TASKEXPLORER_PATH, "-explore", "-detailed", "-skipVT"], self.console_user)
        print("🔍 Running TaskExplorer scan...")
        stdout, error = self._run_scan(cmd)
        tasks, error = (None, error) if error else parse_tasks(stdout)
        if error:
            logger.error(error)
        return tasks

    @staticmethod
    def _run_scan(cmd: list[str]) -> tuple[str, str]:
        """Run the TaskExplorer CLI; return (stdout, '') or ('', error message)."""
        try:
            result = subprocess.run(cmd, capture_output=True, check=False, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            return "", "TaskExplorer scan timed out after 5 minutes"
        except OSError as e:
            return "", f"Error running TaskExplorer scan: {e}"
        no_output = f"TaskExplorer produced no output (rc={result.returncode}): {result.stderr[:500]}"
        return (result.stdout, "") if result.stdout else ("", no_output)

    # ------------------------------------------------------------------
    # Making sure the title is running
    # ------------------------------------------------------------------

    @staticmethod
    def _running_executables() -> list[str]:
        """Return the executable path of every running process (empty if ps fails)."""
        try:
            result = subprocess.run(
                ["/bin/ps", "-axww", "-o", "comm="], capture_output=True, check=False, text=True, timeout=30
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            logger.warning("Could not list running processes: %s", e)
            return []
        return [line.strip() for line in result.stdout.splitlines() if line.strip()]

    @classmethod
    def is_app_running(cls, app_path: str) -> bool:
        """Return True if any running process's executable is inside the app bundle at app_path."""
        prefix = app_path.rstrip("/") + "/"
        return any(path.startswith(prefix) for path in cls._running_executables())

    def _wait_until_running(self, app_path: str) -> bool:
        """Poll until the app is running, for up to LAUNCH_TIMEOUT_SECONDS; return whether it started."""
        deadline = time.monotonic() + self.LAUNCH_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if self.is_app_running(app_path):
                return True
            time.sleep(1)
        return self.is_app_running(app_path)

    def ensure_title_running(self, title_paths: list[str]) -> dict[str, Any]:
        """
        Make sure the title's app is running, launching it if needed, so the snapshot can see it.

        The first .app bundle in the installs paths is treated as the title's main app. If none of the
        title's app bundles has a running process, the main app is opened in the console user's session
        and given LAUNCH_SETTLE_SECONDS to start its helpers once it is running.

        Args:
            title_paths: Paths from the catalog item's installs array

        Returns:
            Dict with 'status' ('running', 'launched', 'launch_failed' or 'no_app') and 'app' (the main
            app path, or None when the title has no app bundle)
        """
        apps = [path for path in title_paths if path.endswith(".app") and os.path.isdir(path)]
        if not apps:
            print("   ℹ️  The title has no app bundle to launch - capturing whatever is already running")
            return {"status": "no_app", "app": None}

        main_app = apps[0]
        if any(self.is_app_running(app) for app in apps):
            print(f"   ✅ {os.path.basename(main_app)} is running")
            status = "running"
        else:
            status = self._launch_app(main_app)
        return {"status": status, "app": main_app}

    def _launch_app(self, app_path: str) -> str:
        """
        Open the app in the console user's session and wait for it to start and settle.

        Args:
            app_path: Path to the app bundle

        Returns:
            'launched' if it is running after the wait, otherwise 'launch_failed'
        """
        app_name = os.path.basename(app_path)
        print(f"   🚀 {app_name} isn't running - launching it for the snapshot...")
        try:
            subprocess.run(user_command(["/usr/bin/open", "-a", app_path], self.console_user),
                           capture_output=True, text=True, timeout=60, check=True)
            started = self._wait_until_running(app_path)
        except (OSError, subprocess.SubprocessError) as e:
            logger.warning("Could not launch %s: %s", app_path, e)
            started = False

        if not started:
            logger.warning("%s was not running after the launch attempt", app_path)
            print(f"   ⚠️  {app_name} could not be started - the snapshot may not include it")
            return "launch_failed"

        print(f"   ⏳ Waiting {self.LAUNCH_SETTLE_SECONDS}s for it to start its helpers...")
        time.sleep(self.LAUNCH_SETTLE_SECONDS)
        return "launched"

    # ------------------------------------------------------------------
    # Title matching
    # ------------------------------------------------------------------

    @staticmethod
    def title_paths_from_catalog_item(catalog_item: Optional[dict[str, Any]]) -> list[str]:
        """Return the paths from a Munki catalog item's installs array."""
        return installs_paths(catalog_item)

    @staticmethod
    def _team_id(entry: dict[str, Any]) -> Optional[str]:
        """Return the code signing Team ID from a TaskExplorer task or dylib entry."""
        signature = entry.get("signature(s)")
        if isinstance(signature, dict):
            return signature.get("signatureTeamID") or None
        return None

    @staticmethod
    def _team_id_from_codesign(path: str) -> Optional[str]:
        """Read the Team ID of an installed item with codesign (for when it isn't running)."""
        try:
            result = subprocess.run(
                ["/usr/bin/codesign", "-dv", "--verbose=2", path],
                capture_output=True, check=False, text=True, timeout=30
            )
        except (OSError, subprocess.SubprocessError) as e:
            logger.warning("Could not read an installed item's Team ID with codesign: %s", e)
            return None
        for line in result.stderr.splitlines():
            if line.startswith("TeamIdentifier="):
                team_id = line.split("=", 1)[1].strip()
                return team_id if team_id and team_id != "not set" else None
        return None

    @classmethod
    def filter_title_tasks(cls, tasks: list[dict[str, Any]], title_paths: list[str],
                           extra_team_ids: Optional[set[str]] = None) -> tuple[list[dict[str, Any]], set[str]]:
        """
        Select the tasks belonging to the title under test.

        A task belongs to the title if its executable lives under one of the title's installs paths, or it
        is signed with the same Team ID as the title and is not part of another app bundle - so helpers in
        e.g. /Library/PrivilegedHelperTools match, but the vendor's other apps (Teams, Outlook,
        Microsoft AutoUpdate.app...) do not. Each matched task gets 'matched_by' ('bundle' or 'team_id').

        Args:
            tasks: TaskExplorer task dicts
            title_paths: Paths from the catalog item's installs array
            extra_team_ids: Team IDs read from the installed items on disk

        Returns:
            Tuple of (matching tasks, Team IDs used for matching)
        """
        def under_title(path: str) -> bool:
            """True if path is one of the title's installs paths or inside one."""
            return any(path == p or path.startswith(p + "/") for p in title_paths)

        team_ids = set(extra_team_ids or ())
        team_ids.update(cls._team_id(t) or "" for t in tasks if under_title(t.get("path") or ""))
        team_ids.discard("")

        matched = []
        for task in tasks:
            path = task.get("path") or ""
            if under_title(path):
                matched.append({**task, "matched_by": "bundle"})
            elif cls._team_id(task) in team_ids and APP_BUNDLE_MARKER not in path:
                matched.append({**task, "matched_by": "team_id"})
        return matched, team_ids

    # ------------------------------------------------------------------
    # Summarising
    # ------------------------------------------------------------------

    @staticmethod
    def _signing_label(entry: dict[str, Any]) -> str:
        """Describe an entry's code signature, e.g. 'Developer ID: Foo Ltd (ABCDE12345)'."""
        signature = entry.get("signature(s)")
        if not isinstance(signature, dict):
            return "unknown"
        status = signature.get("signatureStatus")
        if status != 0:
            return f"invalid or unsigned (status {status})" if status is not None else "unknown (no signature status)"
        label = SIGNER_LABELS.get(signature.get("signatureSigner"), "unknown")
        authorities = signature.get("signatureAuthorities") or []
        if authorities:
            label += f": {authorities[0]}"
        elif signature.get("signatureTeamID"):
            label += f" ({signature['signatureTeamID']})"
        return label

    @staticmethod
    def _external_dylibs(task_path: str, dylibs: list[str]) -> list[str]:
        """Return the dylibs from neither the task's own app bundle nor the OS."""
        bundle_root = None
        if APP_BUNDLE_MARKER in task_path:
            bundle_root = task_path.split(APP_BUNDLE_MARKER)[0] + APP_BUNDLE_MARKER
        return [
            p for p in dylibs
            if not (bundle_root and p.startswith(bundle_root)) and not p.startswith(SYSTEM_DYLIB_PREFIXES)
        ]

    @staticmethod
    def _connections(task: dict[str, Any]) -> tuple[list[str], list[str]]:
        """Return (sorted outbound/established connections, sorted listening sockets) for a task."""
        connections = set()
        listening = set()
        for conn in task.get("connections") or []:
            state = conn.get("state", "")
            proto = conn.get("protocol", "?")
            if state == "listening":
                listening.add(f"{proto} {_endpoint(conn.get('local address', '*'), conn.get('local port', '?'))}")
            elif state not in IGNORED_CONNECTION_STATES:
                remote = _endpoint(conn.get('remote address'), conn.get('remote port', '?'))
                connections.add(f"{proto} {remote} ({state})" if state else f"{proto} {remote}")
        return sorted(connections), sorted(listening)

    @classmethod
    def summarise_task(cls, task: dict[str, Any]) -> dict[str, Any]:
        """Reduce a TaskExplorer task to the fields used in the report and digest."""
        task_path = task.get("path") or ""
        dylibs = [d.get("path") for d in task.get("dylibs") or [] if d.get("path")]
        files = [
            f.get("path") for f in task.get("files") or []
            if f.get("path") and f.get("type") in ("file", "directory")
        ]
        connections, listening = cls._connections(task)
        flags = [flag for flag in ("packed", "encrypted", "not found", "es client") if task.get(flag)]

        return {
            "name": task.get("name") or os.path.basename(task_path),
            "pid": task.get("pid"),
            "path": task_path,
            "command_line": (task.get("command line") or "")[:cls.MAX_COMMAND_LINE],
            "signing": cls._signing_label(task),
            "team_id": cls._team_id(task),
            "flags": flags,
            "matched_by": task.get("matched_by"),
            "dylib_count": len(dylibs),
            "external_dylibs": cls._external_dylibs(task_path, dylibs),
            "files": files,
            "connections": connections,
            "listening": listening,
        }

    @staticmethod
    def _limited(items: list[str], cap: int, prefix: str) -> list[str]:
        """Return up to cap items as prefixed lines, plus a '... and N more' line if any were left out."""
        shown = [f"{prefix}{item}" for item in items[:cap]]
        if len(items) > cap:
            shown.append(f"{prefix}... and {len(items) - cap} more")
        return shown

    @classmethod
    def _digest_block(cls, summary: dict[str, Any]) -> list[str]:
        """Return the digest lines for one task summary."""
        block = [
            f"Process: {summary['name']} (pid {summary['pid']})",
            f"  Path: {summary['path']}",
            f"  Signing: {summary['signing']}",
        ]
        if summary["command_line"] and summary["command_line"] != summary["path"]:
            block.append(f"  Command line: {summary['command_line']}")
        if summary["flags"]:
            block.append(f"  Flags: {', '.join(summary['flags'])}")
        block.append(f"  Libraries loaded (outside the dyld shared cache): {summary['dylib_count']}")
        block.extend(cls._limited(summary["external_dylibs"], cls.MAX_DYLIBS, "    library from outside the bundle: "))
        block.append(f"  Open files: {len(summary['files'])}")
        block.extend(cls._limited(summary["files"], cls.MAX_FILES, "    file: "))
        block.append(f"  Listening: {', '.join(summary['listening']) or 'none'}")
        block.append(f"  Network connections: {len(summary['connections'])}")
        block.extend(cls._limited(summary["connections"], cls.MAX_CONNECTIONS, "    connection: "))
        block.append("")
        return block

    @classmethod
    def build_digest(cls, title_name: str, summaries: list[dict[str, Any]], budget: int) -> str:
        """
        Build a plain-text digest of the title's tasks for the on-device model, within budget characters.
        """
        lines = [f"Title under test: {title_name}", f"Processes observed: {len(summaries)}", ""]
        omitted = 0
        for summary in summaries:
            block = cls._digest_block(summary)
            if len("\n".join(lines + block)) > budget:
                omitted += 1
            else:
                lines.extend(block)

        if omitted:
            lines.append(f"({omitted} further process(es) omitted for length)")
        return "\n".join(lines)

    def summarise_with_ai(self, title_name: str, summaries: list[dict[str, Any]]) -> dict[str, str]:
        """
        Summarise the title's activity with the on-device Apple Intelligence model.

        Returns:
            Dict with 'status' ('ok', 'unavailable', 'context_exceeded', 'refused' or 'error') and
            'summary' or 'reason'
        """
        model = get_local_model(self.console_user)
        reason = model.unavailable_reason() or (
            None if summaries else "No processes from the title were running to summarise"
        )
        if reason:
            return {"status": "unavailable", "reason": reason}

        print("   🧠 Summarising activity with Apple Intelligence (on-device)...")
        result = model.generate_fitted(
            self.SUMMARY_INSTRUCTIONS, lambda budget: self.build_digest(title_name, summaries, budget)
        )
        return {"status": "ok", "summary": result.get("text", "")} if result.get("status") == "ok" else result

    # ------------------------------------------------------------------
    # Workflow
    # ------------------------------------------------------------------

    def run(self, title_name: str, catalog_item: Optional[dict[str, Any]]) -> dict[str, Any]:
        """
        Snapshot the title's running processes and summarise them.

        Args:
            title_name: Munki item name
            catalog_item: Munki catalog item (its installs array identifies the title's files)

        Returns:
            Dict for report_data['taskexplorer_results']
        """
        results: dict[str, Any] = {
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "version": self.get_version(),
        }

        title_paths = self.title_paths_from_catalog_item(catalog_item)
        if not title_paths:
            results["error"] = "Catalog item has no installs paths to identify the title's processes"
            return results

        results["app_launch"] = self.ensure_title_running(title_paths)

        tasks = self.capture_snapshot()
        if tasks is None:
            results["error"] = ("TaskExplorer scan failed - make sure the app has been run once "
                                "and its system extension approved")
            return results

        disk_team_ids = {
            team_id for team_id in (self._team_id_from_codesign(p) for p in title_paths if os.path.exists(p)) if team_id
        }
        matched, team_ids = self.filter_title_tasks(tasks, title_paths, disk_team_ids)
        summaries = [self.summarise_task(task) for task in matched]

        results.update({
            "title_paths": title_paths,
            "team_ids": sorted(team_ids),
            "total_tasks": len(tasks),
            "tasks": summaries,
        })
        print(f"   ✅ TaskExplorer scan complete ({len(summaries)} of {len(tasks)} third-party tasks "
              "belong to the title)")

        results["ai_summary"] = self.summarise_with_ai(title_name, summaries)
        status = results["ai_summary"].get("status")
        if status == "ok":
            print("   ✅ Activity summary generated")
        else:
            print(f"   ℹ️  No AI summary: {results['ai_summary'].get('reason', status)}")
        return results
