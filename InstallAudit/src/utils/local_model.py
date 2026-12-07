# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
On-device AI model access (Apple Intelligence, via FoundationModels).

Wraps local_model_helper.swift, which is compiled once per run into a temporary directory and run in the
console user's session (Apple Intelligence is per-user; the tester runs as root). Nothing leaves the Mac.

Used for the TaskExplorer activity summary, the pre-install media analysis and the final report risk
assessment. The model has an 8K-token context shared by instructions, prompt and answer, so callers keep
prompts within PROMPT_CHAR_BUDGET and split longer material with split_text().
"""

import atexit
import glob
import json
import logging
import os
import platform
import pwd
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from typing import Optional, Union

from .plist_utils import read_plist

logger = logging.getLogger(__name__)


# Shared reviewer persona for the security assessments (media verdict, report fact extraction, final assessment)
SECURITY_ENGINEER_PERSONA = (
    "You are a senior macOS security engineer at Objective-See, analysing software the way its research does: "
    "evidence first - code signing and notarisation, entitlements and hardened-runtime exceptions, persistence "
    "(launch daemons and agents, login items, background tasks), privileged helpers and XPC/IPC trust boundaries, "
    "dylib loading and injection exposure, privacy (TCC) permissions and the data they unlock, network behaviour, "
    "and AI agents given broad access. Be sceptical of vendor claims: judge what the code can do, not what the "
    "vendor says it does. Say plainly when access exceeds what the app is for, and separate deliberate malice "
    "from careless engineering."
)

# Munki installs as root by design, so root on its own isn't a finding - only what is done with it
MUNKI_ROOT_POLICY = (
    "Munki is a management tool and always installs as root; the installer is not asking for it, so that alone "
    "is never a finding or a reason for higher risk. Root matters only where the findings show a specific "
    "script line, payload item, helper or daemon affected by it, and those findings keep their severity."
)

# Console user values that mean "nobody to switch to"
NO_CONSOLE_USER = ("root", "Unknown")


def version_tuple(version: str) -> tuple[int, ...]:
    """Convert '26.1' to (26, 1), ignoring any non-numeric components."""
    parts = []
    for part in str(version).split('.'):
        if not part.isdigit():
            break
        parts.append(int(part))
    return tuple(parts)


def normalise_console_user(console_user: Optional[str]) -> Optional[str]:
    """Return console_user, or None when there is no real user to run as (root, 'Unknown' or empty)."""
    return console_user if console_user and console_user not in NO_CONSOLE_USER else None


def user_command(cmd: list[str], console_user: Optional[str]) -> list[str]:
    """
    Prefix cmd to run in the console user's session when running as root.

    Returns cmd unchanged when not running as root, when there is no console user, or when the user is unknown.
    """
    uid: Optional[int] = None
    if os.geteuid() == 0 and console_user:
        try:
            uid = pwd.getpwnam(console_user).pw_uid
        except KeyError:
            uid = None
    if uid is None:
        return cmd
    return ["/bin/launchctl", "asuser", str(uid), "/usr/bin/sudo", "-u", str(console_user), "-H", *cmd]


def current_console_user() -> Optional[str]:
    """Return the user logged in at the console (owner of /dev/console), or None at the login window."""
    try:
        name = pwd.getpwuid(os.stat("/dev/console").st_uid).pw_name
    except (OSError, KeyError):
        name = None
    return normalise_console_user(name)


def _run_text(cmd: list[str], timeout: int = 30) -> str:
    """Run cmd and return its stripped stdout, or '' if it fails or can't be run."""
    try:
        result = subprocess.run(cmd, capture_output=True, check=False, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def split_text(text: str, budget: int) -> list[str]:
    """
    Split text into chunks of at most budget characters, breaking on line boundaries where possible.

    Args:
        text: Text to split
        budget: Maximum characters per chunk

    Returns:
        List of chunks (a single chunk when text already fits)
    """
    if len(text) <= budget:
        return [text]
    chunks: list[str] = []
    current: list[str] = []
    size = 0
    for line in text.splitlines(keepends=True):
        while len(line) > budget:
            # a single over-long line (minified code, base64): hard-split it
            if current:
                chunks.append("".join(current))
                current, size = [], 0
            chunks.append(line[:budget])
            line = line[budget:]
        if size + len(line) > budget and current:
            chunks.append("".join(current))
            current, size = [], 0
        current.append(line)
        size += len(line)
    if current:
        chunks.append("".join(current))
    return chunks


class LocalModel:
    """Runs prompts against the on-device Apple Intelligence model."""

    HELPER_SOURCE = os.path.join(os.path.dirname(__file__), "local_model_helper.swift")

    # The on-device model behind the FoundationModels API; FoundationModels has no API for its version, so it is
    # read from the MobileAsset history logs (entries like 'UAF.FM.GenerativeModels|<asset>|<version>,0')
    MODEL_ASSET = "com.apple.fm.language.instruct_3b.base.generic"
    MODEL_NAME = "Apple Foundation Model (on-device, 3B)"
    ASSET_HISTORY_GLOB = "/System/Library/AssetsV2/history/MAAutoAsset_*_History_*.log"
    FOUNDATION_MODELS_PLIST = "/System/Library/Frameworks/FoundationModels.framework/Resources/Info.plist"

    MIN_MACOS = (26, 0)

    # Characters of prompt per request (8K tokens shared with instructions and answer; code and paths tokenise
    # poorly), halved once on a context overflow
    PROMPT_CHAR_BUDGET = 12000

    REQUEST_TIMEOUT = 300

    def __init__(self, console_user: Optional[str] = None) -> None:
        """
        Initialize the model wrapper.

        Args:
            console_user: User to run the helper as when running as root (Apple Intelligence is per-user)
        """
        self.console_user = normalise_console_user(console_user)
        self._binary: Optional[str] = None
        self._compile_failed = False
        # unavailable_reason() result, worked out once per instance ('' = not checked yet)
        self._unavailable: Optional[str] = ""

    # ------------------------------------------------------------------
    # Availability and version
    # ------------------------------------------------------------------

    @staticmethod
    def get_macos_version() -> tuple[int, ...]:
        """Return the running macOS version as a tuple, e.g. (26, 1)."""
        return version_tuple(platform.mac_ver()[0])

    @staticmethod
    def is_apple_silicon() -> bool:
        """True on Apple silicon, including when Python itself runs under Rosetta."""
        try:
            result = subprocess.run(
                ["/usr/sbin/sysctl", "-n", "hw.optional.arm64"],
                capture_output=True, check=False, text=True, timeout=10
            )
            return result.stdout.strip() == "1"
        except (OSError, subprocess.SubprocessError):
            return platform.machine() == "arm64"

    @staticmethod
    def find_swiftc() -> Optional[str]:
        """
        Return the path to swiftc, or None.

        xcrun is only asked once xcode-select reports a developer directory: without the developer tools,
        /usr/bin/xcrun is a shim that offers to install them in a dialog.
        """
        developer_dir = _run_text(["/usr/bin/xcode-select", "-p"])
        if not developer_dir or not os.path.isdir(developer_dir):
            return None
        return _run_text(["/usr/bin/xcrun", "--find", "swiftc"]) or None

    def unavailable_reason(self) -> Optional[str]:
        """
        Return why the on-device model can't be used on this Mac, or None if it can.

        Checked once per instance: hardware, OS, swiftc and the helper source, then the helper's own --check
        (Apple Intelligence turned on and its model downloaded), which compiles the helper.
        """
        if self._unavailable == "":
            self._unavailable = self._check_unavailable()
        return self._unavailable

    def _check_unavailable(self) -> Optional[str]:
        """Run the checks behind unavailable_reason(), in order, returning the first failure (or None)."""
        checks: list[tuple[Callable[[], bool], str]] = [
            (lambda: self.get_macos_version() < self.MIN_MACOS,
             f"Apple Intelligence needs macOS 26 or later (this Mac runs {platform.mac_ver()[0]})"),
            (lambda: not self.is_apple_silicon(), "Apple Intelligence needs an Apple silicon Mac"),
            (lambda: not self.find_swiftc(), "The on-device model needs swiftc (install Xcode Command Line Tools)"),
            (lambda: not os.path.exists(self.HELPER_SOURCE), f"Model helper source missing: {self.HELPER_SOURCE}"),
        ]
        static = next((reason for failed, reason in checks if failed()), None)
        return static or self._helper_unavailable_reason()

    def _helper_unavailable_reason(self) -> Optional[str]:
        """Ask the compiled helper (--check) whether Apple Intelligence can be used; None if it can."""
        binary = self._ensure_helper()
        if not binary:
            return "Could not compile the on-device model helper (see log)"
        response = self._run_helper(binary, "", ("--check",))
        return None if response.get("status") == "ok" else response.get("reason", response.get("status"))

    @classmethod
    def get_model_version(cls) -> Optional[str]:
        """Return the installed on-device model version from the MobileAsset history logs, or None."""
        pattern = re.compile(r"UAF\.FM\.GenerativeModels\|" + re.escape(cls.MODEL_ASSET) + r"\|([0-9][0-9.]*)")
        logs = sorted(glob.glob(cls.ASSET_HISTORY_GLOB), key=os.path.getmtime, reverse=True)
        for log_path in logs:
            try:
                with open(log_path, encoding="utf-8", errors="replace") as f:
                    matches = pattern.findall(f.read())
            except OSError:
                continue
            if matches:
                return str(matches[-1])
        return None

    @classmethod
    def get_framework_version(cls) -> Optional[str]:
        """Return the FoundationModels framework build (CFBundleVersion), or None."""
        contents, error = read_plist(cls.FOUNDATION_MODELS_PLIST)
        if error:
            logger.debug("Could not read the FoundationModels framework version: %s", error)
        version = contents.get("CFBundleVersion")
        return str(version) if version else None

    def get_model_info(self) -> dict[str, Optional[str]]:
        """
        Describe the model, for the report's System Information.

        Returns:
            Dict with 'model', 'model_version', 'framework_version' and 'unavailable_reason' (None when usable)
        """
        return {
            "model": f"{self.MODEL_NAME} - {self.MODEL_ASSET}",
            "model_version": self.get_model_version(),
            "framework_version": self.get_framework_version(),
            "unavailable_reason": self.unavailable_reason(),
        }

    @staticmethod
    def format_model_info(model_info: Optional[dict[str, Optional[str]]]) -> str:
        """Format a get_model_info() dict for display, e.g. '<model>, version 14.0... (FoundationModels 2.0...)'."""
        if not isinstance(model_info, dict):
            return "Unknown"
        if model_info.get("unavailable_reason"):
            return f"Not available ({model_info['unavailable_reason']})"
        text = f"{model_info.get('model')}, version {model_info.get('model_version') or 'unknown'}"
        framework = model_info.get("framework_version")
        return f"{text} (FoundationModels {framework})" if framework else text

    # ------------------------------------------------------------------
    # Running requests
    # ------------------------------------------------------------------

    def _ensure_helper(self) -> Optional[str]:
        """Compile the helper on first use; return the binary path, or None if it can't be compiled."""
        if self._binary is None and not self._compile_failed:
            self._binary = self._compile_helper()
            self._compile_failed = self._binary is None
        return self._binary

    def _compile_helper(self) -> Optional[str]:
        """Compile local_model_helper.swift into a temporary directory (removed at exit); return the binary."""
        swiftc = self.find_swiftc()
        if not swiftc:
            return None
        # private (0700) until the helper is built; then handed to the console user, who runs it
        work_dir = tempfile.mkdtemp(prefix="local_model_")
        atexit.register(shutil.rmtree, work_dir, True)
        binary = os.path.join(work_dir, "local_model_helper")
        cmd = [
            swiftc, "-O", "-module-cache-path", os.path.join(work_dir, "ModuleCache"),
            "-o", binary, self.HELPER_SOURCE
        ]
        error = self._run_compiler(cmd, work_dir)
        if error or not os.path.exists(binary):
            logger.error("On-device model helper failed to compile: %s", error or "no binary produced")
            return None
        self._hand_to_console_user(work_dir)
        return binary

    def _hand_to_console_user(self, work_dir: str) -> None:
        """
        Give the built helper's directory to the console user, so the helper can run as them.

        Only when running as root with a console user (otherwise the helper runs as the current user anyway).
        Ownership moves after root has finished writing, so the user can't redirect root's writes; root never
        runs the helper from a directory the user owns.
        """
        if os.geteuid() != 0 or not self.console_user:
            return
        try:
            os.chown(work_dir, pwd.getpwnam(self.console_user).pw_uid, -1)
        except (KeyError, OSError) as e:
            logger.warning("Could not give the model helper to %s: %s", self.console_user, e)

    @staticmethod
    def _run_compiler(cmd: list[str], cwd: str) -> str:
        """Run the compiler; return '' on success, otherwise the error text."""
        try:
            result = subprocess.run(cmd, capture_output=True, check=False, text=True, timeout=300, cwd=cwd)
        except (OSError, subprocess.SubprocessError) as e:
            return f"could not run swiftc: {e}"
        return "" if result.returncode == 0 else result.stderr[-2000:] or f"swiftc exited {result.returncode}"

    def generate(self, instructions: str, prompt: str) -> dict[str, str]:
        """
        Run one request.

        Returns:
            Dict with 'status' ('ok', 'unavailable', 'context_exceeded', 'refused' or 'error') and
            'text' (when ok) or 'reason'
        """
        reason = self.unavailable_reason()
        binary = None if reason else self._ensure_helper()
        if reason:
            return {"status": "unavailable", "reason": reason}
        if not binary:
            return {"status": "error", "reason": "Could not compile the on-device model helper (see log)"}
        response = self._run_helper(binary, json.dumps({"instructions": instructions, "prompt": prompt}))
        if response.get("status") == "ok" and not response.get("text", "").strip():
            response = {"status": "error", "reason": "The on-device model returned an empty answer"}
        return response

    def _run_helper(self, binary: str, request: str, args: tuple[str, ...] = ()) -> dict[str, str]:
        """Run the helper (with args) and request on stdin, in the console user's session; return its response."""
        # the console user may only be known after the helper was built (e.g. by the system checks)
        self._hand_to_console_user(os.path.dirname(binary))
        try:
            result = subprocess.run(
                user_command([binary, *args], self.console_user), input=request,
                capture_output=True, check=False, text=True, timeout=self.REQUEST_TIMEOUT
            )
        except subprocess.TimeoutExpired:
            return {"status": "error", "reason": f"On-device model timed out after {self.REQUEST_TIMEOUT}s"}
        except OSError as e:
            return {"status": "error", "reason": f"Could not run the on-device model helper: {e}"}
        return self._parse_response(result.stdout, result.stderr)

    @staticmethod
    def _parse_response(stdout: str, stderr: str) -> dict[str, str]:
        """Parse the helper's last stdout line (a JSON object) into a dict of strings."""
        unexpected = {"status": "error", "reason": f"Unexpected helper output: {(stderr or stdout)[:300]}"}
        try:
            response = json.loads(stdout.strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError):
            return unexpected
        if not isinstance(response, dict):
            return unexpected
        return {str(k): "" if v is None else str(v) for k, v in response.items()}

    def generate_fitted(self, instructions: str, build_prompt: Union[str, Callable[[int], str]]) -> dict[str, str]:
        """
        Run one request, retrying once at half the budget if the prompt overflows the context.

        Args:
            instructions: System instructions
            build_prompt: The prompt, or a function building it within a character budget
        """
        def build(budget: int) -> str:
            """The prompt within budget (a plain string is truncated)."""
            if callable(build_prompt):
                return build_prompt(budget)
            return build_prompt[:budget]

        budget = self.PROMPT_CHAR_BUDGET
        result = self.generate(instructions, build(budget))
        if result.get("status") == "context_exceeded":
            result = self.generate(instructions, build(budget // 2))
        return result


_shared: dict[str, LocalModel] = {}


def get_local_model(console_user: Optional[str] = None) -> LocalModel:
    """
    Return the shared LocalModel, so the helper is compiled and the Mac checked at most once per run.

    A console user passed later fills in one the shared instance doesn't have yet.
    """
    model = _shared.setdefault("model", LocalModel(console_user))
    if not model.console_user:
        model.console_user = normalise_console_user(console_user)
    return model
