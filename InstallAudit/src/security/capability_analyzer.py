# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Capability Analysis Module

Works out what access the installed title asks for - privacy (TCC) permissions, entitlements, background and
privileged components - and compares it with what kind of app it is, so that, for example, a calculator asking
for Full Disk Access, Screen Recording and Accessibility stands out. It also looks for AI agents, declared or
hidden: bundled models, LLM runtimes, agent/MCP SDKs, LLM API endpoints and hard-coded API keys, and flags AI
agents that combine broad access with a way for other local code to drive them (the problems seen with Meta's
Muse in 2026, which led Apple to tighten Full Disk Access for AI agents).

Every finding records its evidence. Nothing in the app is run; files are only read.
"""

import functools
import logging
import mmap
import os
import re
import subprocess
from dataclasses import dataclass, field
from typing import Any, Optional

from ..utils.catalog_utils import installs_paths
from ..utils.plist_utils import parse_plist, read_plist, url_schemes
from ..utils.severity import SEVERITY_ORDER, risk_level, severity_rank

logger = logging.getLogger(__name__)


# Access the title can ask for: label and how sensitive it is
ACCESS_TYPES: dict[str, tuple[str, str]] = {
    "full_disk_access": ("Full Disk Access", "high"),
    "accessibility": ("Accessibility (control other apps and the UI)", "high"),
    "screen_recording": ("Screen Recording", "high"),
    "input_monitoring": ("Input Monitoring (keystrokes / event taps)", "high"),
    "app_management": ("App Management (modify other apps)", "high"),
    "endpoint_security": ("Endpoint Security client (sees all process and file events)", "high"),
    "network_extension": ("Network Extension (inspect or redirect traffic)", "high"),
    "system_extension": ("System Extension", "high"),
    "messages_data": ("Messages history", "high"),
    "browser_data": ("Browser history, cookies or saved logins", "high"),
    "keychain_data": ("Keychain files", "high"),
    "tcc_database": ("Privacy (TCC) database", "high"),
    "camera": ("Camera", "medium"),
    "microphone": ("Microphone", "medium"),
    "automation": ("Automation (Apple Events to other apps)", "medium"),
    "contacts": ("Contacts", "medium"),
    "calendars": ("Calendars", "medium"),
    "reminders": ("Reminders", "medium"),
    "photos": ("Photos library", "medium"),
    "location": ("Location", "medium"),
    "mail_data": ("Mail data", "medium"),
    "system_admin": ("System administration files", "medium"),
    "privileged_helper": ("Privileged helper (runs as root)", "medium"),
    "code_injection": ("Hardened-runtime exceptions (other developers' libraries, DYLD variables, debugger "
                       "attach or writable code pages)", "medium"),
    "jit_memory": ("Runtime-generated code (JIT, e.g. a JavaScript engine)", "low"),
    "user_folders": ("Desktop / Documents / Downloads", "low"),
    "volumes": ("Removable or network volumes", "low"),
    "local_network": ("Local network", "low"),
    "bluetooth": ("Bluetooth", "low"),
    "speech_recognition": ("Speech recognition", "low"),
    "background": ("Background item / login item", "low"),
}

USAGE_KEYS = {
    "NSCameraUsageDescription": "camera",
    "NSMicrophoneUsageDescription": "microphone",
    "NSAppleEventsUsageDescription": "automation",
    "NSContactsUsageDescription": "contacts",
    "NSCalendarsUsageDescription": "calendars",
    "NSCalendarsFullAccessUsageDescription": "calendars",
    "NSRemindersUsageDescription": "reminders",
    "NSRemindersFullAccessUsageDescription": "reminders",
    "NSPhotoLibraryUsageDescription": "photos",
    "NSLocationUsageDescription": "location",
    "NSLocationWhenInUseUsageDescription": "location",
    "NSLocationAlwaysUsageDescription": "location",
    "NSLocationAlwaysAndWhenInUseUsageDescription": "location",
    "NSSystemAdministrationUsageDescription": "system_admin",
    "NSDesktopFolderUsageDescription": "user_folders",
    "NSDocumentsFolderUsageDescription": "user_folders",
    "NSDownloadsFolderUsageDescription": "user_folders",
    "NSRemovableVolumesUsageDescription": "volumes",
    "NSNetworkVolumesUsageDescription": "volumes",
    "NSLocalNetworkUsageDescription": "local_network",
    "NSBluetoothAlwaysUsageDescription": "bluetooth",
    "NSSpeechRecognitionUsageDescription": "speech_recognition",
}

ENTITLEMENT_KEYS = {
    "com.apple.security.device.camera": "camera",
    "com.apple.security.device.audio-input": "microphone",
    "com.apple.security.device.microphone": "microphone",
    "com.apple.security.automation.apple-events": "automation",
    "com.apple.security.personal-information.addressbook": "contacts",
    "com.apple.security.personal-information.calendars": "calendars",
    "com.apple.security.personal-information.photos-library": "photos",
    "com.apple.security.personal-information.location": "location",
    "com.apple.developer.endpoint-security.client": "endpoint_security",
    "com.apple.developer.networking.networkextension": "network_extension",
    "com.apple.developer.system-extension.install": "system_extension",
    "com.apple.security.cs.disable-library-validation": "code_injection",
    "com.apple.security.cs.allow-dyld-environment-variables": "code_injection",
    "com.apple.security.cs.allow-unsigned-executable-memory": "jit_memory",
    "com.apple.security.cs.disable-executable-page-protection": "code_injection",
    "com.apple.security.get-task-allow": "code_injection",
}

# Bundle sub-folders that hold background, privileged or system components
BUNDLE_COMPONENTS = {
    "Contents/Library/LaunchDaemons": "privileged_helper",
    "Contents/Library/LaunchServices": "privileged_helper",
    "Contents/Library/LaunchAgents": "background",
    "Contents/Library/LoginItems": "background",
    "Contents/Library/SystemExtensions": "system_extension",
}

# Strings in the app's code that reveal access it asks for (settings deep links, privacy APIs, data paths)
CODE_PATTERNS: list[tuple[str, bytes, str]] = [
    ("full_disk_access", rb"Privacy_AllFiles", "opens the Full Disk Access settings pane"),
    ("accessibility", rb"Privacy_Accessibility|AXIsProcessTrusted", "asks for Accessibility"),
    ("screen_recording", rb"Privacy_ScreenCapture|CGRequestScreenCaptureAccess|SCShareableContent",
     "asks for Screen Recording"),
    ("input_monitoring", rb"Privacy_ListenEvent|CGRequestListenEventAccess|IOHIDRequestAccess|CGEventTapCreate",
     "asks for Input Monitoring or creates event taps"),
    ("app_management", rb"Privacy_AppBundles", "opens the App Management settings pane"),
    ("automation", rb"Privacy_Automation", "opens the Automation settings pane"),
    ("camera", rb"Privacy_Camera", "opens the Camera settings pane"),
    ("microphone", rb"Privacy_Microphone", "opens the Microphone settings pane"),
    ("screen_recording", rb"/ScreenCaptureKit\.framework/", "links ScreenCaptureKit"),
    ("messages_data", rb"Library/Messages/chat\.db|Library/Messages/Attachments", "references the Messages database"),
    ("browser_data", rb"Safari/History\.db|Cookies\.binarycookies|Login Data|Chrome/Default/Cookies",
     "references browser history, cookies or saved logins"),
    ("keychain_data", rb"Library/Keychains/login\.keychain", "references the login keychain file"),
    ("tcc_database", rb"com\.apple\.TCC/TCC\.db", "references the privacy (TCC) database"),
    ("mail_data", rb"Library/Mail/V\d+", "references Mail data"),
]

# Files TaskExplorer saw the title open that sit in protected locations
RUNTIME_PATTERNS: list[tuple[str, str]] = [
    ("messages_data", r"/Library/Messages/"),
    ("mail_data", r"/Library/Mail/"),
    ("browser_data", r"/Library/Safari/|/Library/Cookies/|/Google/Chrome/[^/]+/(?:Cookies|History|Login Data)"),
    ("keychain_data", r"/Library/Keychains/"),
    ("tcc_database", r"/com\.apple\.TCC/"),
    ("contacts", r"/Library/Application Support/AddressBook/"),
    ("calendars", r"/Library/Calendars/|/Group Containers/group\.com\.apple\.calendar/"),
    ("photos", r"\.photoslibrary/"),
]

# AI / LLM components: (indicator kind, pattern, description, severity) matched against bundle file paths.
# Kinds in AGENT_KINDS can power an AI agent (LLMs, LLM SDKs, tool calling, LLM APIs); "ml" is on-device machine
# learning (speech, vision, ranking) that is reported but doesn't by itself make the title an agent.
AI_PATH_PATTERNS: list[tuple[str, str, str, str]] = [
    ("llm", r"\.(?:gguf|ggml|safetensors)$", "bundled LLM / AI model weights", "medium"),
    ("ml", r"\.(?:onnx|tflite)$", "bundled ML model", "low"),
    ("ml", r"\.(?:mlmodelc|mlpackage)$", "Core ML model", "info"),
    ("llm", r"lib(?:llama|ggml)[^/]*\.dylib$|/llama\.framework/", "llama.cpp LLM runtime", "medium"),
    ("ml", r"libwhisper[^/]*\.dylib$", "whisper speech-recognition runtime", "low"),
    ("llm", r"libmlx[^/]*\.dylib$|mlx\.metallib$", "Apple MLX runtime", "medium"),
    ("ml", r"onnxruntime|libtorch[^/]*\.dylib$", "ONNX / PyTorch runtime", "low"),
    ("sdk", r"node_modules/(?:openai|@anthropic-ai|@google/generative-ai|langchain|@langchain|@mistralai)/",
     "LLM client SDK (JavaScript)", "medium"),
    ("sdk", r"site-packages/(?:openai|anthropic|langchain|transformers|llama_cpp)/", "LLM client SDK (Python)",
     "medium"),
    ("agent", r"node_modules/@modelcontextprotocol/|site-packages/mcp/", "Model Context Protocol (agent tools)",
     "medium"),
]

# AI / LLM evidence in file contents
AI_CONTENT_PATTERNS: list[tuple[str, bytes, str, str]] = [
    ("endpoint", rb"api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.mistral\.ai|"
                 rb"api\.groq\.com|openrouter\.ai|api\.together\.xyz|api\.deepseek\.com|api\.x\.ai|"
                 rb"api\.perplexity\.ai|api\.llama\.com|bedrock-runtime", "cloud LLM API endpoint", "medium"),
    ("endpoint", rb"localhost:11434|127\.0\.0\.1:11434", "local Ollama endpoint", "low"),
    ("agent", rb"modelcontextprotocol|\"tools/call\"|computer_use|computer-use", "AI agent / tool-calling protocol",
     "medium"),
    ("ml", rb"/FoundationModels\.framework/", "Apple Foundation Models (on-device AI)", "info"),
    ("secret", rb"sk-ant-[A-Za-z0-9_\-]{20,}|sk-(?:proj-)?[A-Za-z0-9]{32,}", "hard-coded LLM API key", "high"),
]

# Kinds of app and the access each plausibly needs (anything sensitive beyond this is flagged)
APP_TYPES: dict[str, dict[str, Any]] = {
    "simple_utility": {
        "label": "simple utility app",
        "keywords": ["calculator", "calc", "clock", "timer", "stopwatch", "unit converter", "converter", "color picker",
                     "colour picker"],
        "expected": {"user_folders"},
    },
    "ai_assistant": {
        "label": "AI assistant / agent app",
        "keywords": ["ai assistant", "ai agent", "chatgpt", "claude", "gemini", "copilot", "llm", "chatbot", "muse"],
        "expected": {"microphone", "user_folders", "automation", "local_network", "background", "speech_recognition"},
    },
    "security": {
        "label": "security tool",
        "keywords": ["security", "antivirus", "anti-virus", "malware", "firewall", "edr", "endpoint security",
                     "defender", "vpn", "objective-see", "lulu", "blockblock"],
        "expected": {"full_disk_access", "endpoint_security", "network_extension", "system_extension",
                     "privileged_helper", "background", "user_folders", "volumes", "accessibility", "local_network",
                     "tcc_database"},
    },
    "remote_support": {
        "label": "remote support / screen sharing app",
        "keywords": ["remote support", "remote desktop", "remote access", "teamviewer", "anydesk", "vnc",
                     "screen sharing", "splashtop", "rustdesk"],
        "expected": {"screen_recording", "accessibility", "input_monitoring", "full_disk_access", "microphone",
                     "privileged_helper", "background", "local_network", "user_folders"},
    },
    "conferencing": {
        "label": "communication / conferencing app",
        "keywords": ["zoom", "teams", "webex", "google meet", "conference", "conferencing", "meeting", "meetings",
                     "slack", "discord", "messenger", "chat", "whatsapp", "signal", "telegram"],
        "expected": {"camera", "microphone", "screen_recording", "accessibility", "automation", "contacts",
                     "bluetooth", "local_network", "user_folders", "background", "calendars"},
    },
    "backup_sync": {
        "label": "backup / file sync app",
        "keywords": ["backup", "sync", "dropbox", "onedrive", "google drive", "box drive", "cloud storage",
                     "file sync", "cloud file", "cloud files", "cloud drive", "file streaming", "network drive",
                     "cloud native file system", "cloud file system", "files on demand", "streams files",
                     "stream files", "shared datasets"],
        "expected": {"full_disk_access", "user_folders", "volumes", "photos", "background", "privileged_helper",
                     "local_network"},
    },
    "developer": {
        "label": "developer tool",
        "keywords": ["developer", "ide", "xcode", "terminal", "git", "github", "docker", "sdk", "compiler",
                     "visual studio", "vs code", "code editor", "jetbrains", "sublime text"],
        "expected": {"full_disk_access", "automation", "accessibility", "user_folders", "local_network", "volumes",
                     "privileged_helper", "background", "system_extension", "network_extension"},
    },
    "window_tools": {
        "label": "window / keyboard / launcher utility",
        "keywords": ["window manager", "window", "keyboard", "mouse", "shortcut", "shortcuts", "clipboard",
                     "launcher", "hotkey", "menu bar", "menubar"],
        "expected": {"accessibility", "input_monitoring", "automation", "screen_recording", "user_folders",
                     "background"},
    },
    "browser": {
        "label": "web browser",
        "keywords": ["browser", "chrome", "firefox", "safari", "edge", "brave", "vivaldi", "opera"],
        "expected": {"camera", "microphone", "location", "user_folders", "local_network", "bluetooth", "automation",
                     "background"},
    },
    "media_creative": {
        "label": "media / creative app",
        "keywords": ["photo", "photos", "video", "audio", "music", "recorder", "recording", "design", "drawing",
                     "podcast", "streaming", "image editor", "adobe", "final cut", "davinci", "animation",
                     "motion graphics", "motion design", "illustration", "vfx"],
        "expected": {"camera", "microphone", "screen_recording", "photos", "user_folders", "volumes", "bluetooth",
                     "local_network", "background"},
    },
    "password_manager": {
        "label": "password manager",
        "keywords": ["password", "1password", "bitwarden", "vault", "keeper"],
        "expected": {"automation", "accessibility", "user_folders", "background", "local_network"},
    },
    "productivity": {
        "label": "productivity / office app",
        "keywords": ["office", "word", "excel", "powerpoint", "notes", "docs", "pdf", "tasks", "todo", "to-do",
                     "mail", "email", "calendar", "editor", "writer", "spreadsheet"],
        "expected": {"user_folders", "automation", "contacts", "calendars", "reminders", "microphone", "volumes",
                     "local_network", "background"},
    },
    "general": {
        "label": "general app",
        "keywords": [],
        "expected": {"user_folders", "local_network", "background"},
    },
}

# LSApplicationCategoryType -> app type, used when the name and description give no clue
CATEGORY_TYPES = {
    "public.app-category.developer-tools": "developer",
    "public.app-category.productivity": "productivity",
    "public.app-category.business": "productivity",
    "public.app-category.social-networking": "conferencing",
    "public.app-category.graphics-design": "media_creative",
    "public.app-category.photography": "media_creative",
    "public.app-category.video": "media_creative",
    "public.app-category.music": "media_creative",
}

# Start of the app-type reason when only the vendor's website gave the type (it then explains access, never excuses it)
WEBSITE_REASON = "unconfirmed - vendor website mentions"

# Access every kind of app may have (JIT is how JavaScript engines, Electron and browsers run)
ALWAYS_EXPECTED = {"jit_memory"}

# Indicator kinds that can power an AI agent
AGENT_KINDS = {"llm", "sdk", "agent", "endpoint"}

# Shared runtimes whose code mentions privacy APIs whether or not the app uses them (not evidence of a request)
GENERIC_RUNTIMES = ("Electron Framework", "Chromium Embedded Framework", "Squirrel", "Sparkle", "QtCore", "QtGui",
                    "QtWidgets", "QtMultimedia", "Mantle", "ReactiveObjC")

# Access that lets an AI agent see or act on the user's Mac and data
AGENT_REACH = {"full_disk_access", "accessibility", "screen_recording", "input_monitoring", "automation",
               "messages_data", "browser_data", "mail_data", "keychain_data", "app_management"}

# Unexpected high/medium access items before the title counts as asking for far more than it needs
OVER_REACH_THRESHOLD = 4

# Content scan limits (per file and in total) - large apps are only partly scanned, and the report says so
MAX_SCAN_FILE_BYTES = 200 * 1024 * 1024
MAX_SCAN_TOTAL_BYTES = 1536 * 1024 * 1024
SCAN_EXTENSIONS = (".dylib", ".so", ".asar", ".js", ".mjs", ".cjs", ".json", ".py", ".plist", ".node")

# Start of evidence found by scanning code: it shows the code could ask for the access, not that the app does
CODE_EVIDENCE_PREFIX = "code in "
CODE_REGEX = [(access, re.compile(pattern), why) for access, pattern, why in CODE_PATTERNS]
AI_CONTENT_REGEX = [(kind, re.compile(pattern), what, sev) for kind, pattern, what, sev in AI_CONTENT_PATTERNS]
AI_PATH_REGEX = [(kind, re.compile(pattern), what, sev) for kind, pattern, what, sev in AI_PATH_PATTERNS]
RUNTIME_REGEX = [(access, re.compile(pattern)) for access, pattern in RUNTIME_PATTERNS]


def _spaced(text: str) -> str:
    """text with runs of hyphens and underscores read as spaces, so 'cloud-native' matches 'cloud native'."""
    return re.sub(r"[-_]+", " ", text)


@functools.cache
def _keyword_pattern(keyword: str) -> re.Pattern[str]:
    """The whole-word pattern for a keyword (hyphens read as spaces); built once per keyword."""
    return re.compile(rf"(?<![a-z0-9]){re.escape(_spaced(keyword))}(?![a-z0-9])")


def _with_article(label: str) -> str:
    """'AI assistant app' -> 'an AI assistant app', 'web browser' -> 'a web browser'."""
    return f"{'an' if label[:1].lower() in 'aeiou' else 'a'} {label}"


def read_entitlements(app_path: str) -> tuple[dict[str, Any], str]:
    """
    Return (the app's code signing entitlements, '') - empty for an unsigned app - or ({}, error).

    An error means the entitlements couldn't be checked, which is reported rather than read as 'none'.
    """
    try:
        result = subprocess.run(["/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", app_path],
                                capture_output=True, check=False, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        return {}, f"codesign could not read entitlements ({e})"
    stderr = result.stderr.decode("utf-8", errors="replace")
    if result.returncode != 0 and "not signed" not in stderr:
        return {}, f"codesign could not read entitlements ({stderr.strip()[:200] or result.returncode})"
    return parse_plist(result.stdout, "entitlements")


@dataclass
class ScanResult:
    """
    What scanning the bundle's files found, and what it couldn't look at.

    truncated: the total size limit stopped the scan early. skipped: files over MAX_SCAN_FILE_BYTES.
    unreadable: files that couldn't be opened or sized.
    """

    access: list[tuple[str, str]] = field(default_factory=list)
    ai: list[dict[str, Any]] = field(default_factory=list)
    truncated: bool = False
    skipped: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)


def _is_macho(path: str) -> bool:
    """True if path starts with a Mach-O (thin or fat) magic number. Raises OSError if it can't be read."""
    with open(path, "rb") as f:
        magic = f.read(4)
    return magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca")


def _search_file(path: str) -> tuple[list[tuple[str, str]], list[dict[str, Any]], str]:
    """
    Search one file (memory-mapped, not read into memory) for access evidence and AI indicators.

    Returns:
        (access evidence, AI indicators, error); error is '' on success. If the file couldn't be opened or mapped,
        both lists are empty; if only the AI-indicator search fails, the access evidence already found is kept and
        the AI indicators are empty. An empty file is a clean result (nothing to find).
    """
    name = os.path.basename(path)
    access: list[tuple[str, str]] = []
    ai: list[dict[str, Any]] = []
    error = ""
    try:
        if os.path.getsize(path) == 0:
            return access, ai, error
        with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            access = [(key, f"{CODE_EVIDENCE_PREFIX}{name}: {why}")
                      for key, regex, why in CODE_REGEX if regex.search(data)]
            ai = [{"kind": kind, "what": what, "severity": sev, "evidence": name}
                  for kind, regex, what, sev in AI_CONTENT_REGEX if regex.search(data)]
    except (OSError, ValueError) as e:
        error = str(e)
    return access, ai, error


class CapabilityAnalyzer:
    """Compares the access an installed title asks for with what kind of app it is, and looks for AI agents."""

    # ------------------------------------------------------------------
    # App type
    # ------------------------------------------------------------------

    @staticmethod
    def _match_type(text: str, clear: bool = False) -> Optional[tuple[str, str]]:
        """
        The app type with the most keywords in text (whole words or phrases; hyphens count as spaces; a keyword
        inside another matched keyword counts once), and up to three of the keywords it matched, joined (or None).
        Ties go to the type listed first, so one incidental word such as 'teams' can't outvote a description that
        matches several keywords of another type - or, with clear, give no answer: a web page mentions many things.
        """
        text = _spaced(text)
        best_type, best_hits, runner_up = "", [], 0
        for app_type, spec in APP_TYPES.items():
            found = [k for k in spec["keywords"] if _keyword_pattern(k).search(text)]
            # a keyword that is a whole word inside another matched keyword ('sync' in 'file sync') is the same
            # hit, not a second one; 'git' and 'github' are different words, so both count
            hits = [k for k in found
                    if not any(k != other and _keyword_pattern(k).search(_spaced(other)) for other in found)]
            if len(hits) > len(best_hits):
                best_type, best_hits, runner_up = app_type, hits, len(best_hits)
            else:
                runner_up = max(runner_up, len(hits))
        if best_hits and not (clear and runner_up == len(best_hits)):
            return best_type, "', '".join(best_hits[:3])
        return None

    @classmethod
    def classify(cls, info: dict[str, Any], catalog_item: Optional[dict[str, Any]],
                 vendor_summary: str = "") -> tuple[str, str, bool]:
        """
        Work out what kind of app this is.

        The app's identity (names, bundle ID, Munki category) is matched first; the free-text description only
        when that gives no answer, so a phrase like 'supports dark mode' can't decide the type. Then the App Store
        category, then the vendor website's title and description (vendor_summary) if one type clearly wins.

        Returns:
            (app type key from APP_TYPES, the evidence used, whether the name or description confirmed it). A type
            taken from the App Store category or the vendor's website is the vendor's own say-so and isn't confirmed.
        """
        item = catalog_item or {}
        identity = " ".join(str(v) for v in (
            info.get("CFBundleDisplayName"), info.get("CFBundleName"), info.get("CFBundleIdentifier"),
            item.get("display_name"), item.get("name"), item.get("category"),
        ) if v).lower()
        named = cls._match_type(identity)
        described = None if named else cls._match_type(str(item.get("description") or "").lower())
        category = str(info.get("LSApplicationCategoryType") or "")
        match = named or described
        if match:
            app_type, hit = match
            return app_type, f"{'name' if named else 'description'} mentions '{hit}'", True
        return cls._classify_by_vendor(category, vendor_summary)

    @classmethod
    def _classify_by_vendor(cls, category: str, vendor_summary: str) -> tuple[str, str, bool]:
        """The type from the vendor's own say-so: its App Store category, then its website, else 'general'."""
        if category in CATEGORY_TYPES:
            return CATEGORY_TYPES[category], f"unconfirmed - vendor-declared App Store category {category}", False
        website = cls._match_type(vendor_summary.lower(), clear=True)
        if website:
            return website[0], f"{WEBSITE_REASON} '{website[1]}'", False
        reason = (f"unconfirmed - vendor-declared App Store category {category}" if category
                  else "unconfirmed - no name, description or category information")
        return "general", reason, False

    # ------------------------------------------------------------------
    # Requested access
    # ------------------------------------------------------------------

    @staticmethod
    def _declared_access(app_path: str, info: dict[str, Any], entitlements: dict[str, Any]) -> list[tuple[str, str]]:
        """Access declared in Info.plist, entitlements and the bundle's embedded components."""
        found = [(access, f"Info.plist {key}") for key, access in USAGE_KEYS.items() if key in info]
        found += [(access, f"entitlement {key}") for key, access in ENTITLEMENT_KEYS.items() if entitlements.get(key)]
        for sub, access in BUNDLE_COMPONENTS.items():
            path = os.path.join(app_path, sub)
            if os.path.isdir(path) and os.listdir(path):
                found.append((access, f"bundle contains {sub}/{min(os.listdir(path))}"))
        if not entitlements.get("com.apple.security.app-sandbox"):
            found.append(("user_folders", "not sandboxed - not a request: macOS asks the user before it "
                          "opens these folders, and it can read any other file the user can"))
        return found

    @staticmethod
    def _runtime_access(taskexplorer_results: Optional[dict[str, Any]]) -> list[tuple[str, str]]:
        """Access seen at runtime: protected files the title's processes had open (TaskExplorer)."""
        found = []
        for task in (taskexplorer_results or {}).get("tasks", []):
            for path in task.get("files", []):
                found.extend((access, f"runtime: {task.get('name')} had {path} open")
                             for access, pattern in RUNTIME_REGEX if pattern.search(path))
        return found

    @staticmethod
    def _merge_access(evidence: list[tuple[str, str]]) -> dict[str, list[str]]:
        """Group evidence by access type, keeping up to five items each."""
        merged: dict[str, list[str]] = {}
        for access, why in evidence:
            items = merged.setdefault(access, [])
            if why not in items and len(items) < 5:
                items.append(why)
        return merged

    # ------------------------------------------------------------------
    # Bundle scan (paths and contents)
    # ------------------------------------------------------------------

    @staticmethod
    def _bundle_files(app_path: str) -> list[str]:
        """Every file and directory path in the bundle (symlinks are not followed)."""
        paths = []
        for root, dirs, files in os.walk(app_path):
            paths.extend(os.path.join(root, d) for d in dirs)
            paths.extend(os.path.join(root, f) for f in files)
        return paths

    @staticmethod
    def _is_scannable(path: str, app_path: str, executable: Optional[str]) -> bool:
        """
        Files whose contents are scanned: Mach-O binaries (main executable, helpers, framework binaries), plus
        libraries, scripts and app archives by extension. Shared runtimes (GENERIC_RUNTIMES) are skipped.
        """
        if os.path.islink(path) or not os.path.isfile(path) or os.path.basename(path) in GENERIC_RUNTIMES:
            return False
        rel = os.path.relpath(path, app_path)
        return path.endswith(SCAN_EXTENSIONS) or rel == executable or _is_macho(path)

    @classmethod
    def _select_scannable(cls, files: list[str], app_path: str,
                          executable: Optional[str]) -> tuple[list[str], list[str]]:
        """Pick the files to scan; return (selected, files that couldn't be examined at all)."""
        selected: list[str] = []
        unreadable: list[str] = []
        for path in files:
            try:
                if cls._is_scannable(path, app_path, executable):
                    selected.append(path)
            except OSError:
                unreadable.append(os.path.basename(path))
        return selected, unreadable

    @staticmethod
    def _scan_order(paths: list[str], app_path: str, executable: Optional[str]) -> list[str]:
        """Main executable and app archives first, then other executables, then the rest (smallest first)."""
        def rank(path: str) -> tuple[int, int]:
            """(priority group, size) - lower sorts first."""
            rel = os.path.relpath(path, app_path)
            if rel == executable or path.endswith(".asar"):
                first = 0
            elif "/MacOS/" in rel:
                first = 1
            else:
                first = 2
            try:
                size = os.path.getsize(path)
            except OSError:
                # _scan_contents reports it as unreadable
                size = 0
            return first, size
        return sorted(paths, key=rank)

    @staticmethod
    def _scan_contents(paths: list[str]) -> ScanResult:
        """Search file contents for access-revealing strings and AI evidence (see ScanResult for what's reported)."""
        result = ScanResult()
        total = 0
        for path in paths:
            name = os.path.basename(path)
            try:
                size = os.path.getsize(path)
            except OSError:
                result.unreadable.append(name)
                continue
            if size > MAX_SCAN_FILE_BYTES:
                result.skipped.append(name)
            elif total + size > MAX_SCAN_TOTAL_BYTES:
                result.truncated = True
                return result
            else:
                total += size
                access, ai, error = _search_file(path)
                result.access.extend(access)
                result.ai.extend(ai)
                if error:
                    result.unreadable.append(name)
        return result

    @staticmethod
    def _scan_error_lines(*, info_error: str, entitlements_error: str, scan: ScanResult,
                          unexamined: list[str]) -> list[str]:
        """What couldn't be checked: unreadable plists, oversized files, and files that couldn't be read."""
        errors = [e for e in (info_error, entitlements_error) if e]
        errors += [f"{name} is over {MAX_SCAN_FILE_BYTES // (1024 * 1024)} MB - not scanned" for name in scan.skipped]
        unreadable = unexamined + scan.unreadable
        if unreadable:
            errors.append(f"{len(unreadable)} file(s) could not be read - not scanned (e.g. "
                          f"{', '.join(unreadable[:3])})")
        return errors

    @staticmethod
    def _scan_paths(paths: list[str], app_path: str) -> list[dict[str, Any]]:
        """AI indicators from bundle file names (models, runtimes, SDKs)."""
        indicators = []
        for path in paths:
            rel = os.path.relpath(path, app_path)
            indicators.extend({"kind": kind, "what": what, "severity": sev, "evidence": rel}
                              for kind, regex, what, sev in AI_PATH_REGEX if regex.search(rel))
        return indicators

    @staticmethod
    def _merge_ai(indicators: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """One entry per AI indicator description, with a count and up to three examples."""
        merged: dict[str, dict[str, Any]] = {}
        for item in indicators:
            entry = merged.setdefault(item["what"], {**item, "count": 0, "examples": []})
            entry["count"] += 1
            if len(entry["examples"]) < 3 and item["evidence"] not in entry["examples"]:
                entry["examples"].append(item["evidence"])
        for entry in merged.values():
            entry.pop("evidence", None)
        return sorted(merged.values(), key=lambda e: -severity_rank(e["severity"]))

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------

    @staticmethod
    def expected_access(app_type: str, from_website: bool = False) -> set[str]:
        """
        Access that counts as expected for the app type. A type only the vendor's website gave can explain access
        but never excuse it, so then only what any app may have counts (the general type's).
        """
        return APP_TYPES["general" if from_website else app_type]["expected"] | ALWAYS_EXPECTED

    @staticmethod
    def _access_finding(key: str, evidence: list[str], spec: dict[str, Any], caveat: str,
                        code_only: bool) -> dict[str, Any]:
        """The finding for one unexpected sensitive access; code-only access is one severity level lower."""
        label, severity = ACCESS_TYPES[key]
        article = _with_article(spec["label"])
        if code_only:
            # only in the code: a bundled library may use it for some features, or never
            wants = (f"Code can ask for {label} (not declared by the app - a bundled library may only use it "
                     "for some features, or never)")
            severity = SEVERITY_ORDER[severity_rank(severity) - 1]
        else:
            wants = f"Wants {label}"
        if key in spec["expected"]:
            why = (f"which only the vendor's website explains - it describes {article}, "
                   "and nothing in the app confirms that")
        else:
            why = f"which {article} shouldn't normally need{caveat}"
        return {"rule": f"unexpected-{key}", "category": "permissions", "severity": severity,
                "message": f"{wants}, {why}", "evidence": evidence}

    @staticmethod
    def access_findings(app_type: str, access: dict[str, list[str]], type_confirmed: bool = True, *,
                        code_only: Optional[set[str]] = None, from_website: bool = False) -> list[dict[str, Any]]:
        """
        Flag sensitive access that this kind of app shouldn't need, and over-reach overall.

        An unconfirmed app type (taken from the vendor's own App Store category) is still used, so an app can't pick
        lenient rules for itself by declaring a category, but the messages say the type is unconfirmed. A type only
        the vendor's website gave (from_website) doesn't make access expected: the finding says the vendor's
        description may explain it. code_only: access keys whose evidence (all of it, before any cap) is code
        matches only - those are one severity level lower; worked out from the evidence given if None.
        """
        spec = APP_TYPES[app_type]
        caveat = "" if type_confirmed else " (app type unconfirmed)"
        # an AI agent's reach is reported once, by ai_findings, rather than item by item here - but only for a type
        # the app itself shows: the vendor's word alone doesn't hide anything
        reported_elsewhere = AGENT_REACH if app_type == "ai_assistant" and not from_website else set()
        if code_only is None:
            code_only = {k for k, ev in access.items() if all(e.startswith(CODE_EVIDENCE_PREFIX) for e in ev)}
        expected = CapabilityAnalyzer.expected_access(app_type, from_website)
        flagged = [key for key in access
                   if key not in expected | reported_elsewhere and ACCESS_TYPES[key][1] in ("high", "medium")]
        findings = [CapabilityAnalyzer._access_finding(key, access[key], spec, caveat, key in code_only)
                    for key in flagged]
        # library-only matches aren't over-reach
        declared = sum(1 for key in flagged if key not in code_only)
        if declared >= OVER_REACH_THRESHOLD:
            findings.insert(0, {
                "rule": "over-reach", "category": "permissions", "severity": "high",
                "message": f"Wants far more access than {_with_article(spec['label'])} needs "
                           f"({declared} unexpected sensitive permissions){caveat}",
                "evidence": [f["message"] for f in findings[:5]],
            })
        return findings

    @staticmethod
    def ai_findings(app_type: str, indicators: list[dict[str, Any]], access: dict[str, list[str]],
                    control_channels: list[str], from_website: bool = False) -> list[dict[str, Any]]:
        """
        Flag AI components, AI hidden in a non-AI app, and AI agents with broad access or local control.

        from_website: the app type came only from the vendor's website, so an 'ai_assistant' type is not taken as
        disclosure and ai-undisclosed is still raised.
        """
        agentic = [i for i in indicators if i["kind"] in AGENT_KINDS]
        on_device = [i for i in indicators if i["kind"] == "ml" and i["severity"] != "info"]
        findings = [{
            "rule": "ai-secret", "category": "careless", "severity": "high",
            "message": "Hard-coded LLM API key in the app - anyone with the app can use (and bill) it",
            "evidence": i["examples"],
        } for i in indicators if i["kind"] == "secret"]
        if on_device and not agentic:
            findings.append({"rule": "ml-components", "category": "ai", "severity": "low",
                             "message": "Contains on-device ML components: "
                                        + ", ".join(sorted({i["what"] for i in on_device})),
                             "evidence": []})
        if not agentic:
            return findings
        what = ", ".join(sorted({i["what"] for i in agentic}))
        findings.append({"rule": "ai-components", "category": "ai", "severity": "medium",
                         "message": f"Contains AI/LLM components: {what}", "evidence": []})
        if app_type != "ai_assistant" or from_website:
            label = APP_TYPES[app_type]["label"]
            purpose = f"only the vendor's website describes it as {label}" if from_website else label
            findings.append({
                "rule": "ai-undisclosed", "category": "ai", "severity": "medium",
                "message": f"AI functionality isn't apparent from the app's purpose ({purpose})"
                           " - check it is disclosed and what data it sends",
                "evidence": [],
            })
        reach = sorted(AGENT_REACH & set(access))
        if reach:
            findings.append({
                "rule": "ai-agent-reach", "category": "ai", "severity": "high",
                "message": "AI components combined with broad access ("
                           + ", ".join(ACCESS_TYPES[k][0] for k in reach)
                           + ") - an agent like this can read or act on the user's data (cf. Meta Muse reading "
                             "Messages via Full Disk Access)",
                "evidence": [],
            })
        findings.extend(CapabilityAnalyzer._control_channel_findings(agentic, control_channels))
        return findings

    @staticmethod
    def _control_channel_findings(agentic: list[dict[str, Any]], control_channels: list[str]) -> list[dict[str, Any]]:
        """
        Flag ways other local code could drive the AI agent.

        Listening sockets always count; URL schemes (which most apps have) only when the app ships agent tooling.
        """
        has_agent_tooling = any(i["kind"] == "agent" for i in agentic)
        channels = [c for c in control_channels if has_agent_tooling or not c.startswith("URL scheme")]
        if not channels:
            return []
        return [{
            "rule": "ai-control-channel", "category": "ai", "severity": "high",
            "message": "AI agent exposes a local control channel - other local code may be able to drive it "
                       "(as with the Muse configuration issue disclosed by Patrick Wardle)",
            "evidence": channels[:5],
        }]

    @staticmethod
    def _control_channels(info: dict[str, Any], taskexplorer_results: Optional[dict[str, Any]]) -> list[str]:
        """Ways other local code can talk to the app: custom URL schemes and listening sockets."""
        channels = [f"URL scheme {scheme}://" for scheme in url_schemes(info)]
        for task in (taskexplorer_results or {}).get("tasks", []):
            channels.extend(f"{task.get('name')} listening on {sock}" for sock in task.get("listening", []))
        return channels

    # ------------------------------------------------------------------
    # Workflow
    # ------------------------------------------------------------------

    def analyze_app(self, app_path: str, catalog_item: Optional[dict[str, Any]] = None,
                    taskexplorer_results: Optional[dict[str, Any]] = None, vendor_summary: str = "") -> dict[str, Any]:
        """
        Analyse one installed app bundle (vendor_summary: the vendor website's title and description, if read).

        Returns:
            Dict with the app type, requested access (with evidence), AI indicators, control channels, findings,
            and 'scan_errors' - what couldn't be checked (unreadable Info.plist or entitlements, oversized files)
        """
        info, info_error = read_plist(os.path.join(app_path, "Contents", "Info.plist"))
        entitlements, entitlements_error = read_entitlements(app_path)
        app_type, type_reason, type_confirmed = self.classify(info, catalog_item, vendor_summary)
        executable = os.path.join("Contents", "MacOS", str(info.get("CFBundleExecutable") or ""))

        files = self._bundle_files(app_path)
        selected, unexamined = self._select_scannable(files, app_path, executable)
        scannable = self._scan_order(selected, app_path, executable)
        scan = self._scan_contents(scannable)
        scan_errors = self._scan_error_lines(info_error=info_error, entitlements_error=entitlements_error,
                                             scan=scan, unexamined=unexamined)
        evidence = (self._declared_access(app_path, info, entitlements) + scan.access
                    + self._runtime_access(taskexplorer_results))
        # decided on all the evidence: the merged lists are capped, which could drop the one declared or seen item
        code_only = {k for k, _ in evidence} - {k for k, why in evidence if not why.startswith(CODE_EVIDENCE_PREFIX)}
        access = self._merge_access(evidence)
        from_website = type_reason.startswith(WEBSITE_REASON)
        expected = self.expected_access(app_type, from_website)
        ai = self._merge_ai(self._scan_paths(files, app_path) + scan.ai)
        channels = self._control_channels(info, taskexplorer_results)
        findings = (self.access_findings(app_type, access, type_confirmed, code_only=code_only,
                                         from_website=from_website)
                    + self.ai_findings(app_type, ai, access, channels, from_website))
        by_sensitivity = sorted(access.items(), key=lambda kv: -severity_rank(ACCESS_TYPES[kv[0]][1]))
        return {
            "app": os.path.basename(app_path), "path": app_path,
            "app_type": app_type, "app_type_label": APP_TYPES[app_type]["label"], "app_type_reason": type_reason,
            "app_type_confirmed": type_confirmed,
            "access": {key: {"label": ACCESS_TYPES[key][0], "sensitivity": ACCESS_TYPES[key][1],
                             "expected": key in expected, "code_only": key in code_only, "evidence": evidence}
                       for key, evidence in by_sensitivity},
            "ai_indicators": ai, "control_channels": channels,
            "findings": sorted(findings, key=lambda f: -severity_rank(f["severity"])),
            "scan_truncated": scan.truncated, "files_scanned": len(scannable), "scan_errors": scan_errors,
        }

    def analyze(self, app_paths: list[str], catalog_item: Optional[dict[str, Any]] = None,
                taskexplorer_results: Optional[dict[str, Any]] = None,
                vendor_docs: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        """
        Analyse the title's installed app bundles (vendor_docs, if read, can help with the app type).

        Returns:
            Dict for report_data['capability_analysis']: 'apps' (one entry per app) and 'risk_level'
        """
        apps = []
        summary = str((vendor_docs or {}).get("summary", "")) if (vendor_docs or {}).get("status") == "ok" else ""
        for path in app_paths:
            print(f"   🔎 Inspecting {os.path.basename(path)} for permissions and AI components...")
            apps.append(self.analyze_app(path, catalog_item, taskexplorer_results, summary))
        severities = [f["severity"] for app in apps for f in app["findings"]]
        incomplete = any(app["scan_errors"] or app["scan_truncated"] for app in apps)
        risk = risk_level(severities, incomplete)
        print(f"   ✅ {len(apps)} app(s) inspected: {len(severities)} finding(s), risk {risk}")
        return {"apps": apps, "risk_level": risk}

    @staticmethod
    def title_apps(catalog_item: Optional[dict[str, Any]], media_analysis: Optional[dict[str, Any]]) -> list[str]:
        """
        Installed app bundles belonging to the title.

        Taken from the catalog item's installs array, then from the install media (payload and disk image apps).
        """
        candidates = installs_paths(catalog_item)
        overview = (media_analysis or {}).get("payload_overview", {})
        candidates += [path for path in overview if path.endswith(".app")]
        for media in (media_analysis or {}).get("media", []):
            candidates += [os.path.join("/Applications", app["name"]) for app in media.get("apps", [])]
        unique = list(dict.fromkeys(p for p in candidates if p.endswith(".app")))
        return [p for p in unique if os.path.isdir(p)]
